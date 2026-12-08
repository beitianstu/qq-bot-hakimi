"""Layer 1 session state persistence on ``runtime.db:sessions``.

Replaces ``data/sessions/*.json`` (5.38MB) and ``data/agy_session_alias.json`` with
atomic per-chat rows supporting:
- ``session_generation`` CAS guard against ``/new`` / ``/compact`` vs Turn-20 rollover races
- ``pending_summary`` + ``(summary_cutoff_row_id, summary_cutoff_ts)`` gap-free rollover bridge
- persistent ``untrusted_taint_json`` surviving 30m idle reloads and process restarts
"""
from __future__ import annotations

import json
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import runtime_db as _rdb


def _wm_key(chat_key: str) -> str:
    return f"wm:{str(chat_key or '').strip()}"


def _reset_key(chat_key: str) -> str:
    return f"reset_ts:{str(chat_key or '').strip()}"


def _prior_capsule_key(chat_key: str) -> str:
    return f"prior_capsule:{str(chat_key or '').strip()}"


def _sent_mids_key(chat_key: str) -> str:
    return f"sent:{str(chat_key or '').strip()}"


def _summary_base_key(chat_key: str) -> str:
    return f"summary_base:{str(chat_key or '').strip()}"


def get_reset_cutoff(chat_key: str, *, db_path: Optional[str] = None) -> float:
    """Return durable ``/new`` reset timestamp for ``chat_key`` from ``sync_state`` (survives watermarks & recycles)."""
    ck = str(chat_key or "").strip()
    if not ck:
        return 0.0
    with _rdb.read_conn(db_path) as conn:
        row = conn.execute("SELECT val FROM sync_state WHERE key = ?", (_reset_key(ck),)).fetchone()
    if row is None or not row[0]:
        return 0.0
    try:
        return max(0.0, float(str(row[0]).strip()))
    except Exception:
        return 0.0


def get_prior_capsule(
    chat_key: str,
    *,
    max_age_secs: int = 43200,
    min_after_ts: float = 0.0,
    db_path: Optional[str] = None,
) -> Tuple[str, int, int]:
    """Return last consumed rolling capsule ``(summary, cutoff_ts, cutoff_row_id)`` if within ``max_age_secs``."""
    ck = str(chat_key or "").strip()
    if not ck:
        return "", 0, 0
    with _rdb.read_conn(db_path) as conn:
        row = conn.execute("SELECT val FROM sync_state WHERE key = ?", (_prior_capsule_key(ck),)).fetchone()
    if row is None or not row[0]:
        return "", 0, 0
    try:
        arr = json.loads(str(row[0]))
        if not isinstance(arr, list) or len(arr) < 2:
            return "", 0, 0
        txt = str(arr[0] or "").strip()
        cut_ts = int(arr[1] or 0)
        cut_id = int(arr[2] or 0) if len(arr) >= 3 else 0
        if not txt or cut_ts <= 0:
            return "", 0, 0
        if max_age_secs > 0 and cut_ts < int(time.time()) - int(max_age_secs):
            return "", 0, 0
        if min_after_ts > 0.0 and float(cut_ts) <= float(min_after_ts):
            return "", 0, 0
        return txt, cut_ts, cut_id
    except Exception:
        return "", 0, 0


def get_watermark(chat_key: str, *, db_path: Optional[str] = None) -> Tuple[str, float, str]:
    """Return persisted ``(sid_or_reset_tag, watermark_ts, watermark_msg_id)`` from ``sync_state``."""
    ck = str(chat_key or "").strip()
    if not ck:
        return "", 0.0, ""
    with _rdb.read_conn(db_path) as conn:
        row = conn.execute("SELECT val FROM sync_state WHERE key = ?", (_wm_key(ck),)).fetchone()
    if row is None or not row[0]:
        return "", 0.0, ""
    try:
        arr = json.loads(str(row[0]))
        if isinstance(arr, list) and len(arr) >= 3:
            return str(arr[0] or "").strip(), max(0.0, float(arr[1] or 0.0)), str(arr[2] or "").strip()
    except Exception:
        pass
    return "", 0.0, ""


def set_watermark(
    chat_key: str,
    sid: str,
    watermark_ts: float,
    watermark_msg_id: str = "",
    *,
    db_path: Optional[str] = None,
) -> None:
    """Persist ``(sid, watermark_ts, watermark_msg_id)`` in existing ``sync_state`` table (zero DDL)."""
    ck = str(chat_key or "").strip()
    if not ck:
        return
    payload = json.dumps(
        [str(sid or "").strip(), max(0.0, float(watermark_ts or 0.0)), str(watermark_msg_id or "").strip()],
        ensure_ascii=False,
    )
    with _rdb.write_tx(db_path) as conn:
        conn.execute("INSERT OR REPLACE INTO sync_state(key, val) VALUES (?, ?)", (_wm_key(ck), payload))


def get_sent_mids(
    chat_key: str,
    *,
    expected_sid: str = "",
    db_path: Optional[str] = None,
) -> List[str]:
    """Return persisted bot-sent message IDs for the current session from ``sync_state`` key ``sent:<chat_key>``."""
    ck = str(chat_key or "").strip()
    if not ck:
        return []
    with _rdb.read_conn(db_path) as conn:
        row = conn.execute("SELECT val FROM sync_state WHERE key = ?", (_sent_mids_key(ck),)).fetchone()
    if row is None or not row[0]:
        return []
    try:
        obj = json.loads(str(row[0]))
        if not isinstance(obj, dict):
            return []
        exp = str(expected_sid or "").strip()
        stored_sid = str(obj.get("sid") or "").strip()
        if exp and stored_sid != exp:
            return []
        raw_mids = obj.get("mids")
        if not isinstance(raw_mids, list):
            return []
        return [str(m).strip() for m in raw_mids if str(m or "").strip()]
    except Exception:
        return []


def save_sent_mids(
    chat_key: str,
    sid: str,
    mids: Iterable[str],
    *,
    max_items: int = 64,
    db_path: Optional[str] = None,
) -> None:
    """Persist deduplicated recency-ordered bot-sent message IDs (max ``max_items``) into ``sent:<chat_key>``."""
    ck = str(chat_key or "").strip()
    if not ck:
        return
    lim = max(1, int(max_items or 64))
    ordered: Dict[str, None] = {}
    for m in (mids or ()):
        s = str(m or "").strip()
        if not s:
            continue
        if s in ordered:
            del ordered[s]
        ordered[s] = None
    deduped = list(ordered.keys())[-lim:]
    payload = json.dumps({"sid": str(sid or "").strip(), "mids": deduped}, ensure_ascii=False)
    with _rdb.write_tx(db_path) as conn:
        conn.execute("INSERT OR REPLACE INTO sync_state(key, val) VALUES (?, ?)", (_sent_mids_key(ck), payload))


def clear_sent_mids(chat_key: str, *, db_path: Optional[str] = None) -> None:
    """Delete ``sent:<chat_key>`` from ``sync_state``."""
    ck = str(chat_key or "").strip()
    if not ck:
        return
    with _rdb.write_tx(db_path) as conn:
        conn.execute("DELETE FROM sync_state WHERE key = ?", (_sent_mids_key(ck),))


def get_summary_base(
    chat_key: str,
    *,
    min_after_ts: float = 0.0,
    db_path: Optional[str] = None,
) -> Tuple[str, int, int]:
    """Return durable rollover summary base ``(summary, cutoff_ts, cutoff_row_id)`` (never expires by age)."""
    ck = str(chat_key or "").strip()
    if not ck:
        return "", 0, 0
    with _rdb.read_conn(db_path) as conn:
        row = conn.execute("SELECT val FROM sync_state WHERE key = ?", (_summary_base_key(ck),)).fetchone()
    if row is None or not row[0]:
        return "", 0, 0
    try:
        obj = json.loads(str(row[0]))
        if not isinstance(obj, dict):
            return "", 0, 0
        txt = str(obj.get("summary") or "").strip()
        cut_ts = int(obj.get("cutoff_ts") or 0)
        cut_id = int(obj.get("cutoff_row_id") or 0)
        if not txt or (cut_ts <= 0 and cut_id <= 0):
            return "", 0, 0
        if min_after_ts > 0.0 and float(cut_ts) <= float(min_after_ts):
            return "", 0, 0
        return txt, cut_ts, cut_id
    except Exception:
        return "", 0, 0


def set_summary_base(
    chat_key: str,
    summary: str,
    cutoff_row_id: int,
    cutoff_ts: int,
    *,
    db_path: Optional[str] = None,
) -> None:
    """Persist durable rollover summary base into ``summary_base:<chat_key>``."""
    ck = str(chat_key or "").strip()
    txt = str(summary or "").strip()
    if not ck or not txt:
        return
    payload = json.dumps(
        {
            "summary": txt,
            "cutoff_ts": max(0, int(cutoff_ts or 0)),
            "cutoff_row_id": max(0, int(cutoff_row_id or 0)),
        },
        ensure_ascii=False,
    )
    with _rdb.write_tx(db_path) as conn:
        conn.execute("INSERT OR REPLACE INTO sync_state(key, val) VALUES (?, ?)", (_summary_base_key(ck), payload))


def clear_summary_base(chat_key: str, *, db_path: Optional[str] = None) -> None:
    """Delete ``summary_base:<chat_key>`` from ``sync_state``."""
    ck = str(chat_key or "").strip()
    if not ck:
        return
    with _rdb.write_tx(db_path) as conn:
        conn.execute("DELETE FROM sync_state WHERE key = ?", (_summary_base_key(ck),))


def clear_watermark(
    chat_key: str,
    *,
    reset_cutoff_ts: Optional[float] = None,
    db_path: Optional[str] = None,
) -> None:
    """Clear watermark for ``chat_key``, or stamp durable ``__reset__`` cutoff on explicit ``/new``."""
    ck = str(chat_key or "").strip()
    if not ck:
        return
    with _rdb.write_tx(db_path) as conn:
        conn.execute("DELETE FROM sync_state WHERE key = ?", (_sent_mids_key(ck),))
        if reset_cutoff_ts is not None and reset_cutoff_ts > 0.0:
            cut_f = float(reset_cutoff_ts)
            payload = json.dumps(["__reset__", cut_f, ""], ensure_ascii=False)
            conn.execute("INSERT OR REPLACE INTO sync_state(key, val) VALUES (?, ?)", (_wm_key(ck), payload))
            conn.execute("INSERT OR REPLACE INTO sync_state(key, val) VALUES (?, ?)", (_reset_key(ck), str(cut_f)))
            conn.execute("DELETE FROM sync_state WHERE key = ?", (_prior_capsule_key(ck),))
            conn.execute("DELETE FROM sync_state WHERE key = ?", (_summary_base_key(ck),))
        else:
            conn.execute("DELETE FROM sync_state WHERE key = ?", (_wm_key(ck),))


def _row_to_dict(row: Any) -> Dict[str, Any]:
    d = dict(row)
    try:
        d["history_sids"] = json.loads(d.get("history_sids_json") or "[]")
    except Exception:
        d["history_sids"] = []
    try:
        d["untrusted_taint"] = json.loads(d.get("untrusted_taint_json") or "[]")
    except Exception:
        d["untrusted_taint"] = []
    d["rollover_due"] = bool(d.get("rollover_due"))
    return d


def get_session(chat_key: str, *, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    ck = str(chat_key or "").strip()
    if not ck:
        return None
    with _rdb.read_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM sessions WHERE chat_key = ?", (ck,)).fetchone()
        return _row_to_dict(row) if row is not None else None


def get_session_by_sid(sid: str, *, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    s = str(sid or "").strip()
    if not s:
        return None
    with _rdb.read_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM sessions WHERE active_agy_sid = ? LIMIT 1", (s,)).fetchone()
        return _row_to_dict(row) if row is not None else None


def list_sessions(*, limit: int = 200, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    with _rdb.read_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM sessions ORDER BY last_active_ts DESC, updated_at DESC LIMIT ?",
            (max(1, int(limit or 200)),),
        ).fetchall()
        return [_row_to_dict(r) for r in rows]


def upsert_session(
    chat_key: str,
    *,
    active_agy_sid: Optional[str] = None,
    agent_name: Optional[str] = None,
    model: Optional[str] = None,
    thought_level: Optional[str] = None,
    turns_since_rollover: Optional[int] = None,
    rollover_due: Optional[bool] = None,
    bump_generation: bool = False,
    clear_pending_summary: bool = False,
    clear_taint: bool = False,
    append_history_sid: Optional[str] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    ck = str(chat_key or "").strip()
    now = int(time.time())
    with _rdb.write_tx(db_path) as conn:
        row = conn.execute("SELECT * FROM sessions WHERE chat_key = ?", (ck,)).fetchone()
        cur = _row_to_dict(row) if row is not None else {
            "chat_key": ck,
            "active_agy_sid": "",
            "agent_name": "hajimi-chat",
            "model": "",
            "thought_level": "",
            "history_sids": [],
            "turns_since_rollover": 0,
            "rollover_due": False,
            "session_generation": 1,
            "pending_summary": "",
            "summary_cutoff_row_id": 0,
            "summary_cutoff_ts": 0,
            "untrusted_taint": [],
            "last_active_ts": now,
            "updated_at": now,
        }
        hist = list(cur["history_sids"])
        if append_history_sid and append_history_sid not in hist:
            hist.append(str(append_history_sid))
            hist = hist[-30:]
        prev_sid = str(cur["active_agy_sid"] or "").strip()
        new_sid = prev_sid if active_agy_sid is None else str(active_agy_sid)
        new_agent = cur["agent_name"] if agent_name is None else str(agent_name)
        new_model = cur["model"] if model is None else str(model)
        new_tl = cur["thought_level"] if thought_level is None else str(thought_level)
        new_turns = cur["turns_since_rollover"] if turns_since_rollover is None else max(0, int(turns_since_rollover))
        new_due = cur["rollover_due"] if rollover_due is None else bool(rollover_due)
        new_gen = int(cur["session_generation"] or 1) + (1 if bump_generation else 0)
        prev_pending = str(cur.get("pending_summary") or "").strip()
        prev_cut_id = int(cur.get("summary_cutoff_row_id") or 0)
        prev_cut_ts = int(cur.get("summary_cutoff_ts") or 0)
        new_summary = "" if clear_pending_summary else prev_pending
        new_cut_id = 0 if clear_pending_summary else prev_cut_id
        new_cut_ts = 0 if clear_pending_summary else prev_cut_ts
        new_taint = [] if clear_taint else list(cur["untrusted_taint"])

        if clear_taint:
            conn.execute("DELETE FROM sync_state WHERE key = ?", (_prior_capsule_key(ck),))
        elif clear_pending_summary and prev_pending:
            cap_payload = json.dumps([prev_pending, prev_cut_ts or now, prev_cut_id], ensure_ascii=False)
            conn.execute(
                "INSERT OR REPLACE INTO sync_state(key, val) VALUES (?, ?)",
                (_prior_capsule_key(ck), cap_payload),
            )

        if bump_generation or (active_agy_sid is not None and (not new_sid or (prev_sid and new_sid != prev_sid))):
            wm_row = conn.execute("SELECT val FROM sync_state WHERE key = ?", (_wm_key(ck),)).fetchone()
            keep_reset_stamp = False
            if wm_row and wm_row[0]:
                try:
                    parsed_wm = json.loads(str(wm_row[0]))
                    keep_reset_stamp = isinstance(parsed_wm, list) and len(parsed_wm) >= 2 and parsed_wm[0] == "__reset__"
                except Exception:
                    keep_reset_stamp = False
            if not keep_reset_stamp:
                conn.execute("DELETE FROM sync_state WHERE key = ?", (_wm_key(ck),))

        conn.execute(
            "INSERT INTO sessions("
            "chat_key, active_agy_sid, agent_name, model, thought_level, history_sids_json, "
            "turns_since_rollover, rollover_due, session_generation, pending_summary, "
            "summary_cutoff_row_id, summary_cutoff_ts, untrusted_taint_json, last_active_ts, updated_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(chat_key) DO UPDATE SET "
            "active_agy_sid=excluded.active_agy_sid, agent_name=excluded.agent_name, "
            "model=excluded.model, thought_level=excluded.thought_level, "
            "history_sids_json=excluded.history_sids_json, "
            "turns_since_rollover=excluded.turns_since_rollover, rollover_due=excluded.rollover_due, "
            "session_generation=excluded.session_generation, pending_summary=excluded.pending_summary, "
            "summary_cutoff_row_id=excluded.summary_cutoff_row_id, summary_cutoff_ts=excluded.summary_cutoff_ts, "
            "untrusted_taint_json=excluded.untrusted_taint_json, "
            "last_active_ts=excluded.last_active_ts, updated_at=excluded.updated_at",
            (
                ck, new_sid, new_agent, new_model, new_tl,
                json.dumps(hist, ensure_ascii=False),
                new_turns, 1 if new_due else 0, new_gen, new_summary,
                new_cut_id, new_cut_ts, json.dumps(new_taint, ensure_ascii=False),
                now, now,
            ),
        )
        updated = conn.execute("SELECT * FROM sessions WHERE chat_key = ?", (ck,)).fetchone()
        return _row_to_dict(updated)


def stage_pending_summary_cas(
    chat_key: str,
    *,
    expected_generation: int,
    summary: str,
    cutoff_row_id: int,
    cutoff_ts: int,
    rollover_due: bool = True,
    db_path: Optional[str] = None,
) -> bool:
    """Atomically store rollover summary ONLY if ``session_generation`` matches (CAS)."""
    now = int(time.time())
    due_int = 1 if rollover_due else 0
    with _rdb.write_tx(db_path) as conn:
        cur = conn.execute(
            "UPDATE sessions SET pending_summary = ?, summary_cutoff_row_id = ?, "
            "summary_cutoff_ts = ?, rollover_due = ?, updated_at = ? "
            "WHERE chat_key = ? AND session_generation = ?",
            (str(summary or ""), int(cutoff_row_id), int(cutoff_ts), due_int, now, chat_key, int(expected_generation)),
        )
        return cur.rowcount == 1


def set_untrusted_taint(
    chat_key: str,
    reasons: List[str],
    *,
    replace: bool = False,
    db_path: Optional[str] = None,
) -> None:
    clean = [str(x).strip() for x in (reasons or []) if str(x).strip()]
    now = int(time.time())
    with _rdb.write_tx(db_path) as conn:
        row = conn.execute(
            "SELECT untrusted_taint_json FROM sessions WHERE chat_key = ?", (chat_key,)
        ).fetchone()
        if row is not None:
            merged: List[str] = []
            if not replace:
                try:
                    prev = json.loads(row["untrusted_taint_json"] or "[]")
                    if isinstance(prev, list):
                        for item in prev:
                            s = str(item).strip()
                            if s and s not in merged:
                                merged.append(s)
                except Exception:
                    pass
            for item in clean:
                if item not in merged:
                    merged.append(item)
            merged = merged[:16]
            conn.execute(
                "UPDATE sessions SET untrusted_taint_json = ?, updated_at = ? WHERE chat_key = ?",
                (json.dumps(merged, ensure_ascii=False), now, chat_key),
            )
        else:
            dedup: List[str] = []
            for item in clean:
                if item not in dedup:
                    dedup.append(item)
            conn.execute(
                "INSERT INTO sessions(chat_key, untrusted_taint_json, last_active_ts, updated_at) VALUES (?, ?, ?, ?)",
                (chat_key, json.dumps(dedup[:16], ensure_ascii=False), now, now),
            )


def delete_session(chat_key: str, *, db_path: Optional[str] = None) -> bool:
    ck = str(chat_key or "").strip()
    with _rdb.write_tx(db_path) as conn:
        conn.execute(
            "DELETE FROM sync_state WHERE key IN (?, ?, ?, ?, ?)",
            (_wm_key(ck), _reset_key(ck), _prior_capsule_key(ck), _sent_mids_key(ck), _summary_base_key(ck)),
        )
        cur = conn.execute("DELETE FROM sessions WHERE chat_key = ?", (ck,))
        return cur.rowcount > 0
