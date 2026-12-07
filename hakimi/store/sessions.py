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
from typing import Any, Dict, List, Optional

from . import runtime_db as _rdb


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
        new_sid = cur["active_agy_sid"] if active_agy_sid is None else str(active_agy_sid)
        new_agent = cur["agent_name"] if agent_name is None else str(agent_name)
        new_model = cur["model"] if model is None else str(model)
        new_tl = cur["thought_level"] if thought_level is None else str(thought_level)
        new_turns = cur["turns_since_rollover"] if turns_since_rollover is None else max(0, int(turns_since_rollover))
        new_due = cur["rollover_due"] if rollover_due is None else bool(rollover_due)
        new_gen = int(cur["session_generation"] or 1) + (1 if bump_generation else 0)
        new_summary = "" if clear_pending_summary else str(cur["pending_summary"] or "")
        new_cut_id = 0 if clear_pending_summary else int(cur["summary_cutoff_row_id"] or 0)
        new_cut_ts = 0 if clear_pending_summary else int(cur["summary_cutoff_ts"] or 0)
        new_taint = [] if clear_taint else list(cur["untrusted_taint"])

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
    db_path: Optional[str] = None,
) -> bool:
    """Atomically store Turn-20 rollover summary ONLY if ``session_generation`` matches (CAS)."""
    now = int(time.time())
    with _rdb.write_tx(db_path) as conn:
        cur = conn.execute(
            "UPDATE sessions SET pending_summary = ?, summary_cutoff_row_id = ?, "
            "summary_cutoff_ts = ?, rollover_due = 1, updated_at = ? "
            "WHERE chat_key = ? AND session_generation = ?",
            (str(summary or ""), int(cutoff_row_id), int(cutoff_ts), now, chat_key, int(expected_generation)),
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
    with _rdb.write_tx(db_path) as conn:
        cur = conn.execute("DELETE FROM sessions WHERE chat_key = ?", (str(chat_key or "").strip(),))
        return cur.rowcount > 0
