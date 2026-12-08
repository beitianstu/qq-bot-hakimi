"""Layer 1 token usage & event counters on ``runtime.db:token_events`` & ``event_counters``.

Uses covering index ``idx_te_day_source(day_key, source, total_tokens)`` so daily
memory budget checks run as pure index-only scans (<0.3ms).
"""
from __future__ import annotations

import datetime
import re
import time
from typing import Any, Dict, Iterable, List, Optional

from hakimi.infra import proc as _proc
from . import runtime_db as _rdb

_GROUP_KEY_RE = re.compile(r"^(?:system:rollover_summary:)?(?:qq:)?(?:g|group):(\d+)$", re.IGNORECASE)
_DM_KEY_RE = re.compile(r"^(?:system:rollover_summary:)?(?:qq|dm|u|user|private):(\d+)$", re.IGNORECASE)


def _day_hour_keys(ts: float) -> tuple[str, str]:
    dt = datetime.datetime.fromtimestamp(float(ts)).astimezone()
    return dt.strftime("%Y-%m-%d"), dt.strftime("%Y-%m-%dT%H:00")


def normalize_chat_identity(
    session_key: str = "",
    chat_type: str = "",
    group_id: str = "",
    sender_id: str = "",
    source: str = "",
) -> tuple[str, str, str]:
    """Return canonical ``(session_key, chat_type, group_id)`` matching ``token_usage.py``."""
    s = str(session_key or "").strip()
    ct = str(chat_type or "").strip().lower()
    gid = re.sub(r"\D", "", str(group_id or "").strip())
    suid = re.sub(r"\D", "", str(sender_id or "").strip())
    src = str(source or "").strip()

    if s:
        mg = _GROUP_KEY_RE.match(s)
        if mg:
            g = mg.group(1)
            return f"qq:g:{g}", "group", g
        md = _DM_KEY_RE.match(s)
        if md:
            u = md.group(1)
            return f"qq:{u}", "dm", ""
        if s.startswith("system:"):
            return s, "system", ""

    if gid:
        return f"qq:g:{gid}", "group", gid
    if ct == "dm" and suid:
        return f"qq:{suid}", "dm", ""
    if s:
        return s, (ct if ct in ("group", "dm", "system") else "system"), ""
    if suid and ct != "system":
        return f"qq:{suid}", "dm", ""
    if src in ("memory_sleep", "sticker_annotate", "silence_judge", "router", "rollover_summary"):
        return f"system:{src}", "system", ""
    return "system:global", "system", ""


def record_usage(
    *,
    usage: Optional[Dict[str, Any]],
    session_key: str = "",
    chat_type: str = "system",
    group_id: str = "",
    sender_id: str = "",
    sender_name: str = "",
    agent_session_id: str = "",
    source: str = "chat",
    precision: str = "exact",
    model: str = "",
    thought_level: str = "",
    context_used: int = 0,
    context_size: int = 0,
    is_silent: bool = False,
    is_ambient: bool = False,
    duration_ms: int = 0,
    response_len: int = 0,
    batch_size: int = 1,
    external_key: Optional[str] = None,
    ts: Optional[float] = None,
    db_path: Optional[str] = None,
) -> bool:
    norm = _proc.normalize_usage(usage) if usage else None
    if norm is None and duration_ms <= 0:
        return False
    u = norm or {
        "input_tokens": 0, "cached_read_tokens": 0, "cached_write_tokens": 0,
        "output_tokens": 0, "thought_tokens": 0, "total_tokens": 0,
    }
    now_f = float(time.time() if ts is None else ts)
    day_key, hour_key = _day_hour_keys(now_f)
    src_clean = str(source or "chat").strip() or "chat"
    canon_sess, canon_type, canon_gid = normalize_chat_identity(
        session_key=session_key,
        chat_type=chat_type,
        group_id=group_id,
        sender_id=sender_id,
        source=src_clean,
    )
    eff_ctx_used = max(0, int(context_used or 0))
    if eff_ctx_used <= 0 and src_clean in ("chat", "history_followup"):
        in_tok = int(u["input_tokens"])
        cr_tok = int(u["cached_read_tokens"])
        eff_ctx_used = (in_tok + cr_tok) if in_tok > 0 else (cr_tok or int(u["total_tokens"]))
    with _rdb.write_tx(db_path) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO token_events("
            "ts, day_key, hour_key, session_key, chat_type, group_id, sender_id, sender_name, "
            "agent_session_id, source, precision, model, thought_level, "
            "input_tokens, cached_read_tokens, cached_write_tokens, output_tokens, thought_tokens, total_tokens, "
            "context_used, context_size, is_silent, is_ambient, duration_ms, response_len, batch_size, external_key"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                now_f, day_key, hour_key, canon_sess, canon_type,
                canon_gid, str(sender_id or ""), str(sender_name or ""),
                str(agent_session_id or ""), src_clean, str(precision or "exact"),
                str(model or ""), str(thought_level or ""),
                int(u["input_tokens"]), int(u["cached_read_tokens"]), int(u["cached_write_tokens"]),
                int(u["output_tokens"]), int(u["thought_tokens"]), int(u["total_tokens"]),
                eff_ctx_used, max(0, int(context_size or 0)),
                1 if is_silent else 0, 1 if is_ambient else 0,
                max(0, int(duration_ms or 0)), max(0, int(response_len or 0)),
                max(1, int(batch_size or 1)),
                external_key,
            ),
        )
    return True


def get_daily_source_tokens(
    sources: Iterable[str],
    *,
    day_key: Optional[str] = None,
    db_path: Optional[str] = None,
) -> int:
    """Index-only scan via ``idx_te_day_source(day_key, source, total_tokens)``."""
    src_list = [str(s).strip() for s in (sources or ()) if str(s).strip()]
    if not src_list:
        return 0
    dk = str(day_key or "").strip() or _day_hour_keys(time.time())[0]
    ph = ",".join("?" for _ in src_list)
    with _rdb.read_conn(db_path) as conn:
        row = conn.execute(
            f"SELECT COALESCE(SUM(total_tokens), 0) FROM token_events WHERE day_key = ? AND source IN ({ph})",
            (dk, *src_list),
        ).fetchone()
        return int(row[0] or 0) if row else 0


def increment_counter(metric: str, delta: int = 1, *, day_key: Optional[str] = None, db_path: Optional[str] = None) -> None:
    m = str(metric or "").strip()
    if not m or not delta:
        return
    dk = str(day_key or "").strip() or _day_hour_keys(time.time())[0]
    now = int(time.time())
    with _rdb.write_tx(db_path) as conn:
        conn.execute(
            "INSERT INTO event_counters(day_key, metric, count, updated_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(day_key, metric) DO UPDATE SET count = count + excluded.count, updated_at = excluded.updated_at",
            (dk, m, int(delta), now),
        )


def get_daily_counters(
    *,
    day_key: Optional[str] = None,
    prefix: str = "",
    db_path: Optional[str] = None,
) -> Dict[str, int]:
    """Return today's ``event_counters`` map (optionally filtered by metric prefix)."""
    dk = str(day_key or "").strip() or _day_hour_keys(time.time())[0]
    pref = str(prefix or "").strip()
    with _rdb.read_conn(db_path) as conn:
        if pref:
            rows = conn.execute(
                "SELECT metric, count FROM event_counters WHERE day_key = ? AND metric LIKE ?",
                (dk, f"{pref}%"),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT metric, count FROM event_counters WHERE day_key = ?",
                (dk,),
            ).fetchall()
    return {str(r["metric"]): int(r["count"] or 0) for r in rows}


def get_analytics_summary(*, hours: int = 24, db_path: Optional[str] = None) -> Dict[str, Any]:
    """Direct indexed SQL analytics replacing 4MB log regex scanning."""
    cutoff_ts = time.time() - max(1, int(hours or 24)) * 3600.0
    cutoff_day = _day_hour_keys(cutoff_ts)[0]
    with _rdb.read_conn(db_path) as conn:
        totals = conn.execute(
            "SELECT COUNT(*) AS turns, "
            "COALESCE(SUM(total_tokens), 0) AS total_tokens, "
            "COALESCE(SUM(input_tokens), 0) AS input_tokens, "
            "COALESCE(SUM(cached_read_tokens), 0) AS cached_read_tokens, "
            "COALESCE(SUM(output_tokens), 0) AS output_tokens, "
            "COALESCE(SUM(thought_tokens), 0) AS thought_tokens, "
            "COALESCE(SUM(CASE WHEN is_silent = 1 THEN 1 ELSE 0 END), 0) AS silent_turns, "
            "COALESCE(AVG(NULLIF(duration_ms, 0)), 0) AS avg_duration_ms "
            "FROM token_events WHERE ts >= ?",
            (cutoff_ts,),
        ).fetchone()
        by_src = conn.execute(
            "SELECT source, COUNT(*) AS turns, COALESCE(SUM(total_tokens), 0) AS tokens "
            "FROM token_events WHERE ts >= ? GROUP BY source ORDER BY tokens DESC",
            (cutoff_ts,),
        ).fetchall()
        cnt_rows = conn.execute(
            "SELECT metric, COALESCE(SUM(count), 0) AS total FROM event_counters "
            "WHERE day_key >= ? GROUP BY metric",
            (cutoff_day,),
        ).fetchall()
    return {
        "hours": int(hours or 24),
        "totals": dict(totals) if totals else {},
        "by_source": [dict(r) for r in by_src],
        "counters": {str(r["metric"]): int(r["total"] or 0) for r in cnt_rows},
    }


def prune_old_events(retention_days: int = 90, *, chunk_size: int = 500, db_path: Optional[str] = None) -> int:
    days = int(retention_days or 0)
    if days <= 0:
        return 0
    step = max(1, int(chunk_size))
    cutoff = time.time() - days * 86400.0
    total = 0
    while True:
        with _rdb.write_tx(db_path) as conn:
            cur = conn.execute(
                "DELETE FROM token_events WHERE id IN (SELECT id FROM token_events WHERE ts < ? LIMIT ?)",
                (cutoff, step),
            )
            n = max(0, int(cur.rowcount or 0))
            total += n
            if n < step:
                break
    return total
