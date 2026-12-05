"""Layer 1 chat message archive & FTS5 search on ``runtime.db:messages``.

Enforces Pre-L0 redaction via ``hakimi.infra.sanitize.redact_sensitive_text``
and indexed ``ts BETWEEN ? AND ?`` dedup cleanup (zero dependency on ``memory_engine``).
"""
from __future__ import annotations

import re
import time
from typing import Any, Dict, Iterable, List, Optional

from hakimi.infra import sanitize as _san
from . import runtime_db as _rdb

_NUMERIC_MID_RE = re.compile(r"^-?[0-9]{1,20}$")


def upsert_messages(records: Iterable[Dict[str, Any]], *, db_path: Optional[str] = None) -> int:
    """Batch upsert chat messages with Pre-L0 redaction and synthetic ``out:%`` dedup."""
    valid: List[Dict[str, Any]] = []
    for r in records or ():
        if not isinstance(r, dict):
            continue
        ck = str(r.get("chat_key") or "").strip()
        mid = str(r.get("message_id") or "").strip()
        if not ck or not mid:
            continue
        valid.append(r)
    if not valid:
        return 0

    sql = (
        "INSERT INTO messages("
        "chat_key, message_id, message_seq, ts, user_id, sender_name, "
        "is_bot, reply_to_id, text, has_image, image_urls, source"
        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(chat_key, message_id) DO UPDATE SET "
        "message_seq = CASE WHEN excluded.message_seq > 0 THEN excluded.message_seq ELSE messages.message_seq END, "
        "sender_name = CASE WHEN excluded.sender_name != '' THEN excluded.sender_name ELSE messages.sender_name END, "
        "text = CASE WHEN excluded.text != '' THEN excluded.text ELSE messages.text END, "
        "has_image = MAX(messages.has_image, excluded.has_image), "
        "image_urls = CASE WHEN excluded.image_urls != '' THEN excluded.image_urls ELSE messages.image_urls END"
    )
    redacted_texts: List[str] = []
    params = []
    for r in valid:
        txt = _san.redact_sensitive_text(str(r.get("text") or ""))
        redacted_texts.append(txt)
        params.append((
            str(r["chat_key"]).strip(),
            str(r["message_id"]).strip(),
            int(r.get("message_seq") or 0),
            int(r.get("ts") or time.time()),
            str(r.get("user_id") or "").strip(),
            str(r.get("sender_name") or "").strip(),
            1 if r.get("is_bot") else 0,
            str(r.get("reply_to_id") or "").strip(),
            txt,
            1 if r.get("has_image") else 0,
            str(r.get("image_urls") or ""),
            str(r.get("source") or "live"),
        ))

    with _rdb.write_tx(db_path) as conn:
        conn.executemany(sql, params)
        for idx, r in enumerate(valid):
            if r.get("is_bot") and _NUMERIC_MID_RE.match(str(r["message_id"])):
                ts_val = int(r.get("ts") or 0)
                if ts_val > 0:
                    conn.execute(
                        "DELETE FROM messages WHERE chat_key = ? AND is_bot = 1 "
                        "AND message_id LIKE 'out:%' AND ts BETWEEN ? AND ? AND text = ?",
                        (str(r["chat_key"]).strip(), ts_val - 10, ts_val + 10, redacted_texts[idx]),
                    )
    return len(valid)


def get_recent(
    chat_key: str,
    *,
    limit: int = 30,
    before_id: int = 0,
    after_id: int = 0,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Fetch recent messages for ``chat_key`` ordered chronologically (oldest -> newest)."""
    lim = max(1, min(500, int(limit or 30)))
    with _rdb.read_conn(db_path) as conn:
        if after_id > 0:
            rows = conn.execute(
                "SELECT * FROM messages WHERE chat_key = ? AND id > ? ORDER BY id ASC LIMIT ?",
                (chat_key, int(after_id), lim),
            ).fetchall()
            return [dict(r) for r in rows]
        if before_id > 0:
            rows = conn.execute(
                "SELECT * FROM messages WHERE chat_key = ? AND id < ? ORDER BY id DESC LIMIT ?",
                (chat_key, int(before_id), lim),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM messages WHERE chat_key = ? ORDER BY ts DESC, id DESC LIMIT ?",
                (chat_key, lim),
            ).fetchall()
    return [dict(r) for r in reversed(rows)]


def search_fts(
    chat_key: str,
    query: str,
    *,
    limit: int = 20,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Fast FTS5 search scoped strictly to ``chat_key`` (falls back to bounded LIKE)."""
    q = str(query or "").strip()
    if not chat_key or not q:
        return []
    lim = max(1, min(100, int(limit or 20)))
    tokens = [re.sub(r'["\'*():^]', "", t) for t in q.split() if t.strip()]
    fts_expr = " ".join(f'"{t}"' for t in tokens if t)
    with _rdb.read_conn(db_path) as conn:
        if fts_expr:
            try:
                rows = conn.execute(
                    "SELECT m.* FROM messages_fts f "
                    "JOIN messages m ON m.id = f.rowid "
                    "WHERE messages_fts MATCH ? AND m.chat_key = ? "
                    "ORDER BY m.ts DESC, m.id DESC LIMIT ?",
                    (fts_expr, chat_key, lim),
                ).fetchall()
                if rows:
                    return [dict(r) for r in reversed(rows)]
            except Exception:
                pass
        rows = conn.execute(
            "SELECT * FROM messages WHERE chat_key = ? AND text LIKE ? "
            "ORDER BY ts DESC, id DESC LIMIT ?",
            (chat_key, f"%{q}%", lim),
        ).fetchall()
    return [dict(r) for r in reversed(rows)]


def get_latest_row_id(chat_key: str, *, db_path: Optional[str] = None) -> int:
    with _rdb.read_conn(db_path) as conn:
        row = conn.execute("SELECT MAX(id) FROM messages WHERE chat_key = ?", (chat_key,)).fetchone()
        return int(row[0] or 0) if row else 0


def prune_older_than(retention_days: int, *, chunk_size: int = 500, db_path: Optional[str] = None) -> int:
    days = int(retention_days or 0)
    if days <= 0:
        return 0
    cutoff = int(time.time()) - days * 86400
    total = 0
    while True:
        with _rdb.write_tx(db_path) as conn:
            cur = conn.execute(
                "DELETE FROM messages WHERE id IN (SELECT id FROM messages WHERE ts < ? LIMIT ?)",
                (cutoff, max(1, int(chunk_size))),
            )
            n = max(0, int(cur.rowcount or 0))
            total += n
            if n < chunk_size:
                break
    return total
