"""Layer 1 unified SQLite WAL schema & accessors for ``data/runtime.db``.

Contains strictly the 6 core runtime table groups (zero YAGNI tables):
  1. messages (+ messages_fts)
  2. sessions
  3. stickers
  4. token_events (+ idx_te_day_source covering index) + event_counters + sync_state
  5. group_requests + request_events
  6. worker_jobs (+ meta_kv)

All connections inherit ``PRAGMA secure_delete=ON``, ``WAL``, ``busy_timeout=8000``,
and ``PRAGMA user_version`` fast-path read skip from ``hakimi.infra.sqlite``.
"""
from __future__ import annotations

import contextlib
import datetime
import json
import math
import os
import re
import sqlite3
import threading
import time
from typing import Iterator, Optional

from hakimi.infra import env as _env
from hakimi.infra import sqlite as _sql

RUNTIME_SCHEMA_VERSION = 2

_INIT_LOCK = threading.Lock()
_INITIALIZED: set[tuple[str, Optional[tuple[int, int]]]] = set()
_READ_VERIFIED: dict[str, tuple[int, int, int, int]] = {}

_MIG_GROUP_KEY_RE = re.compile(r"^(?:system:rollover_summary:)?(?:qq:)?(?:g|group):(\d+)$", re.IGNORECASE)
_MIG_DM_KEY_RE = re.compile(r"^(?:system:rollover_summary:)?(?:qq|dm|u|user|private):(\d+)$", re.IGNORECASE)
_MIG_IMG_SPLIT_RE = re.compile(r",\s*(?=https?://)")

_SCHEMA_STATEMENTS: tuple[str, ...] = (
    # 1. Chat message archive + FTS5
    """
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        chat_key TEXT NOT NULL,
        message_id TEXT NOT NULL,
        message_seq INTEGER NOT NULL DEFAULT 0,
        ts INTEGER NOT NULL,
        user_id TEXT NOT NULL DEFAULT '',
        sender_name TEXT NOT NULL DEFAULT '',
        is_bot INTEGER NOT NULL DEFAULT 0,
        reply_to_id TEXT NOT NULL DEFAULT '',
        text TEXT NOT NULL DEFAULT '',
        has_image INTEGER NOT NULL DEFAULT 0,
        image_urls TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT 'live',
        UNIQUE(chat_key, message_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_msg_chat_ts ON messages(chat_key, ts, id)",
    "CREATE INDEX IF NOT EXISTS idx_msg_chat_seq ON messages(chat_key, message_seq, ts)",
    "CREATE INDEX IF NOT EXISTS idx_msg_chat_user ON messages(chat_key, user_id, ts)",
    "CREATE INDEX IF NOT EXISTS idx_msg_ts ON messages(ts)",
    """
    CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
        chat_key UNINDEXED,
        sender_name,
        text,
        content='messages',
        content_rowid='id',
        tokenize='unicode61'
    )
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_messages_ai AFTER INSERT ON messages BEGIN
        INSERT INTO messages_fts(rowid, chat_key, sender_name, text)
        VALUES (new.id, new.chat_key, new.sender_name, new.text);
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_messages_ad AFTER DELETE ON messages BEGIN
        INSERT INTO messages_fts(messages_fts, rowid, chat_key, sender_name, text)
        VALUES ('delete', old.id, old.chat_key, old.sender_name, old.text);
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_messages_au AFTER UPDATE ON messages BEGIN
        INSERT INTO messages_fts(messages_fts, rowid, chat_key, sender_name, text)
        VALUES ('delete', old.id, old.chat_key, old.sender_name, old.text);
        INSERT INTO messages_fts(rowid, chat_key, sender_name, text)
        VALUES (new.id, new.chat_key, new.sender_name, new.text);
    END
    """,
    # 2. Sessions state (replaces data/sessions/*.json + agy_session_alias.json)
    """
    CREATE TABLE IF NOT EXISTS sessions (
        chat_key TEXT PRIMARY KEY,
        active_agy_sid TEXT NOT NULL DEFAULT '',
        agent_name TEXT NOT NULL DEFAULT 'hajimi-chat',
        model TEXT NOT NULL DEFAULT '',
        thought_level TEXT NOT NULL DEFAULT '',
        history_sids_json TEXT NOT NULL DEFAULT '[]',
        turns_since_rollover INTEGER NOT NULL DEFAULT 0,
        rollover_due INTEGER NOT NULL DEFAULT 0,
        session_generation INTEGER NOT NULL DEFAULT 1,
        pending_summary TEXT NOT NULL DEFAULT '',
        summary_cutoff_row_id INTEGER NOT NULL DEFAULT 0,
        summary_cutoff_ts INTEGER NOT NULL DEFAULT 0,
        untrusted_taint_json TEXT NOT NULL DEFAULT '[]',
        last_active_ts INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL DEFAULT 0
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_sessions_sid ON sessions(active_agy_sid)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_active_ts ON sessions(last_active_ts DESC)",
    # 3. Stickers (replaces data/stickers/index.json + embeddings_cache.json)
    """
    CREATE TABLE IF NOT EXISTS stickers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sha256 TEXT NOT NULL UNIQUE,
        file_path TEXT NOT NULL DEFAULT '',
        dhash TEXT NOT NULL DEFAULT '',
        caption TEXT NOT NULL DEFAULT '',
        tags_json TEXT NOT NULL DEFAULT '[]',
        mood TEXT NOT NULL DEFAULT '',
        embedding BLOB DEFAULT NULL,
        use_count INTEGER NOT NULL DEFAULT 0,
        lease_until INTEGER NOT NULL DEFAULT 0,
        source_group_id TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL DEFAULT 0
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_stickers_use ON stickers(use_count DESC, updated_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_stickers_dhash ON stickers(dhash)",
    # 4. Token events (with covering index idx_te_day_source) + event_counters + sync_state
    """
    CREATE TABLE IF NOT EXISTS token_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL NOT NULL,
        day_key TEXT NOT NULL,
        hour_key TEXT NOT NULL,
        session_key TEXT NOT NULL,
        chat_type TEXT NOT NULL,
        group_id TEXT NOT NULL DEFAULT '',
        sender_id TEXT NOT NULL DEFAULT '',
        sender_name TEXT NOT NULL DEFAULT '',
        agent_session_id TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL,
        precision TEXT NOT NULL DEFAULT 'exact',
        model TEXT NOT NULL DEFAULT '',
        thought_level TEXT NOT NULL DEFAULT '',
        input_tokens INTEGER NOT NULL DEFAULT 0,
        cached_read_tokens INTEGER NOT NULL DEFAULT 0,
        cached_write_tokens INTEGER NOT NULL DEFAULT 0,
        output_tokens INTEGER NOT NULL DEFAULT 0,
        thought_tokens INTEGER NOT NULL DEFAULT 0,
        total_tokens INTEGER NOT NULL DEFAULT 0,
        context_used INTEGER NOT NULL DEFAULT 0,
        context_size INTEGER NOT NULL DEFAULT 0,
        is_silent INTEGER NOT NULL DEFAULT 0,
        is_ambient INTEGER NOT NULL DEFAULT 0,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        response_len INTEGER NOT NULL DEFAULT 0,
        batch_size INTEGER NOT NULL DEFAULT 1,
        external_key TEXT UNIQUE
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_te_ts ON token_events(ts)",
    "CREATE INDEX IF NOT EXISTS idx_te_session_ts ON token_events(session_key, ts)",
    "CREATE INDEX IF NOT EXISTS idx_te_sess_ts_id ON token_events(session_key, ts, id)",
    "CREATE INDEX IF NOT EXISTS idx_te_group_ts ON token_events(group_id, ts)",
    "CREATE INDEX IF NOT EXISTS idx_te_day ON token_events(day_key)",
    "CREATE INDEX IF NOT EXISTS idx_te_day_source ON token_events(day_key, source, total_tokens)",
    "CREATE INDEX IF NOT EXISTS idx_te_ts_type_sess ON token_events(ts, chat_type, session_key)",
    "CREATE INDEX IF NOT EXISTS idx_te_source ON token_events(source, ts)",
    "CREATE INDEX IF NOT EXISTS idx_te_asid_ts ON token_events(agent_session_id, ts)",
    """
    CREATE TABLE IF NOT EXISTS event_counters (
        day_key TEXT NOT NULL,
        metric TEXT NOT NULL,
        count INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day_key, metric)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sync_state (
        key TEXT PRIMARY KEY,
        val TEXT NOT NULL
    )
    """,
    # 5. Group requests + audit events
    """
    CREATE TABLE IF NOT EXISTS group_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        flag TEXT NOT NULL UNIQUE,
        sub_type TEXT NOT NULL DEFAULT 'add',
        group_id TEXT NOT NULL,
        group_name TEXT NOT NULL DEFAULT '',
        user_id TEXT NOT NULL,
        user_name TEXT NOT NULL DEFAULT '',
        invitor_id TEXT NOT NULL DEFAULT '',
        invitor_name TEXT NOT NULL DEFAULT '',
        comment TEXT NOT NULL DEFAULT '',
        qq_level INTEGER DEFAULT NULL,
        is_ignored INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'pending',
        decision_source TEXT NOT NULL DEFAULT '',
        operator_id TEXT NOT NULL DEFAULT '',
        reject_reason TEXT NOT NULL DEFAULT '',
        error_msg TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT 'ws',
        raw_json TEXT NOT NULL DEFAULT '{}',
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        handled_at INTEGER NOT NULL DEFAULT 0
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_gr_status_created ON group_requests(status, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_gr_group_status_created ON group_requests(group_id, status, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_gr_group_user_status ON group_requests(group_id, user_id, status)",
    """
    CREATE TABLE IF NOT EXISTS request_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        event_type TEXT NOT NULL,
        request_id INTEGER DEFAULT NULL,
        flag TEXT NOT NULL DEFAULT '',
        group_id TEXT NOT NULL DEFAULT '',
        payload_json TEXT NOT NULL DEFAULT '{}',
        created_at INTEGER NOT NULL
    )
    """,
    # 6. Persistent background job queue for singleton hakimi-worker
    """
    CREATE TABLE IF NOT EXISTS worker_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        job_type TEXT NOT NULL,
        priority INTEGER NOT NULL DEFAULT 5,
        dedup_key TEXT NOT NULL DEFAULT '',
        payload_json TEXT NOT NULL DEFAULT '{}',
        status TEXT NOT NULL DEFAULT 'pending',
        worker_pid INTEGER NOT NULL DEFAULT 0,
        lease_until INTEGER NOT NULL DEFAULT 0,
        run_after INTEGER NOT NULL DEFAULT 0,
        attempts INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL DEFAULT 0,
        started_at INTEGER NOT NULL DEFAULT 0,
        finished_at INTEGER NOT NULL DEFAULT 0,
        result_json TEXT NOT NULL DEFAULT '{}'
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_wj_status_run ON worker_jobs(status, run_after, id)",
    "CREATE INDEX IF NOT EXISTS idx_wj_lease ON worker_jobs(status, lease_until)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_wj_active_dedup ON worker_jobs(dedup_key) WHERE dedup_key != '' AND status IN ('pending', 'running')",
    """
    CREATE TABLE IF NOT EXISTS meta_kv (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL DEFAULT '',
        updated_at INTEGER NOT NULL DEFAULT 0
    )
    """,
)


def default_db_path() -> str:
    return _env.resolve_runtime_db_path()


def resolve_db_path(db_path: Optional[str] = None) -> str:
    if db_path is not None and not isinstance(db_path, (str, os.PathLike)):
        raise TypeError(f"db_path must be str or PathLike, got {type(db_path).__name__}")
    raw = os.fspath(db_path).strip() if db_path is not None else ""
    if raw:
        return raw if (raw == ":memory:" or raw.startswith("file:")) else os.path.abspath(os.path.expanduser(raw))
    return default_db_path()


get_db_path = resolve_db_path


def _file_identity(path: str) -> Optional[tuple[int, int]]:
    if not path or path == ":memory:" or path.startswith("file:"):
        return None
    try:
        st = os.stat(path)
        if st.st_size == 0:
            return None
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def _needs_init(path: str) -> bool:
    if not path or path == ":memory:" or path.startswith("file:"):
        return False
    try:
        st = os.stat(path)
    except OSError:
        return True
    if not os.path.isfile(path) or st.st_size == 0:
        return True
    rp = os.path.realpath(path)
    sig = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
    with _INIT_LOCK:
        if _READ_VERIFIED.get(rp) == sig:
            return False
    try:
        with _sql.read_conn(path) as conn:
            uv = _sql.get_user_version(conn)
            has_priority_ready = False
            if uv >= RUNTIME_SCHEMA_VERSION:
                cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(worker_jobs)").fetchall()}
                te_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(token_events)").fetchall()}
                if "priority" in cols and "batch_size" in te_cols:
                    idx_row = conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_worker_jobs_claim'"
                    ).fetchone()
                    has_priority_ready = idx_row is not None
    except sqlite3.Error:
        return True
    if uv >= RUNTIME_SCHEMA_VERSION and has_priority_ready:
        with _INIT_LOCK:
            if len(_READ_VERIFIED) > 64:
                _READ_VERIFIED.clear()
            _READ_VERIFIED[rp] = sig
        return False
    with _INIT_LOCK:
        _READ_VERIFIED.pop(rp, None)
        _INITIALIZED.discard((path, (st.st_dev, st.st_ino)))
    return True


def _has_meta_flag(conn: sqlite3.Connection, key: str) -> bool:
    row = conn.execute("SELECT value FROM meta_kv WHERE key = ?", (key,)).fetchone()
    return row is not None and bool(str(row[0] or "").strip())


def _set_meta_flag(conn: sqlite3.Connection, key: str, value: str, now_i: int) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO meta_kv(key, value, updated_at) VALUES (?, ?, ?)",
        (key, value, now_i),
    )


def _normalize_token_identity_v2(
    session_key: str,
    chat_type: str,
    group_id: str,
) -> tuple[str, str, str]:
    s = str(session_key or "").strip()
    ct = str(chat_type or "").strip().lower()
    gid = re.sub(r"\D", "", str(group_id or "").strip())
    if s:
        mg = _MIG_GROUP_KEY_RE.match(s)
        if mg:
            g = mg.group(1)
            return f"qq:g:{g}", "group", g
        md = _MIG_DM_KEY_RE.match(s)
        if md:
            u = md.group(1)
            return f"qq:{u}", "dm", ""
        if s.startswith("system:"):
            return s, "system", ""
    if gid:
        return f"qq:g:{gid}", "group", gid
    return s, (ct or "system"), gid


def _run_v2_migrations(conn: sqlite3.Connection) -> None:
    """Idempotent Schema v2 data normalizations gated by ``meta_kv`` flags inside one ``write_tx``."""
    now_i = int(time.time())

    # 1. Canonicalize token_events timestamps (local TZ ISO-T), chat identity, and chat context_used
    if not _has_meta_flag(conn, "mig:token_events_canonical"):
        rows = conn.execute(
            "SELECT id, ts, day_key, hour_key, session_key, chat_type, group_id, source, "
            "input_tokens, cached_read_tokens, total_tokens, context_used "
            "FROM token_events "
            "WHERE hour_key LIKE '% %' "
            "   OR day_key = '' "
            "   OR ts > 1e11 "
            "   OR session_key LIKE 'g:%' "
            "   OR session_key LIKE 'group:%' "
            "   OR session_key LIKE 'qq:group:%' "
            "   OR session_key LIKE 'dm:%' "
            "   OR session_key LIKE 'u:%' "
            "   OR session_key LIKE 'user:%' "
            "   OR session_key LIKE 'private:%' "
            "   OR session_key LIKE 'system:rollover_summary:%' "
            "   OR (source IN ('chat', 'history_followup') AND context_used = 0 AND (input_tokens + cached_read_tokens) > 0)"
        ).fetchall()
        updates = []
        for r in rows:
            raw_ts = r["ts"]
            try:
                ts_val = float(raw_ts or 0.0)
            except (TypeError, ValueError):
                ts_val = 0.0
            raw_day = str(r["day_key"] or "")
            raw_hour = str(r["hour_key"] or "")
            new_ts = raw_ts
            new_day = raw_day
            new_hour = raw_hour.replace(" ", "T", 1)
            is_ms = math.isfinite(ts_val) and ts_val > 1e11
            need_ts_norm = (" " in raw_hour) or (not raw_day) or is_ms
            if need_ts_norm and ts_val > 0.0 and math.isfinite(ts_val):
                ts_sec = ts_val / 1000.0 if is_ms else ts_val
                try:
                    dt = datetime.datetime.fromtimestamp(ts_sec).astimezone()
                except (OverflowError, OSError, ValueError):
                    pass
                else:
                    if is_ms:
                        new_ts = ts_sec
                    new_day = dt.strftime("%Y-%m-%d")
                    new_hour = dt.strftime("%Y-%m-%dT%H:00")

            new_sess, new_type, new_gid = _normalize_token_identity_v2(
                str(r["session_key"] or ""),
                str(r["chat_type"] or ""),
                str(r["group_id"] or ""),
            )
            new_ctx = int(r["context_used"] or 0)
            src = str(r["source"] or "")
            if new_ctx <= 0 and src in ("chat", "history_followup"):
                in_plus_cr = int(r["input_tokens"] or 0) + int(r["cached_read_tokens"] or 0)
                if in_plus_cr > 0:
                    new_ctx = in_plus_cr
            updates.append((new_ts, new_day, new_hour, new_sess, new_type, new_gid, new_ctx, int(r["id"])))
        if updates:
            conn.executemany(
                "UPDATE token_events "
                "SET ts = ?, day_key = ?, hour_key = ?, session_key = ?, chat_type = ?, group_id = ?, context_used = ? "
                "WHERE id = ?",
                updates,
            )
        _set_meta_flag(conn, "mig:token_events_canonical", str(len(updates)), now_i)

    # 2. Normalize non-JSON image_urls on messages into JSON array strings
    if not _has_meta_flag(conn, "mig:messages_image_urls_json"):
        rows = conn.execute(
            "SELECT id, image_urls FROM messages WHERE image_urls != '' AND substr(image_urls, 1, 1) != '['"
        ).fetchall()
        img_updates = []
        for r in rows:
            raw = str(r["image_urls"] or "").strip()
            urls = [u.strip() for u in _MIG_IMG_SPLIT_RE.split(raw) if u.strip()]
            norm = json.dumps(urls, ensure_ascii=False) if urls else ""
            img_updates.append((norm, int(r["id"])))
        if img_updates:
            conn.executemany("UPDATE messages SET image_urls = ? WHERE id = ?", img_updates)
        _set_meta_flag(conn, "mig:messages_image_urls_json", str(len(img_updates)), now_i)

    # 3. Clean up polluted outbound NO_REPLY rows (trg_messages_ad keeps messages_fts in sync)
    if not _has_meta_flag(conn, "mig:cleanup_bot_no_reply"):
        cur = conn.execute(
            "DELETE FROM messages "
            "WHERE is_bot = 1 AND source IN ('bot_out', 'outbound') "
            "  AND (upper(trim(text)) = 'NO_REPLY' OR text LIKE '[回复消息#%] NO_REPLY')"
        )
        _set_meta_flag(conn, "mig:cleanup_bot_no_reply", str(max(0, int(cur.rowcount or 0))), now_i)

    # 4. Clean up dead alias:% rows with last_active_ts = 0
    if not _has_meta_flag(conn, "mig:cleanup_dead_aliases"):
        cur = conn.execute("DELETE FROM sessions WHERE chat_key LIKE 'alias:%' AND last_active_ts = 0")
        _set_meta_flag(conn, "mig:cleanup_dead_aliases", str(max(0, int(cur.rowcount or 0))), now_i)


def _ensure_worker_jobs_priority(conn: sqlite3.Connection) -> None:
    """Idempotently ensure ``worker_jobs.priority``, ``token_events.batch_size``, and ``idx_worker_jobs_claim`` exist."""
    cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(worker_jobs)").fetchall()}
    if cols and "priority" not in cols:
        conn.execute("ALTER TABLE worker_jobs ADD COLUMN priority INTEGER NOT NULL DEFAULT 5")
    te_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(token_events)").fetchall()}
    if te_cols and "batch_size" not in te_cols:
        conn.execute("ALTER TABLE token_events ADD COLUMN batch_size INTEGER NOT NULL DEFAULT 1")
    idx_row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_worker_jobs_claim'"
    ).fetchone()
    if idx_row is None:
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_worker_jobs_claim "
            "ON worker_jobs(status, priority, run_after, id)"
        )


def init_db(db_path: Optional[str] = None) -> str:
    """Idempotently initialize ``runtime.db`` schema and stamp ``PRAGMA user_version``."""
    resolved = resolve_db_path(db_path)
    fid = _file_identity(resolved)
    if fid is not None:
        with _INIT_LOCK:
            if (resolved, fid) in _INITIALIZED:
                return resolved

    with _sql.write_tx(resolved) as conn:
        uv = _sql.get_user_version(conn)
        if uv < RUNTIME_SCHEMA_VERSION:
            for stmt in _SCHEMA_STATEMENTS:
                conn.execute(stmt)
            need_fts_rebuild = (uv == 0)
            if not need_fts_rebuild:
                try:
                    has_msg = conn.execute("SELECT 1 FROM messages LIMIT 1").fetchone() is not None
                    if has_msg:
                        has_fts = (
                            conn.execute("SELECT 1 FROM messages_fts_docsize LIMIT 1").fetchone()
                            is not None
                        )
                        if not has_fts:
                            need_fts_rebuild = True
                except sqlite3.Error:
                    need_fts_rebuild = True
            if need_fts_rebuild:
                if conn.execute("SELECT 1 FROM messages LIMIT 1").fetchone() is not None:
                    conn.execute("INSERT INTO messages_fts(messages_fts) VALUES('rebuild')")
            if uv < 2:
                _run_v2_migrations(conn)
            _ensure_worker_jobs_priority(conn)
            _sql.set_user_version(conn, RUNTIME_SCHEMA_VERSION)
            conn.execute(
                "INSERT OR REPLACE INTO meta_kv(key, value, updated_at) VALUES ('schema_version', ?, ?)",
                (str(RUNTIME_SCHEMA_VERSION), int(time.time())),
            )
        else:
            _ensure_worker_jobs_priority(conn)
    fid_after = _file_identity(resolved)
    if fid_after is not None:
        try:
            st_after = os.stat(resolved)
            rp_after = os.path.realpath(resolved)
            sig_after = (st_after.st_dev, st_after.st_ino, st_after.st_mtime_ns, st_after.st_size)
        except OSError:
            rp_after = ""
            sig_after = None
        with _INIT_LOCK:
            _INITIALIZED.add((resolved, fid_after))
            if rp_after and sig_after is not None:
                if len(_READ_VERIFIED) > 64:
                    _READ_VERIFIED.clear()
                _READ_VERIFIED[rp_after] = sig_after
    return resolved


def reset_init_cache() -> None:
    with _INIT_LOCK:
        _INITIALIZED.clear()
        _READ_VERIFIED.clear()


@contextlib.contextmanager
def read_conn(db_path: Optional[str] = None) -> Iterator[sqlite3.Connection]:
    resolved = resolve_db_path(db_path)
    if _needs_init(resolved):
        init_db(resolved)
    with _sql.read_conn(resolved) as conn:
        yield conn


@contextlib.contextmanager
def write_tx(db_path: Optional[str] = None) -> Iterator[sqlite3.Connection]:
    resolved = init_db(db_path)
    with _sql.write_tx(resolved) as conn:
        yield conn


def get_meta(key: str, *, db_path: Optional[str] = None) -> str:
    k = str(key or "").strip()
    if not k:
        return ""
    with read_conn(db_path) as conn:
        row = conn.execute("SELECT value FROM meta_kv WHERE key = ?", (k,)).fetchone()
        return str(row[0] or "") if row else ""


def set_meta(key: str, value: str, *, db_path: Optional[str] = None) -> None:
    k = str(key or "").strip()
    if not k:
        return
    with write_tx(db_path) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO meta_kv(key, value, updated_at) VALUES (?, ?, ?)",
            (k, str(value or ""), int(time.time())),
        )
