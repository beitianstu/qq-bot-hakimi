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
import os
import sqlite3
import threading
import time
from typing import Iterator, Optional

from hakimi.infra import env as _env
from hakimi.infra import sqlite as _sql

RUNTIME_SCHEMA_VERSION = 1

_INIT_LOCK = threading.Lock()
_INITIALIZED: set[tuple[str, Optional[tuple[int, int]]]] = set()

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
    raw = str(db_path or "").strip()
    if raw:
        return raw if (raw == ":memory:" or raw.startswith("file:")) else os.path.abspath(os.path.expanduser(raw))
    return default_db_path()


def _file_identity(path: str) -> Optional[tuple[int, int]]:
    if not path or path == ":memory:" or path.startswith("file:"):
        return None
    try:
        st = os.stat(path)
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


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
            _sql.set_user_version(conn, RUNTIME_SCHEMA_VERSION)
            conn.execute(
                "INSERT OR REPLACE INTO meta_kv(key, value, updated_at) VALUES ('schema_version', ?, ?)",
                (str(RUNTIME_SCHEMA_VERSION), int(time.time())),
            )
    fid_after = _file_identity(resolved)
    if fid_after is not None:
        with _INIT_LOCK:
            _INITIALIZED.add((resolved, fid_after))
    return resolved


def reset_init_cache() -> None:
    with _INIT_LOCK:
        _INITIALIZED.clear()


@contextlib.contextmanager
def read_conn(db_path: Optional[str] = None) -> Iterator[sqlite3.Connection]:
    resolved = resolve_db_path(db_path)
    if not os.path.isfile(resolved):
        init_db(resolved)
    with _sql.read_conn(resolved) as conn:
        yield conn


@contextlib.contextmanager
def write_tx(db_path: Optional[str] = None) -> Iterator[sqlite3.Connection]:
    resolved = init_db(db_path)
    with _sql.write_tx(resolved) as conn:
        yield conn
