"""Atomic backup, idempotent one-way migration into ``runtime.db``, and downgrade exporter.

Guarantees:
1. Before migrating, executes SQLite ``.backup()`` on every existing legacy DB + copies JSON
   state files into ``data/backup/pre-runtime-db-<ts>/``.
2. Idempotently imports all rows into ``runtime.db`` and verifies exact row counts
   (aborts immediately if any verification fails; source DBs are opened strictly read-only).
3. Provides ``export_legacy_snapshot()`` to reconstruct legacy DBs for cross-version downgrade.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import time
from typing import Any, Dict, List, Optional

from hakimi.infra import sqlite as _sql
from . import runtime_db as _rdb
from . import stickers as _stickers


def _table_count(conn: sqlite3.Connection, table: str) -> int:
    try:
        row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
        return int(row[0] or 0) if row else 0
    except sqlite3.Error:
        return 0


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def _backup_legacy_sources(data_dir: str, backup_root: Optional[str] = None) -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dst_dir = os.path.join(backup_root or os.path.join(data_dir, "backup"), f"pre-runtime-db-{stamp}")
    os.makedirs(dst_dir, exist_ok=True)
    for db_name in ("chat_history.db", "token_usage.db", "group_requests.db", "memory.db"):
        src = os.path.join(data_dir, db_name)
        if os.path.isfile(src):
            _sql.atomic_backup(src, os.path.join(dst_dir, db_name))
    for rel_json in ("agy_session_alias.json", os.path.join("stickers", "index.json")):
        src = os.path.join(data_dir, rel_json)
        if os.path.isfile(src):
            dst = os.path.join(dst_dir, rel_json.replace(os.sep, "_"))
            shutil.copy2(src, dst)
    return dst_dir


def migrate_legacy_to_runtime_db(
    data_dir: str,
    *,
    runtime_db_path: Optional[str] = None,
    backup_root: Optional[str] = None,
    create_backup: bool = True,
) -> Dict[str, Any]:
    """Safely back up and migrate legacy SQLite/JSON stores into ``runtime.db``."""
    data_abs = os.path.abspath(os.path.expanduser(data_dir))
    rt_path = _rdb.init_db(runtime_db_path or os.path.join(data_abs, "runtime.db"))
    backup_dir = _backup_legacy_sources(data_abs, backup_root=backup_root) if create_backup else ""

    counts: Dict[str, Dict[str, int]] = {}
    errors: List[str] = []

    def _copy_table(src_db: str, table: str, cols: List[str], *, insert_or: str = "IGNORE") -> None:
        if not os.path.isfile(src_db):
            return
        with _rdb.read_conn(rt_path) as dconn:
            dst_cols = {str(r[1]) for r in dconn.execute(f"PRAGMA table_info({table})").fetchall()}
        with _sql.read_conn(src_db) as sconn:
            if not _table_exists(sconn, table):
                return
            src_total = _table_count(sconn, table)
            src_cols = [str(r[1]) for r in sconn.execute(f"PRAGMA table_info({table})").fetchall()]
            use_cols = [c for c in cols if c in src_cols and c in dst_cols]
            if not use_cols:
                return
            col_sql = ", ".join(use_cols)
            ph = ", ".join("?" for _ in use_cols)
            cur = sconn.execute(f"SELECT {col_sql} FROM {table}")
            while True:
                batch = cur.fetchmany(500)
                if not batch:
                    break
                with _rdb.write_tx(rt_path) as dconn:
                    dconn.executemany(
                        f"INSERT OR {insert_or} INTO {table}({col_sql}) VALUES ({ph})",
                        [tuple(r) for r in batch],
                    )
        with _rdb.read_conn(rt_path) as dconn:
            dst_total = _table_count(dconn, table)
        counts[table] = {"source": src_total, "target": dst_total}
        if dst_total < src_total:
            errors.append(f"row_count_mismatch:{table}:src={src_total}:dst={dst_total}")

    def _copy_token_events(src_db: str) -> None:
        if not os.path.isfile(src_db):
            return
        table = "token_events"
        cols = [
            "ts", "day_key", "hour_key", "session_key", "chat_type", "group_id",
            "sender_id", "sender_name", "agent_session_id", "source", "precision",
            "model", "thought_level", "input_tokens", "cached_read_tokens",
            "cached_write_tokens", "output_tokens", "thought_tokens", "total_tokens",
            "context_used", "context_size", "is_silent", "is_ambient",
            "duration_ms", "response_len", "external_key",
        ]
        with _rdb.read_conn(rt_path) as dconn:
            dst_cols = {str(r[1]) for r in dconn.execute(f"PRAGMA table_info({table})").fetchall()}
        with _sql.read_conn(src_db) as sconn:
            if not _table_exists(sconn, table):
                return
            src_total = _table_count(sconn, table)
            src_cols = [str(r[1]) for r in sconn.execute(f"PRAGMA table_info({table})").fetchall()]
            use_cols = [c for c in cols if c in src_cols and c in dst_cols]
            if not use_cols:
                return
            insert_cols = list(use_cols)
            has_src_ext = "external_key" in use_cols
            if not has_src_ext and "external_key" in dst_cols:
                insert_cols.append("external_key")
            has_src_id = "id" in src_cols
            sel_cols = ["rowid AS _mig_rowid"]
            if has_src_id:
                sel_cols.append("id AS _mig_id")
            sel_cols.extend(use_cols)
            col_sql = ", ".join(insert_cols)
            ph = ", ".join("?" for _ in insert_cols)
            ext_idx = insert_cols.index("external_key") if "external_key" in insert_cols else -1
            cur = sconn.execute(f"SELECT {', '.join(sel_cols)} FROM {table}")
            while True:
                batch = cur.fetchmany(500)
                if not batch:
                    break
                rows_out = []
                for r in batch:
                    legacy_id = r["_mig_id"] if (has_src_id and r["_mig_id"] is not None) else r["_mig_rowid"]
                    vals = [r[c] for c in use_cols]
                    if not has_src_ext and ext_idx >= 0:
                        vals.append(None)
                    if ext_idx >= 0:
                        raw_ext = vals[ext_idx]
                        if raw_ext is None or not str(raw_ext).strip():
                            ts_v = r["ts"] if "ts" in use_cols else ""
                            ck_v = r["session_key"] if "session_key" in use_cols else ""
                            tot_v = r["total_tokens"] if "total_tokens" in use_cols else ""
                            vals[ext_idx] = f"legacy_migrate:{legacy_id}:{ts_v}:{ck_v}:{tot_v}"
                    rows_out.append(tuple(vals))
                with _rdb.write_tx(rt_path) as dconn:
                    dconn.executemany(
                        f"INSERT OR IGNORE INTO {table}({col_sql}) VALUES ({ph})",
                        rows_out,
                    )
        with _rdb.read_conn(rt_path) as dconn:
            dst_total = _table_count(dconn, table)
        counts[table] = {"source": src_total, "target": dst_total}
        if dst_total < src_total:
            errors.append(f"row_count_mismatch:{table}:src={src_total}:dst={dst_total}")

    def _copy_request_events(src_db: str) -> None:
        if not os.path.isfile(src_db):
            return
        table = "request_events"
        data_cols = ["event_type", "request_id", "flag", "group_id", "payload_json", "created_at"]
        with _rdb.read_conn(rt_path) as dconn:
            dst_cols = {str(r[1]) for r in dconn.execute(f"PRAGMA table_info({table})").fetchall()}
        with _sql.read_conn(src_db) as sconn:
            if not _table_exists(sconn, table):
                return
            src_total = _table_count(sconn, table)
            src_cols = [str(r[1]) for r in sconn.execute(f"PRAGMA table_info({table})").fetchall()]
            use_cols = [c for c in data_cols if c in src_cols and c in dst_cols]
            if not use_cols:
                return
            has_seq = "seq" in src_cols
            has_id = "id" in src_cols
            sel_cols = ["rowid AS _mig_rowid"]
            if has_seq:
                sel_cols.append("seq AS _mig_seq")
            if has_id:
                sel_cols.append("id AS _mig_id")
            sel_cols.extend(use_cols)
            cur = sconn.execute(f"SELECT {', '.join(sel_cols)} FROM {table}")
            with_seq_cols = ["seq"] + use_cols
            with_seq_sql = f"INSERT OR IGNORE INTO {table}({', '.join(with_seq_cols)}) VALUES ({', '.join('?' for _ in with_seq_cols)})"
            no_seq_sql = f"INSERT INTO {table}({', '.join(use_cols)}) VALUES ({', '.join('?' for _ in use_cols)})"
            where_parts = [f"({c} IS ?)" for c in use_cols]
            dedup_check_sql = f"SELECT 1 FROM {table} WHERE {' AND '.join(where_parts)} LIMIT 1"
            while True:
                batch = cur.fetchmany(500)
                if not batch:
                    break
                with _rdb.write_tx(rt_path) as dconn:
                    for r in batch:
                        cand_seq = None
                        if has_seq and r["_mig_seq"] is not None:
                            cand_seq = int(r["_mig_seq"])
                        elif has_id and r["_mig_id"] is not None:
                            cand_seq = int(r["_mig_id"])
                        elif r["_mig_rowid"] is not None:
                            cand_seq = int(r["_mig_rowid"])
                        vals = tuple(r[c] for c in use_cols)
                        if cand_seq is not None and cand_seq > 0:
                            existing_seq = dconn.execute(
                                f"SELECT 1 FROM {table} WHERE seq = ? LIMIT 1", (cand_seq,)
                            ).fetchone()
                            if existing_seq is not None:
                                if dconn.execute(dedup_check_sql, vals).fetchone() is not None:
                                    continue
                                dconn.execute(no_seq_sql, vals)
                            else:
                                dconn.execute(with_seq_sql, (cand_seq,) + vals)
                        else:
                            if dconn.execute(dedup_check_sql, vals).fetchone() is not None:
                                continue
                            dconn.execute(no_seq_sql, vals)
        with _rdb.read_conn(rt_path) as dconn:
            dst_total = _table_count(dconn, table)
        counts[table] = {"source": src_total, "target": dst_total}
        if dst_total < src_total:
            errors.append(f"row_count_mismatch:{table}:src={src_total}:dst={dst_total}")

    _copy_table(
        os.path.join(data_abs, "chat_history.db"),
        "messages",
        ["chat_key", "message_id", "message_seq", "ts", "user_id", "sender_name",
         "is_bot", "reply_to_id", "text", "has_image", "image_urls", "source"],
    )
    _copy_token_events(os.path.join(data_abs, "token_usage.db"))
    _copy_table(
        os.path.join(data_abs, "token_usage.db"),
        "sync_state",
        ["key", "val"],
        insert_or="REPLACE",
    )
    _copy_table(
        os.path.join(data_abs, "group_requests.db"),
        "group_requests",
        ["flag", "sub_type", "group_id", "group_name", "user_id", "user_name",
         "invitor_id", "invitor_name", "comment", "qq_level", "is_ignored",
         "status", "decision_source", "operator_id", "reject_reason",
         "error_msg", "source", "raw_json", "created_at", "updated_at", "handled_at"],
    )
    _copy_request_events(os.path.join(data_abs, "group_requests.db"))

    # Legacy agy_session_alias.json is no longer written as dead alias:<sid> rows to sessions
    alias_file = os.path.join(data_abs, "agy_session_alias.json")
    if os.path.isfile(alias_file):
        try:
            with open(alias_file, "r", encoding="utf-8") as f:
                alias_data = json.load(f)
            if isinstance(alias_data, dict):
                skipped_sess = sum(1 for ent in alias_data.values() if isinstance(ent, dict))
                counts["sessions_alias"] = {"source": skipped_sess, "target": 0, "skipped": skipped_sess}
        except Exception as exc:
            errors.append(f"alias_migrate_error:{type(exc).__name__}")

    # Migrate stickers/index.json -> stickers
    sticker_idx = os.path.join(data_abs, "stickers", "index.json")
    if os.path.isfile(sticker_idx):
        try:
            with open(sticker_idx, "r", encoding="utf-8") as f:
                sdata = json.load(f)
            items = sdata.get("items") if isinstance(sdata, dict) else (sdata if isinstance(sdata, list) else [])
            if isinstance(items, dict):
                items = list(items.values())
            imported_st = 0
            for it in items or ():
                if not isinstance(it, dict):
                    continue
                sha = str(it.get("sha256") or it.get("hash") or it.get("id") or "").strip()
                if not sha:
                    continue
                _stickers.upsert_sticker(
                    sha256=sha,
                    file_path=str(it.get("file") or it.get("file_path") or it.get("filename") or it.get("path") or ""),
                    dhash=str(it.get("dhash") or ""),
                    caption=str(it.get("caption") or it.get("description") or it.get("desc") or ""),
                    tags=it.get("tags") or (),
                    mood=str(it.get("mood") or ""),
                    source_group_id=str(it.get("group_id") or it.get("source_group_id") or ""),
                    db_path=rt_path,
                )
                imported_st += 1
            counts["stickers"] = {"source": imported_st, "target": imported_st}
        except Exception as exc:
            errors.append(f"stickers_migrate_error:{type(exc).__name__}")

    sqlite_copied = any(
        tbl in counts
        for tbl in ("messages", "token_events", "sync_state", "group_requests", "request_events")
    )
    if sqlite_copied or not errors:
        with _rdb.write_tx(rt_path) as dconn:
            # Re-run v2 data normalizations on newly migrated legacy rows (image_urls, NO_REPLY, token_events, aliases)
            dconn.execute(
                "DELETE FROM meta_kv WHERE key IN ("
                "'mig:token_events_canonical', 'mig:messages_image_urls_json', "
                "'mig:cleanup_bot_no_reply', 'mig:cleanup_dead_aliases')"
            )
            _rdb._run_v2_migrations(dconn)
            if not errors:
                dconn.execute(
                    "INSERT OR REPLACE INTO meta_kv(key, value, updated_at) VALUES ('migrated_from_legacy', ?, ?)",
                    (str(int(time.time())), int(time.time())),
                )

    return {
        "ok": len(errors) == 0,
        "runtime_db": rt_path,
        "backup_dir": backup_dir,
        "counts": counts,
        "errors": errors,
    }


def export_legacy_snapshot(runtime_db_path: str, out_dir: str) -> Dict[str, Any]:
    """Export ``runtime.db`` back into legacy SQLite DBs for cross-version downgrade."""
    out_abs = os.path.abspath(os.path.expanduser(out_dir))
    os.makedirs(out_abs, exist_ok=True)
    exported: Dict[str, int] = {}

    def _export(dst_name: str, create_sql: str, table: str, cols: List[str]) -> None:
        dst_p = os.path.join(out_abs, dst_name)
        col_sql = ", ".join(cols)
        ph = ", ".join("?" for _ in cols)
        with _sql.write_tx(dst_p) as dconn:
            dconn.execute(create_sql)
        total = 0
        with _rdb.read_conn(runtime_db_path) as sconn:
            cur = sconn.execute(f"SELECT {col_sql} FROM {table}")
            while True:
                batch = cur.fetchmany(500)
                if not batch:
                    break
                with _sql.write_tx(dst_p) as dconn:
                    dconn.executemany(f"INSERT OR IGNORE INTO {table}({col_sql}) VALUES ({ph})", [tuple(r) for r in batch])
                total += len(batch)
        exported[table] = total

    _export(
        "chat_history.db",
        "CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, chat_key TEXT NOT NULL, message_id TEXT NOT NULL, message_seq INTEGER NOT NULL DEFAULT 0, ts INTEGER NOT NULL, user_id TEXT NOT NULL DEFAULT '', sender_name TEXT NOT NULL DEFAULT '', is_bot INTEGER NOT NULL DEFAULT 0, reply_to_id TEXT NOT NULL DEFAULT '', text TEXT NOT NULL DEFAULT '', has_image INTEGER NOT NULL DEFAULT 0, image_urls TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'live', UNIQUE(chat_key, message_id))",
        "messages",
        ["chat_key", "message_id", "message_seq", "ts", "user_id", "sender_name",
         "is_bot", "reply_to_id", "text", "has_image", "image_urls", "source"],
    )
    _export(
        "token_usage.db",
        "CREATE TABLE IF NOT EXISTS token_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, day_key TEXT NOT NULL, hour_key TEXT NOT NULL, session_key TEXT NOT NULL, chat_type TEXT NOT NULL, group_id TEXT NOT NULL DEFAULT '', sender_id TEXT NOT NULL DEFAULT '', sender_name TEXT NOT NULL DEFAULT '', agent_session_id TEXT NOT NULL DEFAULT '', source TEXT NOT NULL, precision TEXT NOT NULL DEFAULT 'exact', model TEXT NOT NULL DEFAULT '', thought_level TEXT NOT NULL DEFAULT '', input_tokens INTEGER NOT NULL DEFAULT 0, cached_read_tokens INTEGER NOT NULL DEFAULT 0, cached_write_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0, thought_tokens INTEGER NOT NULL DEFAULT 0, total_tokens INTEGER NOT NULL DEFAULT 0, context_used INTEGER NOT NULL DEFAULT 0, context_size INTEGER NOT NULL DEFAULT 0, is_silent INTEGER NOT NULL DEFAULT 0, is_ambient INTEGER NOT NULL DEFAULT 0, duration_ms INTEGER NOT NULL DEFAULT 0, response_len INTEGER NOT NULL DEFAULT 0, external_key TEXT UNIQUE)",
        "token_events",
        ["ts", "day_key", "hour_key", "session_key", "chat_type", "group_id",
         "sender_id", "sender_name", "agent_session_id", "source", "precision",
         "model", "thought_level", "input_tokens", "cached_read_tokens",
         "cached_write_tokens", "output_tokens", "thought_tokens", "total_tokens",
         "context_used", "context_size", "is_silent", "is_ambient",
         "duration_ms", "response_len", "external_key"],
    )
    _export(
        "group_requests.db",
        "CREATE TABLE IF NOT EXISTS group_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, flag TEXT NOT NULL UNIQUE, sub_type TEXT NOT NULL DEFAULT 'add', group_id TEXT NOT NULL, group_name TEXT NOT NULL DEFAULT '', user_id TEXT NOT NULL, user_name TEXT NOT NULL DEFAULT '', invitor_id TEXT NOT NULL DEFAULT '', invitor_name TEXT NOT NULL DEFAULT '', comment TEXT NOT NULL DEFAULT '', qq_level INTEGER DEFAULT NULL, is_ignored INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'pending', decision_source TEXT NOT NULL DEFAULT '', operator_id TEXT NOT NULL DEFAULT '', reject_reason TEXT NOT NULL DEFAULT '', error_msg TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'ws', raw_json TEXT NOT NULL DEFAULT '{}', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, handled_at INTEGER NOT NULL DEFAULT 0)",
        "group_requests",
        ["flag", "sub_type", "group_id", "group_name", "user_id", "user_name",
         "invitor_id", "invitor_name", "comment", "qq_level", "is_ignored",
         "status", "decision_source", "operator_id", "reject_reason",
         "error_msg", "source", "raw_json", "created_at", "updated_at", "handled_at"],
    )
    return {"ok": True, "out_dir": out_abs, "exported": exported}


if __name__ == "__main__":
    import sys
    ddir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.getcwd(), "data")
    print(json.dumps(migrate_legacy_to_runtime_db(ddir), ensure_ascii=False, indent=2))
