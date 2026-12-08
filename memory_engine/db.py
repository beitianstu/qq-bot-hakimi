"""SQLite WAL database layer, schema integration, and privacy-isolation primitives for memory_engine.

Standard-library + ``hakimi.infra.*`` ONLY. Safe for concurrent multi-process /
multi-thread access via WAL mode, busy_timeout, BEGIN IMMEDIATE retry loops, and
Read-Probe-CAS cross-process leases (strictly <5ms write-lock budget).
"""

from __future__ import annotations

import contextlib
import datetime
import json
import math
import os
import re
import sqlite3
import sys
import threading
import time
import uuid
from typing import Any

# ---------------------------------------------------------------------------
# Project root & bot_env bootstrap (no hardcoded personal paths)
# ---------------------------------------------------------------------------

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

try:
    import bot_env  # noqa: E402,F401  (loads bot.env before reading os.environ)
except Exception:
    pass

from hakimi.infra import env as _infra_env  # noqa: E402
from hakimi.infra import locks as _infra_locks  # noqa: E402

from . import normalize, schema  # noqa: E402

# Re-export Schema v5 constants & FTS5 helpers from schema.py (100% backward compat)
from .schema import (  # noqa: E402,F401
    FTS_INDEXABLE_STATUSES,
    RAW_DISTILLED_DLQ,
    RAW_DISTILLED_DONE,
    RAW_DISTILLED_PENDING,
    RAW_DISTILLED_WEBUI_CLEARED,
    SCHEMA_STATEMENTS,
    SCHEMA_VERSION,
    SCHEMA_VERSION_INT,
    USER_DELETED_WATERMARK_PREFIX,
    USER_MEMORY_DELETE_GENERATION,
    VALID_DISCLOSURE_POLICIES,
    VALID_PROVENANCES,
    _SCHEMA_STATEMENTS,
    delete_memory_fts,
    rebuild_fts_index,
    sync_memory_fts,
)

# ---------------------------------------------------------------------------
# Time & Date Helpers (UTC+8)
# ---------------------------------------------------------------------------

TZ_CN = normalize.TZ_CN

_ISO_FRAC_RE = re.compile(r"(\.\d+)")
_NUM_STR_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
_DATE_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y/%m/%d %H:%M:%S",
    "%Y/%m/%d %H:%M",
    "%Y-%m-%d",
    "%Y/%m/%d",
)


def now_ts() -> int:
    """Return current Unix epoch timestamp in integer seconds."""
    return int(time.time())


def parse_ts(val, default: int = 0) -> int:
    """Parse int/float epoch, datetime/date, YYYY-MM-DD[ HH:MM[:SS]], or ISO string -> epoch seconds."""
    if val is None or isinstance(val, bool):
        return default

    def _norm_epoch(raw_num) -> int:
        try:
            num = float(raw_num)
        except (TypeError, ValueError, OverflowError):
            return default
        if math.isnan(num) or math.isinf(num):
            return default
        if 100_000_000_000 <= num <= 100_000_000_000_000:
            num /= 1000.0
        if num < 0 or num > 4_102_444_800:  # reject negative & absurd > 2100-01-01 / int64 overflow
            return default
        return int(num)

    if isinstance(val, (int, float)):
        return _norm_epoch(val)

    if isinstance(val, datetime.datetime):
        dt = val if val.tzinfo is not None else val.replace(tzinfo=TZ_CN)
        return _norm_epoch(dt.timestamp())

    if isinstance(val, datetime.date):
        dt = datetime.datetime(val.year, val.month, val.day, tzinfo=TZ_CN)
        return _norm_epoch(dt.timestamp())

    if not isinstance(val, str):
        return default

    s = val.strip()
    if not s:
        return default

    if _NUM_STR_RE.match(s):
        return _norm_epoch(s)

    for fmt in _DATE_FORMATS:
        try:
            dt = datetime.datetime.strptime(s, fmt).replace(tzinfo=TZ_CN)
            return int(dt.timestamp())
        except ValueError:
            continue

    # ISO-8601 fallback (compatible with Python 3.9)
    iso = s
    if iso.endswith(("Z", "z")):
        iso = iso[:-1] + "+00:00"

    # Normalize fractional seconds to 6 digits for Python 3.9 fromisoformat()
    def _norm_frac(match: re.Match) -> str:
        digits = match.group(1)[1:]
        if len(digits) > 6:
            digits = digits[:6]
        else:
            digits = digits.ljust(6, "0")
        return "." + digits

    iso_norm = _ISO_FRAC_RE.sub(_norm_frac, iso, count=1)
    try:
        dt = datetime.datetime.fromisoformat(iso_norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=TZ_CN)
        return int(dt.timestamp())
    except ValueError:
        return default


def now_str(ts=None) -> str:
    """Format epoch timestamp (default: now) as 'YYYY-MM-DD HH:MM' in UTC+8."""
    if ts is None:
        val = now_ts()
    else:
        val = parse_ts(ts, -1)
        if val < 0:
            return ""
    dt = normalize.safe_fromtimestamp(val, TZ_CN)
    return dt.strftime("%Y-%m-%d %H:%M") if dt is not None else ""


def today_str(ts=None) -> str:
    """Format epoch timestamp (default: now) as 'YYYY-MM-DD' in UTC+8."""
    if ts is None:
        val = now_ts()
    else:
        val = parse_ts(ts, -1)
        if val < 0:
            return ""
    dt = normalize.safe_fromtimestamp(val, TZ_CN)
    return dt.strftime("%Y-%m-%d") if dt is not None else ""


def ts_to_date(ts) -> str:
    """Convert positive epoch timestamp (or parseable date) to 'YYYY-MM-DD' in UTC+8, else ''."""
    val = parse_ts(ts, 0)
    if val <= 0:
        return ""
    dt = normalize.safe_fromtimestamp(val, TZ_CN)
    return dt.strftime("%Y-%m-%d") if dt is not None else ""


# ---------------------------------------------------------------------------
# Environment & Config Helpers (hot-reloaded from bot.env + external overrides)
# ---------------------------------------------------------------------------

def get_env_str(key: str, default: str = "") -> str:
    raw = _infra_env.snapshot_env().get(key)
    if raw is None:
        return default
    val = str(raw).strip()
    return val if val else default


def get_env_int(key: str, default: int = 0) -> int:
    raw = _infra_env.snapshot_env().get(key)
    if raw is None or not str(raw).strip():
        return default
    try:
        return int(str(raw).strip())
    except (ValueError, TypeError):
        return default


def get_env_float(key: str, default: float = 0.0) -> float:
    raw = _infra_env.snapshot_env().get(key)
    if raw is None or not str(raw).strip():
        return default
    try:
        return float(str(raw).strip())
    except (ValueError, TypeError):
        return default


def get_env_bool(key: str, default: bool = False) -> bool:
    raw = _infra_env.snapshot_env().get(key)
    if raw is None or not str(raw).strip():
        return default
    val = str(raw).strip().lower()
    if val in ("1", "true", "yes", "on", "y"):
        return True
    if val in ("0", "false", "no", "off", "n"):
        return False
    return default


def is_memory_enabled() -> bool:
    return get_env_bool("USER_MEMORY_ENABLED", True)


def default_db_path() -> str:
    raw = get_env_str("MEMORY_DB_PATH", "")
    if raw:
        return os.path.expanduser(raw)
    return os.path.join(PROJECT_DIR, "data", "memory.db")


def default_extractor_cwd() -> str:
    raw = get_env_str("MEMORY_EXTRACTOR_CWD", "")
    if raw:
        return os.path.expanduser(raw)
    return os.path.join(PROJECT_DIR, "data", "memory_extractor_cwd")


def is_group_memory_enabled() -> bool:
    return get_env_bool("MEMORY_GROUP_MEMORY_ENABLED", True)


# ---------------------------------------------------------------------------
# Identifiers, Chat Keys & Privacy Hard-Isolation Helpers
# ---------------------------------------------------------------------------

sanitize_uid = normalize.sanitize_uid
parse_chat_key = normalize.parse_chat_key


def make_chat_key(is_group: bool, group_id: str = "", user_id: str = "") -> str:
    if is_group:
        return f"g:{sanitize_uid(group_id)}"
    return f"dm:{sanitize_uid(user_id)}"


def chat_scope_for(is_group: bool, group_id: str = "", user_id: str = "") -> str:
    if is_group:
        return f"group:{sanitize_uid(group_id)}"
    return f"dm:{sanitize_uid(user_id)}"


def allowed_scopes_for_chat(
    is_group: bool,
    group_id: str = "",
    user_id: str = "",
    include_group_memory: bool | None = None,
) -> list[str]:
    """Return the exact list of scopes readable in this chat (hard privacy boundary).

    - Group chat: ['user_public', 'group:<gid>'] when gid non-empty & group memory
      is enabled, otherwise ['user_public']. Never includes any 'dm:*' or other 'group:*'.
    - DM chat: ['user_public', 'dm:<uid>'] when uid non-empty, otherwise ['user_public'].
      Never includes other users' 'dm:*' or any 'group:*'.
    """
    if is_group:
        gid = sanitize_uid(group_id)
        grp_ok = (
            is_group_memory_enabled()
            if include_group_memory is None
            else bool(include_group_memory)
        )
        if gid and grp_ok:
            return ["user_public", f"group:{gid}"]
        return ["user_public"]

    uid = sanitize_uid(user_id)
    if uid:
        return ["user_public", f"dm:{uid}"]
    return ["user_public"]


def is_write_scope_allowed(
    chat_is_group: bool,
    chat_group_id: str,
    chat_user_id: str,
    target_scope: str,
) -> bool:
    """Enforce hard write-scope isolation so DM secrets can never leak to public/group.

    - Group window: allows 'user_public', and 'group:<chat_group_id>' when
      chat_group_id is non-empty and group memory is enabled. Rejects all 'dm:*'
      and all other 'group:*'.
    - DM window: allows ONLY 'dm:<chat_user_id>' when chat_user_id is non-empty.
      Rejects 'user_public', all 'group:*', and all other 'dm:*'.
    """
    scope = str(target_scope or "").strip()
    if not scope:
        return False

    if chat_is_group:
        if scope == "user_public":
            return True
        gid = sanitize_uid(chat_group_id)
        if gid and is_group_memory_enabled() and scope == f"group:{gid}":
            return True
        return False

    uid = sanitize_uid(chat_user_id)
    if uid and scope == f"dm:{uid}":
        return True
    return False


def new_memory_id() -> str:
    return "mem_" + uuid.uuid4().hex[:16]


def new_window_id() -> str:
    return "win_" + uuid.uuid4().hex[:16]


def new_event_uid() -> str:
    return "evt_" + uuid.uuid4().hex[:16]


# ---------------------------------------------------------------------------
# JSON Helpers
# ---------------------------------------------------------------------------

def json_loads_safe(raw, default):
    """Safely decode a JSON string into a Python object, falling back to `default`."""
    if raw is None:
        return default
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            return default
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return default
        try:
            parsed = json.loads(s)
        except (ValueError, TypeError):
            return default
    elif isinstance(raw, (dict, list)):
        parsed = raw
    else:
        return default

    if parsed is None:
        return default
    if isinstance(default, list) and not isinstance(parsed, list):
        return default
    if isinstance(default, dict) and not isinstance(parsed, dict):
        return default
    return parsed


def json_dumps_compact(obj) -> str:
    """Serialize object to compact UTF-8 JSON without ASCII escaping."""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


# ---------------------------------------------------------------------------
# Thread-Local Connection Pool & Lifecycle
# ---------------------------------------------------------------------------

_THREAD_LOCAL = threading.local()
_INIT_LOCK = threading.Lock()
_INIT_PATHS: set[tuple[str, tuple[int, int] | None]] = set()


def _resolve_db_path(db_path: str | None = None) -> str:
    if db_path is not None and not isinstance(db_path, (str, os.PathLike)):
        raise TypeError(f"db_path must be str or PathLike, got {type(db_path).__name__}")
    raw = os.fspath(db_path).strip() if db_path is not None else ""
    if not raw:
        raw = default_db_path()
    if raw == ":memory:" or raw.startswith("file:"):
        return raw
    return os.path.abspath(os.path.expanduser(raw))


resolve_db_path = _resolve_db_path


def _is_file_db(resolved: str) -> bool:
    return bool(resolved) and resolved != ":memory:" and not resolved.startswith("file:")


def _file_identity(path: str) -> tuple[int, int] | None:
    if not _is_file_db(path):
        return None
    try:
        st = os.stat(path)
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def _is_locked_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _thread_conns() -> dict[str, tuple[sqlite3.Connection, tuple[int, int] | None]]:
    conns = getattr(_THREAD_LOCAL, "conns", None)
    if conns is None:
        conns = {}
        _THREAD_LOCAL.conns = conns
    return conns


_VALID_WAL_CHECKPOINT_MODES = frozenset({"PASSIVE", "FULL", "RESTART", "TRUNCATE"})


def _apply_pragmas(conn: sqlite3.Connection, retries: int = 5) -> None:
    """Apply standard WAL and performance pragmas to a freshly opened connection."""
    conn.execute("PRAGMA busy_timeout=5000;")
    attempts = max(1, int(retries))
    for attempt in range(attempts):
        try:
            row = conn.execute("PRAGMA journal_mode;").fetchone()
            cur_mode = str(row[0] or "").strip().lower() if row else ""
            if cur_mode != "wal":
                conn.execute("PRAGMA journal_mode=WAL;")
            break
        except sqlite3.OperationalError as exc:
            if _is_locked_error(exc) and attempt + 1 < attempts:
                time.sleep(min(1.0, 0.05 * (2 ** attempt)))
                continue
            raise
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA wal_autocheckpoint=200;")
    conn.execute("PRAGMA journal_size_limit=2097152;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    conn.execute("PRAGMA secure_delete=ON;")


def checkpoint_wal(db_path: str | None = None, mode: str = "TRUNCATE") -> dict:
    """Run ``PRAGMA wal_checkpoint(mode)`` to keep WAL size bounded.

    Validates ``mode`` in ``("PASSIVE", "FULL", "RESTART", "TRUNCATE")`` and falls
    back to ``"PASSIVE"`` if ``"TRUNCATE"`` raises ``sqlite3.OperationalError``.
    """
    eff_mode = str(mode or "TRUNCATE").strip().upper()
    if eff_mode not in _VALID_WAL_CHECKPOINT_MODES:
        raise ValueError(f"Unsupported WAL checkpoint mode: {mode!r}")

    conn = get_connection(db_path)
    used_mode = eff_mode
    row = None
    try:
        row = conn.execute(f"PRAGMA wal_checkpoint({used_mode});").fetchone()
    except sqlite3.OperationalError:
        if used_mode == "TRUNCATE":
            used_mode = "PASSIVE"
            try:
                row = conn.execute("PRAGMA wal_checkpoint(PASSIVE);").fetchone()
            except sqlite3.Error:
                return {
                    "ok": False,
                    "mode": used_mode,
                    "busy": 1,
                    "log": -1,
                    "checkpointed": -1,
                    "log_frames": -1,
                    "checkpointed_frames": -1,
                }
        else:
            return {
                "ok": False,
                "mode": used_mode,
                "busy": 1,
                "log": -1,
                "checkpointed": -1,
                "log_frames": -1,
                "checkpointed_frames": -1,
            }
    except sqlite3.Error:
        return {
            "ok": False,
            "mode": used_mode,
            "busy": 1,
            "log": -1,
            "checkpointed": -1,
            "log_frames": -1,
            "checkpointed_frames": -1,
        }

    if row is None or len(row) < 3:
        return {
            "ok": False,
            "mode": used_mode,
            "busy": 1,
            "log": -1,
            "checkpointed": -1,
            "log_frames": -1,
            "checkpointed_frames": -1,
        }
    busy = int(row[0])
    log_frames = int(row[1])
    checkpointed = int(row[2])
    return {
        "ok": busy == 0,
        "mode": used_mode,
        "busy": busy,
        "log": log_frames,
        "checkpointed": checkpointed,
        "log_frames": log_frames,
        "checkpointed_frames": checkpointed,
    }


def _schema_exists(conn: sqlite3.Connection) -> bool:
    return schema.schema_exists(conn)


def _ensure_schema(conn: sqlite3.Connection, retries: int = 5) -> None:
    """Delegate Schema v5 creation & atomic v4 -> v5 migration to ``schema.ensure_schema``."""
    schema.ensure_schema(conn, retries=retries)


def _open_configured_connection(resolved: str) -> tuple[sqlite3.Connection, tuple[int, int] | None]:
    if _is_file_db(resolved):
        parent = os.path.dirname(resolved)
        if parent:
            os.makedirs(parent, exist_ok=True)
    uri = resolved.startswith("file:")
    conn = sqlite3.connect(
        resolved,
        timeout=5.0,
        isolation_level=None,
        uri=uri,
    )
    try:
        conn.row_factory = sqlite3.Row
        _apply_pragmas(conn)
        file_id = _file_identity(resolved)
        need_init = True
        if _is_file_db(resolved) and file_id is not None:
            with _INIT_LOCK:
                in_cache = (resolved, file_id) in _INIT_PATHS
            # Strict Fast-Path (MEM-H4): skip _ensure_schema() ONLY when user_version >= 5
            # AND schema_version=='5', mig:v5_complete=='1', mig:fts_rowid_aligned=='1',
            # mig:backfill_raw_event_uid=='1' are ALL satisfied.
            if schema.is_schema_ready_fast_path(conn):
                need_init = False
                if not in_cache:
                    with _INIT_LOCK:
                        _INIT_PATHS.add((resolved, file_id))
            elif in_cache:
                with _INIT_LOCK:
                    _INIT_PATHS.discard((resolved, file_id))
        if need_init:
            _ensure_schema(conn)
            file_id = _file_identity(resolved)
            if _is_file_db(resolved) and file_id is not None:
                with _INIT_LOCK:
                    _INIT_PATHS.add((resolved, file_id))
        return conn, file_id
    except BaseException:
        try:
            conn.close()
        except sqlite3.Error:
            pass
        raise


def get_connection(db_path: str | None = None) -> sqlite3.Connection:
    """Return a configured thread-local SQLite connection with Schema v5 guaranteed ready."""
    resolved = _resolve_db_path(db_path)
    conns = _thread_conns()
    cached = conns.get(resolved)

    if cached is not None:
        conn, cached_fid = cached
        alive = True
        try:
            _ = conn.in_transaction
        except sqlite3.Error:
            alive = False

        if alive and _is_file_db(resolved):
            cur_fid = _file_identity(resolved)
            if cur_fid is None or cur_fid != cached_fid:
                alive = False

        if alive:
            return conn

        # Drop stale/deleted/closed connection
        conns.pop(resolved, None)
        with _INIT_LOCK:
            _INIT_PATHS.discard((resolved, cached_fid))
        try:
            conn.close()
        except sqlite3.Error:
            pass

    conn, file_id = _open_configured_connection(resolved)
    conns[resolved] = (conn, file_id)
    return conn


def init_db(db_path: str | None = None) -> str:
    """Create parent directory, initialize Schema v5 idempotently, and return resolved db_path."""
    resolved = _resolve_db_path(db_path)
    if _is_file_db(resolved):
        parent = os.path.dirname(resolved)
        if parent:
            os.makedirs(parent, exist_ok=True)
    conn = get_connection(resolved)
    _ensure_schema(conn)
    if _is_file_db(resolved):
        fid = _file_identity(resolved)
        with _INIT_LOCK:
            _INIT_PATHS.add((resolved, fid))
    return resolved


def close_connections(db_path: str | None = None) -> None:
    """Close and remove thread-local cached SQLite connection(s) cleanly (MEM-M7)."""
    conns = getattr(_THREAD_LOCAL, "conns", None)
    if not conns:
        if db_path is not None:
            resolved = _resolve_db_path(db_path)
            with _INIT_LOCK:
                for item in [x for x in _INIT_PATHS if x[0] == resolved]:
                    _INIT_PATHS.discard(item)
        else:
            with _INIT_LOCK:
                _INIT_PATHS.clear()
        return

    if db_path is not None:
        resolved = _resolve_db_path(db_path)
        entry = conns.pop(resolved, None)
        if entry is not None:
            conn, _ = entry
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            try:
                conn.close()
            except sqlite3.Error:
                pass
        with _INIT_LOCK:
            for item in [x for x in _INIT_PATHS if x[0] == resolved]:
                _INIT_PATHS.discard(item)
        return

    keys = list(conns.keys())
    for key in keys:
        entry = conns.pop(key, None)
        if entry is not None:
            conn, _ = entry
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            try:
                conn.close()
            except sqlite3.Error:
                pass
    conns.clear()
    with _INIT_LOCK:
        _INIT_PATHS.clear()


@contextlib.contextmanager
def read_conn(db_path: str | None = None):
    """Yield a configured SQLite connection for read queries."""
    conn = get_connection(db_path)
    yield conn


@contextlib.contextmanager
def write_tx(db_path: str | None = None, retries: int = 5):
    """Run a write transaction with BEGIN IMMEDIATE and exponential backoff on lock contention.

    Supports nested write_tx() calls on the same thread via SQLite SAVEPOINTs.
    """
    conn = get_connection(db_path)
    attempts = max(1, int(retries))

    if conn.in_transaction:
        sp_name = f"sp_{uuid.uuid4().hex[:12]}"
        conn.execute(f"SAVEPOINT {sp_name}")
        try:
            yield conn
        except BaseException:
            try:
                conn.execute(f"ROLLBACK TO SAVEPOINT {sp_name}")
                conn.execute(f"RELEASE SAVEPOINT {sp_name}")
            except sqlite3.Error:
                pass
            raise
        else:
            conn.execute(f"RELEASE SAVEPOINT {sp_name}")
        return

    for attempt in range(attempts):
        try:
            conn.execute("BEGIN IMMEDIATE")
            break
        except sqlite3.OperationalError as exc:
            if _is_locked_error(exc) and attempt + 1 < attempts:
                time.sleep(min(2.0, 0.05 * (2 ** attempt)))
                continue
            raise

    try:
        yield conn
    except BaseException:
        if conn.in_transaction:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        raise
    else:
        if conn.in_transaction:
            for commit_attempt in range(attempts):
                try:
                    conn.execute("COMMIT")
                    break
                except sqlite3.OperationalError as exc:
                    if _is_locked_error(exc) and commit_attempt + 1 < attempts:
                        time.sleep(min(2.0, 0.05 * (2 ** commit_attempt)))
                        continue
                    if conn.in_transaction:
                        try:
                            conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                    raise


# ---------------------------------------------------------------------------
# History, Profile Column & Audit / Meta KV Helpers
# ---------------------------------------------------------------------------

def append_history(history_json: Any, entry: dict[str, Any], max_entries: int = 20) -> str:
    """Append an audit entry to a JSON-encoded history list, capped at ``max_entries``."""
    hist = json_loads_safe(history_json, [])
    if not isinstance(hist, list):
        hist = []
    hist.append(entry)
    if max_entries > 0 and len(hist) > max_entries:
        hist = hist[-max_entries:]
    return json_dumps_compact(hist)


def profiles_has_profile_updated_at(conn: sqlite3.Connection) -> bool:
    """Return True if the ``profiles`` table contains the ``profile_updated_at`` column."""
    try:
        cols = conn.execute("PRAGMA table_info(profiles)").fetchall()
        return any(str(c[1]) == "profile_updated_at" for c in cols)
    except sqlite3.Error:
        return False


def record_user_deleted_watermark(
    conn: sqlite3.Connection,
    user_id: str,
    ts: int | None = None,
) -> None:
    """Persist monotonic deletion watermark for ``user_id`` in ``meta_kv`` (survives audit pruning & restarts)."""
    uid = sanitize_uid(user_id)
    if not uid:
        return
    del_ts = now_ts() if ts is None else parse_ts(ts, now_ts())
    key = f"{USER_DELETED_WATERMARK_PREFIX}{uid}"
    prev = parse_ts(get_meta(conn, key, "0"), 0)
    eff_ts = max(prev, int(del_ts))
    set_meta(conn, key, str(eff_ts), updated_at=eff_ts)


def get_user_deleted_watermarks(conn: sqlite3.Connection) -> dict[str, int]:
    """Return ``{uid: deleted_ts}`` merged from persistent ``meta_kv`` and ``audit_logs``."""
    watermarks: dict[str, int] = {}
    pfx = USER_DELETED_WATERMARK_PREFIX
    like_pat = f"{normalize.escape_like(pfx)}%"
    for row in conn.execute(
        "SELECT key, value FROM meta_kv WHERE key LIKE ? ESCAPE '\\'",
        (like_pat,),
    ).fetchall():
        uid = sanitize_uid(str(row[0] or "")[len(pfx) :])
        ts_val = parse_ts(row[1], 0)
        if uid and ts_val > 0:
            watermarks[uid] = max(watermarks.get(uid, 0), ts_val)
    for row in conn.execute(
        "SELECT target_id, MAX(created_at) FROM audit_logs "
        "WHERE action = 'delete_user_memory' AND target_id != '' "
        "GROUP BY target_id"
    ).fetchall():
        uid = sanitize_uid(row[0])
        ts_val = parse_ts(row[1], 0)
        if uid and ts_val > 0:
            watermarks[uid] = max(watermarks.get(uid, 0), ts_val)
    return watermarks


def log_audit(
    conn: sqlite3.Connection,
    run_type: str,
    chat_key: str,
    action: str,
    target_id: str = "",
    detail=None,
    created_at: int | None = None,
) -> int:
    """Append an audit log record and return its inserted row id."""
    ts = now_ts() if created_at is None else parse_ts(created_at, now_ts())
    if detail is None:
        detail_json = "{}"
    elif isinstance(detail, str):
        stripped = detail.strip()
        if not stripped:
            detail_json = "{}"
        else:
            try:
                json.loads(stripped)
                detail_json = stripped
            except (ValueError, TypeError):
                detail_json = json_dumps_compact({"detail": stripped})
    else:
        detail_json = json_dumps_compact(detail)

    action_str = str(action or "")
    target_str = str(target_id or "")
    cur = conn.execute(
        "INSERT INTO audit_logs(run_type, chat_key, action, target_id, detail_json, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (
            str(run_type or ""),
            str(chat_key or ""),
            action_str,
            target_str,
            detail_json,
            int(ts),
        ),
    )
    if action_str.strip() == "delete_user_memory" and target_str.strip():
        record_user_deleted_watermark(conn, target_str, int(ts))
    return int(cur.lastrowid or 0)


def get_meta(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM meta_kv WHERE key = ?", (str(key),)).fetchone()
    if row is None or row[0] is None:
        return default
    return str(row[0])


def set_meta(
    conn: sqlite3.Connection,
    key: str,
    value: str,
    updated_at: int | None = None,
) -> None:
    ts = now_ts() if updated_at is None else parse_ts(updated_at, now_ts())
    conn.execute(
        "INSERT INTO meta_kv(key, value, updated_at) VALUES (?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        (str(key), str(value), int(ts)),
    )


# ---------------------------------------------------------------------------
# Read-Probe-CAS Cross-Platform Dead-PID Leases (MEM-M7 + P0-5)
# NEVER calls is_pid_alive() inside write_tx!
# ---------------------------------------------------------------------------

def _parse_lease_pid(raw_pid: Any) -> int:
    if raw_pid is None or isinstance(raw_pid, bool):
        return 0
    try:
        pid_i = int(raw_pid)
        return pid_i if pid_i > 0 else 0
    except (TypeError, ValueError):
        return 0


def acquire_lease(
    lease_key: str,
    owner: str = "",
    ttl_secs: int = 120,
    db_path: str | None = None,
    now_ts: int | None = None,
) -> tuple[bool, str]:
    """Atomically acquire a cross-process lease stored as ``lease:{lease_key}`` in ``meta_kv``.

    Uses strict **Read-Probe-CAS** to honor the WAL ``<5ms`` write-lock budget:
      1. Read existing lease in ``read_conn`` (outside ``write_tx``).
      2. If unexpired, probe owner PID via ``hakimi.infra.locks.is_pid_alive()``
         strictly **outside** ``write_tx`` (never spawning ``ps`` under write lock).
      3. Enter ``write_tx`` ONLY for an atomic ``<0.3ms`` CAS (``INSERT OR IGNORE``
         when missing, or ``UPDATE ... WHERE key = ? AND value = ?`` when expired or
         owned by a dead PID).

    Returns ``(True, owner_token)`` on acquisition or ``(False, existing_owner)`` if held.
    """
    clean_key = str(lease_key or "").strip()
    if not clean_key:
        return False, ""
    meta_key = f"lease:{clean_key}"
    cur_epoch = int(time.time())
    now = cur_epoch if now_ts is None else int(parse_ts(now_ts, cur_epoch))
    ttl = max(5, int(ttl_secs))
    my_pid = os.getpid()
    token = str(owner or "").strip() or f"pid{my_pid}_{uuid.uuid4().hex[:12]}"

    new_payload = json_dumps_compact(
        {
            "owner": token,
            "pid": my_pid,
            "acquired_at": now,
            "expires_at": now + ttl,
        }
    )

    last_owner = ""
    for _attempt in range(3):
        # 1. Read outside write_tx
        with read_conn(db_path) as rconn:
            row = rconn.execute(
                "SELECT value FROM meta_kv WHERE key = ?",
                (meta_key,),
            ).fetchone()
            observed_raw: str | None = None if row is None else ("" if row[0] is None else str(row[0]))

        # 2. Probe expiration & PID liveness strictly OUTSIDE write_tx
        if observed_raw is not None:
            existing = json_loads_safe(observed_raw, {})
            existing_exp = parse_ts(existing.get("expires_at"), 0)
            existing_owner = str(existing.get("owner") or "")
            last_owner = existing_owner
            if existing_exp > now:
                existing_pid = _parse_lease_pid(existing.get("pid"))
                if existing_pid <= 0 or existing_pid == my_pid:
                    return False, existing_owner
                if _infra_locks.is_pid_alive(existing_pid):
                    return False, existing_owner
                # Owner PID is confirmed dead -> proceed to CAS steal

        # 3. Atomic CAS write (<0.3ms write lock, zero external syscalls/subprocesses)
        with write_tx(db_path) as wconn:
            if observed_raw is None:
                cur = wconn.execute(
                    "INSERT OR IGNORE INTO meta_kv(key, value, updated_at) VALUES (?, ?, ?)",
                    (meta_key, new_payload, now),
                )
            else:
                cur = wconn.execute(
                    "UPDATE meta_kv SET value = ?, updated_at = ? WHERE key = ? AND value = ?",
                    (new_payload, now, meta_key, observed_raw),
                )
            if int(cur.rowcount or 0) == 1:
                return True, token

    # Concurrent race lost after 3 CAS rounds: read current holder
    with read_conn(db_path) as rconn:
        row = rconn.execute("SELECT value FROM meta_kv WHERE key = ?", (meta_key,)).fetchone()
        if row is not None and row[0]:
            last_owner = str(json_loads_safe(row[0], {}).get("owner") or last_owner)
    return False, last_owner


def release_lease(
    lease_key: str,
    owner_token: str = "",
    db_path: str | None = None,
) -> bool:
    """Release ``lease:{lease_key}`` in ``meta_kv`` if ``owner_token`` is empty or matches owner."""
    clean_key = str(lease_key or "").strip()
    if not clean_key:
        return False
    meta_key = f"lease:{clean_key}"
    tok = str(owner_token or "").strip()

    with write_tx(db_path) as conn:
        row = conn.execute(
            "SELECT value FROM meta_kv WHERE key = ?",
            (meta_key,),
        ).fetchone()
        if row is None:
            return False
        if tok:
            stored = json_loads_safe(row[0], {})
            stored_owner = str(stored.get("owner") or "")
            if stored_owner != tok:
                return False
        conn.execute("DELETE FROM meta_kv WHERE key = ?", (meta_key,))
        return True


def renew_lease(
    lease_key: str,
    owner_token: str,
    ttl_secs: int = 120,
    db_path: str | None = None,
    now_ts: int | None = None,
) -> bool:
    """Extend ``expires_at`` of ``lease:{lease_key}`` if currently owned by ``owner_token``."""
    clean_key = str(lease_key or "").strip()
    tok = str(owner_token or "").strip()
    if not clean_key or not tok:
        return False
    meta_key = f"lease:{clean_key}"
    cur_epoch = int(time.time())
    now = cur_epoch if now_ts is None else int(parse_ts(now_ts, cur_epoch))
    ttl = max(5, int(ttl_secs))

    with write_tx(db_path) as conn:
        row = conn.execute(
            "SELECT value FROM meta_kv WHERE key = ?",
            (meta_key,),
        ).fetchone()
        if row is None or not row[0]:
            return False
        stored = json_loads_safe(row[0], {})
        stored_owner = str(stored.get("owner") or "")
        if stored_owner != tok:
            return False
        stored["expires_at"] = now + ttl
        stored["pid"] = os.getpid()
        set_meta(conn, meta_key, json_dumps_compact(stored), updated_at=now)
        return True


def _is_bot_uid(uid: str) -> bool:
    clean = sanitize_uid(uid)
    if not clean:
        return True
    if clean.lower() == "bot":
        return True
    bot_qq = sanitize_uid(get_env_str("BOT_QQ_ID", ""))
    return bool(bot_qq and clean == bot_qq)


def upsert_profile_touch(
    conn: sqlite3.Connection,
    profile_key: str,
    scope: str,
    entity_id: str,
    nickname: str = "",
    group_id: str = "",
    ts: int | None = None,
    inc_msg: int = 1,
) -> None:
    """Atomically create or update a profile's nicknames, seen groups, and activity stats.

    - ``nicknames_json``: capped at 8 most recent (newest at the end).
    - ``seen_groups_json``: capped at 30 most recent (newest at the end).
    - NEVER bumps ``profile_updated_at`` (stays 0 on INSERT, untouched on UPDATE) so
      L0 recall can distinguish semantic profile updates from message activity touches.
    - Never writes bot UIDs into ``group_members``.
    """
    pkey = str(profile_key or "").strip()
    if not pkey:
        return
    now = now_ts() if ts is None else (parse_ts(ts, now_ts()) or now_ts())
    nick = str(nickname or "").strip()
    gid = sanitize_uid(group_id)
    inc = int(inc_msg or 0)
    clean_eid = sanitize_uid(entity_id)

    row = conn.execute(
        "SELECT nicknames_json, seen_groups_json, msg_count, first_seen_ts, last_seen_ts "
        "FROM profiles WHERE profile_key = ?",
        (pkey,),
    ).fetchone()

    if row is None:
        nicknames = [nick] if nick else []
        seen_groups = [gid] if gid else []
        conn.execute(
            "INSERT INTO profiles("
            "profile_key, scope, entity_id, nicknames_json, seen_groups_json, "
            "relationship, summary, msg_count, first_seen_ts, last_seen_ts, updated_at, profile_updated_at"
            ") VALUES (?, ?, ?, ?, ?, '', '', ?, ?, ?, ?, 0)",
            (
                pkey,
                str(scope or ""),
                str(entity_id or ""),
                json_dumps_compact(nicknames),
                json_dumps_compact(seen_groups),
                max(0, inc),
                now,
                now,
                now,
            ),
        )
        if gid and str(scope or "") == "user_public" and clean_eid and not _is_bot_uid(clean_eid):
            conn.execute(
                "INSERT INTO group_members(group_id, user_id, last_seen_ts) VALUES (?, ?, ?) "
                "ON CONFLICT(group_id, user_id) DO UPDATE SET last_seen_ts = MAX(last_seen_ts, excluded.last_seen_ts)",
                (gid, clean_eid, now),
            )
        return

    nicknames = [
        str(x).strip()
        for x in json_loads_safe(row[0], [])
        if str(x).strip()
    ]
    if nick:
        if nick in nicknames:
            nicknames.remove(nick)
        nicknames.append(nick)
    nicknames = nicknames[-8:]

    seen_groups = [
        sanitize_uid(x)
        for x in json_loads_safe(row[1], [])
        if sanitize_uid(x)
    ]
    if gid:
        if gid in seen_groups:
            seen_groups.remove(gid)
        seen_groups.append(gid)
    seen_groups = seen_groups[-30:]

    msg_count = max(0, int(row[2] or 0) + inc)
    existing_first = int(row[3] or 0)
    first_seen = now if existing_first <= 0 else min(existing_first, now)
    last_seen = max(int(row[4] or 0), now)

    conn.execute(
        "UPDATE profiles SET "
        "nicknames_json = ?, seen_groups_json = ?, msg_count = ?, "
        "first_seen_ts = ?, last_seen_ts = ?, updated_at = ? "
        "WHERE profile_key = ?",
        (
            json_dumps_compact(nicknames),
            json_dumps_compact(seen_groups),
            msg_count,
            first_seen,
            last_seen,
            now,
            pkey,
        ),
    )
    if gid and str(scope or "") == "user_public" and clean_eid and not _is_bot_uid(clean_eid):
        conn.execute(
            "INSERT INTO group_members(group_id, user_id, last_seen_ts) VALUES (?, ?, ?) "
            "ON CONFLICT(group_id, user_id) DO UPDATE SET last_seen_ts = MAX(last_seen_ts, excluded.last_seen_ts)",
            (gid, clean_eid, last_seen),
        )


def stage_wiki_candidate(*args, **kwargs) -> dict[str, Any]:
    """Forwarder to ``memory_engine.wiki.stage_wiki_candidate``."""
    from . import wiki as _wiki
    return _wiki.stage_wiki_candidate(*args, **kwargs)


def validate_wiki_candidate(*args, **kwargs) -> dict[str, Any]:
    """Forwarder to ``memory_engine.wiki.validate_wiki_candidate``."""
    from . import wiki as _wiki
    return _wiki.validate_wiki_candidate(*args, **kwargs)


def get_active_wiki_version(conn: sqlite3.Connection) -> int:
    from . import wiki as _wiki
    return _wiki.get_active_wiki_version(conn)


def promote_wiki_candidate(*args, **kwargs) -> dict[str, Any]:
    """Forwarder to ``memory_engine.wiki.promote_wiki_candidate``."""
    from . import wiki as _wiki
    return _wiki.promote_wiki_candidate(*args, **kwargs)


def rollback_wiki_version(*args, **kwargs) -> dict[str, Any]:
    """Forwarder to ``memory_engine.wiki.rollback_wiki_version``."""
    from . import wiki as _wiki
    return _wiki.rollback_wiki_version(*args, **kwargs)


__all__ = [
    "FTS_INDEXABLE_STATUSES",
    "PROJECT_DIR",
    "RAW_DISTILLED_DLQ",
    "RAW_DISTILLED_DONE",
    "RAW_DISTILLED_PENDING",
    "RAW_DISTILLED_WEBUI_CLEARED",
    "SCHEMA_STATEMENTS",
    "SCHEMA_VERSION",
    "SCHEMA_VERSION_INT",
    "TZ_CN",
    "USER_DELETED_WATERMARK_PREFIX",
    "USER_MEMORY_DELETE_GENERATION",
    "VALID_DISCLOSURE_POLICIES",
    "VALID_PROVENANCES",
    "acquire_lease",
    "allowed_scopes_for_chat",
    "append_history",
    "chat_scope_for",
    "checkpoint_wal",
    "close_connections",
    "default_db_path",
    "default_extractor_cwd",
    "delete_memory_fts",
    "get_active_wiki_version",
    "get_connection",
    "get_env_bool",
    "get_env_float",
    "get_env_int",
    "get_env_str",
    "get_meta",
    "get_user_deleted_watermarks",
    "init_db",
    "is_group_memory_enabled",
    "is_memory_enabled",
    "is_write_scope_allowed",
    "json_dumps_compact",
    "json_loads_safe",
    "log_audit",
    "make_chat_key",
    "new_event_uid",
    "new_memory_id",
    "new_window_id",
    "now_str",
    "now_ts",
    "parse_chat_key",
    "parse_ts",
    "profiles_has_profile_updated_at",
    "promote_wiki_candidate",
    "read_conn",
    "rebuild_fts_index",
    "record_user_deleted_watermark",
    "release_lease",
    "renew_lease",
    "resolve_db_path",
    "rollback_wiki_version",
    "sanitize_uid",
    "set_meta",
    "stage_wiki_candidate",
    "sync_memory_fts",
    "today_str",
    "ts_to_date",
    "upsert_profile_touch",
    "validate_wiki_candidate",
    "write_tx",
]
