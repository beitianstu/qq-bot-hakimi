"""Layer 0 unified SQLite WAL foundation (shared by runtime.db and memory.db).

Enforces:
- WAL journal mode + PRAGMA secure_delete=ON + foreign_keys=ON + busy_timeout=8000
- Cross-platform file:...?mode=ro URIs via Path.resolve().as_uri()
- PRAGMA user_version fast-path skipping DDL on read connections
- Jittered SQLITE_BUSY write retries & atomic .backup() snapshots

Python 3.9+ stdlib only. Zero business dependencies.
"""
from __future__ import annotations

import contextlib
import os
import pathlib
import random
import sqlite3
import tempfile
import time
from typing import Callable, Iterator, TypeVar

T = TypeVar("T")

DEFAULT_BUSY_TIMEOUT_MS = 8000
DEFAULT_JOURNAL_SIZE_LIMIT = 33554432  # 32 MiB


def sqlite_ro_uri(db_path: str) -> str:
    """Build a cross-platform ``file:...?mode=ro`` SQLite URI."""
    if db_path is not None and not isinstance(db_path, (str, os.PathLike)):
        raise TypeError(f"db_path must be str or PathLike, got {type(db_path).__name__}")
    raw = os.fspath(db_path).strip() if db_path is not None else ""
    if raw.startswith("file:"):
        if "mode=" in raw:
            return raw
        sep = "&" if "?" in raw else "?"
        return f"{raw}{sep}mode=ro"
    resolved = pathlib.Path(os.path.abspath(os.path.expanduser(raw))).resolve()
    return f"{resolved.as_uri()}?mode=ro"


def is_locked_error(exc: BaseException) -> bool:
    """Return True iff ``exc`` is a transient SQLite lock/busy OperationalError."""
    if not isinstance(exc, sqlite3.OperationalError):
        return False
    msg = str(exc).lower()
    return ("locked" in msg) or ("busy" in msg)


def apply_standard_pragmas(
    conn: sqlite3.Connection,
    *,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    wal: bool = True,
    synchronous: str = "NORMAL",
    foreign_keys: bool = True,
    secure_delete: bool = True,
    journal_size_limit: int = DEFAULT_JOURNAL_SIZE_LIMIT,
    readonly: bool = False,
) -> None:
    """Apply consistent WAL / secure_delete / busy_timeout / synchronous PRAGMAs."""
    conn.execute(f"PRAGMA busy_timeout={max(500, int(busy_timeout_ms))}")
    if foreign_keys:
        try:
            conn.execute("PRAGMA foreign_keys=ON")
        except sqlite3.OperationalError:
            pass
    if readonly:
        try:
            conn.execute("PRAGMA query_only=ON")
        except sqlite3.OperationalError:
            pass
        return
    if secure_delete:
        try:
            conn.execute("PRAGMA secure_delete=ON")
        except sqlite3.OperationalError:
            pass
    if wal:
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            pass
    if synchronous:
        sync_val = str(synchronous).strip().upper()
        if sync_val in ("OFF", "NORMAL", "FULL", "EXTRA"):
            try:
                conn.execute(f"PRAGMA synchronous={sync_val}")
            except sqlite3.OperationalError:
                pass
    if journal_size_limit and int(journal_size_limit) > 0:
        try:
            conn.execute(f"PRAGMA journal_size_limit={int(journal_size_limit)}")
        except sqlite3.OperationalError:
            pass


def run_write_retry(
    fn: Callable[[], T],
    *,
    retries: int = 8,
    base_delay: float = 0.04,
    max_delay: float = 1.5,
) -> T:
    """Execute ``fn`` retrying transient SQLite busy/locked errors with jittered backoff."""
    attempts = max(1, int(retries))
    for attempt in range(attempts):
        try:
            return fn()
        except sqlite3.OperationalError as exc:
            if not is_locked_error(exc) or attempt + 1 >= attempts:
                raise
            delay = min(float(max_delay), float(base_delay) * (2 ** attempt))
            delay *= 0.8 + (random.random() * 0.4)
            time.sleep(delay)
    raise RuntimeError("unreachable")


def open_connection(
    db_path: str,
    *,
    readonly: bool = False,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    wal: bool = True,
    secure_delete: bool = True,
    check_same_thread: bool = False,
) -> sqlite3.Connection:
    """Open a configured SQLite connection with row_factory=sqlite3.Row."""
    raw = str(db_path or "").strip()
    is_mem = (raw == ":memory:") or ("mode=memory" in raw)
    if not is_mem and not readonly:
        parent = os.path.dirname(os.path.abspath(os.path.expanduser(raw)))
        if parent:
            os.makedirs(parent, exist_ok=True)
    if readonly and not is_mem:
        conn = sqlite3.connect(
            sqlite_ro_uri(raw),
            uri=True,
            timeout=max(1.0, busy_timeout_ms / 1000.0),
            isolation_level=None,
            check_same_thread=check_same_thread,
        )
    else:
        conn = sqlite3.connect(
            raw,
            uri=raw.startswith("file:"),
            timeout=max(1.0, busy_timeout_ms / 1000.0),
            isolation_level=None,
            check_same_thread=check_same_thread,
        )
    conn.row_factory = sqlite3.Row
    apply_standard_pragmas(
        conn,
        busy_timeout_ms=busy_timeout_ms,
        wal=(wal and not is_mem),
        secure_delete=secure_delete,
        readonly=readonly,
    )
    return conn


@contextlib.contextmanager
def read_conn(
    db_path: str,
    *,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> Iterator[sqlite3.Connection]:
    """Context manager yielding a short-lived read-only connection."""
    conn = open_connection(db_path, readonly=True, busy_timeout_ms=busy_timeout_ms)
    try:
        yield conn
    finally:
        conn.close()


@contextlib.contextmanager
def write_tx(
    db_path: str,
    *,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    retries: int = 8,
    base_delay: float = 0.04,
) -> Iterator[sqlite3.Connection]:
    """Context manager yielding a ``BEGIN IMMEDIATE`` write transaction (<5ms contract)."""
    conn = open_connection(db_path, readonly=False, busy_timeout_ms=busy_timeout_ms)
    try:
        def _begin() -> None:
            conn.execute("BEGIN IMMEDIATE")

        run_write_retry(_begin, retries=retries, base_delay=base_delay)
        try:
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
    finally:
        conn.close()


def get_user_version(conn: sqlite3.Connection) -> int:
    try:
        row = conn.execute("PRAGMA user_version").fetchone()
        return int(row[0]) if row else 0
    except sqlite3.Error:
        return 0


def set_user_version(conn: sqlite3.Connection, version: int) -> None:
    conn.execute(f"PRAGMA user_version = {int(version)}")


def wal_checkpoint_and_optimize(db_path: str, *, mode: str = "PASSIVE") -> dict[str, int]:
    """Run non-blocking WAL checkpoint and PRAGMA optimize safely."""
    safe_mode = str(mode or "PASSIVE").strip().upper()
    if safe_mode not in ("PASSIVE", "FULL", "RESTART", "TRUNCATE"):
        safe_mode = "PASSIVE"
    conn = open_connection(db_path, readonly=False)
    try:
        row = conn.execute(f"PRAGMA wal_checkpoint({safe_mode})").fetchone()
        conn.execute("PRAGMA optimize")
        return {
            "busy": int(row[0]) if row else 0,
            "log": int(row[1]) if row else 0,
            "checkpointed": int(row[2]) if row else 0,
        }
    finally:
        conn.close()


def atomic_backup(src_path: str, dst_path: str) -> str:
    """Create a consistent SQLite hot backup via ``sqlite3.Connection.backup()``."""
    src_abs = os.path.abspath(os.path.expanduser(src_path))
    dst_abs = os.path.abspath(os.path.expanduser(dst_path))
    parent = os.path.dirname(dst_abs)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd, tmp_dst = tempfile.mkstemp(prefix=".bak_", suffix=".db", dir=parent or ".")
    os.close(fd)
    try:
        src_conn = open_connection(src_abs, readonly=True)
        try:
            dst_conn = sqlite3.connect(tmp_dst)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
        finally:
            src_conn.close()
        if os.name != "nt":
            try:
                os.chmod(tmp_dst, 0o600)
            except OSError:
                pass
        os.replace(tmp_dst, dst_abs)
        return dst_abs
    except Exception:
        try:
            os.unlink(tmp_dst)
        except OSError:
            pass
        raise
