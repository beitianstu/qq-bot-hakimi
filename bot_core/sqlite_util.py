"""Shared SQLite URI, PRAGMA, and busy-retry utilities (POSIX & Windows safe).

Strictly Python 3.9+ stdlib only.
"""

from __future__ import annotations

import os
import pathlib
import random
import sqlite3
import time
from typing import Callable, TypeVar

T = TypeVar("T")


def sqlite_ro_uri(db_path: str) -> str:
    """Build a cross-platform ``file:...?mode=ro`` SQLite URI.

    Uses ``Path.resolve().as_uri()`` so Windows paths become valid
    ``file:///C:/...`` URIs instead of percent-encoding backslashes as ``%5C``.
    """
    raw = str(db_path or "").strip()
    if raw.startswith("file:"):
        if "mode=" in raw:
            return raw
        sep = "&" if "?" in raw else "?"
        return f"{raw}{sep}mode=ro"
    resolved = pathlib.Path(os.path.abspath(os.path.expanduser(raw))).resolve()
    return f"{resolved.as_uri()}?mode=ro"


def is_locked_error(exc: BaseException) -> bool:
    """Return True if ``exc`` is a transient SQLite lock/busy OperationalError."""
    if not isinstance(exc, sqlite3.OperationalError):
        return False
    msg = str(exc).lower()
    return ("locked" in msg) or ("busy" in msg)


def apply_standard_pragmas(
    conn: sqlite3.Connection,
    *,
    busy_timeout_ms: int = 5000,
    wal: bool = True,
    synchronous: str = "NORMAL",
    foreign_keys: bool = True,
) -> None:
    """Apply consistent WAL / busy_timeout / synchronous PRAGMAs safely."""
    conn.execute(f"PRAGMA busy_timeout={max(500, int(busy_timeout_ms))}")
    if foreign_keys:
        conn.execute("PRAGMA foreign_keys=ON")
    if wal:
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            # Read-only or in-memory DBs may not accept journal_mode=WAL
            pass
    if synchronous:
        sync_val = str(synchronous).strip().upper()
        if sync_val in ("OFF", "NORMAL", "FULL", "EXTRA"):
            try:
                conn.execute(f"PRAGMA synchronous={sync_val}")
            except sqlite3.OperationalError:
                pass


def run_write_retry(
    fn: Callable[[], T],
    *,
    retries: int = 6,
    base_delay: float = 0.05,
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
