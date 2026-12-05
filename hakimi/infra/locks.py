"""Layer 0 cross-platform advisory file locking, atomic writes & PID liveness.

Python 3.9+ stdlib only. Windows never unlinks an active LockFileEx lock file.
"""
from __future__ import annotations

import contextlib
import errno
import json
import os
import random
import subprocess
import tempfile
import time
from typing import Any, Iterator

if os.name == "nt":
    import ctypes
    from ctypes import wintypes
    import msvcrt

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
    _LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
    _SYNCHRONIZE = 0x00100000
    _WAIT_TIMEOUT = 0x00000102
    _ERROR_LOCK_VIOLATION = 33
    _ERROR_IO_PENDING = 997

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    _kernel32.LockFileEx.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
        wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.LockFileEx.restype = wintypes.BOOL
    _kernel32.UnlockFileEx.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
        wintypes.DWORD, ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.UnlockFileEx.restype = wintypes.BOOL
    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _kernel32.WaitForSingleObject.restype = wintypes.DWORD
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
else:
    import fcntl


@contextlib.contextmanager
def file_lock(lock_path: str, exclusive: bool = True, timeout: float = 15.0) -> Iterator[Any]:
    """Acquire an advisory inter-process lock with jittered backoff.

    Never unlinks the lock file (safe on Windows LockFileEx and POSIX flock inode semantics).
    """
    parent = os.path.dirname(os.path.abspath(lock_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    if os.name != "nt":
        lf = open(lock_path, "a+", encoding="utf-8")
        try:
            mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
            deadline = time.monotonic() + max(0.5, float(timeout))
            locked = False
            while True:
                try:
                    fcntl.flock(lf.fileno(), mode | fcntl.LOCK_NB)
                    locked = True
                    break
                except (BlockingIOError, OSError) as exc:
                    if not isinstance(exc, BlockingIOError) and exc.errno not in (
                        errno.EAGAIN,
                        errno.EWOULDBLOCK,
                    ):
                        raise
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out waiting for lock {lock_path} after {timeout}s")
                    time.sleep(0.015 + random.random() * 0.015)
            try:
                yield lf
            finally:
                if locked:
                    try:
                        fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
                    except OSError:
                        pass
        finally:
            lf.close()
        return

    lf = open(lock_path, "a+b")
    try:
        handle = msvcrt.get_osfhandle(lf.fileno())
        flags = _LOCKFILE_FAIL_IMMEDIATELY | (_LOCKFILE_EXCLUSIVE_LOCK if exclusive else 0)
        deadline = time.monotonic() + max(0.5, float(timeout))
        locked = False
        while True:
            ov = _OVERLAPPED()
            if _kernel32.LockFileEx(handle, flags, 0, 1, 0, ctypes.byref(ov)):
                locked = True
                break
            err = ctypes.get_last_error()
            if err not in (_ERROR_LOCK_VIOLATION, _ERROR_IO_PENDING):
                raise ctypes.WinError(err)
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out waiting for lock {lock_path} after {timeout}s")
            time.sleep(0.012 + random.random() * 0.012)
        try:
            yield lf
        finally:
            if locked:
                try:
                    _kernel32.UnlockFileEx(handle, 0, 1, 0, ctypes.byref(_OVERLAPPED()))
                except Exception:
                    pass
    finally:
        lf.close()


def atomic_replace(src: str, dst: str, retries: int = 8, base_delay: float = 0.025) -> None:
    """Atomically replace ``dst`` with ``src``, retrying transient Windows sharing locks."""
    if os.name != "nt":
        os.replace(src, dst)
        return
    last_exc: Exception | None = None
    for attempt in range(max(1, int(retries))):
        try:
            os.replace(src, dst)
            return
        except PermissionError as exc:
            last_exc = exc
            if attempt + 1 >= retries:
                raise
            time.sleep(base_delay * (attempt + 1) * (0.8 + random.random() * 0.4))
    if last_exc is not None:
        raise last_exc


def atomic_write_bytes(path: str, data: bytes, *, mode: int | None = None) -> None:
    """Write ``data`` atomically via temp file + fsync + replace."""
    abs_p = os.path.abspath(path)
    parent = os.path.dirname(abs_p)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".hakimi_tmp_", suffix=".tmp", dir=parent or ".")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        if mode is not None and os.name != "nt":
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
        atomic_replace(tmp, abs_p)
        if mode is not None and os.name != "nt":
            try:
                os.chmod(abs_p, mode)
            except OSError:
                pass
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def atomic_write_text(path: str, text: str, *, mode: int | None = None) -> None:
    atomic_write_bytes(path, str(text).encode("utf-8"), mode=mode)


def atomic_write_json(path: str, obj: Any, *, mode: int | None = 0o600, indent: int = 2) -> None:
    payload = json.dumps(obj, ensure_ascii=False, indent=indent, sort_keys=True) + "\n"
    atomic_write_text(path, payload, mode=mode)


def _posix_pid_not_zombie(pid: int) -> bool:
    proc_stat = f"/proc/{pid}/stat"
    if os.path.isdir("/proc"):
        try:
            with open(proc_stat, "r", encoding="utf-8", errors="replace") as f:
                raw = f.read()
            rparen = raw.rfind(")")
            if rparen != -1:
                after = raw[rparen + 1:].lstrip()
                if after and after[0] in ("Z", "z"):
                    return False
            return True
        except FileNotFoundError:
            return False
        except OSError:
            pass
    try:
        res = subprocess.run(
            ["ps", "-o", "stat=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if res.returncode == 0:
            st = (res.stdout or "").strip()
            return bool(st) and st[0] not in ("Z", "z")
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except OSError:
            return True
        return True
    except (OSError, subprocess.SubprocessError):
        return True


def is_pid_alive(pid: Any) -> bool:
    """Return True if process ``pid`` is alive (treats POSIX zombies as dead)."""
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return False
    if pid_i <= 0:
        return False
    if os.name != "nt":
        try:
            os.kill(pid_i, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError as exc:
            return exc.errno == errno.EPERM
        return _posix_pid_not_zombie(pid_i)
    handle = _kernel32.OpenProcess(_SYNCHRONIZE, False, pid_i)
    if not handle:
        return ctypes.get_last_error() == 5
    try:
        return _kernel32.WaitForSingleObject(handle, 0) == _WAIT_TIMEOUT
    finally:
        _kernel32.CloseHandle(handle)
