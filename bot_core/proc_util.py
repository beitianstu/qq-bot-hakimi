"""Cross-platform subprocess tree cleanup, non-deadlocking pipe closing & UTF-8 PowerShell.

Strictly Python 3.9+ stdlib only.
"""

from __future__ import annotations

import os
import signal
import subprocess
import time
from typing import Any, Dict, Mapping, Optional


def _windows_no_window_flags() -> int:
    if os.name != "nt":
        return 0
    return int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))


def isolated_popen_kwargs(*, detached: bool = False, extra_win_flags: int = 0) -> Dict[str, Any]:
    """Return platform-appropriate Popen kwargs so a child owns its own process group."""
    if os.name == "nt":
        new_grp = int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200))
        det_flag = int(getattr(subprocess, "DETACHED_PROCESS", 0x00000008)) if detached else 0
        return {"creationflags": _windows_no_window_flags() | new_grp | det_flag | int(extra_win_flags)}
    return {"start_new_session": True}


def kill_process_tree(
    proc: Any,
    *,
    graceful_timeout: float = 1.5,
    kill_timeout: float = 2.0,
) -> None:
    """Terminate/kill ``proc`` and its entire process group/tree safely and reap zombies."""
    pid = getattr(proc, "pid", None)
    if not pid:
        return

    if os.name != "nt":
        # Only signal the process group if child actually owns its own PGID
        # (never killpg our own supervisor/parent process group!).
        own_pgid = False
        try:
            child_pgid = os.getpgid(pid)
            own_pgid = child_pgid == pid and child_pgid != os.getpgrp()
        except OSError:
            own_pgid = False

        if proc.poll() is None:
            if own_pgid:
                try:
                    os.killpg(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                except OSError:
                    try:
                        proc.terminate()
                    except OSError:
                        pass
            else:
                try:
                    proc.terminate()
                except OSError:
                    pass
            try:
                proc.wait(timeout=max(0.05, float(graceful_timeout)))
            except subprocess.TimeoutExpired:
                pass
            except Exception:
                pass
            if proc.poll() is None:
                sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
                if own_pgid:
                    try:
                        os.killpg(pid, sigkill)
                    except ProcessLookupError:
                        pass
                    except OSError:
                        try:
                            proc.kill()
                        except OSError:
                            pass
                else:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=max(0.1, float(kill_timeout)))
                except Exception:
                    pass

        # Even if leader already exited, clean up surviving grandchildren in its own pgrp
        if own_pgid:
            try:
                os.killpg(pid, signal.SIGTERM)
            except (ProcessLookupError, OSError):
                return
            deadline = time.monotonic() + 0.3
            while time.monotonic() < deadline:
                try:
                    os.killpg(pid, 0)
                except (ProcessLookupError, OSError):
                    return
                time.sleep(0.03)
            try:
                os.killpg(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
            except OSError:
                pass
        return

    # Windows: taskkill /F /T kills entire process tree; decode safely with errors="replace"
    try:
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
            creationflags=_windows_no_window_flags(),
        )
    except Exception:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
    try:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=max(0.1, float(kill_timeout)))
    except Exception:
        pass


def safe_close_pipe(
    stream: Any,
    reader_thread: Any = None,
    *,
    join_timeout: float = 0.0,
) -> bool:
    """Close ``stream`` ONLY if ``reader_thread`` is not blocked reading it.

    Calling ``BufferedReader.close()`` from another thread while ``reader_thread``
    is blocked in ``readline()`` deadlocks permanently on CPython's internal IO
    lock when a surviving grandchild still holds the pipe's write FD open.
    Returns True if closed cleanly, False if left for GC/process teardown.
    """
    if stream is None:
        return True
    if reader_thread is not None:
        if join_timeout > 0.0 and getattr(reader_thread, "is_alive", lambda: False)():
            try:
                reader_thread.join(timeout=float(join_timeout))
            except Exception:
                pass
        if getattr(reader_thread, "is_alive", lambda: False)():
            return False
    try:
        stream.close()
        return True
    except Exception:
        return False


def posix_ps_env(base_env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Build deterministic ``ps`` environment (``LC_ALL=C`` and ``TZ=UTC``).

    Prevents macOS ``ps -o lstart=`` strings from shifting across timezones or DST.
    """
    env = dict(os.environ if base_env is None else base_env)
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    return env


def run_powershell_utf8(
    command: str,
    *,
    timeout: float = 10.0,
    creationflags: Optional[int] = None,
) -> subprocess.CompletedProcess:
    """Run a Windows PowerShell command forcing UTF-8 console output.

    Prevents CP936/GBK ``UnicodeDecodeError`` under ``PYTHONUTF8=1`` +
    ``CREATE_NO_WINDOW`` when paths contain Chinese characters (e.g. ``QQ机器人-哈基米``).
    """
    wrapped = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        + str(command or "")
    )
    flags = _windows_no_window_flags() if creationflags is None else int(creationflags)
    run_kwargs: Dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
    }
    if os.name == "nt" or flags:
        run_kwargs["creationflags"] = flags
    return subprocess.run(
        ["powershell", "-NoProfile", "-Command", wrapped],
        **run_kwargs,
    )
