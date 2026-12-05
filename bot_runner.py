#!/usr/bin/env python3
"""Cross-platform runner, supervisor, and diagnostics CLI for the QQ Bot.

Zero external dependencies (Python 3.9+ stdlib only; macOS, Linux, Windows).

Subcommands:
    start             Run cc-connect in foreground (with ws-guard supervised in background)
    start-bg          Start ws-guard + cc-connect completely in background
    stop              Stop cc-connect and ws-guard (and their supervisors)
    stop-all          Stop bot services and Web UI
    restart           Stop and start-bg (validates config before stopping)
    restart-ws-guard  Restart only ws-guard without touching cc-connect
    status [--json]   Show process states, PIDs, and local port reachability
    webui <action>    Manage local Web UI (start|stop|restart|status|fg|open)
    napcat <action>   Manage NapCat container / check native reachability (up|down|status|logs)
    sync-sandbox      Atomically copy workspace/GEMINI.md -> chat-sandbox/GEMINI.md
    doctor            Run full environment, config, NapCat, and service diagnostics

Internal supervisor modes:
    --supervise-ws-guard   Daemon loop supervising onebot-ws-guard.py
    --supervise-cc         Daemon loop supervising cc-connect
"""

import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
import webbrowser


def _configure_stdio_utf8():
    """Ensure UTF-8 stdout/stderr across Windows consoles and redirected logs."""
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


_configure_stdio_utf8()

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)


def _peek_project_dir_from_argv(argv):
    """Inspect CLI argv for --project-dir before importing bot_env so BOT_ENV_FILE is isolated."""
    for idx, tok in enumerate(argv):
        if tok == "--project-dir" and idx + 1 < len(argv):
            return os.path.abspath(os.path.expanduser(argv[idx + 1])), True
        if tok.startswith("--project-dir="):
            val = tok.split("=", 1)[1]
            if val:
                return os.path.abspath(os.path.expanduser(val)), True
    return _SCRIPT_DIR, False


if __name__ == "__main__":
    _cli_project_dir, _cli_project_explicit = _peek_project_dir_from_argv(sys.argv[1:])
    if _cli_project_explicit:
        os.environ["BOT_ENV_FILE"] = os.path.join(_cli_project_dir, "bot.env")
    else:
        os.environ.setdefault("BOT_ENV_FILE", os.path.join(_cli_project_dir, "bot.env"))

import bot_env  # noqa: E402
from bot_core import proc_util as _proc_util  # noqa: E402
from bot_core import safe_primitives as _safe_primitives  # noqa: E402
from bot_core import sandbox_sync as _sandbox_sync  # noqa: E402
import file_lock  # noqa: E402


# ---------------------------------------------------------------------------
# Path & PID file helpers
# ---------------------------------------------------------------------------

def _paths(project_dir):
    root = os.path.abspath(project_dir)
    data_dir = os.path.join(root, "data")
    run_dir = os.path.join(data_dir, "run")
    return {
        "root": root,
        "env": os.path.join(root, "bot.env"),
        "config": os.path.join(root, "config.toml"),
        "compose": os.path.join(root, "docker-compose.napcat.yml"),
        "data_dir": data_dir,
        "run_dir": run_dir,
        "workspace_dir": os.path.join(root, "workspace"),
        "sandbox_dir": os.path.join(root, "chat-sandbox"),
        "workspace_gemini": os.path.join(root, "workspace", "GEMINI.md"),
        "sandbox_gemini": os.path.join(root, "chat-sandbox", "GEMINI.md"),
        "napcat_webui_json": os.path.join(root, "napcat", "config", "webui.json"),
        "guard_script": os.path.join(root, "onebot-ws-guard.py"),
        "ws_guard_log": os.path.join(data_dir, "ws-guard.log"),
        "cc_log": os.path.join(data_dir, "cc-connect.log"),
        "webui_log": os.path.join(data_dir, "webui.log"),
        "pid_ws_sup": os.path.join(run_dir, "ws-guard-supervisor.pid"),
        "pid_ws_worker": os.path.join(run_dir, "ws-guard-worker.pid"),
        "pid_start": os.path.join(run_dir, "start.pid"),
        "pid_cc": os.path.join(run_dir, "cc-connect.pid"),
        "pid_webui": os.path.join(run_dir, "webui.pid"),
        "stop_ws_sup": os.path.join(run_dir, "ws-guard-supervisor.stop"),
        "stop_cc_sup": os.path.join(run_dir, "cc-supervisor.stop"),
        "webui_token": os.path.join(run_dir, "webui.token"),
        "lifecycle_lock": os.path.join(run_dir, "lifecycle.lock"),
        "bot_lock": os.path.join(run_dir, "bot.lock"),
        "webui_lock": os.path.join(run_dir, "webui.lock"),
    }


def _core_engine(project_dir):
    try:
        from hakimi.daemons import runner as _native_runner
        return _native_runner.resolve_core_engine(project_dir)
    except Exception:
        return "cc_connect"


def _now_str():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _is_ascii_digits(val):
    return bot_env.is_ascii_digits(val, strip=True)


_parse_port_int = bot_env.parse_port_int


_atomic_write_bytes = bot_env.atomic_write_bytes
_is_executable = bot_env._is_executable_file

_LOG_MAX_BYTES = 10 * 1024 * 1024
_LOG_BACKUPS = 3


def _get_process_create_time(pid):
    """Return an OS-specific process creation timestamp token for PID reuse detection, or None."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return None
    if pid <= 0:
        return None

    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.GetProcessTimes.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.FILETIME),
                ctypes.POINTER(wintypes.FILETIME),
                ctypes.POINTER(wintypes.FILETIME),
                ctypes.POINTER(wintypes.FILETIME),
            ]
            k32.GetProcessTimes.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                return None
            try:
                ct, et, kt, ut = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
                if k32.GetProcessTimes(handle, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                    val = (ct.dwHighDateTime << 32) | ct.dwLowDateTime
                    return f"win:{val}"
            finally:
                k32.CloseHandle(handle)
        except Exception:
            return None
        return None

    # Linux: /proc/<pid>/stat field 22 (starttime in jiffies since boot)
    if os.path.isdir("/proc"):
        try:
            with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
                raw = f.read()
            rparen = raw.rfind(")")
            if rparen != -1:
                fields = raw[rparen + 1:].split()
                if len(fields) > 19 and _is_ascii_digits(fields[19]):
                    return f"proc:{fields[19]}"
        except OSError:
            pass

    # macOS / POSIX fallback: locale & timezone-invariant ps lstart (LC_ALL=C, TZ=UTC)
    try:
        res = subprocess.run(
            ["ps", "-o", "lstart=", "-p", str(pid)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.0,
            env=_proc_util.posix_ps_env(),
        )
        if res.returncode == 0:
            norm = " ".join((res.stdout or "").split())
            if norm:
                return f"lstart:{norm}"
    except Exception:
        pass
    return None


def _get_process_cmdline(pid):
    """Return the full command line of ``pid``, or None if unavailable."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return None
    if pid <= 0:
        return None

    if os.name == "nt":
        try:
            ps_cmd = (
                f"$p = Get-CimInstance Win32_Process -Filter \"ProcessId={pid}\"; "
                "if ($p) { $p.CommandLine }"
            )
            res = _proc_util.run_powershell_utf8(ps_cmd, timeout=4.0)
            if res.returncode == 0:
                out = (res.stdout or "").strip()
                if out:
                    return out
        except Exception:
            pass
        return None

    if os.path.isdir("/proc"):
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw = f.read()
            if raw:
                return " ".join(p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p)
        except OSError:
            pass

    for col in ("command=", "args="):
        try:
            res = subprocess.run(
                ["ps", "-ww", "-o", col, "-p", str(pid)],
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            if res.returncode == 0:
                out = (res.stdout or "").strip()
                if out:
                    return out
        except Exception:
            continue
    return None


def _read_pid_meta(path):
    """Read a JSON-metadata or legacy plain-integer .pid file.

    Returns dict {"pid", "create_time", "role", "project_dir", "legacy"} or None.
    """
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            raw = f.read().strip()
    except OSError:
        return None
    if not raw:
        return None

    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
        except Exception:
            return None
        if not isinstance(obj, dict):
            return None
        raw_pid = obj.get("pid")
        if isinstance(raw_pid, bool):
            return None
        try:
            pid_i = int(raw_pid)
        except (TypeError, ValueError):
            return None
        if pid_i <= 0:
            return None
        ct = obj.get("create_time")
        return {
            "pid": pid_i,
            "create_time": str(ct).strip() if ct not in (None, "") else None,
            "role": str(obj.get("role") or "").strip(),
            "project_dir": str(obj.get("project_dir") or "").strip(),
            "legacy": False,
        }

    if _is_ascii_digits(raw):
        val = int(raw)
        if val > 0:
            return {
                "pid": val,
                "create_time": None,
                "role": "",
                "project_dir": "",
                "legacy": True,
            }
    return None


def _read_pid(path):
    meta = _read_pid_meta(path)
    return meta["pid"] if meta else None


def _write_pid(path, pid, role="", project_dir="", create_time=None):
    pid_i = int(pid)
    if create_time is None:
        create_time = _get_process_create_time(pid_i)
    payload = {
        "pid": pid_i,
        "create_time": create_time,
        "role": str(role or ""),
        "project_dir": os.path.abspath(project_dir) if project_dir else "",
    }
    _atomic_write_bytes(path, (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))


def _remove_pid(path, expected_pid=None):
    try:
        if expected_pid is not None:
            cur = _read_pid(path)
            if cur is not None and cur != int(expected_pid):
                return
        if os.path.exists(path):
            os.unlink(path)
    except OSError:
        pass


def _touch_stop_file(path):
    if not path:
        return
    try:
        _atomic_write_bytes(path, f"stop {_now_str()}\n".encode("utf-8"))
    except OSError:
        pass


def _clear_stop_file(path):
    if not path:
        return
    try:
        if os.path.exists(path):
            os.unlink(path)
    except OSError:
        pass


def _has_stop_file(path):
    return bool(path and os.path.exists(path))


def _rotate_log_if_needed(log_path, max_bytes=_LOG_MAX_BYTES, backups=_LOG_BACKUPS, force=False):
    """Rotate ``log_path`` -> ``log_path.1``..``log_path.<backups>`` if size >= ``max_bytes`` (or forced).

    Stages ``log_path`` to a temporary sibling FIRST so that if ``log_path`` is locked
    (e.g. open in another Windows process), existing ``.1``..``.N`` backups are never
    shifted or destroyed.
    """
    if not log_path or backups <= 0:
        return False
    if not force:
        if max_bytes <= 0:
            return False
        try:
            if not os.path.isfile(log_path) or os.path.getsize(log_path) < max_bytes:
                return False
        except OSError:
            return False
    else:
        if not os.path.isfile(log_path):
            return False

    stage_path = f"{log_path}.rotating.{os.getpid()}"
    try:
        file_lock.atomic_replace(log_path, stage_path)
    except OSError:
        return False

    for idx in range(backups, 1, -1):
        src = f"{log_path}.{idx - 1}"
        dst = f"{log_path}.{idx}"
        if not os.path.exists(src):
            continue
        try:
            file_lock.atomic_replace(src, dst)
        except OSError:
            pass

    try:
        file_lock.atomic_replace(stage_path, f"{log_path}.1")
        return True
    except OSError:
        # Restore active log if moving staged file to .1 failed
        try:
            if not os.path.exists(log_path):
                file_lock.atomic_replace(stage_path, log_path)
        except OSError:
            pass
        return False


class _RotatingLogWriter:
    """Thread-safe runtime rotating log writer (default 10MB x 3 backups) with optional stdout tee."""

    def __init__(self, log_path, max_bytes=_LOG_MAX_BYTES, backups=_LOG_BACKUPS, tee_stream=None):
        self.log_path = os.path.abspath(log_path)
        self.max_bytes = max(1, int(max_bytes))
        self.backups = max(1, int(backups))
        self.tee_stream = tee_stream
        self._lock = threading.Lock()
        self._fp = None
        self._size = 0
        self._closed = False
        self._open_file()

    def _open_file(self):
        parent = os.path.dirname(self.log_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        _rotate_log_if_needed(self.log_path, max_bytes=self.max_bytes, backups=self.backups)
        self._fp = open(self.log_path, "ab")
        try:
            self._size = os.fstat(self._fp.fileno()).st_size
        except OSError:
            self._size = 0

    def _rotate_locked(self):
        if self._fp is not None:
            try:
                self._fp.flush()
            except OSError:
                pass
            try:
                self._fp.close()
            except OSError:
                pass
            self._fp = None
        _rotate_log_if_needed(self.log_path, max_bytes=self.max_bytes, backups=self.backups, force=True)
        parent = os.path.dirname(self.log_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._fp = open(self.log_path, "ab")
        try:
            self._size = os.fstat(self._fp.fileno()).st_size
        except OSError:
            self._size = 0

    def write_bytes(self, data):
        if not data:
            return
        if isinstance(data, str):
            raw = data.encode("utf-8", errors="replace")
        else:
            raw = bytes(data)
        with self._lock:
            if self._closed:
                return
            if self._fp is None:
                self._open_file()
            if self._size > 0 and self._size + len(raw) >= self.max_bytes:
                self._rotate_locked()
            try:
                self._fp.write(raw)
                self._fp.flush()
                self._size += len(raw)
                if self._size >= self.max_bytes:
                    self._rotate_locked()
            except OSError:
                pass
        if self.tee_stream is not None:
            try:
                self.tee_stream.write(raw.decode("utf-8", errors="replace"))
                self.tee_stream.flush()
            except (OSError, ValueError):
                pass

    def write_line(self, text):
        s = str(text)
        if not s.endswith("\n"):
            s += "\n"
        self.write_bytes(s.encode("utf-8", errors="replace"))

    def close(self):
        with self._lock:
            self._closed = True
            if self._fp is not None:
                try:
                    self._fp.flush()
                except OSError:
                    pass
                try:
                    self._fp.close()
                except OSError:
                    pass
                self._fp = None


def _start_log_pump(pipe, writer):
    """Pump a child process's stdout/stderr pipe into a _RotatingLogWriter on a daemon thread."""
    def _pump():
        try:
            while True:
                chunk = pipe.readline(65536)
                if not chunk:
                    break
                writer.write_bytes(chunk)
        except Exception:
            pass

    t = threading.Thread(target=_pump, daemon=True)
    t.start()
    return t


def _read_tail_lines(path, count=20):
    """Read the last ``count`` lines of ``path`` by seeking backward in chunks from EOF."""
    if count <= 0 or not os.path.isfile(path):
        return []
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            file_size = f.tell()
            if file_size == 0:
                return []
            chunk_size = 8192
            pos = file_size
            buf = bytearray()
            nl_count = 0
            while pos > 0 and nl_count <= count:
                read_len = min(chunk_size, pos)
                pos -= read_len
                f.seek(pos, os.SEEK_SET)
                chunk = f.read(read_len)
                nl_count += chunk.count(b"\n")
                buf[:0] = chunk
        text = bytes(buf).decode("utf-8", errors="replace")
        return text.splitlines()[-count:]
    except OSError:
        return []


def _append_log_line(path, text):
    try:
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "a", encoding="utf-8", errors="replace") as f:
            f.write(text)
            if not text.endswith("\n"):
                f.write("\n")
            f.flush()
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Config parsers (bot.env & config.toml) + validation (shared via bot_env)
# ---------------------------------------------------------------------------

def parse_bot_env(env_path):
    """Parse bot.env fresh from disk (UTF-8 with optional BOM)."""
    return bot_env.parse_file(env_path)


def parse_config_toml(config_path):
    """Parse sections and key/value pairs from config.toml (stdlib only, Python 3.9+)."""
    return bot_env.parse_config_toml(config_path)


_mask_secret = bot_env.mask_secret


def validate_config(project_dir, check_cc_bin=True, native_mode=False):
    """Validate bot.env, config.toml consistency and cc-connect binary.

    Returns: (ok: bool, problems: list[str], info: dict)
    """
    p = _paths(project_dir)
    problems = []
    info = {
        "env_exists": os.path.isfile(p["env"]),
        "config_exists": os.path.isfile(p["config"]),
        "env": {},
        "toml": {},
        "cc_bin": "",
        "cc_bin_ok": False,
    }

    if not info["env_exists"]:
        problems.append(f"找不到 {p['env']}（请先运行 setup_wizard.py 生成配置）")
    if not native_mode and not info["config_exists"]:
        problems.append(f"找不到 {p['config']}（请先运行 setup_wizard.py 生成配置）")

    if info["env_exists"]:
        env = parse_bot_env(p["env"])
        info["env"] = env
        if info["config_exists"]:
            toml = parse_config_toml(p["config"])
            info["toml"] = toml
            if not native_mode:
                problems.extend(bot_env.check_config_consistency(env, toml))

    cc_bin = bot_env.resolve_cc_connect_bin(p["root"])
    cc_ok = _is_executable(cc_bin)
    info["cc_bin"] = cc_bin
    info["cc_bin_ok"] = cc_ok
    if check_cc_bin and not cc_ok:
        problems.append(f"找不到可执行的 cc-connect 二进制：{cc_bin}")

    return (len(problems) == 0), problems, info


_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _is_dangerous_env_key(key):
    """Return True if ``key`` must never be injected from bot.env into child subprocesses."""
    k = str(key or "").strip()
    if not k or not _ENV_KEY_RE.match(k):
        return True
    return bool(bot_env.is_dangerous_env_key(k))


def _is_safe_env_value(val):
    """Reject control-injection characters (CR/LF/NUL) in environment values."""
    if val is None:
        return False
    s = str(val)
    return not any(ch in s for ch in ("\r", "\n", "\x00"))


def _filter_safe_env_overlay(env_dict):
    """Filter a parsed bot.env mapping, dropping dangerous env keys and CR/LF/NUL values."""
    safe = {}
    if not isinstance(env_dict, dict):
        return safe
    for k, v in env_dict.items():
        if _is_dangerous_env_key(k):
            continue
        if not _is_safe_env_value(v):
            continue
        safe[str(k).strip()] = str(v)
    return safe


def _build_project_env(project_dir, env_dict=None, extra=None):
    """Build subprocess environment with project's bot.env overlaid cleanly (dangerous keys filtered)."""
    p = _paths(project_dir)
    parsed = env_dict if env_dict is not None else parse_bot_env(p["env"])
    overlay = _filter_safe_env_overlay(parsed)
    overlay["BOT_ENV_FILE"] = p["env"]
    env = bot_env.build_subprocess_env(extra=overlay)

    # Prepend local .tools/node_modules/.bin if present (matching start.sh)
    node_bin = os.path.join(p["root"], ".tools", "node_modules", ".bin")
    if os.path.isdir(node_bin):
        cur_path = env.get("PATH", "")
        parts = [x for x in cur_path.split(os.pathsep) if x]
        norm_set = {os.path.normcase(os.path.normpath(x)) for x in parts}
        if os.path.normcase(os.path.normpath(node_bin)) not in norm_set:
            env["PATH"] = node_bin + os.pathsep + cur_path

    if extra:
        for k, v in extra.items():
            if _is_safe_env_value(v) and _ENV_KEY_RE.match(str(k or "")):
                env[str(k)] = str(v)
    return env


def _build_docker_env(env_cfg=None):
    """Build minimal environment for Docker CLI subprocesses (never leaks bot.env secrets)."""
    base_sys = bot_env.build_subprocess_env()
    allow_exact = {
        "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "LC_CTYPE",
        "TERM", "TMPDIR", "TEMP", "TMP", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME",
        "SSH_AUTH_SOCK", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT",
        "WINDIR", "COMSPEC", "PROGRAMFILES", "PROGRAMDATA", "SYSTEMDRIVE",
    }
    allow_prefixes = ("DOCKER_", "COMPOSE_", "ORBSTACK_", "COLIMA_", "WSL")
    minimal = {}
    for k, v in base_sys.items():
        ku = k.upper()
        if (ku in allow_exact or any(ku.startswith(pref) for pref in allow_prefixes)) and _is_safe_env_value(v):
            minimal[k] = v

    if isinstance(env_cfg, dict):
        bot_qq = str(env_cfg.get("BOT_QQ_ID") or "").strip()
        if _is_ascii_digits(bot_qq):
            minimal["BOT_QQ_ID"] = bot_qq
    return minimal


# ---------------------------------------------------------------------------
# Cross-platform process management
# ---------------------------------------------------------------------------

def _windows_child_creationflags():
    """Creation flags for Windows background/supervised children (group-addressable, no console)."""
    if os.name != "nt":
        return 0
    new_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    return new_group | no_win


def _posix_child_pids(parent_pid):
    """Return direct and descendant child PIDs of parent_pid on POSIX."""
    if os.name == "nt":
        return []
    try:
        proc = subprocess.run(
            ["ps", "-eo", "pid=,ppid="],
            capture_output=True,
            text=True,
            timeout=3.0,
        )
        if proc.returncode != 0:
            return []
        children_map = {}
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) != 2:
                continue
            try:
                pid_i = int(parts[0])
                ppid_i = int(parts[1])
            except ValueError:
                continue
            children_map.setdefault(ppid_i, []).append(pid_i)
        found = []
        queue = list(children_map.get(int(parent_pid), []))
        seen = set()
        while queue:
            cur = queue.pop(0)
            if cur in seen or cur == os.getpid():
                continue
            seen.add(cur)
            found.append(cur)
            queue.extend(children_map.get(cur, []))
        return found
    except Exception:
        return []


def _is_alive_reaping(pid, proc=None):
    """Check if pid is alive, reaping zombie direct children on POSIX so wait loops exit immediately."""
    if proc is not None:
        if proc.poll() is not None:
            return False
    elif os.name != "nt":
        try:
            reaped_pid, _ = os.waitpid(int(pid), os.WNOHANG)
            if reaped_pid == int(pid):
                return False
        except ChildProcessError:
            pass
        except OSError:
            pass
    return file_lock.is_pid_alive(pid)


def _cmdline_matches_role_and_project(cmdline, role="", project_dir=""):
    """Verify a live process command line matches expected bot role and project directory."""
    cmd_norm = os.path.normcase(str(cmdline or ""))
    if not cmd_norm:
        return False

    proj_norms = set()
    if project_dir:
        proj_norms.add(os.path.normcase(os.path.abspath(project_dir)))
        proj_norms.add(os.path.normcase(os.path.realpath(project_dir)))

    def _matches_proj_if_present(flag_hint=""):
        if not proj_norms:
            return True
        if any(pn in cmd_norm for pn in proj_norms):
            return True
        # If the flag/absolute path is present for a DIFFERENT project, reject.
        if flag_hint and flag_hint in cmd_norm:
            return False
        return True

    r = str(role or "").strip()
    if r == "ws-guard-supervisor":
        if "bot_runner.py" in cmd_norm and "--supervise-ws-guard" in cmd_norm:
            return _matches_proj_if_present("--project-dir")
        # Legacy shell supervisor loop compatibility
        if "onebot-ws-guard.py" in cmd_norm:
            return _matches_proj_if_present()
        return False
    if r == "ws-guard-worker":
        if "onebot-ws-guard.py" not in cmd_norm:
            return False
        if proj_norms and not any(pn in cmd_norm for pn in proj_norms):
            # Reject if another absolute path to onebot-ws-guard.py is referenced
            if os.path.sep in cmd_norm or "/" in cmd_norm:
                if re.search(r"[/\\]onebot-ws-guard\.py\b", cmd_norm):
                    return False
        return True
    if r == "cc-supervisor":
        if "bot_runner.py" not in cmd_norm:
            return False
        return _matches_proj_if_present("--project-dir")
    if r == "cc-connect":
        if "cc-connect" not in cmd_norm:
            return False
        if proj_norms and "--config" in cmd_norm and not any(pn in cmd_norm for pn in proj_norms):
            return False
        return True
    if r == "webui":
        return "webui.server" in cmd_norm

    if proj_norms:
        return any(pn in cmd_norm for pn in proj_norms)
    return True


def _verify_pid_identity(pid, expected_meta=None, expected_role="", expected_project_dir="", proc=None):
    """Verify ``pid`` still belongs to the expected managed process (prevents PID reuse kills)."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if proc is not None and getattr(proc, "pid", None) == pid:
        return proc.poll() is None

    role = str(expected_role or (expected_meta or {}).get("role") or "").strip()
    proj = str(expected_project_dir or (expected_meta or {}).get("project_dir") or "").strip()
    want_ct = (expected_meta or {}).get("create_time")

    ct_verified = False
    if want_ct:
        live_ct = _get_process_create_time(pid)
        if live_ct is not None:
            if str(live_ct) != str(want_ct):
                return False
            ct_verified = True

    cmdline = _get_process_cmdline(pid)
    if cmdline is not None:
        return _cmdline_matches_role_and_project(cmdline, role=role, project_dir=proj)

    # If cmdline inspection failed, trust verified create_time; otherwise refuse if identity was requested
    if ct_verified:
        return True
    if expected_meta is not None or role or proj:
        return False
    return True


def _is_managed_pid_alive(pid_path, role="", project_dir=""):
    """Read ``pid_path`` and return ``(pid, meta)`` iff the live process matches expected identity."""
    meta = _read_pid_meta(pid_path)
    if not meta:
        return None, None
    pid = meta["pid"]
    if not file_lock.is_pid_alive(pid):
        return None, None
    if not _verify_pid_identity(pid, expected_meta=meta, expected_role=role, expected_project_dir=project_dir):
        return None, None
    return pid, meta


def terminate_pid(
    pid,
    timeout=15.0,
    tree=False,
    proc=None,
    expected_meta=None,
    expected_role="",
    expected_project_dir="",
    stop_file=None,
):
    """Cross-platform graceful -> forceful process termination with PID reuse protection.

    Returns True if the process is no longer alive (or refused due to PID identity mismatch).
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return True
    if pid <= 0 or pid == os.getpid():
        return True
    if not _is_alive_reaping(pid, proc=proc):
        return True

    if expected_meta is not None or expected_role or expected_project_dir:
        if not _verify_pid_identity(
            pid,
            expected_meta=expected_meta,
            expected_role=expected_role,
            expected_project_dir=expected_project_dir,
            proc=proc,
        ):
            return True

    timeout = max(0.5, float(timeout))

    if stop_file:
        _touch_stop_file(stop_file)

    if os.name != "nt":
        targets = [pid]
        if tree:
            # Terminate children too (bottom-up + parent)
            children = _posix_child_pids(pid)
            targets = list(reversed(children)) + [pid]

        # Check if pid leads its own process group (different from ours)
        pgid = None
        if tree:
            try:
                cand_pgid = os.getpgid(pid)
                if cand_pgid == pid and cand_pgid != os.getpgrp():
                    pgid = cand_pgid
            except OSError:
                pgid = None

        if pgid is not None:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except OSError:
                pass
        for tpid in targets:
            try:
                os.kill(tpid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except OSError:
                pass

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not _is_alive_reaping(pid, proc=proc):
                if not tree or not any(file_lock.is_pid_alive(c) for c in targets if c != pid):
                    return True
            time.sleep(0.15)

        # Force kill remaining processes
        if pgid is not None:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass
        for tpid in targets:
            if _is_alive_reaping(tpid, proc=proc if tpid == pid else None):
                try:
                    os.kill(tpid, signal.SIGKILL)
                except OSError:
                    pass

        kill_deadline = time.monotonic() + 2.0
        while time.monotonic() < kill_deadline:
            if not _is_alive_reaping(pid, proc=proc):
                return True
            time.sleep(0.1)
        return not _is_alive_reaping(pid, proc=proc)

    # Windows graceful shutdown: stop-file signal & CTRL_BREAK_EVENT before taskkill /F
    if stop_file:
        stop_deadline = time.monotonic() + min(timeout, 18.0)
        while time.monotonic() < stop_deadline:
            if not _is_alive_reaping(pid, proc=proc):
                return True
            time.sleep(0.15)

    ctrl_break = getattr(signal, "CTRL_BREAK_EVENT", None)
    if ctrl_break is not None and _is_alive_reaping(pid, proc=proc):
        try:
            os.kill(pid, ctrl_break)
            cb_deadline = time.monotonic() + min(timeout, 3.0)
            while time.monotonic() < cb_deadline:
                if not _is_alive_reaping(pid, proc=proc):
                    return True
                time.sleep(0.15)
        except OSError:
            pass

    flags = bot_env.subprocess_creationflags(detached=False)
    base_cmd = ["taskkill", "/PID", str(pid)]
    if tree:
        base_cmd.append("/T")

    graceful_rc = 1
    graceful_err = ""
    try:
        res = subprocess.run(
            base_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10.0,
            creationflags=flags,
        )
        graceful_rc = res.returncode
        graceful_err = (res.stdout or "") + "\n" + (res.stderr or "")
    except Exception:
        pass

    if not _is_alive_reaping(pid, proc=proc):
        return True

    # Console apps on Windows without a window often reject non-forced taskkill immediately;
    # avoid stalling the full timeout when taskkill explicitly demands /F.
    if graceful_rc == 0:
        wait_secs = timeout
    elif "/F" in graceful_err or "cannot be terminated" in graceful_err.lower():
        wait_secs = 0.5
    else:
        wait_secs = min(timeout, 2.5)

    deadline = time.monotonic() + wait_secs
    while time.monotonic() < deadline:
        if not _is_alive_reaping(pid, proc=proc):
            return True
        time.sleep(0.15)

    if _is_alive_reaping(pid, proc=proc):
        force_cmd = ["taskkill", "/F", "/PID", str(pid)]
        if tree:
            force_cmd.append("/T")
        try:
            subprocess.run(
                force_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10.0,
                creationflags=flags,
            )
        except Exception:
            pass
        kill_deadline = time.monotonic() + 3.0
        while time.monotonic() < kill_deadline:
            if not _is_alive_reaping(pid, proc=proc):
                return True
            time.sleep(0.15)

    return not _is_alive_reaping(pid, proc=proc)


def _find_matching_pids(required_substrings, exclude_substrings=(), required_regexes=()):
    """Discover running PIDs whose command line matches all required substrings & regexes."""
    me = os.getpid()
    req_norm = [os.path.normcase(str(s)) for s in required_substrings if s]
    exc_norm = [os.path.normcase(str(s)) for s in exclude_substrings if s]
    req_res = [
        rx if isinstance(rx, re.Pattern) else re.compile(str(rx), re.IGNORECASE)
        for rx in (required_regexes or ())
    ]
    if not req_norm and not req_res:
        return []

    def _matches(cmd_raw):
        cmd = os.path.normcase(cmd_raw)
        if not all(sub in cmd for sub in req_norm):
            return False
        if any(ex in cmd for ex in exc_norm):
            return False
        if req_res and not all(rx.search(cmd_raw) for rx in req_res):
            return False
        return True

    found = []
    if os.name != "nt":
        for ps_col in ("command=", "args="):
            try:
                proc = subprocess.run(
                    ["ps", "-ww", "-eo", f"pid=,{ps_col}"],
                    capture_output=True,
                    text=True,
                    timeout=3.0,
                )
                if proc.returncode != 0:
                    continue
                for line in proc.stdout.splitlines():
                    m = re.match(r"^\s*([0-9]+)\s+(.*)$", line)
                    if not m:
                        continue
                    pid_i = int(m.group(1))
                    if pid_i == me:
                        continue
                    if _matches(m.group(2)):
                        found.append(pid_i)
                return found
            except Exception:
                continue
        return found

    # Windows: best-effort PowerShell CIM query (UTF-8 safe)
    try:
        ps_cmd = (
            "Get-CimInstance Win32_Process | "
            "ForEach-Object { \"$($_.ProcessId)`t$($_.CommandLine)\" }"
        )
        res_ps = _proc_util.run_powershell_utf8(ps_cmd, timeout=5.0)
        if res_ps.returncode == 0:
            for line in (res_ps.stdout or "").splitlines():
                if "\t" not in line:
                    continue
                pid_s, cmd_s = line.split("\t", 1)
                if not _is_ascii_digits(pid_s):
                    continue
                pid_i = int(pid_s.strip())
                if pid_i == me:
                    continue
                if _matches(cmd_s):
                    found.append(pid_i)
    except Exception:
        pass
    return found


def _find_orphan_cc_supervisor_pids(project_dir):
    p = _paths(project_dir)
    return _find_matching_pids(
        required_substrings=["bot_runner.py", "--supervise-cc", p["root"]],
    )


def _find_orphan_ws_supervisor_pids(project_dir):
    p = _paths(project_dir)
    return _find_matching_pids(
        required_substrings=["bot_runner.py", "--supervise-ws-guard", p["root"]],
    )


def _find_orphan_cc_pids(project_dir):
    p = _paths(project_dir)
    return _find_matching_pids(
        required_substrings=["cc-connect", p["config"]],
        exclude_substrings=["--supervise-cc", "bot_runner.py"],
    )


def _find_orphan_ws_guard_pids(project_dir):
    p = _paths(project_dir)
    return _find_matching_pids(
        required_substrings=[p["guard_script"]],
        exclude_substrings=["--supervise-ws-guard", "bot_runner.py", "bash -c"],
    )


def _find_orphan_webui_pids(project_dir, port=None):
    """Find running webui.server processes belonging to this project/port (word-bounded port match)."""
    p = _paths(project_dir)
    found = []
    seen = set()

    def _collect(req, regexes=()):
        for pid in _find_matching_pids(
            required_substrings=req,
            exclude_substrings=["bot_runner.py"],
            required_regexes=regexes,
        ):
            if pid not in seen:
                seen.add(pid)
                found.append(pid)

    _collect(["webui.server", p["root"]])
    if port is not None:
        port_s = str(int(port))
        port_re = re.compile(rf"(?:^|\s)--port(?:=|\s+){re.escape(port_s)}(?:\s|$)")
        _collect(["webui.server"], regexes=(port_re,))
    return found


def _tcp_port_open(host, port, timeout=0.5):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


_port_from_url = bot_env.port_from_url


def _spawn_detached(cmd, cwd, env, log_path=None):
    """Spawn a detached background process across macOS, Linux, and Windows."""
    kwargs = {
        "cwd": cwd,
        "env": env,
        "stdin": subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "nt":
        # CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW (never DETACHED_PROCESS so graceful signals work)
        kwargs["creationflags"] = _windows_child_creationflags()
    else:
        kwargs["start_new_session"] = True

    logf = None
    try:
        if log_path:
            parent = os.path.dirname(os.path.abspath(log_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            logf = open(log_path, "a", encoding="utf-8", errors="replace")
            kwargs["stdout"] = logf
            kwargs["stderr"] = subprocess.STDOUT
        else:
            kwargs["stdout"] = subprocess.DEVNULL
            kwargs["stderr"] = subprocess.DEVNULL
        return subprocess.Popen(cmd, **kwargs)
    finally:
        if logf is not None:
            try:
                logf.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Sandbox sync
# ---------------------------------------------------------------------------

def _compile_sandbox_artifacts(project_dir, src_path):
    """Compile effective (chat-sandbox/GEMINI.md bytes, hajimi-chat.md bytes) from workspace/GEMINI.md."""
    with open(src_path, "r", encoding="utf-8-sig") as f:
        src_text = f.read()
    cfg_override = None
    try:
        import bot_plugins
        proj_root = os.path.abspath(project_dir)
        if (
            not os.environ.get("BOT_PLUGINS_FILE", "").strip()
            and os.path.normcase(proj_root) != os.path.normcase(os.path.abspath(_SCRIPT_DIR))
        ):
            other_cfg_path = os.path.join(proj_root, "data", "bot_plugins.json")
            if os.path.isfile(other_cfg_path):
                with open(other_cfg_path, "r", encoding="utf-8-sig") as cf:
                    cfg_override = bot_plugins.normalize_config(json.load(cf))
            else:
                cfg_override = bot_plugins.default_config()
        else:
            cfg_override = bot_plugins.load_config(force=True)
        env_mode = (os.environ.get("BOT_PROMPT_MODE") or "").strip().lower()
        if not env_mode:
            bot_env_path = os.path.join(proj_root, "bot.env")
            if os.path.isfile(bot_env_path):
                try:
                    env_mode = (bot_env.parse_file(bot_env_path).get("BOT_PROMPT_MODE") or "").strip().lower()
                except Exception:
                    env_mode = ""
        compiled = bot_plugins.render_sandbox_gemini_md(
            src_text,
            config=cfg_override,
            prompt_mode=(env_mode or None),
        )
        lean_md = bot_plugins.render_lean_chat_agent_md(compiled, config=cfg_override)
    except Exception:
        compiled = src_text
        lean_md = ""
    return compiled.encode("utf-8"), (lean_md.encode("utf-8") if lean_md else b"")


def _compile_sandbox_gemini_bytes(project_dir, src_path):
    """Compile effective chat-sandbox/GEMINI.md bytes from workspace/GEMINI.md via bot_plugins."""
    gemini_bytes, _lean_bytes = _compile_sandbox_artifacts(project_dir, src_path)
    return gemini_bytes


def sync_sandbox(project_dir, quiet=False):
    """Atomically compile and sync workspace/GEMINI.md -> chat-sandbox/GEMINI.md & hajimi-chat.md."""
    p = _paths(project_dir)
    src = p["workspace_gemini"]

    if not os.path.isfile(src):
        if not quiet:
            print(f"提示：找不到 {src}，跳过人设沙箱同步。", file=sys.stderr)
        return False

    res = _sandbox_sync.sync_chat_sandbox(
        p["root"],
        workspace_gemini_path=src,
        sandbox_dir=p["sandbox_dir"],
    )
    if not res.get("ok"):
        if not quiet:
            print(f"提示：找不到 {src}，跳过人设沙箱同步。", file=sys.stderr)
        return False

    if not res.get("changed"):
        if not quiet:
            print("chat-sandbox/GEMINI.md 与精简 Agent 已与当前人设及插件配置一致，无需更新。")
        return True

    if not quiet:
        print("已将 workspace/GEMINI.md 按当前插件配置同步到 chat-sandbox/GEMINI.md 与精简 Agent（hajimi-chat.md）")
    return True


# ---------------------------------------------------------------------------
# Internal supervisor loops (--supervise-ws-guard / --supervise-cc)
# ---------------------------------------------------------------------------

_SUPERVISOR_BACKOFF_BASE = 2.0
_SUPERVISOR_BACKOFF_MAX = 60.0
_SUPERVISOR_HEALTHY_SECS = 60.0


def _compute_backoff_delay(consec_failures, base=_SUPERVISOR_BACKOFF_BASE, cap=_SUPERVISOR_BACKOFF_MAX):
    exp = min(10, max(0, int(consec_failures)))
    return min(float(cap), float(base) * (2 ** exp))


def _wait_stop_or_timeout(stop_event, stop_file, seconds):
    """Sleep up to ``seconds``, waking promptly on ``stop_event`` or ``stop_file``."""
    deadline = time.monotonic() + max(0.0, float(seconds))
    while time.monotonic() < deadline:
        if stop_event.is_set() or _has_stop_file(stop_file):
            stop_event.set()
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if stop_event.wait(min(0.25, remaining)):
            return True
    if _has_stop_file(stop_file):
        stop_event.set()
        return True
    return stop_event.is_set()


def _install_stop_signals(stop_event):
    def _handler(signum, frame):
        stop_event.set()

    for sig_name in ("SIGTERM", "SIGINT", "SIGBREAK"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handler)
            except (OSError, ValueError):
                pass


def run_supervise_ws_guard(project_dir):
    """Daemon loop supervising onebot-ws-guard.py with runtime log rotation & exponential backoff."""
    p = _paths(project_dir)
    os.makedirs(p["run_dir"], exist_ok=True)
    os.makedirs(p["data_dir"], exist_ok=True)

    my_pid = os.getpid()
    _clear_stop_file(p["stop_ws_sup"])
    _write_pid(p["pid_ws_sup"], my_pid, role="ws-guard-supervisor", project_dir=p["root"])
    stop_event = threading.Event()
    _install_stop_signals(stop_event)

    worker_proc = None
    consec_failures = 0
    try:
        while not stop_event.is_set() and not _has_stop_file(p["stop_ws_sup"]):
            py_bin = bot_env.resolve_python_bin(p["root"])
            env = _build_project_env(p["root"])

            if not os.path.isfile(p["guard_script"]):
                _append_log_line(
                    p["ws_guard_log"],
                    f"[supervisor] 找不到 {p['guard_script']}，退出守护循环",
                )
                return 1

            log_writer = _RotatingLogWriter(p["ws_guard_log"], max_bytes=_LOG_MAX_BYTES, backups=_LOG_BACKUPS)
            pump_t = None
            started_at = time.monotonic()
            rc = None
            try:
                log_writer.write_line(f"\n===== START {_now_str()} =====")
                worker_proc = subprocess.Popen(
                    [py_bin, p["guard_script"]],
                    cwd=p["root"],
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    **_proc_util.isolated_popen_kwargs(detached=False),
                )
                _write_pid(
                    p["pid_ws_worker"],
                    worker_proc.pid,
                    role="ws-guard-worker",
                    project_dir=p["root"],
                )
                pump_t = _start_log_pump(worker_proc.stdout, log_writer)

                while worker_proc.poll() is None:
                    if stop_event.is_set() or _has_stop_file(p["stop_ws_sup"]):
                        stop_event.set()
                        terminate_pid(worker_proc.pid, timeout=10.0, tree=True, proc=worker_proc)
                        break
                    time.sleep(0.25)
            finally:
                if worker_proc is not None:
                    rc = worker_proc.poll()
                    if rc is None:
                        terminate_pid(worker_proc.pid, timeout=5.0, tree=True, proc=worker_proc)
                        rc = worker_proc.poll()
                    _proc_util.safe_close_pipe(worker_proc.stdout, pump_t, join_timeout=3.0)
                    _remove_pid(p["pid_ws_worker"], expected_pid=worker_proc.pid)
                    worker_proc = None
                log_writer.close()

            if stop_event.is_set() or _has_stop_file(p["stop_ws_sup"]):
                _append_log_line(
                    p["ws_guard_log"],
                    f"[supervisor] ws-guard stopped (code {rc})",
                )
                break

            uptime = time.monotonic() - started_at
            if uptime >= _SUPERVISOR_HEALTHY_SECS:
                consec_failures = 0
            delay = _compute_backoff_delay(consec_failures)
            consec_failures += 1
            _append_log_line(
                p["ws_guard_log"],
                f"[supervisor] ws-guard exited (code {rc}), restarting in {delay:.0f}s",
            )
            if _wait_stop_or_timeout(stop_event, p["stop_ws_sup"], delay):
                break
        return 0
    except Exception:
        _append_log_line(p["ws_guard_log"], "[supervisor] fatal error:\n" + traceback.format_exc())
        return 1
    finally:
        if worker_proc is not None and worker_proc.poll() is None:
            terminate_pid(worker_proc.pid, timeout=5.0, tree=True, proc=worker_proc)
            _remove_pid(p["pid_ws_worker"], expected_pid=worker_proc.pid)
        _remove_pid(p["pid_ws_sup"], expected_pid=my_pid)
        _clear_stop_file(p["stop_ws_sup"])


def run_supervise_cc(project_dir, extra_args=None):
    """Daemon loop supervising cc-connect with runtime log rotation & exponential backoff."""
    p = _paths(project_dir)
    os.makedirs(p["run_dir"], exist_ok=True)
    os.makedirs(p["data_dir"], exist_ok=True)

    my_pid = os.getpid()
    _clear_stop_file(p["stop_cc_sup"])
    _write_pid(p["pid_start"], my_pid, role="cc-supervisor", project_dir=p["root"])
    stop_event = threading.Event()
    _install_stop_signals(stop_event)

    extra_args = list(extra_args or [])
    cc_proc = None
    consec_failures = 0
    try:
        while not stop_event.is_set() and not _has_stop_file(p["stop_cc_sup"]):
            cc_bin = bot_env.resolve_cc_connect_bin(p["root"])
            if not _is_executable(cc_bin):
                _append_log_line(p["cc_log"], f"[supervisor] 找不到可执行的 cc-connect：{cc_bin}")
                return 1

            env = _build_project_env(p["root"])
            sync_sandbox(p["root"], quiet=True)

            log_writer = _RotatingLogWriter(p["cc_log"], max_bytes=_LOG_MAX_BYTES, backups=_LOG_BACKUPS)
            pump_t = None
            started_at = time.monotonic()
            rc = None
            try:
                log_writer.write_line(f"\n===== START CC-CONNECT {_now_str()} =====")
                cc_proc = subprocess.Popen(
                    [cc_bin, "--config", p["config"]] + extra_args,
                    cwd=p["root"],
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    **_proc_util.isolated_popen_kwargs(detached=False),
                )
                _write_pid(
                    p["pid_cc"],
                    cc_proc.pid,
                    role="cc-connect",
                    project_dir=p["root"],
                )
                pump_t = _start_log_pump(cc_proc.stdout, log_writer)

                while cc_proc.poll() is None:
                    if stop_event.is_set() or _has_stop_file(p["stop_cc_sup"]):
                        stop_event.set()
                        terminate_pid(cc_proc.pid, timeout=15.0, tree=True, proc=cc_proc)
                        break
                    time.sleep(0.25)
            finally:
                if cc_proc is not None:
                    rc = cc_proc.poll()
                    if rc is None:
                        terminate_pid(cc_proc.pid, timeout=5.0, tree=True, proc=cc_proc)
                        rc = cc_proc.poll()
                    _proc_util.safe_close_pipe(cc_proc.stdout, pump_t, join_timeout=3.0)
                    _remove_pid(p["pid_cc"], expected_pid=cc_proc.pid)
                    cc_proc = None
                log_writer.close()

            if stop_event.is_set() or _has_stop_file(p["stop_cc_sup"]) or rc == 0:
                _append_log_line(
                    p["cc_log"],
                    f"[supervisor] cc-connect exited cleanly (code {rc})",
                )
                break

            uptime = time.monotonic() - started_at
            if uptime >= _SUPERVISOR_HEALTHY_SECS:
                consec_failures = 0
            delay = _compute_backoff_delay(consec_failures)
            consec_failures += 1
            _append_log_line(
                p["cc_log"],
                f"[supervisor] cc-connect exited (code {rc}), restarting in {delay:.0f}s",
            )
            if _wait_stop_or_timeout(stop_event, p["stop_cc_sup"], delay):
                break
        return 0
    except Exception:
        _append_log_line(p["cc_log"], "[supervisor] fatal error:\n" + traceback.format_exc())
        return 1
    finally:
        if cc_proc is not None and cc_proc.poll() is None:
            terminate_pid(cc_proc.pid, timeout=10.0, tree=True, proc=cc_proc)
            _remove_pid(p["pid_cc"], expected_pid=cc_proc.pid)
        _remove_pid(p["pid_start"], expected_pid=my_pid)
        _clear_stop_file(p["stop_cc_sup"])


def _ensure_ws_guard_running(project_dir):
    """Ensure detached ws-guard supervisor is running; start it if not."""
    p = _paths(project_dir)
    os.makedirs(p["run_dir"], exist_ok=True)
    os.makedirs(p["data_dir"], exist_ok=True)

    sup_pid, _ = _is_managed_pid_alive(p["pid_ws_sup"], role="ws-guard-supervisor", project_dir=p["root"])
    if sup_pid:
        worker_pid, _ = _is_managed_pid_alive(p["pid_ws_worker"], role="ws-guard-worker", project_dir=p["root"])
        worker_info = f"，worker PID {worker_pid}" if worker_pid else ""
        print(f"ws-guard 守护进程已在运行（守护 PID {sup_pid}{worker_info}）")
        return True, sup_pid

    # Clean up any verified orphaned ws-guard worker before starting a new supervisor
    old_worker, old_worker_meta = _is_managed_pid_alive(
        p["pid_ws_worker"], role="ws-guard-worker", project_dir=p["root"]
    )
    if old_worker:
        terminate_pid(
            old_worker,
            timeout=5.0,
            tree=True,
            expected_meta=old_worker_meta,
            expected_role="ws-guard-worker",
            expected_project_dir=p["root"],
        )
    _remove_pid(p["pid_ws_worker"])
    for orphan_pid in _find_orphan_ws_guard_pids(p["root"]):
        terminate_pid(
            orphan_pid,
            timeout=5.0,
            tree=True,
            expected_role="ws-guard-worker",
            expected_project_dir=p["root"],
        )

    _clear_stop_file(p["stop_ws_sup"])
    py_bin = bot_env.resolve_python_bin(p["root"])
    runner_script = os.path.abspath(__file__)
    env = _build_project_env(p["root"])
    proc = _spawn_detached(
        [py_bin, runner_script, "--project-dir", p["root"], "--supervise-ws-guard"],
        cwd=p["root"],
        env=env,
        log_path=None,
    )

    deadline = time.monotonic() + 3.0
    worker_pid = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            print(f"ws-guard 守护进程启动失败，请查看日志：{p['ws_guard_log']}", file=sys.stderr)
            return False, None
        w, _ = _is_managed_pid_alive(p["pid_ws_worker"], role="ws-guard-worker", project_dir=p["root"])
        if w:
            worker_pid = w
            break
        time.sleep(0.2)

    w_text = f"，worker PID {worker_pid}" if worker_pid else ""
    print(f"ws-guard 守护进程已启动（守护 PID {proc.pid}{w_text}，日志 {p['ws_guard_log']}）")
    return True, proc.pid


# ---------------------------------------------------------------------------
# Subcommands: start / start-bg / stop / stop-all / restart / restart-ws-guard
# ---------------------------------------------------------------------------

def _print_validation_errors(problems):
    print("配置校验失败，未启动：", file=sys.stderr)
    for item in problems:
        print(f"  - {item}", file=sys.stderr)


def _print_startup_banner(project_dir, cc_bin, env_cfg, toml_cfg):
    p = _paths(project_dir)
    guard_port = env_cfg.get("GUARD_LISTEN_PORT", "3002") or "3002"
    napcat_ws = env_cfg.get("NAPCAT_WS_URL", "ws://127.0.0.1:3001") or "ws://127.0.0.1:3001"
    mgmt_port = (toml_cfg.get("[management]") or {}).get("port", 9820) or 9820
    print("==========================================")
    print("  QQ-ACP (cc-connect + Antigravity ACP)")
    print("==========================================")
    print(f"程序路径: {cc_bin}")
    print(f"配置文件: {p['config']} + {p['env']}")
    print(f"WS 守护 : ws://127.0.0.1:{guard_port} -> {napcat_ws}")
    print(f"管理 API : http://127.0.0.1:{mgmt_port}（仅本机）")
    print("==========================================")
    print("")


def _detect_running_cc(project_dir):
    """Return (start_sup_pid_or_None, cc_pid_or_None) for currently alive verified processes."""
    p = _paths(project_dir)
    start_pid, _ = _is_managed_pid_alive(p["pid_start"], role="cc-supervisor", project_dir=p["root"])
    cc_pid, _ = _is_managed_pid_alive(p["pid_cc"], role="cc-connect", project_dir=p["root"])
    if cc_pid is None:
        orphans = _find_orphan_cc_pids(p["root"])
        if orphans:
            cc_pid = orphans[0]
    return start_pid, cc_pid


def cmd_start(project_dir, extra_args=None):
    """Run bot engine in foreground with runtime log rotation, exponential backoff & lifecycle lock."""
    p = _paths(project_dir)
    if _core_engine(p["root"]) == "native":
        ok, problems, _info = validate_config(p["root"], check_cc_bin=False, native_mode=True)
        if not ok:
            _print_validation_errors(problems)
            return 1
        sync_sandbox(p["root"], quiet=False)
        from hakimi.daemons import runner as _native_runner
        return _native_runner.start_native_bot(p["root"], foreground=True)

    my_pid = os.getpid()

    try:
        with file_lock.file_lock(p["lifecycle_lock"], exclusive=True, timeout=15.0):
            ok, problems, info = validate_config(p["root"], check_cc_bin=True)
            if not ok:
                _print_validation_errors(problems)
                return 1

            start_pid, cc_pid = _detect_running_cc(p["root"])
            if cc_pid or start_pid:
                active = cc_pid or start_pid
                print(
                    f"机器人已在运行中（PID {active}），请先执行 stop 再前台启动。",
                    file=sys.stderr,
                )
                return 1

            sync_sandbox(p["root"], quiet=False)
            _print_startup_banner(p["root"], info["cc_bin"], info["env"], info["toml"])

            ws_ok, _ = _ensure_ws_guard_running(p["root"])
            if not ws_ok:
                return 1

            os.makedirs(p["run_dir"], exist_ok=True)
            os.makedirs(p["data_dir"], exist_ok=True)
            _clear_stop_file(p["stop_cc_sup"])
            _write_pid(p["pid_start"], my_pid, role="cc-supervisor", project_dir=p["root"])
    except TimeoutError:
        print("另一个启动/停止/重启操作正在进行中，等待锁超时，请稍后重试。", file=sys.stderr)
        return 1

    stop_event = threading.Event()
    _install_stop_signals(stop_event)

    extra_args = list(extra_args or [])
    cc_proc = None
    consec_failures = 0
    try:
        while not stop_event.is_set() and not _has_stop_file(p["stop_cc_sup"]):
            env = _build_project_env(p["root"])
            sync_sandbox(p["root"], quiet=True)
            log_writer = _RotatingLogWriter(
                p["cc_log"],
                max_bytes=_LOG_MAX_BYTES,
                backups=_LOG_BACKUPS,
                tee_stream=sys.stdout,
            )
            tee_t = None
            started_at = time.monotonic()
            rc = None
            try:
                log_writer.write_line(f"\n===== START CC-CONNECT {_now_str()} (foreground) =====")
                cc_proc = subprocess.Popen(
                    [info["cc_bin"], "--config", p["config"]] + extra_args,
                    cwd=p["root"],
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    **_proc_util.isolated_popen_kwargs(detached=False),
                )
                _write_pid(p["pid_cc"], cc_proc.pid, role="cc-connect", project_dir=p["root"])
                tee_t = _start_log_pump(cc_proc.stdout, log_writer)

                while cc_proc.poll() is None:
                    if stop_event.is_set() or _has_stop_file(p["stop_cc_sup"]):
                        stop_event.set()
                        terminate_pid(cc_proc.pid, timeout=15.0, tree=True, proc=cc_proc)
                        break
                    time.sleep(0.2)
            finally:
                if cc_proc is not None:
                    rc = cc_proc.poll()
                    if rc is None:
                        terminate_pid(cc_proc.pid, timeout=5.0, tree=True, proc=cc_proc)
                        rc = cc_proc.poll()
                    _proc_util.safe_close_pipe(cc_proc.stdout, tee_t, join_timeout=3.0)
                    _remove_pid(p["pid_cc"], expected_pid=cc_proc.pid)
                    cc_proc = None
                log_writer.close()

            if stop_event.is_set() or _has_stop_file(p["stop_cc_sup"]) or rc == 0:
                print(
                    f"cc-connect 已退出（code={rc}）。ws-guard 仍在后台，全部停止请运行："
                    f" python bot_runner.py stop"
                )
                return 0

            uptime = time.monotonic() - started_at
            if uptime >= _SUPERVISOR_HEALTHY_SECS:
                consec_failures = 0
            delay = _compute_backoff_delay(consec_failures)
            consec_failures += 1
            print(f"cc-connect 异常退出（code={rc}），{delay:.0f} 秒后自动重启……（Ctrl+C 停止）")
            if _wait_stop_or_timeout(stop_event, p["stop_cc_sup"], delay):
                return 0
        return 0
    finally:
        if cc_proc is not None and cc_proc.poll() is None:
            terminate_pid(cc_proc.pid, timeout=10.0, tree=True, proc=cc_proc)
            _remove_pid(p["pid_cc"], expected_pid=cc_proc.pid)
        _remove_pid(p["pid_start"], expected_pid=my_pid)
        _clear_stop_file(p["stop_cc_sup"])


def _cmd_start_bg_locked(project_dir):
    """Start bot daemons detached in the background (caller holds lifecycle/bot lock)."""
    p = _paths(project_dir)
    if _core_engine(p["root"]) == "native":
        ok, problems, _info = validate_config(p["root"], check_cc_bin=False, native_mode=True)
        if not ok:
            _print_validation_errors(problems)
            return 1
        sync_sandbox(p["root"], quiet=False)
        from hakimi.daemons import runner as _native_runner
        return _native_runner.start_native_bot(p["root"], foreground=False)

    ok, problems, info = validate_config(p["root"], check_cc_bin=True)
    if not ok:
        _print_validation_errors(problems)
        return 1

    sync_sandbox(p["root"], quiet=False)
    ws_ok, ws_sup_pid = _ensure_ws_guard_running(p["root"])
    if not ws_ok:
        return 1

    start_pid, cc_pid = _detect_running_cc(p["root"])
    if cc_pid or start_pid:
        details = []
        if cc_pid:
            details.append(f"cc-connect PID {cc_pid}")
        if start_pid:
            details.append(f"守护 PID {start_pid}")
        print(f"机器人已在后台运行中（{'，'.join(details)}），无需重复启动。")
        return 0

    _rotate_log_if_needed(p["cc_log"])
    _append_log_line(p["cc_log"], f"\n===== RESTART {_now_str()} (start-bg) =====")
    _clear_stop_file(p["stop_cc_sup"])

    py_bin = bot_env.resolve_python_bin(p["root"])
    runner_script = os.path.abspath(__file__)
    env = _build_project_env(p["root"], env_dict=info["env"])
    sup_proc = _spawn_detached(
        [py_bin, runner_script, "--project-dir", p["root"], "--supervise-cc"],
        cwd=p["root"],
        env=env,
        log_path=None,
    )

    def _cleanup_failed_supervisor(live_cc_pid=None):
        if sup_proc.poll() is None:
            terminate_pid(
                sup_proc.pid,
                timeout=8.0,
                tree=True,
                proc=sup_proc,
                stop_file=p["stop_cc_sup"],
            )
        _remove_pid(p["pid_start"], expected_pid=sup_proc.pid)
        _clear_stop_file(p["stop_cc_sup"])
        if live_cc_pid and file_lock.is_pid_alive(live_cc_pid):
            terminate_pid(
                live_cc_pid,
                timeout=5.0,
                tree=True,
                expected_role="cc-connect",
                expected_project_dir=p["root"],
            )
            _remove_pid(p["pid_cc"], expected_pid=live_cc_pid)

    # Wait up to 5s to verify supervisor + cc-connect come up and stay alive
    deadline = time.monotonic() + 5.0
    cc_seen_at = None
    cc_live_pid = None

    while time.monotonic() < deadline:
        if sup_proc.poll() is not None:
            print(f"后台守护进程启动后立即退出（code={sup_proc.returncode}），请查看日志：{p['cc_log']}", file=sys.stderr)
            tail = _read_tail_lines(p["cc_log"], count=15)
            if tail:
                print("--- 最近日志 ---", file=sys.stderr)
                for line in tail:
                    print(f"  {line}", file=sys.stderr)
            _cleanup_failed_supervisor(cc_live_pid)
            return 1

        cand_cc, _ = _is_managed_pid_alive(p["pid_cc"], role="cc-connect", project_dir=p["root"])
        if cand_cc:
            if cc_live_pid != cand_cc:
                cc_live_pid = cand_cc
                cc_seen_at = time.monotonic()
            elif cc_seen_at is not None and (time.monotonic() - cc_seen_at) >= 1.5:
                break
        elif cc_live_pid is not None and not file_lock.is_pid_alive(cc_live_pid):
            # cc-connect started then died immediately
            print(f"cc-connect 启动后立即异常退出，请查看日志：{p['cc_log']}", file=sys.stderr)
            tail = _read_tail_lines(p["cc_log"], count=15)
            if tail:
                print("--- 最近日志 ---", file=sys.stderr)
                for line in tail:
                    print(f"  {line}", file=sys.stderr)
            _cleanup_failed_supervisor(cc_live_pid)
            return 1
        time.sleep(0.25)

    final_cc, _ = _is_managed_pid_alive(p["pid_cc"], role="cc-connect", project_dir=p["root"])
    if sup_proc.poll() is not None or not final_cc:
        print(f"cc-connect 未能在 5 秒内保持存活，请查看日志：{p['cc_log']}", file=sys.stderr)
        tail = _read_tail_lines(p["cc_log"], count=15)
        if tail:
            print("--- 最近日志 ---", file=sys.stderr)
            for line in tail:
                print(f"  {line}", file=sys.stderr)
        _cleanup_failed_supervisor(final_cc or cc_live_pid)
        return 1

    print("机器人已在后台启动！")
    print(f"  cc-connect : PID {final_cc}（守护 PID {sup_proc.pid}）")
    print(f"  ws-guard   : 守护 PID {ws_sup_pid}")
    print(f"  日志文件   : {p['cc_log']}")
    print(f"  停止命令   : python bot_runner.py stop")
    return 0


def cmd_start_bg(project_dir):
    """Start ws-guard and cc-connect detached in the background (serialized by lifecycle.lock)."""
    p = _paths(project_dir)
    try:
        with file_lock.file_lock(p["lifecycle_lock"], exclusive=True, timeout=15.0):
            return _cmd_start_bg_locked(p["root"])
    except TimeoutError:
        print("另一个启动/重启操作正在进行中，等待锁超时，请稍后重试。", file=sys.stderr)
        return 1


def _cmd_stop_locked(project_dir):
    """Cleanly stop native daemons (hakimi-core/worker) AND legacy cc-connect/ws-guard."""
    p = _paths(project_dir)
    stopped_any = False

    # 0. Stop native Architecture B daemons if running (ensures clean switch in both directions)
    try:
        from hakimi.daemons import runner as _native_runner
        nat_res = _native_runner.stop_native_bot(p["root"], timeout=12.0)
        if nat_res.get("core"):
            print("hakimi-core 已停止")
            stopped_any = True
        if nat_res.get("worker"):
            print("hakimi-worker 已停止")
            stopped_any = True
    except Exception:
        pass

    # 1. Stop cc-connect supervisor first (wait longer than its 15s inner child stop)
    start_pid, start_meta = _is_managed_pid_alive(
        p["pid_start"], role="cc-supervisor", project_dir=p["root"]
    )
    if start_pid:
        terminate_pid(
            start_pid,
            timeout=18.0,
            tree=False,
            expected_meta=start_meta,
            expected_role="cc-supervisor",
            expected_project_dir=p["root"],
            stop_file=p["stop_cc_sup"],
        )
        stopped_any = True
    for orphan_sup in _find_orphan_cc_supervisor_pids(p["root"]):
        if orphan_sup != start_pid and file_lock.is_pid_alive(orphan_sup):
            terminate_pid(
                orphan_sup,
                timeout=15.0,
                tree=False,
                expected_role="cc-supervisor",
                expected_project_dir=p["root"],
                stop_file=p["stop_cc_sup"],
            )
            stopped_any = True
    _remove_pid(p["pid_start"])
    _clear_stop_file(p["stop_cc_sup"])

    # 2. Stop cc-connect by verified PID file
    cc_pid, cc_meta = _is_managed_pid_alive(
        p["pid_cc"], role="cc-connect", project_dir=p["root"]
    )
    cc_stopped = False
    if cc_pid:
        terminate_pid(
            cc_pid,
            timeout=15.0,
            tree=True,
            expected_meta=cc_meta,
            expected_role="cc-connect",
            expected_project_dir=p["root"],
        )
        cc_stopped = True
        stopped_any = True
    _remove_pid(p["pid_cc"])

    # 3. Stop any orphaned cc-connect for this project
    for orphan in _find_orphan_cc_pids(p["root"]):
        if file_lock.is_pid_alive(orphan):
            terminate_pid(
                orphan,
                timeout=15.0,
                tree=True,
                expected_role="cc-connect",
                expected_project_dir=p["root"],
            )
            cc_stopped = True
            stopped_any = True

    if cc_stopped or start_pid:
        print("cc-connect 已停止")
    else:
        print("cc-connect 未在运行")

    # 4. Stop ws-guard supervisor FIRST (wait longer than its 10s inner child stop)
    ws_sup_pid, ws_sup_meta = _is_managed_pid_alive(
        p["pid_ws_sup"], role="ws-guard-supervisor", project_dir=p["root"]
    )
    ws_stopped = False
    if ws_sup_pid:
        terminate_pid(
            ws_sup_pid,
            timeout=14.0,
            tree=False,
            expected_meta=ws_sup_meta,
            expected_role="ws-guard-supervisor",
            expected_project_dir=p["root"],
            stop_file=p["stop_ws_sup"],
        )
        ws_stopped = True
        stopped_any = True
    for orphan_ws_sup in _find_orphan_ws_supervisor_pids(p["root"]):
        if orphan_ws_sup != ws_sup_pid and file_lock.is_pid_alive(orphan_ws_sup):
            terminate_pid(
                orphan_ws_sup,
                timeout=12.0,
                tree=False,
                expected_role="ws-guard-supervisor",
                expected_project_dir=p["root"],
                stop_file=p["stop_ws_sup"],
            )
            ws_stopped = True
            stopped_any = True
    _remove_pid(p["pid_ws_sup"])
    _clear_stop_file(p["stop_ws_sup"])

    # 5. Stop ws-guard worker by verified PID file
    ws_worker_pid, ws_worker_meta = _is_managed_pid_alive(
        p["pid_ws_worker"], role="ws-guard-worker", project_dir=p["root"]
    )
    if ws_worker_pid:
        terminate_pid(
            ws_worker_pid,
            timeout=8.0,
            tree=True,
            expected_meta=ws_worker_meta,
            expected_role="ws-guard-worker",
            expected_project_dir=p["root"],
        )
        ws_stopped = True
        stopped_any = True
    _remove_pid(p["pid_ws_worker"])

    # 6. Stop any orphaned ws-guard worker for this project
    for orphan in _find_orphan_ws_guard_pids(p["root"]):
        if file_lock.is_pid_alive(orphan):
            terminate_pid(
                orphan,
                timeout=5.0,
                tree=True,
                expected_role="ws-guard-worker",
                expected_project_dir=p["root"],
            )
            ws_stopped = True
            stopped_any = True

    if ws_stopped:
        print("ws-guard 已停止")
    else:
        print("ws-guard 未在运行")

    if not stopped_any:
        print("（没有检测到需要停止的机器人后台进程）")
    return 0


def cmd_stop(project_dir):
    """Cleanly stop start supervisor, cc-connect (+ orphans), ws-guard supervisor & worker."""
    p = _paths(project_dir)
    try:
        with file_lock.file_lock(p["lifecycle_lock"], exclusive=True, timeout=20.0):
            return _cmd_stop_locked(p["root"])
    except TimeoutError:
        print("另一个启动/停止/重启操作正在进行中，等待锁超时，请稍后重试。", file=sys.stderr)
        return 1


def cmd_stop_all(project_dir):
    p = _paths(project_dir)
    try:
        with file_lock.file_lock(p["lifecycle_lock"], exclusive=True, timeout=20.0):
            rc1 = _cmd_stop_locked(p["root"])
            rc2 = _cmd_webui_locked(p["root"], "stop")
            return 0 if (rc1 == 0 and rc2 == 0) else 1
    except TimeoutError:
        print("另一个启动/停止/重启操作正在进行中，等待锁超时，请稍后重试。", file=sys.stderr)
        return 1


def cmd_restart(project_dir):
    p = _paths(project_dir)
    try:
        with file_lock.file_lock(p["lifecycle_lock"], exclusive=True, timeout=20.0):
            is_native = _core_engine(p["root"]) == "native"
            ok, problems, _ = validate_config(p["root"], check_cc_bin=not is_native, native_mode=is_native)
            if not ok:
                print("配置校验未通过，拒绝重启（避免停机后无法启动）：", file=sys.stderr)
                for item in problems:
                    print(f"  - {item}", file=sys.stderr)
                return 1
            _cmd_stop_locked(p["root"])
            time.sleep(1.0)
            return _cmd_start_bg_locked(p["root"])
    except TimeoutError:
        print("另一个启动/重启操作正在进行中，等待锁超时，请稍后重试。", file=sys.stderr)
        return 1


def cmd_restart_ws_guard(project_dir):
    """Restart ONLY ws-guard worker (or hot-reload hakimi-core in native mode)."""
    p = _paths(project_dir)
    if _core_engine(p["root"]) == "native":
        from hakimi.daemons import runner as _native_runner
        ok, msg = _native_runner.reload_native_core(p["root"])
        print(msg)
        return 0 if ok else 1
    os.makedirs(p["run_dir"], exist_ok=True)

    try:
        with file_lock.file_lock(p["lifecycle_lock"], exclusive=True, timeout=15.0):
            sup_pid, _ = _is_managed_pid_alive(
                p["pid_ws_sup"], role="ws-guard-supervisor", project_dir=p["root"]
            )
            if sup_pid:
                worker_pid, worker_meta = _is_managed_pid_alive(
                    p["pid_ws_worker"], role="ws-guard-worker", project_dir=p["root"]
                )
                killed = False
                if worker_pid:
                    terminate_pid(
                        worker_pid,
                        timeout=8.0,
                        tree=True,
                        expected_meta=worker_meta,
                        expected_role="ws-guard-worker",
                        expected_project_dir=p["root"],
                    )
                    _remove_pid(p["pid_ws_worker"], expected_pid=worker_pid)
                    killed = True
                elif os.name != "nt":
                    # Legacy bash supervisor without worker pid file: kill ONLY verified direct children
                    for child in _posix_child_pids(sup_pid):
                        terminate_pid(
                            child,
                            timeout=8.0,
                            tree=True,
                            expected_role="ws-guard-worker",
                            expected_project_dir=p["root"],
                        )
                        killed = True
                if killed:
                    print(
                        f"已结束旧的 ws-guard（守护进程 PID {sup_pid} 仍在运行），"
                        "将自动用最新配置拉起，cc-connect 会自动重连。"
                    )
                else:
                    print(
                        f"ws-guard 守护进程（PID {sup_pid}）正在运行，将自动拉起 ws-guard。"
                    )
                return 0

            # Supervisor not running: clear stale files/orphans and spawn detached supervisor
            _remove_pid(p["pid_ws_sup"])
            worker_pid, worker_meta = _is_managed_pid_alive(
                p["pid_ws_worker"], role="ws-guard-worker", project_dir=p["root"]
            )
            if worker_pid:
                terminate_pid(
                    worker_pid,
                    timeout=5.0,
                    tree=True,
                    expected_meta=worker_meta,
                    expected_role="ws-guard-worker",
                    expected_project_dir=p["root"],
                )
            _remove_pid(p["pid_ws_worker"])
            for orphan in _find_orphan_ws_guard_pids(p["root"]):
                terminate_pid(
                    orphan,
                    timeout=5.0,
                    tree=True,
                    expected_role="ws-guard-worker",
                    expected_project_dir=p["root"],
                )
            time.sleep(0.5)

            ok, _ = _ensure_ws_guard_running(p["root"])
            return 0 if ok else 1
    except TimeoutError:
        print("另一个启动/停止/重启操作正在进行中，等待锁超时，请稍后重试。", file=sys.stderr)
        return 1


# ---------------------------------------------------------------------------
# Subcommand: webui {start|stop|restart|status|fg|open}
# ---------------------------------------------------------------------------

def _webui_settings(project_dir):
    # WEBUI_HOST / WEBUI_PORT are blocked from bot.env overlay for bind-safety;
    # read strictly from process environment variables with loopback default.
    _ = project_dir
    host = (os.environ.get("WEBUI_HOST") or "127.0.0.1").strip() or "127.0.0.1"
    raw_port = (os.environ.get("WEBUI_PORT") or "8765").strip()
    port = _parse_port_int(raw_port, 8765)
    display_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    url = _safe_primitives.format_host_port_url("http", display_host, port)
    return host, port, display_host, url


def _read_webui_token(token_path):
    """Read local WebUI access token from data/run/webui.token if present and valid."""
    if not token_path or not os.path.isfile(token_path):
        return ""
    try:
        with open(token_path, "r", encoding="utf-8-sig") as f:
            tok = f.read().strip()
    except OSError:
        return ""
    if not tok or any(ch.isspace() or ord(ch) < 32 for ch in tok):
        return ""
    return tok


def _build_webui_open_url(base_url, token=""):
    if not token:
        return base_url
    sep = "&" if "?" in base_url else "?"
    return f"{base_url}{sep}{urllib.parse.urlencode({'token': token})}"


def _webui_env(project_dir):
    p = _paths(project_dir)
    env = _build_project_env(p["root"])
    # Allow running webui.server even when --project-dir points elsewhere
    if not os.path.isdir(os.path.join(p["root"], "webui")):
        cur_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = _SCRIPT_DIR + (os.pathsep + cur_pp if cur_pp else "")
    return env


def _cmd_webui_locked(project_dir, action):
    """Execute webui lifecycle action (mutating actions expect caller to hold lifecycle.lock)."""
    p = _paths(project_dir)
    os.makedirs(p["run_dir"], exist_ok=True)
    os.makedirs(p["data_dir"], exist_ok=True)

    host, port, display_host, url = _webui_settings(p["root"])
    pid_file = p["pid_webui"]
    log_file = p["webui_log"]

    def _running_pid():
        pid, meta = _is_managed_pid_alive(pid_file, role="webui", project_dir=p["root"])
        return pid, meta

    act = (action or "status").strip().lower()

    if act == "status":
        pid, _ = _running_pid()
        if not pid:
            orphans = _find_orphan_webui_pids(p["root"], port=port)
            if orphans:
                pid = orphans[0]
        if pid:
            reachable = _tcp_port_open(display_host, port, timeout=0.5)
            extra = "" if reachable else "（端口暂未就绪）"
            print(f"Web UI 运行中（PID {pid}）：{url}{extra}")
            return 0
        print("Web UI 未运行")
        return 1

    if act == "stop":
        pid, meta = _running_pid()
        stopped_pids = []
        if pid:
            terminate_pid(
                pid,
                timeout=6.0,
                tree=True,
                expected_meta=meta,
                expected_role="webui",
                expected_project_dir=p["root"],
            )
            stopped_pids.append(pid)
        _remove_pid(pid_file)
        for orphan in _find_orphan_webui_pids(p["root"], port=port):
            if orphan not in stopped_pids and file_lock.is_pid_alive(orphan):
                terminate_pid(
                    orphan,
                    timeout=6.0,
                    tree=True,
                    expected_role="webui",
                    expected_project_dir=p["root"],
                )
                stopped_pids.append(orphan)
        if not stopped_pids:
            print("Web UI 未在运行")
            return 0
        pid_desc = ", ".join(str(x) for x in stopped_pids)
        print(f"Web UI 已停止（原 PID {pid_desc}）")
        return 0

    if act == "start":
        pid, _ = _running_pid()
        if pid:
            print(f"Web UI 已在运行（PID {pid}）：{url}")
            return 0
        if _tcp_port_open(display_host, port, timeout=0.5):
            orphans = _find_orphan_webui_pids(p["root"], port=port)
            if orphans:
                print(f"Web UI 已在运行（PID {orphans[0]}）：{url}")
            else:
                print(f"端口 {display_host}:{port} 已在监听中（Web UI 可能已在运行，未重复启动）：{url}")
            return 0

        _rotate_log_if_needed(log_file)
        _append_log_line(log_file, f"\n===== START WEBUI {_now_str()} =====")
        py_bin = bot_env.resolve_python_bin(p["root"])
        proc = _spawn_detached(
            [py_bin, "-m", "webui.server", "--host", host, "--port", str(port)],
            cwd=p["root"],
            env=_webui_env(p["root"]),
            log_path=log_file,
        )
        _write_pid(pid_file, proc.pid, role="webui", project_dir=p["root"])

        for _ in range(20):
            if proc.poll() is not None:
                print(f"Web UI 启动失败，请查看日志：{log_file}", file=sys.stderr)
                for line in _read_tail_lines(log_file, count=20):
                    print(f"  {line}", file=sys.stderr)
                _remove_pid(pid_file, expected_pid=proc.pid)
                return 1
            if _tcp_port_open(display_host, port, timeout=0.3):
                print(f"Web UI 已启动（PID {proc.pid}）：{url}")
                print(f"日志文件：{log_file}")
                return 0
            time.sleep(0.25)

        print(f"Web UI 进程已启动（PID {proc.pid}），地址：{url}")
        return 0

    if act == "restart":
        _cmd_webui_locked(p["root"], "stop")
        return _cmd_webui_locked(p["root"], "start")

    if act == "fg":
        pid, _ = _running_pid()
        if not pid:
            orphans = _find_orphan_webui_pids(p["root"], port=port)
            if orphans:
                pid = orphans[0]
        if pid:
            print(f"后台 Web UI 已在运行（PID {pid}），请先执行 webui stop", file=sys.stderr)
            return 1
        if _tcp_port_open(display_host, port, timeout=0.5):
            print(f"端口 {display_host}:{port} 已被占用，无法前台启动 Web UI", file=sys.stderr)
            return 1
        py_bin = bot_env.resolve_python_bin(p["root"])
        print(f"前台运行 Web UI：{url}（Ctrl+C 退出）")
        proc = subprocess.Popen(
            [py_bin, "-m", "webui.server", "--host", host, "--port", str(port)],
            cwd=p["root"],
            env=_webui_env(p["root"]),
        )
        try:
            return proc.wait()
        except KeyboardInterrupt:
            terminate_pid(proc.pid, timeout=5.0, tree=True, proc=proc)
            return 0

    if act == "open":
        started_now = False
        pid, _ = _running_pid()
        if not pid and not _tcp_port_open(display_host, port, timeout=0.5):
            rc = _cmd_webui_locked(p["root"], "start")
            if rc != 0:
                return rc
            started_now = True
        else:
            print(f"Web UI 已在运行：{url}")

        token = _read_webui_token(p["webui_token"])
        if started_now and not token:
            wait_end = time.monotonic() + 1.5
            while time.monotonic() < wait_end:
                token = _read_webui_token(p["webui_token"])
                if token:
                    break
                time.sleep(0.15)
        open_url = _build_webui_open_url(url, token)
        try:
            webbrowser.open(open_url)
            if token:
                print(f"已在浏览器打开：{url}（已自动附带本地访问令牌）")
            else:
                print(f"已在浏览器打开：{url}")
        except Exception as exc:
            token_hint = f"（本地访问令牌见 {p['webui_token']}）" if token else ""
            print(f"无法自动打开浏览器（{exc}），请手动访问：{url}{token_hint}")
        return 0

    print(f"不支持的 webui 操作：{action}（支持：start|stop|restart|status|fg|open）", file=sys.stderr)
    return 1


def cmd_webui(project_dir, action):
    p = _paths(project_dir)
    act = (action or "status").strip().lower()
    if act in ("start", "stop", "restart", "open"):
        try:
            with file_lock.file_lock(p["webui_lock"], exclusive=True, timeout=15.0):
                return _cmd_webui_locked(p["root"], act)
        except TimeoutError:
            print("另一个 Web UI 启停操作正在进行中，等待锁超时，请稍后重试。", file=sys.stderr)
            return 1
    return _cmd_webui_locked(p["root"], act)


# ---------------------------------------------------------------------------
# Subcommand: napcat {up|down|status|logs}
# ---------------------------------------------------------------------------

def _napcat_ports(project_dir, env_cfg=None):
    p = _paths(project_dir)
    if env_cfg is None:
        env_cfg = parse_bot_env(p["env"])
    http_port = _port_from_url(env_cfg.get("NAPCAT_HTTP_URL"), 3000)
    ws_port = _port_from_url(env_cfg.get("NAPCAT_WS_URL"), 3001)
    webui_port = 6099
    if os.path.isfile(p["napcat_webui_json"]):
        try:
            with open(p["napcat_webui_json"], "r", encoding="utf-8-sig") as f:
                wj = json.load(f)
            if isinstance(wj, dict) and wj.get("port"):
                webui_port = int(wj["port"])
        except Exception:
            pass
    return http_port, ws_port, webui_port


def _detect_docker_compose(env):
    """Return compose command prefix (['docker', 'compose'] or ['docker-compose']) or None."""
    docker_bin = shutil.which("docker", path=env.get("PATH", ""))
    flags = bot_env.subprocess_creationflags(detached=False)
    if docker_bin:
        try:
            res = subprocess.run(
                [docker_bin, "compose", "version"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3.0,
                env=env,
                creationflags=flags,
            )
            if res.returncode == 0:
                return [docker_bin, "compose"]
        except Exception:
            pass
    dc_bin = shutil.which("docker-compose", path=env.get("PATH", ""))
    if dc_bin:
        return [dc_bin]
    return None


def _inspect_napcat_docker(env):
    """Inspect docker availability and napcat container state."""
    docker_bin = shutil.which("docker", path=env.get("PATH", ""))
    info = {
        "docker_installed": bool(docker_bin),
        "docker_running": False,
        "container_exists": False,
        "container_running": False,
        "status": "not_installed" if not docker_bin else "unknown",
        "image": "",
        "error": "",
    }
    if not docker_bin:
        return info

    flags = bot_env.subprocess_creationflags(detached=False)
    try:
        res = subprocess.run(
            [docker_bin, "inspect", "--format", "{{.State.Status}}\t{{.Config.Image}}", "napcat"],
            capture_output=True,
            text=True,
            timeout=3.0,
            env=env,
            creationflags=flags,
        )
        if res.returncode == 0 and res.stdout.strip():
            parts = res.stdout.strip().split("\t")
            st = parts[0].strip()
            img = parts[1].strip() if len(parts) > 1 else ""
            info.update({
                "docker_running": True,
                "container_exists": True,
                "container_running": st == "running",
                "status": st,
                "image": img,
            })
            return info
        err = (res.stderr or "").strip()
        if "No such object" in err or "Error: No such" in err:
            info.update({
                "docker_running": True,
                "container_exists": False,
                "status": "not_created",
            })
        else:
            info["status"] = "daemon_unavailable"
            info["error"] = err
    except subprocess.TimeoutExpired:
        info["status"] = "timeout"
        info["error"] = "docker inspect 超时"
    except Exception as exc:
        info["status"] = "error"
        info["error"] = str(exc)
    return info


def cmd_napcat(project_dir, action, tail=80, follow=False):
    p = _paths(project_dir)
    env_cfg = parse_bot_env(p["env"])
    # Pass only minimal OS/Docker vars + BOT_QQ_ID; never leak bot.env secrets to Docker.
    env = _build_docker_env(env_cfg)
    http_port, ws_port, webui_port = _napcat_ports(p["root"], env_cfg)

    act = (action or "status").strip().lower()
    compose_cmd = _detect_docker_compose(env)
    has_compose_file = os.path.isfile(p["compose"])

    def _print_native_ports():
        h_ok = _tcp_port_open("127.0.0.1", http_port)
        w_ok = _tcp_port_open("127.0.0.1", ws_port)
        u_ok = _tcp_port_open("127.0.0.1", webui_port)
        print("本机端口连通性：")
        print(f"  HTTP  (127.0.0.1:{http_port}) : {'已连通' if h_ok else '未连通'}")
        print(f"  WS    (127.0.0.1:{ws_port}) : {'已连通' if w_ok else '未连通'}")
        print(f"  WebUI (127.0.0.1:{webui_port}) : {'已连通' if u_ok else '未连通'}  (http://127.0.0.1:{webui_port}/webui/)")
        return h_ok, w_ok, u_ok

    if not compose_cmd or not has_compose_file:
        reason = "未检测到 Docker / docker compose" if not compose_cmd else f"找不到 {p['compose']}"
        print(f"提示：{reason}（若使用本机原生 NapCat，无需 Docker）。")
        h_ok, w_ok, u_ok = _print_native_ports()
        if act == "status":
            if h_ok or w_ok:
                print("检测到本机原生 NapCat 正在运行。")
                return 0
            print("当前未检测到运行中的 NapCat。请启动原生 NapCat，或安装 OrbStack / Docker Desktop 后运行 napcat up。")
            return 1
        print("无法通过 Docker 执行该操作；请直接管理本机原生 NapCat，或安装 Docker 后重试。", file=sys.stderr)
        return 1

    base = compose_cmd + ["-f", p["compose"]]

    if act == "up":
        print("正在通过 Docker 启动 NapCat 容器……")
        res = subprocess.run(base + ["up", "-d"], cwd=p["root"], env=env)
        if res.returncode == 0:
            print(f"NapCat 容器已启动。WebUI 地址：http://127.0.0.1:{webui_port}/webui/")
        return res.returncode

    if act == "down":
        print("正在停止并移除 NapCat 容器（登录态和配置保留在 napcat/ 目录）……")
        res = subprocess.run(base + ["down"], cwd=p["root"], env=env)
        return res.returncode

    if act == "status":
        dinfo = _inspect_napcat_docker(env)
        if dinfo["docker_running"]:
            print(f"Docker 状态：正常 | 容器 napcat：{dinfo['status']}" + (f" ({dinfo['image']})" if dinfo["image"] else ""))
        else:
            print(f"Docker 引擎未运行或不可访问：{dinfo['error'] or dinfo['status']}")
        h_ok, w_ok, _ = _print_native_ports()
        return 0 if (dinfo["container_running"] or (h_ok and w_ok)) else 1

    if act == "logs":
        cmd = base + ["logs", "--tail", str(max(1, int(tail or 80)))]
        if follow:
            cmd.append("-f")
        try:
            res = subprocess.run(cmd, cwd=p["root"], env=env)
            return res.returncode
        except KeyboardInterrupt:
            return 0

    print(f"不支持的 napcat 操作：{action}（支持：up|down|status|logs）", file=sys.stderr)
    return 1


# ---------------------------------------------------------------------------
# Subcommand: status [--json]
# ---------------------------------------------------------------------------

def collect_status(project_dir):
    """Gather structured runtime status for processes and local ports."""
    p = _paths(project_dir)
    env_cfg = parse_bot_env(p["env"])
    toml_cfg = parse_config_toml(p["config"])

    ws_sup_pid, _ = _is_managed_pid_alive(p["pid_ws_sup"], role="ws-guard-supervisor", project_dir=p["root"])
    ws_sup_alive = bool(ws_sup_pid)
    ws_worker_pid, _ = _is_managed_pid_alive(p["pid_ws_worker"], role="ws-guard-worker", project_dir=p["root"])
    ws_worker_alive = bool(ws_worker_pid)
    if not ws_worker_alive:
        orphans = _find_orphan_ws_guard_pids(p["root"])
        if orphans:
            ws_worker_pid = orphans[0]
            ws_worker_alive = True

    start_pid, cc_pid = _detect_running_cc(p["root"])
    webui_host, webui_port, webui_disp_host, webui_url = _webui_settings(p["root"])
    webui_pid, _ = _is_managed_pid_alive(p["pid_webui"], role="webui", project_dir=p["root"])
    webui_alive = bool(webui_pid)
    if not webui_alive:
        webui_orphans = _find_orphan_webui_pids(p["root"], port=webui_port)
        if webui_orphans:
            webui_pid = webui_orphans[0]
            webui_alive = True

    napcat_http_port, napcat_ws_port, napcat_webui_port = _napcat_ports(p["root"], env_cfg)
    ws_guard_port = _parse_port_int(env_cfg.get("GUARD_LISTEN_PORT"), 3002)
    cc_mgmt_port = _parse_port_int((toml_cfg.get("[management]") or {}).get("port"), 9820)
    core_api_port = _parse_port_int(env_cfg.get("CORE_API_PORT"), 9820)

    try:
        from hakimi.daemons import runner as _native_runner
        nat = _native_runner.native_status(p["root"])
    except Exception:
        nat = {
            "engine": "cc_connect",
            "core": {"running": False, "pid": None, "api_port": core_api_port, "api_reachable": False},
            "worker": {"running": False, "pid": None},
        }

    ports = {
        "napcat_http": {"port": napcat_http_port, "reachable": _tcp_port_open("127.0.0.1", napcat_http_port)},
        "napcat_ws": {"port": napcat_ws_port, "reachable": _tcp_port_open("127.0.0.1", napcat_ws_port)},
        "napcat_webui": {"port": napcat_webui_port, "reachable": _tcp_port_open("127.0.0.1", napcat_webui_port)},
        "ws_guard": {"port": ws_guard_port, "reachable": _tcp_port_open("127.0.0.1", ws_guard_port)},
        "cc_management": {"port": cc_mgmt_port, "reachable": _tcp_port_open("127.0.0.1", cc_mgmt_port)},
        "core_api": {"port": core_api_port, "reachable": bool(nat["core"].get("api_reachable"))},
        "webui": {"port": webui_port, "reachable": _tcp_port_open(webui_disp_host, webui_port)},
    }

    return {
        "timestamp": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "project_dir": p["root"],
        "core_engine": nat.get("engine", "cc_connect"),
        "processes": {
            "hakimi_core": nat["core"],
            "hakimi_worker": nat["worker"],
            "ws_guard": {
                "running": bool(ws_worker_alive or ws_sup_alive),
                "supervisor_running": ws_sup_alive,
                "supervisor_pid": ws_sup_pid if ws_sup_alive else None,
                "worker_running": ws_worker_alive,
                "worker_pid": ws_worker_pid if ws_worker_alive else None,
            },
            "cc_connect": {
                "running": bool(cc_pid is not None),
                "pid": cc_pid,
                "supervisor_running": bool(start_pid is not None),
                "supervisor_pid": start_pid,
            },
            "webui": {
                "running": webui_alive,
                "pid": webui_pid if webui_alive else None,
                "host": webui_host,
                "port": webui_port,
                "url": webui_url,
            },
        },
        "ports": ports,
    }


def cmd_status(project_dir, as_json=False):
    st = collect_status(project_dir)
    if as_json:
        print(json.dumps(st, ensure_ascii=False, indent=2))
        return 0

    procs = st["processes"]
    ports = st["ports"]

    ws = procs["ws_guard"]
    cc = procs["cc_connect"]
    wu = procs["webui"]

    def _badge(ok_flag):
        return "[运行中]" if ok_flag else "[未运行]"

    def _port_badge(ok_flag):
        return "已连通" if ok_flag else "未连通"

    print("==========================================")
    print("  QQ 机器人运行状态")
    print("==========================================")
    print(f"项目目录: {st['project_dir']}  (引擎: {st.get('core_engine', 'cc_connect')})")
    print("")
    print("【核心进程】")
    hc = procs.get("hakimi_core") or {}
    hw = procs.get("hakimi_worker") or {}
    if st.get("core_engine") == "native" or hc.get("running") or hw.get("running"):
        print(
            f"  hakimi-core   {_badge(hc.get('running'))}  "
            f"PID: {hc.get('pid') or '-'}  |  Control API: 127.0.0.1:{hc.get('api_port', 9820)}"
        )
        print(
            f"  hakimi-worker {_badge(hw.get('running'))}  "
            f"PID: {hw.get('pid') or '-'}"
        )
    if st.get("core_engine") != "native" or ws["running"] or cc["running"]:
        print(
            f"  ws-guard   {_badge(ws['running'])}  "
            f"守护 PID: {ws['supervisor_pid'] or '-'}  |  worker PID: {ws['worker_pid'] or '-'}"
        )
        print(
            f"  cc-connect {_badge(cc['running'])}  "
            f"进程 PID: {cc['pid'] or '-'}  |  守护 PID: {cc['supervisor_pid'] or '-'}"
        )
    print(
        f"  Web UI     {_badge(wu['running'])}  "
        f"进程 PID: {wu['pid'] or '-'}  |  地址: {wu['url']}"
    )
    print("")
    print("【本地端口连通性】")
    port_rows = [
        ("NapCat HTTP API", "napcat_http"),
        ("NapCat WebSocket", "napcat_ws"),
        ("NapCat WebUI", "napcat_webui"),
        ("ws-guard 代理", "ws_guard"),
        ("cc-connect 管理", "cc_management"),
        ("机器人 Web UI", "webui"),
    ]
    for label, key in port_rows:
        item = ports[key]
        print(f"  {label:<16} 127.0.0.1:{item['port']:<5}  {_port_badge(item['reachable'])}")
    print("==========================================")
    return 0


# ---------------------------------------------------------------------------
# Subcommand: doctor
# ---------------------------------------------------------------------------

def _probe_version(cmd, env, timeout=5.0):
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            creationflags=bot_env.subprocess_creationflags(detached=False),
        )
        out = (res.stdout or res.stderr or "").strip()
        first_line = out.splitlines()[0].strip() if out else ""
        return res.returncode == 0, first_line
    except Exception as exc:
        return False, str(exc)


def _is_same_python_env(py_bin):
    """Compare interpreter by abspath + sys.prefix (NOT realpath) so .venv symlinks probe accurately."""
    if not py_bin or not sys.executable:
        return False
    abs_target = os.path.normcase(os.path.abspath(py_bin))
    abs_cur = os.path.normcase(os.path.abspath(sys.executable))
    if abs_target != abs_cur:
        return False
    target_prefix = os.path.dirname(os.path.dirname(abs_target))
    has_venv_cfg = os.path.isfile(os.path.join(target_prefix, "pyvenv.cfg"))
    cur_prefix = os.path.normcase(os.path.abspath(sys.prefix))
    if has_venv_cfg:
        return target_prefix == cur_prefix
    cur_base = os.path.normcase(os.path.abspath(getattr(sys, "base_prefix", sys.prefix)))
    return cur_prefix == cur_base


def _check_pillow(py_bin, env):
    if _is_same_python_env(py_bin):
        try:
            import PIL  # noqa: F401
            return True, getattr(PIL, "__version__", "已安装")
        except Exception:
            return False, ""
    ok, out = _probe_version(
        [py_bin, "-c", "import PIL; print(getattr(PIL, '__version__', 'ok'))"],
        env=env,
        timeout=4.0,
    )
    return ok, out if ok else ""


def _probe_python_version(py_bin, env):
    if _is_same_python_env(py_bin):
        v = sys.version_info
        return (v.major, v.minor, v.micro), f"{v.major}.{v.minor}.{v.micro}"
    ok, out = _probe_version(
        [py_bin, "-c", "import sys; v=sys.version_info; print(f'{v.major}.{v.minor}.{v.micro}')"],
        env=env,
        timeout=4.0,
    )
    if ok and out:
        m = re.match(r"^([0-9]+)\.([0-9]+)\.([0-9]+)", out.strip())
        if m:
            tup = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
            return tup, f"{tup[0]}.{tup[1]}.{tup[2]}"
    return None, out or "未知"


def _check_bot_agy_home(raw_value, project_dir=None):
    """Return ``(tag, detail, next_step)`` for the doctor line about ``BOT_AGY_HOME``."""
    proj = bot_env.PROJECT_DIR if project_dir is None else project_dir
    home, reason = bot_env.validate_bot_agy_home(raw_value, project_dir=proj)
    if not home and not reason:
        return "INFO", "未启用（与你自己的 agy 共用 ~/.gemini）", ""
    if reason:
        return (
            "WARN",
            f"BOT_AGY_HOME 写法无效（{reason}），已按未启用处理（与你自己的 agy 共用 ~/.gemini）",
            "把 bot.env 里的 BOT_AGY_HOME 改成绝对路径或以 ~ 开头的独立目录，例如 ~/.gemini-hajimi",
        )
    cli_dir = os.path.join(home, "antigravity-cli")
    if not os.path.lexists(home):
        return "WARN", f"{home}（目录还不存在，机器人下次启动会话时会自动创建）", ""
    if not os.path.isdir(home):
        return "FAIL", f"{home}（不是目录）", "BOT_AGY_HOME 指向的不是目录，请换一个路径或清空"
    if os.path.lexists(cli_dir) and not os.path.isdir(cli_dir):
        return "FAIL", f"{cli_dir}（不是目录）", "BOT_AGY_HOME 下的 antigravity-cli 不是目录，请排查或换一个路径"
    blocked = [d for d in (home, cli_dir) if os.path.isdir(d) and not os.access(d, os.R_OK | os.W_OK | os.X_OK)]
    if blocked:
        return "FAIL", f"{blocked[0]}（不可写）", "修复 BOT_AGY_HOME 目录的权限，或清空 BOT_AGY_HOME 后重启"
    if not os.path.isfile(os.path.join(cli_dir, "settings.json")):
        return "WARN", f"{home}（可写，但缺少 antigravity-cli/settings.json，默认模型可能不对）", ""
    return "OK", f"{home}（目录、settings.json 都在，可写）", ""


def _is_pinned_agy_bin(agy_bin, bot_agy_home):
    """Return True if resolved ``agy_bin`` resides strictly inside ``<bot_agy_home>/bin/``."""
    if not agy_bin or not bot_agy_home:
        return False
    try:
        bin_dir = os.path.normcase(os.path.realpath(os.path.expanduser(os.path.join(bot_agy_home, "bin"))))
        cand_real = os.path.normcase(os.path.realpath(os.path.expanduser(agy_bin)))
        if cand_real != bin_dir and os.path.commonpath([cand_real, bin_dir]) == bin_dir:
            return True
    except (OSError, ValueError):
        return False
    return False


def _extract_exec_target_from_script(script_path):
    """If ``script_path`` is a small shim doing ``[AGY_CLI_DISABLE_AUTO_UPDATE=...] exec <bin> "$@"``, return target path."""
    try:
        st = os.stat(script_path)
        if st.st_size <= 0 or st.st_size > 16384:
            return ""
        with open(script_path, "rb") as f:
            raw = f.read(16384)
    except OSError:
        return ""

    text = raw.decode("utf-8", errors="replace")
    low_ext = os.path.splitext(script_path)[1].lower()

    # Windows .cmd/.bat launcher generated by pin-agy (prevents recursive re-pinning)
    if low_ext in (".cmd", ".bat"):
        for line in text.splitlines():
            s = line.strip()
            if not s or s.lower().startswith(("rem ", "@echo", "set ")):
                continue
            m = re.match(r'^"([^"\r\n]+)"\s+%\*\s*$', s)
            if m:
                cand = os.path.expanduser(m.group(1))
                if not os.path.isabs(cand):
                    cand = os.path.join(os.path.dirname(script_path), cand)
                if _is_executable(cand):
                    return os.path.realpath(cand)
        return ""

    if not raw.startswith(b"#!"):
        return ""

    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            tokens = shlex.split(s, comments=True)
        except ValueError:
            continue
        if not tokens:
            continue
        # Only unwrap lines whose prefix before `exec` is empty or pure AGY_CLI_DISABLE_AUTO_UPDATE=...
        idx = 0
        while idx < len(tokens) and tokens[idx].startswith("AGY_CLI_DISABLE_AUTO_UPDATE="):
            idx += 1
        if idx >= len(tokens) or tokens[idx] != "exec":
            continue
        j = idx + 1
        while j < len(tokens):
            if tokens[j] == "--":
                j += 1
                break
            if tokens[j] == "-a":
                j += 2
                continue
            if tokens[j] in ("-c", "-l"):
                j += 1
                continue
            break
        if j >= len(tokens):
            continue
        # Only unwrap when trailing args are empty or pure pass-through ($@ / $*)
        rest = tokens[j + 1 :]
        if any(r not in ("$@", "$*") for r in rest):
            continue
        cand = os.path.expanduser(tokens[j])
        if not os.path.isabs(cand):
            cand = os.path.join(os.path.dirname(script_path), cand)
        if _is_executable(cand):
            return os.path.realpath(cand)
    return ""


def _resolve_real_agy_binary(source_path):
    """Resolve symlinks and simple ``exec`` wrapper scripts (e.g. Homebrew cask shim) to the real binary."""
    cur = os.path.realpath(os.path.expanduser(str(source_path)))
    seen = {cur}
    for _ in range(4):
        nxt = _extract_exec_target_from_script(cur)
        if not nxt or nxt in seen:
            break
        seen.add(nxt)
        cur = nxt
    return cur


def _extract_version_tag(ver_str):
    """Extract a filesystem-safe version label from ``agy --version`` output."""
    s = str(ver_str or "").strip()
    m = re.search(r"(\d+(?:\.\d+)+(?:[-+._][A-Za-z0-9]+)*)", s)
    raw = m.group(1) if m else "pinned"
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", raw).strip(".-")
    return (safe[:48] or "pinned")


def _file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _copy_binary_atomic(src_path, dst_path):
    """Atomically copy ``src_path`` to ``dst_path`` (0o755); return True if copied, False if unchanged."""
    src_size = os.path.getsize(src_path)
    if os.path.isfile(dst_path) and not os.path.islink(dst_path):
        try:
            if os.path.getsize(dst_path) == src_size and _file_sha256(dst_path) == _file_sha256(src_path):
                if os.name != "nt":
                    os.chmod(dst_path, 0o755)
                return False
        except OSError:
            pass

    parent = os.path.dirname(os.path.abspath(dst_path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".pin_agy_", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "wb") as fout, open(src_path, "rb") as fin:
            shutil.copyfileobj(fin, fout, 1024 * 1024)
            fout.flush()
            os.fsync(fout.fileno())
        if os.name != "nt":
            os.chmod(tmp_path, 0o755)
        file_lock.atomic_replace(tmp_path, dst_path)
        if os.name != "nt":
            os.chmod(dst_path, 0o755)
        return True
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _friendly_tilde_path(path):
    home = os.path.expanduser("~")
    if home and len(home) > 1:
        norm_home = os.path.normcase(os.path.abspath(home))
        norm_path = os.path.normcase(os.path.abspath(path))
        if norm_path.startswith(norm_home + os.sep):
            rel = os.path.abspath(path)[len(os.path.abspath(home)) + 1 :]
            return "~" + os.sep + rel
    return path


def cmd_pin_agy(project_dir, home_override=None, agy_bin_override=None):
    """Copy the verified ``agy`` binary into ``<BOT_AGY_HOME>/bin/`` with an auto-update-disabled launcher.

    Never modifies ``bot.env`` automatically; prints the recommended ``AGY_BIN=...`` line instead.
    """
    p = _paths(project_dir)
    env_cfg = parse_bot_env(p["env"])
    env = _build_project_env(p["root"], env_dict=env_cfg)

    if home_override is not None:
        raw_home = home_override
    else:
        raw_home = env_cfg.get("BOT_AGY_HOME", "") or os.environ.get("BOT_AGY_HOME", "")
    home, home_err = bot_env.validate_bot_agy_home(raw_home, project_dir=p["root"])
    if home_err:
        print(f"[ERROR] BOT_AGY_HOME 无效（{home_err}），已拒绝执行版本固定。", file=sys.stderr)
        return 2
    if not home:
        print(
            "[ERROR] 未设置 BOT_AGY_HOME 且未传入 --home；为避免写入默认 ~/.gemini，请先指定独立目录（例如 --home ~/.gemini-hajimi）。",
            file=sys.stderr,
        )
        return 2

    if agy_bin_override is not None:
        raw_override = str(agy_bin_override)
        if not raw_override.strip() or any(ch in raw_override for ch in ("\x00", "\r", "\n")):
            print("[ERROR] --agy-bin 参数无效", file=sys.stderr)
            return 2
        cand_override = os.path.expanduser(raw_override.strip())
        if _is_executable(cand_override):
            source_agy = cand_override
        elif os.sep not in raw_override and "/" not in raw_override and "\\" not in raw_override:
            which_agy = shutil.which(raw_override.strip(), path=env.get("PATH", ""))
            if which_agy and _is_executable(which_agy):
                source_agy = which_agy
            else:
                print("[ERROR] 找不到 --agy-bin 指定的可执行文件", file=sys.stderr)
                return 1
        else:
            print("[ERROR] 找不到 --agy-bin 指定的可执行文件", file=sys.stderr)
            return 1
    else:
        explicit_agy = env_cfg.get("AGY_BIN", "").strip()
        source_agy = bot_env.resolve_agy_bin(explicit=explicit_agy)
        if not _is_executable(source_agy):
            which_agy = shutil.which(source_agy, path=env.get("PATH", ""))
            if which_agy and _is_executable(which_agy):
                source_agy = which_agy
            else:
                print(f"[ERROR] 找不到可执行的源 agy：{source_agy}", file=sys.stderr)
                return 1

    real_bin = _resolve_real_agy_binary(source_agy)
    if not _is_executable(real_bin):
        print("[ERROR] 解析后的 agy 二进制不可执行", file=sys.stderr)
        return 1

    probe_env = bot_env.build_sandbox_subprocess_env(
        extra={"AGY_CLI_DISABLE_AUTO_UPDATE": "true"}
    )
    ver_ok, ver_str = _probe_version([real_bin, "--version"], env=probe_env, timeout=10.0)
    ver_tag = _extract_version_tag(ver_str if ver_ok else "")

    bin_dir = os.path.join(home, "bin")
    try:
        os.makedirs(bin_dir, exist_ok=True)
    except OSError as exc:
        print(f"[ERROR] 创建固定目录失败：{exc.strerror or type(exc).__name__}", file=sys.stderr)
        return 1

    if os.name == "nt":
        _, ext = os.path.splitext(real_bin)
        bin_ext = ext if ext.lower() in (".exe", ".cmd", ".bat", ".com") else ".exe"
        dst_bin = os.path.join(bin_dir, f"antigravity-{ver_tag}{bin_ext}")
        launcher_path = os.path.join(bin_dir, "agy-pinned.cmd")
    else:
        dst_bin = os.path.join(bin_dir, f"antigravity-{ver_tag}")
        launcher_path = os.path.join(bin_dir, "agy-pinned")

    # Avoid self-overwriting if dst_bin is already the exact same non-symlink file
    same_target = False
    if os.path.exists(dst_bin) and not os.path.islink(dst_bin):
        try:
            same_target = os.path.samefile(real_bin, dst_bin)
        except OSError:
            same_target = os.path.normcase(os.path.realpath(real_bin)) == os.path.normcase(os.path.realpath(dst_bin))

    if same_target:
        copied = False
    else:
        try:
            copied = _copy_binary_atomic(real_bin, dst_bin)
        except OSError as exc:
            print(f"[ERROR] 复制 agy 二进制失败：{exc.strerror or type(exc).__name__}", file=sys.stderr)
            return 1

    try:
        if os.name == "nt":
            if any(ch in dst_bin for ch in ('"', "\r", "\n", "%")):
                print("[ERROR] 目标路径包含 Windows 批处理不支持的字符", file=sys.stderr)
                return 1
            launcher_text = (
                "@echo off\r\n"
                "rem Pinned Antigravity CLI launcher generated by bot_runner.py pin-agy\r\n"
                f"rem Version: {ver_tag}\r\n"
                'set "AGY_CLI_DISABLE_AUTO_UPDATE=true"\r\n'
                f'"{dst_bin}" %*\r\n'
            )
            bot_env.atomic_write_text(launcher_path, launcher_text)
        else:
            launcher_text = (
                "#!/bin/sh\n"
                "# Pinned Antigravity CLI launcher generated by bot_runner.py pin-agy\n"
                f"# Version: {ver_tag}\n"
                f'AGY_CLI_DISABLE_AUTO_UPDATE="true" exec {shlex.quote(dst_bin)} "$@"\n'
            )
            bot_env.atomic_write_text(launcher_path, launcher_text, mode=0o755)
    except OSError as exc:
        print(f"[ERROR] 写入启动脚本失败：{exc.strerror or type(exc).__name__}", file=sys.stderr)
        return 1

    suggested = bot_env.format_env_value(_friendly_tilde_path(launcher_path))
    action_label = "已复制固定版本二进制" if copied else "目标二进制已存在且内容一致（未重复复制）"
    print("==========================================")
    print("  Antigravity CLI 版本固定 (pin-agy)")
    print("==========================================")
    print(f"  版本标签: {ver_tag}{(' (' + ver_str + ')') if (ver_ok and ver_str) else ''}")
    print(f"  固定文件: {dst_bin}（{action_label}）")
    print(f"  启动脚本: {launcher_path}（已禁用自动更新）")
    print("")
    print("注意：本命令不会自动修改 bot.env。")
    print("请确认无误后在 bot.env 中设置并重启机器人：")
    print(f"  AGY_BIN={suggested}")
    print("==========================================")
    return 0


def cmd_doctor(project_dir):
    """Run friendly, comprehensive Chinese diagnostics across environment & runtime."""
    p = _paths(project_dir)
    env_cfg = parse_bot_env(p["env"])
    env = _build_project_env(p["root"], env_dict=env_cfg)
    docker_env = _build_docker_env(env_cfg)

    py_bin = bot_env.resolve_python_bin(p["root"])
    venv_dir = os.path.join(p["root"], ".venv")
    venv_active = os.path.normcase(os.path.abspath(py_bin)).startswith(
        os.path.normcase(os.path.abspath(venv_dir))
    )
    py_ver_tup, py_ver_str = _probe_python_version(py_bin, env)
    py_ok = bool(py_ver_tup is not None and py_ver_tup[:2] >= (3, 9))

    next_steps = []
    core_ok = True

    def _line(tag, title, detail):
        print(f"  [{tag}] {title}: {detail}")

    print("==========================================")
    print("  QQ 机器人环境与配置自检 (doctor)")
    print("==========================================")
    print(f"项目目录: {p['root']}")
    print("")

    # 1. OS & Python
    os_name = f"{platform.system()} {platform.release()} ({platform.machine()})"
    venv_note = "已启用项目 .venv" if venv_active else ("存在 .venv 但当前未激活" if os.path.isdir(venv_dir) else "使用系统 Python（未创建 .venv）")
    _line("OK" if py_ok else "FAIL", "1. 系统与 Python", f"{os_name} | Python {py_ver_str} | {venv_note}")
    print(f"       解释器路径: {py_bin}")
    if not py_ok:
        core_ok = False
        next_steps.append("请安装 Python 3.9 及以上版本后重试。")

    # 2. Optional Pillow
    pil_ok, pil_ver = _check_pillow(py_bin, env)
    if pil_ok:
        _line("OK", "2. 可选依赖 Pillow", f"已安装 (v{pil_ver})，支持 GIF 动图表情包抽帧识别")
    else:
        _line("WARN", "2. 可选依赖 Pillow", "未安装（不影响核心聊天，但无法识别 GIF 动图表情包）")
        next_steps.append(f"如需识别 GIF 动图表情包，可安装 Pillow：\"{py_bin}\" -m pip install \"Pillow>=10.4,<12\"")

    # 3. agy CLI
    explicit_agy = env_cfg.get("AGY_BIN", "").strip()
    agy_bin = bot_env.resolve_agy_bin(explicit=explicit_agy)
    agy_found = _is_executable(agy_bin)
    if not agy_found:
        which_agy = shutil.which(agy_bin, path=env.get("PATH", ""))
        if which_agy and _is_executable(which_agy):
            agy_bin = which_agy
            agy_found = True
    bot_home_valid, _ = bot_env.validate_bot_agy_home(
        env_cfg.get("BOT_AGY_HOME", ""), project_dir=p["root"]
    )
    if agy_found:
        ver_ok, ver_str = _probe_version([agy_bin, "--version"], env=env, timeout=5.0)
        ver_note = ver_str if ver_ok and ver_str else "已找到可执行文件"
        pin_note = (
            "（已固定版本）"
            if (explicit_agy and bot_home_valid and _is_pinned_agy_bin(agy_bin, bot_home_valid))
            else ""
        )
        _line("OK", "3. Antigravity CLI (agy)", f"{agy_bin} ({ver_note}){pin_note}")
    else:
        core_ok = False
        _line("FAIL", "3. Antigravity CLI (agy)", f"未找到可执行文件（当前解析：{agy_bin}）")
        next_steps.append("请先安装 Antigravity CLI (agy) 并完成登录，然后检查 bot.env 中的 AGY_BIN。")

    # 4. cc-connect binary
    cc_bin = bot_env.resolve_cc_connect_bin(p["root"])
    cc_found = _is_executable(cc_bin)
    if cc_found:
        ver_ok, ver_str = _probe_version([cc_bin, "--version"], env=env, timeout=5.0)
        ver_note = ver_str if ver_ok and ver_str else "已找到可执行文件"
        _line("OK", "4. cc-connect 二进制", f"{cc_bin} ({ver_note})")
    else:
        core_ok = False
        _line("FAIL", "4. cc-connect 二进制", f"未找到可执行文件（期望位置：{cc_bin}）")
        next_steps.append("请运行安装脚本下载/编译 patched cc-connect 到 .tools/ 目录，或确保 cc-connect 在 PATH 中。")

    # 5. bot.env + config.toml consistency
    cfg_ok, cfg_problems, _ = validate_config(p["root"], check_cc_bin=False)
    if cfg_ok:
        _line(
            "OK",
            "5. 配置文件一致性",
            f"bot.env 与 config.toml 校验通过（机器人 QQ {env_cfg.get('BOT_QQ_ID', '-')}，Token {_mask_secret(env_cfg.get('NAPCAT_TOKEN'))}）",
        )
    else:
        core_ok = False
        _line("FAIL", "5. 配置文件一致性", f"发现 {len(cfg_problems)} 项问题：")
        for prob in cfg_problems:
            print(f"       - {prob}")
        next_steps.append("运行配置向导生成或修复配置：python setup_wizard.py")

    # 6. Persona & chat-sandbox sync
    ws_md = p["workspace_gemini"]
    sb_md = p["sandbox_gemini"]
    if not os.path.isfile(ws_md):
        _line("WARN", "6. 人设与沙箱同步", f"缺少 {ws_md}（将无法加载自定义人设）")
    elif not os.path.isfile(sb_md):
        _line("WARN", "6. 人设与沙箱同步", "缺少 chat-sandbox/GEMINI.md（尚未同步）")
        next_steps.append("同步人设到沙箱目录：python bot_runner.py sync-sandbox")
    else:
        try:
            want_bytes, want_agent_bytes = _compile_sandbox_artifacts(p["root"], ws_md)
            with open(sb_md, "rb") as f2:
                synced = want_bytes == f2.read()
            agent_md = os.path.join(p["sandbox_dir"], ".agents", "agents", "hajimi-chat.md")
            if want_agent_bytes:
                if os.path.isfile(agent_md):
                    with open(agent_md, "rb") as fa:
                        agent_synced = want_agent_bytes == fa.read()
                else:
                    agent_synced = False
            else:
                agent_synced = True
        except OSError:
            synced = False
            agent_synced = False
        extra_files = []
        try:
            extra_files = [
                name for name in os.listdir(p["sandbox_dir"])
                if name != "GEMINI.md" and not name.startswith(".")
            ]
        except OSError:
            pass
        if synced and agent_synced and not extra_files:
            _line("OK", "6. 人设与沙箱同步", "chat-sandbox/GEMINI.md 与精简 Agent（hajimi-chat.md）已与人设原稿及当前插件配置同步，沙箱洁净")
        else:
            msgs = []
            if not synced:
                msgs.append("GEMINI.md 内容不一致")
                next_steps.append("同步人设到沙箱目录：python bot_runner.py sync-sandbox")
            if not agent_synced:
                msgs.append("hajimi-chat.md 未同步")
                if "同步人设到沙箱目录：python bot_runner.py sync-sandbox" not in next_steps:
                    next_steps.append("同步人设到沙箱目录：python bot_runner.py sync-sandbox")
            if extra_files:
                msgs.append(f"沙箱存在多余文件：{', '.join(extra_files[:5])}")
            _line("WARN", "6. 人设与沙箱同步", "；".join(msgs))

    # 7. Docker & NapCat reachability
    dinfo = _inspect_napcat_docker(docker_env)
    http_port, ws_port, webui_port = _napcat_ports(p["root"], env_cfg)
    h_ok = _tcp_port_open("127.0.0.1", http_port)
    w_ok = _tcp_port_open("127.0.0.1", ws_port)
    u_ok = _tcp_port_open("127.0.0.1", webui_port)

    if dinfo["container_running"]:
        docker_desc = f"Docker 容器 napcat 运行中"
    elif dinfo["docker_running"]:
        docker_desc = f"Docker 已就绪（napcat 容器状态：{dinfo['status']}）"
    elif dinfo["docker_installed"]:
        docker_desc = "已安装 Docker，但后台服务未启动"
    else:
        docker_desc = "未安装 Docker（若使用本机原生 NapCat 属正常）"

    port_desc = (
        f"HTTP({http_port}):{'通' if h_ok else '断'} / "
        f"WS({ws_port}):{'通' if w_ok else '断'} / "
        f"WebUI({webui_port}):{'通' if u_ok else '断'}"
    )
    napcat_tag = "OK" if (h_ok and w_ok) else "WARN"
    _line(napcat_tag, "7. Docker 与 NapCat", f"{docker_desc} | {port_desc}")
    if not (h_ok and w_ok):
        if dinfo["docker_installed"] and os.path.isfile(p["compose"]):
            next_steps.append("启动 NapCat 容器：python bot_runner.py napcat up（然后访问 http://127.0.0.1:6099/webui/ 扫码登录）")
        else:
            next_steps.append("请启动本机原生 NapCat（或安装 Docker 后运行 python bot_runner.py napcat up），并确认 3000/3001 端口已开启。")

    # 8. Running status
    st = collect_status(p["root"])
    ws_st = st["processes"]["ws_guard"]
    cc_st = st["processes"]["cc_connect"]
    wu_st = st["processes"]["webui"]
    ws_port_ok = st["ports"]["ws_guard"]["reachable"]
    cc_port_ok = st["ports"]["cc_management"]["reachable"]
    wu_port_ok = st["ports"]["webui"]["reachable"]

    run_summary = (
        f"ws-guard:{'运行中' if ws_st['running'] else '未运行'}(端口{'通' if ws_port_ok else '断'}) | "
        f"cc-connect:{'运行中' if cc_st['running'] else '未运行'}(管理口{'通' if cc_port_ok else '断'}) | "
        f"WebUI:{'运行中' if wu_st['running'] else '未运行'}(端口{'通' if wu_port_ok else '断'})"
    )
    _line("OK" if (ws_st["running"] and cc_st["running"]) else "INFO", "8. 机器人服务状态", run_summary)

    # 9. Bot-only agy root (evaluate before core_ok gates the "start bot" suggestion)
    home_tag, home_detail, home_step = _check_bot_agy_home(
        env_cfg.get("BOT_AGY_HOME", ""), project_dir=p["root"]
    )
    _line(home_tag, "9. 机器人专用 agy 目录", home_detail)
    if home_tag == "FAIL":
        core_ok = False
    if home_step:
        next_steps.append(home_step)

    if core_ok and not cc_st["running"]:
        next_steps.append("启动机器人：python bot_runner.py start-bg（后台）或 python bot_runner.py start（前台）")
    if not wu_st["running"]:
        next_steps.append("打开可视化控制面板：python bot_runner.py webui open")

    print("")
    print("==========================================")
    if core_ok:
        print("检查结果：核心运行前置条件已全部通过！")
    else:
        print("检查结果：存在核心前置条件未就绪（标记为 [FAIL] 的项）。")
    if next_steps:
        print("")
        print("建议下一步：")
        for idx, step in enumerate(next_steps, 1):
            print(f"  {idx}. {step}")
    print("==========================================")
    return 0 if core_ok else 1


# ---------------------------------------------------------------------------
# CLI argument parsing
# ---------------------------------------------------------------------------

def _build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--project-dir",
        default=argparse.SUPPRESS,
        help="项目根目录路径（默认为 bot_runner.py 所在目录）",
    )

    parser = argparse.ArgumentParser(
        prog="bot_runner.py",
        description="QQ 机器人跨平台启动、守护与诊断工具（macOS / Linux / Windows）",
    )
    parser.add_argument(
        "--project-dir",
        default=_SCRIPT_DIR,
        help="项目根目录路径（默认为 bot_runner.py 所在目录）",
    )
    parser.add_argument(
        "--supervise-ws-guard",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--supervise-cc",
        action="store_true",
        help=argparse.SUPPRESS,
    )

    sub = parser.add_subparsers(dest="command")

    p_start = sub.add_parser("start", parents=[common], help="前台运行 cc-connect（后台守护 ws-guard）")
    p_start.add_argument("cc_args", nargs=argparse.REMAINDER, help="透传给 cc-connect 的额外参数")

    sub.add_parser("start-bg", parents=[common], help="完全在后台启动 ws-guard 与 cc-connect")
    sub.add_parser("stop", parents=[common], help="停止 cc-connect 与 ws-guard")
    sub.add_parser("stop-all", parents=[common], help="停止机器人服务与 Web UI")
    sub.add_parser("restart", parents=[common], help="重启机器人服务（先校验再停启）")
    sub.add_parser("restart-ws-guard", parents=[common], help="仅重启 ws-guard，不影响 cc-connect")

    p_status = sub.add_parser("status", parents=[common], help="查看各进程与本地端口状态")
    p_status.add_argument("--json", action="store_true", dest="as_json", help="以 JSON 格式输出")

    p_webui = sub.add_parser("webui", parents=[common], help="管理本地可视化 Web UI")
    p_webui.add_argument(
        "action",
        choices=["start", "stop", "restart", "status", "fg", "open"],
        help="Web UI 操作",
    )

    p_napcat = sub.add_parser("napcat", parents=[common], help="管理 NapCat 容器或检查原生 NapCat")
    p_napcat.add_argument(
        "action",
        choices=["up", "down", "status", "logs"],
        help="NapCat 操作",
    )
    p_napcat.add_argument("-n", "--tail", type=int, default=80, help="logs 显示行数（默认 80）")
    p_napcat.add_argument("-f", "--follow", action="store_true", help="logs 持续跟踪输出")

    sub.add_parser("sync-sandbox", parents=[common], help="同步 workspace/GEMINI.md 到 chat-sandbox/GEMINI.md")
    sub.add_parser("doctor", parents=[common], help="执行完整环境与配置自检")

    p_pin = sub.add_parser("pin-agy", parents=[common], help="固定当前 agy 版本到 BOT_AGY_HOME/bin/")
    p_pin.add_argument("--home", default=None, help="目标独立目录（默认读取 bot.env 的 BOT_AGY_HOME）")
    p_pin.add_argument("--agy-bin", default=None, help="源 agy 路径（默认自动解析）")

    return parser


def main(argv=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    _, project_explicit = _peek_project_dir_from_argv(raw_argv)
    parser = _build_parser()
    args = parser.parse_args(raw_argv)
    project_dir = os.path.abspath(os.path.expanduser(getattr(args, "project_dir", _SCRIPT_DIR)))
    if project_explicit:
        env_path = os.path.join(project_dir, "bot.env")
        os.environ["BOT_ENV_FILE"] = env_path
        bot_env.ENV_FILE = env_path

    if args.supervise_ws_guard:
        return run_supervise_ws_guard(project_dir)
    if args.supervise_cc:
        return run_supervise_cc(project_dir)

    cmd = args.command
    if not cmd:
        parser.print_help()
        return 1

    if cmd == "start":
        extra = list(args.cc_args or [])
        if extra and extra[0] == "--":
            extra = extra[1:]
        return cmd_start(project_dir, extra_args=extra)
    if cmd == "start-bg":
        return cmd_start_bg(project_dir)
    if cmd == "stop":
        return cmd_stop(project_dir)
    if cmd == "stop-all":
        return cmd_stop_all(project_dir)
    if cmd == "restart":
        return cmd_restart(project_dir)
    if cmd == "restart-ws-guard":
        return cmd_restart_ws_guard(project_dir)
    if cmd == "status":
        return cmd_status(project_dir, as_json=bool(args.as_json))
    if cmd == "webui":
        return cmd_webui(project_dir, args.action)
    if cmd == "napcat":
        return cmd_napcat(project_dir, args.action, tail=args.tail, follow=args.follow)
    if cmd == "sync-sandbox":
        return 0 if sync_sandbox(project_dir, quiet=False) else 1
    if cmd == "doctor":
        return cmd_doctor(project_dir)
    if cmd == "pin-agy":
        return cmd_pin_agy(project_dir, home_override=args.home, agy_bin_override=args.agy_bin)

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
