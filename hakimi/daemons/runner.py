"""Layer 3: Native Architecture B supervisor & lifecycle helpers (``hakimi-supervisor``, ``hakimi-core``, ``hakimi-worker``, ``webui``).

Key invariants:
- Native crash-restart supervisor (``python -m hakimi.daemons.runner supervise``) manages:
  1. ``hakimi-core``   (``python -m hakimi.daemons.core``)   -> ``data/run/hakimi-core.pid``,   ``data/hakimi-core.log``
  2. ``hakimi-worker`` (``python -m hakimi.daemons.worker``) -> ``data/run/hakimi-worker.pid``, ``data/hakimi-worker.log``
  3. ``hakimi-supervisor``                                   -> ``data/run/hakimi-supervisor.pid``, ``data/hakimi-supervisor.log``
  (plus independent ``webui`` -> ``data/run/webui.pid``, ``data/webui.log``)
- Exponential crash-restart backoff (1s -> 2s -> 5s -> 15s -> 30s, resetting after 60s healthy uptime,
  with crash-loop throttling) restarting ONLY the crashed child while keeping healthy siblings alive.
- Independent locks: ``data/run/bot.lock`` vs ``data/run/webui.lock``.
- Parallel graceful shutdown (<15s) stopping supervisor FIRST, then Control API ``/api/core/shutdown``,
  stop-files, and SIGTERM/tree-kill.
- Windows-safe log rotation with cooldown backoff (never deletes active LockFileEx lock files).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from hakimi.infra import env as _env
from hakimi.infra import locks as _locks
from hakimi.infra import proc as _proc
from hakimi.infra import sanitize as _san

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_SUPERVISOR_ROLE_MARKERS: Tuple[str, ...] = ("hakimi.daemons.runner", "bot_runner.py")
_BOT_RUNNER_NON_START_SUBCMDS_RE = re.compile(
    r"(?:^|\s)(?:start-bg|stop|stop-all|restart|restart-ws-guard|status|webui|napcat|sync-sandbox|doctor|pin-agy)(?:\s|$)"
)
_BOT_RUNNER_START_SUBCMD_RE = re.compile(r"(?:^|\s)start(?:\s|$)")

_LOG_MAX_BYTES = 10 * 1024 * 1024
_LOG_BACKUPS = 3
_ROTATE_FAIL_UNTIL: Dict[str, float] = {}
_SUPERVISOR_BACKOFF_SCHEDULE: Tuple[float, ...] = (1.0, 2.0, 5.0, 15.0, 30.0)
_SUPERVISOR_HEALTHY_SECS: float = 60.0
_SUPERVISOR_CRASH_WINDOW_SECS: float = 120.0
_SUPERVISOR_CRASH_LOOP_LIMIT: int = 10
_SUPERVISOR_CRASH_LOOP_COOLDOWN: float = 60.0


def native_paths(project_dir: str) -> Dict[str, str]:
    root = os.path.abspath(os.path.expanduser(project_dir))
    data_dir = os.path.join(root, "data")
    run_dir = os.path.join(data_dir, "run")
    return {
        "root": root,
        "data_dir": data_dir,
        "run_dir": run_dir,
        "env": os.path.join(root, "bot.env"),
        "bot_lock": os.path.join(run_dir, "bot.lock"),
        "webui_lock": os.path.join(run_dir, "webui.lock"),
        "pid_supervisor": os.path.join(run_dir, "hakimi-supervisor.pid"),
        "pid_core": os.path.join(run_dir, "hakimi-core.pid"),
        "pid_worker": os.path.join(run_dir, "hakimi-worker.pid"),
        "pid_webui": os.path.join(run_dir, "webui.pid"),
        "stop_supervisor": os.path.join(run_dir, "supervisor.stop"),
        "stop_core": os.path.join(run_dir, "core.stop"),
        "stop_worker": os.path.join(run_dir, "worker.stop"),
        "core_token": os.path.join(run_dir, "core.token"),
        "supervisor_log": os.path.join(data_dir, "hakimi-supervisor.log"),
        "core_log": os.path.join(data_dir, "hakimi-core.log"),
        "worker_log": os.path.join(data_dir, "hakimi-worker.log"),
        "webui_log": os.path.join(data_dir, "webui.log"),
    }


def resolve_core_engine(project_dir: str) -> str:
    merged = _env.snapshot_env(os.path.join(os.path.abspath(project_dir), "bot.env"))
    return _env.resolve_core_engine(merged)


def rotate_log_safe(log_path: str, *, max_bytes: int = _LOG_MAX_BYTES, backups: int = _LOG_BACKUPS) -> bool:
    """Rotate ``log_path`` if over ``max_bytes`` with Windows file-in-use cooldown backoff."""
    now = time.monotonic()
    if now < _ROTATE_FAIL_UNTIL.get(log_path, 0.0):
        return False
    try:
        if not os.path.isfile(log_path) or os.path.getsize(log_path) < max_bytes:
            return False
        for i in range(backups, 0, -1):
            src = f"{log_path}.{i - 1}" if i > 1 else log_path
            dst = f"{log_path}.{i}"
            if os.path.isfile(src):
                os.replace(src, dst)
        return True
    except OSError:
        # Windows holds open handles while child writes; back off 60s without crashing
        _ROTATE_FAIL_UNTIL[log_path] = now + 60.0
        return False


def _read_pid_file(path: str) -> Tuple[int, Dict[str, Any]]:
    if not os.path.isfile(path):
        return 0, {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read().strip()
        if not raw:
            return 0, {}
        if raw.startswith("{"):
            meta = json.loads(raw)
            return int(meta.get("pid") or 0), meta if isinstance(meta, dict) else {}
        return int(raw.splitlines()[0].strip()), {}
    except Exception:
        return 0, {}


def _write_pid_file(path: str, pid: int, *, role: str, project_dir: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    meta = {
        "pid": int(pid),
        "role": str(role),
        "project_dir": os.path.abspath(project_dir),
        "ts": int(time.time()),
    }
    _locks.atomic_write_text(path, json.dumps(meta, ensure_ascii=False) + "\n")


def _remove_pid_file(path: str, *, expected_pid: Optional[int] = None) -> None:
    if expected_pid is not None:
        cur, _ = _read_pid_file(path)
        if cur and cur != int(expected_pid):
            return
    try:
        if os.path.exists(path):
            os.remove(path)
    except OSError:
        pass


def _same_project_dir(a: str, b: str) -> bool:
    if not a or not b:
        return False
    try:
        norms_a = {os.path.normcase(os.path.abspath(a)), os.path.normcase(os.path.realpath(a))}
        norms_b = {os.path.normcase(os.path.abspath(b)), os.path.normcase(os.path.realpath(b))}
        return bool(norms_a & norms_b)
    except OSError:
        return os.path.normcase(a) == os.path.normcase(b)


def _pid_matches_role(
    pid: int,
    role_substr: Union[str, Sequence[str]],
    *,
    project_dir: Optional[str] = None,
) -> bool:
    """Verify ``pid`` is alive and (on POSIX) its command line still matches ``role_substr``."""
    if pid <= 0 or not _locks.is_pid_alive(pid):
        return False
    if isinstance(role_substr, str):
        markers: Tuple[str, ...] = (role_substr,) if role_substr else ()
    else:
        markers = tuple(str(m) for m in (role_substr or ()) if m)
    if os.name != "nt" and markers:
        try:
            out = subprocess.check_output(
                ["ps", "-ww", "-p", str(pid), "-o", "command="],
                stderr=subprocess.DEVNULL,
                timeout=2.0,
            ).decode("utf-8", errors="replace")
            out_norm = os.path.normcase(out)
            matched_markers = [m for m in markers if os.path.normcase(m) in out_norm]
            if not matched_markers:
                return False
            if (
                "hakimi.daemons.runner" not in out_norm
                and all(os.path.normcase(m) == "bot_runner.py" for m in matched_markers)
            ):
                idx = out_norm.find("bot_runner.py")
                tail = out_norm[idx + len("bot_runner.py"):] if idx >= 0 else out_norm
                if _BOT_RUNNER_NON_START_SUBCMDS_RE.search(tail) or not _BOT_RUNNER_START_SUBCMD_RE.search(tail):
                    return False
            if project_dir and "--project-dir" in out_norm:
                proj_norms = {
                    os.path.normcase(os.path.abspath(project_dir)),
                    os.path.normcase(os.path.realpath(project_dir)),
                }
                if not any(pn in out_norm for pn in proj_norms):
                    return False
        except subprocess.CalledProcessError:
            if not _locks.is_pid_alive(pid):
                return False
        except Exception:
            pass
    return True


def _is_role_alive(
    pid_path: str,
    *,
    role_substr: Union[str, Sequence[str]],
    project_dir: Optional[str] = None,
) -> int:
    pid, meta = _read_pid_file(pid_path)
    if pid <= 0:
        return 0
    meta_proj = str(meta.get("project_dir") or "").strip() if isinstance(meta, dict) else ""
    if project_dir and meta_proj and not _same_project_dir(meta_proj, project_dir):
        return 0
    eff_proj = project_dir or meta_proj or None
    if not _pid_matches_role(pid, role_substr, project_dir=eff_proj):
        return 0
    return pid


def _tcp_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _core_api_request(
    project_dir: str,
    method: str,
    path: str,
    *,
    timeout: float = 4.0,
) -> Optional[Dict[str, Any]]:
    p = native_paths(project_dir)
    env = _env.snapshot_env(p["env"])
    port = _env.env_int("CORE_API_PORT", 9820, env=env)
    token = str(env.get("CORE_API_TOKEN") or "").strip()
    if not token and os.path.isfile(p["core_token"]):
        try:
            with open(p["core_token"], "r", encoding="utf-8") as f:
                token = f.read().strip()
        except OSError:
            token = ""
    if not token:
        return None
    url = f"http://127.0.0.1:{port}{path}"
    req = urllib.request.Request(
        url,
        method=method.upper(),
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        data=b"{}" if method.upper() == "POST" else None,
    )
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            return json.loads(raw.decode("utf-8", errors="replace")) if raw else {"ok": True}
    except Exception:
        return None


def _spawn_daemon(
    cmd: List[str],
    *,
    cwd: str,
    env: Dict[str, str],
    log_path: str,
) -> subprocess.Popen:
    os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
    rotate_log_safe(log_path)
    lf = open(log_path, "ab")
    try:
        banner = f"\n===== START {time.strftime('%Y-%m-%d %H:%M:%S')} ({' '.join(cmd[-2:])}) =====\n"
        lf.write(banner.encode("utf-8", errors="replace"))
        lf.flush()
        kwargs: Dict[str, Any] = {
            "cwd": cwd,
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": lf,
            "stderr": lf,
            "close_fds": True,
        }
        kwargs.update(_proc.isolated_popen_kwargs())
        return subprocess.Popen(cmd, **kwargs)
    finally:
        lf.close()


def _build_daemon_env(project_dir: str) -> Dict[str, str]:
    root = os.path.abspath(project_dir)
    env = dict(os.environ)
    # Record genuine externally inherited env keys BEFORE adding runner runtime vars.
    # Never inject bot.env config keys into child os.environ so hot-reloading bot.env
    # works immediately in core, worker, and memory_engine without restarting.
    if _env.EXTERNAL_ENV_KEYS_VAR in env:
        ext_keys = str(env.get(_env.EXTERNAL_ENV_KEYS_VAR) or "")
    else:
        ext_keys = ",".join(
            sorted(k for k in env.keys() if k and k != _env.EXTERNAL_ENV_KEYS_VAR)
        )
    env[_env.EXTERNAL_ENV_KEYS_VAR] = ext_keys
    env["BOT_ENV_FILE"] = os.path.join(root, "bot.env")
    env["HAKIMI_DISABLE_HOST_CUSTOM_PLUGINS"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    pp_parts = [root]
    if not os.path.isdir(os.path.join(root, "hakimi")) and os.path.isdir(os.path.join(_REPO_ROOT, "hakimi")):
        pp_parts.append(_REPO_ROOT)
    cur_pp = env.get("PYTHONPATH", "")
    if cur_pp:
        pp_parts.append(cur_pp)
    env["PYTHONPATH"] = os.pathsep.join(pp_parts)
    return env


def _send_system_notification(title: str, message: str, *, timeout: float = 2.0) -> bool:
    """Best-effort desktop notification on macOS (bounded 2s timeout, swallows errors).

    On Windows / Linux / Docker headless environments this is a safe no-op (logs + WebUI banner handle alerting).
    """
    if sys.platform != "darwin":
        return False
    safe_title = str(title or "哈基米机器人").replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")[:120]
    safe_msg = str(message or "").replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")[:240]
    script = f'display notification "{safe_msg}" with title "{safe_title}"'
    try:
        res = subprocess.run(
            ["osascript", "-e", script],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=max(0.5, float(timeout)),
            check=False,
        )
        return res.returncode == 0
    except Exception:
        return False


def _ensure_legacy_migrated(project_dir: str) -> None:
    """Idempotently migrate legacy SQLite/JSON stores into ``runtime.db`` on first native boot."""
    p = native_paths(project_dir)
    data_dir = p["data_dir"]
    legacy_present = any(
        os.path.isfile(os.path.join(data_dir, fn))
        for fn in ("chat_history.db", "token_usage.db", "group_requests.db")
    )
    if not legacy_present:
        return
    rt_path = os.path.join(data_dir, "runtime.db")
    try:
        from hakimi.store import migrate as _mig
        from hakimi.store import runtime_db as _rdb
        if os.path.isfile(rt_path):
            # SYS-H8: ensure schema/meta_kv exists before querying migrated_from_legacy
            _rdb.init_db(rt_path)
            with _rdb.read_conn(rt_path) as conn:
                row = conn.execute("SELECT value FROM meta_kv WHERE key = 'migrated_from_legacy'").fetchone()
                if row and str(row[0] or "").strip():
                    return
        res = _mig.migrate_legacy_to_runtime_db(data_dir, runtime_db_path=rt_path, create_backup=True)
        if not res.get("ok"):
            print(f"[runner] runtime.db 迁移告警：{res.get('errors')}", file=sys.stderr)
    except Exception as exc:
        print(f"[runner] runtime.db 迁移跳过（{_san.sanitize_error_text(exc)}）", file=sys.stderr)


def _compute_supervisor_backoff(
    consec_failures: int,
    *,
    schedule: Tuple[float, ...] = _SUPERVISOR_BACKOFF_SCHEDULE,
) -> float:
    sched = schedule if schedule else _SUPERVISOR_BACKOFF_SCHEDULE
    idx = min(max(0, int(consec_failures)), len(sched) - 1)
    return float(sched[idx])


@dataclasses.dataclass
class _ManagedChild:
    name: str
    role_substr: str
    cmd: List[str]
    pid_path: str
    stop_file: str
    log_path: str
    proc: Optional[subprocess.Popen] = None
    started_at: float = 0.0
    consec_failures: int = 0
    next_restart_at: float = 0.0
    restart_timestamps: List[float] = dataclasses.field(default_factory=list)
    restarts: int = 0


def _signal_child_graceful(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if os.name != "nt":
        try:
            child_pgid = os.getpgid(proc.pid)
            if child_pgid == proc.pid and child_pgid != os.getpgrp():
                os.killpg(proc.pid, signal.SIGTERM)
                return
        except OSError:
            pass
    try:
        proc.terminate()
    except OSError:
        pass


def _append_supervisor_log(log_path: str, line: str, *, also_stderr: bool = True) -> None:
    msg = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [hakimi-supervisor] {line}\n"
    wrote_via_stderr = False
    if also_stderr:
        try:
            sys.stderr.write(msg)
            sys.stderr.flush()
            # If stderr is already redirected to log_path (detached spawn), avoid duplicate write
            try:
                if os.path.exists(log_path) and os.path.samefile(sys.stderr.fileno(), log_path):
                    wrote_via_stderr = True
            except Exception:
                pass
        except Exception:
            pass
    if not wrote_via_stderr:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
            rotate_log_safe(log_path)
            with open(log_path, "ab") as lf:
                lf.write(msg.encode("utf-8", errors="replace"))
        except OSError:
            pass


def supervise_native_bot(
    project_dir: str,
    *,
    foreground: bool = False,
    poll_interval: float = 1.0,
    grace_timeout: float = 8.0,
    healthy_secs: float = _SUPERVISOR_HEALTHY_SECS,
    backoff_schedule: Tuple[float, ...] = _SUPERVISOR_BACKOFF_SCHEDULE,
    crash_window_secs: float = _SUPERVISOR_CRASH_WINDOW_SECS,
    crash_loop_limit: int = _SUPERVISOR_CRASH_LOOP_LIMIT,
    crash_loop_cooldown: float = _SUPERVISOR_CRASH_LOOP_COOLDOWN,
    worker_cmd: Optional[List[str]] = None,
    core_cmd: Optional[List[str]] = None,
    stop_event: Optional[threading.Event] = None,
    offline_check_interval: float = 30.0,
    offline_alert_threshold_secs: float = 600.0,
) -> int:
    """Supervise ``hakimi-worker`` + ``hakimi-core`` with per-child crash-restart backoff and graceful shutdown."""
    p = native_paths(project_dir)
    os.makedirs(p["run_dir"], exist_ok=True)
    os.makedirs(p["data_dir"], exist_ok=True)
    _ensure_legacy_migrated(p["root"])

    for sf in (p["stop_supervisor"], p["stop_worker"], p["stop_core"]):
        try:
            if os.path.exists(sf):
                os.remove(sf)
        except OSError:
            pass

    my_pid = os.getpid()
    _write_pid_file(p["pid_supervisor"], my_pid, role="hakimi-supervisor", project_dir=p["root"])

    stop_ev = stop_event if stop_event is not None else threading.Event()
    prev_handlers: Dict[int, Any] = {}
    in_main_thread = threading.current_thread() is threading.main_thread()
    if in_main_thread:
        def _on_sig(signum: int, _frame: Any) -> None:
            _append_supervisor_log(p["supervisor_log"], f"received signal {signum}, initiating graceful shutdown")
            stop_ev.set()

        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    prev_handlers[sig] = signal.getsignal(sig)
                    signal.signal(sig, _on_sig)
                except (ValueError, OSError):
                    pass

    py_bin = _env.resolve_python_bin(p["root"])
    eff_worker_cmd = list(worker_cmd) if worker_cmd else [py_bin, "-m", "hakimi.daemons.worker"]
    eff_core_cmd = list(core_cmd) if core_cmd else [py_bin, "-m", "hakimi.daemons.core"]
    children = [
        _ManagedChild(
            name="hakimi-worker",
            role_substr="hakimi.daemons.worker",
            cmd=eff_worker_cmd,
            pid_path=p["pid_worker"],
            stop_file=p["stop_worker"],
            log_path=p["worker_log"],
        ),
        _ManagedChild(
            name="hakimi-core",
            role_substr="hakimi.daemons.core",
            cmd=eff_core_cmd,
            pid_path=p["pid_core"],
            stop_file=p["stop_core"],
            log_path=p["core_log"],
        ),
    ]

    def _launch_child(ch: _ManagedChild, *, is_restart: bool = False) -> None:
        try:
            if os.path.exists(ch.stop_file):
                os.remove(ch.stop_file)
        except OSError:
            pass
        env = _build_daemon_env(p["root"])
        proc = _spawn_daemon(ch.cmd, cwd=p["root"], env=env, log_path=ch.log_path)
        ch.proc = proc
        ch.started_at = time.monotonic()
        ch.next_restart_at = 0.0
        _write_pid_file(ch.pid_path, proc.pid, role=ch.name, project_dir=p["root"])
        verb = "restarted" if is_restart else "started"
        _append_supervisor_log(p["supervisor_log"], f"{ch.name} {verb} (pid={proc.pid})")

    def _terminate_child(ch: _ManagedChild) -> None:
        proc = ch.proc
        ch.proc = None
        if proc is None:
            _remove_pid_file(ch.pid_path)
            return
        pid = proc.pid
        if proc.poll() is None:
            try:
                _locks.atomic_write_text(ch.stop_file, str(int(time.time())) + "\n")
            except Exception:
                pass
            if ch.name == "hakimi-core":
                try:
                    _core_api_request(p["root"], "POST", "/api/core/shutdown", timeout=1.5)
                except Exception:
                    pass
            _signal_child_graceful(proc)
            deadline = time.monotonic() + max(0.2, float(grace_timeout))
            while time.monotonic() < deadline and proc.poll() is None:
                time.sleep(0.05)
            if proc.poll() is None:
                _append_supervisor_log(
                    p["supervisor_log"],
                    f"{ch.name} (pid={pid}) did not exit within {grace_timeout:.1f}s; force killing",
                )
                _proc.kill_process_tree(proc, graceful_timeout=0.1, kill_timeout=3.0)
                try:
                    proc.wait(timeout=3.0)
                except Exception:
                    pass
        _remove_pid_file(ch.pid_path, expected_pid=pid)
        try:
            if os.path.exists(ch.stop_file):
                os.remove(ch.stop_file)
        except OSError:
            pass

    eff_poll = max(0.02, float(poll_interval))
    last_offline_check = time.monotonic()
    offline_since: Optional[float] = None
    offline_notified = False
    last_offline_notify_at = 0.0
    offline_reason_last = ""
    core_api_fail_streak = 0
    core_child = children[1]
    try:
        for ch in children:
            if stop_ev.is_set() or os.path.isfile(p["stop_supervisor"]):
                break
            _launch_child(ch, is_restart=False)

        if foreground and not stop_ev.is_set():
            w_pid = children[0].proc.pid if children[0].proc else "-"
            c_pid = children[1].proc.pid if children[1].proc else "-"
            print(
                f"启动 hakimi-supervisor（前台模式，PID {my_pid}）| "
                f"hakimi-core PID {c_pid} | hakimi-worker PID {w_pid}",
                flush=True,
            )
            print(f"  日志路径: {p['core_log']} | {p['worker_log']}（按 Ctrl+C 优雅停止）", flush=True)

        while not stop_ev.is_set():
            if os.path.isfile(p["stop_supervisor"]):
                _append_supervisor_log(p["supervisor_log"], "stop_supervisor file detected, shutting down")
                stop_ev.set()
                break

            now = time.monotonic()
            for ch in children:
                if stop_ev.is_set() or os.path.isfile(p["stop_supervisor"]):
                    break
                if ch.proc is not None:
                    rc = ch.proc.poll()
                    if rc is not None:
                        dead_pid = ch.proc.pid
                        ch.proc = None
                        _remove_pid_file(ch.pid_path, expected_pid=dead_pid)
                        if stop_ev.is_set() or os.path.isfile(p["stop_supervisor"]):
                            break
                        uptime = max(0.0, now - ch.started_at)
                        if uptime >= float(healthy_secs):
                            ch.consec_failures = 0
                        delay = _compute_supervisor_backoff(ch.consec_failures, schedule=backoff_schedule)
                        ch.restart_timestamps = [
                            ts for ts in ch.restart_timestamps if (now - ts) <= float(crash_window_secs)
                        ]
                        ch.restart_timestamps.append(now)
                        throttled_note = ""
                        if len(ch.restart_timestamps) >= max(2, int(crash_loop_limit)):
                            delay = max(delay, float(crash_loop_cooldown))
                            throttled_note = " [crash-loop throttled]"
                        ch.consec_failures += 1
                        ch.next_restart_at = now + delay
                        _append_supervisor_log(
                            p["supervisor_log"],
                            f"{ch.name} exited unexpectedly (pid={dead_pid}, code={rc}, uptime={uptime:.1f}s); "
                            f"restarting in {delay:.2f}s (attempt #{ch.consec_failures}){throttled_note}",
                        )
                elif now >= ch.next_restart_at:
                    try:
                        _launch_child(ch, is_restart=True)
                        ch.restarts += 1
                    except Exception as exc:
                        delay = _compute_supervisor_backoff(ch.consec_failures, schedule=backoff_schedule)
                        ch.consec_failures += 1
                        ch.next_restart_at = time.monotonic() + delay
                        _append_supervisor_log(
                            p["supervisor_log"],
                            f"{ch.name} respawn failed ({_san.sanitize_error_text(exc)}); retrying in {delay:.2f}s",
                        )

            # Periodic offline watchdog (checks dead core, hung core API >=3x, OR core API reporting offline >= threshold)
            if (
                not stop_ev.is_set()
                and offline_check_interval > 0
                and (now - last_offline_check) >= float(offline_check_interval)
            ):
                last_offline_check = now
                core_dead = core_child.proc is None or core_child.proc.poll() is not None
                cur_offline_reason = ""
                probe_inconclusive = False
                if core_dead:
                    core_api_fail_streak = 0
                    cur_offline_reason = "core_not_running"
                else:
                    snap = _core_api_request(p["root"], "GET", "/api/core/status", timeout=2.0)
                    if isinstance(snap, dict):
                        core_api_fail_streak = 0
                        if snap.get("offline_alert") is True or snap.get("napcat_online") is False:
                            cur_offline_reason = str(snap.get("offline_reason") or "napcat_offline")
                    else:
                        core_api_fail_streak += 1
                        if core_api_fail_streak >= 3:
                            cur_offline_reason = "core_api_unreachable"
                        else:
                            probe_inconclusive = True
                if cur_offline_reason:
                    if offline_since is None:
                        offline_since = now
                    offline_reason_last = cur_offline_reason
                    down_secs = now - offline_since
                    if down_secs >= float(offline_alert_threshold_secs) and (
                        (not offline_notified) or (now - last_offline_notify_at) >= 1800.0
                    ):
                        offline_notified = True
                        last_offline_notify_at = now
                        mins = max(1, int(down_secs // 60))
                        alert_msg = (
                            f"ERROR: bot offline watchdog triggered ({cur_offline_reason}, duration={int(down_secs)}s / ~{mins}m)"
                        )
                        _append_supervisor_log(p["supervisor_log"], alert_msg)
                        _send_system_notification(
                            "哈基米机器人离线提醒",
                            f"已连续离线约 {mins} 分钟（原因：{cur_offline_reason}），请检查 QQ/NapCat 或核心进程。",
                        )
                elif not probe_inconclusive:
                    if offline_notified:
                        down_secs = int(max(0.0, now - (offline_since or now)))
                        _append_supervisor_log(
                            p["supervisor_log"],
                            f"INFO: bot offline watchdog recovered (previous={offline_reason_last}, down={down_secs}s)",
                        )
                        _send_system_notification("哈基米机器人已恢复在线", f"离线上报已清除（持续约 {max(1, down_secs // 60)} 分钟）。")
                    offline_since = None
                    offline_notified = False
                    offline_reason_last = ""

            stop_ev.wait(timeout=eff_poll)
        return 0
    finally:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futs = [pool.submit(_terminate_child, ch) for ch in reversed(children)]
            for f in futs:
                try:
                    f.result()
                except Exception:
                    pass
        _remove_pid_file(p["pid_supervisor"], expected_pid=my_pid)
        try:
            if os.path.exists(p["stop_supervisor"]):
                os.remove(p["stop_supervisor"])
        except OSError:
            pass
        if in_main_thread:
            for sig, prev in prev_handlers.items():
                try:
                    signal.signal(sig, prev)
                except (ValueError, OSError):
                    pass
        _append_supervisor_log(p["supervisor_log"], "supervisor shutdown complete")


def start_native_bot(
    project_dir: str,
    *,
    foreground: Optional[bool] = None,
    background: Optional[bool] = None,
) -> int:
    """Start native supervisor managing ``hakimi-worker`` + ``hakimi-core`` (foreground or detached background)."""
    if background is not None:
        is_foreground = not bool(background)
    elif foreground is not None:
        is_foreground = bool(foreground)
    else:
        is_foreground = False

    p = native_paths(project_dir)
    os.makedirs(p["run_dir"], exist_ok=True)
    os.makedirs(p["data_dir"], exist_ok=True)
    _ensure_legacy_migrated(p["root"])

    my_pid = os.getpid()
    sup_pid = _is_role_alive(
        p["pid_supervisor"], role_substr=_SUPERVISOR_ROLE_MARKERS, project_dir=p["root"]
    )
    if sup_pid == my_pid:
        sup_pid = 0
    core_pid = _is_role_alive(p["pid_core"], role_substr="hakimi.daemons.core", project_dir=p["root"])
    worker_pid = _is_role_alive(p["pid_worker"], role_substr="hakimi.daemons.worker", project_dir=p["root"])

    if is_foreground:
        if sup_pid or core_pid:
            active = core_pid or sup_pid
            print(
                f"机器人已在运行中（PID {active}），请先执行 stop 再前台启动。",
                file=sys.stderr,
            )
            return 1
        return supervise_native_bot(p["root"], foreground=True)

    if sup_pid or core_pid:
        details: List[str] = []
        if sup_pid:
            details.append(f"hakimi-supervisor PID {sup_pid}")
        if core_pid:
            details.append(f"hakimi-core PID {core_pid}")
        if worker_pid:
            details.append(f"hakimi-worker PID {worker_pid}")
        print(f"机器人（native）已在后台运行（{'，'.join(details)}），无需重复启动。")
        return 0

    for sf in (p["stop_supervisor"], p["stop_core"], p["stop_worker"]):
        try:
            if os.path.exists(sf):
                os.remove(sf)
        except OSError:
            pass

    py_bin = _env.resolve_python_bin(p["root"])
    env = _build_daemon_env(p["root"])
    snap_env = _env.snapshot_env(p["env"])
    core_port = _env.env_int("CORE_API_PORT", 9820, env=snap_env)

    sproc = _spawn_daemon(
        [py_bin, "-m", "hakimi.daemons.runner", "supervise", "--project-dir", p["root"]],
        cwd=p["root"],
        env=env,
        log_path=p["supervisor_log"],
    )

    # Wait up to 10s for supervisor + worker + core PID files and Control API :9820 readiness
    deadline = time.monotonic() + 10.0
    ready_core_pid = 0
    ready_worker_pid = 0
    api_ready = False
    while time.monotonic() < deadline:
        if sproc.poll() is not None:
            print(
                f"hakimi-supervisor 启动后立即退出（code={sproc.returncode}），请查看日志：{p['supervisor_log']}",
                file=sys.stderr,
            )
            _remove_pid_file(p["pid_supervisor"], expected_pid=sproc.pid)
            return 1
        ready_core_pid = _is_role_alive(p["pid_core"], role_substr="hakimi.daemons.core", project_dir=p["root"])
        ready_worker_pid = _is_role_alive(p["pid_worker"], role_substr="hakimi.daemons.worker", project_dir=p["root"])
        if ready_core_pid and ready_worker_pid and _tcp_open("127.0.0.1", core_port, timeout=0.3):
            api_ready = True
            break
        time.sleep(0.2)

    if sproc.poll() is not None:
        _remove_pid_file(p["pid_supervisor"], expected_pid=sproc.pid)
        return 1

    if not ready_core_pid:
        ready_core_pid = _is_role_alive(p["pid_core"], role_substr="hakimi.daemons.core", project_dir=p["root"])
    if not ready_worker_pid:
        ready_worker_pid = _is_role_alive(p["pid_worker"], role_substr="hakimi.daemons.worker", project_dir=p["root"])

    print("机器人（Architecture B · native）已在后台启动！")
    print(f"  hakimi-supervisor : PID {sproc.pid}")
    print(
        f"  hakimi-core       : PID {ready_core_pid or '-'} "
        f"(Control API http://127.0.0.1:{core_port}{' · 就绪' if api_ready else ' · 启动中'})"
    )
    print(f"  hakimi-worker     : PID {ready_worker_pid or '-'}")
    print(f"  日志路径          : {p['core_log']} | {p['worker_log']} | {p['supervisor_log']}")
    return 0


def _stop_single_daemon(
    pid_path: str,
    *,
    role_substr: Union[str, Sequence[str]],
    stop_file: str,
    project_dir: Optional[str] = None,
    graceful_hook=None,
    timeout: float = 10.0,
) -> bool:
    pid = _is_role_alive(pid_path, role_substr=role_substr, project_dir=project_dir)
    if not pid:
        _remove_pid_file(pid_path)
        return False
    if pid == os.getpid():
        return False
    try:
        _locks.atomic_write_text(stop_file, str(int(time.time())) + "\n")
    except Exception:
        pass
    if callable(graceful_hook):
        try:
            graceful_hook()
        except Exception:
            pass

    # Wait briefly for graceful stop via stop_file / API before escalating signals
    grace_wait = min(4.0, max(0.5, float(timeout) * 0.4))
    deadline = time.monotonic() + grace_wait
    while time.monotonic() < deadline and _locks.is_pid_alive(pid):
        time.sleep(0.1)

    # SYS-M10: Re-verify PID/cmdline right before issuing SIGTERM/SIGKILL to defeat PID reuse
    dead = not _locks.is_pid_alive(pid)
    if not dead:
        if _pid_matches_role(pid, role_substr, project_dir=project_dir):
            if os.name != "nt":
                import signal as _sig
                try:
                    child_pgid = os.getpgid(pid)
                    if child_pgid == pid and child_pgid != os.getpgrp():
                        os.killpg(pid, _sig.SIGTERM)
                    else:
                        os.kill(pid, _sig.SIGTERM)
                except OSError:
                    pass
                term_deadline = time.monotonic() + min(4.0, max(0.5, float(timeout) * 0.4))
                while time.monotonic() < term_deadline and _locks.is_pid_alive(pid):
                    time.sleep(0.1)
                if _locks.is_pid_alive(pid) and _pid_matches_role(pid, role_substr, project_dir=project_dir):
                    dead = _proc.kill_process_tree(pid, graceful_timeout=0.1, kill_timeout=3.0)
                else:
                    dead = not _locks.is_pid_alive(pid)
            else:
                dead = _proc.kill_process_tree(pid, graceful_timeout=min(4.0, timeout), kill_timeout=3.0)
        else:
            # PID was recycled by an unrelated process; never hard-kill it
            dead = True

    if dead or not _locks.is_pid_alive(pid):
        _remove_pid_file(pid_path, expected_pid=pid)
    try:
        if os.path.exists(stop_file):
            os.remove(stop_file)
    except OSError:
        pass
    return True


def stop_native_bot(project_dir: str, *, timeout: float = 12.0) -> Dict[str, bool]:
    """Stop ``hakimi-supervisor`` FIRST (preventing respawns), then ensure ``core`` & ``worker`` stop in parallel."""
    p = native_paths(project_dir)
    had_core = bool(_is_role_alive(p["pid_core"], role_substr="hakimi.daemons.core", project_dir=p["root"]))
    had_worker = bool(_is_role_alive(p["pid_worker"], role_substr="hakimi.daemons.worker", project_dir=p["root"]))

    sup_stopped = _stop_single_daemon(
        p["pid_supervisor"],
        role_substr=_SUPERVISOR_ROLE_MARKERS,
        stop_file=p["stop_supervisor"],
        project_dir=p["root"],
        timeout=min(float(timeout), 10.0),
    )

    def _stop_core() -> bool:
        return _stop_single_daemon(
            p["pid_core"],
            role_substr="hakimi.daemons.core",
            stop_file=p["stop_core"],
            project_dir=p["root"],
            graceful_hook=lambda: _core_api_request(p["root"], "POST", "/api/core/shutdown", timeout=2.0),
            timeout=timeout,
        )

    def _stop_worker() -> bool:
        return _stop_single_daemon(
            p["pid_worker"],
            role_substr="hakimi.daemons.worker",
            stop_file=p["stop_worker"],
            project_dir=p["root"],
            timeout=timeout,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_core = pool.submit(_stop_core)
        f_worker = pool.submit(_stop_worker)
        core_res = bool(f_core.result())
        worker_res = bool(f_worker.result())

    return {
        "supervisor": bool(sup_stopped),
        "core": bool(core_res or (sup_stopped and had_core)),
        "worker": bool(worker_res or (sup_stopped and had_worker)),
    }


def reload_native_core(project_dir: str) -> Tuple[bool, str]:
    res = _core_api_request(project_dir, "POST", "/api/core/reload", timeout=5.0)
    if isinstance(res, dict) and res.get("ok"):
        return True, "hakimi-core 已热重载配置与策略。"
    return False, "无法连接 hakimi-core Control API 执行热重载。"


def native_status(project_dir: str) -> Dict[str, Any]:
    p = native_paths(project_dir)
    env = _env.snapshot_env(p["env"])
    core_port = _env.env_int("CORE_API_PORT", 9820, env=env)
    sup_pid = _is_role_alive(p["pid_supervisor"], role_substr=_SUPERVISOR_ROLE_MARKERS, project_dir=p["root"])
    core_pid = _is_role_alive(p["pid_core"], role_substr="hakimi.daemons.core", project_dir=p["root"])
    worker_pid = _is_role_alive(p["pid_worker"], role_substr="hakimi.daemons.worker", project_dir=p["root"])
    api_up = _tcp_open("127.0.0.1", core_port, timeout=0.4) if core_pid else False
    live_snap = _core_api_request(p["root"], "GET", "/api/core/status", timeout=2.0) if api_up else None
    return {
        "engine": resolve_core_engine(p["root"]),
        "supervisor": {
            "running": bool(sup_pid),
            "pid": sup_pid or None,
        },
        "core": {
            "running": bool(core_pid),
            "pid": core_pid or None,
            "api_port": core_port,
            "api_reachable": bool(api_up),
            "live": live_snap,
        },
        "worker": {
            "running": bool(worker_pid),
            "pid": worker_pid or None,
        },
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m hakimi.daemons.runner")
    parser.add_argument(
        "action",
        choices=("supervise", "start", "start-bg", "stop", "status"),
        help="Runner action to execute.",
    )
    parser.add_argument(
        "--project-dir",
        default=_env.PROJECT_DIR,
        help="Project root directory containing bot.env and data/.",
    )
    parser.add_argument(
        "--foreground",
        action="store_true",
        help="Run supervisor in foreground with terminal status banner.",
    )
    args = parser.parse_args(argv)
    proj = os.path.abspath(os.path.expanduser(args.project_dir))
    if args.action == "supervise":
        return supervise_native_bot(proj, foreground=bool(args.foreground))
    if args.action == "start":
        return start_native_bot(proj, foreground=True)
    if args.action == "start-bg":
        return start_native_bot(proj, background=True)
    if args.action == "stop":
        res = stop_native_bot(proj)
        print(json.dumps(res, ensure_ascii=False))
        return 0
    if args.action == "status":
        print(json.dumps(native_status(proj), ensure_ascii=False, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
