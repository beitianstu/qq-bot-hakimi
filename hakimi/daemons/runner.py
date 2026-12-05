"""Layer 3: Native Architecture B 3-process supervisor helpers (``hakimi-core``, ``hakimi-worker``, ``webui``).

Key invariants:
- Strictly 3 managed long-running processes in native mode (zero extra supervisor wrappers):
  1. ``hakimi-core``   (``python -m hakimi.daemons.core``)   -> ``data/run/hakimi-core.pid``,   ``data/hakimi-core.log``
  2. ``hakimi-worker`` (``python -m hakimi.daemons.worker``) -> ``data/run/hakimi-worker.pid``, ``data/hakimi-worker.log``
  3. ``webui``         (``python -m webui.server``)          -> ``data/run/webui.pid``,         ``data/webui.log``
- Independent locks: ``data/run/bot.lock`` vs ``data/run/webui.lock``.
- Parallel graceful shutdown (<15s) via Control API ``/api/core/shutdown``, stop-files, and SIGTERM/tree-kill.
- Windows-safe log rotation with cooldown backoff (never deletes active LockFileEx lock files).
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from hakimi.infra import env as _env
from hakimi.infra import locks as _locks
from hakimi.infra import proc as _proc
from hakimi.infra import sanitize as _san

_LOG_MAX_BYTES = 10 * 1024 * 1024
_LOG_BACKUPS = 3
_ROTATE_FAIL_UNTIL: Dict[str, float] = {}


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
        "pid_core": os.path.join(run_dir, "hakimi-core.pid"),
        "pid_worker": os.path.join(run_dir, "hakimi-worker.pid"),
        "pid_webui": os.path.join(run_dir, "webui.pid"),
        "stop_core": os.path.join(run_dir, "core.stop"),
        "stop_worker": os.path.join(run_dir, "worker.stop"),
        "core_token": os.path.join(run_dir, "core.token"),
        "core_log": os.path.join(data_dir, "hakimi-core.log"),
        "worker_log": os.path.join(data_dir, "hakimi-worker.log"),
        "webui_log": os.path.join(data_dir, "webui.log"),
    }


def resolve_core_engine(project_dir: str) -> str:
    env = _env.parse_file(os.path.join(os.path.abspath(project_dir), "bot.env"))
    raw = str(env.get("CORE_ENGINE") or os.environ.get("CORE_ENGINE") or "cc_connect").strip().lower()
    return "native" if raw == "native" else "cc_connect"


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


def _is_role_alive(pid_path: str, *, role_substr: str) -> int:
    pid, _meta = _read_pid_file(pid_path)
    if pid <= 0 or not _locks.is_pid_alive(pid):
        return 0
    # Best-effort cmdline verification on POSIX to defeat PID reuse
    if os.name != "nt":
        try:
            out = subprocess.check_output(
                ["ps", "-p", str(pid), "-o", "command="],
                stderr=subprocess.DEVNULL,
                timeout=2.0,
            ).decode("utf-8", errors="replace")
            if role_substr and role_substr not in out:
                return 0
        except Exception:
            pass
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
    env = _env.parse_file(p["env"])
    port = int(env.get("CORE_API_PORT") or os.environ.get("CORE_API_PORT") or 9820)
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
    env_cfg = _env.parse_file(os.path.join(root, "bot.env"))
    for k, v in env_cfg.items():
        if k and v is not None:
            env[k] = str(v)
    env["BOT_ENV_FILE"] = os.path.join(root, "bot.env")
    env["PYTHONUTF8"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    cur_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = root + (os.pathsep + cur_pp if cur_pp else "")
    return env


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
            with _rdb.read_conn(rt_path) as conn:
                row = conn.execute("SELECT value FROM meta_kv WHERE key = 'migrated_from_legacy'").fetchone()
                if row and str(row[0] or "").strip():
                    return
        res = _mig.migrate_legacy_to_runtime_db(data_dir, runtime_db_path=rt_path, create_backup=True)
        if not res.get("ok"):
            print(f"[runner] runtime.db 迁移告警：{res.get('errors')}", file=sys.stderr)
    except Exception as exc:
        print(f"[runner] runtime.db 迁移跳过（{_san.sanitize_error_text(exc)}）", file=sys.stderr)


def start_native_bot(project_dir: str, *, foreground: bool = False) -> int:
    """Start ``hakimi-worker`` + ``hakimi-core`` (2 bot daemons; ``webui`` is the 3rd)."""
    p = native_paths(project_dir)
    os.makedirs(p["run_dir"], exist_ok=True)
    os.makedirs(p["data_dir"], exist_ok=True)
    _ensure_legacy_migrated(p["root"])

    py_bin = _env.resolve_python_bin(p["root"])
    env = _build_daemon_env(p["root"])
    core_port = int(env.get("CORE_API_PORT") or 9820)

    # 1. Start hakimi-worker if not already running
    spawned_worker = False
    worker_pid = _is_role_alive(p["pid_worker"], role_substr="hakimi.daemons.worker")
    if not worker_pid:
        try:
            if os.path.exists(p["stop_worker"]):
                os.remove(p["stop_worker"])
        except OSError:
            pass
        wproc = _spawn_daemon(
            [py_bin, "-m", "hakimi.daemons.worker"],
            cwd=p["root"],
            env=env,
            log_path=p["worker_log"],
        )
        worker_pid = wproc.pid
        spawned_worker = True
        _write_pid_file(p["pid_worker"], worker_pid, role="hakimi-worker", project_dir=p["root"])

    # 2. Start hakimi-core (foreground or detached)
    if foreground:
        print(f"启动 hakimi-core（前台模式）| hakimi-worker PID {worker_pid}")
        try:
            rc = subprocess.call([py_bin, "-m", "hakimi.daemons.core"], cwd=p["root"], env=env)
            return int(rc)
        finally:
            if spawned_worker:
                _stop_single_daemon(
                    p["pid_worker"],
                    role_substr="hakimi.daemons.worker",
                    stop_file=p["stop_worker"],
                    timeout=8.0,
                )

    core_pid = _is_role_alive(p["pid_core"], role_substr="hakimi.daemons.core")
    if core_pid:
        print(f"hakimi-core 已在后台运行（PID {core_pid}），hakimi-worker PID {worker_pid}。")
        return 0

    try:
        if os.path.exists(p["stop_core"]):
            os.remove(p["stop_core"])
    except OSError:
        pass
    cproc = _spawn_daemon(
        [py_bin, "-m", "hakimi.daemons.core"],
        cwd=p["root"],
        env=env,
        log_path=p["core_log"],
    )
    _write_pid_file(p["pid_core"], cproc.pid, role="hakimi-core", project_dir=p["root"])

    # Wait up to 8s for Control API :9820 to come up and stay healthy
    deadline = time.monotonic() + 8.0
    ready = False
    while time.monotonic() < deadline:
        if cproc.poll() is not None:
            print(f"hakimi-core 启动后立即退出（code={cproc.returncode}），请查看日志：{p['core_log']}", file=sys.stderr)
            _remove_pid_file(p["pid_core"], expected_pid=cproc.pid)
            if spawned_worker:
                _stop_single_daemon(
                    p["pid_worker"],
                    role_substr="hakimi.daemons.worker",
                    stop_file=p["stop_worker"],
                    timeout=8.0,
                )
            return 1
        if _tcp_open("127.0.0.1", core_port, timeout=0.3):
            ready = True
            break
        time.sleep(0.25)

    if not ready and cproc.poll() is not None:
        _remove_pid_file(p["pid_core"], expected_pid=cproc.pid)
        if spawned_worker:
            _stop_single_daemon(
                p["pid_worker"],
                role_substr="hakimi.daemons.worker",
                stop_file=p["stop_worker"],
                timeout=8.0,
            )
        return 1

    print("机器人（Architecture B · native）已在后台启动！")
    print(f"  hakimi-core   : PID {cproc.pid} (Control API http://127.0.0.1:{core_port})")
    print(f"  hakimi-worker : PID {worker_pid}")
    print(f"  日志路径      : {p['core_log']} | {p['worker_log']}")
    return 0


def _stop_single_daemon(
    pid_path: str,
    *,
    role_substr: str,
    stop_file: str,
    graceful_hook=None,
    timeout: float = 10.0,
) -> bool:
    pid = _is_role_alive(pid_path, role_substr=role_substr)
    if not pid:
        _remove_pid_file(pid_path)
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
    dead = _proc.kill_process_tree(pid, graceful_timeout=min(8.0, timeout), kill_timeout=3.0)
    if dead or not _locks.is_pid_alive(pid):
        _remove_pid_file(pid_path, expected_pid=pid)
    try:
        if os.path.exists(stop_file):
            os.remove(stop_file)
    except OSError:
        pass
    return True


def stop_native_bot(project_dir: str, *, timeout: float = 12.0) -> Dict[str, bool]:
    """Stop ``hakimi-core`` and ``hakimi-worker`` in parallel (<15s)."""
    p = native_paths(project_dir)

    def _stop_core() -> bool:
        return _stop_single_daemon(
            p["pid_core"],
            role_substr="hakimi.daemons.core",
            stop_file=p["stop_core"],
            graceful_hook=lambda: _core_api_request(p["root"], "POST", "/api/core/shutdown", timeout=2.0),
            timeout=timeout,
        )

    def _stop_worker() -> bool:
        return _stop_single_daemon(
            p["pid_worker"],
            role_substr="hakimi.daemons.worker",
            stop_file=p["stop_worker"],
            timeout=timeout,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_core = pool.submit(_stop_core)
        f_worker = pool.submit(_stop_worker)
        return {"core": bool(f_core.result()), "worker": bool(f_worker.result())}


def reload_native_core(project_dir: str) -> Tuple[bool, str]:
    res = _core_api_request(project_dir, "POST", "/api/core/reload", timeout=5.0)
    if isinstance(res, dict) and res.get("ok"):
        return True, "hakimi-core 已热重载配置与策略。"
    return False, "无法连接 hakimi-core Control API 执行热重载。"


def native_status(project_dir: str) -> Dict[str, Any]:
    p = native_paths(project_dir)
    env = _env.parse_file(p["env"])
    core_port = int(env.get("CORE_API_PORT") or os.environ.get("CORE_API_PORT") or 9820)
    core_pid = _is_role_alive(p["pid_core"], role_substr="hakimi.daemons.core")
    worker_pid = _is_role_alive(p["pid_worker"], role_substr="hakimi.daemons.worker")
    api_up = _tcp_open("127.0.0.1", core_port, timeout=0.4) if core_pid else False
    live_snap = _core_api_request(p["root"], "GET", "/api/core/status", timeout=2.0) if api_up else None
    return {
        "engine": resolve_core_engine(p["root"]),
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
