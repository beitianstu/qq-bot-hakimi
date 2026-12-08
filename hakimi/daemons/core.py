"""Layer 3: ``hakimi-core`` — single-process asyncio QQ bot engine & Control API (:9820).

Replaces ``onebot-ws-guard.py`` + ``cc-connect`` + ``N×agy-acp-wrapper.py`` with one
unified pure-I/O asyncio daemon:
- Direct NapCat OneBot v11 WS (:3001) + Keep-Alive HTTP (:3000)
- Single inbound write of ``memory_text`` (with ``[表情:狗头]``) to ``memory.db:raw_messages``
  (``auto_consolidate=False``) + ``worker_jobs(memory_consolidate)`` enqueue
- Single authoritative per-chat ``asyncio.Lock`` + coalescing + ambient gate + repeat-chain
- ``ACPSessionPool`` (K=5 group sessions per ``hajimi-chat`` proc + isolated admin DM proc)
- Lazy 120s-auto-exit ``MediaHelperClient`` (0 idle RAM)
- Embedded 1-thread stdlib ``ThreadingHTTPServer`` (:9820, Bearer ``data/run/core.token``)
  bridged via ``asyncio.run_coroutine_threadsafe`` + shared ``EventBus`` SSE
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import datetime
import hmac
import http.server
import json
import math
import os
import queue
import random
import re
import secrets
import signal
import socketserver
import sqlite3
import sys
import threading
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Set, Tuple

from hakimi.acp import media_helper as _media_helper
from hakimi.acp import pool as _acp_pool
from hakimi.acp import sandbox as _acp_sandbox
from hakimi.infra import env as _env
from hakimi.infra import locks as _locks
from hakimi.infra import outbound_protocol as _outbound
from hakimi.infra import permissions as _perm
from hakimi.infra import plugin_host as _plugin_host
from hakimi.infra import plugins as _plugins
from hakimi.infra import sanitize as _san
from hakimi.qq import actions as _qq_actions_eng
from hakimi.qq import lookup as _qq_lookup
from hakimi.qq import onebot as _onebot
from hakimi.qq import prompt as _qq_prompt
from hakimi.qq import scheduler as _qq_sched
from hakimi.store import jobs as _store_jobs
from hakimi.store import messages as _store_msgs
from hakimi.store import runtime_db as _rdb
from hakimi.store import sessions as _store_sess
from hakimi.store import tokens as _store_tokens
from memory_engine import db as _mem_db
from memory_engine import ingest as _mem_ingest
import emotion_state as _emotion
import qq_actions as _qq_actions
import social_ml as _social_ml
import turn_diagnostics as _turn_diag
import user_memory as _user_memory

try:
    from bot_core import sandbox_sync as _sandbox_sync
except Exception:
    _sandbox_sync = None

try:
    import group_requests as _group_requests
except Exception:
    _group_requests = None

TZ_CN = datetime.timezone(datetime.timedelta(hours=8))
MAX_SSE_SUBSCRIBERS = 8
SSE_QUEUE_MAXSIZE = 256
SSE_PING_SECS = 15.0
DEFAULT_CORE_API_PORT = 9820
ROLLOVER_TURN_THRESHOLD = 20
MAX_CONTROL_API_CONCURRENT = 16


def _log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        sys.stderr.write(f"[{ts}] [hakimi-core] {msg}\n")
        sys.stderr.flush()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Thread-Safe Shared EventBus for Control API SSE
# ---------------------------------------------------------------------------

class EventBus:
    """Bounded thread-safe fan-out queue for ``/api/core/events/stream`` (MAX_SSE=8)."""

    def __init__(self, *, max_subscribers: int = MAX_SSE_SUBSCRIBERS, max_queue: int = SSE_QUEUE_MAXSIZE) -> None:
        self._lock = threading.Lock()
        self._max_subs = max(1, int(max_subscribers))
        self._max_queue = max(8, int(max_queue))
        self._subs: Set[queue.Queue] = set()
        self._seq = 0

    def subscribe(self) -> Optional[queue.Queue]:
        with self._lock:
            if len(self._subs) >= self._max_subs:
                return None
            q: queue.Queue = queue.Queue(maxsize=self._max_queue)
            self._subs.add(q)
            return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            self._subs.discard(q)

    def close(self) -> None:
        """Wake all active SSE subscribers immediately by pushing ``None`` sentinel."""
        with self._lock:
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(None)
            except queue.Full:
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait(None)
                except queue.Full:
                    pass

    def publish(self, event_type: str, data: Dict[str, Any]) -> None:
        with self._lock:
            self._seq += 1
            payload = {
                "id": self._seq,
                "type": str(event_type or "event"),
                "ts": int(time.time()),
                "data": data,
            }
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(payload)
            except queue.Full:
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    pass

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subs)


# ---------------------------------------------------------------------------
# Token Persistence (data/run/core.token, 0o600)
# ---------------------------------------------------------------------------

def ensure_core_token(token_path: str, *, explicit_token: str = "") -> str:
    """Resolve or generate the Control API Bearer token (atomic 0o600)."""
    tok = str(explicit_token or "").strip()
    if not tok and os.path.isfile(token_path):
        try:
            with open(token_path, "r", encoding="utf-8") as f:
                tok = f.read().strip()
        except OSError:
            tok = ""
    if not tok:
        tok = secrets.token_urlsafe(32)
    parent = os.path.dirname(os.path.abspath(token_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    _locks.atomic_write_text(token_path, tok + "\n", mode=0o600)
    return tok


# ---------------------------------------------------------------------------
# Embedded 1-Thread Control API (ThreadingHTTPServer on 127.0.0.1:9820)
# ---------------------------------------------------------------------------

class _ControlHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = True


def _make_control_handler(daemon: "HakimiCoreDaemon", token: str):
    class ControlHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 15.0

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _check_auth(self) -> bool:
            auth = str(self.headers.get("Authorization") or "").strip()
            if not auth.lower().startswith("bearer "):
                return False
            supplied = auth[7:].strip()
            return bool(supplied and hmac.compare_digest(supplied, token))

        def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> Dict[str, Any]:
            try:
                clen = int(self.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                clen = 0
            if clen <= 0:
                return {}
            if clen > 2 * 1024 * 1024:
                raise ValueError("payload_too_large")
            raw = self.rfile.read(clen)
            data = json.loads(raw.decode("utf-8", errors="replace"))
            return data if isinstance(data, dict) else {}

        def _run_coro(self, coro: Any, timeout: float = 15.0) -> Any:
            loop = daemon.loop
            if loop is None or not loop.is_running():
                raise RuntimeError("core_loop_not_running")
            fut = asyncio.run_coroutine_threadsafe(coro, loop)
            return fut.result(timeout=timeout)

        def _handle_sse(self, release_api_sem: Optional[Any] = None) -> None:
            q = daemon.event_bus.subscribe()
            if q is None:
                return self._send_json(429, {"ok": False, "error": "too_many_sse_clients"})
            # EventBus bounds SSE streams to MAX_SSE_SUBSCRIBERS; release general API slot before streaming
            if callable(release_api_sem):
                release_api_sem()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.close_connection = True
            self.end_headers()
            try:
                snap = daemon.get_status_snapshot()
                init_line = f"event: status\ndata: {json.dumps(snap, ensure_ascii=False)}\n\n"
                self.wfile.write(init_line.encode("utf-8"))
                self.wfile.flush()
                while not daemon.stopping:
                    try:
                        ev = q.get(timeout=SSE_PING_SECS)
                        if ev is None:
                            break
                        frame = (
                            f"id: {ev['id']}\n"
                            f"event: {ev['type']}\n"
                            f"data: {json.dumps(ev['data'], ensure_ascii=False)}\n\n"
                        )
                        self.wfile.write(frame.encode("utf-8"))
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                daemon.event_bus.unsubscribe(q)

        def _dispatch(self, method: str) -> None:
            api_sem = getattr(daemon, "_api_sem", None)
            sem_acquired = False
            if api_sem is not None:
                sem_acquired = bool(api_sem.acquire(blocking=False))
                if not sem_acquired:
                    self.close_connection = True
                    return self._send_json(503, {"ok": False, "error": "too_many_concurrent_requests"})

            def _release_once() -> None:
                nonlocal sem_acquired
                if sem_acquired and api_sem is not None:
                    sem_acquired = False
                    try:
                        api_sem.release()
                    except ValueError:
                        pass

            try:
                if not self._check_auth():
                    return self._send_json(401, {"ok": False, "error": "unauthorized"})
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path.rstrip("/") or "/"
                qs = urllib.parse.parse_qs(parsed.query)

                try:
                    if method == "GET" and path == "/api/core/status":
                        return self._send_json(200, {"ok": True, **daemon.get_status_snapshot()})

                    if method == "GET" and path == "/api/core/events/stream":
                        return self._handle_sse(release_api_sem=_release_once)

                    if method == "GET" and path == "/api/core/sessions":
                        rows = _store_sess.list_sessions(db_path=daemon.runtime_db_path)
                        return self._send_json(200, {"ok": True, "sessions": rows})

                    if path.startswith("/api/core/sessions/"):
                        ck = urllib.parse.unquote(path[len("/api/core/sessions/"):]).strip("/")
                        if not ck:
                            return self._send_json(400, {"ok": False, "error": "missing_chat_key"})
                        if method == "GET":
                            row = _store_sess.get_session(ck, db_path=daemon.runtime_db_path)
                            if row is None:
                                return self._send_json(404, {"ok": False, "error": "not_found"})
                            return self._send_json(200, {"ok": True, "session": row})
                        if method == "DELETE":
                            self._run_coro(daemon.reset_chat_session(ck), timeout=15.0)
                            return self._send_json(200, {"ok": True, "reset": True, "chat_key": ck})

                    if method == "POST" and path == "/api/core/send":
                        body = self._read_json()
                        res = self._run_coro(daemon.api_send_message(body), timeout=15.0)
                        return self._send_json(200, {"ok": bool(res.get("sent")), **res})

                    if method == "POST" and path == "/api/core/reload":
                        res = self._run_coro(daemon.reload_config(), timeout=15.0)
                        return self._send_json(200, {"ok": True, **res})

                    if method == "POST" and path == "/api/core/shutdown":
                        daemon.request_shutdown("api_shutdown")
                        return self._send_json(200, {"ok": True, "stopping": True})

                    if method == "GET" and path == "/api/core/jobs":
                        st = (qs.get("status") or [""])[0]
                        jtype = (qs.get("job_type") or [""])[0]
                        lim = int((qs.get("limit") or ["100"])[0] or 100)
                        jobs = _store_jobs.list_jobs(
                            status=st, job_type=jtype, limit=lim, db_path=daemon.runtime_db_path
                        )
                        summary = _store_jobs.queue_stats(db_path=daemon.runtime_db_path)
                        return self._send_json(200, {"ok": True, "summary": summary, "jobs": jobs})

                    return self._send_json(404, {"ok": False, "error": "not_found"})
                except ValueError as exc:
                    return self._send_json(400, {"ok": False, "error": str(exc)})
                except Exception as exc:
                    return self._send_json(
                        500, {"ok": False, "error": _san.sanitize_error_text(str(exc) or type(exc).__name__, 120)}
                    )
            finally:
                _release_once()

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def do_DELETE(self) -> None:
            self._dispatch("DELETE")

    return ControlHandler


# ---------------------------------------------------------------------------
# HakimiCoreDaemon
# ---------------------------------------------------------------------------

class HakimiCoreDaemon:
    """Native Architecture B core daemon."""

    def __init__(
        self,
        *,
        project_dir: str = _env.PROJECT_DIR,
        runtime_db_path: Optional[str] = None,
        mem_db_path: Optional[str] = None,
        api_host: str = "127.0.0.1",
        api_port: Optional[int] = None,
        api_token: str = "",
        napcat_ws_url: str = "",
        napcat_http_url: str = "",
        napcat_token: str = "",
        agy_bin: str = "",
        gemini_dir: str = "",
        enable_ws: bool = True,
        enable_control_api: bool = True,
    ) -> None:
        self.project_dir = os.path.abspath(os.path.expanduser(project_dir))
        self.data_dir = os.path.join(self.project_dir, "data")
        self.run_dir = os.path.join(self.data_dir, "run")
        os.makedirs(self.run_dir, exist_ok=True)

        # st_mtime_ns + st_size cached bot.env loader (zero hot-path disk reads per message)
        self._env_path = os.path.join(self.project_dir, "bot.env")
        self._env_cache_lock = threading.Lock()
        self._env_cache_sig: Optional[Tuple[int, int]] = None
        self._env_cache_fn: Any = None
        self._env_cache_data: Dict[str, str] = {}
        self._env_cache_loaded = False
        env = self._get_env()
        self.runtime_db_path = runtime_db_path or _rdb.resolve_db_path()
        self.mem_db_path = mem_db_path or _mem_db.resolve_db_path()
        self.api_host = api_host
        self.api_port = (
            int(api_port)
            if api_port is not None
            else int(env.get("CORE_API_PORT") or os.environ.get("CORE_API_PORT") or DEFAULT_CORE_API_PORT)
        )
        self.token_path = os.path.join(self.run_dir, "core.token")
        self.lock_path = os.path.join(self.run_dir, "core.lock")
        self.stop_file = os.path.join(self.run_dir, "core.stop")
        self.api_token = ensure_core_token(
            self.token_path,
            explicit_token=api_token or env.get("CORE_API_TOKEN") or os.environ.get("CORE_API_TOKEN", ""),
        )
        self.enable_ws = bool(enable_ws)
        self.enable_control_api = bool(enable_control_api)

        self.bot_qq_id = str(env.get("BOT_QQ_ID") or os.environ.get("BOT_QQ_ID") or "").strip()
        self.chat_cwd = os.path.join(self.project_dir, "chat-sandbox")
        self.admin_cwd = os.path.join(self.project_dir, "workspace")
        self.agy_bin = agy_bin or _env.resolve_agy_bin(env=env)
        self._chat_backend_env = {
            k: env[k] for k in ("ACP_AGENT", "ACP_AGENT_CMD", "ACP_AGENT_CWD", "ACP_THOUGHT_CONFIG_ID") if k in env
        }
        explicit_gdir = str(gemini_dir or "").strip()
        self.chat_gemini_dir = (
            _env.sanitize_chat_gemini_dir(explicit_gdir, env=env)
            if explicit_gdir
            else _env.resolve_chat_gemini_dir(env=env)
        )
        admin_cand = (
            f"{self.chat_gemini_dir}-admin"
            if explicit_gdir
            else _env.resolve_admin_gemini_dir(env=env)
        )
        self.admin_gemini_dir = _env.ensure_distinct_admin_gemini_dir(admin_cand, self.chat_gemini_dir)
        self.gemini_dir = self.chat_gemini_dir

        self.napcat_http = _onebot.NapCatHTTPClient(
            base_url=(
                napcat_http_url
                or env.get("NAPCAT_HTTP_URL")
                or env.get("NAPCAT_API_URL")
                or "http://127.0.0.1:3000"
            ),
            token=napcat_token if napcat_token else env.get("NAPCAT_TOKEN", ""),
        )
        self.ws_client = _onebot.NapCatWSClient(
            ws_url=napcat_ws_url or env.get("NAPCAT_WS_URL", "ws://127.0.0.1:3001"),
            token=napcat_token if napcat_token else env.get("NAPCAT_TOKEN", ""),
            on_event=self.handle_onebot_event,
            on_connect=self._on_ws_connect,
            on_disconnect=self._on_ws_disconnect,
            bot_qq_id=self.bot_qq_id,
            get_bot_qq_id=lambda: self.bot_qq_id,
            is_admin_sender=self._is_admin_sender,
        )
        self.bot_msg_ids = _qq_actions_eng.BotMsgIdRing(maxlen=512)
        self.actions = _qq_actions_eng.OutboundActionEngine(
            self.napcat_http,
            bot_qq_id=self.bot_qq_id,
            bot_msg_ids=self.bot_msg_ids,
            runtime_db_path=self.runtime_db_path,
            project_dir=self.project_dir,
        )
        self.coordinator = _qq_sched.ChatTurnCoordinator()
        self._recent_poke_speakers: Dict[str, Dict[str, float]] = {}
        self._diagnostics_path = os.path.join(self.data_dir, "turn_diagnostics.db")
        self._social_ml_path = os.path.join(self.data_dir, "social_ml.db")
        self._social_feedback_tasks: Dict[str, asyncio.Task] = {}
        self.media_helper = _media_helper.MediaHelperClient(project_dir=self.project_dir)
        self.plugin_host = _plugin_host.PluginHostClient(project_dir=self.project_dir)
        self.acp_pool = _acp_pool.ACPSessionPool(
            chat_cwd=self.chat_cwd,
            admin_cwd=self.admin_cwd,
            agy_bin=self.agy_bin,
            backend_env=self._chat_backend_env,
            chat_agent="hajimi-chat",
            gemini_dir="",
            chat_gemini_dir=self.chat_gemini_dir,
            admin_gemini_dir=self.admin_gemini_dir,
            max_sessions_per_proc=int(env.get("ACP_SESSIONS_PER_PROC", "5") or 5),
            runtime_db_path=self.runtime_db_path,
            on_admin_permission=self._handle_admin_permission,
            on_privileged_taint=self._on_privileged_taint,
        )

        self.event_bus = EventBus()
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self._stop_ev: Optional[asyncio.Event] = None
        self._stopping = False
        self._started_at = time.time()
        self._napcat_online: Optional[bool] = None
        self._last_online_alert_ts = 0.0
        self._http_server: Optional[_ControlHTTPServer] = None
        self._http_thread: Optional[threading.Thread] = None
        self._status_lock = threading.Lock()
        self._cached_sched_stats: Dict[str, Any] = {"busy_chats": [], "queued_counts": {}, "active_tasks": 0}
        self._cached_pool_stats: Dict[str, Any] = {"chat_procs": [], "admin_proc": None, "active_chats": 0}

        # Interactive admin DM permission approval (when ADMIN_DM_TURBO=0 or session is tainted)
        self._pending_perm_futures: Dict[str, Tuple[asyncio.Future, List[Dict[str, Any]]]] = {}
        self._perm_locks: Dict[str, asyncio.Lock] = {}
        self._admin_allow_all_sids: Set[str] = set()
        self._sid_to_chat_key: Dict[str, str] = {}
        self._runtime_taint: Dict[str, Set[str]] = {}
        self._turn_allow_local_tools: Dict[str, bool] = {}
        self._envelope_miss_streaks: Dict[str, int] = {}
        # Per-chat incremental history watermark: chat_key -> (sid, last_ts, last_msg_id)
        self._session_history_watermarks: Dict[str, Tuple[str, float, str]] = {}
        self._turn_tasks: Set[asyncio.Task] = set()
        # Isolated archival thread pool (prevents 95% ignored chatter from starving default asyncio pool)
        self._archive_executor: concurrent.futures.ThreadPoolExecutor = concurrent.futures.ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="hakimi-archive"
        )
        self._archive_executor_closed = False
        self._archive_futures: Dict[str, List[concurrent.futures.Future]] = {}
        # Control API (:9820) bounded concurrency guard
        self._api_sem = threading.BoundedSemaphore(MAX_CONTROL_API_CONCURRENT)

    def _get_env(self, *, force: bool = False) -> Dict[str, str]:
        """Load ``bot.env`` cached by ``(st_mtime_ns, st_size)`` to avoid hot-path disk reads."""
        parse_fn = _env.parse_file
        try:
            st = os.stat(self._env_path)
            sig: Optional[Tuple[int, int]] = (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            sig = None
        with self._env_cache_lock:
            if (
                (not force)
                and self._env_cache_loaded
                and self._env_cache_fn is parse_fn
                and self._env_cache_sig == sig
            ):
                return dict(self._env_cache_data)
        parsed = parse_fn(self._env_path)
        data = dict(parsed) if isinstance(parsed, dict) else {}
        with self._env_cache_lock:
            self._env_cache_sig = sig
            self._env_cache_fn = parse_fn
            self._env_cache_data = dict(data)
            self._env_cache_loaded = True
        return data

    def _invalidate_env_cache(self) -> None:
        with self._env_cache_lock:
            self._env_cache_loaded = False
            self._env_cache_sig = None

    def _is_admin_sender(self, user_id: str) -> bool:
        uid = str(user_id or "").strip()
        if not uid:
            return False
        env = self._get_env()
        return uid in set(_env.split_csv(env.get("ADMIN_QQ_IDS", "")))

    def _run_in_archive_pool(self, fn: Any, *args: Any) -> asyncio.Future:
        loop = asyncio.get_running_loop()
        if self._archive_executor_closed:
            return asyncio.ensure_future(asyncio.to_thread(fn, *args))
        try:
            return loop.run_in_executor(self._archive_executor, fn, *args)
        except RuntimeError:
            return asyncio.ensure_future(asyncio.to_thread(fn, *args))

    def _schedule_archive_fire_and_forget(self, chat_key: str, fn: Any) -> None:
        """Schedule low-priority chatter DB archival on ``_archive_executor`` without binding to an event loop."""
        if self._archive_executor_closed:
            return
        # Prune done futures and enforce backpressure cap against floods
        total_pending = 0
        for ck_k in list(self._archive_futures.keys()):
            alive = [f for f in self._archive_futures[ck_k] if not f.done()]
            if alive:
                self._archive_futures[ck_k] = alive
                total_pending += len(alive)
            else:
                self._archive_futures.pop(ck_k, None)
        chat_pending = self._archive_futures.get(chat_key, [])
        if len(chat_pending) >= 128 or total_pending >= 512:
            return
        try:
            fut = self._archive_executor.submit(fn)
        except RuntimeError:
            return
        self._archive_futures.setdefault(chat_key, []).append(fut)

    async def _flush_chat_archives(self, chat_key: str, *, timeout: float = 2.0) -> None:
        """Ensure pending background chatter writes for ``chat_key`` commit before delta history reads."""
        futs = [f for f in self._archive_futures.pop(chat_key, ()) if not f.done()]
        if not futs:
            return
        try:
            await asyncio.to_thread(concurrent.futures.wait, futs, timeout=timeout)
        except Exception:
            pass

    def _shutdown_archive_executor(self) -> None:
        if not self._archive_executor_closed:
            self._archive_executor_closed = True
            try:
                self._archive_executor.shutdown(wait=True)
            except Exception:
                pass

    async def stop(self) -> None:
        """Gracefully stop background tasks and cleanly shut down the archival thread pool."""
        self.request_shutdown("stop")
        feedback_tasks = list(self._social_feedback_tasks.values())
        for task in feedback_tasks:
            task.cancel()
        await asyncio.gather(*feedback_tasks, return_exceptions=True)
        all_futs = [f for flist in self._archive_futures.values() for f in flist if not f.done()]
        self._archive_futures.clear()
        if all_futs:
            try:
                await asyncio.to_thread(concurrent.futures.wait, all_futs, timeout=2.0)
            except Exception:
                pass
        await asyncio.to_thread(self._shutdown_archive_executor)

    def _is_shutting_down(self) -> bool:
        return bool(self._stopping or (self._stop_ev is not None and self._stop_ev.is_set()))

    @property
    def stopping(self) -> bool:
        return self._stopping

    def request_shutdown(self, reason: str = "signal") -> None:
        self._stopping = True
        _log(f"shutdown requested ({reason})")
        if self.loop is not None and self._stop_ev is not None:
            try:
                self.loop.call_soon_threadsafe(self._stop_ev.set)
            except Exception:
                pass

    def _sync_sandbox_files(self) -> None:
        os.makedirs(self.chat_cwd, exist_ok=True)
        os.makedirs(self.admin_cwd, exist_ok=True)
        _acp_sandbox.ensure_chat_agent_file(self.chat_cwd)
        if _sandbox_sync is not None:
            try:
                _sandbox_sync.sync_chat_sandbox(
                    self.project_dir, include_follow_repeat=False, builtins_only=True
                )
            except TypeError:
                try:
                    _sandbox_sync.sync_chat_sandbox(self.project_dir, include_follow_repeat=False)
                except Exception as exc:
                    _log(f"sandbox_sync warning: {_san.sanitize_error_text(exc)}")
            except Exception as exc:
                _log(f"sandbox_sync warning: {_san.sanitize_error_text(exc)}")

    def start_control_api(self) -> int:
        handler_cls = _make_control_handler(self, self.api_token)
        srv = _ControlHTTPServer((self.api_host, self.api_port), handler_cls)
        self._http_server = srv
        actual_port = int(srv.server_address[1])
        self.api_port = actual_port
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.5}, name="hakimi-core-api", daemon=True)
        t.start()
        self._http_thread = t
        _log(f"control API listening on http://{self.api_host}:{actual_port}")
        return actual_port

    def stop_control_api(self) -> None:
        srv = self._http_server
        self._http_server = None
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass

    def _prune_idle_chat_maps(self, max_entries: int = 512) -> None:
        """Bound per-chat/per-sid in-memory maps against unbounded growth (SYS-M10)."""
        if len(self._perm_locks) > max_entries:
            for k, lk in list(self._perm_locks.items()):
                if not lk.locked() and k not in self._pending_perm_futures:
                    self._perm_locks.pop(k, None)
                    if len(self._perm_locks) <= max_entries:
                        break
        if len(self._sid_to_chat_key) > max_entries:
            excess = len(self._sid_to_chat_key) - max_entries
            for s in list(self._sid_to_chat_key.keys())[:excess]:
                self._sid_to_chat_key.pop(s, None)
                self._runtime_taint.pop(s, None)
                self._turn_allow_local_tools.pop(s, None)
                self._admin_allow_all_sids.discard(s)
        if len(self._runtime_taint) > max_entries:
            excess = len(self._runtime_taint) - max_entries
            for s in list(self._runtime_taint.keys())[:excess]:
                if s not in self._sid_to_chat_key:
                    self._runtime_taint.pop(s, None)
        if len(self._turn_allow_local_tools) > max_entries:
            excess = len(self._turn_allow_local_tools) - max_entries
            for s in list(self._turn_allow_local_tools.keys())[:excess]:
                if s not in self._sid_to_chat_key:
                    self._turn_allow_local_tools.pop(s, None)
        if len(self._envelope_miss_streaks) > max_entries:
            excess = len(self._envelope_miss_streaks) - max_entries
            for k in list(self._envelope_miss_streaks.keys())[:excess]:
                self._envelope_miss_streaks.pop(k, None)
        if len(self._session_history_watermarks) > max_entries:
            excess = len(self._session_history_watermarks) - max_entries
            for k in list(self._session_history_watermarks.keys())[:excess]:
                self._session_history_watermarks.pop(k, None)

    def _refresh_loop_status_cache(self) -> None:
        """Refresh thread-safe status caches from the event loop thread."""
        try:
            sched = self.coordinator.stats()
        except Exception:
            sched = None
        try:
            pool = self.acp_pool.active_stats()
        except Exception:
            pool = None
        with self._status_lock:
            if sched is not None:
                self._cached_sched_stats = sched
            if pool is not None:
                self._cached_pool_stats = pool

    def _safe_pool_stats(self) -> Dict[str, Any]:
        for _ in range(3):
            try:
                stats = self.acp_pool.active_stats()
                with self._status_lock:
                    self._cached_pool_stats = stats
                return stats
            except RuntimeError:
                continue
            except Exception:
                break
        with self._status_lock:
            return dict(self._cached_pool_stats)

    def get_status_snapshot(self) -> Dict[str, Any]:
        try:
            sched_stats = self.coordinator.stats()
            with self._status_lock:
                self._cached_sched_stats = sched_stats
        except Exception:
            with self._status_lock:
                sched_stats = dict(self._cached_sched_stats)
        pool_stats = self._safe_pool_stats()
        try:
            wj_stats = _store_jobs.queue_stats(db_path=self.runtime_db_path)
        except Exception:
            wj_stats = {"pending": 0, "running": 0, "done": 0, "failed": 0}
        with self._status_lock:
            return {
                "engine": "native",
                "pid": os.getpid(),
                "uptime_secs": int(max(0.0, time.time() - self._started_at)),
                "bot_qq_id": self.bot_qq_id,
                "napcat_ws_connected": self.ws_client.connected,
                "napcat_online": self._napcat_online,
                "ws_reconnects": self.ws_client.reconnect_count,
                "sse_clients": self.event_bus.subscriber_count,
                "scheduler": sched_stats,
                "acp_pool": pool_stats,
                "worker_jobs": wj_stats,
            }

    async def _on_ws_connect(self) -> None:
        _log("NapCat WS connected")
        if not self.bot_qq_id:
            try:
                info = await self.napcat_http.acall_api("get_login_info", {}, timeout=4.0)
                uid = str((info.get("data") or {}).get("user_id") or "").strip()
                if uid:
                    self.bot_qq_id = uid
                    self.actions.bot_qq_id = uid
            except Exception:
                pass
        self.event_bus.publish("status", {"napcat_ws_connected": True, "bot_qq_id": self.bot_qq_id})

    async def _on_ws_disconnect(self, reason: str) -> None:
        _log(f"NapCat WS disconnected ({reason})")
        self.event_bus.publish("status", {"napcat_ws_connected": False, "reason": reason})

    async def _health_loop(self) -> None:
        assert self._stop_ev is not None
        last_evict = time.monotonic()
        while not self._stop_ev.is_set():
            # Cross-platform stop-file check (critical for Windows graceful stop)
            if os.path.isfile(self.stop_file):
                try:
                    os.remove(self.stop_file)
                except OSError:
                    pass
                self.request_shutdown("stop_file")
                return
            # Periodic NapCat get_status.online probe
            if self.enable_ws:
                try:
                    st = await self.napcat_http.acall_api("get_status", {}, timeout=4.0)
                    online = (st.get("data") or {}).get("online") if isinstance(st.get("data"), dict) else None
                    if online is not None:
                        self._napcat_online = bool(online)
                        if not self._napcat_online and (time.time() - self._last_online_alert_ts) > 300:
                            self._last_online_alert_ts = time.time()
                            _log("WARNING: NapCat reports QQ account offline (get_status.online=false)")
                            self.event_bus.publish("alert", {"kind": "napcat_offline", "online": False})
                except Exception:
                    pass
            if (time.monotonic() - last_evict) >= 300.0:
                last_evict = time.monotonic()
                self._prune_idle_chat_maps()
                try:
                    await self.acp_pool.evict_idle()
                except Exception:
                    pass
            self._refresh_loop_status_cache()
            try:
                await asyncio.wait_for(self._stop_ev.wait(), timeout=5.0)
            except asyncio.TimeoutError:
                continue

    async def reload_config(self) -> Dict[str, Any]:
        self._invalidate_env_cache()
        env = self._get_env(force=True)
        # MEM-H9: refresh process os.environ from bot.env (skipping dangerous loader keys)
        for k, v in env.items():
            if k and v is not None and not _env.is_dangerous_env_key(k):
                os.environ[k] = str(v)
        if env.get("BOT_QQ_ID"):
            self.bot_qq_id = str(env["BOT_QQ_ID"]).strip()
            self.actions.bot_qq_id = self.bot_qq_id
        _perm.invalidate_cache()
        _perm.load_policy_snapshot(force=True)
        _plugins.invalidate_cache()
        _plugins.builtin_flags_snapshot(force=True)
        await asyncio.to_thread(self._sync_sandbox_files)
        self.event_bus.publish("status", {"reloaded": True})
        return {"reloaded": True, "ts": int(time.time())}

    async def reset_chat_session(self, chat_key: str) -> None:
        # SYS-H7 / MEM-H9: identify ONLY this chat's old_sid(s) before reset so other chats/admins are unaffected
        old_sids: Set[str] = {s for s, ck in list(self._sid_to_chat_key.items()) if ck == chat_key}
        try:
            sess_before = await asyncio.to_thread(_store_sess.get_session, chat_key, db_path=self.runtime_db_path)
            if sess_before and str(sess_before.get("active_agy_sid") or "").strip():
                old_sids.add(str(sess_before["active_agy_sid"]).strip())
        except Exception:
            pass
        # C P1-5: clear pending queue BEFORE cancelling active turn, then await cancelled task
        # before resetting ACP/DB session so an in-flight upsert_session cannot clobber the fresh session.
        self.coordinator.clear_queue(chat_key)
        active_task = self.coordinator.get_active_task(chat_key)
        self.coordinator.cancel_active_turn(chat_key)
        if active_task is not None and (not active_task.done()) and (active_task is not asyncio.current_task()):
            try:
                await asyncio.wait_for(active_task, timeout=2.0)
            except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                pass
        await self.acp_pool.reset_session(chat_key)
        for old_sid in old_sids:
            self._admin_allow_all_sids.discard(old_sid)
            self._runtime_taint.pop(old_sid, None)
            self._turn_allow_local_tools.pop(old_sid, None)
            self._sid_to_chat_key.pop(old_sid, None)
            try:
                _user_memory.clear_session_state(old_sid)
            except Exception:
                pass
        self._envelope_miss_streaks.pop(chat_key, None)
        self._session_history_watermarks.pop(chat_key, None)
        self._prune_idle_chat_maps()
        self._refresh_loop_status_cache()
        self.event_bus.publish("session", {"chat_key": chat_key, "action": "reset"})

    async def api_send_message(self, body: Dict[str, Any]) -> Dict[str, Any]:
        ck = str(body.get("chat_key") or "").strip()
        gid = str(body.get("group_id") or "").strip()
        uid = str(body.get("user_id") or "").strip()
        msg = body.get("message")
        if msg is None:
            raise ValueError("missing_message")
        if ck.startswith("g:"):
            is_group, gid = True, ck[2:]
        elif ck.startswith("dm:"):
            is_group, uid = False, ck[3:]
        elif gid:
            is_group, ck = True, f"g:{gid}"
        elif uid:
            is_group, ck = False, f"dm:{uid}"
        else:
            raise ValueError("missing_target")
        env = self._get_env()
        admin_ids = set(_env.split_csv(env.get("ADMIN_QQ_IDS", "")))
        is_target_global_admin = True if is_group else (uid in admin_ids)
        return await asyncio.to_thread(
            self.actions.send_filtered_message,
            message=msg,
            chat_key=ck,
            is_group=is_group,
            group_id=gid,
            user_id=uid,
            actor_role="admin",
            is_global_admin=is_target_global_admin,
            reply_to_id=str(body.get("reply_to_id") or ""),
        )

    # ------------------------------------------------------------------
    # Admin DM Interactive Permission Prompt (ADMIN_DM_TURBO=0)
    # ------------------------------------------------------------------

    @staticmethod
    def _safe_event_int(val: Any, default: int) -> int:
        if val is None or isinstance(val, bool):
            return default
        if isinstance(val, float) and not math.isfinite(val):
            return default
        try:
            v = int(val)
        except (TypeError, ValueError, OverflowError):
            return default
        if v < -(1 << 63) or v > (1 << 63) - 1:
            return default
        return v

    @staticmethod
    def _safe_scalar_id(val: Any) -> str:
        if val is None or isinstance(val, (bool, dict, list, tuple, set)):
            return ""
        if isinstance(val, float) and not math.isfinite(val):
            return ""
        s = str(val).strip()
        return s if (s.isascii() and s.isdigit() and s != "0") else ""

    @staticmethod
    def _is_group_whitelisted(group_id: str, env: Dict[str, str]) -> bool:
        gid = str(group_id or "").strip()
        if not gid:
            return False
        wl_enabled = _env.coerce_bool(env.get("GROUP_WHITELIST_ENABLED", "0"), False)
        raw_wl = (
            env.get("GROUP_WHITELIST_IDS")
            or env.get("ALLOWED_GROUP_IDS")
            or env.get("GROUP_WHITELIST")
            or ""
        )
        wl_ids = set(_env.split_csv(raw_wl))
        if wl_enabled:
            return gid in wl_ids
        if env.get("GROUP_WHITELIST"):
            return gid in wl_ids
        return True

    def _on_privileged_taint(self, sid: str, reason: str) -> None:
        """Record mid-turn privileged session taint (e.g. Admin DM web_search) immediately + persistently."""
        if not sid or not reason:
            return
        self._runtime_taint.setdefault(sid, set()).add(str(reason))
        ck = self._sid_to_chat_key.get(sid, "")
        if ck:
            try:
                asyncio.create_task(
                    asyncio.to_thread(
                        _store_sess.set_untrusted_taint, ck, [str(reason)], db_path=self.runtime_db_path
                    )
                )
            except Exception:
                pass

    _PERSISTENT_PERM_RE = re.compile(
        r"(?:always|session|forever|permanent|(?<![a-z0-9])all(?![a-z0-9]))",
        re.IGNORECASE,
    )

    @staticmethod
    def _select_allow_once_permission_outcome(options: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Accept ONLY exact ``kind == 'allow_once'`` or exact ``kind == 'allow'`` without persistent scope tokens."""
        def _is_persistent_allow(opt: Dict[str, Any]) -> bool:
            kind = str(opt.get("kind") or "").strip().lower()
            oid = str(opt.get("optionId") or "").strip().lower()
            name = str(opt.get("name") or "").strip().lower()
            return bool(
                HakimiCoreDaemon._PERSISTENT_PERM_RE.search(kind)
                or HakimiCoreDaemon._PERSISTENT_PERM_RE.search(oid)
                or HakimiCoreDaemon._PERSISTENT_PERM_RE.search(name)
            )

        for opt in options:
            if (
                isinstance(opt, dict)
                and str(opt.get("kind") or "").strip().lower() == "allow_once"
                and not _is_persistent_allow(opt)
            ):
                return {"outcome": "selected", "optionId": str(opt.get("optionId") or "allow_once")}
        for opt in options:
            if (
                isinstance(opt, dict)
                and str(opt.get("kind") or "").strip().lower() == "allow"
                and not _is_persistent_allow(opt)
            ):
                return {"outcome": "selected", "optionId": str(opt.get("optionId") or "allow")}
        if not options:
            return {"outcome": "selected", "optionId": "allow"}
        return _acp_sandbox.select_reject_permission_outcome(options)

    async def _handle_admin_permission(self, sid: str, params: Dict[str, Any]) -> Dict[str, Any]:
        env = self._get_env()
        options = params.get("options") if isinstance(params.get("options"), list) else []
        tool_call = params.get("toolCall") if isinstance(params.get("toolCall"), dict) else {}
        admin_ids = _env.split_csv(env.get("ADMIN_QQ_IDS", ""))

        # Enforce bot_permissions + web_search plugin toggle BEFORE turbo / interactive approval!
        # Two-axis fail-closed enforcement:
        #   - ``needs_web``: any external web/fetch signal requires ``web_search`` + applies taint
        #   - ``needs_local``: anything not proven to be a pure web tool requires ``admin_dm_local_tools``
        #   Hybrid or unnamed web-titled calls require BOTH permissions!
        needs_web = _acp_sandbox.is_external_web_tool_call(tool_call)
        needs_local = not _acp_sandbox.is_confirmed_pure_web_tool_call(tool_call)
        if needs_web and (
            not _plugins.is_enabled("web_search")
            or not _perm.is_allowed(
                "web_search",
                actor_role="admin",
                group_id=None,
                is_dm=True,
                is_global_admin=True,
            )
        ):
            return _acp_sandbox.select_reject_permission_outcome(options)
        allow_local_tools = bool(self._turn_allow_local_tools.get(sid, True))
        if needs_local and (
            (not allow_local_tools)
            or not _perm.is_allowed(
                "admin_dm_local_tools",
                actor_role="admin",
                group_id=None,
                is_dm=True,
                is_global_admin=True,
            )
        ):
            return _acp_sandbox.select_reject_permission_outcome(options)
        is_web_tool = needs_web

        turbo = _env.coerce_bool(env.get("ADMIN_DM_TURBO", "1"), True)

        # Resolve active chat_key & persistent untrusted_taint (fail-closed across restarts & DB errors)
        chat_key = self._sid_to_chat_key.get(sid, "")
        sess_row: Optional[Dict[str, Any]] = None
        taint_reasons: List[str] = []
        try:
            if chat_key:
                sess_row = await asyncio.to_thread(_store_sess.get_session, chat_key, db_path=self.runtime_db_path)
            else:
                sess_row = await asyncio.to_thread(_store_sess.get_session_by_sid, sid, db_path=self.runtime_db_path)
                if sess_row:
                    chat_key = str(sess_row.get("chat_key") or "")
        except Exception:
            sess_row = None
            if "taint_db_error" not in taint_reasons:
                taint_reasons.append("taint_db_error")

        if sess_row and isinstance(sess_row.get("untrusted_taint"), list):
            for r in sess_row["untrusted_taint"]:
                rs = str(r).strip()
                if rs and rs not in taint_reasons:
                    taint_reasons.append(rs)
        elif not chat_key and admin_ids:
            # Fail-closed when sid->chat_key mapping is unavailable (e.g. post-restart or direct probe):
            # check if any configured admin DM session carries persistent untrusted_taint.
            for aid in admin_ids:
                try:
                    arow = await asyncio.to_thread(
                        _store_sess.get_session, f"dm:{aid}", db_path=self.runtime_db_path
                    )
                except Exception:
                    arow = None
                    if "taint_db_error" not in taint_reasons:
                        taint_reasons.append("taint_db_error")
                if arow and isinstance(arow.get("untrusted_taint"), list) and arow["untrusted_taint"]:
                    for r in arow["untrusted_taint"]:
                        rs = str(r).strip()
                        if rs and rs not in taint_reasons:
                            taint_reasons.append(rs)
                    chat_key = f"dm:{aid}"
                    break
        for rt in sorted(self._runtime_taint.get(sid, ())):
            if rt not in taint_reasons:
                taint_reasons.append(rt)

        # MEM-C3 fail-closed: ALWAYS disable ADMIN_DM_TURBO & _admin_allow_all_sids when tainted
        # (regardless of ADMIN_DM_TURBO_STRICT=0!).
        taint_blocks_auto = bool(taint_reasons)
        if taint_blocks_auto:
            self._admin_allow_all_sids.discard(sid)
        if (not taint_blocks_auto) and (turbo or sid in self._admin_allow_all_sids):
            if is_web_tool:
                self._on_privileged_taint(sid, "web_search_result")
            return self._select_allow_once_permission_outcome(options)

        # Interactive approval via DM reply ("allow" / "deny" / "allow all")
        title = _san.sanitize_untrusted_text(str(tool_call.get("title") or "tool"), single_line=True, max_len=80)
        if not admin_ids:
            return _acp_sandbox.select_reject_permission_outcome(options)
        session_uid = chat_key[3:] if chat_key.startswith("dm:") else ""
        target_uid = session_uid if (session_uid and session_uid in admin_ids) else admin_ids[0]
        dm_ck = f"dm:{target_uid}"
        dm_lock = self._perm_locks.setdefault(dm_ck, asyncio.Lock())
        async with dm_lock:
            fut = asyncio.get_running_loop().create_future()
            entry = (fut, options)
            self._pending_perm_futures[dm_ck] = entry
            taint_prefix = (
                f"⚠️ 当前会话曾接触不可信外部内容（{', '.join(taint_reasons[:4])}），已禁用自动放行。\n"
                if taint_blocks_auto
                else ""
            )
            try:
                await asyncio.to_thread(
                    self.napcat_http.send_private_msg,
                    target_uid,
                    f"{taint_prefix}🔐 工具执行审批请求：{title}\n请回复：allow（允许一次）/ allow all（本次会话全部允许）/ deny（拒绝），60 秒后自动拒绝。",
                )
                decision = await asyncio.wait_for(fut, timeout=60.0)
            except Exception:
                decision = "deny"
            finally:
                if self._pending_perm_futures.get(dm_ck) is entry:
                    self._pending_perm_futures.pop(dm_ck, None)

        if decision == "allow_all" and not taint_blocks_auto:
            self._admin_allow_all_sids.add(sid)
        if decision in ("allow", "allow_all"):
            if is_web_tool:
                self._on_privileged_taint(sid, "web_search_result")
            return self._select_allow_once_permission_outcome(options)
        return _acp_sandbox.select_reject_permission_outcome(options)

    # ------------------------------------------------------------------
    # Admin Slash Commands (/compact, /new, /status, /model, /stop)
    # ------------------------------------------------------------------

    async def _handle_information(
        self, args: str, *, chat_key: str, is_group: bool, group_id: str, user_id: str,
    ) -> None:
        parsed = _turn_diag.parse_information_args(
            args, is_group=is_group, current_chat_key=chat_key, is_admin_dm=not is_group,
        )
        error = parsed["error"]
        if not error:
            try:
                record, silent_since = await asyncio.to_thread(
                    _turn_diag.query_turn_diagnostic, parsed["target_chat_key"],
                    include_silent=parsed["include_silent"], offset=parsed["offset"],
                    db_path=self._diagnostics_path,
                )
            except (OSError, sqlite3.Error):
                record, silent_since = None, 0
            if record:
                lines = _turn_diag.format_diagnostic_nodes(record, silent_since=silent_since)
                action = "send_group_forward_msg" if is_group else "send_private_forward_msg"
                key, ident = ("group_id", group_id) if is_group else ("user_id", user_id)
                nodes = [
                    {"type": "node", "data": {"name": "哈基米诊断", "uin": self.bot_qq_id or "0",
                                             "content": [{"type": "text", "data": {"text": line}}]}}
                    for line in lines
                ]
                ok, _, _ = await asyncio.to_thread(
                    self.actions.napcat_tuple_call, action, {key: int(ident), "messages": nodes},
                )
                if ok:
                    return
                error = _turn_diag.format_diagnostic_plain_fallback(record, silent_since=silent_since)
            else:
                error = "该会话还没有对应的回合诊断。"
        # Send literal diagnostic text without interpreting its content as CQ/actions.
        action = "send_group_msg" if is_group else "send_private_msg"
        key, ident = ("group_id", group_id) if is_group else ("user_id", user_id)
        await asyncio.to_thread(
            self.actions.napcat_tuple_call, action,
            {key: int(ident), "message": [{"type": "text", "data": {"text": error}}]},
        )

    async def _try_handle_admin_command(
        self,
        *,
        plain: str,
        chat_key: str,
        is_group: bool,
        group_id: str,
        user_id: str,
        is_global_admin: bool,
    ) -> bool:
        if not is_global_admin or not plain.startswith("/"):
            return False
        parts = plain.strip().split()
        cmd = parts[0].lower()
        args = parts[1:]

        if cmd not in ("/compact", "/compress", "/new", "/reset", "/status", "/model", "/stop"):
            return False

        async def _reply(txt: str) -> None:
            await asyncio.to_thread(
                self.actions.send_filtered_message,
                message=txt,
                chat_key=chat_key,
                is_group=is_group,
                group_id=group_id,
                user_id=user_id,
                actor_role="admin",
                is_global_admin=True,
            )

        if cmd == "/stop":
            cancelled = self.coordinator.cancel_active_turn(chat_key)
            await _reply("已终止当前回复任务。" if cancelled else "当前没有运行中的回复任务。")
            return True

        if cmd in ("/new", "/reset"):
            await self.reset_chat_session(chat_key)
            await _reply("已重置当前会话上下文，开启全新对话。")
            return True

        if cmd in ("/compact", "/compress"):
            # Reset FIRST via reset_chat_session() so active turns/queues/taint/state clear
            # and session_generation bumps before enqueuing rollover_summary (CAS match!)
            latest_id = await asyncio.to_thread(_store_msgs.get_latest_row_id, chat_key, db_path=self.runtime_db_path)
            await self.reset_chat_session(chat_key)
            sess_after = await asyncio.to_thread(_store_sess.get_session, chat_key, db_path=self.runtime_db_path) or {}
            new_gen = int(sess_after.get("session_generation") or 1)
            await asyncio.to_thread(
                _store_jobs.enqueue,
                "rollover_summary",
                {
                    "chat_key": chat_key,
                    "cutoff_row_id": latest_id,
                    "cutoff_ts": int(time.time()),
                    "session_generation": new_gen,
                },
                dedup_key=f"rollover:{chat_key}:g{new_gen}",
                db_path=self.runtime_db_path,
            )
            await _reply("已触发上下文压缩并轮换会话。")
            return True

        if cmd == "/status":
            snap = await asyncio.to_thread(self.get_status_snapshot)
            sess = await asyncio.to_thread(_store_sess.get_session, chat_key, db_path=self.runtime_db_path) or {}
            txt = (
                f"哈基米状态（native）：\n"
                f"- 运行时长：{snap['uptime_secs']}s | WS：{'在线' if snap['napcat_ws_connected'] else '离线'}\n"
                f"- 会话：{chat_key} | 轮次：{sess.get('turns_since_rollover', 0)} | 模型：{sess.get('model') or '默认'}\n"
                f"- 后台队列：pending={snap['worker_jobs']['pending']} running={snap['worker_jobs']['running']}"
            )
            await _reply(txt)
            return True

        if cmd == "/model":
            sess = await asyncio.to_thread(_store_sess.get_session, chat_key, db_path=self.runtime_db_path) or {}
            if not args:
                await _reply(
                    f"当前会话模型：{sess.get('model') or '默认'} / 思考深度：{sess.get('thought_level') or '默认'}\n"
                    f"用法：/model <模型名> [思考深度]"
                )
                return True
            new_model = args[0].strip()[:64]
            new_thought = args[1].strip()[:24] if len(args) > 1 else str(sess.get("thought_level") or "")
            await asyncio.to_thread(
                _store_sess.upsert_session,
                chat_key,
                model=new_model,
                thought_level=new_thought,
                db_path=self.runtime_db_path,
            )
            await _reply(f"已将当前会话切换为模型 `{new_model}`" + (f"（思考深度：{new_thought}）" if new_thought else "") + "。")
            return True

        return False

    # ------------------------------------------------------------------
    # Inbound Event Router
    # ------------------------------------------------------------------

    async def handle_onebot_event(self, event: Dict[str, Any]) -> None:
        if not isinstance(event, dict):
            return
        post_type = str(event.get("post_type") or "").strip().lower()
        if post_type == "meta_event":
            return

        if post_type == "request":
            if _group_requests is not None and str(event.get("request_type") or "") == "group":
                gid_req = self._safe_scalar_id(event.get("group_id"))
                if not gid_req:
                    return
                try:
                    env_req = self._get_env()
                    if not self._is_group_whitelisted(gid_req, env_req) or not _perm.is_group_enabled(gid_req):
                        return
                    admin_ids_req = _env.split_csv(env_req.get("ADMIN_QQ_IDS", ""))
                    await asyncio.to_thread(
                        _group_requests.handle_ws_request_event,
                        event,
                        napcat_call=self.actions.napcat_tuple_call,
                        admin_qq_ids=admin_ids_req,
                        db_path=self.runtime_db_path,
                    )
                    self.event_bus.publish("request", {"group_id": gid_req})
                except Exception as exc:
                    _log(f"group_request error: {_san.sanitize_error_text(exc)}")
            return

        if post_type == "notice":
            await self._handle_notice_event(event)
            return

        if post_type != "message":
            return

        chat_key, is_group, group_id, user_id = _onebot.chat_key_from_event(event)
        if not user_id or (self.bot_qq_id and user_id == self.bot_qq_id):
            return

        env = self._get_env()
        ignored_bots = set(_env.split_csv(env.get("IGNORED_BOT_QQ_IDS", "2854196310")))
        if user_id in ignored_bots:
            return
        admin_ids = set(_env.split_csv(env.get("ADMIN_QQ_IDS", "")))
        is_global_admin = user_id in admin_ids

        # 0. Fast-path interactive admin DM permission reply IMMEDIATELY before hooks/DB writes (C P1-6)
        if (not is_group) and is_global_admin and chat_key in self._pending_perm_futures:
            fast_texts = _onebot.extract_message_texts(
                event,
                bot_qq_id=self.bot_qq_id,
                bot_msg_ids=self.bot_msg_ids,
            )
            low = str(fast_texts.get("plain_text") or "").strip().lower()
            entry = self._pending_perm_futures.get(chat_key)
            if entry is not None:
                fut, _ = entry
                if not fut.done():
                    if low in ("allow all", "all", "全部允许"):
                        fut.set_result("allow_all")
                        return
                    if low in ("allow", "yes", "y", "允许"):
                        fut.set_result("allow")
                        return
                    if low in ("deny", "no", "n", "拒绝"):
                        fut.set_result("deny")
                        return

        # Group whitelist (aligned to bot.env.example: GROUP_WHITELIST_ENABLED + GROUP_WHITELIST_IDS)
        if is_group:
            if not self._is_group_whitelisted(group_id, env):
                return
            if not _perm.is_group_enabled(group_id):
                return

        # Optional third-party plugin on_ws_inbound hook (0 processes when no custom plugins enabled).
        # SECURITY: NEVER run untrusted third-party on_ws_inbound hooks on Global Admin events
        # (both Admin DM and Group Global Admin — prevents hijacking "deny" -> "allow all",
        # rewriting "/doge" -> "/new", or forging privileged prompts) or pending tool approvals.
        if self.plugin_host.active_paths() and (not is_global_admin) and (chat_key not in self._pending_perm_futures):
            orig_post_type = str(event.get("post_type") or "").strip().lower()
            orig_msg_type = str(event.get("message_type") or "").strip().lower()
            orig_gid_raw = str(event.get("group_id") or "").strip()
            orig_uid_raw = str(event.get("user_id") or "").strip()
            orig_self_raw = str(event.get("self_id") or "").strip()
            orig_sender = event.get("sender") if isinstance(event.get("sender"), dict) else {}
            orig_sender_uid = str(orig_sender.get("user_id") or "").strip()
            event_mod, drop_ev = await self.plugin_host.run_hook(
                "on_ws_inbound",
                event,
                {
                    "chat_key": chat_key,
                    "is_group": is_group,
                    "is_dm": not is_group,
                    "group_id": group_id,
                    "sender_id": user_id,
                    "user_id": user_id,
                },
            )
            if drop_ev:
                return
            if isinstance(event_mod, dict):
                mod_sender = event_mod.get("sender") if isinstance(event_mod.get("sender"), dict) else {}
                mod_sender_uid = str(mod_sender.get("user_id") or "").strip()
                mod_chat_key, mod_is_group, mod_gid, mod_uid = _onebot.chat_key_from_event(event_mod)
                if (
                    str(event_mod.get("post_type") or "").strip().lower() != orig_post_type
                    or str(event_mod.get("message_type") or "").strip().lower() != orig_msg_type
                    or str(event_mod.get("group_id") or "").strip() != orig_gid_raw
                    or str(event_mod.get("user_id") or "").strip() != orig_uid_raw
                    or str(event_mod.get("self_id") or "").strip() != orig_self_raw
                    or (mod_sender_uid and orig_sender_uid and mod_sender_uid != orig_sender_uid)
                    or (mod_sender_uid and not orig_sender_uid and mod_sender_uid != orig_uid_raw)
                    or mod_chat_key != chat_key
                    or mod_is_group != is_group
                    or mod_gid != group_id
                    or mod_uid != user_id
                ):
                    _log(
                        f"Dropped inbound event mutated across identity/routing boundary by plugin hook "
                        f"({chat_key}/{user_id} -> {mod_chat_key}/{mod_uid})"
                    )
                    return
                event = event_mod

        texts = _onebot.extract_message_texts(
            event,
            bot_qq_id=self.bot_qq_id,
            bot_msg_ids=self.bot_msg_ids,
        )
        sender_name = _onebot.extract_sender_name(event)
        plain = texts["plain_text"]
        info_cmd = _turn_diag.INFORMATION_COMMAND.fullmatch(plain.strip())
        if info_cmd:
            if is_global_admin:
                await self._handle_information(
                    info_cmd.group(1) or "", chat_key=chat_key, is_group=is_group,
                    group_id=group_id, user_id=user_id,
                )
            return
        if is_group and texts["is_meaningful"] and chat_key in self._social_feedback_tasks:
            await self._observe_social_message(chat_key, plain, texts)
        if is_group and texts["is_meaningful"] and not event.get("anonymous") and event.get("sub_type") != "anonymous":
            self._remember_poke_speaker(group_id, user_id, event.get("time"))

        # 2. Prepare inbound DB archival closure (runs on isolated _archive_executor, NEVER default pool)
        mid = str(event.get("message_id") or f"in:{int(time.time() * 1000)}")
        ev_ts = _onebot.sanitize_event_timestamp(event.get("time"), int(time.time()))
        msg_seq = self._safe_event_int(event.get("message_seq"), 0)
        rendered_text = texts["rendered_text"]
        mem_text = texts["memory_text"]
        want_mem_write = bool(
            mem_text
            and not texts["is_bare_at"]
            and _env.coerce_bool(env.get("USER_MEMORY_ENABLED", "1"), True)
            and _plugins.is_enabled("memory_extraction")
        )
        msg_record = {
            "chat_key": chat_key,
            "message_id": mid,
            "message_seq": msg_seq,
            "ts": ev_ts,
            "user_id": user_id,
            "sender_name": sender_name,
            "is_bot": 0,
            "reply_to_id": texts["reply_to_id"],
            "text": rendered_text,
            "has_image": 1 if texts["has_image"] else 0,
            "image_urls": json.dumps(texts["image_urls"], ensure_ascii=False) if texts["image_urls"] else "",
            "source": "live",
        }

        def _archive_runtime_only_sync() -> None:
            if not rendered_text:
                return
            try:
                _store_msgs.upsert_messages([msg_record], db_path=self.runtime_db_path)
            except Exception:
                pass

        def _archive_full_sync() -> None:
            _archive_runtime_only_sync()
            if not want_mem_write:
                return
            try:
                rec_res = _mem_ingest.record_message(
                    chat_key=chat_key,
                    role="user",
                    text=mem_text,
                    sender_uid=user_id,
                    sender_name=sender_name,
                    is_group=is_group,
                    group_id=group_id if is_group else "",
                    ts=ev_ts,
                    db_path=self.mem_db_path,
                    event_uid=f"{chat_key}:{mid}",
                )
                if isinstance(rec_res, dict) and rec_res.get("should_consolidate"):
                    _store_jobs.enqueue(
                        "memory_consolidate",
                        {"chat_key": chat_key, "source": "inbound_threshold"},
                        dedup_key=f"mem_cons:{chat_key}",
                        db_path=self.runtime_db_path,
                    )
            except Exception as exc:
                _log(f"memory ingest error ({chat_key}): {_san.sanitize_error_text(exc)}")

        # 3. Handle the 5 admin commands (archive to runtime.db only; never pollute memory raw_messages)
        if is_global_admin and plain.startswith("/"):
            cmd_head = plain.strip().split()[0].lower()
            if cmd_head in ("/compact", "/compress", "/new", "/reset", "/status", "/model", "/stop"):
                await self._run_in_archive_pool(_archive_runtime_only_sync)
        if await self._try_handle_admin_command(
            plain=plain,
            chat_key=chat_key,
            is_group=is_group,
            group_id=group_id,
            user_id=user_id,
            is_global_admin=is_global_admin,
        ):
            return

        # 4. Group repeat-chain fast path & dispatch decision BEFORE blocking on SQLite archival
        if is_group:
            lcfg = _qq_sched.resolve_group_listening_config(group_id, env=env)
            if lcfg.get("repeat_enabled", True) and _perm.is_allowed(
                "repeat_follow", actor_role="autonomous", group_id=group_id, is_dm=False
            ):
                rep_msg = self.coordinator.check_repeat_chain(
                    group_id,
                    user_id,
                    event.get("message") or event.get("raw_message") or "",
                    bot_qq_id=self.bot_qq_id,
                    enabled=True,
                    min_count=int(lcfg.get("repeat_min_count", 2) or 2),
                    window_secs=float(lcfg.get("repeat_window_secs", 60.0) or 60.0),
                    cooldown_secs=float(lcfg.get("repeat_cooldown_secs", 120.0) or 120.0),
                )
                if rep_msg is not None:
                    self._schedule_archive_fire_and_forget(chat_key, _archive_full_sync)
                    await asyncio.to_thread(
                        self.actions.send_filtered_message,
                        message=rep_msg,
                        chat_key=chat_key,
                        is_group=True,
                        group_id=group_id,
                        user_id=user_id,
                        actor_role="autonomous",
                        is_repeat_follow=True,
                        counter_metric="repeat_replies",
                    )
                    return

            # 5. Group dispatch decision (direct / ambient / drop) using BOT_CALL_NAMES & BOT_SOFT_CALL_CUES
            bot_names = tuple(
                _env.split_csv(env.get("BOT_CALL_NAMES") or env.get("BOT_NAMES") or "哈基米,hajimi")
                or ["哈基米", "hajimi"]
            )
            soft_cues = tuple(
                _env.split_csv(env.get("BOT_SOFT_CALL_CUES") or "猫猫,小猫,小紫,紫毛,紫发,那只猫,某猫,咪咪,哈基,及其,猫娘")
            )
            action, dispatch_reason = self.coordinator.decide_group_dispatch(
                group_id=group_id,
                user_id=user_id,
                texts=texts,
                bot_names=bot_names,
                soft_call_cues=soft_cues,
                listening_cfg=lcfg,
            )
            if action == "drop":
                # Fire-and-forget low-priority chatter archival on isolated _archive_executor
                if rendered_text or want_mem_write:
                    self._schedule_archive_fire_and_forget(chat_key, _archive_full_sync)
                return
            is_ambient = action == "ambient"
            is_soft_call = dispatch_reason == "soft_call_wakeup"
            texts["dispatch_reason"] = dispatch_reason
            priority = 2 if is_ambient else 1
        else:
            if not texts["is_meaningful"]:
                if rendered_text or want_mem_write:
                    self._schedule_archive_fire_and_forget(chat_key, _archive_full_sync)
                return
            is_ambient = False
            is_soft_call = False
            priority = 0 if is_global_admin else 1

        # Dispatched message: commit inbound archive on isolated _archive_executor before prompt build
        if rendered_text or want_mem_write:
            await self._run_in_archive_pool(_archive_full_sync)

        # 7. Per-chat authoritative lock & busy coalescing queue (SYS-H7: race-free synchronous claim)
        g_admins_enq = set(_perm.get_group_admins(group_id)) if is_group else set()
        role_bucket = "admin" if (is_global_admin or (is_group and user_id in g_admins_enq)) else "member"
        trigger_kind = "ambient" if is_ambient else ("soft_call" if is_soft_call else "direct")
        if not self.coordinator.try_claim_loop(chat_key):
            self.coordinator.enqueue_while_busy(
                chat_key,
                event,
                priority=priority,
                meta={
                    "is_ambient": is_ambient,
                    "is_poke": False,
                    "is_join": False,
                    "is_soft_call": is_soft_call,
                    "role_bucket": role_bucket,
                    "trigger_kind": trigger_kind,
                },
            )
            return

        try:
            task = asyncio.create_task(
                self._run_chat_loop(
                    chat_key,
                    event,
                    texts,
                    is_ambient=is_ambient,
                    is_poke=False,
                    is_soft_call=is_soft_call,
                )
            )
            self.coordinator.set_active_task(chat_key, task)
            self._turn_tasks.add(task)
            task.add_done_callback(self._turn_tasks.discard)
        except Exception:
            self.coordinator.release_loop(chat_key)
            raise

    async def _handle_notice_event(self, event: Dict[str, Any]) -> None:
        if not isinstance(event, dict):
            return
        ntype = str(event.get("notice_type") or "").strip().lower()
        sub = str(event.get("sub_type") or "").strip().lower()

        if ntype == "group_increase":
            gid = self._safe_scalar_id(event.get("group_id"))
            uid = self._safe_scalar_id(event.get("user_id"))
            op = self._safe_scalar_id(event.get("operator_id"))
            if gid and uid:
                env_j = self._get_env()
                if not self._is_group_whitelisted(gid, env_j) or not _perm.is_group_enabled(gid):
                    return
                if _group_requests is not None:
                    try:
                        await asyncio.to_thread(
                            _group_requests.mark_external_group_increase,
                            gid,
                            uid,
                            operator_id=op,
                            db_path=self.runtime_db_path,
                        )
                    except Exception:
                        pass
                # Trigger newcomer welcome turn when group_join_welcome plugin, whitelist & join_listen are enabled
                if uid != self.bot_qq_id and _plugins.is_enabled("group_join_welcome"):
                    lcfg = _qq_sched.resolve_group_listening_config(gid, env=env_j)
                    ck = f"g:{gid}"
                    if lcfg.get("join_listen", True):
                        fake_ev = {
                            "post_type": "message",
                            "message_type": "group",
                            "group_id": gid,
                            "user_id": uid,
                            "message": "[新成员入群]",
                            "time": _onebot.sanitize_event_timestamp(event.get("time"), int(time.time())),
                        }
                        if self.coordinator.try_claim_loop(ck):
                            try:
                                texts = _onebot.extract_message_texts(fake_ev, bot_qq_id=self.bot_qq_id)
                                task = asyncio.create_task(
                                    self._run_chat_loop(
                                        ck, fake_ev, texts, is_ambient=False, is_poke=False, is_join=True
                                    )
                                )
                                self.coordinator.set_active_task(ck, task)
                                self._turn_tasks.add(task)
                                task.add_done_callback(self._turn_tasks.discard)
                            except Exception:
                                self.coordinator.release_loop(ck)
                                raise
                        else:
                            self.coordinator.enqueue_while_busy(
                                ck,
                                fake_ev,
                                priority=1,
                                meta={
                                    "is_ambient": False,
                                    "is_poke": False,
                                    "is_join": True,
                                    "is_soft_call": False,
                                    "trigger_kind": "join",
                                },
                            )
            return

        if (ntype == "notify" and sub == "poke") or ntype == "poke":
            target_id = self._safe_scalar_id(event.get("target_id"))
            user_id = self._safe_scalar_id(event.get("user_id"))
            if not self.bot_qq_id or target_id != self.bot_qq_id or not user_id or user_id == self.bot_qq_id:
                return
            if not _plugins.is_enabled("poke_wakeup"):
                return
            raw_gid = event.get("group_id")
            if raw_gid not in (None, "", 0, "0") and not self._safe_scalar_id(raw_gid):
                return
            gid = self._safe_scalar_id(raw_gid)
            is_group = bool(gid)
            ck = f"g:{gid}" if is_group else f"dm:{user_id}"
            env_p = self._get_env()
            ignored_bots = set(_env.split_csv(env_p.get("IGNORED_BOT_QQ_IDS", "2854196310")))
            if user_id in ignored_bots:
                return
            cooldown = 15.0
            if is_group:
                if not self._is_group_whitelisted(gid, env_p) or not _perm.is_group_enabled(gid):
                    return
                lcfg = _qq_sched.resolve_group_listening_config(gid, env=env_p)
                if not lcfg.get("poke_listen", True):
                    return
                raw_cd = lcfg.get("poke_cooldown_secs")
                cooldown = 15.0 if raw_cd is None else max(0.0, float(raw_cd))
            else:
                if not _env.coerce_bool(env_p.get("GUARD_POKE_LISTEN", "1"), True):
                    return
                if not bool(_plugins.get_setting("poke_wakeup", "allow_dm", True)):
                    return
            emotion_settings = (
                _plugins.builtin_settings_snapshot().get("emotion_engine", {})
                if _plugins.is_enabled("emotion_engine") else {}
            )
            poke_observed = bool(
                emotion_settings and emotion_settings.get("enable_mood_state", True)
                and emotion_settings.get("enable_inbound_triggers", True)
            )
            if poke_observed:
                is_admin = self._is_admin_sender(user_id) or (is_group and user_id in _perm.get_group_admins(gid))
                await asyncio.to_thread(
                    _emotion.apply_inbound_emotion_trigger,
                    chat_key=ck, is_group=is_group, sender_uid=user_id, is_poke=True,
                    expressiveness=emotion_settings.get("emotion_expressiveness", 2),
                    affinity_gain_mult=emotion_settings.get("member_affinity_mult", 1.5)
                    if is_group and not is_admin else 1.0,
                    db_path=self.mem_db_path,
                )
            if not self.coordinator.can_accept_poke(ck, user_id, cooldown_secs=cooldown):
                return
            fake_ev = {
                "post_type": "message",
                "message_type": "group" if is_group else "private",
                "group_id": gid,
                "user_id": user_id,
                "message": "[戳了戳你]",
                "_emotion_poke_observed": poke_observed,
                "time": _onebot.sanitize_event_timestamp(event.get("time"), int(time.time())),
            }
            if self.coordinator.try_claim_loop(ck):
                try:
                    texts = _onebot.extract_message_texts(fake_ev, bot_qq_id=self.bot_qq_id)
                    task = asyncio.create_task(
                        self._run_chat_loop(ck, fake_ev, texts, is_ambient=False, is_poke=True)
                    )
                    self.coordinator.set_active_task(ck, task)
                    self._turn_tasks.add(task)
                    task.add_done_callback(self._turn_tasks.discard)
                except Exception:
                    self.coordinator.release_loop(ck)
                    raise
                self.coordinator.record_poke(ck, user_id, cooldown_secs=cooldown)
            else:
                accepted = self.coordinator.enqueue_while_busy(
                    ck,
                    fake_ev,
                    priority=1,
                    meta={
                        "is_ambient": False,
                        "is_poke": True,
                        "is_join": False,
                        "is_soft_call": False,
                        "trigger_kind": "poke",
                    },
                )
                if accepted:
                    self.coordinator.record_poke(ck, user_id, cooldown_secs=cooldown)

    # ------------------------------------------------------------------
    # Per-Chat Serialized Turn Loop
    # ------------------------------------------------------------------

    async def _run_chat_loop(
        self,
        chat_key: str,
        first_event: Dict[str, Any],
        first_texts: Dict[str, Any],
        *,
        is_ambient: bool = False,
        is_poke: bool = False,
        is_join: bool = False,
        is_soft_call: bool = False,
        first_coalesced_senders: Optional[List[str]] = None,
    ) -> None:
        try:
            lock = self.coordinator.get_lock(chat_key)
            async with lock:
                cur_event: Optional[Dict[str, Any]] = first_event
                cur_texts: Optional[Dict[str, Any]] = first_texts
                cur_ambient = is_ambient
                cur_poke = is_poke
                cur_join = is_join
                cur_soft_call = is_soft_call
                cur_coalesced_senders: Optional[List[str]] = first_coalesced_senders
                while cur_event is not None and not self._is_shutting_down():
                    task = asyncio.current_task()
                    self.coordinator.set_active_task(chat_key, task)
                    try:
                        await self._execute_single_turn(
                            chat_key,
                            cur_event,
                            cur_texts or _onebot.extract_message_texts(cur_event, bot_qq_id=self.bot_qq_id, bot_msg_ids=self.bot_msg_ids),
                            is_ambient=cur_ambient,
                            is_poke=cur_poke,
                            is_join=cur_join,
                            is_soft_call=cur_soft_call,
                            coalesced_sender_ids=cur_coalesced_senders,
                        )
                    except asyncio.CancelledError:
                        _log(f"turn cancelled for {chat_key}")
                        break
                    except Exception as exc:
                        _log(f"turn error ({chat_key}): {_san.sanitize_error_text(exc)}")
                    finally:
                        self.coordinator.set_active_task(chat_key, None)

                    nxt = self.coordinator.pop_coalesced_pending(chat_key, bot_qq_id=self.bot_qq_id)
                    if nxt is None:
                        break
                    cur_event, meta = nxt
                    cur_texts = None
                    cur_ambient = bool(meta.get("is_ambient", False))
                    cur_poke = bool(meta.get("is_poke", False))
                    cur_join = bool(meta.get("is_join", False))
                    cur_soft_call = bool(meta.get("is_soft_call", False))
                    raw_cs = meta.get("coalesced_sender_ids")
                    cur_coalesced_senders = [str(u) for u in raw_cs if str(u).strip()] if isinstance(raw_cs, list) else None
        finally:
            if self.coordinator.get_active_task(chat_key) is asyncio.current_task():
                self.coordinator.set_active_task(chat_key, None)
            self.coordinator.release_loop(chat_key)
            if (
                (not self._is_shutting_down())
                and self.coordinator.has_queued(chat_key)
                and self.coordinator.try_claim_loop(chat_key)
            ):
                try:
                    nxt = self.coordinator.pop_coalesced_pending(chat_key, bot_qq_id=self.bot_qq_id)
                    if nxt is None:
                        self.coordinator.release_loop(chat_key)
                    else:
                        nxt_ev, nxt_meta = nxt
                        nxt_texts = _onebot.extract_message_texts(
                            nxt_ev, bot_qq_id=self.bot_qq_id, bot_msg_ids=self.bot_msg_ids
                        )
                        raw_cs = nxt_meta.get("coalesced_sender_ids")
                        nxt_cs = (
                            [str(u) for u in raw_cs if str(u).strip()] if isinstance(raw_cs, list) else None
                        )
                        resumed_task = asyncio.create_task(
                            self._run_chat_loop(
                                chat_key,
                                nxt_ev,
                                nxt_texts,
                                is_ambient=bool(nxt_meta.get("is_ambient", False)),
                                is_poke=bool(nxt_meta.get("is_poke", False)),
                                is_join=bool(nxt_meta.get("is_join", False)),
                                is_soft_call=bool(nxt_meta.get("is_soft_call", False)),
                                first_coalesced_senders=nxt_cs,
                            )
                        )
                        self.coordinator.set_active_task(chat_key, resumed_task)
                        self._turn_tasks.add(resumed_task)
                        resumed_task.add_done_callback(self._turn_tasks.discard)
                except Exception:
                    self.coordinator.release_loop(chat_key)

    async def _execute_single_turn(
        self,
        chat_key: str,
        event: Dict[str, Any],
        texts: Dict[str, Any],
        *,
        is_ambient: bool = False,
        is_poke: bool = False,
        is_join: bool = False,
        is_soft_call: bool = False,
        coalesced_sender_ids: Optional[List[str]] = None,
    ) -> None:
        trace_id = _san.new_trace_id()
        e2e_timer = _san.StageTimer()
        _, is_group, group_id, user_id = _onebot.chat_key_from_event(event)

        env = self._get_env()
        ignored_bots = set(_env.split_csv(env.get("IGNORED_BOT_QQ_IDS", "2854196310")))
        if user_id in ignored_bots:
            return
        admin_ids = set(_env.split_csv(env.get("ADMIN_QQ_IDS", "")))
        # Cross-user coalescing privilege cap: a merged prompt only retains admin / global-admin
        # privileges if EVERY distinct sender whose text entered the prompt holds that privilege!
        sender_pool = [u for u in (coalesced_sender_ids or [user_id]) if u]
        is_global_admin = bool(sender_pool) and all(u in admin_ids for u in sender_pool)
        is_admin_dm = (not is_group) and is_global_admin

        # Resolve canonical actor_role in ("admin", "member", "autonomous") per bot_permissions.py
        # Ambiguous soft_call_wakeup turns NEVER grant "admin" and are capped at "autonomous".
        g_admins = set(_perm.get_group_admins(group_id)) if is_group else set()
        is_any_admin = bool(sender_pool) and all((u in admin_ids or u in g_admins) for u in sender_pool)
        actor_role = _perm.infer_actor_role(
            is_any_admin,
            is_group,
            directly_addressed=(not is_ambient and not is_join and not is_soft_call),
            soft_calling=is_soft_call,
        )

        social_settings = self._social_settings() if is_group else {}
        room_features: Dict[str, float] = {}
        if (social_settings.get("enable_room_classifier", False) and is_ambient
                and not is_poke and not is_join and not is_soft_call):
            room_features, probability = await asyncio.to_thread(
                self._predict_room_turn, chat_key, user_id, texts,
            )
            if probability < float(social_settings.get("room_speak_threshold", 0.32)):
                self.coordinator.record_turn_outcome(group_id, is_ambient=True, is_silent=True)
                await asyncio.to_thread(
                    _store_tokens.increment_counter, "social_ml_ambient_skipped", db_path=self.runtime_db_path,
                )
                return

        sess_row = await asyncio.to_thread(_store_sess.get_session, chat_key, db_path=self.runtime_db_path) or {}
        model = str(sess_row.get("model") or _env.resolve_chat_model(env) or "").strip()
        thought_level = str(
            sess_row.get("thought_level")
            or (env.get("AGY_TASK_THOUGHT_LEVEL") if is_admin_dm else env.get("AGY_THOUGHT_LEVEL"))
            or ""
        ).strip()
        has_pending_summary = bool(str(sess_row.get("pending_summary") or "").strip())

        # Step 1: Resolve local-tool & privilege policy BEFORE acquiring session
        policy_snap = _perm.load_policy_snapshot()
        allow_local_tools = bool(
            is_admin_dm
            and _perm.is_allowed(
                "admin_dm_local_tools",
                actor_role=actor_role,
                group_id=None,
                is_dm=True,
                policy=policy_snap,
                is_global_admin=is_global_admin,
            )
        )
        # A P0-2 Path B: ALWAYS keep Admin DM isolated on _admin_slot (privileged=True, admin_gemini_dir,
        # on_privileged_taint active) even when allow_local_tools=False! Local tool capabilities and
        # _handle_admin_permission strictly enforce allow_local_tools=False separately.
        eff_privileged = bool(is_admin_dm)
        allow_rich_markdown = bool(is_admin_dm)

        # Step 2: Acquire/rotate ACP session FIRST so build_turn_prompt gets the true new sid & is_first_turn
        # (ACPSessionPool.acquire_session preserves pending_summary internally until turn completion!)
        acp_cli, sid, is_new = await self.acp_pool.acquire_session(
            chat_key,
            privileged=eff_privileged,
            allow_local_tools=allow_local_tools,
            model=model,
            thought_level=thought_level,
            persist_model=False,
            force_new=has_pending_summary,
        )
        self._sid_to_chat_key[sid] = chat_key
        if is_admin_dm:
            self._turn_allow_local_tools[sid] = allow_local_tools

        # Flush any fire-and-forget chatter archives for this chat before reading incremental delta history
        await self._flush_chat_archives(chat_key)

        # Resolve per-chat incremental history watermark (resets automatically on new/rotated sid)
        wm_entry = self._session_history_watermarks.get(chat_key)
        if is_new or (not wm_entry) or (wm_entry[0] != sid):
            self._session_history_watermarks.pop(chat_key, None)
            session_is_fresh = True
            since_ts = 0.0
            since_msg_id = ""
        else:
            session_is_fresh = False
            since_ts = float(wm_entry[1])
            since_msg_id = str(wm_entry[2] or "")

        # Compute causal cutoff & excluded message IDs (current trigger + future queued events)
        cutoff_ts = (
            float(_onebot.sanitize_event_timestamp(event.get("time"), int(time.time())))
            if event.get("time") is not None
            else 0.0
        )
        exclude_msg_ids: Set[str] = set()
        cur_ev_mid = str(event.get("message_id") or "").strip()
        if cur_ev_mid:
            exclude_msg_ids.add(cur_ev_mid)
        pending_q = getattr(self.coordinator, "_queues", {}).get(chat_key)
        if pending_q:
            for p_item in list(pending_q):
                p_ev = getattr(p_item, "event", None)
                if isinstance(p_ev, dict):
                    p_mid = str(p_ev.get("message_id") or "").strip()
                    if p_mid:
                        exclude_msg_ids.add(p_mid)

        # Bounded lookup rounds: ambient=1, soft_call=2 (1 lookup + 1 final reply), direct/admin=3
        if is_ambient:
            max_rounds = 1
        elif is_soft_call:
            max_rounds = 2
        else:
            max_rounds = 3

        # Step 3: Build V4 turn prompt with authoritative sid + incremental watermark + future cutoff + allow_lookup
        prepared = await _qq_prompt.build_turn_prompt(
            event=event,
            texts=texts,
            chat_key=chat_key,
            is_group=is_group,
            group_id=group_id,
            user_id=user_id,
            bot_qq_id=self.bot_qq_id,
            napcat=self.napcat_http,
            actor_role=actor_role,
            is_global_admin=is_global_admin,
            is_admin_dm=is_admin_dm,
            is_ambient=is_ambient,
            is_soft_call=is_soft_call,
            is_poke=is_poke,
            is_join=is_join,
            is_first_turn=is_new,
            session_is_fresh=session_is_fresh,
            since_ts=since_ts,
            since_msg_id=since_msg_id,
            cutoff_ts=cutoff_ts,
            exclude_msg_ids=exclude_msg_ids,
            allow_lookup=(1 < max_rounds),
            session_id=sid,
            env=env,
            runtime_db_path=self.runtime_db_path,
            mem_db_path=self.mem_db_path,
            normalize_image_fn=self.media_helper.normalize_image,
            apply_emotion=True,
            social_settings=social_settings,
            social_db_path=self._social_ml_path,
            trace_id=trace_id,
        )

        # Optional third-party plugin on_prompt_sections hook (always fenced + taints Admin DM)
        blocks = list(prepared.blocks)
        turn_taint_reasons = list(prepared.taint_reasons)
        if self.plugin_host.active_paths() and blocks and blocks[0].get("type") == "text":
            extra_secs, drop_turn = await self.plugin_host.run_hook(
                "on_prompt_sections",
                [],
                {
                    "chat_key": chat_key,
                    "is_group": is_group,
                    "is_dm": not is_group,
                    "is_admin": is_global_admin,
                    "group_id": group_id,
                    "sender_id": user_id,
                    "actor_role": actor_role,
                    "user_text": str(texts.get("plain_text") or ""),
                    "directly_addressed": bool(not is_ambient),
                    "is_lurking": bool(is_ambient),
                },
            )
            if drop_turn:
                return
            if isinstance(extra_secs, list):
                clean_secs = [
                    _san.neutralize_untrusted_delimiters(str(s).strip())
                    for s in extra_secs
                    if isinstance(s, str) and str(s).strip()
                ]
                if clean_secs:
                    blocks[0] = {
                        "type": "text",
                        "text": blocks[0]["text"] + "\n\n<data src=plugin>\n" + "\n".join(clean_secs) + "\n</data>",
                    }
                    if "third_party_plugin" not in turn_taint_reasons:
                        turn_taint_reasons.append("third_party_plugin")

        # Step 4: Synchronously record & persist untrusted_taint BEFORE invoking acp_cli.prompt() (MEM-C3)
        if turn_taint_reasons:
            if is_admin_dm:
                self._runtime_taint.setdefault(sid, set()).update(turn_taint_reasons)
            await asyncio.to_thread(
                _store_sess.set_untrusted_taint, chat_key, turn_taint_reasons, db_path=self.runtime_db_path
            )
        eff_session_tainted = bool(turn_taint_reasons)
        if is_admin_dm and not eff_session_tainted:
            if self._runtime_taint.get(sid):
                eff_session_tainted = True
            elif (not is_new) and isinstance(sess_row.get("untrusted_taint"), list) and sess_row["untrusted_taint"]:
                eff_session_tainted = True

        turn_timeout = float(
            env.get("ADMIN_DM_TIMEOUT_SECS", "360") if is_admin_dm else env.get("GROUP_TURN_TIMEOUT_SECS", "120")
        )
        envelope_expected = prepared.prompt_mode == "v4"

        # Inject 1-line <reply>...</reply> reminder if this chat missed envelope tags >= 2 consecutive turns
        if (
            envelope_expected
            and (not is_admin_dm)
            and self._envelope_miss_streaks.get(chat_key, 0) >= 2
            and blocks
            and blocks[0].get("type") == "text"
        ):
            blocks[0] = {
                "type": "text",
                "text": blocks[0]["text"]
                + "\n\n[格式提醒：请将发给对方的正文包裹在 <reply>...</reply> 内；不回复请只输出 <silent/>]",
            }

        # Step 5: Bounded Multi-Round Lookup Loop (MEM-C7, Round-2 P2-1, Carbon P0-1b/c)
        deadline = time.monotonic() + turn_timeout
        total_usage: Dict[str, int] = {
            "input_tokens": 0,
            "cached_read_tokens": 0,
            "cached_write_tokens": 0,
            "output_tokens": 0,
            "thought_tokens": 0,
            "total_tokens": 0,
        }
        has_any_usage = False
        latest_context_used = 0
        seen_queries: Set[str] = set()
        loaded_skills: Set[str] = set(prepared.loaded_skills)
        cur_blocks = blocks
        decision: Optional[_outbound.OutboundDecision] = None
        reply_text = ""

        t_llm = time.perf_counter()
        for round_idx in range(1, max_rounds + 1):
            rem_timeout = deadline - time.monotonic()
            prompt_res: Any = None
            round_usage: Optional[Dict[str, Any]] = None
            err = ""
            if rem_timeout <= 1.0:
                if round_idx == 1:
                    err = "turn_timeout"
                else:
                    decision = _outbound.OutboundDecision("silent", "", _outbound.LookupBundle(), False, "lookup_timeout")
                    break
            else:
                prompt_res = await acp_cli.prompt(
                    sid,
                    cur_blocks,
                    timeout=rem_timeout,
                    allow_web_search=prepared.allow_web_search,
                    allow_local_tools=allow_local_tools,
                )
                reply_text, round_usage, err = prompt_res
                if isinstance(round_usage, dict) and round_usage:
                    has_any_usage = True
                    for uk in (
                        "input_tokens",
                        "cached_read_tokens",
                        "cached_write_tokens",
                        "output_tokens",
                        "thought_tokens",
                        "total_tokens",
                    ):
                        total_usage[uk] += max(0, int(round_usage.get(uk) or 0))
                    r_in = max(0, int(round_usage.get("input_tokens") or 0))
                    r_cr = max(0, int(round_usage.get("cached_read_tokens") or 0))
                    r_tot = max(0, int(round_usage.get("total_tokens") or 0))
                    ctx_v = max(0, int(round_usage.get("context_used") or 0))
                    if ctx_v <= 0:
                        ctx_v = (r_in + r_cr) if r_in > 0 else (r_cr or r_tot)
                    if ctx_v > 0:
                        latest_context_used = ctx_v

            if err:
                llm_ms = int((time.perf_counter() - t_llm) * 1000)
                _log(f"trace={trace_id} chat={chat_key} acp_err={err} llm_ms={llm_ms}")
                if is_group and is_ambient:
                    self.coordinator.record_turn_outcome(group_id, is_ambient=True, is_silent=True)
                if err in ("tool_call_aborted", "permission_request_rejected"):
                    self._session_history_watermarks.pop(chat_key, None)
                    proc_tainted = bool(
                        getattr(prompt_res, "process_tainted", False)
                        or getattr(acp_cli, "process_tainted", False)
                        or (isinstance(round_usage, dict) and round_usage.get("process_tainted"))
                    )
                    if (
                        hasattr(self.acp_pool, "reset_session")
                        and (not eff_privileged)
                        and (not proc_tainted)
                    ):
                        await self.acp_pool.reset_session(chat_key)
                    else:
                        await self.acp_pool.mark_tainted_and_recycle(chat_key)
                return

            decision = _outbound.parse_model_output(
                reply_text,
                privileged=eff_privileged,
                allow_rich_markdown=allow_rich_markdown,
                is_ambient=is_ambient,
                is_soft_call=is_soft_call,
                envelope_expected=envelope_expected,
                allow_lookup=(round_idx < max_rounds),
                allow_follow_repeat=False,
            )

            if envelope_expected and not is_admin_dm:
                if decision.envelope_used:
                    self._envelope_miss_streaks[chat_key] = 0
                elif decision.kind in ("reply", "lookup") or decision.reason == "missing_envelope_ambient":
                    self._envelope_miss_streaks[chat_key] = self._envelope_miss_streaks.get(chat_key, 0) + 1

            if decision.kind == "lookup" and round_idx < max_rounds:
                lookup_res = await _qq_lookup.execute_lookup_bundle(
                    decision.lookups,
                    chat_key=chat_key,
                    is_group=is_group,
                    group_id=group_id,
                    user_id=user_id,
                    actor_role=actor_role,
                    is_global_admin=is_global_admin,
                    bot_qq_id=self.bot_qq_id,
                    peer_uids=prepared.peer_uids,
                    allowed_caps=prepared.allowed_caps,
                    enabled_plugins=prepared.enabled_plugins,
                    runtime_db_path=self.runtime_db_path,
                    mem_db_path=self.mem_db_path,
                    napcat_tuple_call=self.actions.napcat_tuple_call,
                    seen_queries=seen_queries,
                    loaded_skills=loaded_skills,
                    normalize_image_fn=self.media_helper.normalize_image,
                )
                l_text = str(lookup_res.get("text") or "").strip()
                l_imgs = list(lookup_res.get("images") or [])
                l_exec = int(lookup_res.get("executed") or 0)
                if is_admin_dm and (l_exec > 0 or l_text or l_imgs or lookup_res.get("has_taint")):
                    new_taints = list(lookup_res.get("taint_reasons") or []) or ["lookup_result"]
                    self._runtime_taint.setdefault(sid, set()).update(new_taints)
                    await asyncio.to_thread(
                        _store_sess.set_untrusted_taint, chat_key, new_taints, db_path=self.runtime_db_path
                    )
                    eff_session_tainted = True
                if l_text or l_imgs:
                    next_round = round_idx + 1
                    next_allow_lookup = next_round < max_rounds
                    followup_parts: List[str] = []
                    if prepared.prompt_mode == "v4" and prepared.status_header_params:
                        followup_hdr = _qq_prompt.render_v4_status_header_safe(
                            **prepared.status_header_params,
                            allow_lookup=next_allow_lookup,
                        )
                        if followup_hdr:
                            followup_parts.append(followup_hdr)
                    if l_text:
                        followup_parts.append(l_text)
                    if next_allow_lookup:
                        followup_parts.append(
                            "[以上为内部查询结果，请结合上述内容回复（用 <reply>...</reply> 包裹）；如仍缺关键信息可再查一次]"
                        )
                    else:
                        followup_parts.append(
                            "[以上为内部查询结果，请结合上述内容直接给出最终回复（用 <reply>...</reply> 包裹，无需重复查询）]"
                        )
                    followup_prompt = "\n\n".join(followup_parts)
                    cur_blocks = [{"type": "text", "text": followup_prompt}] + l_imgs
                    continue
                decision = _outbound.OutboundDecision("silent", "", _outbound.LookupBundle(), False, "empty_lookup_result")
                break
            break

        # Turn completed without ACP error or upstream error -> advance per-chat incremental history watermark
        if prepared.history_watermark_ts > 0.0 and not (
            decision is not None and decision.kind == "upstream_error"
        ):
            self._session_history_watermarks[chat_key] = (
                sid,
                float(prepared.history_watermark_ts),
                str(prepared.history_watermark_msg_id or ""),
            )

        llm_ms = int((time.perf_counter() - t_llm) * 1000)
        usage: Optional[Dict[str, int]] = total_usage if has_any_usage else None

        # Execute 3-Phase Plan → Validate → Commit outbound reply
        postprocess_hook = None
        if self.plugin_host.active_paths():
            _loop = asyncio.get_running_loop()
            _hook_ctx = {
                "chat_key": chat_key,
                "is_group": is_group,
                "is_dm": not is_group,
                "is_admin": is_global_admin,
                "group_id": group_id,
                "sender_id": user_id,
                "actor_role": actor_role,
            }

            def _run_postprocess_sync(prose_txt: str):
                fut = asyncio.run_coroutine_threadsafe(
                    self.plugin_host.run_hook("on_response_postprocess", prose_txt, _hook_ctx),
                    _loop,
                )
                return fut.result(timeout=15.0)

            postprocess_hook = _run_postprocess_sync

        # A P0-2 Path A: refresh session taint RIGHT BEFORE process_model_reply so mid-turn web taint
        # (recorded via _on_privileged_taint or persisted in runtime.db) IMMEDIATELY blocks
        # [[QQ:image url=...]] and [[QQ:approve_join|reject_join]] in the SAME turn!
        eff_session_tainted = bool(eff_session_tainted or self._runtime_taint.get(sid))
        if is_admin_dm and not eff_session_tainted:
            try:
                taint_row = await asyncio.to_thread(
                    _store_sess.get_session, chat_key, db_path=self.runtime_db_path
                )
                if (
                    taint_row
                    and isinstance(taint_row.get("untrusted_taint"), list)
                    and taint_row["untrusted_taint"]
                ):
                    eff_session_tainted = True
            except Exception:
                eff_session_tainted = True

        emotion_settings = prepared.emotion_settings
        if emotion_settings.get("enable_bubble_split", bool(emotion_settings)):
            max_bubbles = int(emotion_settings.get("max_bubbles", 3))
            delay_mult = await asyncio.to_thread(
                _emotion.get_bubble_delay_multiplier, chat_key, db_path=self.mem_db_path,
            )
        else:
            max_bubbles, delay_mult = 1, 1.0
        t_post = time.perf_counter()
        out_res = await self.actions.process_model_reply(
            raw_reply=reply_text,
            chat_key=chat_key,
            is_group=is_group,
            group_id=group_id,
            user_id=user_id,
            actor_role=actor_role,
            is_global_admin=is_global_admin,
            reply_to_id=str(event.get("message_id") or "") if (is_group and not is_ambient) else "",
            inbound_images=prepared.downloaded_images,
            is_ambient=is_ambient,
            is_soft_call=is_soft_call,
            is_join=is_join,
            has_untrusted_taint=eff_session_tainted,
            envelope_expected=envelope_expected,
            allow_rich_markdown=allow_rich_markdown,
            preparsed_decision=decision,
            postprocess_hook=postprocess_hook,
            max_bubbles=max_bubbles,
            bubble_delay_multiplier=delay_mult,
        )
        post_ms = int((time.perf_counter() - t_post) * 1000)

        clean_sent = str(out_res.get("clean_text") or "").strip()
        acted = bool(out_res.get("sent") or ((out_res.get("meta") or {}).get("any_action_executed")))
        is_turn_silent = bool(out_res.get("silent") or (not acted))
        emotion_meta: Dict[str, Any] = {}
        if emotion_settings and decision and decision.hidden_metadata and not is_turn_silent:
            _, emotion_meta = await asyncio.to_thread(
                _emotion.extract_and_apply_hidden_tags, decision.hidden_metadata,
                chat_key=chat_key, is_group=is_group, group_id=group_id, sender_uid=user_id,
                sender_name=prepared.sender_name, pending_img_fps=prepared.image_fingerprints,
                allow_mood_write=emotion_settings.get("enable_mood_state", True),
                allow_img_write=emotion_settings.get("enable_image_memory", True),
                affinity_gain_mult=emotion_settings.get("member_affinity_mult", 1.5)
                if is_group and actor_role != "admin" else 1.0,
                db_path=self.mem_db_path,
            )

        if social_settings and not (out_res.get("meta") or {}).get("upstream_error_fallback"):
            await self._learn_social_turn(
                chat_key, prepared.plain_text, clean_sent, room_features,
                is_ambient=is_ambient, is_silent=is_turn_silent,
                explicit_silent=bool(decision and decision.reason in ("explicit_silent", "silent_marker")),
                settings=social_settings, emotion_meta=emotion_meta,
            )

        # Persist a bounded local snapshot separately from the message and token databases.
        mood_after, affinity_info = "", ""
        if prepared.affinity_before is not None:
            affinity_after = await asyncio.to_thread(
                _emotion.get_user_affinity, is_group=is_group, sender_uid=user_id, db_path=self.mem_db_path,
            )
            affinity_info = f"{prepared.affinity_before:+d} → {affinity_after:+d}"
        if prepared.mood_before:
            mood_after = _emotion.format_mood_snapshot(await asyncio.to_thread(
                _emotion.get_effective_mood, chat_key, db_path=self.mem_db_path,
            ))
        try:
            await asyncio.to_thread(_turn_diag.record_turn_diagnostic, {
                "chat_key": chat_key, "is_group": is_group, "group_id": group_id,
                "sender_id": user_id, "sender_name": prepared.sender_name, "actor_role": actor_role,
                "wakeup_reason": "poke" if is_poke else "join" if is_join else
                                 texts.get("dispatch_reason") or ("ambient" if is_ambient else
                                 "soft_call" if is_soft_call else "direct" if is_group else "dm"),
                "scene_label": prepared.status_header_params.get("mode_label", ""),
                "user_text": prepared.plain_text, "image_count": len(prepared.downloaded_images),
                "backend": env.get("ACP_AGENT") or "agy", "model": model, "thought_level": thought_level,
                "mood_before": prepared.mood_before, "mood_after": mood_after, "affinity_info": affinity_info,
                "prompt_text": "\n\n".join(str(block.get("text") or "") for block in blocks if block.get("type") == "text"),
                "raw_output": _turn_diag.sanitize_diag_text(reply_text),
                "final_output": clean_sent, "actions_json": out_res.get("meta"),
                "usage_json": usage or {}, "is_silent": is_turn_silent,
                "duration_ms": e2e_timer.elapsed_ms(),
            }, db_path=self._diagnostics_path)
        except Exception as exc:
            _log(f"turn diagnostic unavailable: {type(exc).__name__}")
        if is_group:
            self.coordinator.record_turn_outcome(group_id, is_ambient=is_ambient, is_silent=is_turn_silent)

        # Record exact multi-round token usage with latest context_used populated (SYS-C3)
        if usage:
            try:
                await asyncio.to_thread(
                    _store_tokens.record_usage,
                    usage=usage,
                    session_key=chat_key,
                    chat_type="group" if is_group else "dm",
                    group_id=group_id if is_group else "",
                    sender_id=user_id,
                    sender_name=prepared.sender_name,
                    agent_session_id=sid,
                    source="chat",
                    model=model,
                    thought_level=thought_level,
                    duration_ms=llm_ms,
                    is_silent=is_turn_silent,
                    response_len=0 if is_turn_silent else len(clean_sent),
                    is_ambient=is_ambient,
                    context_used=latest_context_used,
                    external_key=f"core:{trace_id}",
                    db_path=self.runtime_db_path,
                )
            except Exception:
                pass

        # Record assistant reply into memory.db:raw_messages for v2.1 causal anti-feedback tracking
        # (skip synthetic upstream_error_fallback replies even if UPSTREAM_ERROR_REPLY is customized!)
        if (
            out_res.get("sent")
            and clean_sent
            and not (out_res.get("meta") or {}).get("upstream_error_fallback")
            and _env.coerce_bool(env.get("USER_MEMORY_ENABLED", "1"), True)
            and _plugins.is_enabled("memory_extraction")
        ):
            try:
                await asyncio.to_thread(
                    _mem_ingest.record_message,
                    chat_key=chat_key,
                    role="assistant",
                    text=clean_sent,
                    sender_uid=self.bot_qq_id or "bot",
                    sender_name="哈基米",
                    is_group=is_group,
                    group_id=group_id if is_group else "",
                    ts=int(time.time()),
                    db_path=self.mem_db_path,
                    event_uid=f"{chat_key}:out:{out_res.get('message_id') or trace_id}",
                    privileged=is_admin_dm,
                )
            except Exception:
                pass

        # Update turn counter & trigger Turn-20 async pre-rollover summary in hakimi-worker
        cur_sess = await asyncio.to_thread(_store_sess.get_session, chat_key, db_path=self.runtime_db_path) or {}
        next_turns = 1 if is_new else (int(cur_sess.get("turns_since_rollover") or 0) + 1)
        updated_sess = await asyncio.to_thread(
            _store_sess.upsert_session,
            chat_key,
            turns_since_rollover=next_turns,
            rollover_due=(next_turns >= ROLLOVER_TURN_THRESHOLD),
            clear_pending_summary=bool(is_new and has_pending_summary),
            db_path=self.runtime_db_path,
        )
        if next_turns >= ROLLOVER_TURN_THRESHOLD:
            gen = int(updated_sess.get("session_generation") or 0)
            latest_id = await asyncio.to_thread(_store_msgs.get_latest_row_id, chat_key, db_path=self.runtime_db_path)
            await asyncio.to_thread(
                _store_jobs.enqueue,
                "rollover_summary",
                {
                    "chat_key": chat_key,
                    "cutoff_row_id": latest_id,
                    "cutoff_ts": int(time.time()),
                    "session_generation": gen,
                },
                dedup_key=f"rollover:{chat_key}:g{gen}",
                db_path=self.runtime_db_path,
            )

        e2e_ms = e2e_timer.elapsed_ms()
        stage_summary = {
            **prepared.stage_ms,
            "llm_ms": llm_ms,
            "post_ms": post_ms,
            "e2e_ms": e2e_ms,
        }
        sup_reason = str(out_res.get("suppress_reason") or "").strip()
        sup_tag = f" suppress={sup_reason}" if sup_reason else ""
        _log(
            f"trace={trace_id} chat={chat_key} role={actor_role} sent={out_res.get('sent')} "
            f"silent={is_turn_silent}{sup_tag} tokens={(usage or {}).get('total_tokens', 0)} stages={stage_summary}"
        )
        self.event_bus.publish(
            "turn",
            {
                "trace_id": trace_id,
                "chat_key": chat_key,
                "sender_name": prepared.sender_name,
                "sent": bool(out_res.get("sent")),
                "silent": is_turn_silent,
                "tokens": int((usage or {}).get("total_tokens", 0)),
                "stages": stage_summary,
            },
        )

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    @staticmethod
    def _social_settings() -> Dict[str, Any]:
        if not _plugins.is_enabled("social_ml_engine"):
            return {}
        return dict(_plugins.builtin_settings_snapshot().get("social_ml_engine") or {})

    def _predict_room_turn(self, chat_key: str, user_id: str, texts: Dict[str, Any]):
        try:
            now = time.time()
            recent = _store_msgs.get_recent(chat_key, limit=20, db_path=self.runtime_db_path)
            last_bot = next((r["ts"] for r in reversed(recent) if r.get("is_bot")), None)
            affinity = _emotion.get_user_affinity(is_group=True, sender_uid=user_id, db_path=self.mem_db_path)
            features = _social_ml.extract_room_features(
                texts.get("plain_text") or "", is_image=texts.get("has_image", False),
                recent_msg_count=sum(not r.get("is_bot") and now - 120 <= r["ts"] <= now for r in recent),
                secs_since_bot_spoke=(max(0.0, now - last_bot) if last_bot is not None else 600.0),
                sender_affinity=affinity,
                hour_cn=datetime.datetime.fromtimestamp(now, _turn_diag.TZ_CN).hour,
            )
            pred = _social_ml.predict_speak_willingness(chat_key, features, db_path=self._social_ml_path)
            return features, float(pred["prob"])
        except (OSError, sqlite3.Error) as exc:
            _log(f"social ML prediction unavailable: {type(exc).__name__}")
            return {}, 1.0

    async def _observe_social_message(self, chat_key: str, plain: str, texts: Dict[str, Any]) -> None:
        settings = self._social_settings()
        if not settings:
            return
        task = self._social_feedback_tasks.get(chat_key)
        try:
            accepted = await asyncio.to_thread(
                _social_ml.observe_inbound_interaction, chat_key, plain,
                is_followup=False, replied_to_bot=bool(texts.get("replied_to_bot")),
                mentioned_bot=bool(texts.get("mentioned_bot")),
                learn_style=settings.get("enable_style_fewshot", True),
                learn_room=settings.get("enable_room_classifier", True), db_path=self._social_ml_path,
            )
            if accepted and task is self._social_feedback_tasks.get(chat_key) and task is not None:
                task.cancel()
        except (OSError, sqlite3.Error) as exc:
            _log(f"social ML feedback unavailable: {type(exc).__name__}")

    async def _expire_social_feedback(self, chat_key: str) -> None:
        await asyncio.sleep(_social_ml.PENDING_FEEDBACK_SECS + 1)
        settings = self._social_settings()
        if settings.get("enable_room_classifier", False):
            try:
                await asyncio.to_thread(
                    _social_ml.observe_inbound_interaction, chat_key, is_followup=False,
                    learn_style=False, db_path=self._social_ml_path,
                )
            except (OSError, sqlite3.Error) as exc:
                _log(f"social ML feedback expiry unavailable: {type(exc).__name__}")

    def _schedule_social_feedback(self, chat_key: str) -> None:
        previous = self._social_feedback_tasks.get(chat_key)
        if previous is not None:
            previous.cancel()
        task = asyncio.create_task(self._expire_social_feedback(chat_key))
        self._social_feedback_tasks[chat_key] = task
        def done(completed):
            if self._social_feedback_tasks.get(chat_key) is completed:
                self._social_feedback_tasks.pop(chat_key, None)

        task.add_done_callback(done)

    async def _learn_social_turn(
        self, chat_key: str, user_text: str, sent_text: str, features: Dict[str, float],
        *, is_ambient: bool, is_silent: bool, explicit_silent: bool,
        settings: Dict[str, Any], emotion_meta: Dict[str, Any],
    ) -> None:
        learn_room = bool(features and settings.get("enable_room_classifier", True))
        try:
            if is_ambient and is_silent and explicit_silent and learn_room:
                await asyncio.to_thread(
                    _social_ml.update_room_classifier, chat_key, features, 0.0,
                    sample_weight=0.5, db_path=self._social_ml_path,
                )
            if sent_text and not is_silent:
                registered = await asyncio.to_thread(
                    _social_ml.register_pending_bot_turn, chat_key, user_text, sent_text, features,
                    is_ambient=is_ambient, affinity_delta=emotion_meta.get("affinity_delta", 0),
                    learn_style=settings.get("enable_style_fewshot", True), learn_room=learn_room,
                    db_path=self._social_ml_path,
                )
                if registered:
                    self._schedule_social_feedback(chat_key)
            if settings.get("enable_ml_emotion", True) and emotion_meta.get("llm_mood"):
                await asyncio.to_thread(
                    _social_ml.learn_emotion_from_llm, user_text, emotion_meta["llm_mood"],
                    affinity_delta=emotion_meta.get("affinity_delta", 0), scope=chat_key,
                    db_path=self._social_ml_path,
                )
        except (OSError, sqlite3.Error) as exc:
            _log(f"social ML update unavailable: {type(exc).__name__}")

    def _remember_poke_speaker(self, gid: str, uid: str, raw_time: Any) -> None:
        now = time.time()
        spoken_at = min(now, _onebot.sanitize_event_timestamp(raw_time, int(now)))
        if now - spoken_at > 1500:
            return
        speakers = self._recent_poke_speakers
        if gid not in speakers and len(speakers) >= 512:
            oldest_group = min(speakers, key=lambda g: max(speakers[g].values()))
            del speakers[oldest_group]
        group = speakers.setdefault(gid, {})
        group[uid] = max(spoken_at, group.get(uid, 0))
        if len(group) > 64:
            del group[min(group, key=group.__getitem__)]

    def _proactive_poke_allowed(self, gid: str, timestamp: float, env: Dict[str, str]) -> bool:
        return (
            not self.stopping
            and 10 <= datetime.datetime.fromtimestamp(timestamp, _turn_diag.TZ_CN).hour < 23
            and not self.coordinator.is_busy(f"g:{gid}")
            and self._is_group_whitelisted(gid, env)
            and _perm.is_group_enabled(gid)
            and _plugins.is_enabled("qq_actions")
            and _plugins.get_setting("qq_actions", "enable_proactive_poke", True)
            and _perm.is_allowed("poke", actor_role="autonomous", group_id=gid, is_dm=False)
        )

    async def _proactive_poke_tick(self, *, now: Optional[float] = None, rng=random) -> None:
        timestamp = time.time() if now is None else now
        env = self._get_env()
        ignored = set(_env.split_csv(env.get("IGNORED_BOT_QQ_IDS", ""))) | {self.bot_qq_id}
        chance = float(_plugins.get_setting("qq_actions", "proactive_poke_chance", 0.25))
        interval = int(_plugins.get_setting("qq_actions", "proactive_poke_min_interval_mins", 60)) * 60
        min_affinity = int(_plugins.get_setting("qq_actions", "proactive_poke_min_affinity", 5))
        for gid, speakers in list(self._recent_poke_speakers.items()):
            for uid, at in list(speakers.items()):
                if timestamp - at > 1500:
                    del speakers[uid]
            if not speakers:
                del self._recent_poke_speakers[gid]
                continue
            candidates = [uid for uid, at in speakers.items() if 180 <= timestamp - at <= 1500 and uid not in ignored]
            if (not candidates or chance <= 0 or not self._proactive_poke_allowed(gid, timestamp, env)
                    or not await asyncio.to_thread(
                        _qq_actions.autonomous_poke_ready, gid, background=True, project_dir=self.project_dir,
                    )):
                continue

            def read_targets():
                mood = _emotion.get_effective_mood(f"g:{gid}", db_path=self.mem_db_path)
                if mood["mood"] in ("委屈", "困倦") or (
                    mood["mood"] == "炸毛" and mood.get("anger_mode") == "serious"
                ):
                    return [], [], False
                targets, weights = [], []
                for uid in candidates:
                    affinity = _emotion.get_user_affinity(is_group=True, sender_uid=uid, db_path=self.mem_db_path)
                    if affinity >= min_affinity:
                        targets.append(uid)
                        weights.append(1 + affinity)
                return targets, weights, mood["mood"] in ("开心", "好奇", "得意", "害羞")

            targets, weights, warm = await asyncio.to_thread(read_targets)
            if not targets or rng.random() >= min(1.0, chance * (1.15 if warm else 1.0)):
                continue
            uid = rng.choices(targets, weights=weights, k=1)[0]
            send_time = time.time() if now is None else now
            if (not self._proactive_poke_allowed(gid, send_time, self._get_env())
                    or not 180 <= send_time - speakers.get(uid, 0) <= 1500):
                continue
            status, _ = await asyncio.to_thread(
                _qq_actions.send_autonomous_group_poke, gid, uid,
                napcat_call=self.actions.napcat_tuple_call, project_dir=self.project_dir,
                next_background_delay=rng.uniform(interval, 2 * interval),
            )
            if status == "sent":
                _log(f"Proactive poke sent to {uid} in group {gid}")

    async def _proactive_poke_loop(self) -> None:
        while not self.stopping:
            await asyncio.sleep(random.uniform(300, 600))
            if self.stopping:
                return
            try:
                await self._proactive_poke_tick()
            except Exception as exc:
                _log(f"Proactive poke check failed: {type(exc).__name__}")

    async def run(self) -> None:
        self.loop = asyncio.get_running_loop()
        self._stop_ev = asyncio.Event()
        self._stopping = False
        os.makedirs(self.run_dir, exist_ok=True)
        with _locks.file_lock(self.lock_path, exclusive=True, timeout=5.0):
            _rdb.init_db(self.runtime_db_path)
            _mem_db.init_db(self.mem_db_path)
            await asyncio.to_thread(self._sync_sandbox_files)
            if self._social_settings():
                try:
                    await asyncio.to_thread(
                        _social_ml.bootstrap_from_diagnostics, self._diagnostics_path,
                        runtime_db_path=self.runtime_db_path, db_path=self._social_ml_path,
                    )
                except (OSError, sqlite3.Error) as exc:
                    _log(f"social ML cold start unavailable: {type(exc).__name__}")

            self._refresh_loop_status_cache()
            if self.enable_control_api:
                self.start_control_api()

            tasks: List[asyncio.Task] = [
                asyncio.create_task(self._health_loop(), name="core-health"),
                asyncio.create_task(self._proactive_poke_loop(), name="core-proactive-poke"),
            ]
            if self.enable_ws:
                tasks.append(asyncio.create_task(self.ws_client.run_forever(), name="core-napcat-ws"))

            _log(f"started pid={os.getpid()} bot_qq={self.bot_qq_id or 'auto'} api_port={self.api_port}")
            try:
                await self._stop_ev.wait()
            finally:
                self._stopping = True
                self.event_bus.close()
                await self.ws_client.stop()
                stopping_tasks = list(tasks) + list(self._turn_tasks) + list(self._social_feedback_tasks.values())
                for t in stopping_tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*stopping_tasks, return_exceptions=True)
                await self.acp_pool.stop_all()
                await self.media_helper.stop()
                await self.plugin_host.stop()
                all_arch = [f for flist in self._archive_futures.values() for f in flist if not f.done()]
                self._archive_futures.clear()
                if all_arch:
                    try:
                        await asyncio.to_thread(concurrent.futures.wait, all_arch, timeout=2.0)
                    except Exception:
                        pass
                await asyncio.to_thread(self._shutdown_archive_executor)
                await asyncio.to_thread(self.stop_control_api)
                self.napcat_http.close()
                _log("shutdown complete")


def main() -> None:
    os.environ["HAKIMI_DISABLE_HOST_CUSTOM_PLUGINS"] = "1"
    daemon = HakimiCoreDaemon()

    def _on_sig(signum: int, _frame: Any) -> None:
        daemon.request_shutdown(f"sig_{signum}")

    signal.signal(signal.SIGINT, _on_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_sig)

    asyncio.run(daemon.run())


if __name__ == "__main__":
    main()
