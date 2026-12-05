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
import datetime
import hmac
import http.server
import json
import os
import queue
import secrets
import signal
import socketserver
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
from hakimi.infra import permissions as _perm
from hakimi.infra import plugin_host as _plugin_host
from hakimi.infra import plugins as _plugins
from hakimi.infra import sanitize as _san
from hakimi.qq import actions as _qq_actions_eng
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


def _log(msg: str) -> None:
    ts = datetime.datetime.now(TZ_CN).strftime("%H:%M:%S")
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

        def _handle_sse(self) -> None:
            q = daemon.event_bus.subscribe()
            if q is None:
                return self._send_json(429, {"ok": False, "error": "too_many_sse_clients"})
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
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
            if not self._check_auth():
                return self._send_json(401, {"ok": False, "error": "unauthorized"})
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = urllib.parse.parse_qs(parsed.query)

            try:
                if method == "GET" and path == "/api/core/status":
                    return self._send_json(200, {"ok": True, **daemon.get_status_snapshot()})

                if method == "GET" and path == "/api/core/events/stream":
                    return self._handle_sse()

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

        env = _env.parse_file(os.path.join(self.project_dir, "bot.env"))
        self.runtime_db_path = runtime_db_path or _rdb.resolve_db_path()
        self.mem_db_path = mem_db_path or _mem_db.resolve_db_path()
        self.api_host = api_host
        self.api_port = (
            int(api_port)
            if api_port is not None
            else int(env.get("CORE_API_PORT") or os.environ.get("CORE_API_PORT") or DEFAULT_CORE_API_PORT)
        )
        self.token_path = os.path.join(self.run_dir, "core.token")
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
        self.gemini_dir = gemini_dir or _env.resolve_bot_agy_home(env=env)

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
        )
        self.bot_msg_ids: Set[str] = set()
        self.actions = _qq_actions_eng.OutboundActionEngine(
            self.napcat_http,
            bot_qq_id=self.bot_qq_id,
            bot_msg_ids=self.bot_msg_ids,
            runtime_db_path=self.runtime_db_path,
        )
        self.coordinator = _qq_sched.ChatTurnCoordinator()
        self.media_helper = _media_helper.MediaHelperClient(project_dir=self.project_dir)
        self.plugin_host = _plugin_host.PluginHostClient(project_dir=self.project_dir)
        self.acp_pool = _acp_pool.ACPSessionPool(
            chat_cwd=self.chat_cwd,
            admin_cwd=self.admin_cwd,
            agy_bin=self.agy_bin,
            chat_agent="hajimi-chat",
            gemini_dir=self.gemini_dir,
            max_sessions_per_proc=int(env.get("ACP_SESSIONS_PER_PROC", "5") or 5),
            runtime_db_path=self.runtime_db_path,
            on_admin_permission=self._handle_admin_permission,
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

        # Interactive admin DM permission approval (when ADMIN_DM_TURBO=0)
        self._pending_perm_futures: Dict[str, Tuple[asyncio.Future, List[Dict[str, Any]]]] = {}
        self._admin_allow_all_sids: Set[str] = set()
        self._turn_tasks: Set[asyncio.Task] = set()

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
                _sandbox_sync.sync_chat_sandbox(self.project_dir)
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

    def get_status_snapshot(self) -> Dict[str, Any]:
        return {
            "engine": "native",
            "pid": os.getpid(),
            "uptime_secs": int(max(0.0, time.time() - self._started_at)),
            "bot_qq_id": self.bot_qq_id,
            "napcat_ws_connected": self.ws_client.connected,
            "napcat_online": self._napcat_online,
            "ws_reconnects": self.ws_client.reconnect_count,
            "sse_clients": self.event_bus.subscriber_count,
            "scheduler": self.coordinator.stats(),
            "acp_pool": self.acp_pool.active_stats(),
            "worker_jobs": _store_jobs.queue_stats(db_path=self.runtime_db_path),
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
                try:
                    await self.acp_pool.evict_idle()
                except Exception:
                    pass
            try:
                await asyncio.wait_for(self._stop_ev.wait(), timeout=5.0)
            except asyncio.TimeoutError:
                continue

    async def reload_config(self) -> Dict[str, Any]:
        env = _env.parse_file(os.path.join(self.project_dir, "bot.env"))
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
        self.coordinator.cancel_active_turn(chat_key)
        await self.acp_pool.reset_session(chat_key)
        self._admin_allow_all_sids.clear()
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
        return await asyncio.to_thread(
            self.actions.send_filtered_message,
            message=msg,
            chat_key=ck,
            is_group=is_group,
            group_id=gid,
            user_id=uid,
            actor_role="admin",
            is_global_admin=True,
            reply_to_id=str(body.get("reply_to_id") or ""),
        )

    # ------------------------------------------------------------------
    # Admin DM Interactive Permission Prompt (ADMIN_DM_TURBO=0)
    # ------------------------------------------------------------------

    async def _handle_admin_permission(self, sid: str, params: Dict[str, Any]) -> Dict[str, Any]:
        env = _env.parse_file(os.path.join(self.project_dir, "bot.env"))
        options = params.get("options") if isinstance(params.get("options"), list) else []
        turbo = _env.coerce_bool(env.get("ADMIN_DM_TURBO", "1"), True)
        if turbo or sid in self._admin_allow_all_sids:
            for opt in options:
                if isinstance(opt, dict) and str(opt.get("kind") or "").startswith("allow"):
                    return {"outcome": "selected", "optionId": str(opt.get("optionId") or "allow")}
            return {"outcome": "selected", "optionId": "allow"}

        # Interactive approval via DM reply ("allow" / "deny" / "allow all")
        admin_ids = _env.split_csv(env.get("ADMIN_QQ_IDS", ""))
        tool_call = params.get("toolCall") if isinstance(params.get("toolCall"), dict) else {}
        title = _san.sanitize_untrusted_text(str(tool_call.get("title") or "tool"), single_line=True, max_len=80)
        if not admin_ids:
            return _acp_sandbox.select_reject_permission_outcome(options)
        target_uid = admin_ids[0]
        dm_ck = f"dm:{target_uid}"
        fut = asyncio.get_running_loop().create_future()
        self._pending_perm_futures[dm_ck] = (fut, options)
        await asyncio.to_thread(
            self.napcat_http.send_private_msg,
            target_uid,
            f"🔐 工具执行审批请求：{title}\n请回复：allow（允许一次）/ allow all（本次会话全部允许）/ deny（拒绝），60 秒后自动拒绝。",
        )
        try:
            decision = await asyncio.wait_for(fut, timeout=60.0)
        except Exception:
            decision = "deny"
        finally:
            self._pending_perm_futures.pop(dm_ck, None)

        if decision == "allow_all":
            self._admin_allow_all_sids.add(sid)
        if decision in ("allow", "allow_all"):
            for opt in options:
                if isinstance(opt, dict) and str(opt.get("kind") or "").startswith("allow"):
                    return {"outcome": "selected", "optionId": str(opt.get("optionId") or "allow")}
            return {"outcome": "selected", "optionId": "allow"}
        return _acp_sandbox.select_reject_permission_outcome(options)

    # ------------------------------------------------------------------
    # Admin Slash Commands (/compact, /new, /status, /model, /stop)
    # ------------------------------------------------------------------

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
            # Reset FIRST so session_generation bumps before enqueuing rollover_summary (CAS match!)
            latest_id = await asyncio.to_thread(_store_msgs.get_latest_row_id, chat_key, db_path=self.runtime_db_path)
            await self.acp_pool.reset_session(chat_key)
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
                dedup_key=f"rollover:{chat_key}",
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
        post_type = str(event.get("post_type") or "").strip().lower()
        if post_type == "meta_event":
            return

        if post_type == "request":
            if _group_requests is not None and str(event.get("request_type") or "") == "group":
                try:
                    env_req = _env.parse_file(os.path.join(self.project_dir, "bot.env"))
                    admin_ids_req = _env.split_csv(env_req.get("ADMIN_QQ_IDS", ""))
                    await asyncio.to_thread(
                        _group_requests.handle_ws_request_event,
                        event,
                        napcat_call=self.actions.napcat_tuple_call,
                        admin_qq_ids=admin_ids_req,
                        db_path=self.runtime_db_path,
                    )
                    self.event_bus.publish("request", {"group_id": str(event.get("group_id") or "")})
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

        env = _env.parse_file(os.path.join(self.project_dir, "bot.env"))
        admin_ids = set(_env.split_csv(env.get("ADMIN_QQ_IDS", "")))
        is_global_admin = user_id in admin_ids

        # Group whitelist (aligned to bot.env.example: GROUP_WHITELIST_ENABLED + GROUP_WHITELIST_IDS)
        if is_group:
            wl_enabled = _env.coerce_bool(env.get("GROUP_WHITELIST_ENABLED", "0"), False)
            wl_ids = set(_env.split_csv(env.get("GROUP_WHITELIST_IDS") or env.get("GROUP_WHITELIST") or ""))
            if (wl_enabled and group_id not in wl_ids) or (not wl_enabled and env.get("GROUP_WHITELIST") and group_id not in wl_ids):
                return
            if not _perm.is_group_enabled(group_id):
                return

        # Optional third-party plugin on_ws_inbound hook (0 processes when no custom plugins enabled)
        if self.plugin_host.active_paths():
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
                event = event_mod

        texts = _onebot.extract_message_texts(
            event,
            bot_qq_id=self.bot_qq_id,
            bot_msg_ids=self.bot_msg_ids,
        )
        sender_name = _onebot.extract_sender_name(event)
        plain = texts["plain_text"]

        # 1. Intercept interactive admin DM permission reply before normal dispatch
        if not is_group and chat_key in self._pending_perm_futures and is_global_admin:
            low = plain.strip().lower()
            fut, _ = self._pending_perm_futures[chat_key]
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

        # 2. Archive verbatim rendered message to runtime.db:messages (off event loop; Pre-L0 redacted)
        mid = str(event.get("message_id") or f"in:{int(time.time() * 1000)}")
        ev_ts = int(event.get("time") or time.time())
        if texts["rendered_text"]:
            try:
                await asyncio.to_thread(
                    _store_msgs.upsert_messages,
                    [{
                        "chat_key": chat_key,
                        "message_id": mid,
                        "message_seq": int(event.get("message_seq") or 0),
                        "ts": ev_ts,
                        "user_id": user_id,
                        "sender_name": sender_name,
                        "is_bot": 0,
                        "reply_to_id": texts["reply_to_id"],
                        "text": texts["rendered_text"],
                        "has_image": 1 if texts["has_image"] else 0,
                        "image_urls": ",".join(texts["image_urls"]),
                        "source": "live",
                    }],
                    db_path=self.runtime_db_path,
                )
            except Exception:
                pass

        # 3. Handle the 5 admin commands (never polluted into memory raw_messages)
        if await self._try_handle_admin_command(
            plain=plain,
            chat_key=chat_key,
            is_group=is_group,
            group_id=group_id,
            user_id=user_id,
            is_global_admin=is_global_admin,
        ):
            return

        # 4. SINGLE AUTHORITATIVE Memory v2.1 inbound write (with sarcasm cues like [表情:狗头]!)
        #    Strictly auto_consolidate=False (no detached threads) + enqueue worker_jobs directly.
        mem_text = texts["memory_text"]
        if (
            mem_text
            and not texts["is_bare_at"]
            and _env.coerce_bool(env.get("USER_MEMORY_ENABLED", "1"), True)
            and _plugins.is_enabled("memory_extraction")
        ):
            try:
                rec_res = await asyncio.to_thread(
                    _mem_ingest.record_message,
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
                    await asyncio.to_thread(
                        _store_jobs.enqueue,
                        "memory_consolidate",
                        {"chat_key": chat_key, "source": "inbound_threshold"},
                        dedup_key=f"mem_cons:{chat_key}",
                        db_path=self.runtime_db_path,
                    )
            except Exception as exc:
                _log(f"memory ingest error ({chat_key}): {_san.sanitize_error_text(exc)}")

        # 5. Group repeat-chain fast path (zero LLM cost, enforces repeat_follow permission)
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

            # 6. Group dispatch decision (direct / ambient / drop) using BOT_CALL_NAMES
            bot_names = tuple(
                _env.split_csv(env.get("BOT_CALL_NAMES") or env.get("BOT_NAMES") or "哈基米,hajimi")
                or ["哈基米", "hajimi"]
            )
            action, _reason = self.coordinator.decide_group_dispatch(
                group_id=group_id,
                user_id=user_id,
                texts=texts,
                bot_names=bot_names,
                listening_cfg=lcfg,
            )
            if action == "drop":
                return
            is_ambient = action == "ambient"
            priority = 2 if is_ambient else 1
        else:
            if not texts["is_meaningful"]:
                return
            is_ambient = False
            priority = 0 if is_global_admin else 1

        # 7. Per-chat authoritative lock & busy coalescing queue
        if self.coordinator.is_busy(chat_key):
            self.coordinator.enqueue_while_busy(
                chat_key,
                event,
                priority=priority,
                meta={"is_ambient": is_ambient, "is_poke": False},
            )
            return

        task = asyncio.create_task(
            self._run_chat_loop(chat_key, event, texts, is_ambient=is_ambient, is_poke=False)
        )
        self._turn_tasks.add(task)
        task.add_done_callback(self._turn_tasks.discard)

    async def _handle_notice_event(self, event: Dict[str, Any]) -> None:
        ntype = str(event.get("notice_type") or "").strip().lower()
        sub = str(event.get("sub_type") or "").strip().lower()

        if ntype == "group_increase":
            gid = str(event.get("group_id") or "").strip()
            uid = str(event.get("user_id") or "").strip()
            op = str(event.get("operator_id") or "").strip()
            if gid and uid:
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
                # Trigger newcomer welcome turn when group_join_welcome plugin & join_listen are enabled
                if uid != self.bot_qq_id and _plugins.is_enabled("group_join_welcome"):
                    env_j = _env.parse_file(os.path.join(self.project_dir, "bot.env"))
                    lcfg = _qq_sched.resolve_group_listening_config(gid, env=env_j)
                    ck = f"g:{gid}"
                    if lcfg.get("join_listen", True) and _perm.is_group_enabled(gid) and not self.coordinator.is_busy(ck):
                        fake_ev = {
                            "post_type": "message",
                            "message_type": "group",
                            "group_id": gid,
                            "user_id": uid,
                            "message": "[新成员入群]",
                            "time": int(event.get("time") or time.time()),
                        }
                        texts = _onebot.extract_message_texts(fake_ev, bot_qq_id=self.bot_qq_id)
                        task = asyncio.create_task(
                            self._run_chat_loop(ck, fake_ev, texts, is_ambient=False, is_poke=False, is_join=True)
                        )
                        self._turn_tasks.add(task)
                        task.add_done_callback(self._turn_tasks.discard)
            return

        if ntype == "notify" and sub == "poke":
            target_id = str(event.get("target_id") or "").strip()
            user_id = str(event.get("user_id") or "").strip()
            if not self.bot_qq_id or target_id != self.bot_qq_id or user_id == self.bot_qq_id:
                return
            gid = str(event.get("group_id") or "").strip()
            is_group = bool(gid)
            ck = f"g:{gid}" if is_group else f"dm:{user_id}"
            env_p = _env.parse_file(os.path.join(self.project_dir, "bot.env"))
            cooldown = 15.0
            if is_group:
                lcfg = _qq_sched.resolve_group_listening_config(gid, env=env_p)
                if not lcfg.get("poke_listen", True):
                    return
                raw_cd = lcfg.get("poke_cooldown_secs")
                cooldown = 15.0 if raw_cd is None else max(0.0, float(raw_cd))
            ok, _ = self.coordinator.record_poke(ck, user_id, cooldown_secs=cooldown)
            if not ok or self.coordinator.is_busy(ck):
                return
            fake_ev = {
                "post_type": "message",
                "message_type": "group" if is_group else "private",
                "group_id": gid,
                "user_id": user_id,
                "message": f"[戳了戳你]",
                "time": int(event.get("time") or time.time()),
            }
            texts = _onebot.extract_message_texts(fake_ev, bot_qq_id=self.bot_qq_id)
            task = asyncio.create_task(
                self._run_chat_loop(ck, fake_ev, texts, is_ambient=False, is_poke=True)
            )
            self._turn_tasks.add(task)
            task.add_done_callback(self._turn_tasks.discard)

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
    ) -> None:
        lock = self.coordinator.get_lock(chat_key)
        async with lock:
            cur_event: Optional[Dict[str, Any]] = first_event
            cur_texts: Optional[Dict[str, Any]] = first_texts
            cur_ambient = is_ambient
            cur_poke = is_poke
            cur_join = is_join
            while cur_event is not None and not self._stopping:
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

    async def _execute_single_turn(
        self,
        chat_key: str,
        event: Dict[str, Any],
        texts: Dict[str, Any],
        *,
        is_ambient: bool = False,
        is_poke: bool = False,
        is_join: bool = False,
    ) -> None:
        trace_id = _san.new_trace_id()
        e2e_timer = _san.StageTimer()
        _, is_group, group_id, user_id = _onebot.chat_key_from_event(event)

        env = _env.parse_file(os.path.join(self.project_dir, "bot.env"))
        admin_ids = set(_env.split_csv(env.get("ADMIN_QQ_IDS", "")))
        is_global_admin = user_id in admin_ids
        is_admin_dm = (not is_group) and is_global_admin

        # Resolve canonical actor_role in ("admin", "member", "autonomous") per bot_permissions.py
        if is_ambient or is_join:
            actor_role = "autonomous"
        elif is_global_admin:
            actor_role = "admin"
        elif is_group:
            g_admins = set(_perm.get_group_admins(group_id))
            actor_role = "admin" if user_id in g_admins else "member"
        else:
            actor_role = "member"

        sess_row = await asyncio.to_thread(_store_sess.get_session, chat_key, db_path=self.runtime_db_path) or {}
        model = str(sess_row.get("model") or env.get("AGY_CHAT_MODEL") or "").strip()
        thought_level = str(
            sess_row.get("thought_level")
            or (env.get("AGY_TASK_THOUGHT_LEVEL") if is_admin_dm else env.get("AGY_THOUGHT_LEVEL"))
            or ""
        ).strip()
        has_pending_summary = bool(str(sess_row.get("pending_summary") or "").strip())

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
            is_poke=is_poke,
            is_join=is_join,
            session_id=str(sess_row.get("active_agy_sid") or ""),
            env=env,
            runtime_db_path=self.runtime_db_path,
            mem_db_path=self.mem_db_path,
            normalize_image_fn=self.media_helper.normalize_image,
            trace_id=trace_id,
        )

        # Optional third-party plugin on_prompt_sections hook
        blocks = list(prepared.blocks)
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
                clean_secs = [str(s).strip() for s in extra_secs if isinstance(s, str) and str(s).strip()]
                if clean_secs:
                    blocks[0] = {
                        "type": "text",
                        "text": blocks[0]["text"] + "\n\n" + "\n".join(clean_secs),
                    }

        # Persist untrusted_taint before invoking ACP (off event loop, fail-closed across restarts)
        if prepared.tainted:
            await asyncio.to_thread(
                _store_sess.set_untrusted_taint, chat_key, prepared.taint_reasons, db_path=self.runtime_db_path
            )

        # Rotate session cleanly when Turn-20 pre-rollover pending_summary is ready (P0-9)
        acp_cli, sid, is_new = await self.acp_pool.acquire_session(
            chat_key,
            privileged=is_admin_dm,
            model=model,
            thought_level=thought_level,
            force_new=has_pending_summary,
        )
        turn_timeout = float(env.get("ADMIN_DM_TIMEOUT_SECS", "360") if is_admin_dm else env.get("GROUP_TURN_TIMEOUT_SECS", "120"))

        t_llm = time.perf_counter()
        reply_text, usage, err = await acp_cli.prompt(
            sid,
            blocks,
            timeout=turn_timeout,
            allow_web_search=prepared.allow_web_search,
        )
        llm_ms = int((time.perf_counter() - t_llm) * 1000)

        if err:
            _log(f"trace={trace_id} chat={chat_key} acp_err={err} llm_ms={llm_ms}")
            if err in ("tool_call_aborted", "permission_request_rejected"):
                await self.acp_pool.mark_tainted_and_recycle(chat_key)
            return

        # Record exact token usage BEFORE any plugin postprocess/drop so spent tokens are always accounted for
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
                    response_len=len(reply_text),
                    is_ambient=is_ambient,
                    external_key=f"core:{trace_id}",
                    db_path=self.runtime_db_path,
                )
            except Exception:
                pass

        # Optional third-party plugin on_response_postprocess hook
        if self.plugin_host.active_paths():
            mod_reply, drop_reply = await self.plugin_host.run_hook(
                "on_response_postprocess",
                reply_text,
                {
                    "chat_key": chat_key,
                    "is_group": is_group,
                    "is_dm": not is_group,
                    "is_admin": is_global_admin,
                    "group_id": group_id,
                    "sender_id": user_id,
                    "actor_role": actor_role,
                },
            )
            if drop_reply:
                return
            if isinstance(mod_reply, str):
                reply_text = mod_reply

        # Execute [[QQ:...]] directives & send filtered outbound reply (passing raw image bytes!)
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
        )
        post_ms = int((time.perf_counter() - t_post) * 1000)

        # Record assistant reply into memory.db:raw_messages for v2.1 causal anti-feedback tracking
        clean_sent = str(out_res.get("clean_text") or "").strip()
        if (
            out_res.get("sent")
            and clean_sent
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
                dedup_key=f"rollover:{chat_key}",
                db_path=self.runtime_db_path,
            )

        e2e_ms = e2e_timer.elapsed_ms()
        stage_summary = {
            **prepared.stage_ms,
            "llm_ms": llm_ms,
            "post_ms": post_ms,
            "e2e_ms": e2e_ms,
        }
        _log(
            f"trace={trace_id} chat={chat_key} role={actor_role} sent={out_res.get('sent')} "
            f"tokens={(usage or {}).get('total_tokens', 0)} stages={stage_summary}"
        )
        self.event_bus.publish(
            "turn",
            {
                "trace_id": trace_id,
                "chat_key": chat_key,
                "sender_name": prepared.sender_name,
                "sent": bool(out_res.get("sent")),
                "silent": bool(out_res.get("silent")),
                "tokens": int((usage or {}).get("total_tokens", 0)),
                "stages": stage_summary,
            },
        )

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def run(self) -> None:
        self.loop = asyncio.get_running_loop()
        self._stop_ev = asyncio.Event()
        self._stopping = False
        _rdb.init_db(self.runtime_db_path)
        _mem_db.init_db(self.mem_db_path)
        await asyncio.to_thread(self._sync_sandbox_files)

        if self.enable_control_api:
            self.start_control_api()

        tasks: List[asyncio.Task] = [asyncio.create_task(self._health_loop(), name="core-health")]
        if self.enable_ws:
            tasks.append(asyncio.create_task(self.ws_client.run_forever(), name="core-napcat-ws"))

        _log(f"started pid={os.getpid()} bot_qq={self.bot_qq_id or 'auto'} api_port={self.api_port}")
        try:
            await self._stop_ev.wait()
        finally:
            self._stopping = True
            self.event_bus.close()
            await self.ws_client.stop()
            for t in list(tasks) + list(self._turn_tasks):
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, *self._turn_tasks, return_exceptions=True)
            await self.acp_pool.stop_all()
            await self.media_helper.stop()
            await self.plugin_host.stop()
            await asyncio.to_thread(self.stop_control_api)
            self.napcat_http.close()
            _log("shutdown complete")


def main() -> None:
    daemon = HakimiCoreDaemon()

    def _on_sig(signum: int, _frame: Any) -> None:
        daemon.request_shutdown(f"sig_{signum}")

    signal.signal(signal.SIGINT, _on_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_sig)

    asyncio.run(daemon.run())


if __name__ == "__main__":
    main()
