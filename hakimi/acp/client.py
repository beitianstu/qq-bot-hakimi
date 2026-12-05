"""Layer 2 native asyncio ACP JSON-RPC 2.0 client (zero external dependencies).

Verified against pinned ``antigravity-1.5.14`` (P1-P9 probes):
- 16 MB stdout line buffer (``limit=16*1024*1024``)
- Multi-session multiplexing over a single stdio process keyed by ``sessionId``
- ``loading_sids`` replay mute during ``session/load`` / ``session/resume``
- Strict ``model`` before ``thought_level`` config ordering
- Fail-closed tool_call & permission handling + instant cancel + 5s tree kill
- Windows ``ProactorEventLoop`` / ``agy.cmd`` clean shutdown guardrails
"""
from __future__ import annotations

import asyncio
import json
import os
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set, Tuple

from hakimi.infra import env as _env
from hakimi.infra import proc as _proc
from hakimi.infra import sanitize as _san
from . import sandbox as _sandbox

DEFAULT_STDOUT_LIMIT = 16 * 1024 * 1024

PermissionCallback = Callable[[str, Dict[str, Any]], Awaitable[Dict[str, Any]]]
ChunkCallback = Callable[[str, str], None]


def _extract_chunk_text(content: Any) -> str:
    if isinstance(content, dict):
        return str(content.get("text") or "") if content.get("text") is not None else ""
    if isinstance(content, list):
        return "".join(
            str(item.get("text") or "")
            for item in content
            if isinstance(item, dict) and item.get("text") is not None
        )
    return ""


class ACPClient:
    """Async JSON-RPC 2.0 client talking to a single ``agy acp`` subprocess over NDJSON stdio."""

    def __init__(
        self,
        *,
        cwd: str,
        agy_bin: str = "",
        agent: str = "",
        gemini_dir: str = "",
        privileged: bool = False,
        env_override: Optional[Dict[str, str]] = None,
        extra_args: Tuple[str, ...] = (),
        on_permission: Optional[PermissionCallback] = None,
    ) -> None:
        self.cwd = os.path.abspath(os.path.expanduser(cwd))
        self.agy_bin = str(agy_bin or "").strip() or _env.resolve_agy_bin()
        self.agent = str(agent or "").strip()
        self.gemini_dir = str(gemini_dir or "").strip()
        self.privileged = bool(privileged)
        self.env_override = dict(env_override) if env_override is not None else None
        self.extra_args = tuple(str(a) for a in (extra_args or ()))
        self.on_permission = on_permission

        self.proc: Optional[asyncio.subprocess.Process] = None
        self._reader_task: Optional[asyncio.Task] = None
        self._stderr_task: Optional[asyncio.Task] = None
        self._stderr_tail: str = ""
        self._write_lock: Optional[asyncio.Lock] = None
        self._req_id = 0
        self._pending: Dict[int, asyncio.Future] = {}

        # Per-session active prompt collection state
        self._loading_sids: Set[str] = set()
        self._owned_sids: Set[str] = set()
        self._turn_buffers: Dict[str, List[str]] = {}
        self._turn_usage: Dict[str, Optional[Dict[str, int]]] = {}
        self._turn_allow_web: Dict[str, bool] = {}
        self._turn_approved_tools: Dict[str, Set[str]] = {}
        self._turn_aborted: Dict[str, str] = {}
        self._turn_abort_events: Dict[str, asyncio.Event] = {}
        self._turn_chunk_cb: Dict[str, Optional[ChunkCallback]] = {}
        self._started_at: float = 0.0
        self._completed_jobs: int = 0
        self._closed: bool = False

    @property
    def is_alive(self) -> bool:
        return self.proc is not None and self.proc.returncode is None and not self._closed

    @property
    def pid(self) -> int:
        return int(self.proc.pid) if (self.proc and self.proc.pid) else 0

    @property
    def owned_sids(self) -> Set[str]:
        return self._owned_sids

    async def start(self, *, init_timeout: float = 30.0) -> Dict[str, Any]:
        os.makedirs(self.cwd, exist_ok=True)
        cmd: List[str] = [self.agy_bin, "acp"]
        if self.gemini_dir:
            cmd.extend(["--gemini-dir", self.gemini_dir])
        if self.agent:
            cmd.extend(["--agent", self.agent])
        if self.extra_args:
            cmd.extend(self.extra_args)
        cmd = _proc.wrap_windows_batch_cmd(cmd)

        if self.env_override is not None:
            sub_env = dict(self.env_override)
        elif self.privileged:
            sub_env = dict(os.environ)
        else:
            sub_env = _env.build_scrubbed_env(keep_home=True)
        sub_env.pop("BOT_AGY_HOME", None)

        kwargs: Dict[str, Any] = {
            "cwd": self.cwd,
            "env": sub_env,
            "stdin": asyncio.subprocess.PIPE,
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
            "limit": DEFAULT_STDOUT_LIMIT,
        }
        kwargs.update(_proc.isolated_popen_kwargs())

        self.proc = await asyncio.create_subprocess_exec(*cmd, **kwargs)
        self._started_at = time.monotonic()
        self._closed = False
        self._reader_task = asyncio.create_task(self._stdout_loop())
        self._stderr_task = asyncio.create_task(self._stderr_loop())

        client_caps = (
            {"fs": {"readTextFile": True, "writeTextFile": True}, "terminal": True}
            if self.privileged
            else {"fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False}
        )
        res = await self.rpc(
            "initialize",
            {"protocolVersion": 1, "clientCapabilities": client_caps},
            timeout=init_timeout,
        )
        if "error" in res:
            await self.stop()
            raise RuntimeError(f"initialize_failed: {_san.sanitize_error_text(res.get('error'))}")
        return res.get("result") or {}

    async def _send(self, obj: Dict[str, Any]) -> None:
        if not self.proc or not self.proc.stdin or self.proc.stdin.is_closing():
            raise ConnectionError("acp_stdin_closed")
        data = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
        if self._write_lock is None:
            self._write_lock = asyncio.Lock()
        async with self._write_lock:
            self.proc.stdin.write(data)
            await self.proc.stdin.drain()

    async def _stderr_loop(self) -> None:
        assert self.proc and self.proc.stderr
        try:
            while True:
                chunk = await self.proc.stderr.read(2048)
                if not chunk:
                    break
                self._stderr_tail = (self._stderr_tail + chunk.decode("utf-8", errors="replace"))[-4000:]
        except Exception:
            pass

    async def _stdout_loop(self) -> None:
        assert self.proc and self.proc.stdout
        try:
            while True:
                raw = await self.proc.stdout.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue
                await self._dispatch_incoming(obj)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        finally:
            err = EOFError(f"process_exited: {_san.sanitize_error_text(self._stderr_tail, 80, tail=True)}")
            for fut in list(self._pending.values()):
                if not fut.done():
                    fut.set_exception(err)
            self._pending.clear()

    async def _dispatch_incoming(self, obj: Dict[str, Any]) -> None:
        rid = obj.get("id")
        method = obj.get("method")

        if rid is not None and not isinstance(rid, bool) and not method:
            fut = self._pending.pop(rid, None)
            if fut is not None and not fut.done():
                fut.set_result(obj)
            return

        if method == "session/update":
            params = obj.get("params") if isinstance(obj.get("params"), dict) else {}
            sid = str(params.get("sessionId") or "").strip()
            upd = params.get("update") if isinstance(params.get("update"), dict) else {}
            ukind = str(upd.get("sessionUpdate") or "")

            # Mute historical replay chunks during session/load or session/resume (Probe P5)
            if sid in self._loading_sids:
                return

            if ukind == "usage_update":
                u = _proc.normalize_usage(upd.get("usage") if isinstance(upd.get("usage"), dict) else upd)
                if u and sid in self._turn_usage:
                    self._turn_usage[sid] = u
            elif ukind == "agent_message_chunk":
                if sid in self._turn_buffers:
                    txt = _extract_chunk_text(upd.get("content"))
                    if txt:
                        self._turn_buffers[sid].append(txt)
                        cb = self._turn_chunk_cb.get(sid)
                        if callable(cb):
                            try:
                                cb(sid, txt)
                            except Exception:
                                pass
            elif ukind in ("tool_call", "tool_call_update") and not self.privileged:
                allow_web = bool(self._turn_allow_web.get(sid, False))
                approved = self._turn_approved_tools.get(sid)
                tc_id = str(upd.get("toolCallId") or upd.get("id") or "").strip()
                if _sandbox.is_tool_call_allowed_in_sandbox(upd, allow_web_search=allow_web):
                    if tc_id and approved is not None:
                        approved.add(tc_id)
                elif (
                    ukind == "tool_call_update"
                    and allow_web
                    and tc_id
                    and approved is not None
                    and tc_id in approved
                    and not upd.get("toolName")
                    and not upd.get("name")
                    and not upd.get("locations")
                ):
                    pass
                else:
                    self._turn_aborted[sid] = "tool_call_aborted"
                    ev = self._turn_abort_events.get(sid)
                    if ev is not None:
                        ev.set()
                    asyncio.create_task(self.cancel_session(sid))
            return

        if method == "session/request_permission":
            params = obj.get("params") if isinstance(obj.get("params"), dict) else {}
            sid = str(params.get("sessionId") or "").strip()
            if self.privileged and callable(self.on_permission):
                try:
                    outcome = await self.on_permission(sid, params)
                except Exception:
                    outcome = _sandbox.select_reject_permission_outcome(params.get("options"))
            else:
                outcome = _sandbox.select_reject_permission_outcome(params.get("options"))
                if not self.privileged:
                    self._turn_aborted[sid] = "permission_request_rejected"
                    ev = self._turn_abort_events.get(sid)
                    if ev is not None:
                        ev.set()
                    asyncio.create_task(self.cancel_session(sid))
            if rid is not None:
                await self._send({"jsonrpc": "2.0", "id": rid, "result": {"outcome": outcome}})
            return

        # Unknown server-initiated JSON-RPC request -> reply -32601 Method not found
        if method and rid is not None:
            await self._send({
                "jsonrpc": "2.0",
                "id": rid,
                "error": {"code": -32601, "message": "Method not found"},
            })

    async def rpc(self, method: str, params: Dict[str, Any], *, timeout: float = 30.0) -> Dict[str, Any]:
        if not self.is_alive:
            raise ConnectionError("acp_not_running")
        self._req_id += 1
        rid = self._req_id
        fut = asyncio.get_running_loop().create_future()
        self._pending[rid] = fut
        try:
            await self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
            return await asyncio.wait_for(fut, timeout=max(0.1, float(timeout)))
        except BaseException:
            self._pending.pop(rid, None)
            raise

    async def new_session(self, *, cwd: Optional[str] = None, timeout: float = 30.0) -> str:
        res = await self.rpc(
            "session/new",
            {"cwd": os.path.abspath(cwd) if cwd else self.cwd, "mcpServers": []},
            timeout=timeout,
        )
        if "error" in res:
            raise RuntimeError(f"acp_error: {_san.sanitize_error_text(res.get('error'))}")
        sid = str((res.get("result") or {}).get("sessionId") or "").strip()
        if not sid:
            raise RuntimeError("missing_session_id")
        self._owned_sids.add(sid)
        return sid

    async def load_session(self, sid: str, *, cwd: Optional[str] = None, timeout: float = 30.0) -> bool:
        clean_sid = str(sid or "").strip()
        if not clean_sid:
            return False
        self._loading_sids.add(clean_sid)
        try:
            res = await self.rpc(
                "session/load",
                {"sessionId": clean_sid, "cwd": os.path.abspath(cwd) if cwd else self.cwd, "mcpServers": []},
                timeout=timeout,
            )
            if "error" in res:
                return False
            self._owned_sids.add(clean_sid)
            return True
        finally:
            self._loading_sids.discard(clean_sid)

    async def configure_session(
        self,
        sid: str,
        *,
        model: str = "",
        thought_level: str = "",
        timeout: float = 15.0,
    ) -> None:
        """Strictly set ``model`` BEFORE ``thought_level`` (ACP protocol invariant)."""
        if model:
            await self.rpc(
                "session/set_config_option",
                {"sessionId": sid, "configId": "model", "value": str(model).strip()},
                timeout=timeout,
            )
        if thought_level:
            await self.rpc(
                "session/set_config_option",
                {"sessionId": sid, "configId": "thought_level", "value": str(thought_level).strip()},
                timeout=timeout,
            )

    async def cancel_session(self, sid: str) -> None:
        if sid and self.is_alive:
            try:
                await self._send({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": sid}})
            except Exception:
                pass

    async def close_session(
        self, sid: str, *, timeout: float = 10.0, gc_artifacts: bool = False
    ) -> bool:
        if not sid or not self.is_alive:
            return False
        try:
            res = await self.rpc("session/close", {"sessionId": sid}, timeout=timeout)
            ok = "error" not in res
        except Exception:
            ok = False
        if ok and gc_artifacts and self.gemini_dir and sid in self._owned_sids:
            _sandbox.cleanup_session_artifacts(self.gemini_dir, sid, owned_sids=self._owned_sids)
            self._owned_sids.discard(sid)
        return ok

    async def prompt(
        self,
        sid: str,
        blocks: List[Dict[str, Any]],
        *,
        timeout: float = 120.0,
        allow_web_search: bool = False,
        on_chunk: Optional[ChunkCallback] = None,
        abort_kill_grace: float = 5.0,
    ) -> Tuple[str, Optional[Dict[str, int]], str]:
        """Run one prompt turn on ``sid``. Returns ``(text, usage_or_None, err_str)``."""
        abort_ev = asyncio.Event()
        self._turn_buffers[sid] = []
        self._turn_usage[sid] = None
        self._turn_allow_web[sid] = bool(allow_web_search)
        self._turn_approved_tools[sid] = set()
        self._turn_aborted.pop(sid, None)
        self._turn_abort_events[sid] = abort_ev
        self._turn_chunk_cb[sid] = on_chunk
        rpc_task = asyncio.create_task(
            self.rpc("session/prompt", {"sessionId": sid, "prompt": blocks}, timeout=timeout)
        )
        abort_task = asyncio.create_task(abort_ev.wait())
        try:
            done, _ = await asyncio.wait(
                {rpc_task, abort_task}, return_when=asyncio.FIRST_COMPLETED
            )
            if abort_task in done and rpc_task not in done:
                aborted_err = self._turn_aborted.pop(sid, "tool_call_aborted")
                await self.cancel_session(sid)
                try:
                    await asyncio.wait_for(rpc_task, timeout=max(0.2, float(abort_kill_grace)))
                except Exception:
                    rpc_task.cancel()
                    await self.stop()
                return "", self._turn_usage.get(sid), aborted_err
            abort_task.cancel()
            res = await rpc_task
            aborted_err = self._turn_aborted.pop(sid, "")
            if aborted_err:
                return "", self._turn_usage.get(sid), aborted_err
            if "error" in res and res.get("error") is not None:
                eobj = res["error"]
                emsg = eobj.get("message") if isinstance(eobj, dict) else str(eobj)
                return "", self._turn_usage.get(sid), f"acp_error: {_san.sanitize_error_text(emsg, 120)}"
            result = res.get("result") if isinstance(res.get("result"), dict) else {}
            usage = _proc.normalize_usage(result.get("usage")) or self._turn_usage.get(sid)
            text = "".join(self._turn_buffers.get(sid, []))
            self._completed_jobs += 1
            return text, usage, ""
        except asyncio.TimeoutError:
            await self.cancel_session(sid)
            return "", self._turn_usage.get(sid), "timeout"
        except Exception as exc:
            return "", self._turn_usage.get(sid), _san.sanitize_error_text(str(exc) or type(exc).__name__, 120)
        finally:
            if not abort_task.done():
                abort_task.cancel()
            if not rpc_task.done():
                rpc_task.cancel()
            self._turn_buffers.pop(sid, None)
            self._turn_usage.pop(sid, None)
            self._turn_allow_web.pop(sid, None)
            self._turn_approved_tools.pop(sid, None)
            self._turn_aborted.pop(sid, None)
            self._turn_abort_events.pop(sid, None)
            self._turn_chunk_cb.pop(sid, None)

    async def stop(self) -> None:
        self._closed = True
        proc = self.proc
        self.proc = None
        if proc is not None:
            try:
                if proc.stdin and not proc.stdin.is_closing():
                    proc.stdin.close()
            except Exception:
                pass
            if proc.returncode is None:
                _proc.kill_process_tree(proc, graceful_timeout=1.0, kill_timeout=2.0)
                try:
                    await asyncio.wait_for(proc.wait(), timeout=5.0)
                except Exception:
                    pass
        for task in (self._reader_task, self._stderr_task):
            if task and not task.done():
                task.cancel()
        if self._reader_task or self._stderr_task:
            await asyncio.gather(
                *(t for t in (self._reader_task, self._stderr_task) if t is not None),
                return_exceptions=True,
            )
        self._reader_task = None
        self._stderr_task = None
