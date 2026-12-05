"""Layer 2 ACP session pools: multi-session chat pool, isolated admin DM pool & warm worker pool.

Locked by empirical antigravity-1.5.14 P1-P9 probes:
- ``ACPSessionPool``:
  - ``chat_pool``: shares up to ``K=5`` group sessions per ``hajimi-chat`` process (~75% RAM savings)
  - ``admin_dm_pool``: physically separate ``agy acp`` process (``cwd=workspace``, ``privileged=True``)
- ``WarmWorkerACPPool``:
  - 1-2 warm ``hajimi-worker-notools`` processes eliminating 219MB cold-start tax
  - Exposes ``run_oneshot_sync`` compatible with ``consolidate.set_acp_oneshot_runner()``
  - Waits for ``session/close`` OK -> cleans 4 disk artifacts -> rotates every 50 jobs or RSS > 450MB
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import os
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from hakimi.infra import env as _env
from hakimi.infra import proc as _proc
from hakimi.infra import sanitize as _san
from hakimi.store import sessions as _sessions
from . import client as _client
from . import sandbox as _sandbox


class _PooledSlot:
    def __init__(self, cli: _client.ACPClient, *, privileged: bool) -> None:
        self.cli = cli
        self.privileged = privileged
        self.chat_sids: Dict[str, str] = {}  # chat_key -> agy_sid
        self.chat_last_used: Dict[str, float] = {}
        self.chat_configured: Dict[str, Tuple[str, str]] = {}  # chat_key -> (model, thought_level)
        self.tainted: bool = False


class ACPSessionPool:
    """Manages group chat multi-session processes and isolated privileged admin DM process."""

    def __init__(
        self,
        *,
        chat_cwd: str,
        admin_cwd: str,
        agy_bin: str = "",
        chat_agent: str = "hajimi-chat",
        gemini_dir: str = "",
        max_sessions_per_proc: int = 5,
        idle_evict_secs: float = 1800.0,
        runtime_db_path: Optional[str] = None,
        on_admin_permission: Optional[_client.PermissionCallback] = None,
    ) -> None:
        self.chat_cwd = os.path.abspath(os.path.expanduser(chat_cwd))
        self.admin_cwd = os.path.abspath(os.path.expanduser(admin_cwd))
        self.agy_bin = str(agy_bin or "").strip() or _env.resolve_agy_bin()
        self.chat_agent = str(chat_agent or "").strip()
        self.gemini_dir = str(gemini_dir or "").strip() or _env.resolve_bot_agy_home()
        self.max_sessions_per_proc = max(1, int(max_sessions_per_proc))
        self.idle_evict_secs = max(60.0, float(idle_evict_secs))
        self.runtime_db_path = runtime_db_path
        self.on_admin_permission = on_admin_permission

        self._lock: Optional[asyncio.Lock] = None
        self._chat_slots: List[_PooledSlot] = []
        self._admin_slot: Optional[_PooledSlot] = None
        self._chat_to_slot: Dict[str, _PooledSlot] = {}

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def _spawn_slot(self, *, privileged: bool) -> _PooledSlot:
        cli = _client.ACPClient(
            cwd=self.admin_cwd if privileged else self.chat_cwd,
            agy_bin=self.agy_bin,
            agent="" if privileged else self.chat_agent,
            gemini_dir=self.gemini_dir,
            privileged=privileged,
            on_permission=self.on_admin_permission if privileged else None,
        )
        await cli.start()
        return _PooledSlot(cli, privileged=privileged)

    async def acquire_session(
        self,
        chat_key: str,
        *,
        privileged: bool = False,
        model: str = "",
        thought_level: str = "",
        force_new: bool = False,
    ) -> Tuple[_client.ACPClient, str, bool]:
        """Acquire or create/resume the ACP session for ``chat_key``.

        Returns ``(acp_client, agy_sid, is_new_session)``.
        """
        async with self._get_lock():
            slot = self._chat_to_slot.get(chat_key)
            if slot is not None and (not slot.cli.is_alive or slot.tainted or slot.privileged != privileged):
                self._chat_to_slot.pop(chat_key, None)
                slot.chat_sids.pop(chat_key, None)
                slot = None

            if slot is None:
                if privileged:
                    if self._admin_slot is None or not self._admin_slot.cli.is_alive or self._admin_slot.tainted:
                        if self._admin_slot is not None:
                            await self._admin_slot.cli.stop()
                        self._admin_slot = await self._spawn_slot(privileged=True)
                    slot = self._admin_slot
                else:
                    # Pick an alive, untainted chat slot under max_sessions_per_proc capacity
                    alive_slots = [s for s in self._chat_slots if s.cli.is_alive and not s.tainted]
                    self._chat_slots = alive_slots
                    for cand in alive_slots:
                        if len(cand.chat_sids) < self.max_sessions_per_proc:
                            slot = cand
                            break
                    if slot is None:
                        slot = await self._spawn_slot(privileged=False)
                        self._chat_slots.append(slot)
                self._chat_to_slot[chat_key] = slot

            is_new = False
            sid = "" if force_new else slot.chat_sids.get(chat_key, "")
            if force_new and slot.chat_sids.get(chat_key):
                old_sid = slot.chat_sids.pop(chat_key, "")
                if old_sid:
                    closed_ok = await slot.cli.close_session(old_sid)
                    if closed_ok and self.gemini_dir:
                        _sandbox.cleanup_session_artifacts(self.gemini_dir, old_sid, slot.cli.owned_sids)

            if not sid:
                # Try resuming persisted active_agy_sid from runtime.db:sessions
                if not force_new:
                    persisted = await asyncio.to_thread(_sessions.get_session, chat_key, db_path=self.runtime_db_path)
                    prev_sid = str((persisted or {}).get("active_agy_sid") or "").strip()
                    if prev_sid and await slot.cli.load_session(prev_sid):
                        sid = prev_sid
                if not sid:
                    sid = await slot.cli.new_session()
                    is_new = True
                slot.chat_sids[chat_key] = sid
                slot.chat_configured.pop(chat_key, None)
                # Never clear pending_summary before prompt() succeeds (caller clears on success)
                await asyncio.to_thread(
                    _sessions.upsert_session,
                    chat_key,
                    active_agy_sid=sid,
                    agent_name="default" if privileged else (self.chat_agent or "default"),
                    model=model or None,
                    thought_level=thought_level or None,
                    bump_generation=force_new,
                    clear_pending_summary=False,
                    clear_taint=force_new,
                    turns_since_rollover=0 if force_new else None,
                    rollover_due=False if force_new else None,
                    db_path=self.runtime_db_path,
                )

            desired_cfg = (str(model or "").strip(), str(thought_level or "").strip())
            if (desired_cfg[0] or desired_cfg[1]) and slot.chat_configured.get(chat_key) != desired_cfg:
                await slot.cli.configure_session(sid, model=desired_cfg[0], thought_level=desired_cfg[1])
                slot.chat_configured[chat_key] = desired_cfg

            slot.chat_last_used[chat_key] = time.monotonic()
            return slot.cli, sid, is_new

    async def mark_tainted_and_recycle(self, chat_key: str) -> None:
        """Tear down a tainted/compromised sandbox child cleanly (fail-closed)."""
        async with self._get_lock():
            slot = self._chat_to_slot.pop(chat_key, None)
            if slot is None:
                return
            slot.tainted = True
            for ck in list(slot.chat_sids.keys()):
                self._chat_to_slot.pop(ck, None)
            if slot in self._chat_slots:
                self._chat_slots.remove(slot)
            if slot is self._admin_slot:
                self._admin_slot = None
            await slot.cli.stop()

    async def reset_session(self, chat_key: str) -> None:
        """Close active session for ``chat_key`` (/new or /reset) and clean disk artifacts."""
        async with self._get_lock():
            slot = self._chat_to_slot.pop(chat_key, None)
            if slot is not None:
                old_sid = slot.chat_sids.pop(chat_key, "")
                slot.chat_last_used.pop(chat_key, None)
                slot.chat_configured.pop(chat_key, None)
                if old_sid and slot.cli.is_alive:
                    closed_ok = await slot.cli.close_session(old_sid)
                    if closed_ok and self.gemini_dir:
                        _sandbox.cleanup_session_artifacts(self.gemini_dir, old_sid, slot.cli.owned_sids)
        await asyncio.to_thread(
            _sessions.upsert_session,
            chat_key,
            active_agy_sid="",
            turns_since_rollover=0,
            rollover_due=False,
            bump_generation=True,
            clear_pending_summary=True,
            clear_taint=True,
            db_path=self.runtime_db_path,
        )

    async def evict_idle(self) -> int:
        """Close sessions idle beyond ``idle_evict_secs`` and stop empty processes."""
        now = time.monotonic()
        evicted = 0
        async with self._get_lock():
            all_slots = list(self._chat_slots) + ([self._admin_slot] if self._admin_slot else [])
            for slot in all_slots:
                for ck, ts in list(slot.chat_last_used.items()):
                    if (now - ts) >= self.idle_evict_secs:
                        old_sid = slot.chat_sids.pop(ck, "")
                        slot.chat_last_used.pop(ck, None)
                        slot.chat_configured.pop(ck, None)
                        self._chat_to_slot.pop(ck, None)
                        if old_sid and slot.cli.is_alive:
                            await slot.cli.close_session(old_sid)
                        evicted += 1
                if not slot.chat_sids and not slot.privileged and slot in self._chat_slots:
                    self._chat_slots.remove(slot)
                    await slot.cli.stop()
        return evicted

    def active_stats(self) -> Dict[str, Any]:
        chat_procs = [
            {"pid": s.cli.pid, "sessions": list(s.chat_sids.keys()), "alive": s.cli.is_alive}
            for s in self._chat_slots
        ]
        admin_proc = (
            {"pid": self._admin_slot.cli.pid, "sessions": list(self._admin_slot.chat_sids.keys()), "alive": self._admin_slot.cli.is_alive}
            if self._admin_slot is not None
            else None
        )
        return {"chat_procs": chat_procs, "admin_proc": admin_proc, "active_chats": len(self._chat_to_slot)}

    async def stop_all(self) -> None:
        async with self._get_lock():
            slots = list(self._chat_slots)
            if self._admin_slot is not None:
                slots.append(self._admin_slot)
            self._chat_slots.clear()
            self._admin_slot = None
            self._chat_to_slot.clear()
        for slot in slots:
            await slot.cli.stop()


class WarmWorkerACPPool:
    """Warm 1-2 process ``hajimi-worker-notools`` ACP pool for singleton ``hakimi-worker``.

    Eliminates 219MB cold-start overhead while guaranteeing:
    - Strict neutral tool-free agent ``hajimi-worker-notools``
    - ``session/close`` OK + 4-artifact disk cleanup after every task
    - Graceful process rotation every ``max_jobs_per_proc`` (50) or ``rss > max_rss_mb`` (450MB)
    - Thread-safe synchronous ``run_oneshot_sync()`` ready for ``consolidate.set_acp_oneshot_runner()``
    """

    def __init__(
        self,
        *,
        worker_cwd: str,
        agy_bin: str = "",
        gemini_dir: str = "",
        pool_size: int = 1,
        max_jobs_per_proc: int = 50,
        max_rss_mb: float = 450.0,
    ) -> None:
        self.worker_cwd = os.path.abspath(os.path.expanduser(worker_cwd))
        self.agy_bin = str(agy_bin or "").strip() or _env.resolve_agy_bin()
        self.gemini_dir = str(gemini_dir or "").strip() or _env.resolve_bot_agy_home()
        self.pool_size = max(1, min(2, int(pool_size)))
        self.max_jobs_per_proc = max(5, int(max_jobs_per_proc))
        self.max_rss_mb = max(150.0, float(max_rss_mb))

        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._sem: Optional[asyncio.Semaphore] = None
        self._clients: List[_client.ACPClient] = []
        self._live_clients: Set[_client.ACPClient] = set()
        self._clients_lock: Optional[asyncio.Lock] = None
        self._bg_thread: Optional[threading.Thread] = None
        self._sync_ready = threading.Event()
        self._stop_event: Optional[threading.Event] = None

    def set_stop_event(self, ev: Optional[threading.Event]) -> None:
        self._stop_event = ev

    async def _ensure_init_async(self) -> None:
        if self._sem is None:
            self._sem = asyncio.Semaphore(self.pool_size)
        if self._clients_lock is None:
            self._clients_lock = asyncio.Lock()
        _sandbox.ensure_worker_agent_file(self.worker_cwd)

    async def _stop_client(self, cli: _client.ACPClient) -> None:
        try:
            await cli.stop()
        finally:
            self._live_clients.discard(cli)

    async def _acquire_client(self) -> _client.ACPClient:
        await self._ensure_init_async()
        assert self._clients_lock is not None
        async with self._clients_lock:
            while self._clients:
                cli = self._clients.pop()
                if cli.is_alive and cli._completed_jobs < self.max_jobs_per_proc:
                    rss = _proc.get_process_rss_mb(cli.pid)
                    if rss <= 0.0 or rss < self.max_rss_mb:
                        return cli
                await self._stop_client(cli)
        cli = _client.ACPClient(
            cwd=self.worker_cwd,
            agy_bin=self.agy_bin,
            agent=_sandbox.WORKER_AGENT_NAME,
            gemini_dir=self.gemini_dir,
            privileged=False,
        )
        self._live_clients.add(cli)
        try:
            await cli.start()
        except BaseException:
            await self._stop_client(cli)
            raise
        return cli

    async def _release_client(self, cli: _client.ACPClient, *, healthy: bool) -> None:
        assert self._clients_lock is not None
        if not healthy or not cli.is_alive or cli._completed_jobs >= self.max_jobs_per_proc:
            await self._stop_client(cli)
            return
        rss = _proc.get_process_rss_mb(cli.pid)
        if rss > 0.0 and rss >= self.max_rss_mb:
            await self._stop_client(cli)
            return
        async with self._clients_lock:
            if len(self._clients) < self.pool_size:
                self._clients.append(cli)
                return
        await self._stop_client(cli)

    async def run_oneshot_async(
        self,
        prompt_blocks: Any,
        *,
        cwd: str = "",
        agy_bin: str = "",
        agent: str = "",
        model: Optional[str] = None,
        thought_level: Optional[str] = None,
        timeout: float = 90.0,
    ) -> Tuple[str, Optional[Dict[str, int]], str]:
        _ = (cwd, agy_bin, agent)  # Unified under neutral hajimi-worker-notools warm pool
        blocks = [{"type": "text", "text": prompt_blocks}] if isinstance(prompt_blocks, str) else list(prompt_blocks or [])
        if not blocks:
            return "", None, "empty_prompt"
        await self._ensure_init_async()
        assert self._sem is not None
        async with self._sem:
            cli: Optional[_client.ACPClient] = None
            sid = ""
            healthy = False
            try:
                cli = await self._acquire_client()
                sid = await cli.new_session(timeout=min(30.0, float(timeout)))
                await cli.configure_session(
                    sid,
                    model=str(model or "").strip(),
                    thought_level=str(thought_level or "").strip(),
                    timeout=min(15.0, float(timeout)),
                )
                text, usage, err = await cli.prompt(
                    sid, blocks, timeout=float(timeout), allow_web_search=False
                )
                healthy = (err == "") or (err not in ("timeout", "tool_call_aborted", "permission_request_rejected") and cli.is_alive)
                return text, usage, err
            except Exception as exc:
                return "", None, _san.sanitize_error_text(str(exc) or type(exc).__name__, 120)
            finally:
                if cli is not None:
                    async def _cleanup() -> None:
                        closed_ok = False
                        if sid and cli.is_alive:
                            try:
                                closed_ok = await cli.close_session(sid)
                            except Exception:
                                closed_ok = False
                        await self._release_client(cli, healthy=healthy and closed_ok)
                        if sid and self.gemini_dir and (closed_ok or not cli.is_alive):
                            _sandbox.cleanup_session_artifacts(self.gemini_dir, sid, cli.owned_sids)

                    try:
                        await asyncio.shield(_cleanup())
                    except Exception:
                        try:
                            await self._stop_client(cli)
                        except Exception:
                            pass

    def start_sync_bridge(self) -> None:
        """Start a dedicated background event loop thread so sync code can invoke ``run_oneshot_sync``."""
        if self._bg_thread is not None and self._bg_thread.is_alive():
            return

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            self._sync_ready.set()
            loop.run_forever()
            pending = asyncio.all_tasks(loop)
            for t in pending:
                t.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()

        self._bg_thread = threading.Thread(target=_runner, name="hakimi-warm-acp", daemon=True)
        self._bg_thread.start()
        self._sync_ready.wait(timeout=5.0)

    def run_oneshot_sync(
        self,
        prompt_blocks: Any,
        *,
        cwd: str = "",
        agy_bin: str = "",
        agent: str = "",
        model: Optional[str] = None,
        thought_level: Optional[str] = None,
        timeout: float = 90.0,
    ) -> Tuple[str, Optional[Dict[str, int]], str]:
        """Synchronous transport adapter compatible with ``consolidate.set_acp_oneshot_runner()``."""
        self.start_sync_bridge()
        assert self._loop is not None
        fut = asyncio.run_coroutine_threadsafe(
            self.run_oneshot_async(
                prompt_blocks,
                cwd=cwd,
                agy_bin=agy_bin,
                agent=agent,
                model=model,
                thought_level=thought_level,
                timeout=timeout,
            ),
            self._loop,
        )
        deadline = time.monotonic() + max(5.0, float(timeout) + 10.0)
        stop_ev = self._stop_event
        try:
            while True:
                if stop_ev is not None and stop_ev.is_set():
                    fut.cancel()
                    return "", None, "worker_stopping"
                rem = deadline - time.monotonic()
                if rem <= 0:
                    fut.cancel()
                    return "", None, "timeout"
                try:
                    return fut.result(timeout=min(0.4, rem))
                except (concurrent.futures.TimeoutError, TimeoutError):
                    continue
        except Exception as exc:
            fut.cancel()
            return "", None, _san.sanitize_error_text(str(exc) or type(exc).__name__, 120)

    async def stop_all(self) -> None:
        if self._clients_lock is not None:
            async with self._clients_lock:
                self._clients.clear()
        clis = list(self._live_clients)
        for cli in clis:
            try:
                await self._stop_client(cli)
            except Exception:
                pass

    def stop_sync_bridge(self) -> None:
        loop = self._loop
        if loop is not None and loop.is_running():
            try:
                fut = asyncio.run_coroutine_threadsafe(self.stop_all(), loop)
                fut.result(timeout=5.0)
            except Exception:
                pass
            loop.call_soon_threadsafe(loop.stop)
        if self._bg_thread is not None and self._bg_thread.is_alive():
            self._bg_thread.join(timeout=3.0)
        self._loop = None
        self._bg_thread = None
        self._sem = None
        self._clients_lock = None
        self._sync_ready.clear()
