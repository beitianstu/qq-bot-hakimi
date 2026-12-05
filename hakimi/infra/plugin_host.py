"""Layer 0 on-demand secret-free subprocess host for third-party plugins.

Zero idle overhead: spawns 0 processes when no third-party plugins are enabled.
When >=1 third-party plugin is enabled, maintains 1 persistent scrubbed-env subprocess
preserving in-process plugin state, enforcing a 2.0s hard timeout per hook and
3-strike circuit-breaker restart.

Python 3.9+ stdlib only.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

from . import env as _env
from . import plugins as _plugins
from . import proc as _proc

_DEFAULT_HOOK_TIMEOUT = 2.0
_MAX_FAILURES_BEFORE_RESTART = 3


def _extract_bot_plugins(mod: Any, bot_plugin_cls: Any) -> List[Any]:
    """Extract ``BotPlugin`` subclass instances from a loaded module."""
    if bot_plugin_cls is None:
        return []
    found: List[Any] = []
    factory = getattr(mod, "create_plugin", None)
    if callable(factory):
        obj = factory()
        if isinstance(obj, bot_plugin_cls):
            return [obj]
        if isinstance(obj, (list, tuple)):
            return [x for x in obj if isinstance(x, bot_plugin_cls)]
    explicit = getattr(mod, "PLUGIN", None)
    if isinstance(explicit, bot_plugin_cls):
        return [explicit]
    for attr in vars(mod).values():
        if isinstance(attr, type) and issubclass(attr, bot_plugin_cls) and attr is not bot_plugin_cls:
            try:
                found.append(attr())
            except Exception:
                continue
    return found


def _run_host_worker_loop(plugin_paths: List[str]) -> None:
    """Subprocess entry point: loads AST-audited plugins and serves NDJSON hook requests."""
    try:
        from bot_plugins import BotPlugin as _BotPlugin
    except Exception:
        _BotPlugin = None

    loaded: List[Tuple[Any, List[Any]]] = []
    for idx, fp in enumerate(plugin_paths):
        try:
            with open(fp, "r", encoding="utf-8") as f:
                src = f.read()
            ok, _viols = _plugins.ast_audit_plugin_source(src)
            if not ok:
                continue
            spec = importlib.util.spec_from_file_location(f"hakimi_3p_plugin_{idx}", fp)
            if spec is None or spec.loader is None:
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            loaded.append((mod, _extract_bot_plugins(mod, _BotPlugin)))
        except Exception:
            continue

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        req_id = None
        try:
            req = json.loads(line)
            req_id = req.get("id")
            hook = str(req.get("hook") or "")
            payload = req.get("payload")
            ctx = req.get("ctx") or {}
            settings_map = req.get("settings_map") or {}
            drop = False
            cur = list(payload) if (hook == "on_prompt_sections" and isinstance(payload, list)) else payload
            for mod, instances in loaded:
                # 1. Canonical BotPlugin subclass instance hooks (with settings)
                for inst in instances:
                    base_fn = getattr(_BotPlugin, hook, None) if _BotPlugin is not None else None
                    inst_cls_fn = getattr(type(inst), hook, None)
                    if not callable(inst_cls_fn) or (base_fn is not None and inst_cls_fn is base_fn):
                        continue
                    pid = str(getattr(inst, "id", "") or "")
                    settings = settings_map.get(pid) if isinstance(settings_map, dict) else None
                    if not isinstance(settings, dict):
                        settings = inst.default_settings() if hasattr(inst, "default_settings") else {}
                    method = getattr(inst, hook)
                    if hook == "on_prompt_sections":
                        sections = method(ctx, settings)
                        if not isinstance(cur, list):
                            cur = []
                        if isinstance(sections, str) and sections.strip():
                            cur.append(sections.strip())
                        elif isinstance(sections, (list, tuple)):
                            for s in sections:
                                if isinstance(s, str) and s.strip():
                                    cur.append(s.strip())
                    elif hook == "on_response_postprocess":
                        res = method(cur, ctx, settings)
                        if isinstance(res, tuple) and len(res) == 2:
                            if isinstance(res[0], str):
                                cur = res[0]
                            if res[1]:
                                drop = True
                                break
                        elif isinstance(res, str):
                            cur = res
                    elif hook in ("on_ws_inbound", "on_ws_outbound"):
                        res = method(cur, ctx, settings)
                        if isinstance(res, dict):
                            if res.get("drop"):
                                drop = True
                                break
                            key = "event" if hook == "on_ws_inbound" else "payload"
                            if isinstance(res.get(key), dict):
                                cur = res[key]
                if drop:
                    break
                # 2. Module-level hook function fallback: fn(payload, ctx)
                fn = getattr(mod, hook, None)
                if not callable(fn):
                    continue
                res = fn(cur, ctx)
                if isinstance(res, tuple) and len(res) == 2:
                    cur, should_drop = res
                    if should_drop:
                        drop = True
                        break
                elif hook == "on_prompt_sections" and isinstance(res, (list, tuple)):
                    if not isinstance(cur, list):
                        cur = []
                    for s in res:
                        if isinstance(s, str) and s.strip():
                            cur.append(s.strip())
                elif hook == "on_response_postprocess" and isinstance(res, str):
                    cur = res
                elif isinstance(res, dict):
                    if res.get("drop"):
                        drop = True
                        break
                    if hook == "on_ws_inbound" and isinstance(res.get("event"), dict):
                        cur = res["event"]
                    elif hook == "on_ws_outbound" and isinstance(res.get("payload"), dict):
                        cur = res["payload"]
                    else:
                        cur = res
            resp = {"id": req_id, "ok": True, "payload": cur, "drop": drop}
        except Exception as exc:
            resp = {"id": req_id, "ok": False, "error": type(exc).__name__}
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()


class PluginHostClient:
    """Async client managing a single lazy-started scrubbed-env third-party plugin host."""

    def __init__(
        self,
        *,
        plugin_paths: Optional[List[str]] = None,
        hook_timeout: float = _DEFAULT_HOOK_TIMEOUT,
        project_dir: str = _env.PROJECT_DIR,
    ) -> None:
        self._explicit_paths = list(plugin_paths) if plugin_paths is not None else None
        self._hook_timeout = max(0.2, float(hook_timeout))
        self._project_dir = project_dir
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._loaded_paths: List[str] = []
        self._lock: Optional[asyncio.Lock] = None
        self._req_id = 0
        self._consecutive_failures = 0

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    def active_paths(self) -> List[str]:
        if self._explicit_paths is not None:
            return list(self._explicit_paths)
        return _plugins.enabled_third_party_plugin_paths()

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    async def _ensure_started(self, paths: List[str]) -> bool:
        if self.is_running and self._loaded_paths == paths:
            return True
        if self.is_running:
            await self._stop_locked()
        py_bin = _env.resolve_python_bin(self._project_dir)
        sub_env = _env.build_scrubbed_env(keep_home=False, extra={"PYTHONPATH": self._project_dir})
        cmd = [py_bin, "-m", "hakimi.infra.plugin_host", *paths]
        kwargs: Dict[str, Any] = {
            "cwd": self._project_dir,
            "env": sub_env,
            "stdin": asyncio.subprocess.PIPE,
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.DEVNULL,
            "limit": 4 * 1024 * 1024,
        }
        kwargs.update(_proc.isolated_popen_kwargs())
        self._proc = await asyncio.create_subprocess_exec(*cmd, **kwargs)
        self._loaded_paths = list(paths)
        self._consecutive_failures = 0
        return True

    async def run_hook(
        self,
        hook: str,
        payload: Any,
        ctx: Dict[str, Any],
        *,
        settings_map: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Any, bool]:
        """Run ``hook`` across enabled third-party plugins. Returns ``(payload, should_drop)``."""
        paths = self.active_paths()
        if not paths:
            if self.is_running:
                async with self._get_lock():
                    await self._stop_locked()
            return payload, False
        eff_settings = (
            settings_map
            if isinstance(settings_map, dict)
            else (_plugins.enabled_third_party_settings() if self._explicit_paths is None else {})
        )
        async with self._get_lock():
            try:
                await self._ensure_started(paths)
                assert self._proc and self._proc.stdin and self._proc.stdout
                self._req_id += 1
                rid = self._req_id
                req_bytes = (
                    json.dumps(
                        {
                            "id": rid,
                            "hook": hook,
                            "payload": payload,
                            "ctx": ctx,
                            "settings_map": eff_settings,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                ).encode("utf-8")
                self._proc.stdin.write(req_bytes)
                await asyncio.wait_for(self._proc.stdin.drain(), timeout=self._hook_timeout)
                raw_line = await asyncio.wait_for(self._proc.stdout.readline(), timeout=self._hook_timeout)
                if not raw_line:
                    raise EOFError("plugin_host_eof")
                resp = json.loads(raw_line.decode("utf-8", errors="replace"))
                if resp.get("id") != rid or not resp.get("ok"):
                    raise RuntimeError(str(resp.get("error") or "plugin_host_error"))
                self._consecutive_failures = 0
                return resp.get("payload", payload), bool(resp.get("drop"))
            except Exception:
                self._consecutive_failures += 1
                if self._consecutive_failures >= _MAX_FAILURES_BEFORE_RESTART or not self.is_running:
                    await self._stop_locked()
                return payload, False

    async def _stop_locked(self) -> None:
        proc = self._proc
        self._proc = None
        self._loaded_paths = []
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        if proc.returncode is None:
            _proc.kill_process_tree(proc, graceful_timeout=0.3, kill_timeout=1.0)
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:
                pass

    async def stop(self) -> None:
        async with self._get_lock():
            await self._stop_locked()


if __name__ == "__main__":
    _run_host_worker_loop(sys.argv[1:])
