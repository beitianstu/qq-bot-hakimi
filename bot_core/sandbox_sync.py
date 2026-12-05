"""Single-source locked compiler for ``chat-sandbox/GEMINI.md`` and ``hajimi-chat.md``.

Replaces four divergent implementations previously scattered across
``agy-acp-wrapper.py``, ``bot_runner.py``, ``webui/stores.py``, and
``setup_wizard.py``.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional

import bot_env
import file_lock

_VALID_PROMPT_MODES = frozenset({"lean", "full", "v2", "v4"})


def resolve_prompt_mode(
    project_dir: str,
    *,
    explicit_mode: Optional[str] = None,
    prefer_disk_env: bool = True,
) -> str:
    """Resolve active ``BOT_PROMPT_MODE`` consistently across CLI, wrapper, and WebUI."""
    if explicit_mode is not None:
        m = str(explicit_mode).strip().lower()
        if m in _VALID_PROMPT_MODES:
            return m

    disk_mode = ""
    if project_dir:
        bot_env_path = os.path.join(os.path.abspath(project_dir), "bot.env")
        if os.path.isfile(bot_env_path):
            try:
                disk_mode = str(bot_env.parse_file(bot_env_path).get("BOT_PROMPT_MODE") or "").strip().lower()
            except Exception:
                disk_mode = ""

    env_mode = str(os.environ.get("BOT_PROMPT_MODE") or "").strip().lower()
    if prefer_disk_env:
        cand = disk_mode or env_mode or "lean"
    else:
        cand = env_mode or disk_mode or "lean"
    return cand if cand in _VALID_PROMPT_MODES else "lean"


def _load_plugin_config_for_project(project_dir: str, plugin_config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    import bot_plugins

    if isinstance(plugin_config, dict):
        return plugin_config

    proj_root = os.path.abspath(project_dir)
    script_root = os.path.abspath(bot_env.PROJECT_DIR)
    if (
        not os.environ.get("BOT_PLUGINS_FILE", "").strip()
        and os.path.normcase(proj_root) != os.path.normcase(script_root)
    ):
        other_cfg_path = os.path.join(proj_root, "data", "bot_plugins.json")
        if os.path.isfile(other_cfg_path):
            try:
                with open(other_cfg_path, "r", encoding="utf-8-sig") as cf:
                    return bot_plugins.normalize_config(json.load(cf))
            except Exception:
                return bot_plugins.default_config()
        return bot_plugins.default_config()
    return bot_plugins.load_config(force=True)


def _write_if_changed(dst_path: str, want_bytes: bytes) -> bool:
    """Atomically write ``want_bytes`` to ``dst_path`` only when content changed."""
    try:
        with open(dst_path, "rb") as f:
            if f.read() == want_bytes:
                return False
    except OSError:
        pass
    bot_env.atomic_write_bytes(dst_path, want_bytes)
    return True


def sync_chat_sandbox(
    project_dir: str,
    *,
    workspace_gemini_path: Optional[str] = None,
    sandbox_dir: Optional[str] = None,
    prompt_mode: Optional[str] = None,
    plugin_config: Optional[Dict[str, Any]] = None,
    prefer_disk_env: bool = True,
    lock_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Compile and atomically sync ``chat-sandbox/GEMINI.md`` and ``hajimi-chat.md``.

    Acquires the shared cross-process persona lock so ``webui``, ``bot_runner``,
    ``setup_wizard``, and ``agy-acp-wrapper`` never race writing sandbox files.
    """
    import bot_plugins

    proj_root = os.path.abspath(project_dir)
    src = os.path.abspath(workspace_gemini_path) if workspace_gemini_path else os.path.join(proj_root, "workspace", "GEMINI.md")
    sdir = os.path.abspath(sandbox_dir) if sandbox_dir else os.path.join(proj_root, "chat-sandbox")
    lpath = lock_path or os.path.join(proj_root, "data", ".webui_persona.lock")

    os.makedirs(sdir, exist_ok=True)
    if not os.path.isfile(src):
        return {
            "ok": False,
            "missing_source": True,
            "changed": False,
            "gemini_changed": False,
            "lean_agent_changed": False,
            "prompt_mode": resolve_prompt_mode(proj_root, explicit_mode=prompt_mode, prefer_disk_env=prefer_disk_env),
            "workspace_text": "",
            "compiled_text": "",
        }

    with file_lock.file_lock(lpath, exclusive=True, timeout=15.0):
        with open(src, "r", encoding="utf-8-sig") as f:
            src_text = f.read()

        eff_mode = resolve_prompt_mode(
            proj_root,
            explicit_mode=prompt_mode,
            prefer_disk_env=prefer_disk_env,
        )
        cfg = _load_plugin_config_for_project(proj_root, plugin_config=plugin_config)

        try:
            compiled_text = bot_plugins.render_sandbox_gemini_md(
                src_text,
                config=cfg,
                prompt_mode=eff_mode,
            )
        except Exception:
            compiled_text = src_text

        web_search_enabled = bool(bot_plugins.is_enabled("web_search", config=cfg))
        try:
            lean_agent_text = bot_plugins.render_lean_chat_agent_md(
                compiled_text,
                allow_web_search=web_search_enabled,
            )
        except TypeError:
            lean_agent_text = bot_plugins.render_lean_chat_agent_md(compiled_text)

        os.makedirs(sdir, exist_ok=True)
        dst_gemini = os.path.join(sdir, "GEMINI.md")
        dst_agent = os.path.join(sdir, ".agents", "agents", "hajimi-chat.md")

        gem_changed = _write_if_changed(dst_gemini, compiled_text.encode("utf-8"))
        agent_changed = _write_if_changed(dst_agent, lean_agent_text.encode("utf-8"))

        return {
            "ok": True,
            "missing_source": False,
            "changed": bool(gem_changed or agent_changed),
            "gemini_changed": gem_changed,
            "lean_agent_changed": agent_changed,
            "prompt_mode": eff_mode,
            "workspace_text": src_text,
            "compiled_text": compiled_text,
            "dst_gemini": dst_gemini,
            "dst_agent": dst_agent,
        }
