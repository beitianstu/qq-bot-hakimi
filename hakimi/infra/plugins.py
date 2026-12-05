"""Layer 0 typed built-in feature flags (immutable snapshot) & third-party plugin AST pre-check.

Python 3.9+ stdlib only.
"""
from __future__ import annotations

import ast
import os
import types
from typing import Any, List, Mapping, Optional, Tuple

import bot_plugins as _bplug

_FORBIDDEN_IMPORTS = frozenset({
    "ctypes", "cffi", "subprocess", "multiprocessing", "socket", "http",
    "urllib", "ftplib", "smtplib", "telnetlib", "shutil", "signal", "fcntl",
    "winreg", "msvcrt", "pty", "resource", "importlib", "runpy", "code", "pdb",
})
_FORBIDDEN_CALLS = frozenset({"eval", "exec", "compile", "__import__", "open", "breakpoint"})
_FORBIDDEN_OS_ATTRS = frozenset({
    "system", "popen", "spawnl", "spawnv", "execv", "execl", "fork", "kill",
    "killpg", "remove", "unlink", "rmdir", "rename", "replace", "environ",
})


def ast_audit_plugin_source(source: str) -> Tuple[bool, List[str]]:
    """Static AST pre-check for third-party custom plugins. Returns ``(ok, violations)``."""
    violations: List[str] = []
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return False, [f"syntax_error:line_{exc.lineno}"]

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = str(alias.name or "").split(".", 1)[0]
                if root in _FORBIDDEN_IMPORTS:
                    violations.append(f"forbidden_import:{root}")
        elif isinstance(node, ast.ImportFrom):
            root = str(node.module or "").split(".", 1)[0]
            if root in _FORBIDDEN_IMPORTS:
                violations.append(f"forbidden_import:{root}")
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in _FORBIDDEN_CALLS:
                violations.append(f"forbidden_call:{fn.id}")
            elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                if fn.value.id == "os" and fn.attr in _FORBIDDEN_OS_ATTRS:
                    violations.append(f"forbidden_os_attr:{fn.attr}")
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id == "os" and node.attr == "environ":
                violations.append("forbidden_os_environ")
    return (len(violations) == 0), sorted(set(violations))


def builtin_flags_snapshot(*, force: bool = False) -> Mapping[str, bool]:
    """Return an immutable ``MappingProxyType`` of built-in plugin feature flags."""
    if force:
        _bplug.invalidate_cache()
    cfg = _bplug.load_config()
    flags = {p.id: bool(_bplug.is_enabled(p.id, config=cfg)) for p in _bplug.list_plugins()}
    return types.MappingProxyType(flags)


def enabled_third_party_plugin_paths() -> List[str]:
    """Return filesystem paths of enabled non-builtin (third-party) plugins."""
    cfg = _bplug.load_config()
    out: List[str] = []
    for p in _bplug.list_plugins():
        if getattr(p, "builtin", True):
            continue
        if not _bplug.is_enabled(p.id, config=cfg):
            continue
        fp = getattr(p, "source_file", "") or getattr(p, "source_path", "") or getattr(p, "file_path", "")
        if fp and os.path.isfile(fp):
            out.append(os.path.abspath(fp))
    return out


def enabled_third_party_settings() -> dict:
    """Return ``{plugin_id: settings_dict}`` for enabled non-builtin plugins."""
    cfg = _bplug.load_config()
    out: dict = {}
    for p in _bplug.list_plugins():
        if getattr(p, "builtin", True):
            continue
        if not _bplug.is_enabled(p.id, config=cfg):
            continue
        out[str(p.id)] = _bplug.get_settings(p.id, config=cfg)
    return out


def is_enabled(plugin_id: str, *, config: Optional[dict] = None) -> bool:
    return bool(_bplug.is_enabled(plugin_id, config=config))


def get_setting(plugin_id: str, key: str, default: Any = None) -> Any:
    return _bplug.get_setting(plugin_id, key, default)


def invalidate_cache() -> None:
    _bplug.invalidate_cache()
