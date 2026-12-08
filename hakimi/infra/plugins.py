"""Layer 0 typed built-in feature flags (immutable snapshot) & third-party plugin AST pre-check.

Reads ``data/bot_plugins.json`` directly (pure JSON + file lock) and inspects ``plugins/*.py``
purely via static AST with symlink & realpath containment — NEVER imports ``bot_plugins`` and
NEVER calls ``exec_module`` in the host daemon process.

Python 3.9+ stdlib only.
"""
from __future__ import annotations

import ast
import copy
import json
import os
import re
import threading
import time
import types
from typing import Any, Dict, List, Mapping, Optional, Tuple

from . import env as _env
from . import locks as _locks

_PLUGIN_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,48}$")

# Canonical built-in plugin filenames shipped under <PROJECT_DIR>/plugins/
_BUILTIN_PLUGIN_FILES = frozenset({
    "emotion_engine.py",
    "social_ml_engine.py",
    "ambient_listen.py",
    "chat_history_lookup.py",
    "extended_group_context.py",
    "forward_msg_read.py",
    "group_join_welcome.py",
    "long_msg_forward.py",
    "memory_continuity.py",
    "memory_extraction.py",
    "memory_recall.py",
    "memory_sleep.py",
    "multimodal_vision.py",
    "persona_fewshot_examples.py",
    "poke_wakeup.py",
    "qq_actions.py",
    "repeat_chain.py",
    "soft_call_wakeup.py",
    "sticker_library.py",
    "style_hygiene.py",
    "web_search.py",
})

# Strict pure-data stdlib import allowlist for third-party custom plugins.
# NOTE:
# - "uuid" is excluded because stdlib uuid exposes uuid.os.
# - "types" is excluded to prevent FunctionType/CodeType construction.
# - "typing" and "dataclasses" are excluded because get_type_hints/ForwardRef/dataclass execute
#   real Python eval()/exec() inside stdlib with unrestricted builtins.
# - "bot_plugins" is ONLY allowed as `from bot_plugins import BotPlugin` backed by
#   a pure-Python shim in plugin_host.py with zero os/sys attributes.
# - All imported stdlib modules are additionally wrapped in sanitized proxies inside
#   plugin_host.py that strip all `_`-prefixed attributes, nested ModuleType refs, and
#   stdlib eval/exec/file-I/O helpers (namedtuple, singledispatch, Formatter, main, etc.).
_ALLOWED_PLUGIN_IMPORTS = frozenset({
    "__future__", "re", "json", "math", "datetime", "time",
    "collections", "itertools", "functools", "string", "unicodedata",
    "hashlib", "hmac", "base64", "decimal", "fractions", "statistics",
    "random", "bisect",
    "heapq", "textwrap", "difflib", "html",
})
_FORBIDDEN_CALLS = frozenset({
    "eval", "exec", "compile", "__import__", "__build_class__", "__loader__", "__spec__",
    "open", "breakpoint",
    "getattr", "setattr", "delattr", "globals", "locals", "vars", "input",
    "Formatter", "get_type_hints", "ForwardRef", "NamedTuple", "NamedTupleMeta",
    "namedtuple", "singledispatch", "singledispatchmethod",
    "update_wrapper", "wraps", "partialmethod", "recursive_repr", "total_ordering",
    "DynamicClassAttribute", "EnumMeta", "cached_property",
    "load_module", "exec_module", "create_module", "find_spec", "find_module",
    "exit", "quit",
})
_FORBIDDEN_ATTRS = frozenset({
    "__builtins__", "__globals__", "__subclasses__", "__import__", "__build_class__",
    "__loader__", "__spec__", "__code__", "__bases__", "__mro__", "mro",
    "__closure__", "__getattribute__", "__getattr__", "__setattr__", "__delattr__",
    "__reduce__", "__reduce_ex__", "__init_subclass__", "__class_getitem__",
    "__traceback__", "__dict__", "__class__", "__self__", "__func__", "__wrapped__",
    "tb_frame", "tb_next", "f_builtins", "f_globals", "f_locals", "f_back", "f_code",
    "gi_frame", "gi_code", "cr_frame", "cr_code", "ag_frame", "ag_code",
    "os", "sys", "subprocess", "builtins", "importlib",
    "_os", "_sys", "format", "format_map", "Formatter",
    "get_type_hints", "ForwardRef", "_eval_type", "NamedTuple", "NamedTupleMeta",
    "namedtuple", "singledispatch", "singledispatchmethod",
    "update_wrapper", "wraps", "partialmethod", "recursive_repr", "total_ordering",
    "DynamicClassAttribute", "EnumMeta", "cached_property",
    "load_module", "exec_module", "create_module", "find_spec", "find_module", "loader",
    "tzset", "SystemRandom", "setcontext", "getcontext", "localcontext",
})
_ALLOWED_DUNDER_METHODS = frozenset({
    "__init__", "__str__", "__repr__", "__len__", "__iter__", "__next__",
    "__contains__", "__eq__", "__ne__", "__lt__", "__le__", "__gt__", "__ge__",
    "__hash__", "__bool__", "__call__",
})
_FORBIDDEN_OS_ATTRS = frozenset({
    "system", "popen", "spawnl", "spawnv", "execv", "execl", "fork", "kill",
    "killpg", "remove", "unlink", "rmdir", "rename", "replace", "environ",
})

_cache_lock = threading.Lock()
_cached_path: str = ""
_cached_sig: Any = None
_cached_from_disk: bool = False
_cached_cfg: Optional[Dict[str, Any]] = None
_last_stat_check: float = 0.0
_STAT_CHECK_INTERVAL = 0.5


def _default_plugins_dir() -> str:
    return os.path.join(_env.PROJECT_DIR, "plugins")


def _default_plugins_file() -> str:
    return os.path.join(_env.PROJECT_DIR, "data", "bot_plugins.json")


def get_plugins_dir() -> str:
    return os.environ.get("BOT_PLUGINS_DIR", "").strip() or _default_plugins_dir()


def get_plugins_file() -> str:
    return os.environ.get("BOT_PLUGINS_FILE", "").strip() or _default_plugins_file()


def ast_audit_plugin_source(source: str) -> Tuple[bool, List[str]]:
    """Static AST pre-check for third-party custom plugins. Returns ``(ok, violations)``."""
    violations: List[str] = []
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return False, [f"syntax_error:line_{exc.lineno}"]

    _match_cls_type = getattr(ast, "MatchClass", None)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                full = str(alias.name or "")
                if "." in full:
                    violations.append(f"forbidden_submodule_import:{full}")
                elif full not in _ALLOWED_PLUGIN_IMPORTS:
                    violations.append(f"forbidden_import:{full}")
        elif isinstance(node, ast.ImportFrom):
            if int(getattr(node, "level", 0) or 0) > 0:
                violations.append("forbidden_relative_import")
            mod_full = str(node.module or "")
            if mod_full == "bot_plugins":
                for alias in node.names:
                    aname = str(alias.name or "")
                    if aname != "BotPlugin":
                        violations.append(f"forbidden_import:bot_plugins.{aname}")
            elif "." in mod_full:
                violations.append(f"forbidden_submodule_import:{mod_full}")
            elif mod_full not in _ALLOWED_PLUGIN_IMPORTS:
                violations.append(f"forbidden_import:{mod_full}")
            else:
                for alias in node.names:
                    aname = str(alias.name or "")
                    if (
                        aname == "*"
                        or aname.startswith("_")
                        or aname in _FORBIDDEN_ATTRS
                        or aname in _FORBIDDEN_CALLS
                    ):
                        violations.append(f"forbidden_import:{aname}")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fname = str(node.name or "")
            if fname.startswith("__") and fname not in _ALLOWED_DUNDER_METHODS:
                violations.append(f"forbidden_dunder_def:{fname}")
        elif isinstance(node, ast.ClassDef):
            for kw in getattr(node, "keywords", ()) or ():
                if kw.arg is None:
                    violations.append("forbidden_class_kwarg:**kwargs")
                elif kw.arg == "metaclass" or (isinstance(kw.arg, str) and kw.arg.startswith("_")):
                    violations.append(f"forbidden_class_kwarg:{kw.arg}")
        elif _match_cls_type is not None and isinstance(node, _match_cls_type):
            for kattr in getattr(node, "kwd_attrs", ()) or ():
                ks = str(kattr or "")
                if ks.startswith("_") or ks in _FORBIDDEN_ATTRS or ks in _FORBIDDEN_CALLS:
                    violations.append(f"forbidden_match_attr:{ks}")
        elif isinstance(node, ast.Name):
            if node.id.startswith("__"):
                violations.append(f"forbidden_dunder_name:{node.id}")
            elif node.id in _FORBIDDEN_CALLS:
                violations.append(f"forbidden_call:{node.id}")
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in _FORBIDDEN_CALLS:
                violations.append(f"forbidden_call:{fn.id}")
            elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                if fn.value.id == "os" and fn.attr in _FORBIDDEN_OS_ATTRS:
                    violations.append(f"forbidden_os_attr:{fn.attr}")
        elif isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "os" and node.attr == "environ":
                violations.append("forbidden_os_environ")
            elif node.attr.startswith("_"):
                violations.append(f"forbidden_attr:{node.attr}")
            elif node.attr in _FORBIDDEN_ATTRS:
                violations.append(f"forbidden_attr:{node.attr}")
    return (len(violations) == 0), sorted(set(violations))


def _coerce_bool(val: Any, default: bool) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        s = val.strip().lower()
        if s in ("1", "true", "yes", "on"):
            return True
        if s in ("0", "false", "no", "off"):
            return False
    return default


def _is_safe_plugin_file(fpath: str, dir_real_nc: str) -> Optional[str]:
    """Verify ``fpath`` is a regular non-symlink file directly contained inside ``dir_real_nc``."""
    if os.path.islink(fpath):
        return None
    if not os.path.isfile(fpath):
        return None
    try:
        fpath_real = os.path.realpath(fpath)
        fpath_real_nc = os.path.normcase(fpath_real)
        if os.path.commonpath([dir_real_nc, fpath_real_nc]) != dir_real_nc:
            return None
        if os.path.dirname(fpath_real_nc) != dir_real_nc:
            return None
    except (OSError, ValueError):
        return None
    return fpath_real


def _extract_static_plugin_meta(filepath: str, *, require_audit: bool = False) -> Optional[dict]:
    """Extract static plugin metadata purely via AST (NEVER executes plugin code in host!)."""
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            src = f.read()
    except OSError:
        return None
    if require_audit:
        ok, _ = ast_audit_plugin_source(src)
        if not ok:
            return None
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None

    stem = os.path.splitext(os.path.basename(filepath))[0]
    meta: Dict[str, Any] = {
        "id": stem,
        "name": stem,
        "default_enabled": True,
        "requires": (),
        "capabilities": (),
        "default_settings": {},
        "path": os.path.abspath(filepath),
    }

    found = False
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        found_id = ""
        cls_vals: dict = {}
        for stmt in node.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                k = stmt.targets[0].id
                if k in ("id", "name", "default_enabled", "requires", "capabilities", "settings_schema"):
                    try:
                        cls_vals[k] = ast.literal_eval(stmt.value)
                    except Exception:
                        pass
        if isinstance(cls_vals.get("id"), str) and cls_vals["id"].strip():
            found_id = cls_vals["id"].strip()
        if found_id or any(
            (isinstance(b, ast.Name) and b.id == "BotPlugin")
            or (isinstance(b, ast.Attribute) and b.attr == "BotPlugin")
            for b in node.bases
        ):
            found = True
            if found_id:
                meta["id"] = found_id
            if isinstance(cls_vals.get("name"), str) and cls_vals["name"].strip():
                meta["name"] = cls_vals["name"].strip()
            else:
                meta["name"] = meta["id"]
            if "default_enabled" in cls_vals:
                meta["default_enabled"] = _coerce_bool(cls_vals["default_enabled"], True)
            req = cls_vals.get("requires")
            if isinstance(req, (list, tuple)):
                meta["requires"] = tuple(str(x).strip() for x in req if str(x).strip())
            caps = cls_vals.get("capabilities")
            if isinstance(caps, (list, tuple)):
                meta["capabilities"] = tuple(str(x).strip() for x in caps if str(x).strip())
            schema = cls_vals.get("settings_schema")
            if isinstance(schema, (list, tuple)):
                dset: dict = {}
                for item in schema:
                    if isinstance(item, dict) and item.get("key"):
                        dset[str(item["key"])] = item.get("default")
                meta["default_settings"] = dset
            break

    if not found:
        # Also support module-level PLUGIN_META / MANIFEST dict declarations
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id in ("PLUGIN_META", "MANIFEST"):
                    try:
                        val = ast.literal_eval(node.value)
                    except Exception:
                        val = None
                    if isinstance(val, dict):
                        pid_val = str(val.get("id") or "").strip()
                        if pid_val:
                            meta["id"] = pid_val
                        if "default_enabled" in val:
                            meta["default_enabled"] = _coerce_bool(val["default_enabled"], True)
                        req = val.get("requires")
                        if isinstance(req, (list, tuple)):
                            meta["requires"] = tuple(str(x).strip() for x in req if str(x).strip())
                        schema = val.get("settings_schema")
                        if isinstance(schema, (list, tuple)):
                            dset = {}
                            for item in schema:
                                if isinstance(item, dict) and item.get("key"):
                                    dset[str(item["key"])] = item.get("default")
                            meta["default_settings"] = dset
                        break

    if not _PLUGIN_ID_RE.match(str(meta.get("id") or "")):
        return None
    return meta


def _scan_plugins_static() -> Tuple[dict, dict, bool]:
    """Return ``(builtins_by_id, third_party_by_id, same_as_default)`` via static AST scan only (ZERO exec_module)."""
    default_dir = _default_plugins_dir()
    custom_dir = get_plugins_dir()

    builtins_map: dict = {}
    if os.path.isdir(default_dir):
        def_real_nc = os.path.normcase(os.path.realpath(default_dir))
        for fn in sorted(os.listdir(default_dir)):
            if fn in _BUILTIN_PLUGIN_FILES and fn.endswith(".py"):
                fpath_real = _is_safe_plugin_file(os.path.join(default_dir, fn), def_real_nc)
                if not fpath_real:
                    continue
                m = _extract_static_plugin_meta(fpath_real, require_audit=False)
                if m:
                    builtins_map[m["id"]] = m

    same_as_default = False
    third_party_map: dict = {}
    if os.path.isdir(custom_dir):
        cust_real_nc = os.path.normcase(os.path.realpath(custom_dir))
        def_real_nc = os.path.normcase(os.path.realpath(default_dir))
        same_as_default = cust_real_nc == def_real_nc
        for fn in sorted(os.listdir(custom_dir)):
            if not fn.endswith(".py") or fn.startswith("_"):
                continue
            if same_as_default and fn in _BUILTIN_PLUGIN_FILES:
                continue
            fpath_real = _is_safe_plugin_file(os.path.join(custom_dir, fn), cust_real_nc)
            if not fpath_real:
                continue
            m = _extract_static_plugin_meta(fpath_real, require_audit=True)
            if m and m["id"] not in builtins_map and m["id"] not in third_party_map:
                third_party_map[m["id"]] = m
    return builtins_map, third_party_map, same_as_default


def _load_raw_config(*, force: bool = False) -> Dict[str, Any]:
    """Load raw ``bot_plugins.json`` directly with file_lock & fail-closed fallback (ZERO exec_module)."""
    global _cached_path, _cached_sig, _cached_from_disk, _cached_cfg, _last_stat_check

    path = os.path.abspath(get_plugins_file())
    now = time.monotonic()

    if not force:
        try:
            st_q = os.stat(path)
            quick_sig: Any = (st_q.st_ino, st_q.st_mtime_ns, st_q.st_size)
        except FileNotFoundError:
            quick_sig = None
        except OSError:
            quick_sig = "ERR"
        if quick_sig != "ERR":
            with _cache_lock:
                if _cached_cfg is not None and _cached_path == path and _cached_sig == quick_sig:
                    _last_stat_check = now
                    return copy.deepcopy(_cached_cfg)

    raw: Any = None
    file_sig: Optional[Tuple[int, int, int]] = None
    missing_file = False
    read_failed = False
    lock_path = path + ".lock"
    try:
        with _locks.file_lock(lock_path, exclusive=False):
            try:
                with open(path, "r", encoding="utf-8-sig") as f:
                    st = os.fstat(f.fileno())
                    file_sig = (st.st_ino, st.st_mtime_ns, st.st_size)
                    raw = json.load(f)
            except FileNotFoundError:
                missing_file = True
                raw = None
            if not missing_file and not isinstance(raw, dict):
                read_failed = True
    except Exception:
        read_failed = True

    if missing_file:
        cfg: Dict[str, Any] = {"version": 1, "plugins": {}, "_from_disk": False}
        with _cache_lock:
            _cached_path = path
            _cached_sig = None
            _cached_from_disk = False
            _cached_cfg = cfg
            _last_stat_check = now
        return copy.deepcopy(cfg)

    if read_failed:
        with _cache_lock:
            if _cached_cfg is not None and _cached_path == path and _cached_from_disk:
                return copy.deepcopy(_cached_cfg)
        return {"version": 1, "plugins": {}, "_fail_closed": True, "_from_disk": False}

    plugins_raw = raw.get("plugins") if isinstance(raw.get("plugins"), dict) else {}
    cfg = {
        "version": 1,
        "updated_at": str(raw.get("updated_at") or ""),
        "plugins": plugins_raw,
        "_from_disk": True,
    }
    with _cache_lock:
        _cached_path = path
        _cached_sig = file_sig
        _cached_from_disk = True
        _cached_cfg = cfg
        _last_stat_check = now
    return copy.deepcopy(cfg)


def _is_enabled_static(
    pid: str,
    cfg: dict,
    all_meta: dict,
    *,
    builtin_ids: Optional[set] = None,
    require_explicit_custom_optin: bool = False,
    _seen: Optional[set] = None,
) -> bool:
    if cfg.get("_fail_closed"):
        return False
    meta = all_meta.get(pid)
    raw_plugins = cfg.get("plugins") if isinstance(cfg.get("plugins"), dict) else {}
    entry = raw_plugins.get(pid)
    if isinstance(entry, bool):
        flag = entry
    elif isinstance(entry, dict) and "enabled" in entry:
        flag = _coerce_bool(entry["enabled"], False)
    elif meta is not None:
        is_custom = builtin_ids is not None and pid not in builtin_ids
        if is_custom and require_explicit_custom_optin:
            flag = False
        else:
            flag = bool(meta.get("default_enabled", True))
    else:
        return False
    if not flag:
        return False
    if meta is not None and meta.get("requires"):
        seen = _seen if _seen is not None else set()
        if pid in seen:
            return True
        seen.add(pid)
        for req_id in meta["requires"]:
            if not _is_enabled_static(
                req_id,
                cfg,
                all_meta,
                builtin_ids=builtin_ids,
                require_explicit_custom_optin=require_explicit_custom_optin,
                _seen=seen,
            ):
                return False
    return True


def _require_explicit_custom_optin(cfg: dict, same_as_default: bool) -> bool:
    allow_auto = os.environ.get("BOT_PLUGINS_ALLOW_AUTO_ENABLE_CUSTOM", "").strip().lower() in (
        "1", "true", "yes", "on"
    )
    if allow_auto:
        return False
    return bool(same_as_default or cfg.get("_from_disk"))


def builtin_flags_snapshot(*, force: bool = False, config: Optional[dict] = None) -> Mapping[str, bool]:
    """Return an immutable ``MappingProxyType`` of built-in plugin feature flags (AST + JSON only, zero exec)."""
    cfg = config if isinstance(config, dict) else _load_raw_config(force=force)
    builtins_map, _, _ = _scan_plugins_static()
    b_ids = set(builtins_map.keys())
    flags = {pid: _is_enabled_static(pid, cfg, builtins_map, builtin_ids=b_ids) for pid in builtins_map}
    return types.MappingProxyType(flags)


def builtin_settings_snapshot(*, force: bool = False, config: Optional[dict] = None) -> Dict[str, Dict[str, Any]]:
    """Return ``{builtin_plugin_id: merged_settings_dict}`` via static AST + JSON only (zero exec)."""
    cfg = config if isinstance(config, dict) else _load_raw_config(force=force)
    builtins_map, _, _ = _scan_plugins_static()
    raw_plugins = cfg.get("plugins") if isinstance(cfg.get("plugins"), dict) else {}
    out: Dict[str, Dict[str, Any]] = {}
    for pid, meta in builtins_map.items():
        merged = dict(meta.get("default_settings") or {})
        entry = raw_plugins.get(pid)
        if isinstance(entry, dict) and isinstance(entry.get("settings"), dict):
            merged.update(entry["settings"])
        out[pid] = merged
    return out


def enabled_third_party_plugin_paths() -> List[str]:
    """Return filesystem paths of AST-audited enabled third-party plugins (NEVER executes in host)."""
    cfg = _load_raw_config()
    builtins_map, third_party_map, same_as_default = _scan_plugins_static()
    all_meta = {**builtins_map, **third_party_map}
    b_ids = set(builtins_map.keys())
    req_optin = _require_explicit_custom_optin(cfg, same_as_default)
    out: List[str] = []
    for pid, meta in third_party_map.items():
        if _is_enabled_static(
            pid, cfg, all_meta, builtin_ids=b_ids, require_explicit_custom_optin=req_optin
        ):
            out.append(meta["path"])
    return out


def enabled_third_party_settings() -> dict:
    """Return ``{plugin_id: settings_dict}`` for enabled third-party plugins (NEVER executes in host)."""
    cfg = _load_raw_config()
    builtins_map, third_party_map, same_as_default = _scan_plugins_static()
    all_meta = {**builtins_map, **third_party_map}
    b_ids = set(builtins_map.keys())
    req_optin = _require_explicit_custom_optin(cfg, same_as_default)
    raw_plugins = cfg.get("plugins") if isinstance(cfg.get("plugins"), dict) else {}
    out: dict = {}
    for pid, meta in third_party_map.items():
        if not _is_enabled_static(
            pid, cfg, all_meta, builtin_ids=b_ids, require_explicit_custom_optin=req_optin
        ):
            continue
        entry = raw_plugins.get(pid)
        if isinstance(entry, dict) and isinstance(entry.get("settings"), dict):
            merged = dict(meta.get("default_settings") or {})
            merged.update(entry["settings"])
            out[pid] = merged
        else:
            out[pid] = dict(meta.get("default_settings") or {})
    return out


def is_enabled(plugin_id: str, *, config: Optional[dict] = None) -> bool:
    pid = str(plugin_id or "").strip()
    if not pid:
        return False
    cfg = config if isinstance(config, dict) else _load_raw_config()
    builtins_map, third_party_map, same_as_default = _scan_plugins_static()
    return _is_enabled_static(
        pid,
        cfg,
        {**builtins_map, **third_party_map},
        builtin_ids=set(builtins_map.keys()),
        require_explicit_custom_optin=_require_explicit_custom_optin(cfg, same_as_default),
    )


def get_setting(plugin_id: str, key: str, default: Any = None, *, config: Optional[dict] = None) -> Any:
    pid = str(plugin_id or "").strip()
    if not pid:
        return default
    cfg = config if isinstance(config, dict) else _load_raw_config()
    raw_plugins = cfg.get("plugins") if isinstance(cfg.get("plugins"), dict) else {}
    entry = raw_plugins.get(pid)
    if isinstance(entry, dict) and isinstance(entry.get("settings"), dict) and key in entry["settings"]:
        return entry["settings"][key]
    builtins_map, third_party_map, _ = _scan_plugins_static()
    meta = builtins_map.get(pid) or third_party_map.get(pid)
    if meta and key in (meta.get("default_settings") or {}):
        return meta["default_settings"][key]
    return default


def check_capability_plugin(cap_id: str, *, config: Optional[dict] = None) -> Dict[str, Any]:
    """Check whether the built-in parent plugin owning ``cap_id`` is enabled (pure AST + JSON, ZERO exec_module)."""
    cid = str(cap_id or "").strip()
    if not cid:
        return {"allowed": True, "plugin_id": "", "plugin_name": "", "reason": ""}
    cfg = config if isinstance(config, dict) else _load_raw_config()
    builtins_map, _, _ = _scan_plugins_static()
    owner: Optional[dict] = None
    for meta in builtins_map.values():
        if cid in (meta.get("capabilities") or ()):
            owner = meta
            break
    if owner is None:
        return {"allowed": True, "plugin_id": "", "plugin_name": "", "reason": ""}
    pid = str(owner["id"])
    pname = str(owner.get("name") or pid)
    if _is_enabled_static(pid, cfg, builtins_map, builtin_ids=set(builtins_map.keys())):
        return {"allowed": True, "plugin_id": pid, "plugin_name": pname, "reason": ""}
    return {
        "allowed": False,
        "plugin_id": pid,
        "plugin_name": pname,
        "reason": f"所属插件「{pname}」已在插件管理中关闭",
    }


def invalidate_cache() -> None:
    global _cached_path, _cached_sig, _cached_from_disk, _cached_cfg, _last_stat_check
    with _cache_lock:
        _cached_path = ""
        _cached_sig = None
        _cached_from_disk = False
        _cached_cfg = None
        _last_stat_check = 0.0
