"""Layer 0 environment parsing, immutable config snapshots, and runtime path resolution.

STRICT CONTRACT: NEVER calls load_env() at import time! Callers invoke ``load_env()`` explicitly.
Python 3.9+ stdlib only. Zero business dependencies.
"""
from __future__ import annotations

import math
import os
import re
import shutil
import sys
import types
from typing import Any, Dict, Mapping, Optional

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_TRUTHY = frozenset({"1", "true", "yes", "on", "y"})
_FALSY = frozenset({"0", "false", "no", "off", "n"})
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_EXPORT_PREFIX_RE = re.compile(r"^export\s+")
_DANGEROUS_KEYS = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP",
    "NODE_OPTIONS", "BASH_ENV", "ENV", "ZDOTDIR",
})
_SECRET_SUBSTRS = ("TOKEN", "SECRET", "KEY", "PASS", "AUTH", "COOKIE")


def is_ascii_digits(value: Any) -> bool:
    s = str(value or "")
    return bool(s) and s.isascii() and s.isdigit()


def coerce_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return bool(default)
    s = str(val).strip().lower()
    if s in _TRUTHY:
        return True
    if s in _FALSY:
        return False
    return bool(default)


def safe_int(value: Any, default: int = 0, *, min_val: Optional[int] = None, max_val: Optional[int] = None) -> int:
    if value is None or isinstance(value, bool):
        res = int(default)
    else:
        try:
            if isinstance(value, int):
                res = value
            else:
                s = str(value).strip()
                if not s:
                    res = int(default)
                else:
                    try:
                        res = int(s)
                    except ValueError:
                        f = float(s)
                        res = int(f) if math.isfinite(f) else int(default)
        except (TypeError, ValueError, OverflowError):
            res = int(default)
    if min_val is not None and res < min_val:
        res = min_val
    if max_val is not None and res > max_val:
        res = max_val
    return res


def safe_float(value: Any, default: float = 0.0, *, min_val: Optional[float] = None, max_val: Optional[float] = None) -> float:
    if value is None or isinstance(value, bool):
        res = float(default)
    else:
        try:
            s = str(value).strip() if not isinstance(value, (int, float)) else value
            f = float(default) if (isinstance(s, str) and not s) else float(s)
            res = f if math.isfinite(f) else float(default)
        except (TypeError, ValueError, OverflowError):
            res = float(default)
    if min_val is not None and res < min_val:
        res = min_val
    if max_val is not None and res > max_val:
        res = max_val
    return res


def env_bool(name: str, default: bool = False, *, env: Optional[Mapping[str, str]] = None) -> bool:
    src = os.environ if env is None else env
    raw = src.get(name)
    return bool(default) if (raw is None or not str(raw).strip()) else coerce_bool(raw, default)


def env_int(name: str, default: int = 0, *, min_val: Optional[int] = None, max_val: Optional[int] = None, env: Optional[Mapping[str, str]] = None) -> int:
    src = os.environ if env is None else env
    return safe_int(src.get(name), default, min_val=min_val, max_val=max_val)


def env_float(name: str, default: float = 0.0, *, min_val: Optional[float] = None, max_val: Optional[float] = None, env: Optional[Mapping[str, str]] = None) -> float:
    src = os.environ if env is None else env
    return safe_float(src.get(name), default, min_val=min_val, max_val=max_val)


def get_str(name: str, default: str = "", *, env: Optional[Mapping[str, str]] = None) -> str:
    src = os.environ if env is None else env
    raw = src.get(name)
    return str(raw).strip() if (raw is not None and str(raw).strip()) else str(default)


def split_csv(raw: Any) -> list[str]:
    return [x.strip() for x in str(raw or "").split(",") if x.strip()]


def is_dangerous_env_key(key: str) -> bool:
    return str(key or "").strip().upper() in _DANGEROUS_KEYS


def mask_secret(val: Any) -> str:
    s = str(val or "").strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "*" * len(s)
    return s[:3] + "*" * (len(s) - 6) + s[-3:]


def _parse_line(line: str) -> Optional[tuple[str, str]]:
    s = str(line or "").strip()
    if not s or s.startswith("#") or "=" not in s:
        return None
    if _EXPORT_PREFIX_RE.match(s):
        s = _EXPORT_PREFIX_RE.sub("", s, count=1)
    key, raw_val = s.split("=", 1)
    key = key.strip()
    if not _ENV_KEY_RE.match(key):
        return None
    val_l = raw_val.lstrip()
    if not val_l:
        return key, ""
    if val_l[0] == "#" and raw_val and raw_val[0] in (" ", "\t"):
        return key, ""
    val = val_l.rstrip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return key, val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return key, val[1:-1]
    for idx, ch in enumerate(val):
        if ch == "#" and idx > 0 and val[idx - 1] in (" ", "\t"):
            return key, val[:idx].rstrip()
    return key, val


def default_env_file(project_dir: str = PROJECT_DIR) -> str:
    override = os.environ.get("BOT_ENV_FILE", "").strip()
    if override:
        return os.path.abspath(os.path.expanduser(override))
    return os.path.join(project_dir, "bot.env")


def parse_file(path: Optional[str] = None) -> Dict[str, str]:
    target = default_env_file() if path is None else os.path.abspath(os.path.expanduser(str(path)))
    data: Dict[str, str] = {}
    if not target or not os.path.isfile(target):
        return data
    try:
        with open(target, "r", encoding="utf-8-sig") as f:
            for line in f:
                parsed = _parse_line(line)
                if parsed and not is_dangerous_env_key(parsed[0]):
                    data[parsed[0]] = parsed[1]
    except OSError:
        pass
    return data


def load_env(path: Optional[str] = None, *, override: bool = False) -> Mapping[str, str]:
    """Explicitly load ``bot.env`` into ``os.environ`` and return an immutable snapshot."""
    parsed = parse_file(path)
    for k, v in parsed.items():
        if override or k not in os.environ:
            os.environ[k] = v
    return types.MappingProxyType(parsed)


def snapshot_env(path: Optional[str] = None) -> Mapping[str, str]:
    """Return an immutable ``MappingProxyType`` merging ``bot.env`` defaults with live ``os.environ``."""
    merged = parse_file(path)
    merged.update(os.environ)
    return types.MappingProxyType(merged)


def resolve_internal_ipc_secret(*, fallback_napcat: bool = True, env: Optional[Mapping[str, str]] = None) -> str:
    src = os.environ if env is None else env
    sec = str(src.get("INTERNAL_IPC_SECRET") or "").strip()
    if sec:
        return sec
    if fallback_napcat:
        return str(src.get("NAPCAT_TOKEN") or "").strip()
    return ""


def resolve_core_engine(*, env: Optional[Mapping[str, str]] = None) -> str:
    """Return active engine mode: ``'native'`` or ``'cc_connect'``."""
    src = os.environ if env is None else env
    raw = str(src.get("CORE_ENGINE") or "native").strip().lower()
    return "cc_connect" if raw in ("cc_connect", "cc-connect", "legacy") else "native"


def resolve_runtime_db_path(project_dir: str = PROJECT_DIR, *, env: Optional[Mapping[str, str]] = None) -> str:
    src = os.environ if env is None else env
    ov = str(src.get("RUNTIME_DB_PATH") or "").strip()
    if ov:
        return os.path.abspath(os.path.expanduser(ov))
    return os.path.join(project_dir, "data", "runtime.db")


def resolve_python_bin(project_dir: str = PROJECT_DIR) -> str:
    venv_py = (
        os.path.join(project_dir, ".venv", "Scripts", "python.exe")
        if os.name == "nt"
        else os.path.join(project_dir, ".venv", "bin", "python3")
    )
    if os.path.isfile(venv_py) and os.access(venv_py, os.X_OK):
        return venv_py
    return sys.executable or ("python" if os.name == "nt" else "python3")


def resolve_agy_bin(*, env: Optional[Mapping[str, str]] = None) -> str:
    src = os.environ if env is None else env
    raw = str(src.get("AGY_BIN") or "").strip()
    if raw:
        expanded = os.path.expanduser(raw)
        if os.path.isfile(expanded):
            return os.path.abspath(expanded)
        found = shutil.which(expanded)
        if found:
            return found
        return expanded
    found = shutil.which("agy")
    return found or "agy"


def resolve_bot_agy_home(*, env: Optional[Mapping[str, str]] = None) -> str:
    src = os.environ if env is None else env
    raw = str(src.get("BOT_AGY_HOME") or "").strip()
    if not raw:
        return ""
    return os.path.abspath(os.path.expanduser(raw))


def agy_home_args(*, env: Optional[Mapping[str, str]] = None) -> list[str]:
    home = resolve_bot_agy_home(env=env)
    return ["--gemini-dir", home] if home else []


def build_scrubbed_env(*, extra: Optional[Mapping[str, str]] = None, keep_home: bool = True) -> Dict[str, str]:
    """Build a minimal secret-free environment for untrusted child processes (media_helper, plugin_host, sandbox)."""
    keep_keys = {
        "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR", "TEMP", "TMP",
        "SYSTEMROOT", "COMSPEC", "WINDIR", "PATHEXT", "PYTHONUTF8", "PYTHONIOENCODING",
    }
    if keep_home:
        keep_keys.update({"HOME", "USER", "LOGNAME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"})
    out: Dict[str, str] = {}
    for k, v in os.environ.items():
        if k.upper() in keep_keys and not any(s in k.upper() for s in _SECRET_SUBSTRS):
            out[k] = v
    out["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        for k, v in extra.items():
            if v is not None:
                out[str(k)] = str(v)
    return out
