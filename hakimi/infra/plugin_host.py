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
import shutil
import sys
import tempfile
import types as _types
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


def _make_pure_bot_plugin_shim() -> Tuple[Any, Any]:
    """Build a pure-Python ``bot_plugins`` shim module exposing ONLY ``BotPlugin`` (zero os/sys attrs)."""
    import types as _types

    class BotPlugin:
        id: str = ""
        name: str = ""
        version: str = "1.0.0"
        category: str = "custom"
        builtin: bool = False
        default_enabled: bool = True
        settings_schema: Tuple[Dict[str, Any], ...] = ()

        def default_settings(self) -> Dict[str, Any]:
            out: Dict[str, Any] = {}
            for item in getattr(self, "settings_schema", ()) or ():
                if isinstance(item, dict) and item.get("key"):
                    out[str(item["key"])] = item.get("default")
            return out

        def get_system_prompt_fragment(self, settings: Dict[str, Any]) -> str:
            return ""

        def on_prompt_sections(self, ctx: Dict[str, Any], settings: Dict[str, Any]) -> List[str]:
            return []

        def on_response_postprocess(self, text: str, ctx: Dict[str, Any], settings: Dict[str, Any]) -> Any:
            return text

        def on_ws_inbound(self, event: Dict[str, Any], ctx: Dict[str, Any], settings: Dict[str, Any]) -> Any:
            return None

        def on_ws_outbound(self, payload: Dict[str, Any], ctx: Dict[str, Any], settings: Dict[str, Any]) -> Any:
            return None

    shim_mod = _types.ModuleType("bot_plugins")
    shim_mod.BotPlugin = BotPlugin  # type: ignore[attr-defined]
    return shim_mod, BotPlugin


# Strict POSITIVE per-module export allowlist covering EVERY module in _ALLOWED_PLUGIN_IMPORTS
# (fail-closed: any module omitted here exports NOTHING). Excludes all reflection/eval/file/env
# /global-state helpers (functools.update_wrapper/wraps/singledispatch, collections.namedtuple,
# string.Formatter, base64.main/encode/decode, time.tzset/sleep, random.SystemRandom,
# decimal.setcontext/getcontext, json.load/dump/JSONEncoder/JSONDecoder, etc.).
_MODULE_EXPORT_ALLOWLIST: Dict[str, frozenset] = {
    "__future__": frozenset({"annotations"}),
    "base64": frozenset({
        "b64encode", "b64decode", "urlsafe_b64encode", "urlsafe_b64decode",
        "standard_b64encode", "standard_b64decode",
        "b32encode", "b32decode", "b16encode", "b16decode",
        "a85encode", "a85decode", "b85encode", "b85decode",
    }),
    "bisect": frozenset({"bisect", "bisect_left", "bisect_right", "insort", "insort_left", "insort_right"}),
    "collections": frozenset({"Counter", "defaultdict", "deque", "OrderedDict", "ChainMap"}),
    "datetime": frozenset({"date", "time", "datetime", "timedelta", "timezone", "MINYEAR", "MAXYEAR"}),
    "decimal": frozenset({
        "Decimal", "ROUND_CEILING", "ROUND_DOWN", "ROUND_FLOOR", "ROUND_HALF_DOWN",
        "ROUND_HALF_EVEN", "ROUND_HALF_UP", "ROUND_UP", "ROUND_05UP",
        "InvalidOperation", "DivisionByZero",
    }),
    "difflib": frozenset({"SequenceMatcher", "get_close_matches", "ndiff", "unified_diff", "context_diff"}),
    "fractions": frozenset({"Fraction"}),
    "functools": frozenset({"lru_cache", "cache", "partial", "reduce", "cmp_to_key"}),
    "hashlib": frozenset({
        "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
        "blake2b", "blake2s", "sha3_224", "sha3_256", "sha3_384", "sha3_512", "pbkdf2_hmac",
    }),
    "heapq": frozenset({"heappush", "heappop", "heappushpop", "heapify", "heapreplace", "merge", "nlargest", "nsmallest"}),
    "hmac": frozenset({"new", "digest", "compare_digest"}),
    "html": frozenset({"escape", "unescape"}),
    "itertools": frozenset({
        "accumulate", "chain", "combinations", "combinations_with_replacement", "compress",
        "count", "cycle", "dropwhile", "filterfalse", "groupby", "islice", "permutations",
        "product", "repeat", "starmap", "takewhile", "tee", "zip_longest",
    }),
    "json": frozenset({"loads", "dumps", "JSONDecodeError"}),
    "math": frozenset({
        "acos", "acosh", "asin", "asinh", "atan", "atan2", "atanh", "ceil", "comb",
        "copysign", "cos", "cosh", "degrees", "dist", "e", "erf", "erfc", "exp", "expm1",
        "fabs", "factorial", "floor", "fmod", "frexp", "fsum", "gamma", "gcd", "hypot",
        "inf", "isclose", "isfinite", "isinf", "isnan", "isqrt", "lcm", "ldexp", "lgamma",
        "log", "log10", "log1p", "log2", "modf", "nan", "nextafter", "perm", "pi", "pow",
        "prod", "radians", "remainder", "sin", "sinh", "sqrt", "tan", "tanh", "tau",
        "trunc", "ulp",
    }),
    "random": frozenset({
        "Random", "random", "uniform", "randint", "randrange", "choice", "choices",
        "shuffle", "sample", "gauss", "normalvariate", "seed",
    }),
    "re": frozenset({
        "compile", "search", "match", "fullmatch", "split", "findall", "finditer",
        "sub", "subn", "escape", "purge", "error", "Pattern", "Match",
        "A", "ASCII", "I", "IGNORECASE", "L", "LOCALE", "M", "MULTILINE",
        "S", "DOTALL", "X", "VERBOSE", "U", "UNICODE",
    }),
    "statistics": frozenset({
        "mean", "fmean", "geometric_mean", "harmonic_mean", "median", "median_low",
        "median_high", "median_grouped", "mode", "multimode", "pstdev", "pvariance",
        "stdev", "variance", "quantiles", "StatisticsError",
    }),
    "string": frozenset({
        "ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits",
        "hexdigits", "octdigits", "punctuation", "printable", "whitespace",
        "capwords", "Template",
    }),
    "textwrap": frozenset({"wrap", "fill", "shorten", "dedent", "indent", "TextWrapper"}),
    "time": frozenset({
        "time", "monotonic", "perf_counter", "gmtime", "localtime",
        "strftime", "strptime", "mktime", "time_ns", "monotonic_ns", "perf_counter_ns",
    }),
    "unicodedata": frozenset({
        "normalize", "category", "name", "lookup", "combining", "bidirectional",
        "east_asian_width", "mirrored", "decomposition", "decimal", "digit",
        "numeric", "is_normalized",
    }),
}


def _make_safe_module_proxy(mod: Any, mod_name: str) -> Any:
    """Wrap an allowlisted stdlib module in a proxy enforcing strict fail-closed positive export allowlists."""
    proxy = _types.ModuleType(mod_name)
    root = str(mod_name or "").split(".", 1)[0]
    allow_syms = _MODULE_EXPORT_ALLOWLIST.get(root)
    if allow_syms is None:
        return proxy
    forbidden = _plugins._FORBIDDEN_ATTRS | _plugins._FORBIDDEN_CALLS
    for k in dir(mod):
        if k.startswith("_") or k in forbidden or k not in allow_syms:
            continue
        try:
            val = getattr(mod, k)
        except Exception:
            continue
        if isinstance(val, _types.ModuleType):
            continue
        setattr(proxy, k, val)
    return proxy


def _build_restricted_builtins(bot_plugin_shim: Any = None) -> Dict[str, Any]:
    """Build a restricted ``__builtins__`` dict for third-party plugin modules."""
    import builtins as _bi

    real_import = _bi.__import__
    allowed_roots = _plugins._ALLOWED_PLUGIN_IMPORTS
    forbidden_syms = _plugins._FORBIDDEN_ATTRS | _plugins._FORBIDDEN_CALLS
    shim_mod = bot_plugin_shim if bot_plugin_shim is not None else _make_pure_bot_plugin_shim()[0]
    proxy_cache: Dict[str, Any] = {}

    def _safe_import(name: str, globals_: Any = None, locals_: Any = None, fromlist: Any = (), level: int = 0) -> Any:
        if int(level or 0) != 0:
            raise ImportError("Relative imports are blocked in third-party plugins")
        name_s = str(name or "")
        if name_s == "bot_plugins":
            fl = tuple(str(x or "") for x in (fromlist or ()))
            if fl != ("BotPlugin",):
                raise ImportError("Only 'from bot_plugins import BotPlugin' is permitted")
            return shim_mod
        if "." in name_s:
            raise ImportError(f"Submodule import '{name_s}' is blocked in third-party plugins")
        if name_s not in allowed_roots:
            raise ImportError(f"Import of '{name_s}' is blocked in third-party plugins")
        allow_syms = _MODULE_EXPORT_ALLOWLIST.get(name_s)
        if allow_syms is None:
            raise ImportError(f"Import of '{name_s}' is blocked in third-party plugins")
        if fromlist:
            for item in fromlist:
                item_s = str(item or "")
                if (
                    item_s == "*"
                    or item_s.startswith("_")
                    or item_s in forbidden_syms
                    or item_s not in allow_syms
                ):
                    raise ImportError(f"Import of symbol '{item_s}' is blocked in third-party plugins")
        mod = real_import(name_s, globals_, locals_, fromlist, 0)
        cached = proxy_cache.get(name_s)
        if cached is not None:
            return cached
        proxy = _make_safe_module_proxy(mod, name_s)
        proxy_cache[name_s] = proxy
        return proxy

    def _safe_type(obj: Any) -> Any:
        # Restrict type() to 1-arg introspection only AND never return `type` or ANY metaclass
        # subclass (e.g. `type(int)`, `type(Enum)`, `type(MyClass)` all return `_safe_type`).
        if isinstance(obj, _bi.type):
            return _safe_type
        t = _bi.type(obj)
        if isinstance(t, _bi.type) and issubclass(t, _bi.type):
            return _safe_type
        return t

    real_build_class = _bi.__build_class__

    def _safe_build_class(func: Any, name: str, *bases: Any, **kwds: Any) -> Any:
        # Reject class keyword arguments (e.g. metaclass=...) AND metaclass-backed bases at runtime.
        if kwds:
            raise TypeError("Class keyword arguments are blocked in third-party plugins")
        for b in bases:
            if isinstance(b, _bi.type) and _bi.type(b) is not _bi.type:
                raise TypeError("Subclassing metaclass-backed types is blocked in third-party plugins")
        return real_build_class(func, name, *bases)

    def _noop_print(*_args: Any, **_kwargs: Any) -> None:
        # Prevent third-party plugins from corrupting NDJSON stdout framing.
        return None

    # Strict POSITIVE allowlist of pure-data builtins — NEVER copy dir(builtins), so
    # module-level dunders like `__loader__` (BuiltinImporter) and `__spec__` are NEVER exposed!
    _SAFE_BUILTIN_NAMES = (
        "bool", "bytearray", "bytes", "complex", "dict", "float", "frozenset", "int",
        "list", "object", "range", "set", "slice", "str", "tuple",
        "abs", "all", "any", "ascii", "bin", "callable", "chr", "divmod",
        "enumerate", "filter", "format", "hash", "hex", "id", "isinstance",
        "issubclass", "iter", "len", "map", "max", "min", "next", "oct", "ord",
        "pow", "repr", "reversed", "round", "sorted", "sum", "zip",
        "classmethod", "staticmethod", "property", "super",
        "None", "True", "False", "Ellipsis", "NotImplemented",
        "BaseException", "Exception", "ArithmeticError", "AssertionError",
        "AttributeError", "EOFError", "FloatingPointError", "GeneratorExit",
        "ImportError", "ModuleNotFoundError", "IndexError", "KeyError",
        "LookupError", "MemoryError", "NameError",
        "NotImplementedError", "OSError", "OverflowError", "RecursionError",
        "ReferenceError", "RuntimeError", "StopIteration", "StopAsyncIteration",
        "SyntaxError", "IndentationError", "TabError", "SystemError",
        "TypeError", "UnboundLocalError", "UnicodeError",
        "UnicodeDecodeError", "UnicodeEncodeError", "UnicodeTranslateError",
        "ValueError", "ZeroDivisionError", "Warning", "UserWarning",
        "DeprecationWarning", "RuntimeWarning",
    )
    safe_bi: Dict[str, Any] = {}
    for k in _SAFE_BUILTIN_NAMES:
        if hasattr(_bi, k):
            safe_bi[k] = getattr(_bi, k)
    safe_bi["__import__"] = _safe_import
    safe_bi["__build_class__"] = _safe_build_class
    safe_bi["type"] = _safe_type
    safe_bi["print"] = _noop_print
    return safe_bi


def _apply_worker_rlimits() -> None:
    """Apply best-effort OS resource limits inside the isolated third-party plugin subprocess."""
    try:
        import resource as _res
        for lim_name, vals in (("RLIMIT_CORE", (0, 0)), ("RLIMIT_FSIZE", (0, 0))):
            lim_const = getattr(_res, lim_name, None)
            if lim_const is not None:
                try:
                    _res.setrlimit(lim_const, vals)
                except Exception:
                    pass
    except Exception:
        pass


def _run_host_worker_loop(plugin_paths: List[str]) -> None:
    """Subprocess entry point: loads AST-audited plugins and serves NDJSON hook requests."""
    shim_mod, _BotPlugin = _make_pure_bot_plugin_shim()
    sys.modules["bot_plugins"] = shim_mod

    safe_builtins = _build_restricted_builtins(bot_plugin_shim=shim_mod)
    loaded: List[Tuple[Any, List[Any]]] = []

    # Pre-read & AST-audit plugin sources before stripping sys.path and tightening rlimits
    audited_sources: List[Tuple[int, str, str]] = []
    for idx, fp in enumerate(plugin_paths):
        try:
            if not fp or os.path.islink(fp) or not os.path.isfile(fp):
                continue
            with open(fp, "r", encoding="utf-8") as f:
                src = f.read()
            ok, _viols = _plugins.ast_audit_plugin_source(src)
            if not ok:
                continue
            audited_sources.append((idx, fp, src))
        except Exception:
            continue

    # Keep ONLY Python stdlib search paths (strip CWD, project dir, and user site-packages)
    # so allowlisted stdlib imports still work while project modules are completely unreachable.
    _stdlib_prefixes = tuple(
        os.path.normcase(os.path.realpath(p))
        for p in (sys.prefix, sys.base_prefix, sys.exec_prefix, getattr(sys, "base_exec_prefix", ""))
        if p
    )
    _proj_real_nc = os.path.normcase(os.path.realpath(_env.PROJECT_DIR))
    _safe_sys_path: List[str] = []
    for _sp in list(sys.path):
        if not _sp or _sp == ".":
            continue
        try:
            _sp_nc = os.path.normcase(os.path.realpath(_sp))
        except OSError:
            continue
        if _sp_nc == _proj_real_nc or _sp_nc.startswith(_proj_real_nc + os.sep):
            continue
        if any(_sp_nc == pf or _sp_nc.startswith(pf + os.sep) for pf in _stdlib_prefixes):
            _safe_sys_path.append(_sp)
    sys.path[:] = _safe_sys_path
    _apply_worker_rlimits()

    for idx, fp, src in audited_sources:
        try:
            mod_name = f"hakimi_3p_plugin_{idx}"
            mod = _types.ModuleType(mod_name)
            mod.__file__ = os.path.basename(fp)
            mod.__dict__["__builtins__"] = safe_builtins
            code_obj = compile(src, os.path.basename(fp), "exec")
            exec(code_obj, mod.__dict__)
            loaded.append((mod, _extract_bot_plugins(mod, _BotPlugin)))
        except BaseException:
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
        except BaseException as exc:
            resp = {"id": req_id, "ok": False, "error": type(exc).__name__}
        try:
            line_out = json.dumps(resp, ensure_ascii=False)
        except Exception as exc:
            line_out = json.dumps({"id": req_id, "ok": False, "error": f"serialize:{type(exc).__name__}"}, ensure_ascii=False)
        sys.stdout.write(line_out + "\n")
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
        self._sandbox_cwd: Optional[str] = None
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

    def _build_macos_sandbox_cmd(self, cmd: List[str], plugin_paths: List[str], sandbox_cwd: str) -> List[str]:
        """Wrap plugin host subprocess in macOS Seatbelt (`sandbox-exec`) when available.

        Enforces OS-kernel denial of network, file writes, process fork, AND denies ALL
        reads under `$HOME` and `<project_dir>` (covering `bot.env`, `config.toml`,
        `napcat/config/`, `data/`, `run/`, `workspace/`, `dist/`, `.git/`, `~/.ssh`, etc.),
        selectively re-allowing ONLY `hakimi/infra/`, Python runtime prefixes, the empty
        temp CWD, and the explicitly AST-audited plugin file paths.
        """
        if sys.platform != "darwin":
            return cmd
        sb_bin = shutil.which("sandbox-exec")
        if not sb_bin:
            return cmd

        def _esc(p: str) -> str:
            return p.replace("\\", "\\\\").replace('"', '\\"')

        def _lit(p: str) -> str:
            return '(literal "' + _esc(p) + '")'

        def _sub(p: str) -> str:
            return '(subpath "' + _esc(p) + '")'

        proj_real = os.path.realpath(self._project_dir)
        deny_subpaths = [proj_real]
        try:
            home_real = os.path.realpath(os.path.expanduser("~"))
            if home_real and home_real != "/":
                deny_subpaths.append(home_real)
        except Exception:
            pass

        meta_rules: List[str] = [
            _lit(proj_real),
            _lit(os.path.join(proj_real, "hakimi")),
        ]
        allow_rules: List[str] = [
            _sub(os.path.join(proj_real, "hakimi", "infra")),
        ]
        if sandbox_cwd:
            allow_rules.append(_sub(os.path.realpath(sandbox_cwd)))
        py_prefixes = {
            sys.prefix,
            sys.base_prefix,
            sys.exec_prefix,
            getattr(sys, "base_exec_prefix", ""),
        }
        if cmd:
            for py_cand in (os.path.abspath(cmd[0]), os.path.realpath(cmd[0])):
                # <prefix>/bin/python3 -> <prefix>
                bin_dir = os.path.dirname(py_cand)
                if os.path.basename(bin_dir) == "bin":
                    py_prefixes.add(os.path.dirname(bin_dir))
        for pfx in py_prefixes:
            if pfx:
                allow_rules.append(_sub(os.path.realpath(pfx)))
        # Allow reading ONLY the explicitly AST-audited plugin files; ancestor dirs get metadata-only
        # (allows stat/realpath/path traversal while DENYING os.listdir on $HOME & <project_dir>!)
        ancestors: set = set()
        for target_p in [proj_real] + [os.path.realpath(fp) for fp in plugin_paths if fp]:
            if target_p != proj_real:
                allow_rules.append(_lit(target_p))
            cur = os.path.dirname(target_p)
            while cur and cur != "/" and cur not in ancestors:
                ancestors.add(cur)
                meta_rules.append(_lit(cur))
                cur = os.path.dirname(cur)

        deny_str = " ".join(_sub(p) for p in dict.fromkeys(deny_subpaths))
        meta_str = " ".join(dict.fromkeys(meta_rules))
        allow_str = " ".join(dict.fromkeys(allow_rules))
        profile = (
            "(version 1) (allow default) "
            "(deny network*) "
            "(deny file-write*) "
            "(deny process-fork) "
            f"(deny file-read* {deny_str}) "
            f"(allow file-read-metadata {meta_str}) "
            f"(allow file-read* {allow_str})"
        )
        return [sb_bin, "-p", profile, *cmd]

    async def _ensure_started(self, paths: List[str]) -> bool:
        if self.is_running and self._loaded_paths == paths:
            return True
        if self.is_running or self._proc is not None or self._sandbox_cwd:
            await self._stop_locked()
        py_bin = _env.resolve_python_bin(self._project_dir)
        sandbox_cwd = tempfile.mkdtemp(prefix="hakimi_plugin_cwd_")
        self._sandbox_cwd = sandbox_cwd
        try:
            # Expose ONLY hakimi/infra inside sandbox_cwd so PYTHONPATH never needs directory-list
            # access on <project_dir> (allowing macOS Seatbelt to deny os.listdir($HOME) & <project_dir>!)
            py_path = self._project_dir
            try:
                proj_real = os.path.realpath(self._project_dir)
                infra_real = os.path.join(proj_real, "hakimi", "infra")
                if os.path.isdir(infra_real):
                    shim_pkg = os.path.join(sandbox_cwd, "hakimi")
                    os.makedirs(shim_pkg, exist_ok=True)
                    with open(os.path.join(shim_pkg, "__init__.py"), "w", encoding="utf-8") as sf:
                        sf.write("")
                    os.symlink(infra_real, os.path.join(shim_pkg, "infra"))
                    py_path = sandbox_cwd
            except Exception:
                py_path = self._project_dir
            sub_env = _env.build_scrubbed_env(
                keep_home=False,
                extra={"PYTHONPATH": py_path, "PYTHONDONTWRITEBYTECODE": "1"},
            )
            cmd = self._build_macos_sandbox_cmd(
                [py_bin, "-m", "hakimi.infra.plugin_host", *paths],
                paths,
                sandbox_cwd,
            )
            kwargs: Dict[str, Any] = {
                "cwd": sandbox_cwd,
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
        except BaseException:
            if self._sandbox_cwd == sandbox_cwd:
                self._sandbox_cwd = None
            shutil.rmtree(sandbox_cwd, ignore_errors=True)
            raise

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
            if self.is_running or self._proc is not None or self._sandbox_cwd:
                async with self._get_lock():
                    if self.is_running or self._proc is not None or self._sandbox_cwd:
                        await self._stop_locked()
            return payload, False
        eff_settings = (
            settings_map
            if isinstance(settings_map, dict)
            else (_plugins.enabled_third_party_settings() if self._explicit_paths is None else {})
        )
        async with self._get_lock():
            pipe_inflight = False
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
                pipe_inflight = True
                self._proc.stdin.write(req_bytes)
                await asyncio.wait_for(self._proc.stdin.drain(), timeout=self._hook_timeout)
                raw_line = await asyncio.wait_for(self._proc.stdout.readline(), timeout=self._hook_timeout)
                if not raw_line:
                    raise EOFError("plugin_host_eof")
                pipe_inflight = False
                resp = json.loads(raw_line.decode("utf-8", errors="replace"))
                if resp.get("id") != rid:
                    # Framing desync: restart subprocess immediately so subsequent calls never read stale replies
                    await self._stop_locked()
                    return payload, False
                if not resp.get("ok"):
                    raise RuntimeError(str(resp.get("error") or "plugin_host_error"))
                self._consecutive_failures = 0
                return resp.get("payload", payload), bool(resp.get("drop"))
            except (asyncio.TimeoutError, asyncio.LimitOverrunError, EOFError):
                # Timeout / buffer overrun / EOF leaves the NDJSON pipe desynchronized: kill & respawn cleanly!
                self._consecutive_failures += 1
                await self._stop_locked()
                return payload, False
            except Exception:
                self._consecutive_failures += 1
                if pipe_inflight or self._consecutive_failures >= _MAX_FAILURES_BEFORE_RESTART or not self.is_running:
                    await self._stop_locked()
                return payload, False
            except BaseException:
                if pipe_inflight or (self._sandbox_cwd and not self.is_running):
                    stop_task = asyncio.ensure_future(self._stop_locked())
                    try:
                        await asyncio.shield(stop_task)
                    except BaseException:
                        pass
                raise

    async def _stop_locked(self) -> None:
        proc = self._proc
        self._proc = None
        self._loaded_paths = []
        sb_cwd = self._sandbox_cwd
        self._sandbox_cwd = None
        if proc is not None:
            try:
                if proc.stdin:
                    proc.stdin.close()
            except Exception:
                pass
            if proc.returncode is None:
                await _proc.akill_process_tree(proc, graceful_timeout=0.3, kill_timeout=1.0)
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except Exception:
                    pass
        if sb_cwd:
            try:
                await asyncio.to_thread(shutil.rmtree, sb_cwd, ignore_errors=True)
            except Exception:
                pass

    async def stop(self) -> None:
        async with self._get_lock():
            await self._stop_locked()


if __name__ == "__main__":
    _run_host_worker_loop(sys.argv[1:])
