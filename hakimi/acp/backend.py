"""ACP backend invocation and advertised configuration mapping."""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import shlex
import shutil

_EFFORT_ORDER = ("none", "minimal", "low", "medium", "high", "xhigh", "max")


def _split_command(raw: str) -> list[str]:
    if os.name != "nt":
        return shlex.split(raw)
    count = ctypes.c_int()
    split = ctypes.windll.shell32.CommandLineToArgvW
    split.argtypes = (ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_int))
    split.restype = ctypes.POINTER(ctypes.c_wchar_p)
    argv = split(raw, ctypes.byref(count))
    if not argv:
        raise ValueError("invalid ACP_AGENT_CMD")
    try:
        return [argv[i] for i in range(count.value)]
    finally:
        release = ctypes.windll.kernel32.LocalFree
        release.argtypes = (ctypes.c_void_p,)
        release.restype = ctypes.c_void_p
        release(argv)


def launch_command(env, *, agy_bin: str, gemini_dir: str = "", agent: str = "",
                   extra_args=()) -> tuple[list[str], str]:
    backend = str(env.get("ACP_AGENT") or "agy").strip().lower()
    if backend not in ("agy", "dsh"):
        raise ValueError("ACP_AGENT must be agy or dsh")
    custom = str(env.get("ACP_AGENT_CMD") or "").strip()
    raw_cwd = str(env.get("ACP_AGENT_CWD") or "").strip()
    cwd = os.path.abspath(os.path.expanduser(raw_cwd)) if raw_cwd else ""
    if custom:
        argv = _split_command(custom)
    elif backend == "dsh":
        package = Path(cwd, "package.json") if cwd else None
        try:
            project_script = package and json.loads(package.read_text(encoding="utf-8-sig")).get("scripts", {}).get("dsh")
        except (OSError, ValueError, AttributeError):
            project_script = False
        argv = ["pnpm", "dsh", "--profile", "acp"] if project_script else ["dsh", "--profile", "acp"]
    else:
        argv = [agy_bin, "acp"]
        if gemini_dir:
            argv.extend(["--gemini-dir", gemini_dir])
        if agent:
            argv.extend(["--agent", agent])
    if not argv or not argv[0]:
        raise ValueError("invalid ACP_AGENT_CMD")
    exe = os.path.expanduser(argv[0])
    resolved = shutil.which(exe)
    if exe == "dsh" and not resolved and os.name == "nt" and os.environ.get("APPDATA"):
        candidate = Path(os.environ["APPDATA"], "npm", "dsh.cmd")
        if candidate.is_file():
            resolved = str(candidate)
    argv[0] = resolved or exe
    return argv + list(extra_args), cwd


def config_choices(options, config_id: str) -> list[tuple[str, str]]:
    for item in options or ():
        if not isinstance(item, dict) or item.get("id") != config_id:
            continue
        choices = []
        for entry in item.get("options") or ():
            if not isinstance(entry, dict):
                continue
            nested = entry.get("options")
            for option in nested if isinstance(nested, list) else (entry,):
                if isinstance(option, dict) and option.get("value") is not None:
                    choices.append((str(option["value"]), str(option.get("name") or "")))
        return choices
    return []


def _model_pair(value):
    if value.startswith("["):
        try:
            parts = json.loads(value)
            if isinstance(parts, list) and len(parts) == 2 and all(isinstance(x, str) for x in parts):
                return tuple(x.strip().lower() for x in parts)
        except ValueError:
            pass
    return ()


def match_model_value(requested: str, choices: list[tuple[str, str]]) -> str | None:
    target = requested.strip().lower()
    exact = next((value for value, _ in choices if value.lower() == target), None)
    if exact:
        return exact
    explicit = _model_pair(target)
    if not explicit:
        for separator in ("/", ":"):
            if separator in target:
                explicit = tuple(x.strip() for x in target.split(separator, 1))
                break
    for value, name in choices:
        pair = _model_pair(value)
        if explicit and pair == explicit:
            return value
        if not explicit and ((pair and pair[1] == target) or name.lower() == target):
            return value
    return None


def pick_effort_value(requested: str, available: list[str]) -> str:
    target = requested.strip().lower()
    choices = {val.lower(): val for val in available}
    if target in choices:
        return choices[target]
    if target in _EFFORT_ORDER:
        wanted = _EFFORT_ORDER.index(target)
        ranked = [(abs(i - wanted), -i, choices[effort])
                  for i, effort in enumerate(_EFFORT_ORDER) if effort in choices]
        if ranked:
            return min(ranked)[2]
    return requested
