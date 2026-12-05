"""Persistent mapping from cc-connect session IDs to active agy session IDs.

Supports rollover compaction (stage 3) where ``agy-acp-wrapper.py`` swaps a
session to a fresh ``agy`` conversation while keeping cc-connect's original
session ID unchanged.

File format (``data/agy_session_alias.json`` by default, mode ``0o600``):
    {
      "<cc_sid>": {
        "current": "<agy_sid>",
        "agent": "hajimi-chat" | "default",
        "history": ["<previous_sid>", ...],
        "updated_at": 1732800000
      }
    }

Contract-compatible with ``agy_home.referenced_session_ids()``.
Standard library only (+ project's ``file_lock``). Python 3.9+ compatible.
"""

from __future__ import annotations

import json
import math
import os
import re
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import file_lock  # noqa: E402

DEFAULT_ALIAS_FILE = os.path.join(_SCRIPT_DIR, "data", "agy_session_alias.json")
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_VALID_AGENTS = frozenset({"hajimi-chat", "default"})
_THREAD_LOCK = threading.RLock()
_LOCK_TIMEOUT_SECS = 15.0


def is_session_id(value: Any) -> bool:
    """Return True if ``value`` is a canonical UUID string."""
    return isinstance(value, str) and bool(_UUID_RE.fullmatch(value))


def get_alias_file(alias_file: Optional[str] = None) -> str:
    """Resolve the active alias JSON file path."""
    if alias_file is not None and str(alias_file).strip():
        return os.path.abspath(os.path.expanduser(str(alias_file).strip()))
    env_path = os.environ.get("AGY_SESSION_ALIAS_FILE", "").strip()
    if env_path:
        return os.path.abspath(os.path.expanduser(env_path))
    return DEFAULT_ALIAS_FILE


def _lock_path_for(path: str) -> str:
    return path + ".lock"


def _corrupt_backup_path(path: str) -> str:
    ts = int(time.time())
    suffix = f".corrupt-{ts}-{os.getpid()}-{time.time_ns() % 10**6:06d}"
    return path + suffix


def _quarantine_corrupt_file(path: str) -> None:
    """Atomically move an unreadable/corrupt alias file aside; never raises."""
    try:
        if os.path.lexists(path):
            file_lock.atomic_replace(path, _corrupt_backup_path(path))
    except OSError:
        pass


def _load_raw_locked(path: str, *, quarantine_on_corrupt: bool = True) -> Tuple[Dict[str, Any], bool]:
    """Return ``(data_dict, is_corrupt)``."""
    if not os.path.lexists(path):
        return {}, False
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read()
        if not raw.strip():
            if quarantine_on_corrupt:
                _quarantine_corrupt_file(path)
            return {}, True
        data = json.loads(raw)
        if not isinstance(data, dict):
            if quarantine_on_corrupt:
                _quarantine_corrupt_file(path)
            return {}, True
        return data, False
    except Exception:
        if quarantine_on_corrupt:
            _quarantine_corrupt_file(path)
        return {}, True


def _read_data_with_quarantine(path: str) -> Dict[str, Any]:
    if not os.path.lexists(path):
        return {}
    with _THREAD_LOCK:
        with file_lock.file_lock(_lock_path_for(path), exclusive=False, timeout=_LOCK_TIMEOUT_SECS):
            data, is_corrupt = _load_raw_locked(path, quarantine_on_corrupt=False)
        if is_corrupt and os.path.lexists(path):
            with file_lock.file_lock(_lock_path_for(path), exclusive=True, timeout=_LOCK_TIMEOUT_SECS):
                data, _ = _load_raw_locked(path, quarantine_on_corrupt=True)
    return data


def _write_json_atomic_locked(path: str, data: Dict[str, Any]) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    payload = (json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp_path = tempfile.mkstemp(prefix=".agy_alias_", suffix=".tmp", dir=parent or ".")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        file_lock.atomic_replace(tmp_path, path)
        if os.name != "nt":
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _resolve_chain(data: Dict[str, Any], cc_sid: str) -> Tuple[str, Optional[str], int, bool]:
    """Return ``(target_sid, agent_or_None, hops, is_valid_mapping)``."""
    if not is_session_id(cc_sid) or cc_sid not in data:
        return cc_sid, None, 0, False

    cur = cc_sid
    seen = {cur}
    last_agent: Optional[str] = None
    hops = 0
    while cur in data:
        entry = data.get(cur)
        if not isinstance(entry, dict):
            return cc_sid, None, 0, False
        target = entry.get("current")
        if not is_session_id(target):
            return cc_sid, None, 0, False
        raw_agent = str(entry.get("agent") or "").strip()
        if raw_agent in _VALID_AGENTS:
            last_agent = raw_agent
        if target == cur:
            break
        if target in seen:
            # Cycle detected: fall back safely without infinite loop
            return cc_sid, None, 0, False
        seen.add(target)
        cur = target
        hops += 1
    if hops == 0:
        return cc_sid, None, 0, False
    return cur, last_agent, hops, True


def _safe_ts_int(val: Any) -> int:
    if isinstance(val, bool) or val is None:
        return 0
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if math.isfinite(val):
            try:
                return int(val)
            except (ValueError, OverflowError):
                return 0
    return 0


def _extract_rollover_state(entry: Any) -> Dict[str, Any]:
    if not isinstance(entry, dict):
        return {
            "turns_since_rollover": 0,
            "last_rollover_ts": 0,
            "last_ledger_ts": 0,
            "last_rollover_msg_id": "",
            "rollover_due": False,
        }
    last_r_ts = max(0, _safe_ts_int(entry.get("last_rollover_ts")))
    if "last_ledger_ts" in entry:
        last_l_ts = max(0, _safe_ts_int(entry.get("last_ledger_ts")))
    else:
        last_l_ts = last_r_ts
    return {
        "turns_since_rollover": max(0, _safe_ts_int(entry.get("turns_since_rollover"))),
        "last_rollover_ts": last_r_ts,
        "last_ledger_ts": last_l_ts,
        "last_rollover_msg_id": str(entry.get("last_rollover_msg_id") or ""),
        "rollover_due": bool(entry.get("rollover_due")),
    }


def get_rollover_state(cc_sid: str, *, alias_file: Optional[str] = None) -> Dict[str, Any]:
    """Return persisted rollover turn counter & watermarks for ``cc_sid``. Never raises."""
    sid_str = str(cc_sid or "")
    if not is_session_id(sid_str):
        return _extract_rollover_state(None)
    try:
        path = get_alias_file(alias_file)
        data = _read_data_with_quarantine(path)
        return _extract_rollover_state(data.get(sid_str))
    except Exception:
        return _extract_rollover_state(None)


def update_rollover_state(
    cc_sid: str,
    *,
    turns_since_rollover: Optional[int] = None,
    increment_turns: int = 0,
    last_rollover_ts: Optional[int] = None,
    last_ledger_ts: Optional[int] = None,
    last_rollover_msg_id: Optional[str] = None,
    rollover_due: Optional[bool] = None,
    alias_file: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Update persisted rollover turn counter & watermarks for ``cc_sid``. Never raises."""
    if not is_session_id(cc_sid):
        return None
    try:
        path = get_alias_file(alias_file)
        with _THREAD_LOCK:
            with file_lock.file_lock(_lock_path_for(path), exclusive=True, timeout=_LOCK_TIMEOUT_SECS):
                data, _ = _load_raw_locked(path, quarantine_on_corrupt=True)
                existing = dict(data.get(cc_sid)) if isinstance(data.get(cc_sid), dict) else {}
                if not is_session_id(existing.get("current")):
                    existing["current"] = cc_sid
                st = _extract_rollover_state(existing)
                if turns_since_rollover is not None:
                    st["turns_since_rollover"] = max(0, int(turns_since_rollover))
                elif increment_turns:
                    st["turns_since_rollover"] = max(0, st["turns_since_rollover"] + int(increment_turns))
                if last_rollover_ts is not None:
                    st["last_rollover_ts"] = max(0, int(last_rollover_ts))
                if last_ledger_ts is not None:
                    st["last_ledger_ts"] = max(0, int(last_ledger_ts))
                if last_rollover_msg_id is not None:
                    st["last_rollover_msg_id"] = str(last_rollover_msg_id or "")[:64]
                if rollover_due is not None:
                    st["rollover_due"] = bool(rollover_due)

                existing["turns_since_rollover"] = st["turns_since_rollover"]
                existing["last_rollover_ts"] = st["last_rollover_ts"]
                existing["last_ledger_ts"] = st["last_ledger_ts"]
                existing["last_rollover_msg_id"] = st["last_rollover_msg_id"]
                existing["rollover_due"] = st["rollover_due"]
                existing["updated_at"] = int(time.time())
                data[cc_sid] = existing
                _write_json_atomic_locked(path, data)
        return st
    except Exception:
        return None


def resolve(cc_sid: str, *, alias_file: Optional[str] = None) -> Tuple[str, Optional[str]]:
    """Resolve ``cc_sid`` to ``(active_agy_sid, agent_or_None)``.

    Follows multi-hop chains with cycle protection. Returns ``(cc_sid, None)``
    when unmapped or on error. Never raises.
    """
    sid_str = str(cc_sid or "")
    if not is_session_id(sid_str):
        return sid_str, None
    try:
        path = get_alias_file(alias_file)
        data = _read_data_with_quarantine(path)
        target, agent, _hops, ok = _resolve_chain(data, sid_str)
        return (target, agent) if ok else (sid_str, None)
    except Exception:
        return sid_str, None


def record_rollover(
    cc_sid: str,
    new_sid: str,
    agent: str = "hajimi-chat",
    *,
    alias_file: Optional[str] = None,
) -> bool:
    """Persist a rollover mapping ``cc_sid -> new_sid`` with ``agent``.

    Returns True on success, False on invalid IDs / cycle / IO error. Never raises.
    """
    if not is_session_id(cc_sid) or not is_session_id(new_sid):
        return False
    if cc_sid == new_sid:
        return False
    norm_agent = str(agent or "").strip() or "default"
    if norm_agent not in _VALID_AGENTS:
        return False

    try:
        path = get_alias_file(alias_file)
        with _THREAD_LOCK:
            with file_lock.file_lock(_lock_path_for(path), exclusive=True, timeout=_LOCK_TIMEOUT_SECS):
                data, _ = _load_raw_locked(path, quarantine_on_corrupt=True)

                # Reject if new_sid already resolves back to cc_sid (would create a cycle)
                probe_cur = new_sid
                probe_seen = {cc_sid, probe_cur}
                while probe_cur in data:
                    ent = data.get(probe_cur)
                    if not isinstance(ent, dict):
                        break
                    nxt = ent.get("current")
                    if not is_session_id(nxt) or nxt == probe_cur:
                        break
                    if nxt in probe_seen:
                        return False
                    probe_seen.add(nxt)
                    probe_cur = nxt

                existing = data.get(cc_sid) if isinstance(data.get(cc_sid), dict) else {}
                history: List[str] = []
                raw_hist = existing.get("history")
                if isinstance(raw_hist, list):
                    for item in raw_hist:
                        if is_session_id(item) and item not in history:
                            history.append(item)
                prev_cur = existing.get("current")
                if not history:
                    history.append(cc_sid)
                if is_session_id(prev_cur) and prev_cur != new_sid and prev_cur not in history:
                    history.append(prev_cur)

                new_entry: Dict[str, Any] = {
                    "current": new_sid,
                    "agent": norm_agent,
                    "history": history,
                    "updated_at": int(time.time()),
                }
                for meta_key in (
                    "turns_since_rollover",
                    "last_rollover_ts",
                    "last_ledger_ts",
                    "last_rollover_msg_id",
                    "rollover_due",
                ):
                    if meta_key in existing:
                        new_entry[meta_key] = existing[meta_key]
                data[cc_sid] = new_entry
                _write_json_atomic_locked(path, data)
        return True
    except Exception:
        return False


def get_taint(cc_sid: str, *, alias_file: Optional[str] = None) -> List[str]:
    """Return persisted untrusted taint reasons for ``cc_sid`` (empty list if untainted)."""
    sid_str = str(cc_sid or "").strip()
    if not is_session_id(sid_str):
        return []
    try:
        data = _read_data_with_quarantine(get_alias_file(alias_file))
        ent = data.get(sid_str)
        if isinstance(ent, dict) and isinstance(ent.get("untrusted_taint"), list):
            return [str(x) for x in ent["untrusted_taint"] if str(x).strip()]
    except Exception:
        pass
    return []


def set_taint(cc_sid: str, reasons: List[str], *, alias_file: Optional[str] = None) -> bool:
    """Persist untrusted taint reasons for ``cc_sid`` across 30m idle reloads."""
    sid_str = str(cc_sid or "").strip()
    if not is_session_id(sid_str):
        return False
    clean = [str(x).strip() for x in (reasons or []) if str(x).strip()][:16]
    try:
        path = get_alias_file(alias_file)
        with _THREAD_LOCK:
            with file_lock.file_lock(_lock_path_for(path), exclusive=True, timeout=_LOCK_TIMEOUT_SECS):
                data, _ = _load_raw_locked(path, quarantine_on_corrupt=True)
                ent = data.get(sid_str) if isinstance(data.get(sid_str), dict) else {}
                if not clean:
                    if "untrusted_taint" not in ent:
                        return True
                    ent.pop("untrusted_taint", None)
                else:
                    if not ent:
                        ent = {"current": sid_str, "agent": "default", "history": [sid_str]}
                    ent["untrusted_taint"] = clean
                ent["updated_at"] = int(time.time())
                data[sid_str] = ent
                _write_json_atomic_locked(path, data)
        return True
    except Exception:
        return False


def clear_taint(cc_sid: str, *, alias_file: Optional[str] = None) -> bool:
    return set_taint(cc_sid, [], alias_file=alias_file)


def reverse(agy_sid: str, *, alias_file: Optional[str] = None) -> Optional[str]:
    """Look up the root ``cc_sid`` currently mapped to ``agy_sid``, or ``None``. Never raises."""
    sid_str = str(agy_sid or "")
    if not is_session_id(sid_str):
        return None
    try:
        path = get_alias_file(alias_file)
        data = _read_data_with_quarantine(path)
        if not data:
            return None

        # Collect intermediate keys (valid non-self targets referenced by another valid entry)
        intermediate_keys: Set[str] = set()
        for k, entry in data.items():
            if not is_session_id(k) or not isinstance(entry, dict):
                continue
            tgt = entry.get("current")
            if is_session_id(tgt) and tgt != k:
                intermediate_keys.add(tgt)

        best_cc: Optional[str] = None
        best_rank: Optional[Tuple[int, int, int]] = None
        for k, entry in data.items():
            if not is_session_id(k) or not isinstance(entry, dict):
                continue
            resolved_sid, _agent, hops, ok = _resolve_chain(data, k)
            if not ok or resolved_sid != sid_str or resolved_sid == k:
                continue
            is_root = 1 if k not in intermediate_keys else 0
            ts_int = _safe_ts_int(entry.get("updated_at"))
            rank = (is_root, hops, ts_int)
            if best_rank is None or rank >= best_rank:
                best_cc = k
                best_rank = rank
        return best_cc
    except Exception:
        return None
