"""Layer 0 immutable permission snapshot wrapper & public local-path validator.

Wraps ``bot_permissions`` returning read-only ``MappingProxyType`` snapshots (zero deepcopy
churn on hot paths) while keeping full compatibility with ``bot_permissions.json``.
"""
from __future__ import annotations

import threading
import types
from typing import Any, Mapping, Optional

import bot_permissions as _bp

_snap_lock = threading.Lock()
_cached_policy_obj: Any = None
_cached_snapshot: Optional[Mapping[str, Any]] = None


def _freeze(obj: Any) -> Any:
    if isinstance(obj, dict):
        return types.MappingProxyType({k: _freeze(v) for k, v in obj.items()})
    if isinstance(obj, list):
        return tuple(_freeze(v) for v in obj)
    return obj


def load_policy_snapshot(*, force: bool = False) -> Mapping[str, Any]:
    """Return an immutable snapshot of the active permissions policy."""
    global _cached_policy_obj, _cached_snapshot
    pol = _bp.load_policy(force=force)
    with _snap_lock:
        if not force and _cached_snapshot is not None and _cached_policy_obj is pol:
            return _cached_snapshot
        snap = _freeze(pol)
        _cached_policy_obj = pol
        _cached_snapshot = snap
        return snap


def invalidate_cache() -> None:
    global _cached_policy_obj, _cached_snapshot
    with _snap_lock:
        _cached_policy_obj = None
        _cached_snapshot = None
    _bp.invalidate_cache()


is_safe_local_dir = _bp.is_safe_local_dir
is_allowed = _bp.is_allowed
resolve_capability = _bp.resolve_capability
infer_actor_role = _bp.infer_actor_role
is_group_enabled = _bp.is_group_enabled
get_limits = _bp.get_limits
get_group_admins = _bp.get_group_admins
resolve_group_listening = _bp.resolve_group_listening
VALID_ROLES = _bp.VALID_ROLES
