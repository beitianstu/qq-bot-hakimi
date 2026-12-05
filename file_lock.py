"""Compatibility re-export shim -> hakimi.infra.locks."""
from hakimi.infra.locks import (  # noqa: F401
    atomic_replace,
    atomic_write_bytes,
    atomic_write_json,
    atomic_write_text,
    file_lock,
    is_pid_alive,
)
