"""SQLite WAL + FTS5 v2.1 memory engine for the QQ bot (Schema v4).

Zero required external dependencies — built purely on the Python 3 standard library.
Lazy-loads submodules via __getattr__ to prevent circular imports and speed up startup.
"""
from __future__ import annotations

import importlib

__all__ = [
    "anti_feedback",
    "consolidate",
    "continuity",
    "db",
    "embedder",
    "ingest",
    "migrate_v1",
    "quality_gate",
    "retrieve",
    "sleep",
    "tokenizer",
    "wiki",
]

_SUBMODULES = frozenset(__all__)


def __getattr__(name: str):
    if name in _SUBMODULES:
        mod = importlib.import_module(f".{name}", __name__)
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
