"""SQLite WAL + FTS5 v2 memory engine for the QQ bot.

Zero required external dependencies — built purely on the Python 3 standard library.
"""
from __future__ import annotations

import importlib

from . import (
    anti_feedback,
    consolidate,
    continuity,
    db,
    embedder,
    ingest,
    quality_gate,
    retrieve,
    sleep,
    tokenizer,
)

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
    "wiki_export",
]


def __getattr__(name: str):
    # Lazy-load CLI / optional utility modules so `python3 -m ...` emits no RuntimeWarning.
    if name in ("migrate_v1", "wiki_export"):
        mod = importlib.import_module(f".{name}", __name__)
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
