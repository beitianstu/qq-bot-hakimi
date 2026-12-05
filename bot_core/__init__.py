"""Shared Python 3.9+ standard-library core primitives for QQ Bot「哈基米」.

Single source of truth for cross-cutting robustness & turn-scheduling utilities:
- ``chat_scheduler``: pure per-chat turn scheduler (busy leases, Turn-IDs, dedup, coalescing, debounce)
- ``turn_envelope``: signed Turn Envelope wire protocol between ws-guard and agy-acp-wrapper
- ``safe_primitives``: safe numeric/env coercion, code-fence splitting, UDP IPC, bounded LRU/TTL dicts
- ``text_sanitize``: convergent untrusted delimiter/fence/fake-tag neutralization
- ``proc_util``: cross-platform process-tree teardown, non-deadlocking pipe close, UTF-8 PowerShell
- ``sqlite_util``: cross-platform read-only SQLite URIs, standard WAL pragmas, busy-backoff retry
- ``usage_util``: canonical multi-provider token usage normalization
- ``sandbox_sync``: unified locked compiler for ``chat-sandbox/GEMINI.md`` & ``hajimi-chat.md``
"""
