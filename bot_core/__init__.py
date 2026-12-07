"""Shared Python 3.9+ standard-library core primitives for QQ Bot「哈基米」.

Single source of truth for cross-cutting robustness utilities:
- ``safe_primitives``: safe numeric/env coercion, code-fence splitting, bounded LRU/TTL dicts
- ``text_sanitize``: convergent untrusted delimiter/fence/fake-tag neutralization shim (delegates to ``hakimi.infra``)
- ``proc_util``: cross-platform process-tree teardown, non-deadlocking pipe close, UTF-8 PowerShell
- ``sqlite_util``: cross-platform read-only SQLite URIs, standard WAL pragmas, busy-backoff retry
- ``usage_util``: canonical multi-provider token usage normalization
- ``sandbox_sync``: unified locked compiler for ``chat-sandbox/GEMINI.md`` & ``hajimi-chat.md``
"""
