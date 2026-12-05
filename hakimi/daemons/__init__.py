"""Layer 3 long-running daemons & supervisor for Architecture B.

- ``hakimi.daemons.core``   — pure I/O asyncio QQ engine + Control API (:9820)
- ``hakimi.daemons.worker`` — singleton background worker (memory/sleep/rollover/stickers/GC)
- ``hakimi.daemons.runner`` — 3-process native supervisor helpers
"""

from . import core, runner, worker

__all__ = ["core", "worker", "runner"]
