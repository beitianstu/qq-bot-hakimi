"""Layer 2B: QQ OneBot v11 transport, turn scheduling, prompt assembly & outbound actions.

Strictly unidirectional DAG: depends ONLY on ``hakimi.infra``, ``hakimi.store``,
``memory_engine``, and domain helpers — never imports ``hakimi.acp`` or ``hakimi.daemons``.
"""

from . import actions, onebot, prompt, scheduler

__all__ = ["onebot", "scheduler", "prompt", "actions"]
