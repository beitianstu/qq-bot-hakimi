"""Single-authority per-chat turn scheduler, ambient gate & repeat-chain coordinator.

Replaces the split ws-guard + cc-connect busy state machine with ONE in-process
authority: per-``chat_key`` ``asyncio.Lock`` + ``bot_core.chat_scheduler`` priority queue
& event coalescing + ambient pacing + repeat-chain fast path.
"""
from __future__ import annotations

import asyncio
import collections
import datetime
import random
import time
from typing import Any, Deque, Dict, List, Optional, Tuple

from bot_core import chat_scheduler as _cs
from hakimi.infra import env as _env
from hakimi.infra import permissions as _perm
import repeat_chain as _rc

TZ_CN = datetime.timezone(datetime.timedelta(hours=8))


def _today_cn() -> str:
    return datetime.datetime.now(TZ_CN).strftime("%Y-%m-%d")


class ChatTurnCoordinator:
    """Authoritative concurrency, ambient gate, coalescing & cancellation manager."""

    def __init__(self, *, max_queue_per_chat: int = 8) -> None:
        self._locks: Dict[str, asyncio.Lock] = {}
        self._active_tasks: Dict[str, asyncio.Task] = {}
        self._queues: Dict[str, Deque[_cs.QueuedEvent]] = {}
        self._max_queue = max(2, int(max_queue_per_chat))

        # Ambient pacing & repeat-chain state (per group_id)
        self._ambient_last_ts: Dict[str, float] = {}
        self._ambient_gap_msgs: Dict[str, int] = {}
        self._ambient_daily: Dict[Tuple[str, str], int] = {}
        self._repeat_windows: Dict[str, Deque[Tuple[float, str, Any]]] = {}
        self._repeat_last_sent: Dict[Tuple[str, Any], float] = {}

        # Poke/join burst coalescing
        self._poke_counts: Dict[Tuple[str, str], Tuple[float, int]] = {}

    def get_lock(self, chat_key: str) -> asyncio.Lock:
        lk = self._locks.get(chat_key)
        if lk is None:
            lk = asyncio.Lock()
            self._locks[chat_key] = lk
        return lk

    def is_busy(self, chat_key: str) -> bool:
        lk = self._locks.get(chat_key)
        return bool(lk is not None and lk.locked())

    def set_active_task(self, chat_key: str, task: Optional[asyncio.Task]) -> None:
        if task is None:
            self._active_tasks.pop(chat_key, None)
        else:
            self._active_tasks[chat_key] = task

    def cancel_active_turn(self, chat_key: str) -> bool:
        """Cancel currently running turn task for ``chat_key`` (used by ``/stop``)."""
        task = self._active_tasks.get(chat_key)
        if task is not None and not task.done():
            task.cancel()
            return True
        return False

    def enqueue_while_busy(
        self,
        chat_key: str,
        event: Dict[str, Any],
        *,
        priority: int = 1,
        meta: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Queue an inbound event arriving while ``chat_key`` is busy."""
        q = self._queues.get(chat_key)
        if q is None:
            q = collections.deque()
            self._queues[chat_key] = q
        item = _cs.QueuedEvent((int(priority), time.time(), event), meta=meta or {})
        if len(q) >= self._max_queue:
            # Drop oldest lower-priority entry if possible
            dropped = False
            for idx in range(len(q)):
                if int(q[idx][0]) >= int(priority):
                    del q[idx]
                    dropped = True
                    break
            if not dropped:
                return False
        q.append(item)
        return True

    def pop_coalesced_pending(self, chat_key: str, *, bot_qq_id: str = "") -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        """Drain queued events for ``chat_key`` and coalesce into one follow-up event."""
        q = self._queues.get(chat_key)
        if not q:
            return None
        items = list(q)
        q.clear()
        if len(items) == 1:
            return items[0][2], dict(items[0].meta)
        batch = [("", it[2]) for it in items]
        _, coalesced = _cs.coalesce_onebot_events(batch, bot_qq_id=bot_qq_id)
        merged_meta = dict(items[-1].meta)
        merged_meta["coalesced_count"] = len(batch)
        return coalesced, merged_meta

    def check_repeat_chain(
        self,
        group_id: str,
        user_id: str,
        message: Any,
        *,
        bot_qq_id: str = "",
        enabled: bool = True,
        min_count: int = 2,
        window_secs: float = 60.0,
        cooldown_secs: float = 120.0,
    ) -> Optional[Any]:
        """Track group message streaks and return the repeatable message payload when triggered."""
        if not enabled or not group_id or not user_id or user_id == bot_qq_id:
            return None
        sig = _rc.signature(message)
        if sig is None:
            return None
        now = time.time()
        win = self._repeat_windows.setdefault(group_id, collections.deque(maxlen=20))
        while win and (now - win[0][0]) > max(5.0, float(window_secs)):
            win.popleft()
        win.append((now, str(user_id), sig))

        # Count distinct consecutive users matching ``sig`` at tail
        users_seen = set()
        for ts, uid, s in reversed(win):
            if s != sig:
                break
            users_seen.add(uid)
        if len(users_seen) < max(2, int(min_count)):
            return None

        cd_key = (group_id, sig)
        last_sent = self._repeat_last_sent.get(cd_key, 0.0)
        if (now - last_sent) < max(10.0, float(cooldown_secs)):
            return None
        self._repeat_last_sent[cd_key] = now
        # Bound cache size
        if len(self._repeat_last_sent) > 256:
            cutoff = now - max(60.0, float(cooldown_secs))
            self._repeat_last_sent = {k: v for k, v in self._repeat_last_sent.items() if v >= cutoff}
        return message

    def decide_group_dispatch(
        self,
        *,
        group_id: str,
        user_id: str,
        texts: Dict[str, Any],
        bot_names: Tuple[str, ...] = ("哈基米", "hajimi"),
        listening_cfg: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, str]:
        """Decide whether a group message should trigger a turn.

        Returns ``(action, reason)`` where ``action`` is ``"direct"``, ``"ambient"``, or ``"drop"``.
        """
        cfg = listening_cfg or {}
        plain = str(texts.get("plain_text") or "").strip()
        mentioned_bot = bool(texts.get("mentioned_bot"))
        replied_to_bot = bool(texts.get("replied_to_bot"))
        mentioned_other = bool(texts.get("mentioned_other"))
        is_meaningful = bool(texts.get("is_meaningful"))

        if not is_meaningful:
            return "drop", "not_meaningful"

        # Direct triggers: @bot or reply to bot
        if mentioned_bot:
            self._ambient_gap_msgs[group_id] = 0
            return "direct", "mention"
        if replied_to_bot:
            self._ambient_gap_msgs[group_id] = 0
            return "direct", "reply_to_bot"

        # Name wakeup (if enabled and not explicitly @ing someone else)
        name_wake = bool(cfg.get("name_wakeup", True))
        low = plain.lower()
        if name_wake and plain and not mentioned_other:
            for nm in bot_names:
                n_clean = str(nm or "").strip().lower()
                if n_clean and n_clean in low:
                    self._ambient_gap_msgs[group_id] = 0
                    return "direct", "name_wakeup"

        # Ambient check
        ambient_on = bool(cfg.get("ambient_enabled", False))
        if not ambient_on:
            return "drop", "ambient_disabled"
        if mentioned_other:
            return "drop", "mentioned_other"

        gap = self._ambient_gap_msgs.get(group_id, 0) + 1
        self._ambient_gap_msgs[group_id] = gap
        min_gap = max(1, int(cfg.get("ambient_min_gap_msgs", 4) or 4))
        if gap < min_gap:
            return "drop", "ambient_min_gap"

        now = time.time()
        cooldown = max(5.0, float(cfg.get("ambient_cooldown_secs", 45) or 45))
        if (now - self._ambient_last_ts.get(group_id, 0.0)) < cooldown:
            return "drop", "ambient_cooldown"

        daily_limit = max(0, int(cfg.get("ambient_daily_limit", 40) or 40))
        day_key = _today_cn()
        if daily_limit > 0 and self._ambient_daily.get((group_id, day_key), 0) >= daily_limit:
            return "drop", "ambient_daily_limit"

        # Signal quality filter for ambient messages
        if len(plain) < 4 and not texts.get("has_image") and not texts.get("has_forward"):
            return "drop", "ambient_too_short"

        prob = float(cfg.get("ambient_prob", 0.25) or 0.25)
        prob = max(0.0, min(1.0, prob))
        if random.random() > prob:
            return "drop", "ambient_prob_skip"

        self._ambient_last_ts[group_id] = now
        self._ambient_gap_msgs[group_id] = 0
        self._ambient_daily[(group_id, day_key)] = self._ambient_daily.get((group_id, day_key), 0) + 1
        # Prune old day entries
        if len(self._ambient_daily) > 128:
            self._ambient_daily = {k: v for k, v in self._ambient_daily.items() if k[1] == day_key}
        return "ambient", "ambient_pass"

    def record_poke(self, chat_key: str, user_id: str, *, cooldown_secs: float = 15.0) -> Tuple[bool, int]:
        """Throttle repeated pokes; returns ``(should_respond, burst_count)``."""
        now = time.time()
        key = (chat_key, str(user_id))
        last_ts, cnt = self._poke_counts.get(key, (0.0, 0))
        if (now - last_ts) < max(3.0, float(cooldown_secs)):
            self._poke_counts[key] = (last_ts, cnt + 1)
            return False, cnt + 1
        self._poke_counts[key] = (now, 1)
        if len(self._poke_counts) > 256:
            self._poke_counts = {k: v for k, v in self._poke_counts.items() if (now - v[0]) < 300.0}
        return True, 1

    def stats(self) -> Dict[str, Any]:
        return {
            "busy_chats": [k for k, lk in self._locks.items() if lk.locked()],
            "queued_counts": {k: len(q) for k, q in self._queues.items() if q},
            "active_tasks": len([t for t in self._active_tasks.values() if not t.done()]),
        }


def resolve_group_listening_config(group_id: str, policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Resolve effective listening settings for ``group_id`` from permissions policy + env defaults."""
    env = _env.parse_file()
    defaults: Dict[str, Any] = {
        "ambient_enabled": _env.coerce_bool(env.get("GROUP_AMBIENT_ENABLED", "0"), False),
        "ambient_prob": float(env.get("GROUP_AMBIENT_PROB", "0.25") or 0.25),
        "ambient_cooldown_secs": float(env.get("GROUP_AMBIENT_COOLDOWN_SECS", "45") or 45),
        "ambient_min_gap_msgs": int(env.get("GROUP_AMBIENT_MIN_GAP_MSGS", "4") or 4),
        "ambient_daily_limit": int(env.get("GROUP_AMBIENT_DAILY_LIMIT", "40") or 40),
        "name_wakeup": _env.coerce_bool(env.get("GROUP_NAME_WAKEUP", "1"), True),
        "poke_wakeup": _env.coerce_bool(env.get("GROUP_POKE_WAKEUP", "1"), True),
        "repeat_enabled": _env.coerce_bool(env.get("REPEAT_ENABLED", "1"), True),
    }
    try:
        pol = policy if isinstance(policy, dict) else _perm.load_policy_snapshot()
        g_entry = (pol.get("groups") or {}).get(str(group_id)) or {}
        if isinstance(g_entry.get("listening"), dict):
            for k, v in g_entry["listening"].items():
                if v is not None:
                    defaults[k] = v
    except Exception:
        pass
    return defaults
