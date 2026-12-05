"""Single-authority per-chat turn scheduler, ambient gate & repeat-chain coordinator.

Replaces the split ws-guard + cc-connect busy state machine with ONE in-process
authority: per-``chat_key`` ``asyncio.Lock`` + native typed pending queue & OneBot
event coalescing + ambient pacing aligned to ``bot.env`` / ``bot_permissions`` +
repeat-chain fast path.
"""
from __future__ import annotations

import asyncio
import collections
import dataclasses
import datetime
import random
import time
from typing import Any, Deque, Dict, List, Optional, Tuple

from hakimi.infra import env as _env
from hakimi.infra import permissions as _perm
import repeat_chain as _rc

from . import onebot as _onebot

TZ_CN = datetime.timezone(datetime.timedelta(hours=8))


def _today_cn() -> str:
    return datetime.datetime.now(TZ_CN).strftime("%Y-%m-%d")


@dataclasses.dataclass
class _PendingItem:
    priority: int
    ts: float
    event: Dict[str, Any]
    meta: Dict[str, Any]


def coalesce_pending_events(
    items: List[_PendingItem],
    *,
    bot_qq_id: str = "",
    max_images: int = 4,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Coalesce queued OneBot v11 events into a single synthetic OneBot v11 event dict."""
    if len(items) == 1:
        return dict(items[0].event), dict(items[0].meta)

    latest = dict(items[-1].event)
    merged_segs: List[Dict[str, Any]] = []
    seen_reply = False
    seen_at_bot = False
    img_count = 0
    fwd_count = 0

    for idx, it in enumerate(items):
        ev = it.event
        raw_msg = ev.get("message")
        if raw_msg is None:
            raw_msg = ev.get("raw_message", "")
        segs = _onebot._normalize_segments(raw_msg)
        sender_name = _onebot.extract_sender_name(ev)
        has_text_or_face = False
        prefix_added = False
        for seg in segs:
            st = str(seg.get("type") or "").strip().lower()
            dt = seg.get("data") if isinstance(seg.get("data"), dict) else {}
            if st == "reply":
                if not seen_reply and str(dt.get("id") or "").strip():
                    merged_segs.insert(0, seg)
                    seen_reply = True
            elif st == "at":
                qq = str(dt.get("qq") or "").strip()
                if bot_qq_id and qq == str(bot_qq_id):
                    if not seen_at_bot:
                        merged_segs.append(seg)
                        seen_at_bot = True
                else:
                    merged_segs.append(seg)
            elif st == "image":
                if img_count < max_images:
                    merged_segs.append(seg)
                    img_count += 1
            elif st == "forward":
                if fwd_count < 2:
                    merged_segs.append(seg)
                    fwd_count += 1
            elif st in ("text", "face", "mface"):
                if not prefix_added and len(items) > 1:
                    sep = "\n" if idx > 0 and merged_segs else ""
                    merged_segs.append({"type": "text", "data": {"text": f"{sep}{sender_name}: "}})
                    prefix_added = True
                merged_segs.append(seg)
                has_text_or_face = True
        if not has_text_or_face and seen_at_bot and idx == len(items) - 1 and not any(
            s.get("type") == "text" and str((s.get("data") or {}).get("text") or "").strip()
            for s in merged_segs
        ):
            merged_segs.append({"type": "text", "data": {"text": "[只@了你]"}})

    latest["message"] = merged_segs
    latest["time"] = int(time.time())
    merged_meta = dict(items[-1].meta)
    # Direct priority wins over ambient if any coalesced item was direct
    if any(not bool(it.meta.get("is_ambient", False)) for it in items):
        merged_meta["is_ambient"] = False
    merged_meta["coalesced_count"] = len(items)
    return latest, merged_meta


class ChatTurnCoordinator:
    """Authoritative concurrency, ambient gate, coalescing & cancellation manager."""

    def __init__(self, *, max_queue_per_chat: int = 8) -> None:
        self._locks: Dict[str, asyncio.Lock] = {}
        self._active_tasks: Dict[str, asyncio.Task] = {}
        self._queues: Dict[str, Deque[_PendingItem]] = {}
        self._max_queue = max(2, int(max_queue_per_chat))

        # Ambient pacing & repeat-chain state (per group_id)
        self._ambient_last_ts: Dict[str, float] = {}
        self._ambient_gap_msgs: Dict[str, int] = {}
        self._ambient_window_ts: Dict[str, Deque[float]] = {}
        self._ambient_daily: Dict[Tuple[str, str], int] = {}
        self._repeat_windows: Dict[str, Deque[Tuple[float, str, Tuple[Any, ...]]]] = {}
        self._repeat_last_sent: Dict[Tuple[str, Tuple[Any, ...]], float] = {}

        # Poke burst coalescing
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
        item = _PendingItem(priority=int(priority), ts=time.time(), event=dict(event), meta=dict(meta or {}))
        if len(q) >= self._max_queue:
            dropped = False
            for idx in range(len(q)):
                if q[idx].priority >= item.priority:
                    del q[idx]
                    dropped = True
                    break
            if not dropped:
                return False
        q.append(item)
        return True

    def pop_coalesced_pending(
        self, chat_key: str, *, bot_qq_id: str = ""
    ) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        """Drain queued events for ``chat_key`` and coalesce into one follow-up OneBot event."""
        q = self._queues.get(chat_key)
        if not q:
            return None
        items = list(q)
        q.clear()
        return coalesce_pending_events(items, bot_qq_id=bot_qq_id)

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
        """Track group message streaks and return the repeatable segment payload when triggered."""
        if not enabled or not group_id or not user_id or user_id == bot_qq_id:
            return None
        sig = _rc.signature(message)
        if sig is None:
            return None
        sig_key, seg_payload = sig
        now = time.time()
        win = self._repeat_windows.setdefault(group_id, collections.deque(maxlen=20))
        while win and (now - win[0][0]) > max(5.0, float(window_secs)):
            win.popleft()
        win.append((now, str(user_id), sig_key))

        users_seen = set()
        for _ts, uid, sk in reversed(win):
            if sk != sig_key:
                break
            users_seen.add(uid)
        if len(users_seen) < max(2, int(min_count)):
            return None

        cd_key = (group_id, sig_key)
        last_sent = self._repeat_last_sent.get(cd_key, 0.0)
        if (now - last_sent) < max(10.0, float(cooldown_secs)):
            return None
        self._repeat_last_sent[cd_key] = now
        if len(self._repeat_last_sent) > 256:
            cutoff = now - max(60.0, float(cooldown_secs))
            self._repeat_last_sent = {k: v for k, v in self._repeat_last_sent.items() if v >= cutoff}
        return seg_payload

    def decide_group_dispatch(
        self,
        *,
        group_id: str,
        user_id: str,
        texts: Dict[str, Any],
        bot_names: Tuple[str, ...] = ("哈基米", "hajimi"),
        listening_cfg: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, str]:
        """Decide whether a group message should trigger a turn (``direct`` / ``ambient`` / ``drop``)."""
        cfg = listening_cfg or {}
        plain = str(texts.get("plain_text") or "").strip()
        mentioned_bot = bool(texts.get("mentioned_bot"))
        replied_to_bot = bool(texts.get("replied_to_bot"))
        mentioned_other = bool(texts.get("mentioned_other"))
        is_meaningful = bool(texts.get("is_meaningful"))

        if not is_meaningful:
            return "drop", "not_meaningful"

        if mentioned_bot:
            self._ambient_gap_msgs[group_id] = 0
            return "direct", "mention"
        if replied_to_bot:
            self._ambient_gap_msgs[group_id] = 0
            return "direct", "reply_to_bot"

        name_wake = bool(cfg.get("name_wakeup", True))
        low = plain.lower()
        if name_wake and plain and not mentioned_other:
            for nm in bot_names:
                n_clean = str(nm or "").strip().lower()
                if n_clean and n_clean in low:
                    self._ambient_gap_msgs[group_id] = 0
                    return "direct", "name_wakeup"

        ambient_on = bool(cfg.get("ambient_listen", True))
        if not ambient_on:
            return "drop", "ambient_disabled"
        if mentioned_other:
            return "drop", "mentioned_other"

        gap = self._ambient_gap_msgs.get(group_id, 0) + 1
        self._ambient_gap_msgs[group_id] = gap
        min_gap = max(1, int(cfg.get("ambient_min_gap_msgs", 3) or 3))
        if gap < min_gap:
            return "drop", "ambient_min_gap"

        now = time.time()
        cooldown = max(5.0, float(cfg.get("ambient_min_gap_secs", 45) or 45))
        if (now - self._ambient_last_ts.get(group_id, 0.0)) < cooldown:
            return "drop", "ambient_cooldown"

        # Rolling window budget (AMBIENT_WINDOW_SECS / AMBIENT_MAX_PER_WINDOW)
        max_per_win = max(0, int(cfg.get("ambient_max_per_window", 4) or 4))
        win_secs = max(60.0, float(cfg.get("ambient_window_secs", 600.0) or 600.0))
        if max_per_win > 0:
            w_dq = self._ambient_window_ts.setdefault(group_id, collections.deque(maxlen=32))
            while w_dq and (now - w_dq[0]) > win_secs:
                w_dq.popleft()
            if len(w_dq) >= max_per_win:
                return "drop", "ambient_window_limit"

        daily_limit = max(0, int(cfg.get("ambient_daily_limit", 60) or 60))
        day_key = _today_cn()
        if daily_limit > 0 and self._ambient_daily.get((group_id, day_key), 0) >= daily_limit:
            return "drop", "ambient_daily_limit"

        if len(plain) < 4 and not texts.get("has_image") and not texts.get("has_forward"):
            return "drop", "ambient_too_short"

        prob = max(0.0, min(1.0, float(cfg.get("ambient_prob", 0.35) or 0.35)))
        if random.random() > prob:
            return "drop", "ambient_prob_skip"

        self._ambient_last_ts[group_id] = now
        self._ambient_gap_msgs[group_id] = 0
        self._ambient_window_ts.setdefault(group_id, collections.deque(maxlen=32)).append(now)
        self._ambient_daily[(group_id, day_key)] = self._ambient_daily.get((group_id, day_key), 0) + 1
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


def resolve_group_listening_config(
    group_id: str,
    *,
    env: Optional[Dict[str, Any]] = None,
    policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Resolve effective listening settings for ``group_id`` aligned to ``bot.env`` & ``bot_permissions``."""
    e = env if isinstance(env, dict) else _env.parse_file()
    defaults: Dict[str, Any] = {
        "ambient_listen": _env.coerce_bool(e.get("GUARD_AMBIENT_LISTEN", "1"), True),
        "ambient_min_gap_secs": _env.safe_float(e.get("AMBIENT_MIN_GAP_SECS"), 45.0, min_val=5.0),
        "ambient_window_secs": _env.safe_float(e.get("AMBIENT_WINDOW_SECS"), 600.0, min_val=60.0),
        "ambient_max_per_window": _env.safe_int(e.get("AMBIENT_MAX_PER_WINDOW"), 4, min_val=0),
        "ambient_min_gap_msgs": _env.safe_int(e.get("GUARD_AMBIENT_MIN_MSGS"), 3, min_val=1),
        "ambient_prob": _env.safe_float(e.get("GUARD_AMBIENT_PROB"), 0.35, min_val=0.0, max_val=1.0),
        "ambient_daily_limit": _env.safe_int(e.get("GUARD_AMBIENT_DAILY_LIMIT"), 60, min_val=0),
        "name_wakeup": True,
        "poke_listen": _env.coerce_bool(e.get("GUARD_POKE_LISTEN", "1"), True),
        "poke_cooldown_secs": _env.safe_float(e.get("GUARD_POKE_COOLDOWN_SECS"), 15.0, min_val=3.0),
        "join_listen": _env.coerce_bool(e.get("GUARD_JOIN_LISTEN", "1"), True),
        "repeat_enabled": _env.coerce_bool(e.get("REPEAT_ENABLED", "1"), True),
        "repeat_min_count": _env.safe_int(e.get("REPEAT_MIN_COUNT"), 2, min_val=2),
        "repeat_window_secs": _env.safe_float(e.get("REPEAT_WINDOW_SECS"), 60.0, min_val=5.0),
        "repeat_cooldown_secs": _env.safe_float(e.get("REPEAT_COOLDOWN_SECS"), 120.0, min_val=10.0),
    }
    try:
        res = _perm.resolve_group_listening(group_id, policy=policy, env_overrides=e)
        vals = res.get("effective_values") or res.get("values") if isinstance(res, dict) else None
        if isinstance(vals, dict):
            for k, v in vals.items():
                if v is not None:
                    defaults[k] = v
            if vals.get("ambient_min_gap_secs") is not None or vals.get("guard_ambient_gap_secs") is not None:
                a_gap = float(vals.get("ambient_min_gap_secs") if vals.get("ambient_min_gap_secs") is not None else defaults["ambient_min_gap_secs"])
                g_gap = float(vals.get("guard_ambient_gap_secs") if vals.get("guard_ambient_gap_secs") is not None else 0.0)
                defaults["ambient_min_gap_secs"] = max(a_gap, g_gap)
            if vals.get("poke_wakeup_cooldown_secs") is not None:
                defaults["poke_cooldown_secs"] = float(vals["poke_wakeup_cooldown_secs"])
            if vals.get("ambient_window_secs") is not None:
                defaults["ambient_window_secs"] = float(vals["ambient_window_secs"])
            if vals.get("join_welcome") is not None:
                defaults["join_listen"] = bool(vals["join_welcome"])
            if vals.get("soft_call_wakeup") is not None:
                defaults["name_wakeup"] = bool(vals["soft_call_wakeup"])
    except Exception:
        pass
    return defaults
