"""Single-authority per-chat turn scheduler, ambient gate & repeat-chain coordinator.

Replaces the split ws-guard + cc-connect busy state machine with ONE in-process
authority: per-``chat_key`` ``asyncio.Lock`` + native typed pending queue & OneBot
event coalescing + ambient pacing aligned to ``bot.env`` / ``bot_permissions`` +
repeat-chain fast path.
"""
from __future__ import annotations

import asyncio
import collections
from collections.abc import Mapping
import dataclasses
import datetime
import random
import time
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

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


def _derive_coalesce_key(event: Dict[str, Any], meta: Dict[str, Any]) -> Tuple[str, str]:
    """Derive strict ``(user_id, role_bucket)`` coalescing key across normal chat triggers.

    Allows a sender's earlier queued ``ambient`` image/text and follow-up ``direct``/``soft_call``
    question to merge chronologically while NEVER merging across distinct senders (SYS-C1)
    and NEVER merging ``poke`` / ``join`` notices.
    """
    m = meta if isinstance(meta, dict) else {}
    ev = event if isinstance(event, dict) else {}

    notice_type = str(ev.get("notice_type") or "").strip().lower()
    sub_type = str(ev.get("sub_type") or "").strip().lower()
    is_poke = bool(m.get("is_poke")) or (notice_type == "notify" and sub_type == "poke")
    is_join = bool(m.get("is_join")) or (notice_type == "group_increase")
    raw_trigger = str(m.get("trigger_kind") or "").strip().lower()
    if is_poke or is_join or raw_trigger in ("poke", "join"):
        return ()

    existing = m.get("coalesce_key")
    if isinstance(existing, tuple) and len(existing) in (2, 3):
        eu = str(existing[0]).strip()
        er = str(existing[1]).strip().lower()
        et = str(existing[2]).strip().lower() if len(existing) == 3 else ""
        if eu and et not in ("poke", "join"):
            return (eu, er)
        return ()

    uid = str(m.get("user_id") or ev.get("user_id") or "").strip()
    if not uid:
        return ()

    sender = ev.get("sender") if isinstance(ev.get("sender"), dict) else {}
    role_bucket = str(
        m.get("role_bucket") or m.get("actor_role") or sender.get("role") or "member"
    ).strip().lower()

    return (uid, role_bucket)


def coalesce_pending_events(
    items: List[_PendingItem],
    *,
    bot_qq_id: str = "",
    max_images: int = 4,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Coalesce queued OneBot v11 events into a single synthetic OneBot v11 event dict."""
    mids = [
        str(it.event.get("message_id") or "").strip()
        for it in items
        if isinstance(it.event, dict) and str(it.event.get("message_id") or "").strip()
    ]
    if len(items) == 1:
        ev0 = dict(items[0].event)
        m0 = dict(items[0].meta)
        uid0 = str(ev0.get("user_id") or "").strip()
        m0.setdefault("coalesced_sender_ids", [uid0] if uid0 else [])
        m0["coalesced_msg_ids"] = mids
        m0["coalesced_count"] = 1
        m0["is_poke"] = bool(m0.get("is_poke"))
        m0["is_join"] = bool(m0.get("is_join"))
        return ev0, m0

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
            elif st in ("record", "video", "file", "json"):
                merged_segs.append(seg)
            elif st in ("text", "face", "mface"):
                if not prefix_added and len(items) > 1:
                    sep = "\n" if idx > 0 and merged_segs else ""
                    merged_segs.append({"type": "text", "data": {"text": f"{sep}{sender_name}: "}})
                    prefix_added = True
                merged_segs.append(seg)
                has_text_or_face = True
        if not has_text_or_face and seen_at_bot and idx == len(items) - 1 and not any(
            s.get("type") == "text"
            and str((s.get("data") if isinstance(s.get("data"), dict) else {}).get("text") or "").strip()
            for s in merged_segs
        ):
            merged_segs.append({"type": "text", "data": {"text": "[只@了你]"}})

    latest["message"] = merged_segs
    valid_ts = [
        _onebot.sanitize_event_timestamp(it.event.get("time"), 0)
        for it in items
        if isinstance(it.event, dict) and it.event.get("time") is not None
    ]
    valid_ts = [t for t in valid_ts if t > 0]
    latest["time"] = max(valid_ts) if valid_ts else int(time.time())
    merged_meta = dict(items[-1].meta)
    sender_ids = sorted(
        {str(it.event.get("user_id") or "").strip() for it in items if str(it.event.get("user_id") or "").strip()}
    )
    merged_meta["coalesced_sender_ids"] = sender_ids
    merged_meta["coalesced_msg_ids"] = mids
    # Derive is_ambient & is_soft_call explicitly across ALL coalesced items:
    # - True direct beats soft_call and ambient.
    # - soft_call + ambient stays soft_call (NEVER silently promoted to direct!).
    has_direct = any(
        (not bool(it.meta.get("is_ambient", False))) and (not bool(it.meta.get("is_soft_call", False)))
        for it in items
    )
    has_soft = any(
        (not bool(it.meta.get("is_ambient", False))) and bool(it.meta.get("is_soft_call", False))
        for it in items
    )
    merged_meta["is_ambient"] = not (has_direct or has_soft)
    merged_meta["is_soft_call"] = (not has_direct) and has_soft
    merged_meta["is_poke"] = any(bool(it.meta.get("is_poke")) for it in items)
    merged_meta["is_join"] = any(bool(it.meta.get("is_join")) for it in items)
    merged_meta["coalesced_count"] = len(items)
    return latest, merged_meta


class ChatTurnCoordinator:
    """Authoritative concurrency, ambient gate, coalescing & cancellation manager."""

    def __init__(self, *, max_queue_per_chat: int = 8, max_tracked_chats: int = 512) -> None:
        self._locks: Dict[str, asyncio.Lock] = {}
        self._active_tasks: Dict[str, asyncio.Task] = {}
        self._active_loops: Set[str] = set()
        self._queues: Dict[str, Deque[_PendingItem]] = {}
        self._max_queue = max(2, int(max_queue_per_chat))
        self._max_tracked_chats = max(32, int(max_tracked_chats))

        # Ambient pacing & repeat-chain state (per group_id)
        self._ambient_last_ts: Dict[str, float] = {}
        self._ambient_gap_msgs: Dict[str, int] = {}
        self._ambient_silent_streak: Dict[str, int] = {}
        self._ambient_window_ts: Dict[str, Deque[float]] = {}
        self._ambient_daily: Dict[Tuple[str, str], int] = {}
        self._repeat_windows: Dict[str, Deque[Tuple[float, str, Tuple[Any, ...]]]] = {}
        self._repeat_last_sent: Dict[Tuple[str, Tuple[Any, ...]], float] = {}

        # Poke burst coalescing
        self._poke_counts: Dict[Tuple[str, str], Tuple[float, int]] = {}

    def _evict_idle_state(self) -> None:
        """Bounded eviction of idle per-chat lock/queue entries (SYS-M10)."""
        # Always drop empty queues when over budget
        if len(self._queues) > self._max_tracked_chats:
            empty_keys = [
                k for k, q in list(self._queues.items())
                if not q and k not in self._active_loops
            ]
            for k in empty_keys:
                self._queues.pop(k, None)
                if len(self._queues) <= self._max_tracked_chats:
                    break
        if len(self._locks) > self._max_tracked_chats:
            idle_locks = [
                k for k, lk in list(self._locks.items())
                if (not lk.locked())
                and k not in self._active_loops
                and k not in self._active_tasks
                and not self._queues.get(k)
            ]
            for k in idle_locks:
                self._locks.pop(k, None)
                self._queues.pop(k, None)
                if len(self._locks) <= self._max_tracked_chats:
                    break
        # Bound per-group auxiliary maps as well
        for mp in (
            self._ambient_gap_msgs,
            self._ambient_last_ts,
            self._ambient_silent_streak,
            self._ambient_window_ts,
            self._repeat_windows,
        ):
            if len(mp) > self._max_tracked_chats:
                excess = len(mp) - self._max_tracked_chats
                for k in list(mp.keys())[:excess]:
                    mp.pop(k, None)

    def try_claim_loop(self, chat_key: str) -> bool:
        """Synchronously claim chat-loop ownership to eliminate double ``_run_chat_loop`` races (SYS-H7)."""
        ck = str(chat_key or "").strip()
        if not ck or ck in self._active_loops:
            return False
        self._active_loops.add(ck)
        return True

    def release_loop(self, chat_key: str) -> None:
        """Release chat-loop ownership and prune empty/idle state."""
        ck = str(chat_key or "").strip()
        if not ck:
            return
        self._active_loops.discard(ck)
        q = self._queues.get(ck)
        if q is not None and not q:
            self._queues.pop(ck, None)
        self._evict_idle_state()

    def get_lock(self, chat_key: str) -> asyncio.Lock:
        lk = self._locks.get(chat_key)
        if lk is None:
            lk = asyncio.Lock()
            self._locks[chat_key] = lk
            if len(self._locks) > self._max_tracked_chats:
                self._evict_idle_state()
        return lk

    def is_busy(self, chat_key: str) -> bool:
        lk = self._locks.get(chat_key)
        return bool(chat_key in self._active_loops or (lk is not None and lk.locked()))

    def set_active_task(self, chat_key: str, task: Optional[asyncio.Task]) -> None:
        if task is None:
            self._active_tasks.pop(chat_key, None)
        else:
            self._active_tasks[chat_key] = task

    def get_active_task(self, chat_key: str) -> Optional[asyncio.Task]:
        return self._active_tasks.get(str(chat_key or "").strip())

    def has_queued(self, chat_key: str) -> bool:
        q = self._queues.get(str(chat_key or "").strip())
        return bool(q)

    def clear_queue(self, chat_key: str) -> int:
        q = self._queues.pop(str(chat_key or "").strip(), None)
        return len(q) if q else 0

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
            if len(self._queues) > self._max_tracked_chats:
                self._evict_idle_state()
        ev_copy = dict(event)
        meta_copy = dict(meta or {})
        meta_copy["coalesce_key"] = _derive_coalesce_key(ev_copy, meta_copy)
        item = _PendingItem(priority=int(priority), ts=time.time(), event=ev_copy, meta=meta_copy)
        if len(q) >= self._max_queue:
            # SYS-M10: evict lowest-priority (largest numeric priority, oldest tie-break)
            worst_idx = 0
            worst_prio = q[0].priority
            for idx in range(1, len(q)):
                if q[idx].priority > worst_prio:
                    worst_prio = q[idx].priority
                    worst_idx = idx
            if worst_prio >= item.priority:
                del q[worst_idx]
            else:
                return False
        q.append(item)
        return True

    def pop_coalesced_pending(
        self, chat_key: str, *, bot_qq_id: str = ""
    ) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        """Pop highest-priority item + all queued same-(sender,role) items in chronological order (SYS-C1)."""
        q = self._queues.get(chat_key)
        if not q:
            return None
        # Pick highest-priority (smallest numeric priority, FIFO tie-break)
        best_idx = 0
        best_prio = q[0].priority
        for idx in range(1, len(q)):
            if q[idx].priority < best_prio:
                best_prio = q[idx].priority
                best_idx = idx

        first = q[best_idx]
        ck = _derive_coalesce_key(first.event, first.meta)
        if not ck:
            # Poke / join / missing-sender: NEVER coalesce (1-item batch only)
            batch = [first]
            del q[best_idx]
        else:
            matched_indices = [
                i for i in range(len(q))
                if _derive_coalesce_key(q[i].event, q[i].meta) == ck
            ]
            matched_set = set(matched_indices)
            batch = [q[i] for i in matched_indices]
            remaining = [q[i] for i in range(len(q)) if i not in matched_set]
            q.clear()
            q.extend(remaining)

        if not q:
            self._queues.pop(chat_key, None)
        return coalesce_pending_events(batch, bot_qq_id=bot_qq_id)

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
            # Break consecutive repeat streak on any unrepeatable message (URL, @, control token, etc.)
            self._repeat_windows.pop(group_id, None)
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
        soft_call_cues: Tuple[str, ...] = (),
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
            self._ambient_silent_streak[group_id] = 0
            return "direct", "mention"
        if replied_to_bot:
            self._ambient_gap_msgs[group_id] = 0
            self._ambient_silent_streak[group_id] = 0
            return "direct", "reply_to_bot"

        name_wake = bool(cfg.get("name_wakeup", True))
        low = plain.lower()
        if name_wake and plain and not mentioned_other:
            for nm in bot_names:
                n_clean = str(nm or "").strip().lower()
                if n_clean and n_clean in low:
                    self._ambient_gap_msgs[group_id] = 0
                    self._ambient_silent_streak[group_id] = 0
                    return "direct", "name_wakeup"

        soft_wake = bool(cfg.get("soft_call_wakeup", True))
        if soft_wake and soft_call_cues and plain and not mentioned_other:
            for cue in soft_call_cues:
                c_clean = str(cue or "").strip().lower()
                if c_clean and c_clean in low:
                    self._ambient_gap_msgs[group_id] = 0
                    self._ambient_silent_streak[group_id] = 0
                    return "direct", "soft_call_wakeup"

        ambient_on = bool(cfg.get("ambient_listen", True))
        if not ambient_on:
            return "drop", "ambient_disabled"
        if mentioned_other:
            return "drop", "mentioned_other"

        gap = self._ambient_gap_msgs.get(group_id, 0) + 1
        self._ambient_gap_msgs[group_id] = gap
        _raw_min_gap = cfg.get("ambient_min_gap_msgs")
        min_gap = max(1, int(_raw_min_gap)) if _raw_min_gap is not None else 3
        if gap < min_gap:
            return "drop", "ambient_min_gap"

        now = time.time()
        _raw_base_cd = cfg.get("ambient_min_gap_secs")
        base_cooldown = max(5.0, float(_raw_base_cd)) if _raw_base_cd is not None else 45.0
        backoff_on = bool(cfg.get("ambient_backoff", True))
        _raw_max_gap = cfg.get("ambient_max_gap_secs")
        max_gap_secs = max(base_cooldown, float(_raw_max_gap)) if _raw_max_gap is not None else max(base_cooldown, 300.0)
        streak = self._ambient_silent_streak.get(group_id, 0) if backoff_on else 0
        cooldown = min(max_gap_secs, base_cooldown * (2 ** min(streak, 8))) if streak > 0 else base_cooldown
        if (now - self._ambient_last_ts.get(group_id, 0.0)) < cooldown:
            return "drop", "ambient_cooldown"

        # Rolling window budget (0 = unlimited; never clobber 0 with `or default`!)
        _raw_max_win = cfg.get("ambient_max_per_window")
        max_per_win = max(0, int(_raw_max_win)) if _raw_max_win is not None else 4
        _raw_win_secs = cfg.get("ambient_window_secs")
        win_secs = max(60.0, float(_raw_win_secs)) if _raw_win_secs is not None else 600.0
        if max_per_win > 0:
            w_dq = self._ambient_window_ts.setdefault(group_id, collections.deque(maxlen=32))
            while w_dq and (now - w_dq[0]) > win_secs:
                w_dq.popleft()
            if len(w_dq) >= max_per_win:
                return "drop", "ambient_window_limit"

        _raw_daily = cfg.get("ambient_daily_limit")
        daily_limit = max(0, int(_raw_daily)) if _raw_daily is not None else 60
        day_key = _today_cn()
        if daily_limit > 0 and self._ambient_daily.get((group_id, day_key), 0) >= daily_limit:
            return "drop", "ambient_daily_limit"

        if len(plain) < 4 and not texts.get("has_image") and not texts.get("has_forward"):
            return "drop", "ambient_too_short"

        _raw_prob = cfg.get("ambient_prob")
        prob = max(0.0, min(1.0, float(_raw_prob))) if _raw_prob is not None else 0.35
        if prob <= 0.0 or random.random() > prob:
            return "drop", "ambient_prob_skip"

        self._ambient_last_ts[group_id] = now
        self._ambient_gap_msgs[group_id] = 0
        self._ambient_window_ts.setdefault(group_id, collections.deque(maxlen=32)).append(now)
        self._ambient_daily[(group_id, day_key)] = self._ambient_daily.get((group_id, day_key), 0) + 1
        if len(self._ambient_daily) > 128:
            self._ambient_daily = {k: v for k, v in self._ambient_daily.items() if k[1] == day_key}
        return "ambient", "ambient_pass"

    def record_turn_outcome(self, group_id: str, *, is_ambient: bool, is_silent: bool) -> None:
        """Update consecutive-NO_REPLY ambient backoff streak for ``group_id``."""
        gid = str(group_id or "").strip()
        if not gid:
            return
        if is_ambient and is_silent:
            self._ambient_silent_streak[gid] = min(10, self._ambient_silent_streak.get(gid, 0) + 1)
        elif not is_silent:
            self._ambient_silent_streak[gid] = 0

    def can_accept_poke(self, chat_key: str, user_id: str, *, cooldown_secs: float = 15.0) -> bool:
        """Read-only cooldown check before accepting (claiming/enqueueing) a poke event."""
        now = time.time()
        key = (chat_key, str(user_id))
        last_ts, _cnt = self._poke_counts.get(key, (0.0, 0))
        return (now - last_ts) >= max(3.0, float(cooldown_secs))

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
        for _ in range(3):
            try:
                locks_snap = list(self._locks.items())
                loops_snap = list(self._active_loops)
                queues_snap = list(self._queues.items())
                tasks_snap = list(self._active_tasks.values())
                busy = sorted({k for k, lk in locks_snap if lk.locked()} | set(loops_snap))
                queued = {k: len(q) for k, q in queues_snap if q}
                active = sum(1 for t in tasks_snap if not t.done())
                return {
                    "busy_chats": busy,
                    "queued_counts": queued,
                    "active_tasks": active,
                }
            except RuntimeError:
                continue
        return {"busy_chats": [], "queued_counts": {}, "active_tasks": 0}

    get_status = stats


def _unfreeze_mapping(obj: Any) -> Any:
    if isinstance(obj, Mapping):
        return {k: _unfreeze_mapping(v) for k, v in obj.items()}
    if isinstance(obj, tuple):
        return [_unfreeze_mapping(v) for v in obj]
    return obj


def resolve_group_listening_config(
    group_id: str,
    *,
    env: Optional[Dict[str, Any]] = None,
    policy: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Resolve effective listening settings for ``group_id`` aligned to ``bot.env`` & ``bot_permissions``."""
    e = env if isinstance(env, dict) else _env.parse_file()
    defaults: Dict[str, Any] = {
        "ambient_listen": _env.coerce_bool(e.get("GUARD_AMBIENT_LISTEN", "1"), True),
        "ambient_min_gap_secs": _env.safe_float(e.get("AMBIENT_MIN_GAP_SECS"), 45.0, min_val=5.0),
        "ambient_backoff": _env.coerce_bool(e.get("GUARD_AMBIENT_BACKOFF", "1"), True),
        "ambient_max_gap_secs": _env.safe_float(e.get("GUARD_AMBIENT_MAX_GAP_SECS"), 300.0, min_val=10.0),
        "ambient_window_secs": _env.safe_float(e.get("AMBIENT_WINDOW_SECS"), 600.0, min_val=60.0),
        "ambient_max_per_window": _env.safe_int(e.get("AMBIENT_MAX_PER_WINDOW"), 4, min_val=0),
        "ambient_min_gap_msgs": _env.safe_int(e.get("GUARD_AMBIENT_MIN_MSGS"), 3, min_val=1),
        "ambient_prob": _env.safe_float(e.get("GUARD_AMBIENT_PROB"), 0.35, min_val=0.0, max_val=1.0),
        "ambient_daily_limit": _env.safe_int(e.get("GUARD_AMBIENT_DAILY_LIMIT"), 60, min_val=0),
        "name_wakeup": True,
        "soft_call_wakeup": _env.coerce_bool(e.get("GUARD_SOFT_CALL_WAKEUP", "1"), True),
        "poke_listen": _env.coerce_bool(e.get("GUARD_POKE_LISTEN", "1"), True),
        "poke_cooldown_secs": _env.safe_float(e.get("GUARD_POKE_COOLDOWN_SECS"), 15.0, min_val=3.0),
        "join_listen": _env.coerce_bool(e.get("GUARD_JOIN_LISTEN", "1"), True),
        "repeat_enabled": _env.coerce_bool(e.get("REPEAT_ENABLED", "1"), True),
        "repeat_min_count": _env.safe_int(e.get("REPEAT_MIN_COUNT"), 2, min_val=2),
        "repeat_window_secs": _env.safe_float(e.get("REPEAT_WINDOW_SECS"), 60.0, min_val=5.0),
        "repeat_cooldown_secs": _env.safe_float(e.get("REPEAT_COOLDOWN_SECS"), 120.0, min_val=10.0),
    }
    try:
        eff_pol_arg = _unfreeze_mapping(policy) if (policy is not None and not isinstance(policy, dict)) else policy
        res = _perm.resolve_group_listening(group_id, policy=eff_pol_arg, env_overrides=e)
        vals = res.get("effective_values") or res.get("values") if isinstance(res, Mapping) else None
        if isinstance(vals, Mapping):
            for k, v in vals.items():
                if v is not None:
                    defaults[k] = v
            if vals.get("ambient_min_gap_secs") is not None or vals.get("guard_ambient_gap_secs") is not None:
                a_gap = float(vals.get("ambient_min_gap_secs") if vals.get("ambient_min_gap_secs") is not None else defaults["ambient_min_gap_secs"])
                g_gap = float(vals.get("guard_ambient_gap_secs") if vals.get("guard_ambient_gap_secs") is not None else 0.0)
                defaults["ambient_min_gap_secs"] = max(a_gap, g_gap)
            if vals.get("guard_ambient_backoff") is not None:
                defaults["ambient_backoff"] = bool(vals["guard_ambient_backoff"])
            raw_g_max = vals.get("guard_ambient_max_gap_secs")
            if raw_g_max is None:
                eff_pol = policy if isinstance(policy, Mapping) else _perm.load_policy_snapshot()
                groups_map = eff_pol.get("groups") if isinstance(eff_pol, Mapping) else None
                grp_entry = groups_map.get(str(group_id)) if isinstance(groups_map, Mapping) else None
                g_listen = grp_entry.get("listening") if isinstance(grp_entry, Mapping) else None
                if isinstance(g_listen, Mapping):
                    raw_g_max = g_listen.get("guard_ambient_max_gap_secs")
            if raw_g_max is not None:
                defaults["ambient_max_gap_secs"] = max(10.0, float(raw_g_max))
            if vals.get("poke_wakeup_cooldown_secs") is not None:
                defaults["poke_cooldown_secs"] = float(vals["poke_wakeup_cooldown_secs"])
            if vals.get("ambient_window_secs") is not None:
                defaults["ambient_window_secs"] = float(vals["ambient_window_secs"])
            if vals.get("join_welcome") is not None:
                defaults["join_listen"] = bool(vals["join_welcome"])
            if vals.get("soft_call_wakeup") is not None:
                defaults["soft_call_wakeup"] = bool(vals["soft_call_wakeup"])
    except Exception:
        pass
    return defaults
