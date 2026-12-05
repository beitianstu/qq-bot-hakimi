#!/usr/bin/env python3
"""Pure per-chat turn scheduler, inbound deduplicator, and same-sender coalescer.

Zero network / asyncio I/O so all queueing, follow-up promotion, micro-debounce,
same-sender coalescing, Turn-ID lease checks, and reconnect survival rules can
be verified deterministically in unit tests.

Security invariants:
- NEVER coalesces across different `user_id`s (strict role/permission isolation).
- NEVER coalesces slash/bang commands (`/` or `!`), repeat-chain offers, or
  group-join notices.
- Soft-call (`autonomous`) items can never escalate a turn to `admin` unless
  merged with an explicit priority message from the exact same admin user.

Standard library only (Python 3.9+).
"""
from __future__ import annotations

import collections
import json
import re
import time
from typing import Any, Callable

from bot_core import turn_envelope

PRIORITY_QUEUE_MAXLEN = 32
INBOUND_DEDUP_MAX_PER_CHAT = 500
ACTIVE_FOLLOWUP_WINDOW_SECS = 15.0
RECONNECT_PRESERVE_MAX_AGE_SECS = 90.0
MAX_COALESCE_MESSAGES = 6
MAX_COALESCE_IMAGES = 4
DM_DEBOUNCE_MAX_TOTAL_SECS = 3.5


class QueuedEvent(tuple):
    """Immutable tuple-compatible queued event carrying attached metadata directly.

    Eliminates ``id(item)`` side-table leaks and CPython address-reuse pollution
    while staying 100% compatible with legacy ``(raw, role)`` / ``(raw, role, True, info)``
    tuple unpacking.
    """

    def __new__(
        cls,
        raw: str,
        role: str = "member",
        is_soft: bool = False,
        soft_info: Any = None,
        *,
        meta: dict[str, Any] | None = None,
    ):
        tup = (raw, role, True, soft_info) if is_soft else (raw, role)
        inst = super().__new__(cls, tup)
        inst.meta = dict(meta or {})
        return inst

    @property
    def raw(self) -> str:
        return self[0]

    @property
    def role(self) -> str:
        return self[1]

    @property
    def is_soft(self) -> bool:
        return len(self) >= 4 and bool(self[2])

    @property
    def soft_info(self) -> Any:
        return self[3] if len(self) >= 4 else None

_CQ_ANY_RE = re.compile(r"\[CQ:([a-zA-Z0-9_]+)(?:,([^\]]*))?\]")
_POKE_MARKER_RE = re.compile(r"^\s*\[QQ戳一戳通知\s+([^\]]+)\]\s*$")
_JOIN_MARKER_RE = re.compile(r"^\s*\[QQ进群通知\s+([^\]]+)\]\s*$")
_CTX_WIRE_ANY_RE = re.compile(r"(?:\r?\n)?\[QQ消息引用转发\s+[^\]]+\]")
_BARE_MENTION_ANY_RE = re.compile(r"(?:\r?\n|\s+)?\[只@了你(?:\s+[^\]]+)?\]")
_ARG_RE = re.compile(
    r'([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s\]]+))'
)


def _strip_internal_markers(text: str) -> str:
    if not text:
        return ""
    s = turn_envelope.strip_turn_envelope(str(text))
    s = _CTX_WIRE_ANY_RE.sub("", s)
    s = _BARE_MENTION_ANY_RE.sub("", s)
    return s.strip()


def _parse_marker_args(raw_args: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _ARG_RE.finditer(raw_args or ""):
        k = m.group(1).strip().lower()
        v = (
            m.group(2)
            if m.group(2) is not None
            else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))
        )
        out[k] = v.strip()
    return out


def _describe_poke_from_marker(text: str) -> str:
    m = _POKE_MARKER_RE.match(str(text or ""))
    if not m:
        return "戳了戳你"
    args = _parse_marker_args(m.group(1))
    act = (args.get("action") or "戳了戳").strip()
    suf = (args.get("suffix") or "").strip()
    base = act if "你" in act else f"{act}你"
    if not suf:
        return base
    if suf.startswith(("的", "，", ",", "。", "！", "!", "？", "?", "~", "～")):
        return f"{base}{suf}"
    return f"{base} {suf}"


def _unescape_cq(text: str) -> str:
    return (
        str(text or "")
        .replace("&#44;", ",")
        .replace("&#91;", "[")
        .replace("&#93;", "]")
        .replace("&amp;", "&")
    )


def _cq_string_to_segments(raw_msg: str) -> list[dict[str, Any]]:
    segs: list[dict[str, Any]] = []
    pos = 0
    s = str(raw_msg or "")
    for m in _CQ_ANY_RE.finditer(s):
        if m.start() > pos:
            chunk = s[pos : m.start()]
            if chunk:
                segs.append({"type": "text", "data": {"text": chunk}})
        ctype = m.group(1).strip().lower()
        params: dict[str, str] = {}
        for part in (m.group(2) or "").split(","):
            if "=" in part:
                k, v = part.split("=", 1)
                k = k.strip()
                if k:
                    params[k] = _unescape_cq(v)
        segs.append({"type": ctype, "data": params})
        pos = m.end()
    if pos < len(s):
        tail = s[pos:]
        if tail:
            segs.append({"type": "text", "data": {"text": tail}})
    return segs


def _event_segments(obj: dict[str, Any]) -> list[dict[str, Any]]:
    msg = obj.get("message")
    if isinstance(msg, list):
        return [s for s in msg if isinstance(s, dict)]
    if isinstance(msg, str):
        return _cq_string_to_segments(msg)
    return []


def _image_dedup_key(seg: dict[str, Any]) -> str:
    dt = seg.get("data") or {}
    if not isinstance(dt, dict):
        return ""
    for k in ("file_unique", "file", "file_id", "url"):
        v = str(dt.get(k) or "").strip()
        if v:
            return f"{seg.get('type', 'image')}:{v}"
    return ""


def _infer_meta_from_raw(
    raw: str,
    role: str = "member",
    is_soft: bool = False,
    soft_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Best-effort metadata fallback when an item was queued directly without meta."""
    meta: dict[str, Any] = {
        "uid": "",
        "mid": "",
        "ref_mid": "",
        "ts": int(time.time()),
        "enqueued_ts": time.time(),
        "addr": not is_soft and role in ("admin", "member"),
        "soft": bool(is_soft),
        "is_cmd": False,
        "is_repeat": False,
        "is_poke": False,
        "is_join": False,
        "is_followup": False,
        "bare_mention": False,
        "reply_id": "",
        "forward_ids": [],
        "poke_description": "",
        "plain_text": "",
        "has_image": False,
        "info": soft_info,
    }
    try:
        obj = json.loads(raw)
    except Exception:
        return meta
    if not isinstance(obj, dict):
        return meta
    meta["uid"] = str(obj.get("user_id") or "").strip()
    mid = obj.get("message_id")
    if mid is not None and str(mid).strip() not in ("", "0"):
        meta["mid"] = str(mid).strip()
    try:
        ev_ts = int(obj.get("time") or 0)
        if ev_ts > 0:
            meta["ts"] = ev_ts
    except (TypeError, ValueError):
        pass

    segs = _event_segments(obj)
    texts: list[str] = []
    for s in segs:
        st = str(s.get("type") or "").strip().lower()
        dt = s.get("data") or {}
        if not isinstance(dt, dict):
            continue
        if st == "text":
            t = str(dt.get("text") or "")
            if _POKE_MARKER_RE.match(t):
                meta["is_poke"] = True
                meta["addr"] = True
                meta["poke_description"] = _describe_poke_from_marker(t)
                continue
            if _JOIN_MARKER_RE.match(t):
                meta["is_join"] = True
                meta["addr"] = True
                continue
            cleaned = _strip_internal_markers(t)
            if cleaned:
                texts.append(cleaned)
        elif st == "image":
            meta["has_image"] = True
        elif st == "reply" and not meta["reply_id"]:
            rid = str(dt.get("id") or "").strip()
            if rid:
                meta["reply_id"] = rid
        elif st == "forward":
            fid = str(dt.get("id") or dt.get("res_id") or dt.get("resid") or "").strip()
            if fid and fid not in meta["forward_ids"] and len(meta["forward_ids"]) < 3:
                meta["forward_ids"].append(fid)

    plain = " ".join(texts).strip()
    meta["plain_text"] = plain
    if plain[:1] in ("/", "!"):
        meta["is_cmd"] = True
    if role == "autonomous" and not is_soft and not meta["is_join"] and not meta["is_poke"]:
        meta["is_repeat"] = True
    return meta


def coalesce_onebot_events(
    batch: list[tuple[str, dict[str, Any]]],
    *,
    max_images: int = MAX_COALESCE_IMAGES,
    bot_qq_id: str = "",
) -> tuple[str, dict[str, Any]]:
    """Coalesce multiple consecutive OneBot events from the SAME user into one event.

    Preserves text order (newline-joined), image/file/record attachments (capped
    at `max_images`), reply/forward references, addressing status, and causal
    watermark (`mid` / `ref_mid` / `mids`).
    """
    if len(batch) == 1:
        return batch[0][0], dict(batch[0][1])

    parsed: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for raw, meta in batch:
        try:
            obj = json.loads(raw)
        except Exception:
            obj = {}
        if not isinstance(obj, dict):
            obj = {}
        parsed.append((obj, dict(meta)))

    # Prefer the latest real (non-synthetic) event as base envelope; fall back to last
    base_obj = dict(parsed[-1][0])
    for obj, meta in reversed(parsed):
        if obj and not meta.get("is_poke") and not meta.get("is_join"):
            base_obj = dict(obj)
            break

    is_group = str(base_obj.get("message_type") or "").strip().lower() == "group" or bool(
        base_obj.get("group_id")
    )
    bot_id = str(bot_qq_id or "").strip()

    merged_mids: list[str] = []
    latest_mid = ""
    latest_real_mid = ""
    first_ref_mid = ""
    max_ts = 0
    any_addr = False
    any_soft = False
    any_non_bare_content = False
    reply_id = ""
    reply_seg: dict[str, Any] | None = None
    forward_ids: list[str] = []
    forward_segs: list[dict[str, Any]] = []
    seen_fwd_seg_ids: set[str] = set()
    media_segs: list[dict[str, Any]] = []
    seen_img_keys: set[str] = set()
    img_count = 0
    text_lines: list[str] = []
    mention_bot_present = False
    other_at_segs: list[dict[str, Any]] = []
    seen_other_at: set[str] = set()
    poke_lines_seen: set[str] = set()

    for obj, meta in parsed:
        mid = str(meta.get("mid") or obj.get("message_id") or "").strip()
        if mid and mid != "0":
            latest_mid = mid
            if mid not in merged_mids:
                merged_mids.append(mid)
            if not meta.get("is_poke") and not meta.get("is_join"):
                latest_real_mid = mid
        # Preserve the FIRST real ref_mid (before this burst) as causal anchor!
        ref = str(meta.get("ref_mid") or "").strip()
        if ref and not first_ref_mid:
            first_ref_mid = ref
        try:
            t_i = int(meta.get("ts") or obj.get("time") or 0)
            if t_i > max_ts:
                max_ts = t_i
        except (TypeError, ValueError):
            pass
        if meta.get("addr"):
            any_addr = True
        if meta.get("soft"):
            any_soft = True
        if meta.get("reply_id") and not reply_id:
            reply_id = str(meta["reply_id"]).strip()
        for fid in meta.get("forward_ids") or ():
            fs = str(fid or "").strip()
            if fs and fs not in forward_ids and len(forward_ids) < 3:
                forward_ids.append(fs)

        if meta.get("is_poke"):
            desc = str(meta.get("poke_description") or "").strip()
            if not desc:
                for seg in _event_segments(obj):
                    if seg.get("type") == "text":
                        txt = str((seg.get("data") or {}).get("text") or "")
                        if _POKE_MARKER_RE.match(txt):
                            desc = _describe_poke_from_marker(txt)
                            break
            line = f"（刚才{desc or '戳了戳你'}）"
            if line not in poke_lines_seen:
                poke_lines_seen.add(line)
                text_lines.append(line)
                any_non_bare_content = True
            any_addr = True
            mention_bot_present = True
            continue

        msg_text_parts: list[str] = []
        for seg in _event_segments(obj):
            st = str(seg.get("type") or "").strip().lower()
            dt = seg.get("data") or {}
            if not isinstance(dt, dict):
                continue
            if st == "text":
                raw_t = str(dt.get("text") or "")
                if _POKE_MARKER_RE.match(raw_t):
                    desc = _describe_poke_from_marker(raw_t)
                    line = f"（刚才{desc}）"
                    if line not in poke_lines_seen:
                        poke_lines_seen.add(line)
                        text_lines.append(line)
                        any_non_bare_content = True
                    continue
                cleaned_t = _strip_internal_markers(raw_t)
                if cleaned_t:
                    msg_text_parts.append(cleaned_t)
            elif st == "at":
                qq = str(dt.get("qq") or "").strip()
                if bot_id and qq == bot_id:
                    mention_bot_present = True
                    any_addr = True
                elif qq and qq not in seen_other_at:
                    seen_other_at.add(qq)
                    other_at_segs.append(seg)
            elif st == "reply":
                rid = str(dt.get("id") or "").strip()
                if rid:
                    if not reply_id:
                        reply_id = rid
                    if reply_seg is None:
                        reply_seg = seg
            elif st == "forward":
                fid = str(
                    dt.get("id") or dt.get("res_id") or dt.get("resid") or dt.get("message_id") or ""
                ).strip()
                if fid:
                    if fid not in forward_ids and len(forward_ids) < 3:
                        forward_ids.append(fid)
                    if fid not in seen_fwd_seg_ids and len(forward_segs) < 3:
                        seen_fwd_seg_ids.add(fid)
                        forward_segs.append(seg)
                        any_non_bare_content = True
            elif st == "image":
                ikey = _image_dedup_key(seg)
                if ikey and ikey in seen_img_keys:
                    continue
                if img_count < max(1, int(max_images)):
                    if ikey:
                        seen_img_keys.add(ikey)
                    media_segs.append(seg)
                    img_count += 1
                    any_non_bare_content = True
            elif st in ("face", "mface"):
                media_segs.append(seg)
                any_non_bare_content = True
            elif st in ("record", "file"):
                media_segs.append(seg)
                any_non_bare_content = True

        joined_msg_txt = "".join(msg_text_parts).strip()
        if joined_msg_txt:
            text_lines.append(joined_msg_txt)
            any_non_bare_content = True

    out_segs: list[dict[str, Any]] = []
    if reply_seg is not None:
        out_segs.append(reply_seg)
    if is_group and (mention_bot_present or any_addr) and bot_id:
        out_segs.append({"type": "at", "data": {"qq": bot_id}})
    out_segs.extend(other_at_segs)
    out_segs.extend(media_segs)
    out_segs.extend(forward_segs)

    # Only keep bare_mention=True if EVERY item in the burst was a bare mention
    is_bare_only = bool(
        all(m.get("bare_mention") for _, m in parsed) and not any_non_bare_content
    )

    merged_text = "\n".join(text_lines).strip()
    if merged_text:
        out_segs.append({"type": "text", "data": {"text": merged_text}})
    elif is_bare_only:
        out_segs.append({"type": "text", "data": {"text": "[只@了你]"}})

    if max_ts > 0:
        base_obj["time"] = max_ts
    # Use the latest real message_id when available (preserves NapCat message id ordering)
    chosen_mid = latest_real_mid or latest_mid
    if chosen_mid:
        try:
            base_obj["message_id"] = int(chosen_mid)
        except (TypeError, ValueError):
            base_obj["message_id"] = chosen_mid
    base_obj["message"] = out_segs
    base_obj["raw_message"] = merged_text if merged_text else ("[只@了你]" if is_bare_only else "")

    merged_meta: dict[str, Any] = dict(parsed[-1][1])
    merged_meta.update(
        {
            "mid": chosen_mid,
            "ref_mid": first_ref_mid,
            "mids": merged_mids[-turn_envelope.MAX_MERGED_MIDS :],
            "ts": max_ts or int(time.time()),
            "addr": any_addr,
            "soft": (any_soft and not any_addr),
            "reply_id": reply_id,
            "forward_ids": forward_ids,
            "is_poke": False,
            "is_join": False,
            "is_cmd": False,
            "is_repeat": False,
            "bare_mention": is_bare_only,
            "plain_text": merged_text,
            "has_image": img_count > 0,
            "coalesced_count": len(batch),
        }
    )
    return json.dumps(base_obj, ensure_ascii=False), merged_meta


class ChatScheduler:
    """Pure state machine managing per-chat busy leases, dedup, queues, and coalescing."""

    def __init__(
        self,
        *,
        priority_queue_maxlen: int = PRIORITY_QUEUE_MAXLEN,
        inbound_dedup_max: int = INBOUND_DEDUP_MAX_PER_CHAT,
        followup_window_secs: float = ACTIVE_FOLLOWUP_WINDOW_SECS,
        reconnect_preserve_secs: float = RECONNECT_PRESERVE_MAX_AGE_SECS,
        busy_ttl_secs: float = 120.0,
        dm_busy_ttl_secs: float = 900.0,
    ):
        self.priority_queue_maxlen = max(1, int(priority_queue_maxlen))
        self.inbound_dedup_max = max(16, int(inbound_dedup_max))
        self.followup_window_secs = max(0.0, float(followup_window_secs))
        self.reconnect_preserve_secs = max(0.0, float(reconnect_preserve_secs))
        self.busy_ttl_secs = float(busy_ttl_secs)
        self.dm_busy_ttl_secs = float(dm_busy_ttl_secs)

        # Exposed collections (compatible with GuardBridge & existing tests)
        self.busy_chats: dict[str, float] = {}
        self.active_turn_role: dict[str, str] = {}
        self.active_turn_is_global_admin: dict[str, bool] = {}
        self.active_turn_tid: dict[str, int] = {}
        self.active_turn_sender: dict[str, dict[str, Any]] = {}
        self.last_priority_sender: dict[str, dict[str, Any]] = {}
        self.priority_queues: dict[str, collections.deque] = collections.defaultdict(
            collections.deque
        )
        self.latest_ambient: dict[str, tuple] = {}

        # Internal state (no id(item) side-table; metadata travels on QueuedEvent)
        self._seen_inbound_mids: dict[str, collections.OrderedDict] = {}
        self._last_real_mid: dict[str, str] = {}
        self.pending_debounce: dict[str, dict[str, Any]] = {}
        self._tid_seq: int = 0

    # ------------------------------------------------------------------
    # Inbound deduplication & causal message anchor
    # ------------------------------------------------------------------

    def is_duplicate_inbound(
        self,
        chat_key: str,
        message_id: Any,
        *,
        sender_id: Any = "",
        content_sig: Any = "",
        now: float | None = None,
    ) -> bool:
        """Return True if this exact inbound `(message_id, sender_id, content_sig)` was already seen.

        Including `sender_id` and a compact content signature protects against
        placeholder or colliding message IDs while catching genuine NapCat WS
        duplicate deliveries (which have identical message_id, sender, and payload).
        """
        mid = str(message_id or "").strip()
        if not chat_key or not mid or mid == "0":
            return False
        key = (mid, str(sender_id or "").strip(), str(content_sig or ""))
        ts = time.time() if now is None else float(now)
        book = self._seen_inbound_mids.setdefault(chat_key, collections.OrderedDict())
        if key in book:
            book.move_to_end(key)
            return True
        book[key] = ts
        while len(book) > self.inbound_dedup_max:
            book.popitem(last=False)
        return False

    def note_real_message(self, chat_key: str, message_id: Any) -> str:
        """Record a real upstream message_id and return the PREVIOUS real mid as anchor."""
        prev = self._last_real_mid.get(chat_key, "")
        mid = str(message_id or "").strip()
        if chat_key and mid and mid != "0":
            self._last_real_mid[chat_key] = mid
        return prev

    def get_last_real_mid(self, chat_key: str) -> str:
        return self._last_real_mid.get(chat_key, "")

    # ------------------------------------------------------------------
    # Turn lease & Turn-ID lifecycle
    # ------------------------------------------------------------------

    def next_tid(self) -> int:
        self._tid_seq += 1
        return self._tid_seq

    def is_chat_busy(self, chat_key: str, now: float | None = None) -> bool:
        ts = self.busy_chats.get(chat_key)
        if ts is None:
            return False
        cur = time.time() if now is None else float(now)
        ttl = self.dm_busy_ttl_secs if chat_key.startswith("dm:") else self.busy_ttl_secs
        if cur - ts > ttl:
            self.release_busy(chat_key)
            return False
        return True

    def mark_busy(
        self,
        chat_key: str,
        *,
        actor_role: str = "member",
        is_global_admin: bool = False,
        tid: int = 0,
        sender_uid: str = "",
        was_priority: bool = False,
        bare_mention: bool = False,
        now: float | None = None,
    ) -> None:
        cur = time.time() if now is None else float(now)
        self.busy_chats[chat_key] = cur
        self.active_turn_role[chat_key] = actor_role
        self.active_turn_is_global_admin[chat_key] = bool(is_global_admin and actor_role == "admin")
        if tid > 0:
            self.active_turn_tid[chat_key] = int(tid)
        if sender_uid:
            entry = {
                "uid": str(sender_uid),
                "ts": cur,
                "priority": bool(was_priority),
                "bare_mention": bool(bare_mention),
                "role": actor_role,
                "is_global_admin": bool(is_global_admin and actor_role == "admin"),
            }
            self.active_turn_sender[chat_key] = entry
            if was_priority:
                self.last_priority_sender[chat_key] = dict(entry)

    def should_accept_done(self, chat_key: str, tid: Any = 0, *, strict: bool = False) -> bool:
        """Verify Turn-ID on UDP done signal; reject stale/mismatched tid."""
        try:
            got_tid = int(tid or 0)
        except (TypeError, ValueError):
            got_tid = 0
        active_tid = int(self.active_turn_tid.get(chat_key, 0) or 0)
        if got_tid <= 0:
            if strict and active_tid > 0:
                return False
            return True
        if active_tid > 0 and got_tid != active_tid:
            return False
        return True

    def release_busy(self, chat_key: str) -> None:
        self.busy_chats.pop(chat_key, None)
        self.active_turn_role.pop(chat_key, None)
        self.active_turn_is_global_admin.pop(chat_key, None)
        self.active_turn_tid.pop(chat_key, None)
        self.active_turn_sender.pop(chat_key, None)

    # ------------------------------------------------------------------
    # Active-sender follow-up protection (prevents latest_ambient overwrite)
    # ------------------------------------------------------------------

    def is_active_sender_followup(
        self,
        chat_key: str,
        uid: str,
        *,
        has_image: bool = False,
        has_forward: bool = False,
        plain_text: str = "",
        mentioned_other_only: bool = False,
        low_signal: bool = False,
        now: float | None = None,
    ) -> bool:
        """True if `uid` is sending a meaningful continuation right after addressing the bot."""
        if not chat_key.startswith("g:") or not uid or self.followup_window_secs <= 0:
            return False
        if mentioned_other_only:
            return False
        if not has_image and not has_forward:
            if not str(plain_text or "").strip() or low_signal:
                return False

        cur = time.time() if now is None else float(now)
        uid_s = str(uid).strip()

        # 1. Currently running busy turn was triggered by this exact user (priority)
        act = self.active_turn_sender.get(chat_key)
        if act and act.get("uid") == uid_s and act.get("priority"):
            win = (
                self.followup_window_secs * 1.5
                if act.get("bare_mention")
                else self.followup_window_secs
            )
            if (cur - float(act.get("ts") or 0.0)) <= win:
                return True

        # 2. Recent priority turn (just finished) was triggered by this exact user
        last_p = self.last_priority_sender.get(chat_key)
        if last_p and last_p.get("uid") == uid_s:
            win = (
                self.followup_window_secs * 1.5
                if last_p.get("bare_mention")
                else self.followup_window_secs
            )
            if (cur - float(last_p.get("ts") or 0.0)) <= win:
                return True

        # 3. Same user already has a queued priority item waiting in priority_queues
        pq = self.priority_queues.get(chat_key)
        if pq:
            for item in reversed(pq):
                if isinstance(item, tuple) and len(item) >= 4 and item[2]:
                    continue  # ignore soft-call items
                meta = self.get_item_meta(item)
                if meta.get("uid") == uid_s and not meta.get("is_cmd") and not meta.get("is_join"):
                    return True
        return False

    # ------------------------------------------------------------------
    # Priority queue management with smart overflow & metadata tracking
    # ------------------------------------------------------------------

    def get_item_meta(self, item: Any) -> dict[str, Any]:
        if isinstance(item, QueuedEvent):
            return dict(item.meta)
        if isinstance(item, tuple):
            if len(item) >= 4:
                return _infer_meta_from_raw(item[0], role=item[1], is_soft=bool(item[2]), soft_info=item[3])
            if len(item) >= 2:
                return _infer_meta_from_raw(item[0], role=item[1])
        return _infer_meta_from_raw(str(item))

    def enqueue_priority(
        self,
        chat_key: str,
        item: tuple,
        meta: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Append to priority queue with bounded cap and soft-call-first eviction.

        Returns the evicted item's metadata dict if overflow occurred, else None.
        """
        cur = time.time() if now is None else float(now)
        pq = self.priority_queues[chat_key]
        evicted_meta: dict[str, Any] | None = None

        while len(pq) >= self.priority_queue_maxlen:
            # Prefer evicting oldest soft-call before real @bot / reply / poke / command
            evict_idx = None
            for idx, existing in enumerate(pq):
                if isinstance(existing, tuple) and len(existing) >= 4 and existing[2]:
                    evict_idx = idx
                    break
            if evict_idx is None:
                for idx, existing in enumerate(pq):
                    em = self.get_item_meta(existing)
                    if em.get("is_followup"):
                        evict_idx = idx
                        break
            if evict_idx is None:
                evict_idx = 0
            evicted = pq[evict_idx]
            del pq[evict_idx]
            evicted_meta = self.get_item_meta(evicted)

        stored_meta = dict(meta or {})
        stored_meta.setdefault("enqueued_ts", cur)
        if isinstance(item, QueuedEvent):
            merged = dict(item.meta)
            merged.update(stored_meta)
            q_item = QueuedEvent(
                item.raw,
                item.role,
                is_soft=item.is_soft,
                soft_info=item.soft_info,
                meta=merged,
            )
        elif isinstance(item, tuple):
            if len(item) >= 4:
                q_item = QueuedEvent(
                    item[0], item[1], is_soft=bool(item[2]), soft_info=item[3], meta=stored_meta
                )
            elif len(item) >= 2:
                q_item = QueuedEvent(item[0], item[1], meta=stored_meta)
            else:
                q_item = QueuedEvent(str(item[0]) if item else "", "member", meta=stored_meta)
        else:
            q_item = QueuedEvent(str(item), "member", meta=stored_meta)
        pq.append(q_item)
        return evicted_meta

    def _can_coalesce_pair(
        self, head_meta: dict[str, Any], next_meta: dict[str, Any]
    ) -> bool:
        """Strict same-sender, non-command, non-join, non-repeat coalescing rule."""
        for m in (head_meta, next_meta):
            if m.get("is_cmd") or m.get("is_join") or m.get("is_repeat"):
                return False
        uid1 = str(head_meta.get("uid") or "").strip()
        uid2 = str(next_meta.get("uid") or "").strip()
        if not uid1 or uid1 != uid2:
            return False
        return True

    def pop_next_priority_batch(
        self,
        chat_key: str,
        *,
        soft_on: bool = True,
        amb_on: bool = True,
        ambient_allow_fn: Callable[[str, Any], bool] | None = None,
        record_skipped_fn: Callable[[Any], None] | None = None,
        is_global_admin_fn: Callable[[str, str], bool] | None = None,
        max_images: int = MAX_COALESCE_IMAGES,
        bot_qq_id: str = "",
    ) -> tuple[str, str, bool, dict[str, Any]] | None:
        """Pop the next eligible priority item and coalesce consecutive same-sender items.

        Returns `(raw, actor_role, is_global_admin, meta)` or `None` if queue empty.
        """
        pq = self.priority_queues.get(chat_key)
        if not pq:
            return None

        head_raw = ""
        head_role = "member"
        head_soft = False
        head_meta: dict[str, Any] = {}
        found = False

        while pq:
            item = pq.popleft()
            meta = dict(item.meta) if isinstance(item, QueuedEvent) else None
            is_soft_queued = False
            soft_info = None
            if isinstance(item, tuple):
                if len(item) >= 4:
                    raw, role, is_soft_queued, soft_info = (
                        item[0],
                        item[1],
                        bool(item[2]),
                        item[3],
                    )
                else:
                    raw, role = item[0], item[1]
            else:
                raw, role = str(item), "member"

            if not meta:
                meta = _infer_meta_from_raw(raw, role=role, is_soft=is_soft_queued, soft_info=soft_info)
            if is_soft_queued:
                role = "autonomous"
                if not soft_on:
                    allow = bool(
                        amb_on and ambient_allow_fn is not None and ambient_allow_fn(chat_key, soft_info)
                    )
                    if not allow:
                        if record_skipped_fn is not None:
                            record_skipped_fn(soft_info)
                        continue
            head_raw, head_role, head_soft, head_meta = raw, role, is_soft_queued, meta
            found = True
            break

        if not found:
            return None

        batch: list[tuple[str, dict[str, Any]]] = [(head_raw, head_meta)]
        eff_role = head_role
        eff_soft = head_soft

        # Greedily coalesce consecutive queued items from the EXACT SAME user
        while pq and len(batch) < MAX_COALESCE_MESSAGES:
            nxt = pq[0]
            nxt_is_soft = bool(isinstance(nxt, tuple) and len(nxt) >= 4 and nxt[2])
            nxt_role = (
                "autonomous"
                if nxt_is_soft
                else (nxt[1] if isinstance(nxt, tuple) and len(nxt) >= 2 else "member")
            )
            nxt_raw = nxt[0] if isinstance(nxt, tuple) else str(nxt)
            nxt_meta = dict(nxt.meta) if isinstance(nxt, QueuedEvent) and nxt.meta else None
            if nxt_meta is None:
                nxt_meta = _infer_meta_from_raw(
                    nxt_raw,
                    role=nxt_role,
                    is_soft=nxt_is_soft,
                    soft_info=(nxt[3] if nxt_is_soft else None),
                )
            if not self._can_coalesce_pair(head_meta, nxt_meta):
                break
            if nxt_is_soft and not soft_on and not amb_on:
                # Drop disabled soft-call from same sender? No, let explicit turn handle it or keep if head is explicit
                if eff_soft:
                    break
            pq.popleft()
            batch.append((nxt_raw, nxt_meta))
            # If head was soft-call and next from the SAME user explicitly addressed bot, promote role
            if eff_soft and not nxt_is_soft and nxt_role in ("admin", "member"):
                eff_role = nxt_role
                eff_soft = False
            elif eff_role == "member" and nxt_role == "admin" and not nxt_is_soft:
                eff_role = "admin"

        if len(batch) > 1:
            final_raw, final_meta = coalesce_onebot_events(
                batch, max_images=max_images, bot_qq_id=bot_qq_id
            )
        else:
            final_raw, final_meta = head_raw, dict(head_meta)

        uid = str(final_meta.get("uid") or "").strip()
        is_gadmin = False
        if eff_role == "admin":
            if is_global_admin_fn is not None:
                is_gadmin = bool(is_global_admin_fn(chat_key, uid))
            elif final_meta.get("is_global_admin"):
                is_gadmin = True

        return final_raw, eff_role, is_gadmin, final_meta

    # ------------------------------------------------------------------
    # Micro-debounce (idle bare @bot & idle DM image-only)
    # ------------------------------------------------------------------

    def has_pending_debounce(self, chat_key: str) -> bool:
        return chat_key in self.pending_debounce

    def start_debounce(
        self,
        chat_key: str,
        *,
        kind: str,
        raw: str,
        role: str,
        is_global_admin: bool,
        meta: dict[str, Any],
        now: float | None = None,
    ) -> None:
        cur = time.time() if now is None else float(now)
        self.pending_debounce[chat_key] = {
            "kind": kind,
            "uid": str(meta.get("uid") or "").strip(),
            "role": role,
            "is_global_admin": bool(is_global_admin),
            "first_ts": cur,
            "items": [(raw, dict(meta))],
        }

    def pop_debounce_dispatch(
        self,
        chat_key: str,
        *,
        max_images: int = MAX_COALESCE_IMAGES,
        bot_qq_id: str = "",
    ) -> tuple[str, str, bool, dict[str, Any]] | None:
        slot = self.pending_debounce.pop(chat_key, None)
        if not slot or not slot.get("items"):
            return None
        items = slot["items"]
        if len(items) == 1:
            raw, meta = items[0]
            return raw, slot["role"], bool(slot["is_global_admin"]), dict(meta)
        raw, meta = coalesce_onebot_events(items, max_images=max_images, bot_qq_id=bot_qq_id)
        return raw, slot["role"], bool(slot["is_global_admin"]), meta

    def inspect_debounce_on_incoming(
        self,
        chat_key: str,
        *,
        uid: str,
        raw: str,
        role: str,
        is_global_admin: bool,
        meta: dict[str, Any],
        is_priority_or_dm: bool,
        is_image_only_dm: bool = False,
        max_images: int = MAX_COALESCE_IMAGES,
        bot_qq_id: str = "",
        now: float | None = None,
    ) -> tuple[str, tuple[str, str, bool, dict[str, Any]] | None]:
        """Decide how an incoming message interacts with an active micro-debounce slot.

        Returns `(action, payload)`:
        - `("none", None)`: no pending debounce for `chat_key`.
        - `("extend", None)`: same-user DM image burst extended; caller resets short timer.
        - `("dispatch_merged", (raw, role, is_gadmin, meta))`: coalesced debounced + incoming;
          caller cancels timer and dispatches immediately.
        - `("flush_then_continue", (raw, role, is_gadmin, meta))`: different user's priority
          event or command arrived; caller flushes the debounced item first, then continues
          handling the new event (which will now see chat busy and enqueue cleanly).
        - `("defer_bystander", None)`: bystander ambient chatter in a group while another
          user's bare `@bot` is debouncing; keep debounce running, do not jump ahead.
        """
        slot = self.pending_debounce.get(chat_key)
        if not slot:
            return "none", None

        cur = time.time() if now is None else float(now)
        uid_s = str(uid or "").strip()
        same_user = bool(uid_s and uid_s == slot.get("uid"))
        non_mergeable = bool(meta.get("is_cmd") or meta.get("is_join") or meta.get("is_repeat"))

        if same_user and not non_mergeable:
            # Count images already buffered
            cur_imgs = sum(1 for _, m in slot["items"] if m.get("has_image"))
            if (
                slot.get("kind") == "dm_image"
                and is_image_only_dm
                and cur_imgs < max(1, int(max_images))
                and (cur - float(slot.get("first_ts") or cur)) < DM_DEBOUNCE_MAX_TOTAL_SECS
            ):
                slot["items"].append((raw, dict(meta)))
                return "extend", None

            # Merge debounced event(s) + incoming event and dispatch immediately!
            self.pending_debounce.pop(chat_key, None)
            items = list(slot["items"]) + [(raw, dict(meta))]
            merged_raw, merged_meta = coalesce_onebot_events(
                items, max_images=max_images, bot_qq_id=bot_qq_id
            )
            eff_role = slot["role"]
            eff_gadmin = bool(slot["is_global_admin"])
            if eff_role == "autonomous" and role in ("admin", "member"):
                eff_role = role
                eff_gadmin = bool(is_global_admin)
            elif eff_role == "member" and role == "admin":
                eff_role = "admin"
                eff_gadmin = bool(is_global_admin)
            return "dispatch_merged", (merged_raw, eff_role, eff_gadmin, merged_meta)

        if is_priority_or_dm or non_mergeable:
            flushed = self.pop_debounce_dispatch(
                chat_key, max_images=max_images, bot_qq_id=bot_qq_id
            )
            return "flush_then_continue", flushed

        # Bystander ambient message in group while someone's bare @bot is waiting <=2s
        return "defer_bystander", None

    # ------------------------------------------------------------------
    # Reconnect survival (preserve fresh queued priority messages)
    # ------------------------------------------------------------------

    def on_ws_reconnect(
        self,
        *,
        record_skipped_fn: Callable[[Any], None] | None = None,
        now: float | None = None,
        bot_qq_id: str = "",
    ) -> list[str]:
        """Reset transient busy state on WS reconnect while preserving fresh priority queues.

        Returns list of `chat_key`s that still have fresh queued items ready to drain.
        """
        cur = time.time() if now is None else float(now)
        self.busy_chats.clear()
        self.active_turn_role.clear()
        self.active_turn_is_global_admin.clear()
        self.active_turn_tid.clear()
        self.active_turn_sender.clear()

        # Convert any pending debounces into queued priority items if fresh
        for ck in list(self.pending_debounce.keys()):
            slot = self.pending_debounce.pop(ck, None)
            if not slot or not slot.get("items"):
                continue
            age = max(0.0, cur - float(slot.get("first_ts") or cur))
            if age <= self.reconnect_preserve_secs:
                raw, meta = coalesce_onebot_events(slot["items"], bot_qq_id=bot_qq_id)
                self.enqueue_priority(ck, (raw, slot["role"]), meta=meta, now=slot.get("first_ts"))

        for _amb in self.latest_ambient.values():
            if record_skipped_fn is not None:
                record_skipped_fn(_amb[3])
        self.latest_ambient.clear()

        # Prune stale priority queue entries; keep fresh ones so short WS hiccups never drop @bot!
        ready_chats: list[str] = []
        for ck in list(self.priority_queues.keys()):
            pq = self.priority_queues.get(ck)
            if not pq:
                continue
            kept = collections.deque()
            while pq:
                item = pq.popleft()
                meta = self.get_item_meta(item)
                enq = float(meta.get("enqueued_ts") or cur)
                if self.reconnect_preserve_secs > 0 and (cur - enq) <= self.reconnect_preserve_secs:
                    kept.append(item)
                else:
                    if record_skipped_fn is not None and isinstance(meta.get("info"), dict):
                        record_skipped_fn(meta["info"])
            if kept:
                self.priority_queues[ck] = kept
                ready_chats.append(ck)
            else:
                self.priority_queues.pop(ck, None)
        return ready_chats
