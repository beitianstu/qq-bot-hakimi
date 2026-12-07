"""V4 prompt assembly, concurrent 4-way pre-processing, security fences & taint tracking.

Depends ONLY on ``hakimi.infra``, ``hakimi.store``, ``user_memory``, and root domain
helpers (``prompt_spec``, ``prompt_diet``, ``skill_cards``, ``qq_actions``). Never imports
``hakimi.acp`` or ``hakimi.daemons`` (media normalization is injected as an async callback).
"""
from __future__ import annotations

import asyncio
import base64
import dataclasses
import datetime
import hashlib
import inspect
import json
import os
import re
import time
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional, Set, Tuple

from hakimi.infra import env as _env
from hakimi.infra import http as _http
from hakimi.infra import permissions as _perm
from hakimi.infra import plugins as _plugins
from hakimi.infra import sanitize as _san
from hakimi.store import messages as _store_msgs
from hakimi.store import sessions as _store_sess
import onebot_common as _onebot_common
import prompt_diet as _prompt_diet
import prompt_spec as _prompt_spec
import qq_actions as _qq_actions
import skill_cards as _skill_cards
import user_memory as _user_memory

from . import onebot as _onebot

TZ_CN = datetime.timezone(datetime.timedelta(hours=8))
MAX_RAW_IMAGE_BYTES = 12 * 1024 * 1024
_REPLY_PREFIX_STRIP_RE = re.compile(r"^(?:\[回复(?:消息)?#[^\[\]]+\]\s*)+")
_CONTEXT_IMAGE_CUE_RE = re.compile(
    r"图|表情|截图|照片|壁纸|头像|立绘|翻译|识别|OCR|看看|看下|这个|这张|那张|上面|刚发|啥意思|什么意思|哪个\s*ai",
    re.IGNORECASE,
)
_ADMIN_DM_MEMORY_CUE_RE = re.compile(
    r"群|谁|记得|印象|档案|上次|之前|昨天|前天|动态|汇总|总结|发生了什么|聊了什么|老梗|偏好|知识页|记忆",
    re.IGNORECASE,
)

NormalizeImageFn = Callable[[bytes], Awaitable[Dict[str, Any]]]


def _should_run_admin_dm_memory(query_text: str) -> bool:
    """Return True iff an Admin DM message asks about group recaps, people, or past memories."""
    q = str(query_text or "").strip()
    if not q:
        return False
    if _ADMIN_DM_MEMORY_CUE_RE.search(q):
        return True
    try:
        from memory_engine import tokenizer as _mem_tok
        now_dt = datetime.datetime.now(TZ_CN)
        intent = _mem_tok.detect_admin_recap_intent(q, known_groups=None, now_dt=now_dt)
        if isinstance(intent, dict) and (intent.get("is_recap") or intent.get("is_cross_group")):
            return True
    except Exception:
        pass
    return False


@dataclasses.dataclass
class PreparedTurn:
    blocks: List[Dict[str, Any]]
    downloaded_images: List[bytes]
    tainted: bool
    taint_reasons: List[str]
    allow_web_search: bool
    stage_ms: Dict[str, int]
    recent_context: List[Dict[str, Any]]
    sender_name: str
    actor_role: str
    is_admin_dm: bool
    plain_text: str
    memory_text: str
    allow_local_tools: bool = False
    peer_uids: List[str] = dataclasses.field(default_factory=list)
    allowed_caps: Set[str] = dataclasses.field(default_factory=set)
    loaded_skills: Set[str] = dataclasses.field(default_factory=set)
    enabled_plugins: Dict[str, bool] = dataclasses.field(default_factory=dict)
    prompt_mode: str = "v4"
    history_watermark_ts: float = 0.0
    history_watermark_msg_id: str = ""
    status_header_params: Dict[str, Any] = dataclasses.field(default_factory=dict)
    attached_image_mids: List[str] = dataclasses.field(default_factory=list)
    emitted_member_entries: List[str] = dataclasses.field(default_factory=list)

    @property
    def untrusted_taint(self) -> List[str]:
        return list(self.taint_reasons) if self.tainted else []

    @property
    def history_watermark(self) -> Tuple[float, str]:
        return (self.history_watermark_ts, self.history_watermark_msg_id)


_ATTR_SENDER_STRIP_RE = re.compile(r"[<>＜＞\"'＂＇\r\n\x00]+")
_ATTR_ID_LEAD_RE = re.compile(r"^[0-9A-Za-z_.-]{1,64}")


def _num_mid(mid: Any) -> Tuple[int, int, str]:
    """Numeric-first sort key for OneBot ``message_id`` values (SYS-M10)."""
    s = str(mid or "").strip()
    digits = s[1:] if s.startswith("-") else s
    if digits and digits.isascii() and digits.isdigit():
        return (0, int(s), s)
    return (1, 0, s)


def _is_row_after_watermark(
    row_ts: float,
    row_mid: str,
    since_ts: float,
    since_msg_id: str,
) -> bool:
    """Return True iff ``(row_ts, row_mid)`` is strictly newer than ``(since_ts, since_msg_id)``."""
    if since_ts <= 0.0:
        return True
    if row_ts > since_ts:
        return True
    if row_ts < since_ts:
        return False
    # Equal timestamp second: break tie strictly by message_id order when available
    if since_msg_id and row_mid:
        if row_mid == since_msg_id:
            return False
        return _num_mid(row_mid) > _num_mid(since_msg_id)
    return False


def _advance_watermark(
    cur_ts: float,
    cur_mid: str,
    cand_ts: float,
    cand_mid: str,
) -> Tuple[float, str]:
    """Monotonically advance ``(ts, msg_id)`` watermark."""
    if cand_ts <= 0.0:
        return (cur_ts, cur_mid)
    cmid = str(cand_mid or "").strip()
    if cand_ts > cur_ts:
        return (float(cand_ts), cmid)
    if cand_ts == cur_ts and cmid:
        if (not cur_mid) or (_num_mid(cmid) > _num_mid(cur_mid)):
            return (float(cand_ts), cmid)
    return (cur_ts, cur_mid)


def _filter_history_rows(
    rows: List[Dict[str, Any]],
    *,
    session_is_fresh: bool = True,
    since_ts: float = 0.0,
    since_msg_id: str = "",
    min_after_ts: float = 0.0,
    cutoff_ts: float = 0.0,
    exclude_msg_ids: Optional[Set[str]] = None,
    max_items: int = 20,
) -> List[Dict[str, Any]]:
    """Apply chronological ordering, future-message cutoff, exclusion IDs, and delta watermark filtering."""
    excl = exclude_msg_ids or set()
    # Deduplicate by message_id (keeping latest entry) while preserving rows without message_id
    deduped: List[Dict[str, Any]] = []
    seen_mids: Dict[str, int] = {}
    for r in rows or ():
        if not isinstance(r, dict):
            continue
        rmid = str(r.get("message_id") or "").strip()
        if rmid:
            if rmid in seen_mids:
                deduped[seen_mids[rmid]] = r
                continue
            seen_mids[rmid] = len(deduped)
        deduped.append(r)

    deduped.sort(key=lambda r: (float(r.get("ts") or 0), _num_mid(r.get("message_id"))))

    filtered: List[Dict[str, Any]] = []
    is_delta = (not session_is_fresh) and (since_ts > 0.0)
    for r in deduped:
        rmid = str(r.get("message_id") or "").strip()
        if rmid and rmid in excl:
            continue
        rts = float(r.get("ts") or 0)
        if min_after_ts > 0.0 and rts <= min_after_ts:
            continue
        if cutoff_ts > 0.0 and rts > cutoff_ts:
            continue
        if is_delta and not _is_row_after_watermark(rts, rmid, since_ts, since_msg_id):
            continue
        filtered.append(r)

    return filtered[-max_items:] if max_items > 0 else filtered


def _format_member_map(
    rows: List[Dict[str, Any]],
    *,
    sender_name: str,
    user_id: str,
    bot_qq_id: str = "",
    max_members: int = 20,
    seen_member_entries: Optional[Set[str]] = None,
    emitted_out: Optional[List[str]] = None,
) -> str:
    """Render concise ``[成员] 昵称(QQ号)、...`` map for group turns aligned with ``prompt_spec.py``."""
    order: List[str] = []
    names: Dict[str, str] = {}
    bot_uid = str(bot_qq_id or "").strip()

    def _add(uid_raw: Any, name_raw: Any) -> None:
        uid = _safe_attr_id(uid_raw)
        if not uid or (bot_uid and uid == bot_uid):
            return
        safe_name = _safe_attr_sender(name_raw or uid, fallback=uid)[:24]
        if uid not in names:
            order.append(uid)
            names[uid] = safe_name
        elif safe_name and safe_name != uid:
            names[uid] = safe_name

    for r in rows:
        if not isinstance(r, dict) or r.get("is_bot"):
            continue
        _add(r.get("user_id"), r.get("sender_name"))
    _add(user_id, sender_name)

    if not order:
        return ""
    entries: List[str] = []
    for uid in order[:max_members]:
        tok = f"{uid}:{names[uid]}"
        if seen_member_entries is not None and tok in seen_member_entries:
            continue
        if emitted_out is not None and tok not in emitted_out:
            emitted_out.append(tok)
        entries.append(f"{names[uid]}({uid})")
    if not entries:
        return ""
    body = _san.neutralize_untrusted_delimiters("、".join(entries))
    return f"[成员] {body}" if body else ""


def render_v4_status_header_safe(*, allow_lookup: bool = True, **kwargs: Any) -> str:
    """Call ``prompt_spec.render_v4_status_header`` passing supported optional kwargs safely."""
    fn = _prompt_spec.render_v4_status_header
    call_kw = dict(kwargs)
    call_kw["allow_lookup"] = bool(allow_lookup)
    try:
        params = inspect.signature(fn).parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if not has_var_kw:
            call_kw = {k: v for k, v in call_kw.items() if k in params}
    except (TypeError, ValueError):
        pass
    return fn(**call_kw)


def _safe_attr_sender(val: Any, fallback: str = "群友") -> str:
    # B-R6 P1-1: Strip attribute-unsafe chars (quotes/angles/fullwidth) BEFORE sanitize_nickname
    # and loop to fixpoint so no post-sanitization deletion can resurrect spoofed tags or 【...】 headers.
    s = "" if val is None else str(val)
    for _ in range(4):
        prev = s
        s = _ATTR_SENDER_STRIP_RE.sub("", s)
        s = _prompt_diet.sanitize_nickname(s, fallback=fallback, max_len=40)
        s = _san.sanitize_untrusted_text(s, single_line=True, max_len=40)
        s = _ATTR_SENDER_STRIP_RE.sub("", s).replace("[", "［").replace("]", "］").strip()
        if s == prev:
            break
    if s:
        s = _prompt_diet.sanitize_nickname(s, fallback=fallback, max_len=40)
        s = _ATTR_SENDER_STRIP_RE.sub("", s).replace("[", "［").replace("]", "］").strip()
    return s or fallback


def _safe_attr_id(val: Any) -> str:
    m = _ATTR_ID_LEAD_RE.match(str(val or "").strip())
    return m.group(0) if m else ""


def _format_hm_safe(ts_val: Any) -> str:
    try:
        iv = int(ts_val or 0)
        if iv <= 0:
            return "--:--"
        return datetime.datetime.fromtimestamp(iv, TZ_CN).strftime("%H:%M")
    except (TypeError, ValueError, OSError, OverflowError):
        return "--:--"


def _build_recent_context(
    rows: List[Dict[str, Any]],
    *,
    limit: int = 12,
    privileged: bool = False,
) -> List[Dict[str, Any]]:
    """Build ``recent_context`` list expected by ``memory_engine.retrieve.retrieve_context``."""
    out: List[Dict[str, Any]] = []
    for r in rows:
        txt = str(r.get("text") or "").strip()
        if not txt:
            continue
        if r.get("is_bot") and _san.is_history_control_text(txt, privileged=privileged):
            continue
        out.append({
            "sender_uid": str(r.get("user_id") or r.get("sender_uid") or ""),
            "sender_name": str(r.get("sender_name") or ""),
            "text": txt[:300],
            "is_bot": bool(r.get("is_bot")),
            "ts": int(r.get("ts") or 0),
        })
    return out[-limit:] if limit > 0 else out


def _format_history_lines(
    rows: List[Dict[str, Any]],
    *,
    include_msg_ids: bool = False,
    max_items: int = 20,
    privileged: bool = False,
) -> str:
    lines: List[str] = []
    for r in rows:
        raw_txt = str(r.get("text") or "").strip()
        if not raw_txt:
            continue
        if r.get("is_bot") and _san.is_history_control_text(raw_txt, privileged=privileged):
            continue
        hm = _format_hm_safe(r.get("ts"))
        sender = _safe_attr_sender(r.get("sender_name") or "群友")[:24]
        uid = _safe_attr_id(r.get("user_id"))
        role_tag = "你" if r.get("is_bot") else (f"{sender}({uid})" if uid else sender)
        safe_mid = _safe_attr_id(r.get("message_id")) if include_msg_ids else ""
        mid_tag = f" [msg_id={safe_mid}]" if safe_mid else ""
        body = _san.sanitize_untrusted_text(raw_txt, single_line=True, max_len=360)
        if body:
            lines.append(f"[{hm}] {role_tag}{mid_tag}: {body}")
    return "\n".join(lines[-max_items:] if max_items > 0 else lines)


def _fetch_and_sync_history_sync(
    napcat: _onebot.NapCatHTTPClient,
    *,
    chat_key: str,
    is_group: bool,
    group_id: str,
    user_id: str,
    bot_qq_id: str,
    count: int = 20,
    runtime_db_path: Optional[str] = None,
    privileged: bool = False,
) -> List[Dict[str, Any]]:
    """Fetch recent NapCat history (best-effort), archive into runtime.db, and return chronological rows."""
    # Over-fetch from NapCat so filtering legacy polluted bot rows never shrinks clean context below `count`
    fetch_cnt = min(max(int(count or 15), 1) * 2, 60)
    try:
        if is_group and group_id:
            raw_msgs = napcat.get_group_msg_history(group_id, count=fetch_cnt)
        elif (not is_group) and user_id:
            raw_msgs = napcat.get_friend_msg_history(user_id, count=min(30, fetch_cnt))
        else:
            raw_msgs = []
    except Exception:
        raw_msgs = []

    if raw_msgs:
        recs: List[Dict[str, Any]] = []
        now_ts = int(time.time())
        for m in raw_msgs:
            if not isinstance(m, dict):
                continue
            mid = str(m.get("message_id") or "").strip()
            if not mid:
                continue
            uid = str(m.get("user_id") or "").strip()
            is_bot = bool(bot_qq_id and uid == bot_qq_id)
            sname = _onebot.extract_sender_name(m)
            tx = _onebot.extract_message_texts(m, bot_qq_id=bot_qq_id)
            if not tx["rendered_text"]:
                continue
            if is_bot and _san.is_history_control_text(tx["rendered_text"], privileged=privileged):
                continue
            raw_seq = m.get("message_seq")
            if raw_seq is None or isinstance(raw_seq, bool):
                m_seq = 0
            else:
                try:
                    m_seq = int(raw_seq)
                    if m_seq < -(1 << 63) or m_seq > (1 << 63) - 1:
                        m_seq = 0
                except (TypeError, ValueError, OverflowError):
                    m_seq = 0
            m_ts = _onebot.sanitize_event_timestamp(m.get("time"), now_ts)
            recs.append({
                "chat_key": chat_key,
                "message_id": mid,
                "message_seq": m_seq,
                "ts": m_ts,
                "user_id": uid,
                "sender_name": sname,
                "is_bot": 1 if is_bot else 0,
                "reply_to_id": tx["reply_to_id"],
                "text": tx["rendered_text"],
                "has_image": 1 if tx["has_image"] else 0,
                "image_urls": json.dumps(tx["image_urls"], ensure_ascii=False) if tx["image_urls"] else "",
                "source": "napcat_history",
            })
        if recs:
            try:
                _store_msgs.upsert_messages(recs, db_path=runtime_db_path)
            except Exception:
                pass
            db_rows = _store_msgs.get_recent(chat_key, limit=count, db_path=runtime_db_path)
            if len(db_rows) >= len(recs):
                return db_rows[-count:]
            recs.sort(key=lambda r: (int(r.get("ts") or 0), _num_mid(r.get("message_id"))))
            return recs[-count:]

    return _store_msgs.get_recent(chat_key, limit=count, db_path=runtime_db_path)


def _parse_row_image_urls(raw_val: Any) -> List[str]:
    if not raw_val:
        return []
    items: List[Any] = []
    if isinstance(raw_val, (list, tuple)):
        items = list(raw_val)
    elif isinstance(raw_val, str):
        s = raw_val.strip()
        if not s:
            return []
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    items = parsed
            except Exception:
                items = []
        else:
            items = [u.strip() for u in s.split(",") if u.strip()]
    out: List[str] = []
    for u in items:
        cu = _onebot._unescape_cq(str(u or "").strip())
        if cu.startswith(("http://", "https://")) and cu not in out:
            out.append(cu)
    return out


def _is_safe_napcat_file_ref(ref: str) -> bool:
    s = str(ref or "").strip()
    if not s or len(s) > 512:
        return False
    if s.startswith(("http://", "https://", "base64://", "file://")):
        return False
    return not ("/" in s or "\\" in s or ".." in s or "\x00" in s)


def _decode_safe_b64_image(b64_val: Any, *, max_bytes: int = MAX_RAW_IMAGE_BYTES) -> Optional[bytes]:
    s = str(b64_val or "").strip()
    if not s:
        return None
    if s.startswith("base64://"):
        s = s[9:]
    if len(s) > int(max_bytes * 1.4) + 64:
        return None
    try:
        raw = base64.b64decode(s, validate=False)
    except Exception:
        return None
    return raw if (0 < len(raw) <= max_bytes) else None


def _verify_napcat_msg_scope(
    msg_obj: Any,
    *,
    is_group: bool,
    group_id: str,
    user_id: str,
    bot_qq_id: str,
) -> bool:
    """Strictly verify a NapCat ``get_msg`` response belongs to the active chat scope."""
    if not isinstance(msg_obj, dict):
        return False
    if is_group:
        gid = str(group_id or "").strip()
        return bool(gid) and str(msg_obj.get("group_id") or "").strip() == gid
    return bool(_onebot_common.verify_dm_msg_ownership(msg_obj, str(user_id or ""), str(bot_qq_id or "")))


def _expand_forwards_with_images_sync(
    napcat: _onebot.NapCatHTTPClient,
    forward_ids: List[str],
    *,
    bot_qq_id: str = "",
    max_nodes: int = 20,
    max_chars: int = 2500,
    max_depth: int = 2,
    collect_images: bool = False,
    sticker_vision_on: bool = True,
) -> Tuple[str, List[Dict[str, Any]]]:
    if not forward_ids or not hasattr(napcat, "get_forward_msg"):
        return "", []
    cap_nodes = max(3, min(50, int(max_nodes or 20)))
    cap_chars = max(400, min(6000, int(max_chars or 2500)))
    cap_depth = max(1, min(3, int(max_depth or 2)))
    lines: List[str] = []
    img_specs: List[Dict[str, Any]] = []
    seen_fids: Set[str] = set()
    api_calls = [0]
    used_chars = [0]

    def _walk(fid_list: List[str], depth: int) -> None:
        if depth > cap_depth:
            return
        indent = "  " * max(0, depth - 1)
        for fid in fid_list:
            cfid = str(fid or "").strip()
            if not cfid or cfid in seen_fids or api_calls[0] >= 4:
                continue
            seen_fids.add(cfid)
            api_calls[0] += 1
            try:
                nodes = napcat.get_forward_msg(cfid)
            except Exception:
                nodes = []
            if not isinstance(nodes, list):
                continue
            for node in nodes[:cap_nodes]:
                if len(lines) >= cap_nodes or used_chars[0] >= cap_chars:
                    break
                if not isinstance(node, dict):
                    continue
                nd = node.get("data") if isinstance(node.get("data"), dict) else node
                nd_sender = nd.get("sender") if isinstance(nd.get("sender"), dict) else {}
                raw_sender = nd.get("nickname") or nd.get("name") or nd_sender.get("nickname") or "群友"
                sender = _prompt_diet.sanitize_nickname(
                    _san.neutralize_untrusted_delimiters(str(raw_sender)),
                    fallback="群友",
                    max_len=24,
                )
                sender = _san.neutralize_untrusted_delimiters(sender)
                content = nd.get("content") if nd.get("content") is not None else nd.get("message")
                tx = _onebot.extract_message_texts(
                    {"message": content},
                    bot_qq_id=bot_qq_id,
                    sticker_vision_on=sticker_vision_on,
                )
                body = _san.sanitize_untrusted_text(tx["rendered_text"], single_line=True, max_len=240)
                if body:
                    ln = f"{indent}{sender}: {body}"
                    if used_chars[0] + len(ln) + 1 > cap_chars and lines:
                        break
                    lines.append(ln)
                    used_chars[0] += len(ln) + 1
                if collect_images and len(img_specs) < 6:
                    for it in tx.get("image_items") or ():
                        if len(img_specs) >= 6:
                            break
                        if not isinstance(it, dict):
                            continue
                        if it.get("is_mface") and not sticker_vision_on:
                            continue
                        img_specs.append({
                            "url": str(it.get("url") or ""),
                            "file": str(it.get("file") or ""),
                            "is_mface": bool(it.get("is_mface")),
                            "source_mid": "",
                            "label": "转发记录图片",
                            "allow_get_msg_refresh": False,
                        })
                sub_fids = list(tx.get("forward_ids") or [])
                if sub_fids and depth < cap_depth:
                    _walk(sub_fids[:1], depth + 1)

    _walk(list(forward_ids[:2]), 1)
    return "\n".join(lines[:cap_nodes]), img_specs


def _expand_forwards_sync(
    napcat: _onebot.NapCatHTTPClient,
    forward_ids: List[str],
    *,
    bot_qq_id: str = "",
    max_nodes: int = 20,
) -> str:
    txt, _ = _expand_forwards_with_images_sync(
        napcat,
        forward_ids,
        bot_qq_id=bot_qq_id,
        max_nodes=max_nodes,
        collect_images=False,
    )
    return txt


async def _fetch_and_normalize_image_specs(
    image_specs: List[Any],
    *,
    normalize_image_fn: Optional[NormalizeImageFn] = None,
    napcat: Optional[_onebot.NapCatHTTPClient] = None,
    is_group: bool = False,
    group_id: str = "",
    user_id: str = "",
    bot_qq_id: str = "",
    sticker_vision_on: bool = True,
    max_images: int = 4,
    max_bytes: int = MAX_RAW_IMAGE_BYTES,
) -> Tuple[List[Dict[str, Any]], List[bytes], List[Dict[str, Any]], int]:
    """Download & normalize image specs with 3-tier fallback (CDN -> get_msg refresh -> get_image).

    Returns ``(acp_image_blocks, raw_downloaded_bytes, loaded_specs, failed_non_mface_count)``.
    Strictly preserves ``SYS-H3``: when ``normalize_image_fn`` is provided and fails, drops the image
    instead of falling back to unverified raw base64.
    """
    blocks: List[Dict[str, Any]] = []
    raw_list: List[bytes] = []
    loaded_specs: List[Dict[str, Any]] = []
    failed_non_mface = 0
    seen_hashes: Set[str] = set()
    seen_keys: Set[str] = set()
    refreshed_msg_cache: Dict[str, Optional[List[Dict[str, Any]]]] = {}
    cap = max(1, int(max_images or 4))

    for raw_spec in image_specs or ():
        if len(blocks) >= cap:
            break
        if isinstance(raw_spec, str):
            spec: Dict[str, Any] = {
                "url": _onebot._unescape_cq(raw_spec.strip()),
                "file": "",
                "is_mface": False,
                "source_mid": "",
                "msg_img_idx": 0,
                "label": "图片",
                "allow_get_msg_refresh": False,
            }
        elif isinstance(raw_spec, dict):
            spec = dict(raw_spec)
            spec["url"] = _onebot._unescape_cq(str(spec.get("url") or "").strip())
            spec["file"] = _onebot._unescape_cq(str(spec.get("file") or "").strip())
        else:
            continue

        url = str(spec.get("url") or "")
        file_ref = str(spec.get("file") or "")
        is_mface = bool(spec.get("is_mface"))
        dedup_k = url or (f"file:{file_ref}" if file_ref else "")
        if dedup_k:
            if dedup_k in seen_keys:
                continue
            seen_keys.add(dedup_k)

        raw: Optional[bytes] = None
        mime = ""

        # Tier 1: Direct IP-pinned QQ CDN download (up to 12 MB, multi-IP fallback)
        if url.startswith(("http://", "https://")):
            try:
                raw, mime, _err = await asyncio.to_thread(
                    _http.download_public_bytes,
                    url,
                    timeout=8.0,
                    max_bytes=max_bytes,
                    allow_fake_ip_qq_media=True,
                )
            except Exception:
                raw, mime = None, ""

        # Tier 2: Local archive hit had expired rkey URL -> refresh message segments via NapCat get_msg
        src_mid = str(spec.get("source_mid") or "").strip()
        if (
            not raw
            and napcat is not None
            and hasattr(napcat, "get_msg")
            and bool(spec.get("allow_get_msg_refresh"))
            and src_mid
        ):
            if src_mid not in refreshed_msg_cache:
                try:
                    fresh_obj = await asyncio.to_thread(napcat.get_msg, src_mid)
                except Exception:
                    fresh_obj = None
                if _verify_napcat_msg_scope(
                    fresh_obj,
                    is_group=is_group,
                    group_id=group_id,
                    user_id=user_id,
                    bot_qq_id=bot_qq_id,
                ):
                    ftx = _onebot.extract_message_texts(
                        fresh_obj,  # type: ignore[arg-type]
                        bot_qq_id="",
                        sticker_vision_on=sticker_vision_on,
                    )
                    refreshed_msg_cache[src_mid] = list(ftx.get("image_items") or [])
                else:
                    refreshed_msg_cache[src_mid] = None
            fresh_items = refreshed_msg_cache.get(src_mid)
            if fresh_items:
                idx = max(0, int(spec.get("msg_img_idx") or 0))
                picked = fresh_items[idx] if idx < len(fresh_items) else fresh_items[0]
                fresh_url = str(picked.get("url") or "").strip()
                if not file_ref and picked.get("file"):
                    file_ref = str(picked.get("file") or "").strip()
                if fresh_url.startswith(("http://", "https://")) and fresh_url != url:
                    try:
                        raw, mime, _err = await asyncio.to_thread(
                            _http.download_public_bytes,
                            fresh_url,
                            timeout=8.0,
                            max_bytes=max_bytes,
                            allow_fake_ip_qq_media=True,
                        )
                    except Exception:
                        raw, mime = None, ""

        # Tier 3: NapCat get_image fallback using safe file token (returns base64 or fresh CDN URL)
        if (
            not raw
            and napcat is not None
            and hasattr(napcat, "call_api")
            and _is_safe_napcat_file_ref(file_ref)
        ):
            try:
                gi_res = await asyncio.to_thread(
                    napcat.call_api, "get_image", {"file": file_ref}, timeout=6.0
                )
            except Exception:
                gi_res = None
            gi_data = gi_res.get("data") if isinstance(gi_res, dict) and isinstance(gi_res.get("data"), dict) else None
            if gi_data:
                b64_bytes = _decode_safe_b64_image(gi_data.get("base64"), max_bytes=max_bytes)
                if b64_bytes:
                    raw = b64_bytes
                else:
                    gi_url = _onebot._unescape_cq(str(gi_data.get("url") or "").strip())
                    if gi_url.startswith(("http://", "https://")) and gi_url != url:
                        try:
                            raw, mime, _err = await asyncio.to_thread(
                                _http.download_public_bytes,
                                gi_url,
                                timeout=8.0,
                                max_bytes=max_bytes,
                                allow_fake_ip_qq_media=True,
                            )
                        except Exception:
                            raw, mime = None, ""

        if not raw:
            if not is_mface:
                failed_non_mface += 1
            continue

        digest = hashlib.sha256(raw).hexdigest()
        if digest in seen_hashes:
            continue

        if normalize_image_fn is not None:
            try:
                norm = await normalize_image_fn(raw)
                if isinstance(norm, dict) and norm.get("ok") and norm.get("b64"):
                    seen_hashes.add(digest)
                    raw_list.append(raw)
                    loaded_specs.append(spec)
                    blocks.append({
                        "type": "image",
                        "mimeType": str(norm.get("mime") or mime or "image/jpeg"),
                        "data": str(norm["b64"]),
                    })
                elif not is_mface:
                    failed_non_mface += 1
            except Exception:
                if not is_mface:
                    failed_non_mface += 1
            continue

        seen_hashes.add(digest)
        raw_list.append(raw)
        loaded_specs.append(spec)
        blocks.append({
            "type": "image",
            "mimeType": mime or "image/jpeg",
            "data": base64.b64encode(raw).decode("ascii"),
        })

    return blocks, raw_list, loaded_specs, failed_non_mface


async def _fetch_and_normalize_images(
    image_urls: List[str],
    *,
    normalize_image_fn: Optional[NormalizeImageFn] = None,
    max_images: int = 4,
) -> Tuple[List[Dict[str, Any]], List[bytes]]:
    """Download public QQ CDN images with IP-pinned SSRF guard and normalize via MediaHelper.

    Returns ``(acp_image_blocks, raw_downloaded_bytes_list)``.
    When ``normalize_image_fn`` is provided and fails / returns ``not ok``, drops the image
    instead of falling back to unverified raw base64 (SYS-H3).
    """
    blocks, raw_list, _loaded, _failed = await _fetch_and_normalize_image_specs(
        list(image_urls or []),
        normalize_image_fn=normalize_image_fn,
        max_images=max_images,
    )
    return blocks, raw_list


async def build_turn_prompt(
    *,
    event: Dict[str, Any],
    texts: Dict[str, Any],
    chat_key: str,
    is_group: bool,
    group_id: str,
    user_id: str,
    bot_qq_id: str,
    napcat: _onebot.NapCatHTTPClient,
    actor_role: str = "member",
    is_global_admin: Optional[bool] = None,
    is_admin_dm: bool = False,
    is_ambient: bool = False,
    is_soft_call: bool = False,
    is_poke: bool = False,
    is_join: bool = False,
    is_first_turn: bool = False,
    session_is_fresh: bool = True,
    since_ts: float = 0.0,
    since_msg_id: str = "",
    cutoff_ts: float = 0.0,
    exclude_msg_ids: Optional[Set[str]] = None,
    seen_image_mids: Optional[Set[str]] = None,
    seen_member_entries: Optional[Set[str]] = None,
    mcp_pull_enabled: bool = False,
    allow_lookup: Optional[bool] = None,
    prompt_mode: str = "",
    session_id: str = "",
    env: Optional[Dict[str, Any]] = None,
    runtime_db_path: Optional[str] = None,
    mem_db_path: Optional[str] = None,
    normalize_image_fn: Optional[NormalizeImageFn] = None,
    trace_id: str = "",
) -> PreparedTurn:
    """Concurrently pre-process history, images, forwards & Memory v2.1 recall into ACP prompt blocks."""
    timer = _san.StageTimer()
    sender_name = _prompt_diet.sanitize_nickname(
        _onebot.extract_sender_name(event),
        fallback=str(user_id or "群友"),
        max_len=40,
    )
    plain_text = str(texts.get("plain_text") or "").strip()
    memory_text = str(texts.get("memory_text") or plain_text).strip()

    eff_env = env if isinstance(env, dict) else _env.parse_file()
    eff_prompt_mode = (
        str(prompt_mode or eff_env.get("BOT_PROMPT_MODE") or "v4").strip().lower() or "v4"
    )
    policy = _perm.load_policy_snapshot()
    enabled_flags = dict(_plugins.builtin_flags_snapshot())
    plugin_settings = dict(_plugins.builtin_settings_snapshot())
    history_count = max(5, min(40, int(eff_env.get("GROUP_HISTORY_COUNT", "20") or 20)))
    admin_ids = set(_env.split_csv(eff_env.get("ADMIN_QQ_IDS", "")))
    eff_is_global_admin = bool(user_id in admin_ids) if is_global_admin is None else bool(is_global_admin)
    mem_recall_on = (
        bool(enabled_flags.get("memory_recall", True))
        or bool(enabled_flags.get("memory_continuity", True))
    ) and _env.coerce_bool(eff_env.get("USER_MEMORY_ENABLED", "1"), True)
    vision_on = bool(enabled_flags.get("multimodal_vision", True))
    v_cfg = dict(plugin_settings.get("multimodal_vision") or {})
    direct_vision_on = vision_on and bool(v_cfg.get("direct_images", True))
    quoted_vision_on = (
        vision_on
        and bool(v_cfg.get("quoted_images", True))
        and _env.coerce_bool(eff_env.get("VISION_QUOTED_IMAGES", "1"), True)
    )
    context_vision_on = vision_on and bool(v_cfg.get("context_images", True))
    sticker_vision_on = vision_on and bool(v_cfg.get("sticker_vision", True))
    max_turn_images = max(1, min(4, int(v_cfg.get("max_images_per_turn") or 4)))

    f_cfg = dict(plugin_settings.get("forward_msg_read") or {})
    fwd_scope_ok = bool(f_cfg.get("allow_group", True)) if is_group else bool(f_cfg.get("allow_dm", True))
    fwd_read_on = (
        bool(_plugins.is_enabled("forward_msg_read"))
        and bool(enabled_flags.get("forward_msg_read", True))
        and _env.coerce_bool(eff_env.get("FORWARD_MSG_READ_ENABLED", "1"), True)
        and fwd_scope_ok
    )
    fwd_images_on = (
        fwd_read_on
        and vision_on
        and bool(f_cfg.get("read_images", True))
        and _env.coerce_bool(eff_env.get("FORWARD_MSG_READ_IMAGES", "1"), True)
    )
    fwd_max_nodes = max(3, min(50, int(f_cfg.get("max_nodes") or 20)))
    fwd_max_chars = max(400, min(6000, int(f_cfg.get("max_chars") or 2500)))
    fwd_max_depth = max(1, min(3, int(f_cfg.get("max_depth") or 2)))

    eff_since_ts = float(since_ts or 0.0)
    eff_since_mid = str(since_msg_id or "").strip()
    eff_cutoff_ts = float(cutoff_ts or 0.0)
    cur_ev_mid = str(event.get("message_id") or "").strip()
    excl_ids: Set[str] = {str(x).strip() for x in (exclude_msg_ids or ()) if str(x or "").strip()}
    if cur_ev_mid:
        excl_ids.add(cur_ev_mid)
    seen_mids: Set[str] = {str(x).strip() for x in (seen_image_mids or ()) if str(x or "").strip()}
    eff_session_fresh = bool(session_is_fresh)
    is_delta_mode = (not eff_session_fresh) and (eff_since_ts > 0.0)

    # Read session capsule & reset watermark upfront (<0.3ms local SQLite)
    def _load_sess_and_wm() -> Tuple[Optional[Dict[str, Any]], Tuple[str, float, str], float, Dict[str, int]]:
        s_row: Optional[Dict[str, Any]] = None
        wm_tup: Tuple[str, float, str] = ("", 0.0, "")
        persisted_reset = 0.0
        del_map: Dict[str, int] = {}
        try:
            s_row = _store_sess.get_session(chat_key, db_path=runtime_db_path)
        except Exception:
            s_row = None
        try:
            wm_tup = _store_sess.get_watermark(chat_key, db_path=runtime_db_path)
        except Exception:
            wm_tup = ("", 0.0, "")
        try:
            persisted_reset = _store_sess.get_reset_cutoff(chat_key, db_path=runtime_db_path)
        except Exception:
            persisted_reset = 0.0
        if (
            eff_session_fresh
            and s_row
            and str(s_row.get("pending_summary") or "").strip()
        ):
            try:
                from memory_engine import db as _mem_db
                conn_m = _mem_db.get_connection(mem_db_path)
                del_map = dict(_mem_db.get_user_deleted_watermarks(conn_m) or {})
            except Exception:
                del_map = {}
        return s_row, wm_tup, persisted_reset, del_map

    sess_row, (wm_sid, wm_saved_ts, _wm_saved_mid), persisted_reset_ts, del_wm_map = await asyncio.to_thread(
        _load_sess_and_wm
    )
    wm_reset_ts = float(wm_saved_ts) if (wm_sid == "__reset__" and float(wm_saved_ts or 0.0) > 0.0) else 0.0
    reset_cutoff_ts = max(float(persisted_reset_ts or 0.0), wm_reset_ts)

    # Fast local seed for recent_context, peer_users, context_images & incremental delta history (<0.5ms)
    local_fetch_lim = max(history_count * 2, 48 + len(excl_ids))
    cached_recent_raw = await asyncio.to_thread(
        _store_msgs.get_recent, chat_key, limit=local_fetch_lim, db_path=runtime_db_path
    )
    if user_id and (not sender_name or sender_name == str(user_id)):
        for r in reversed(cached_recent_raw or ()):
            if not isinstance(r, dict) or r.get("is_bot"):
                continue
            if str(r.get("user_id") or "").strip() == str(user_id):
                cand_sn = _prompt_diet.sanitize_nickname(r.get("sender_name") or "", fallback="", max_len=40)
                if cand_sn and cand_sn != str(user_id):
                    sender_name = cand_sn
                    break

    # Strictly inject handoff capsule ONLY on fresh Turn 1 (never re-inject pre-warmed capsules on Turns 2..N!)
    handoff_text = ""
    summary_cutoff_row_id = 0
    summary_cutoff_ts = 0
    if eff_session_fresh and sess_row and str(sess_row.get("pending_summary") or "").strip():
        cand_cutoff_ts = int(sess_row.get("summary_cutoff_ts") or 0)
        cand_cutoff_row_id = int(sess_row.get("summary_cutoff_row_id") or 0)
        blocked_by_reset = bool(
            reset_cutoff_ts > 0.0 and (cand_cutoff_ts <= 0 or float(cand_cutoff_ts) <= reset_cutoff_ts)
        )
        blocked_by_delete = False
        if not blocked_by_reset and del_wm_map:
            if not is_group:
                dm_del_wm = int(del_wm_map.get(str(user_id).strip(), 0) or 0)
                if dm_del_wm > 0 and (cand_cutoff_ts <= 0 or cand_cutoff_ts <= dm_del_wm):
                    blocked_by_delete = True
            else:
                participant_uids: Set[str] = set()
                if user_id:
                    participant_uids.add(str(user_id).strip())
                for r in cached_recent_raw or ():
                    if not isinstance(r, dict) or r.get("is_bot"):
                        continue
                    r_id = int(r.get("id") or 0)
                    r_ts = int(r.get("ts") or 0)
                    in_summarized = (
                        (r_id <= cand_cutoff_row_id)
                        if (cand_cutoff_row_id > 0 and r_id > 0)
                        else (cand_cutoff_ts <= 0 or r_ts <= cand_cutoff_ts)
                    )
                    if in_summarized:
                        ruid = str(r.get("user_id") or "").strip()
                        if ruid:
                            participant_uids.add(ruid)
                for puid in participant_uids:
                    p_del = int(del_wm_map.get(puid, 0) or 0)
                    if p_del > 0 and (cand_cutoff_ts <= 0 or cand_cutoff_ts <= p_del):
                        blocked_by_delete = True
                        break
        if (not blocked_by_reset) and (not blocked_by_delete):
            handoff_text = str(sess_row["pending_summary"]).strip()
            summary_cutoff_row_id = cand_cutoff_row_id
            summary_cutoff_ts = cand_cutoff_ts

    quoted_pre_reset_box: List[bool] = [False]
    recent_pool = _filter_history_rows(
        cached_recent_raw,
        session_is_fresh=True,
        since_ts=0.0,
        since_msg_id="",
        min_after_ts=reset_cutoff_ts,
        cutoff_ts=eff_cutoff_ts,
        exclude_msg_ids=excl_ids,
        max_items=40,
    )
    cached_recent = recent_pool[-max(12, history_count):]
    recent_ctx_str = _format_history_lines(
        cached_recent, include_msg_ids=False, max_items=history_count, privileged=is_admin_dm
    )
    recent_ctx_lines = [ln for ln in recent_ctx_str.splitlines() if ln.strip()]

    peer_users: List[Dict[str, str]] = []
    peer_uids: List[str] = []
    seen_peers: Set[str] = set()
    for r in reversed(cached_recent[-12:]):
        puid = str(r.get("user_id") or "").strip()
        if not puid or puid in seen_peers or puid == str(user_id) or (bot_qq_id and puid == str(bot_qq_id)):
            continue
        seen_peers.add(puid)
        pname = _prompt_diet.sanitize_nickname(r.get("sender_name") or puid, fallback=puid, max_len=24)
        peer_users.append({"uid": puid, "name": pname})
        peer_uids.append(puid)
        if len(peer_uids) >= 6:
            break

    # Stage 1: concurrent 4-way gather (history, images, forwards, memory recall)
    async def _do_history() -> List[Dict[str, Any]]:
        if is_delta_mode and cached_recent_raw:
            # Non-fresh stateful session with local DB history: skip synchronous NapCat HTTP + 40-row upsert!
            return list(cached_recent_raw)
        base_want = max(32, history_count) if (eff_session_fresh and handoff_text) else history_count
        fetch_count = min(60, base_want + min(20, len(excl_ids)))
        return await asyncio.to_thread(
            _fetch_and_sync_history_sync,
            napcat,
            chat_key=chat_key,
            is_group=is_group,
            group_id=group_id,
            user_id=user_id,
            bot_qq_id=bot_qq_id,
            count=fetch_count,
            runtime_db_path=runtime_db_path,
            privileged=is_admin_dm,
        )

    async def _do_media_and_forwards() -> Tuple[
        List[Dict[str, Any]], List[bytes], List[Dict[str, Any]], int, int, str, str, bool
    ]:
        reply_id = str(texts.get("reply_to_id") or "").strip()
        quote_line = ""
        replied_older = False
        quoted_specs: List[Dict[str, Any]] = []
        quoted_fids: List[str] = []

        if reply_id:
            local_row: Optional[Dict[str, Any]] = None
            for r in reversed(cached_recent_raw or ()):
                if isinstance(r, dict) and str(r.get("message_id") or "").strip() == reply_id:
                    local_row = r
                    break
            if local_row is None:
                local_row = await asyncio.to_thread(
                    _store_msgs.get_by_message_id, chat_key, reply_id, db_path=runtime_db_path
                )
                if local_row is not None:
                    replied_older = True

            q_sender = ""
            q_text = ""
            need_get_msg = local_row is None
            if local_row is not None:
                q_sender = (
                    "你"
                    if local_row.get("is_bot")
                    else _safe_attr_sender(
                        local_row.get("sender_name") or local_row.get("user_id") or ("群友" if is_group else "对方")
                    )[:24]
                )
                q_text = _REPLY_PREFIX_STRIP_RE.sub("", str(local_row.get("text") or "").strip()).strip()
                q_urls = _parse_row_image_urls(local_row.get("image_urls"))
                q_is_mface = q_text == "[动画表情]"
                for idx, u in enumerate(q_urls[:6]):
                    quoted_specs.append({
                        "url": u,
                        "file": "",
                        "is_mface": q_is_mface,
                        "source_mid": reply_id,
                        "msg_img_idx": idx,
                        "label": f"引用{q_sender}(#{reply_id})",
                        "allow_get_msg_refresh": True,
                    })
                if (fwd_read_on and "[合并转发]" in q_text) or (
                    quoted_vision_on and bool(local_row.get("has_image")) and not q_urls
                ):
                    need_get_msg = True

            if need_get_msg and hasattr(napcat, "get_msg"):
                try:
                    raw_q = await asyncio.to_thread(napcat.get_msg, reply_id)
                except Exception:
                    raw_q = None
                if _verify_napcat_msg_scope(
                    raw_q,
                    is_group=is_group,
                    group_id=group_id,
                    user_id=user_id,
                    bot_qq_id=bot_qq_id,
                ):
                    assert isinstance(raw_q, dict)
                    if local_row is None:
                        replied_older = True
                    q_uid = str(raw_q.get("user_id") or "").strip()
                    q_is_bot = bool(bot_qq_id and q_uid == str(bot_qq_id))
                    if not q_sender:
                        q_sender = (
                            "你"
                            if q_is_bot
                            else _safe_attr_sender(
                                _onebot.extract_sender_name(raw_q) or ("群友" if is_group else "对方")
                            )[:24]
                        )
                    q_tx = _onebot.extract_message_texts(
                        raw_q,
                        bot_qq_id="",
                        sticker_vision_on=sticker_vision_on,
                    )
                    if not q_text:
                        q_text = _REPLY_PREFIX_STRIP_RE.sub("", str(q_tx.get("rendered_text") or "").strip()).strip()
                    quoted_fids = list(q_tx.get("forward_ids") or [])
                    fresh_q_specs: List[Dict[str, Any]] = []
                    for idx, it in enumerate(q_tx.get("image_items") or ()):
                        if not isinstance(it, dict):
                            continue
                        fresh_q_specs.append({
                            "url": str(it.get("url") or ""),
                            "file": str(it.get("file") or ""),
                            "is_mface": bool(it.get("is_mface")),
                            "source_mid": reply_id,
                            "msg_img_idx": idx,
                            "label": f"引用{q_sender}(#{reply_id})",
                            "allow_get_msg_refresh": False,
                        })
                    if fresh_q_specs:
                        quoted_specs = fresh_q_specs

            q_ts = float(local_row.get("ts") or 0.0) if local_row is not None else 0.0
            if q_ts <= 0.0 and need_get_msg and locals().get("raw_q") and isinstance(locals().get("raw_q"), dict):
                raw_q_obj = locals()["raw_q"]
                if raw_q_obj.get("time") is not None:
                    q_ts = float(_onebot.sanitize_event_timestamp(raw_q_obj.get("time"), 0))
            safe_q_id = _safe_attr_id(reply_id)
            if q_sender or q_text:
                safe_q_body = _san.sanitize_untrusted_text(q_text or "[消息]", single_line=True, max_len=220)
                who_lbl = f"{q_sender}(#{safe_q_id})" if (q_sender and safe_q_id) else (q_sender or f"#{safe_q_id}")
                quote_line = f"[引用 {who_lbl}: {safe_q_body}]"
            elif safe_q_id:
                quote_line = f"[引用消息 #{safe_q_id}]"
            if quote_line and reset_cutoff_ts > 0.0 and (q_ts <= 0.0 or q_ts <= reset_cutoff_ts):
                quoted_pre_reset_box[0] = True

        # Expand merged forwards (own + quoted) with SYS-M1 bot_qq_id="" guard
        fwd_text = ""
        fwd_img_specs: List[Dict[str, Any]] = []
        if fwd_read_on:
            all_fids: List[str] = []
            for fid in list(texts.get("forward_ids") or []) + quoted_fids:
                cfid = str(fid or "").strip()
                if cfid and cfid not in all_fids:
                    all_fids.append(cfid)
            if all_fids:
                fwd_text, fwd_img_specs = await asyncio.to_thread(
                    _expand_forwards_with_images_sync,
                    napcat,
                    all_fids,
                    bot_qq_id="",
                    max_nodes=fwd_max_nodes,
                    max_chars=fwd_max_chars,
                    max_depth=fwd_max_depth,
                    collect_images=fwd_images_on,
                    sticker_vision_on=sticker_vision_on,
                )

        if not vision_on:
            return [], [], [], 0, 0, fwd_text, quote_line, replied_older

        cand_specs: List[Dict[str, Any]] = []

        # 1) Current message direct images
        if direct_vision_on:
            raw_direct_items = texts.get("image_items")
            if isinstance(raw_direct_items, list) and raw_direct_items:
                for idx, it in enumerate(raw_direct_items[:6]):
                    if not isinstance(it, dict):
                        continue
                    if it.get("is_mface") and not sticker_vision_on:
                        continue
                    cand_specs.append({
                        "url": str(it.get("url") or ""),
                        "file": str(it.get("file") or ""),
                        "is_mface": bool(it.get("is_mface")),
                        "source_mid": cur_ev_mid,
                        "msg_img_idx": idx,
                        "label": "当前消息表情" if it.get("is_mface") else "当前消息图片",
                        "allow_get_msg_refresh": False,
                    })
            else:
                for idx, u in enumerate(list(texts.get("image_urls") or [])[:6]):
                    cand_specs.append({
                        "url": str(u or ""),
                        "file": "",
                        "is_mface": False,
                        "source_mid": cur_ev_mid,
                        "msg_img_idx": idx,
                        "label": "当前消息图片",
                        "allow_get_msg_refresh": False,
                    })

        # 2) Quoted message images
        if quoted_vision_on and quoted_specs:
            for qs in quoted_specs:
                if qs.get("is_mface") and not sticker_vision_on:
                    continue
                cand_specs.append(qs)

        # 3) Merged-forward embedded images
        if fwd_images_on and fwd_img_specs:
            cand_specs.extend(fwd_img_specs)

        # 4) Recent unquoted split context images (anchored to trigger timestamp, never starved by mface!)
        has_primary_yet = any(not s.get("is_mface") for s in cand_specs)
        if context_vision_on and (not is_ambient) and (not is_join) and (not has_primary_yet):
            ev_ts_anchor = (
                eff_cutoff_ts
                if eff_cutoff_ts > 0.0
                else float(_onebot.sanitize_event_timestamp(event.get("time"), int(time.time())))
            )
            own_max_age = 60.0 if is_group else 120.0
            grp_max_age = 90.0
            wants_grp_ctx = bool(is_poke or _CONTEXT_IMAGE_CUE_RE.search(plain_text))
            own_ctx_specs: List[Dict[str, Any]] = []
            grp_ctx_specs: List[Dict[str, Any]] = []
            grp_burst_uid = ""

            for r in reversed(recent_pool):
                if r.get("is_bot"):
                    continue
                rmid = str(r.get("message_id") or "").strip()
                if rmid and (rmid == reply_id or rmid in seen_mids):
                    continue
                rts = float(r.get("ts") or 0.0)
                if rts <= 0.0:
                    continue
                age = ev_ts_anchor - rts
                if age < -5.0:
                    continue
                if age > max(own_max_age, grp_max_age):
                    break
                r_urls = _parse_row_image_urls(r.get("image_urls"))
                if not r_urls:
                    continue
                r_txt = str(r.get("text") or "").strip()
                r_is_mface = r_txt == "[动画表情]"
                if r_is_mface and not sticker_vision_on:
                    continue
                ruid = str(r.get("user_id") or "").strip()
                rsender = _safe_attr_sender(r.get("sender_name") or ruid or "群友")[:20]

                if ruid and ruid == str(user_id) and age <= own_max_age and len(own_ctx_specs) < max_turn_images:
                    row_specs = [
                        {
                            "url": u,
                            "file": "",
                            "is_mface": r_is_mface,
                            "source_mid": rmid,
                            "msg_img_idx": idx,
                            "label": f"{sender_name}刚发的图片(#{rmid})" if rmid else f"{sender_name}刚发的图片",
                            "allow_get_msg_refresh": True,
                        }
                        for idx, u in enumerate(r_urls[:max_turn_images])
                    ]
                    own_ctx_specs = row_specs + own_ctx_specs
                elif is_group and wants_grp_ctx and age <= grp_max_age and len(grp_ctx_specs) < 2:
                    if not grp_burst_uid:
                        grp_burst_uid = ruid
                    if ruid == grp_burst_uid:
                        row_specs = [
                            {
                                "url": u,
                                "file": "",
                                "is_mface": r_is_mface,
                                "source_mid": rmid,
                                "msg_img_idx": idx,
                                "label": f"群友{rsender}刚发的图片(#{rmid})" if rmid else f"群友{rsender}刚发的图片",
                                "allow_get_msg_refresh": True,
                            }
                            for idx, u in enumerate(r_urls[:2])
                        ]
                        grp_ctx_specs = row_specs + grp_ctx_specs

            if own_ctx_specs:
                own_primary = [s for s in own_ctx_specs if not s.get("is_mface")]
                cand_specs.extend((own_primary if own_primary else own_ctx_specs)[-max_turn_images:])
            elif grp_ctx_specs:
                grp_primary = [s for s in grp_ctx_specs if not s.get("is_mface")]
                cand_specs.extend((grp_primary if grp_primary else grp_ctx_specs)[-2:])

        # Prioritize non-mface images so QQ store reaction stickers never starve real screenshots/photos
        primary_specs = [s for s in cand_specs if not s.get("is_mface")]
        mface_specs = [s for s in cand_specs if s.get("is_mface")]
        selected_specs = (primary_specs + mface_specs)[:max_turn_images]
        expected_primary = sum(1 for s in selected_specs if not s.get("is_mface"))

        if not selected_specs:
            return [], [], [], 0, 0, fwd_text, quote_line, replied_older

        t0 = time.monotonic()
        imgs, raw_imgs, loaded_specs, failed_primary = await _fetch_and_normalize_image_specs(
            selected_specs,
            normalize_image_fn=normalize_image_fn,
            napcat=napcat,
            is_group=is_group,
            group_id=group_id,
            user_id=user_id,
            bot_qq_id=bot_qq_id,
            sticker_vision_on=sticker_vision_on,
            max_images=max_turn_images,
        )
        timer.record("vision_ms", time.monotonic() - t0)
        return imgs, raw_imgs, loaded_specs, failed_primary, expected_primary, fwd_text, quote_line, replied_older

    async def _do_memory() -> Tuple[str, str, str, bool, List[str]]:
        if not mem_recall_on:
            return "", "", "", False, []
        if is_admin_dm and not _should_run_admin_dm_memory(memory_text or plain_text):
            return "", "", "", False, []
        suppress_continuity = bool(handoff_text) or (reset_cutoff_ts > 0.0)
        mem_enabled_flags = (
            {**enabled_flags, "memory_continuity": False} if suppress_continuity else enabled_flags
        )
        t0 = time.monotonic()
        try:
            res = await asyncio.to_thread(
                _user_memory.build_prompt_memory_blocks,
                sender_id=user_id,
                sender_name=sender_name,
                query=memory_text or plain_text,
                is_group=is_group,
                group_id=group_id,
                peer_users=peer_users,
                admin_ids=admin_ids,
                session_id=session_id,
                is_first_turn=bool(is_first_turn and eff_session_fresh),
                napcat_recent_lines=recent_ctx_lines,
                db_path=mem_db_path,
                record_trace=True,
                is_admin=eff_is_global_admin,
                current_user_text=plain_text,
                is_lurking=bool(is_ambient),
                prompt_mode=eff_prompt_mode,
                recent_context=recent_ctx_str,
                enabled_plugins=mem_enabled_flags,
                plugin_settings=plugin_settings,
            )
            wiki_index = ""
            wiki_has_untrusted = False
            wiki_taints: List[str] = []
            if (
                eff_prompt_mode == "v4"
                and (is_first_turn and eff_session_fresh)
                and (not is_admin_dm)
                and (not mcp_pull_enabled)
                and enabled_flags.get("memory_recall", True)
            ):
                def _call_wiki_index() -> Any:
                    base_kw = dict(
                        is_group=is_group,
                        group_id=group_id,
                        user_id=user_id,
                        peer_uids=peer_uids,
                        db_path=mem_db_path,
                        wrap_fence=False,
                        enabled_plugins=enabled_flags,
                        plugin_settings=plugin_settings,
                    )
                    try:
                        return _user_memory.build_wiki_index_block(**base_kw, return_meta=True)
                    except TypeError:
                        return _user_memory.build_wiki_index_block(**base_kw)

                wiki_raw = await asyncio.to_thread(_call_wiki_index)
                if isinstance(wiki_raw, dict):
                    wiki_index = str(wiki_raw.get("block") or wiki_raw.get("body") or "").strip()
                    if wiki_raw.get("has_untrusted_group_data"):
                        wiki_has_untrusted = True
                    for r in (wiki_raw.get("taint_reasons") or ()):
                        rs = str(r or "").strip()
                        if rs and rs not in wiki_taints:
                            wiki_taints.append(rs)
                else:
                    wiki_index = str(wiki_raw or "").strip()
            timer.record("memory_ms", time.monotonic() - t0)
            res_dict = res if isinstance(res, dict) else {}
            cont_blk = str(res_dict.get("continuity_block") or "").strip()
            mem_blk = str(res_dict.get("memory_block") or "").strip()
            has_untrusted = bool(res_dict.get("has_untrusted_group_data")) or wiki_has_untrusted
            mem_taints = [
                str(r).strip() for r in (res_dict.get("taint_reasons") or ()) if str(r or "").strip()
            ]
            for r in wiki_taints:
                if r not in mem_taints:
                    mem_taints.append(r)
            # Fail-closed: preserve legacy L0/public-scope detection if user_memory didn't populate reasons
            selected = res_dict.get("selected") or []
            own_dm_scope = f"dm:{user_id}"
            if (
                any(
                    bool(str(it.get("scope") or "").strip())
                    and str(it.get("scope") or "") not in (own_dm_scope, "dm_private")
                    for it in selected
                    if isinstance(it, dict)
                )
                or bool((res_dict.get("l0_block") or res_dict.get("briefing_block")) and is_admin_dm)
            ):
                has_untrusted = True
                if "user_public_memory" not in mem_taints:
                    mem_taints.append("user_public_memory")
            if wiki_index and (is_admin_dm or wiki_has_untrusted):
                has_untrusted = True
                if "wiki_index" not in mem_taints and not wiki_taints:
                    mem_taints.append("wiki_index")
            return cont_blk, mem_blk, wiki_index, has_untrusted, mem_taints
        except Exception:
            timer.record("memory_ms", time.monotonic() - t0)
            return "", "", "", False, []

    (
        raw_history_rows,
        (
            image_blocks,
            downloaded_images,
            loaded_image_specs,
            failed_primary_images,
            expected_primary_images,
            forward_text,
            quote_context_line,
            has_replied_older,
        ),
        (continuity_block, memory_block, wiki_index_block, mem_has_untrusted, mem_taint_reasons),
    ) = await asyncio.gather(
        _do_history(),
        _do_media_and_forwards(),
        _do_memory(),
    )
    timer.record("pre_ms", timer.elapsed_ms() / 1000.0)

    # Apply future-message cutoff, reset cutoff, excluded message IDs, delta watermark, and 4-line suffix seam
    has_seam_cutoff = bool(eff_session_fresh and handoff_text and (summary_cutoff_row_id > 0 or summary_cutoff_ts > 0))
    recent_clean = _filter_history_rows(
        raw_history_rows,
        session_is_fresh=eff_session_fresh,
        since_ts=eff_since_ts,
        since_msg_id=eff_since_mid,
        min_after_ts=reset_cutoff_ts,
        cutoff_ts=eff_cutoff_ts,
        exclude_msg_ids=excl_ids,
        max_items=max(32, history_count) if has_seam_cutoff else history_count,
    )
    if has_seam_cutoff:
        after_cnt = sum(
            1
            for r in recent_clean
            if (
                int(r.get("id") or 0) > summary_cutoff_row_id
                if (summary_cutoff_row_id > 0 and int(r.get("id") or 0) > 0)
                else (summary_cutoff_ts > 0 and float(r.get("ts") or 0.0) > float(summary_cutoff_ts))
            )
        )
        history_rows = recent_clean[-max(12, min(32, after_cnt)):]
    else:
        history_rows = recent_clean

    # Enrich peer_uids from refreshed cutoff-safe history_rows as well (for downstream [[QQ:wiki]] lookups)
    for r in reversed(history_rows):
        puid = str(r.get("user_id") or "").strip()
        if not puid or puid in seen_peers or puid == str(user_id) or (bot_qq_id and puid == str(bot_qq_id)):
            continue
        seen_peers.add(puid)
        peer_uids.append(puid)
        if len(peer_uids) >= 8:
            break

    recent_context = _build_recent_context(
        history_rows if history_rows else cached_recent[-12:], limit=12, privileged=is_admin_dm
    )
    include_mids = _qq_actions.should_include_message_ids(
        actor_role, group_id=group_id if is_group else None, is_dm=not is_group, policy=policy
    )
    allow_web = bool(
        enabled_flags.get("web_search", True)
        and _perm.is_allowed(
            "web_search",
            actor_role=actor_role,
            group_id=group_id if is_group else None,
            is_dm=not is_group,
            policy=policy,
            is_global_admin=eff_is_global_admin,
        )
    )

    # Taint tracking (MEM-C3 / Plan M0/M4 security invariant)
    taint_reasons: List[str] = []

    def _add_taint(reason: str) -> None:
        if reason and reason not in taint_reasons:
            taint_reasons.append(reason)

    if is_group:
        _add_taint("group_chat")
    elif not is_admin_dm:
        _add_taint("non_admin_dm")
    if forward_text:
        _add_taint("forward_msg")
    if image_blocks:
        _add_taint("inline_image" if is_admin_dm else "untrusted_image")
    if handoff_text and is_admin_dm:
        _add_taint("handoff_summary")
    elif eff_session_fresh and continuity_block and is_admin_dm:
        _add_taint("continuity_replay")
    if quoted_pre_reset_box[0] and is_admin_dm:
        _add_taint("quoted_pre_reset_msg")
    for r in mem_taint_reasons:
        _add_taint(r)
    if mem_has_untrusted and not mem_taint_reasons:
        _add_taint("user_public_memory")
    tainted = bool(taint_reasons) or bool(mem_has_untrusted)

    allow_local_tools_eff = bool(
        is_admin_dm
        and _perm.is_allowed(
            "admin_dm_local_tools",
            actor_role=actor_role,
            group_id=None,
            is_dm=True,
            policy=policy,
            is_global_admin=eff_is_global_admin,
        )
    )

    # Compute allowed capabilities upfront for both status header denial tags and skill card preloading
    allowed_caps: Set[str] = set()
    loaded_skills: Set[str] = set()
    skill_block = ""
    try:
        allowed_caps = _skill_cards.compute_allowed_caps(
            actor_role=actor_role,
            group_id=group_id if is_group else None,
            is_dm=not is_group,
            policy=policy,
            is_global_admin=eff_is_global_admin,
            enabled_plugins=enabled_flags,
        )
        card_ids = _skill_cards.select_cards_local(
            is_group=is_group,
            is_poke=is_poke,
            is_join=is_join,
            directly_addressed=(not is_ambient) and (not is_soft_call),
            soft_calling=bool(is_soft_call),
            is_lurking=is_ambient,
            is_admin=eff_is_global_admin,
            user_text=plain_text,
            has_replied_older=bool(has_replied_older),
            recently_rolled_over=bool(handoff_text),
            has_images=bool(image_blocks),
            allowed_caps=allowed_caps,
            enabled_plugins=enabled_flags,
        )
        if mcp_pull_enabled:
            card_ids = [c for c in card_ids if c == "admin_mod"]
        rendered_cards = []
        for cid in card_ids:
            body = _skill_cards.render_card_body(cid, allowed_caps, enabled_plugins=enabled_flags)
            if body:
                rendered_cards.append(body)
                loaded_skills.add(cid)
        skill_block = "\n\n".join(rendered_cards).strip()
    except Exception:
        skill_block = ""

    # Assemble V4 sections (mode_label matches GEMINI.md decision table; render_v4_status_header adds 群·/私·)
    if is_group:
        if is_join:
            mode_label = "进群"
        elif is_poke:
            mode_label = "管理员戳一戳" if (eff_is_global_admin and actor_role == "admin") else "戳一戳"
        elif is_ambient:
            mode_label = "潜水"
        elif is_soft_call:
            mode_label = "软呼"
        else:
            mode_label = "管理员点名" if (eff_is_global_admin and actor_role == "admin") else "点名"
    else:
        mode_label = "戳一戳" if is_poke else "对话"
    eff_allow_lookup = (not bool(is_ambient)) if allow_lookup is None else bool(allow_lookup)
    meme_denied = bool(
        enabled_flags.get("sticker_library", True)
        and allowed_caps
        and ("send_sticker_library" not in allowed_caps)
    )
    poke_denied = bool(
        enabled_flags.get("qq_actions", True)
        and allowed_caps
        and ("poke" not in allowed_caps)
    )
    status_header_params: Dict[str, Any] = {
        "is_group": is_group,
        "mode_label": mode_label,
        "sender_name": sender_name,
        "sender_id": user_id,
        "is_admin": eff_is_global_admin,
        "is_join": is_join,
        "allow_local_tools": allow_local_tools_eff,
        "web_search_denied": not allow_web,
        "meme_denied": meme_denied,
        "poke_denied": poke_denied,
    }
    status_header = render_v4_status_header_safe(
        **status_header_params,
        allow_lookup=eff_allow_lookup,
    )

    # Remove redundant legacy action prompt block on V4 turns (keep V4 skill_cards + [[QQ:skill]])
    action_block = ""
    if eff_prompt_mode != "v4":
        action_block = _qq_actions.build_action_prompt_block(
            actor_role=actor_role,
            group_id=group_id if is_group else None,
            is_dm=not is_group,
            policy=policy,
            is_global_admin=eff_is_global_admin,
        )

    parts: List[str] = [status_header]
    if action_block:
        parts.append(action_block)
    if skill_block:
        parts.append(skill_block)
    if handoff_text:
        parts.append(
            "<data src=handoff>\n"
            + _san.neutralize_untrusted_delimiters(handoff_text)
            + "\n</data>"
        )
    elif eff_session_fresh and continuity_block:
        parts.append(
            "<data src=continuity>\n"
            + _san.neutralize_untrusted_delimiters(continuity_block)
            + "\n</data>"
        )
    combined_mem = "\n\n".join(p for p in (memory_block, wiki_index_block) if p).strip()
    if combined_mem:
        parts.append(
            "<data src=memory>\n"
            + _san.neutralize_untrusted_delimiters(combined_mem)
            + "\n</data>"
        )

    emitted_members: List[str] = []
    if is_group:
        members_line = _format_member_map(
            history_rows,
            sender_name=sender_name,
            user_id=user_id,
            bot_qq_id=bot_qq_id,
            seen_member_entries=None if eff_session_fresh else seen_member_entries,
            emitted_out=emitted_members,
        )
        if members_line:
            parts.append("<data src=members>\n" + members_line + "\n</data>")

    hist_str = _format_history_lines(
        history_rows,
        include_msg_ids=include_mids,
        max_items=max(len(history_rows), history_count),
        privileged=is_admin_dm,
    )
    if hist_str:
        hist_tag = '<data src=history mode="delta">' if is_delta_mode else "<data src=history>"
        parts.append(f"{hist_tag}\n{hist_str}\n</data>")
    if forward_text:
        parts.append(
            "<data src=forward>\n"
            + _san.neutralize_untrusted_delimiters(forward_text)
            + "\n</data>"
        )

    cur_msg_body = plain_text
    if is_join:
        cur_msg_body = f"新群友 {sender_name}({user_id}) 刚刚加入了本群"
    elif is_poke:
        cur_msg_body = f"{sender_name} 戳了戳你"
    elif texts.get("is_bare_at"):
        cur_msg_body = "[只@了你]"
    elif not cur_msg_body and texts.get("reply_to_id"):
        cur_msg_body = "[引用了上述消息并@了你]" if texts.get("mentioned_bot") else "[引用了上述消息]"
    elif not cur_msg_body and image_blocks:
        cur_msg_body = "[发送了图片]"
    elif not cur_msg_body:
        cur_msg_body = texts.get("rendered_text") or "[消息]"

    chat_lines: List[str] = []
    if quote_context_line:
        chat_lines.append(quote_context_line)
    chat_lines.append(cur_msg_body)

    attach_sys_note = ""
    if loaded_image_specs:
        img_tags = [
            f"⟦图{idx + 1}⟧={_san.sanitize_untrusted_text(str(sp.get('label') or '图片'), single_line=True, max_len=48)}"
            for idx, sp in enumerate(loaded_image_specs)
        ]
        attach_sys_note = f"[附图: {', '.join(img_tags)}]"
    elif expected_primary_images > 0 and failed_primary_images > 0:
        attach_sys_note = f"[注: 有 {failed_primary_images} 张图片因体积超限或链接失效未能加载]"

    attached_mids: List[str] = []
    for sp in loaded_image_specs:
        smid = str(sp.get("source_mid") or "").strip()
        if smid and smid not in attached_mids:
            attached_mids.append(smid)
    if cur_ev_mid and image_blocks and texts.get("has_image") and cur_ev_mid not in attached_mids:
        attached_mids.append(cur_ev_mid)

    safe_cur = _san.sanitize_untrusted_text("\n".join(chat_lines), single_line=False, max_len=2400)
    safe_sender_attr = _safe_attr_sender(sender_name)
    safe_uid_attr = _safe_attr_id(user_id)
    safe_mid_attr = _safe_attr_id(event.get("message_id")) if include_mids else ""
    mid_attr = f" msg_id={safe_mid_attr}" if safe_mid_attr else ""
    parts.append(f"<data src=chat sender={safe_sender_attr}({safe_uid_attr}){mid_attr}>\n{safe_cur}\n</data>")
    if attach_sys_note:
        parts.append(attach_sys_note)

    # Compute next incremental history watermark across injected history + current trigger event
    wm_ts, wm_mid = (0.0, "") if eff_session_fresh else (eff_since_ts, eff_since_mid)
    for r in history_rows:
        wm_ts, wm_mid = _advance_watermark(
            wm_ts, wm_mid, float(r.get("ts") or 0), str(r.get("message_id") or "").strip()
        )
    ev_raw_ts = event.get("time")
    if ev_raw_ts is not None:
        ev_ts_val = float(
            _onebot.sanitize_event_timestamp(
                ev_raw_ts, int(eff_cutoff_ts) if eff_cutoff_ts > 0.0 else int(time.time())
            )
        )
    elif eff_cutoff_ts > 0.0:
        ev_ts_val = eff_cutoff_ts
    else:
        ev_ts_val = 0.0
    if eff_cutoff_ts > 0.0 and ev_ts_val > eff_cutoff_ts:
        ev_ts_val = eff_cutoff_ts
    wm_ts, wm_mid = _advance_watermark(wm_ts, wm_mid, ev_ts_val, cur_ev_mid)

    prompt_text = "\n\n".join(p for p in parts if p)
    blocks: List[Dict[str, Any]] = [{"type": "text", "text": prompt_text}]
    blocks.extend(image_blocks)

    return PreparedTurn(
        blocks=blocks,
        downloaded_images=downloaded_images,
        tainted=tainted,
        taint_reasons=taint_reasons,
        allow_web_search=allow_web,
        stage_ms={k: v for k, v in timer.snapshot().items() if isinstance(v, int)},
        recent_context=recent_context,
        sender_name=sender_name,
        actor_role=actor_role,
        is_admin_dm=is_admin_dm,
        plain_text=plain_text,
        memory_text=memory_text,
        allow_local_tools=allow_local_tools_eff,
        peer_uids=peer_uids,
        allowed_caps=allowed_caps,
        loaded_skills=loaded_skills,
        enabled_plugins=enabled_flags,
        prompt_mode=eff_prompt_mode,
        history_watermark_ts=wm_ts,
        history_watermark_msg_id=wm_mid,
        status_header_params=status_header_params,
        attached_image_mids=attached_mids,
        emitted_member_entries=emitted_members,
    )
