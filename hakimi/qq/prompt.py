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
import inspect
import json
import os
import re
import sqlite3
import time
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional, Set, Tuple

from hakimi.infra import env as _env
from hakimi.infra import http as _http
from hakimi.infra import permissions as _perm
from hakimi.infra import plugins as _plugins
from hakimi.infra import sanitize as _san
from hakimi.store import messages as _store_msgs
from hakimi.store import sessions as _store_sess
import emotion_state as _emotion
import prompt_diet as _prompt_diet
import prompt_spec as _prompt_spec
import qq_actions as _qq_actions
import skill_cards as _skill_cards
import social_ml as _social_ml
import user_memory as _user_memory

from . import onebot as _onebot

TZ_CN = datetime.timezone(datetime.timedelta(hours=8))

NormalizeImageFn = Callable[[bytes], Awaitable[Dict[str, Any]]]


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

    emotion_settings: Dict[str, Any] = dataclasses.field(default_factory=dict)
    mood_before: str = ""
    affinity_before: Optional[int] = None
    image_fingerprints: List[str] = dataclasses.field(default_factory=list)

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
) -> str:
    """Render concise ``[成员] 昵称(QQ号)、...`` map for group turns aligned with ``prompt_spec.py:589``."""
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
    entries = [f"{names[uid]}({uid})" for uid in order[:max_members]]
    body = _san.neutralize_untrusted_delimiters("、".join(entries))
    return f"[成员] {body}" if body else ""


def render_v4_status_header_safe(*, allow_lookup: bool = True, **kwargs: Any) -> str:
    """Call ``prompt_spec.render_v4_status_header`` passing ``allow_lookup`` whenever supported."""
    fn = _prompt_spec.render_v4_status_header
    try:
        params = inspect.signature(fn).parameters
        accepts_allow_lookup = (
            "allow_lookup" in params
            or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        )
    except (TypeError, ValueError):
        accepts_allow_lookup = True
    if accepts_allow_lookup:
        return fn(**kwargs, allow_lookup=bool(allow_lookup))
    return fn(**kwargs)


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
            if len(recs) < count:
                db_rows = _store_msgs.get_recent(chat_key, limit=count, db_path=runtime_db_path)
                if len(db_rows) > len(recs):
                    return db_rows[-count:]
            recs.sort(key=lambda r: (int(r.get("ts") or 0), _num_mid(r.get("message_id"))))
            return recs[-count:]

    return _store_msgs.get_recent(chat_key, limit=count, db_path=runtime_db_path)


def _expand_forwards_sync(
    napcat: _onebot.NapCatHTTPClient,
    forward_ids: List[str],
    *,
    bot_qq_id: str = "",
    max_nodes: int = 20,
) -> str:
    if not forward_ids:
        return ""
    lines: List[str] = []
    for fid in forward_ids[:2]:
        try:
            nodes = napcat.get_forward_msg(fid)
        except Exception:
            nodes = []
        for node in nodes[:max_nodes]:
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
            tx = _onebot.extract_message_texts({"message": content}, bot_qq_id=bot_qq_id)
            body = _san.sanitize_untrusted_text(tx["rendered_text"], single_line=True, max_len=240)
            if body:
                lines.append(f"{sender}: {body}")
    return "\n".join(lines[:max_nodes])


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
    blocks: List[Dict[str, Any]] = []
    raw_list: List[bytes] = []
    for url in (image_urls or [])[:max_images]:
        try:
            raw, mime, _err = await asyncio.to_thread(
                _http.download_public_bytes,
                url,
                timeout=6.0,
                max_bytes=4 * 1024 * 1024,
                allow_fake_ip_qq_media=True,
            )
        except Exception:
            continue
        if not raw:
            continue
        if normalize_image_fn is not None:
            try:
                norm = await normalize_image_fn(raw)
                if isinstance(norm, dict) and norm.get("ok") and norm.get("b64"):
                    raw_list.append(raw)
                    blocks.append({
                        "type": "image",
                        "mimeType": str(norm.get("mime") or mime or "image/jpeg"),
                        "data": str(norm["b64"]),
                    })
            except Exception:
                pass
            continue
        raw_list.append(raw)
        blocks.append({
            "type": "image",
            "mimeType": mime or "image/jpeg",
            "data": base64.b64encode(raw).decode("ascii"),
        })
    return blocks, raw_list


def _prepare_emotion(
    chat_key: str, group_id: str, user_id: str, sender_name: str, plain_text: str,
    *, is_group: bool, is_ambient: bool, is_poke: bool, actor_role: str,
    settings: Dict[str, Any], downloaded_images: List[bytes], db_path: Optional[str],
    ml_settings: Dict[str, Any], ml_db_path: Optional[str], trigger_observed: bool,
) -> Tuple[str, str, str, int, List[str], List[str]]:
    mood_disabled = not settings.get("enable_mood_state", True)
    before = "" if mood_disabled else _emotion.format_mood_snapshot(
        _emotion.get_effective_mood(chat_key, db_path=db_path)
    )
    affinity = _emotion.get_user_affinity(is_group=is_group, sender_uid=user_id, db_path=db_path)
    if not trigger_observed and not mood_disabled and settings.get("enable_inbound_triggers", True):
        _emotion.apply_inbound_emotion_trigger(
            chat_key=chat_key, is_group=is_group, sender_uid=user_id, user_text=plain_text,
            is_poke=is_poke, expressiveness=settings.get("emotion_expressiveness", 2),
            affinity_gain_mult=settings.get("member_affinity_mult", 1.5)
            if is_group and actor_role != "admin" else 1.0,
            db_path=db_path, enable_ml_emotion=ml_settings.get("enable_ml_emotion", False),
            ml_min_conf=ml_settings.get("ml_emotion_min_conf", 0.62), ml_db_path=ml_db_path,
        )
    guide, state = _emotion.build_emotion_prompt_sections(
        {"is_group": is_group, "group_id": group_id, "sender_id": user_id, "is_lurking": is_ambient},
        settings, poke_desc="戳一戳" if is_poke else "", db_path=db_path,
    )
    image_memory: Dict[str, Any] = {}
    if downloaded_images and settings.get("enable_image_memory", True):
        image_memory = _emotion.observe_inbound_images(
            is_group=is_group, group_id=group_id, sender_uid=user_id, sender_name=sender_name,
            image_items=[{"fp": _emotion.compute_image_fingerprint(img)} for img in downloaded_images],
            db_path=db_path,
        )
        if image_memory.get("pending_fps"):
            state += "\n若图片特征值得记忆，可在 </reply> 前写 [[IMG_MEM:desc=简短描述]]。"
    return guide, state, before, affinity, image_memory.get("notes", []), image_memory.get("pending_fps", [])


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
    allow_lookup: Optional[bool] = None,
    prompt_mode: str = "",
    session_id: str = "",
    env: Optional[Dict[str, Any]] = None,
    runtime_db_path: Optional[str] = None,
    mem_db_path: Optional[str] = None,
    normalize_image_fn: Optional[NormalizeImageFn] = None,
    trace_id: str = "",
    apply_emotion: bool = False,
    social_settings: Optional[Dict[str, Any]] = None,
    social_db_path: Optional[str] = None,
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

    eff_since_ts = float(since_ts or 0.0)
    eff_since_mid = str(since_msg_id or "").strip()
    eff_cutoff_ts = float(cutoff_ts or 0.0)
    cur_ev_mid = str(event.get("message_id") or "").strip()
    excl_ids: Set[str] = {str(x).strip() for x in (exclude_msg_ids or ()) if str(x or "").strip()}
    if cur_ev_mid:
        excl_ids.add(cur_ev_mid)
    eff_session_fresh = bool(session_is_fresh)
    is_delta_mode = (not eff_session_fresh) and (eff_since_ts > 0.0)

    # Fast local seed for recent_context, peer_users & incremental delta history (<0.5ms, offloaded to thread)
    local_fetch_lim = max(history_count * 2, 40) if is_delta_mode else max(12 + len(excl_ids), 24)
    cached_recent_raw = await asyncio.to_thread(
        _store_msgs.get_recent, chat_key, limit=local_fetch_lim, db_path=runtime_db_path
    )
    cached_recent = _filter_history_rows(
        cached_recent_raw,
        session_is_fresh=True,
        since_ts=0.0,
        since_msg_id="",
        cutoff_ts=eff_cutoff_ts,
        exclude_msg_ids=excl_ids,
        max_items=12,
    )
    recent_ctx_str = _format_history_lines(
        cached_recent, include_msg_ids=False, max_items=10, privileged=is_admin_dm
    )
    recent_ctx_lines = [ln for ln in recent_ctx_str.splitlines() if ln.strip()]

    peer_users: List[Dict[str, str]] = []
    peer_uids: List[str] = []
    seen_peers: Set[str] = set()
    for r in reversed(cached_recent):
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
        fetch_count = min(60, history_count + min(20, len(excl_ids)))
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

    async def _do_images() -> Tuple[List[Dict[str, Any]], List[bytes]]:
        if not vision_on or not texts.get("image_urls"):
            return [], []
        t0 = time.monotonic()
        imgs, raw_imgs = await _fetch_and_normalize_images(
            list(texts.get("image_urls") or []),
            normalize_image_fn=normalize_image_fn,
        )
        timer.record("vision_ms", time.monotonic() - t0)
        return imgs, raw_imgs

    async def _do_forwards() -> str:
        # SYS-M1: honor forward_msg_read plugin toggle and pass bot_qq_id="" to prevent @bot spoofing
        if not _plugins.is_enabled("forward_msg_read") or not enabled_flags.get("forward_msg_read", True):
            return ""
        if not texts.get("forward_ids"):
            return ""
        return await asyncio.to_thread(
            _expand_forwards_sync,
            napcat,
            list(texts.get("forward_ids") or []),
            bot_qq_id="",
        )

    async def _do_memory() -> Tuple[str, str, str, bool, List[str]]:
        if not mem_recall_on:
            return "", "", "", False, []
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
                enabled_plugins=enabled_flags,
                plugin_settings=plugin_settings,
            )
            wiki_index = ""
            wiki_has_untrusted = False
            wiki_taints: List[str] = []
            if eff_prompt_mode == "v4" and (is_first_turn and eff_session_fresh) and enabled_flags.get("memory_recall", True):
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
        (image_blocks, downloaded_images),
        forward_text,
        (continuity_block, memory_block, wiki_index_block, mem_has_untrusted, mem_taint_reasons),
    ) = await asyncio.gather(
        _do_history(),
        _do_images(),
        _do_forwards(),
        _do_memory(),
    )
    timer.record("pre_ms", timer.elapsed_ms() / 1000.0)

    # Apply future-message cutoff, excluded message IDs, and incremental delta watermark filter
    history_rows = _filter_history_rows(
        raw_history_rows,
        session_is_fresh=eff_session_fresh,
        since_ts=eff_since_ts,
        since_msg_id=eff_since_mid,
        cutoff_ts=eff_cutoff_ts,
        exclude_msg_ids=excl_ids,
        max_items=history_count,
    )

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
        history_rows if history_rows else cached_recent, limit=12, privileged=is_admin_dm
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

    # Check pending rollover handoff summary from runtime.db:sessions (off event loop)
    handoff_text = ""
    try:
        sess_row = await asyncio.to_thread(_store_sess.get_session, chat_key, db_path=runtime_db_path)
        if sess_row and str(sess_row.get("pending_summary") or "").strip():
            handoff_text = str(sess_row["pending_summary"]).strip()
    except Exception:
        pass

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
    status_header_params: Dict[str, Any] = {
        "is_group": is_group,
        "mode_label": mode_label,
        "sender_name": sender_name,
        "sender_id": user_id,
        "is_admin": eff_is_global_admin,
        "is_join": is_join,
        "allow_local_tools": allow_local_tools_eff,
        "web_search_denied": not allow_web,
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

    # V4 skill card preloading (SYS-M10: pass is_join & soft_calling)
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
            recently_rolled_over=bool(handoff_text),
            has_images=bool(image_blocks),
            allowed_caps=allowed_caps,
            enabled_plugins=enabled_flags,
        )
        rendered_cards = []
        for cid in card_ids:
            body = _skill_cards.render_card_body(cid, allowed_caps, enabled_plugins=enabled_flags)
            if body:
                rendered_cards.append(body)
                loaded_skills.add(cid)
        skill_block = "\n\n".join(rendered_cards).strip()
    except Exception:
        skill_block = ""

    parts: List[str] = [status_header]
    if is_group and (is_ambient or texts.get("replied_to_bot")) and "poke" in allowed_caps:
        sender_qq = _safe_attr_id(user_id)
        if sender_qq:
            parts.append(
                f"[本轮状态补充] 觉得有趣、对方立 flag 或熟人冒泡时，可偶尔只输出 "
                f"<reply>[[QQ:poke qq={sender_qq}]]</reply> 默默戳对方一下，无需正文，也别同时写 <silent/>。"
            )

    emotion_on = apply_emotion and not is_join and bool(enabled_flags.get("emotion_engine"))
    emotion_settings: Dict[str, Any] = {}
    mood_before, affinity_before, image_fingerprints = "", None, []
    if emotion_on:
        emotion_settings = dict(plugin_settings.get("emotion_engine") or {})
        guide, state, mood_before, affinity_before, image_notes, image_fingerprints = await asyncio.to_thread(
            _prepare_emotion, chat_key, group_id, user_id, sender_name, plain_text,
            is_group=is_group, is_ambient=is_ambient, is_poke=is_poke, actor_role=actor_role,
            settings=emotion_settings, downloaded_images=downloaded_images, db_path=mem_db_path,
            ml_settings=social_settings or {}, ml_db_path=social_db_path,
            trigger_observed=bool(is_poke and event.get("_emotion_poke_observed")),
        )
        if guide and session_is_fresh:
            parts.append(guide)
        if state:
            parts.append(state)
        if image_notes:
            parts.append("<data src=image_memory>\n" +
                         _san.neutralize_untrusted_delimiters("\n".join(image_notes)) + "\n</data>")
    if (is_group and not is_ambient and not is_poke and not is_join
            and social_settings and social_settings.get("enable_style_fewshot", True) and plain_text):
        try:
            fewshot = await asyncio.to_thread(
                _social_ml.build_style_fewshot_block, chat_key, plain_text,
                limit=social_settings.get("max_style_exemplars", 2), db_path=social_db_path,
            )
        except (OSError, sqlite3.Error):
            fewshot = ""
        if fewshot:
            parts.append("<data src=style_fewshot>\n"
                         + _san.neutralize_untrusted_delimiters(fewshot) + "\n</data>")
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
    if eff_session_fresh and continuity_block:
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

    if is_group:
        members_line = _format_member_map(
            history_rows,
            sender_name=sender_name,
            user_id=user_id,
            bot_qq_id=bot_qq_id,
        )
        if members_line:
            parts.append("<data src=members>\n" + members_line + "\n</data>")

    hist_str = _format_history_lines(
        history_rows, include_msg_ids=include_mids, max_items=history_count, privileged=is_admin_dm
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

    reply_id = str(texts.get("reply_to_id") or "")
    if reply_id and reply_id not in excl_ids:
        quote_rows = _filter_history_rows(
            list(cached_recent_raw) + list(raw_history_rows),
            session_is_fresh=True, since_ts=0, since_msg_id="",
            cutoff_ts=eff_cutoff_ts, exclude_msg_ids=excl_ids, max_items=500,
        )
        quoted = next((row for row in reversed(quote_rows)
                       if str(row.get("message_id") or "") == reply_id), None)
        if quoted:
            replied_sender = _safe_attr_sender(quoted.get("sender_name") or quoted.get("user_id"))
            replied_text = _san.sanitize_untrusted_text(
                str(quoted.get("text") or quoted.get("plain_text") or quoted.get("rendered_text") or ""),
                single_line=True, max_len=220,
            )
            if replied_text:
                parts.append(f"<data src=quote sender={replied_sender}>\n{replied_text}\n</data>")

    cur_msg_body = plain_text
    if is_join:
        cur_msg_body = f"新群友 {sender_name}({user_id}) 刚刚加入了本群"
    elif is_poke:
        cur_msg_body = f"{sender_name} 戳了戳你"
    elif texts.get("is_bare_at"):
        cur_msg_body = "[只@了你]"
    elif not cur_msg_body and image_blocks:
        cur_msg_body = "[发送了图片]"
    elif not cur_msg_body:
        cur_msg_body = texts.get("rendered_text") or "[消息]"

    safe_cur = _san.sanitize_untrusted_text(cur_msg_body, single_line=False, max_len=2000)
    safe_sender_attr = _safe_attr_sender(sender_name)
    safe_uid_attr = _safe_attr_id(user_id)
    safe_mid_attr = _safe_attr_id(event.get("message_id")) if include_mids else ""
    mid_attr = f" msg_id={safe_mid_attr}" if safe_mid_attr else ""
    parts.append(f"<data src=chat sender={safe_sender_attr}({safe_uid_attr}){mid_attr}>\n{safe_cur}\n</data>")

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
        emotion_settings=emotion_settings,
        mood_before=mood_before,
        affinity_before=affinity_before,
        image_fingerprints=image_fingerprints,
    )
