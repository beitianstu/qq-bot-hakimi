"""V4 prompt assembly, concurrent 4-way pre-processing, security fences & taint tracking.

Depends ONLY on ``hakimi.infra``, ``hakimi.store``, ``memory_engine``, and root domain
helpers (``prompt_spec``, ``prompt_diet``, ``skill_cards``, ``qq_actions``). Never imports
``hakimi.acp`` or ``hakimi.daemons`` (media normalization is injected as an async callback).
"""
from __future__ import annotations

import asyncio
import base64
import dataclasses
import datetime
import os
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from hakimi.infra import env as _env
from hakimi.infra import http as _http
from hakimi.infra import permissions as _perm
from hakimi.infra import plugins as _plugins
from hakimi.infra import sanitize as _san
from hakimi.store import messages as _store_msgs
from hakimi.store import sessions as _store_sess
from memory_engine import retrieve as _mem_retrieve
import prompt_spec as _prompt_spec
import qq_actions as _qq_actions
import skill_cards as _skill_cards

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


def _build_recent_context(rows: List[Dict[str, Any]], *, limit: int = 12) -> List[Dict[str, Any]]:
    """Build ``recent_context`` list expected by ``memory_engine.retrieve.retrieve_context``."""
    out: List[Dict[str, Any]] = []
    for r in rows[-limit:]:
        txt = str(r.get("text") or "").strip()
        if not txt:
            continue
        out.append({
            "sender_uid": str(r.get("user_id") or r.get("sender_uid") or ""),
            "sender_name": str(r.get("sender_name") or ""),
            "text": txt[:300],
            "is_bot": bool(r.get("is_bot")),
            "ts": int(r.get("ts") or 0),
        })
    return out


def _format_history_lines(
    rows: List[Dict[str, Any]],
    *,
    include_msg_ids: bool = False,
    max_items: int = 20,
) -> str:
    lines: List[str] = []
    for r in rows[-max_items:]:
        ts_val = int(r.get("ts") or 0)
        hm = datetime.datetime.fromtimestamp(ts_val, TZ_CN).strftime("%H:%M") if ts_val > 0 else "--:--"
        sender = _san.sanitize_untrusted_text(str(r.get("sender_name") or "群友"), single_line=True, max_len=24)
        uid = str(r.get("user_id") or "").strip()
        role_tag = "你" if r.get("is_bot") else (f"{sender}({uid})" if uid else sender)
        mid_tag = f" [msg_id={r.get('message_id')}]" if (include_msg_ids and r.get("message_id")) else ""
        body = _san.sanitize_untrusted_text(str(r.get("text") or ""), single_line=True, max_len=360)
        if body:
            lines.append(f"[{hm}] {role_tag}{mid_tag}: {body}")
    return "\n".join(lines)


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
) -> List[Dict[str, Any]]:
    """Fetch recent NapCat history (best-effort), archive into runtime.db, and return chronological rows."""
    try:
        if is_group and group_id:
            raw_msgs = napcat.get_group_msg_history(group_id, count=count)
        elif (not is_group) and user_id:
            raw_msgs = napcat.get_friend_msg_history(user_id, count=min(15, count))
        else:
            raw_msgs = []
    except Exception:
        raw_msgs = []

    if raw_msgs:
        recs: List[Dict[str, Any]] = []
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
            recs.append({
                "chat_key": chat_key,
                "message_id": mid,
                "message_seq": int(m.get("message_seq") or 0),
                "ts": int(m.get("time") or time.time()),
                "user_id": uid,
                "sender_name": sname,
                "is_bot": 1 if is_bot else 0,
                "reply_to_id": tx["reply_to_id"],
                "text": tx["rendered_text"],
                "has_image": 1 if tx["has_image"] else 0,
                "image_urls": ",".join(tx["image_urls"]),
                "source": "napcat_history",
            })
        if recs:
            try:
                _store_msgs.upsert_messages(recs, db_path=runtime_db_path)
            except Exception:
                pass
            recs.sort(key=lambda r: (int(r.get("ts") or 0), str(r.get("message_id") or "")))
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
            sender = _san.sanitize_untrusted_text(
                str(nd.get("nickname") or nd.get("name") or (nd.get("sender") or {}).get("nickname") or "群友"),
                single_line=True,
                max_len=24,
            )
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
        raw_list.append(raw)
        if normalize_image_fn is not None:
            try:
                norm = await normalize_image_fn(raw)
                if norm.get("ok") and norm.get("b64"):
                    blocks.append({
                        "type": "image",
                        "mimeType": str(norm.get("mime") or mime or "image/jpeg"),
                        "data": str(norm["b64"]),
                    })
                    continue
            except Exception:
                pass
        blocks.append({
            "type": "image",
            "mimeType": mime or "image/jpeg",
            "data": base64.b64encode(raw).decode("ascii"),
        })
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
    is_poke: bool = False,
    is_join: bool = False,
    session_id: str = "",
    env: Optional[Dict[str, Any]] = None,
    runtime_db_path: Optional[str] = None,
    mem_db_path: Optional[str] = None,
    normalize_image_fn: Optional[NormalizeImageFn] = None,
    trace_id: str = "",
) -> PreparedTurn:
    """Concurrently pre-process history, images, forwards & Memory v2.1 recall into ACP prompt blocks."""
    timer = _san.StageTimer()
    sender_name = _onebot.extract_sender_name(event)
    plain_text = str(texts.get("plain_text") or "").strip()
    memory_text = str(texts.get("memory_text") or plain_text).strip()

    eff_env = env if isinstance(env, dict) else _env.parse_file()
    policy = _perm.load_policy_snapshot()
    enabled_flags = dict(_plugins.builtin_flags_snapshot())
    history_count = max(5, min(40, int(eff_env.get("GROUP_HISTORY_COUNT", "20") or 20)))
    admin_ids = set(_env.split_csv(eff_env.get("ADMIN_QQ_IDS", "")))
    eff_is_global_admin = bool(user_id in admin_ids) if is_global_admin is None else bool(is_global_admin)
    mem_recall_on = bool(enabled_flags.get("memory_recall", True)) and _env.coerce_bool(
        eff_env.get("USER_MEMORY_ENABLED", "1"), True
    )
    vision_on = bool(enabled_flags.get("multimodal_vision", True))

    # Fast local seed for recent_context (<0.5ms, offloaded to thread to never block loop)
    cached_recent = await asyncio.to_thread(_store_msgs.get_recent, chat_key, limit=12, db_path=runtime_db_path)
    recent_ctx_str = _format_history_lines(cached_recent, include_msg_ids=False, max_items=10)

    # Stage 1: concurrent 4-way gather (history, images, forwards, memory recall)
    async def _do_history() -> List[Dict[str, Any]]:
        return await asyncio.to_thread(
            _fetch_and_sync_history_sync,
            napcat,
            chat_key=chat_key,
            is_group=is_group,
            group_id=group_id,
            user_id=user_id,
            bot_qq_id=bot_qq_id,
            count=history_count,
            runtime_db_path=runtime_db_path,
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
        if not texts.get("forward_ids"):
            return ""
        return await asyncio.to_thread(
            _expand_forwards_sync,
            napcat,
            list(texts.get("forward_ids") or []),
            bot_qq_id=bot_qq_id,
        )

    async def _do_memory() -> Tuple[str, bool]:
        if not mem_recall_on:
            return "", False
        t0 = time.monotonic()
        try:
            res = await asyncio.to_thread(
                _mem_retrieve.build_recall_blocks,
                sender_id=user_id,
                sender_name=sender_name,
                query=memory_text or plain_text,
                is_group=is_group,
                group_id=group_id,
                admin_ids=admin_ids,
                session_id=session_id,
                db_path=mem_db_path,
                record_trace=True,
                is_admin=bool(user_id in admin_ids),
                is_lurking=bool(is_ambient),
                prompt_mode="v4",
                recent_context=recent_ctx_str,
            )
            timer.record("memory_ms", time.monotonic() - t0)
            block = str((res or {}).get("combined_block") or "").strip()
            selected = (res or {}).get("selected") or []
            has_pub_mem = any(
                str(it.get("scope") or "") == "user_public"
                for it in selected
                if isinstance(it, dict)
            ) or bool(res.get("l0_block") and is_admin_dm)
            return block, has_pub_mem
        except Exception:
            timer.record("memory_ms", time.monotonic() - t0)
            return "", False

    history_rows, (image_blocks, downloaded_images), forward_text, (memory_block, has_public_mem) = await asyncio.gather(
        _do_history(),
        _do_images(),
        _do_forwards(),
        _do_memory(),
    )
    timer.record("pre_ms", timer.elapsed_ms() / 1000.0)

    recent_context = _build_recent_context(history_rows, limit=12)
    include_mids = _qq_actions.should_include_message_ids(
        actor_role, group_id=group_id if is_group else None, is_dm=not is_group, policy=policy
    )
    allow_web = bool(
        _perm.is_allowed(
            "web_search",
            actor_role=actor_role,
            group_id=group_id if is_group else None,
            is_dm=not is_group,
            policy=policy,
            is_global_admin=eff_is_global_admin,
        )
    )

    # Taint tracking (Plan M0/M4 security invariant: covers untrusted group/forwards/public memory)
    taint_reasons: List[str] = []
    if is_group:
        taint_reasons.append("group_chat")
    elif not is_admin_dm:
        taint_reasons.append("non_admin_dm")
    if forward_text:
        taint_reasons.append("forward_msg")
    if image_blocks and not is_admin_dm:
        taint_reasons.append("untrusted_image")
    if has_public_mem and is_admin_dm:
        taint_reasons.append("user_public_memory")
    tainted = bool(taint_reasons)

    # Check pending rollover handoff summary from runtime.db:sessions (off event loop)
    handoff_text = ""
    try:
        sess_row = await asyncio.to_thread(_store_sess.get_session, chat_key, db_path=runtime_db_path)
        if sess_row and str(sess_row.get("pending_summary") or "").strip():
            handoff_text = str(sess_row["pending_summary"]).strip()
    except Exception:
        pass

    # Assemble V4 sections
    mode_label = (
        "群聊·新成员入群" if (is_group and is_join)
        else ("群聊·潜水插话" if (is_group and is_ambient) else ("群聊·直呼" if is_group else "私聊"))
    )
    status_header = _prompt_spec.render_v4_status_header(
        is_group=is_group,
        mode_label=mode_label,
        sender_name=sender_name,
        sender_id=user_id,
        is_admin=eff_is_global_admin,
        is_join=is_join,
        allow_local_tools=bool(is_admin_dm),
        web_search_denied=not allow_web,
    )
    action_block = _qq_actions.build_action_prompt_block(
        actor_role=actor_role,
        group_id=group_id if is_group else None,
        is_dm=not is_group,
        policy=policy,
        is_global_admin=eff_is_global_admin,
    )

    # Optional V4 skill card routing (with <data src=chat> fence)
    skill_block = ""
    try:
        allowed_caps = _skill_cards.compute_allowed_caps(
            actor_role=actor_role,
            group_id=group_id if is_group else None,
            is_dm=not is_group,
            policy=policy,
        )
        card_ids = _skill_cards.select_cards_local(
            is_group=is_group,
            is_poke=is_poke,
            directly_addressed=not is_ambient,
            is_lurking=is_ambient,
            is_admin=bool(user_id in admin_ids),
            user_text=plain_text,
            has_images=bool(image_blocks),
            allowed_caps=allowed_caps,
            enabled_plugins=enabled_flags,
        )
        rendered_cards = []
        for cid in card_ids:
            body = _skill_cards.render_card_body(cid, allowed_caps, enabled_plugins=enabled_flags)
            if body:
                rendered_cards.append(body)
        skill_block = "\n\n".join(rendered_cards).strip()
    except Exception:
        skill_block = ""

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
    if memory_block:
        parts.append(
            "<data src=memory>\n"
            + _san.neutralize_untrusted_delimiters(memory_block)
            + "\n</data>"
        )

    hist_str = _format_history_lines(history_rows, include_msg_ids=include_mids, max_items=history_count)
    if hist_str:
        parts.append("<data src=history>\n" + hist_str + "\n</data>")
    if forward_text:
        parts.append("<data src=forward>\n" + forward_text + "\n</data>")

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
    mid_attr = f" msg_id={event.get('message_id')}" if (include_mids and event.get("message_id")) else ""
    parts.append(f"<data src=chat sender={sender_name}({user_id}){mid_attr}>\n{safe_cur}\n</data>")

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
    )
