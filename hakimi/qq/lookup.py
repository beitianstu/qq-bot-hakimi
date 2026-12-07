"""Read-only multi-round lookup executor for ``[[QQ:skill]]``, ``[[QQ:wiki]]``, and ``[[QQ:history]]``.

Security & architectural guarantees (MEM-C7, Red P1-1, Round-2 P1-5):
- Python 3.9+ stdlib + Architecture B Layer 0/1/root domain helpers ONLY.
  NEVER imports ``hakimi.acp``, ``hakimi.daemons``, or ``webui``.
- Hard-binds every lookup to the verified current ``chat_key`` — model-supplied
  ``group_id`` / ``user_id`` / ``chat_key`` arguments can NEVER escape the active chat.
- Enforces BOTH ``bot_permissions`` AND ``enabled_plugins`` BEFORE executing each directive.
- Neutralizes untrusted lookup payloads and wraps each result ONCE in ``<data src=...>...</data>``.
- Normalizes returned history images exclusively via ``download_public_bytes`` + ``normalize_image_fn``
  (dropping images on failure; NEVER falls back to raw base64).
"""
from __future__ import annotations

import asyncio
import inspect
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Set, Tuple

import chat_history as _chat_history
from hakimi.infra import http as _http
from hakimi.infra import outbound_protocol as _outbound
from hakimi.infra import permissions as _perm
from hakimi.infra import sanitize as _san
import skill_cards as _skill_cards
import user_memory as _user_memory


def _bind_chat_scope(
    chat_key: str,
    is_group: bool,
    group_id: str,
    user_id: str,
) -> Tuple[str, bool, str, str]:
    """Derive canonical chat scope strictly bound to ``chat_key``."""
    ck = str(chat_key or "").strip()
    if ck.startswith("g:"):
        gid = ck[2:].strip()
        return f"g:{gid}", True, gid, str(user_id or "").strip()
    if ck.startswith("dm:"):
        uid = ck[3:].strip()
        return f"dm:{uid}", False, "", uid
    if is_group:
        gid = str(group_id or "").strip()
        return (f"g:{gid}" if gid else ""), True, gid, str(user_id or "").strip()
    uid = str(user_id or "").strip()
    return (f"dm:{uid}" if uid else ""), False, "", uid


def _plugin_flag(enabled_plugins: Mapping[str, bool], *keys: str, default: bool = True) -> bool:
    for k in keys:
        if k in enabled_plugins and not bool(enabled_plugins[k]):
            return False
    return default


async def _normalize_history_images(
    urls: Iterable[str],
    *,
    normalize_image_fn: Optional[Callable],
    max_images: int = 2,
) -> List[Dict[str, Any]]:
    """Download public history image URLs and normalize via ``normalize_image_fn`` (drop on failure)."""
    if normalize_image_fn is None or max_images <= 0:
        return []
    out: List[Dict[str, Any]] = []
    seen_urls: Set[str] = set()
    for raw_url in urls:
        if len(out) >= max_images:
            break
        u = str(raw_url or "").strip()
        if not u or u in seen_urls or not u.startswith(("http://", "https://")):
            continue
        seen_urls.add(u)
        try:
            raw, mime, _err = await asyncio.to_thread(
                _http.download_public_bytes,
                u,
                timeout=6.0,
                max_bytes=4 * 1024 * 1024,
                allow_fake_ip_qq_media=True,
            )
        except Exception:
            continue
        if not raw:
            continue
        try:
            res = normalize_image_fn(raw)
            if inspect.isawaitable(res):
                res = await res
            if isinstance(res, dict) and res.get("ok") and res.get("b64"):
                out.append({
                    "type": "image",
                    "mimeType": str(res.get("mime") or mime or "image/jpeg"),
                    "data": str(res["b64"]),
                })
        except Exception:
            # Fail-closed: NEVER fall back to raw base64
            continue
    return out


async def execute_lookup_bundle(
    bundle: _outbound.LookupBundle,
    *,
    chat_key: str,
    is_group: bool,
    group_id: str,
    user_id: str,
    actor_role: str,
    is_global_admin: bool,
    bot_qq_id: str,
    peer_uids: Iterable[str],
    allowed_caps: Set[str],
    enabled_plugins: Mapping[str, bool],
    runtime_db_path: str,
    mem_db_path: str,
    napcat_tuple_call: Optional[Callable] = None,
    seen_queries: Optional[Set[str]] = None,
    loaded_skills: Optional[Set[str]] = None,
    normalize_image_fn: Optional[Callable] = None,
    max_wiki: int = 2,
    max_history: int = 2,
) -> Dict[str, Any]:
    """Execute whitelisted read-only lookup directives strictly scoped to ``chat_key``."""
    bound_ck, eff_is_group, eff_gid, eff_uid = _bind_chat_scope(chat_key, is_group, group_id, user_id)
    if bundle is None or not getattr(bundle, "has_any", False) or not bound_ck:
        return {"text": "", "images": [], "has_taint": False, "taint_reasons": [], "executed": 0}

    plugins_map: Dict[str, bool] = {str(k): bool(v) for k, v in (enabled_plugins or {}).items()}
    seen: Set[str] = seen_queries if seen_queries is not None else set()
    loaded: Set[str] = loaded_skills if loaded_skills is not None else set()
    policy = _perm.load_policy_snapshot()

    # Enforce bot_permissions strictly on top of caller-supplied allowed_caps
    perm_gid = eff_gid if eff_is_group else None
    perm_is_dm = not eff_is_group
    eff_allowed_caps: Set[str] = set()
    for cap in (allowed_caps or set()):
        if _perm.is_allowed(
            cap,
            actor_role=actor_role,
            group_id=perm_gid,
            is_dm=perm_is_dm,
            policy=policy,
            is_global_admin=is_global_admin,
        ):
            eff_allowed_caps.add(cap)

    history_plugin_on = _plugin_flag(plugins_map, "history_lookup", "chat_history_lookup", default=True)
    memory_plugin_on = _plugin_flag(plugins_map, "memory_recall", default=True)
    vision_plugin_on = _plugin_flag(plugins_map, "multimodal_vision", default=True)

    history_perm_ok = (
        history_plugin_on
        and ("chat_history_lookup" in eff_allowed_caps)
        and _perm.is_allowed(
            "chat_history_lookup",
            actor_role=actor_role,
            group_id=perm_gid,
            is_dm=perm_is_dm,
            policy=policy,
            is_global_admin=is_global_admin,
        )
    )

    sections: List[str] = []
    images: List[Dict[str, Any]] = []
    taint_reasons: List[str] = []
    has_taint = False
    executed = 0

    def _add_taint(reason: str) -> None:
        nonlocal has_taint
        has_taint = True
        if reason and reason not in taint_reasons:
            taint_reasons.append(reason)

    # ------------------------------------------------------------------
    # 1. [[QQ:skill ...]] — Trusted local skill cards (permission-filtered)
    # ------------------------------------------------------------------
    if bundle.skill:
        parsed_skills = _skill_cards.extract_skill_directives("\n".join(bundle.skill))
        req_ids: List[str] = []
        for item in parsed_skills:
            cid = str(item.get("card_id") or "").strip().lower()
            if cid and cid not in loaded and cid not in req_ids:
                req_ids.append(cid)
        if req_ids:
            loaded_pairs, denied_ids = _skill_cards.load_cards(
                req_ids,
                eff_allowed_caps,
                enabled_plugins=plugins_map,
            )
            for cid, body in loaded_pairs:
                loaded.add(cid)
                sections.append(body)
                executed += 1
            if denied_ids:
                safe_denied = [
                    _san.neutralize_untrusted_delimiters(str(d))
                    for d in denied_ids
                    if str(d or "").strip()
                ]
                if safe_denied:
                    sections.append(f"[技能卡未授权或未启用: {', '.join(safe_denied)}]")

    # ------------------------------------------------------------------
    # 2. [[QQ:wiki ...]] — Scoped Layer-2/3 memory wiki query
    # ------------------------------------------------------------------
    if bundle.wiki:
        parsed_wikis = _skill_cards.extract_wiki_directives("\n".join(bundle.wiki))
        if not memory_plugin_on:
            sections.append("<data src=wiki>\n[知识页]\n（长期记忆查阅已关闭）\n</data>")
        else:
            wiki_run = 0
            peer_list = [str(p).strip() for p in (peer_uids or ()) if str(p).strip()]
            for item in parsed_wikis:
                if wiki_run >= max(0, int(max_wiki)):
                    break
                q = str(item.get("query") or "").strip()
                who = str(item.get("who") or "").strip()
                lim = max(1, min(10, int(item.get("limit") or 5)))
                fp = f"wiki:{q.lower()}|{who.lower()}|{lim}"
                if fp in seen:
                    continue
                seen.add(fp)
                wiki_run += 1
                res = await asyncio.to_thread(
                    _user_memory.query_wiki_page,
                    q,
                    is_group=eff_is_group,
                    group_id=eff_gid,
                    user_id=eff_uid,
                    peer_uids=peer_list,
                    who=who,
                    limit=lim,
                    db_path=mem_db_path,
                    wrap_fence=False,
                    enabled_plugins=plugins_map,
                )
                raw_body = str((res or {}).get("body") or (res or {}).get("block") or "").strip()
                safe_body = _san.neutralize_untrusted_delimiters(raw_body)
                if safe_body:
                    sections.append(f"<data src=wiki>\n{safe_body}\n</data>")
                executed += 1
                if (res or {}).get("has_untrusted_group_data"):
                    _add_taint("wiki_untrusted_group_data")
                elif (res or {}).get("items"):
                    own_dm_scope = f"dm:{eff_uid}"
                    for it in (res or {}).get("items") or ():
                        if isinstance(it, dict):
                            sc = str(it.get("scope") or "").strip()
                            if sc and sc not in (own_dm_scope, "dm_private"):
                                _add_taint("wiki_public_memory")
                                break

    # ------------------------------------------------------------------
    # 3. [[QQ:history ...]] — Hard-bound current-chat history query
    # ------------------------------------------------------------------
    if bundle.history:
        parsed_hist = _chat_history.extract_history_directives("\n".join(bundle.history))
        if not history_perm_ok:
            sections.append("<data src=history>\n（当前无权查阅历史记录或历史查阅插件未启用）\n</data>")
        else:
            def _unwrap(ep: str, payload: Dict[str, Any], timeout: float = 4.0) -> Any:
                if napcat_tuple_call is None:
                    return None
                try:
                    tup = napcat_tuple_call(ep, payload, timeout=timeout)
                    if isinstance(tup, tuple) and len(tup) >= 2:
                        ok, data = tup[0], tup[1]
                        return data if ok else None
                    return tup
                except Exception:
                    return None

            hist_run = 0
            pending_img_urls: List[str] = []
            for qspec in parsed_hist:
                if hist_run >= max(0, int(max_history)):
                    break
                fp = f"history:{_chat_history.query_fingerprint(qspec)}"
                if fp in seen:
                    continue
                seen.add(fp)
                hist_run += 1
                res = await asyncio.to_thread(
                    _chat_history.run_query,
                    qspec,
                    is_group=eff_is_group,
                    group_id=eff_gid,
                    dm_user_id="" if eff_is_group else eff_uid,
                    bot_qq_id=str(bot_qq_id or ""),
                    napcat_fn=_unwrap,
                    db_path=runtime_db_path,
                    sessions_dir="",
                )
                summary = str((res or {}).get("summary") or "").strip()
                safe_summary = _san.neutralize_untrusted_delimiters(summary)
                if safe_summary:
                    sections.append(f"<data src=history>\n{safe_summary}\n</data>")
                executed += 1
                if int((res or {}).get("count") or 0) > 0 or safe_summary:
                    _add_taint("history_lookup")
                for u in (res or {}).get("image_urls") or ():
                    if u and len(pending_img_urls) < 4:
                        pending_img_urls.append(str(u))

            if pending_img_urls and vision_plugin_on and normalize_image_fn is not None:
                norm_imgs = await _normalize_history_images(
                    pending_img_urls,
                    normalize_image_fn=normalize_image_fn,
                    max_images=2,
                )
                if norm_imgs:
                    images.extend(norm_imgs)
                    _add_taint("history_lookup_image")

    return {
        "text": "\n\n".join(s for s in sections if s),
        "images": images,
        "has_taint": has_taint,
        "taint_reasons": taint_reasons,
        "executed": executed,
    }
