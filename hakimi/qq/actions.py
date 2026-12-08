"""Unified outbound directive execution, 3-phase atomic commit, permission filtering & archival."""
from __future__ import annotations

import asyncio
import collections
import re
import secrets
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple, Union

from hakimi.infra import env as _env
from hakimi.infra import outbound_protocol as _outbound
from hakimi.infra import permissions as _perm
from hakimi.infra import plugins as _plugins
from hakimi.infra import reply_guard as _rg
from hakimi.infra import sanitize as _san
from hakimi.store import messages as _store_msgs
from hakimi.store import tokens as _store_tokens
import qq_actions as _qq_actions

from . import onebot as _onebot

_SILENT_MARKERS = frozenset({"NO_REPLY", "[SILENT]", "[SKIP]", "[NO_REPLY]", "[[SILENT]]", "[[NO_REPLY]]"})
_DEFAULT_UPSTREAM_ERROR_REPLY = "这个我接不住 换个话题吧"


def _split_short_bubbles(text: str, limit: int) -> List[str]:
    # Keep code, tables, long answers, and inline QQ segments intact.
    if limit < 2 or len(text) > 240 or "`" in text or "|" not in text:
        return []
    if _san._CQ_INLINE_META_RE.search(text) or "\n|" in text or text.startswith("|"):
        return []
    parts = [part.strip() for part in text.split("||")]
    if len(parts) < 2 or not all(parts):
        return []
    return parts if len(parts) <= limit else parts[:limit - 1] + [" ".join(parts[limit - 1:])]


def _is_ascii_digits(val: Any) -> bool:
    s = str(val or "").strip()
    return bool(s) and s.isascii() and s.isdigit()


def _is_silent_reply(text: str, *, privileged: bool = False) -> bool:
    if _san.is_silent_marker_only(text):
        return True
    if _san.is_follow_repeat_only(text):
        return True
    if not privileged and _san.has_leading_silent_bleed(text, include_follow_repeat=True):
        return True
    return False


class BotMsgIdRing:
    """Thread-safe bounded FIFO ring of sent bot message IDs (max 512, SYS-H6)."""

    def __init__(self, maxlen: int = 512, initial: Optional[Iterable[Any]] = None) -> None:
        self._maxlen = max(16, int(maxlen))
        self._lock = threading.Lock()
        self._items: "collections.OrderedDict[str, None]" = collections.OrderedDict()
        if initial:
            for item in initial:
                self.add(item)

    def add(self, msg_id: Any) -> None:
        s = str(msg_id or "").strip()
        if not s:
            return
        with self._lock:
            if s in self._items:
                self._items.move_to_end(s)
                return
            self._items[s] = None
            while len(self._items) > self._maxlen:
                self._items.popitem(last=False)

    def discard(self, msg_id: Any) -> None:
        s = str(msg_id or "").strip()
        if not s:
            return
        with self._lock:
            self._items.pop(s, None)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def __contains__(self, msg_id: object) -> bool:
        s = str(msg_id or "").strip()
        if not s:
            return False
        with self._lock:
            return s in self._items

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)

    def __iter__(self):
        with self._lock:
            return iter(list(self._items.keys()))

    def snapshot(self) -> Set[str]:
        with self._lock:
            return set(self._items.keys())


class OutboundActionEngine:
    """3-Phase Plan → Validate → Commit outbound directive executor & archival engine."""

    def __init__(
        self,
        napcat: _onebot.NapCatHTTPClient,
        *,
        bot_qq_id: str = "",
        bot_msg_ids: Optional[Union[BotMsgIdRing, Set[str]]] = None,
        runtime_db_path: Optional[str] = None,
        project_dir: Optional[str] = None,
    ) -> None:
        self.napcat = napcat
        self.bot_qq_id = str(bot_qq_id or "").strip()
        if isinstance(bot_msg_ids, BotMsgIdRing):
            self.bot_msg_ids: Union[BotMsgIdRing, Set[str]] = bot_msg_ids
        elif bot_msg_ids is None:
            self.bot_msg_ids = BotMsgIdRing(maxlen=512)
        else:
            # Preserve caller-owned set reference if explicitly passed by tests, guarded by lock
            self.bot_msg_ids = bot_msg_ids
        self._legacy_set_lock = threading.Lock()
        self.runtime_db_path = runtime_db_path
        self.project_dir = project_dir or _qq_actions._SCRIPT_DIR

    def napcat_tuple_call(
        self,
        endpoint: str,
        payload: Optional[Dict[str, Any]] = None,
        timeout: float = 4.0,
    ) -> Tuple[bool, Any, str]:
        """3-tuple adapter ``(ok, data, err)`` matching ``onebot_common.napcat_api_post``."""
        res = self.napcat.call_api(endpoint, payload or {}, timeout=timeout)
        if not isinstance(res, dict):
            return False, None, "invalid_napcat_response"
        ok = str(res.get("status") or "").lower() == "ok" or res.get("retcode") == 0
        if ok:
            return True, res.get("data"), ""
        err = str(res.get("message") or res.get("wording") or f"retcode={res.get('retcode')}")
        return False, res.get("data"), err

    def _record_bot_msg(self, chat_key: str, msg_id: str, text: str) -> None:
        if msg_id:
            if isinstance(self.bot_msg_ids, BotMsgIdRing):
                self.bot_msg_ids.add(str(msg_id))
            else:
                with self._legacy_set_lock:
                    self.bot_msg_ids.add(str(msg_id))
                    if len(self.bot_msg_ids) > 512:
                        for old in list(self.bot_msg_ids)[:128]:
                            self.bot_msg_ids.discard(old)
        clean_txt = _san.redact_sensitive_text(str(text or "")).strip()
        if not clean_txt:
            return
        mid = str(msg_id or f"out:{int(time.time() * 1000)}")
        try:
            _store_msgs.upsert_messages(
                [{
                    "chat_key": chat_key,
                    "message_id": mid,
                    "ts": int(time.time()),
                    "user_id": self.bot_qq_id or "bot",
                    "sender_name": "哈基米",
                    "is_bot": 1,
                    "text": clean_txt[:4000],
                    "source": "bot_out",
                }],
                db_path=self.runtime_db_path,
            )
        except Exception:
            pass

    def _build_merged_forward_nodes(
        self,
        text: str,
        *,
        nickname: str = "哈基米",
        node_max_chars: int = 1200,
    ) -> List[Dict[str, Any]]:
        lim = max(300, int(node_max_chars or 1200))
        chunks: List[str] = []
        buf = ""
        for para in str(text).split("\n\n"):
            if len(buf) + len(para) + 2 > lim and buf:
                chunks.append(buf.strip())
                buf = para
            else:
                buf = f"{buf}\n\n{para}".strip() if buf else para
        if buf:
            chunks.append(buf.strip())
        return [
            {
                "type": "node",
                "data": {
                    "name": nickname or "哈基米",
                    "uin": self.bot_qq_id or "10000",
                    # Always wrap node content as a canonical OneBot v11 plain-text segment array
                    # so NapCat renders it literally and NEVER interprets any [CQ:...] substring!
                    "content": [{"type": "text", "data": {"text": ch}}],
                },
            }
            for ch in (chunks or [text])
        ]

    def _send_merged_forward(
        self,
        text: str,
        *,
        is_group: bool,
        group_id: str,
        user_id: str,
        nickname: str = "哈基米",
        node_max_chars: int = 1200,
        nodes: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        eff_nodes = nodes if nodes is not None else self._build_merged_forward_nodes(
            text, nickname=nickname, node_max_chars=node_max_chars
        )
        if is_group:
            gid = int(group_id) if _is_ascii_digits(group_id) else group_id
            return self.napcat.call_api("send_group_forward_msg", {"group_id": gid, "messages": eff_nodes})
        uid = int(user_id) if _is_ascii_digits(user_id) else user_id
        return self.napcat.call_api("send_private_forward_msg", {"user_id": uid, "messages": eff_nodes})

    def _prepare_outbound_delivery(
        self,
        *,
        message: Any,
        is_group: bool,
        group_id: str,
        user_id: str,
        actor_role: str = "member",
        is_global_admin: bool = False,
        is_repeat_follow: bool = False,
        reply_to_id: str = "",
        allow_control_tokens: bool = False,
        policy: Optional[Dict[str, Any]] = None,
        env: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Pure Phase-2 validation: runs control gate, merged-forward check & filter_outbound_onebot_send.

        Performs ZERO NapCat writes and returns the canonical validated OneBot payload ready to commit.
        """
        is_privileged_dm = (not is_group) and bool(is_global_admin)
        if (not allow_control_tokens) and _san.is_blocked_outbound_control_message(
            message,
            privileged=is_privileged_dm,
            allow_follow_repeat=False,
        ):
            return {"ok": False, "silent": True, "blocked": ["blocked:silent_control_token"]}

        eff_pol = policy if policy is not None else _perm.load_policy_snapshot()
        eff_env = env if isinstance(env, dict) else _env.parse_file()

        # Optional long-message merged forward fallback (validated purely via filter_outbound_onebot_send!)
        if (
            isinstance(message, str)
            and not is_repeat_follow
            and not _san._CQ_INLINE_META_RE.search(message)
        ):
            fwd_group = _env.coerce_bool(eff_env.get("FORWARD_LONG_MSG_GROUP", "1"), True)
            fwd_dm = _env.coerce_bool(eff_env.get("FORWARD_LONG_MSG_DM", "0"), False)
            min_chars = _env.safe_int(
                eff_env.get("FORWARD_MIN_CHARS") or eff_env.get("FORWARD_LONG_MSG_CHARS"), 300, min_val=150
            )
            min_lines = _env.safe_int(eff_env.get("FORWARD_MIN_LINES"), 12, min_val=3)
            node_max = _env.safe_int(eff_env.get("FORWARD_NODE_MAX_CHARS"), 800, min_val=300)
            fwd_nick = str(eff_env.get("FORWARD_NICKNAME") or "哈基米").strip() or "哈基米"
            line_cnt = message.count("\n") + 1
            fwd_perm_ok = (
                _plugins.is_enabled("long_msg_forward")
                and _perm.is_allowed(
                    "forward_long_msg",
                    actor_role=actor_role,
                    group_id=group_id if is_group else None,
                    is_dm=not is_group,
                    policy=eff_pol,
                    is_global_admin=bool(is_global_admin),
                )
            )
            grp_fwd_override = (
                bool(_perm.resolve_capability("forward_long_msg", group_id=group_id, policy=eff_pol).get("overridden"))
                if (is_group and group_id and fwd_perm_ok and not fwd_group)
                else False
            )
            if fwd_perm_ok and (len(message) >= min_chars or line_cnt >= min_lines) and (
                (is_group and (fwd_group or grp_fwd_override)) or ((not is_group) and fwd_dm)
            ):
                fwd_clean = _qq_actions._strip_raw_cq_codes(message).strip()
                if fwd_clean:
                    if (not allow_control_tokens) and _san.is_blocked_outbound_control_message(
                        fwd_clean,
                        privileged=is_privileged_dm,
                        allow_follow_repeat=False,
                    ):
                        return {"ok": False, "silent": True, "blocked": ["blocked:silent_control_token"]}
                    nodes = self._build_merged_forward_nodes(
                        fwd_clean, nickname=fwd_nick, node_max_chars=node_max
                    )
                    fwd_action = "send_group_forward_msg" if is_group else "send_private_forward_msg"
                    fwd_params: Dict[str, Any] = (
                        {"group_id": int(group_id) if _is_ascii_digits(group_id) else group_id, "messages": nodes}
                        if is_group
                        else {"user_id": int(user_id) if _is_ascii_digits(user_id) else user_id, "messages": nodes}
                    )
                    new_fwd, drop_fwd, fwd_notes = _qq_actions.filter_outbound_onebot_send(
                        {"action": fwd_action, "params": fwd_params},
                        actor_role=actor_role,
                        group_id=group_id if is_group else "",
                        is_dm=not is_group,
                        is_repeat_follow=is_repeat_follow,
                        policy=eff_pol,
                        is_global_admin=bool(is_global_admin),
                        allow_control_tokens=bool(allow_control_tokens),
                    )
                    if drop_fwd or not isinstance(new_fwd, dict):
                        return {"ok": False, "silent": True, "blocked": fwd_notes or ["blocked:forward_dropped"]}
                    kept_nodes = (new_fwd.get("params") or {}).get("messages")
                    if kept_nodes:
                        return {
                            "ok": True,
                            "mode": "forward",
                            "nodes": kept_nodes,
                            "fwd_clean": fwd_clean,
                            "fwd_nick": fwd_nick,
                            "node_max": node_max,
                            "audit_notes": fwd_notes,
                        }

        payload_msg: Any = message
        if reply_to_id and isinstance(message, str) and not message.startswith("[CQ:reply,"):
            if "[CQ:" in message:
                payload_msg = f"[CQ:reply,id={reply_to_id}]{message}"
            else:
                payload_msg = [
                    {"type": "reply", "data": {"id": str(reply_to_id)}},
                    {"type": "text", "data": {"text": message}},
                ]

        send_action = "send_group_msg" if is_group else "send_private_msg"
        send_params: Dict[str, Any] = (
            {"group_id": int(group_id) if _is_ascii_digits(group_id) else group_id, "message": payload_msg}
            if is_group
            else {"user_id": int(user_id) if _is_ascii_digits(user_id) else user_id, "message": payload_msg}
        )
        req_obj = {"action": send_action, "params": send_params}
        new_obj, drop_entirely, audit_notes = _qq_actions.filter_outbound_onebot_send(
            req_obj,
            actor_role=actor_role,
            group_id=group_id if is_group else "",
            is_dm=not is_group,
            is_repeat_follow=is_repeat_follow,
            policy=eff_pol,
            is_global_admin=bool(is_global_admin),
            allow_control_tokens=bool(allow_control_tokens),
        )
        if drop_entirely or not isinstance(new_obj, dict):
            return {"ok": False, "silent": True, "blocked": audit_notes or ["dropped_by_filter"]}

        filtered = (new_obj.get("params") or {}).get("message")
        if not filtered:
            return {"ok": False, "silent": True, "blocked": audit_notes or ["empty_after_filter"]}

        return {
            "ok": True,
            "mode": "message",
            "filtered": filtered,
            "audit_notes": audit_notes,
        }

    def _commit_outbound_delivery(
        self,
        delivery: Dict[str, Any],
        *,
        chat_key: str,
        is_group: bool,
        group_id: str,
        user_id: str,
        counter_metric: str = "bot_replies",
        fallback_message: Any = None,
        fallback_kwargs: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Commit a validated Phase-2 delivery payload via NapCat and archive to BotMsgIdRing + runtime.db."""
        if not delivery or not delivery.get("ok"):
            return {
                "sent": False,
                "silent": True,
                "blocked": (delivery or {}).get("blocked") or ["dropped_by_filter"],
            }

        if delivery.get("mode") == "forward":
            res = self._send_merged_forward(
                delivery["fwd_clean"],
                is_group=is_group,
                group_id=group_id,
                user_id=user_id,
                nickname=delivery.get("fwd_nick") or "哈基米",
                node_max_chars=int(delivery.get("node_max") or 800),
                nodes=delivery.get("nodes"),
            )
            if res.get("status") == "ok" or res.get("retcode") == 0:
                data_obj = res.get("data")
                mid = (
                    str(data_obj.get("message_id") or "")
                    if isinstance(data_obj, dict)
                    else str(data_obj or "")
                )
                self._record_bot_msg(chat_key, mid, delivery["fwd_clean"])
                _store_tokens.increment_counter("forward_sends", 1, db_path=self.runtime_db_path)
                _store_tokens.increment_counter(counter_metric, 1, db_path=self.runtime_db_path)
                return {"sent": True, "forwarded": True, "message_id": mid, "raw": res}
            # Forward API rejected -> gracefully fall back to normal filtered message send if available
            if fallback_message is not None and fallback_kwargs is not None:
                fb_env = dict(fallback_kwargs.get("env") or {})
                fb_env["FORWARD_LONG_MSG_GROUP"] = "0"
                fb_env["FORWARD_LONG_MSG_DM"] = "0"
                fb_del = self._prepare_outbound_delivery(
                    message=fallback_message,
                    is_group=is_group,
                    group_id=group_id,
                    user_id=user_id,
                    actor_role=fallback_kwargs.get("actor_role", "member"),
                    is_global_admin=bool(fallback_kwargs.get("is_global_admin", False)),
                    is_repeat_follow=bool(fallback_kwargs.get("is_repeat_follow", False)),
                    reply_to_id=str(fallback_kwargs.get("reply_to_id") or ""),
                    allow_control_tokens=bool(fallback_kwargs.get("allow_control_tokens", False)),
                    policy=fallback_kwargs.get("policy"),
                    env=fb_env,
                )
                if fb_del.get("ok") and fb_del.get("mode") == "message":
                    delivery = fb_del
                else:
                    return {"sent": False, "silent": True, "blocked": fb_del.get("blocked") or ["forward_failed"]}
            else:
                return {"sent": False, "message_id": "", "blocked": delivery.get("audit_notes") or [], "raw": res}

        filtered = delivery["filtered"]
        audit_notes = delivery.get("audit_notes") or []
        if is_group:
            res = self.napcat.send_group_msg(group_id, filtered)
        else:
            res = self.napcat.send_private_msg(user_id, filtered)

        ok = res.get("status") == "ok" or res.get("retcode") == 0
        mid = str((res.get("data") or {}).get("message_id") or "") if isinstance(res.get("data"), dict) else ""
        if ok:
            rendered = (
                filtered
                if isinstance(filtered, str)
                else _onebot.extract_message_texts({"message": filtered})["rendered_text"]
            )
            self._record_bot_msg(chat_key, mid, rendered)
            _store_tokens.increment_counter(counter_metric, 1, db_path=self.runtime_db_path)
        return {
            "sent": ok,
            "message_id": mid,
            "blocked": audit_notes,
            "raw": res,
        }

    def send_filtered_message(
        self,
        *,
        message: Any,
        chat_key: str,
        is_group: bool,
        group_id: str,
        user_id: str,
        actor_role: str = "member",
        is_global_admin: bool = False,
        is_repeat_follow: bool = False,
        reply_to_id: str = "",
        counter_metric: str = "bot_replies",
        allow_control_tokens: bool = False,
    ) -> Dict[str, Any]:
        """Filter ``message`` through ``qq_actions.filter_outbound_onebot_send`` and send via NapCat."""
        policy = _perm.load_policy_snapshot()
        env = _env.parse_file()
        delivery = self._prepare_outbound_delivery(
            message=message,
            is_group=is_group,
            group_id=group_id,
            user_id=user_id,
            actor_role=actor_role,
            is_global_admin=bool(is_global_admin),
            is_repeat_follow=is_repeat_follow,
            reply_to_id=reply_to_id,
            allow_control_tokens=allow_control_tokens,
            policy=policy,
            env=env,
        )
        return self._commit_outbound_delivery(
            delivery,
            chat_key=chat_key,
            is_group=is_group,
            group_id=group_id,
            user_id=user_id,
            counter_metric=counter_metric,
            fallback_message=message,
            fallback_kwargs={
                "actor_role": actor_role,
                "is_global_admin": bool(is_global_admin),
                "is_repeat_follow": is_repeat_follow,
                "reply_to_id": reply_to_id,
                "allow_control_tokens": allow_control_tokens,
                "policy": policy,
                "env": env,
            },
        )

    def _plan_and_validate_reply(
        self,
        *,
        raw_reply: str,
        chat_key: str,
        is_group: bool,
        group_id: str,
        user_id: str,
        actor_role: str = "member",
        is_global_admin: bool = False,
        reply_to_id: str = "",
        inbound_images: Optional[List[bytes]] = None,
        is_ambient: bool = False,
        is_soft_call: bool = False,
        is_join: bool = False,
        has_untrusted_taint: bool = False,
        envelope_expected: bool = False,
        allow_rich_markdown: Optional[bool] = None,
        preparsed_decision: Optional[_outbound.OutboundDecision] = None,
        postprocess_hook: Optional[Callable[[str], Tuple[str, bool]]] = None,
        max_bubbles: int = 1,
    ) -> Dict[str, Any]:
        """Phase 1 (Plan) + Phase 2 (Validate) with ZERO NapCat writes and ZERO cooldown deductions."""
        is_privileged_dm = (not is_group) and bool(is_global_admin)
        eff_rich_md = bool(is_privileged_dm if allow_rich_markdown is None else allow_rich_markdown)

        if preparsed_decision is not None:
            decision = preparsed_decision
        else:
            decision = _outbound.parse_model_output(
                raw_reply,
                privileged=is_privileged_dm,
                allow_rich_markdown=eff_rich_md,
                is_ambient=is_ambient,
                is_soft_call=is_soft_call,
                envelope_expected=envelope_expected,
                allow_lookup=False,
                allow_follow_repeat=False,
            )

        # Defense-in-depth parity with reply_guard: when a non-privileged reply contained a raw
        # <thought>/<|thought|> leak (even when an explicit <reply> envelope was present), delegate
        # directly to inspect_model_reply on the original raw_reply so side-effect/inline directives
        # co-occurring with leaked CoT are hard-aborted (never stripped of <thought> first and executed!).
        if (
            decision.kind == "reply"
            and (not eff_rich_md)
            and raw_reply
            and _san.has_thought_leak(raw_reply, privileged=False)
        ):
            insp_th = _rg.inspect_model_reply(raw_reply, privileged=False, allow_follow_repeat=False)
            if insp_th.get("silent"):
                decision = _outbound.OutboundDecision(
                    "silent", "", decision.lookups, False, str(insp_th.get("reason") or "thought_leak")
                )
            elif not decision.envelope_used:
                decision = _outbound.OutboundDecision(
                    "reply",
                    str(insp_th.get("text") or ""),
                    decision.lookups,
                    False,
                    str(insp_th.get("reason") or "thought_truncated"),
                )

        if decision.kind in ("silent", "follow_repeat"):
            return {
                "early_result": {
                    "silent": True,
                    "sent": False,
                    "clean_text": "",
                    "actions": [],
                    "suppress_reason": decision.reason or "silent",
                }
            }

        policy = _perm.load_policy_snapshot()
        env = _env.parse_file()

        if decision.kind == "upstream_error" and not eff_rich_md:
            if is_ambient or is_join or decision.is_quota_error:
                return {
                    "early_result": {
                        "silent": True,
                        "sent": False,
                        "clean_text": "",
                        "actions": [],
                        "suppress_reason": decision.reason or "upstream_error",
                    }
                }
            fallback_txt = (
                str(env.get("UPSTREAM_ERROR_REPLY") or _DEFAULT_UPSTREAM_ERROR_REPLY).strip()
                or _DEFAULT_UPSTREAM_ERROR_REPLY
            )
            delivery = self._prepare_outbound_delivery(
                message=fallback_txt,
                is_group=is_group,
                group_id=group_id,
                user_id=user_id,
                actor_role=actor_role,
                is_global_admin=bool(is_global_admin),
                reply_to_id=reply_to_id,
                policy=policy,
                env=env,
            )
            return {
                "upstream_fallback": True,
                "fallback_text": fallback_txt,
                "delivery": delivery,
                "policy": policy,
                "env": env,
            }

        admin_ids = set(_env.split_csv(env.get("ADMIN_QQ_IDS", "")))
        if is_group and group_id:
            admin_ids |= set(_perm.get_group_admins(group_id))

        # Phase 1: Pure Plan (ZERO writes, ZERO cooldown deductions)
        # MEM-C3 (Red P0-3): block external-URL [[QQ:image url=...]] & [[QQ:approve_join|reject_join]]
        # when Admin DM carries untrusted taint.
        plan = _qq_actions.plan_model_output(
            decision.text,
            actor_role=actor_role,
            is_group=is_group,
            group_id=group_id if is_group else "",
            dm_user_id="" if is_group else user_id,
            bot_qq_id=self.bot_qq_id,
            admin_qq_ids=admin_ids,
            project_dir=self.project_dir,
            policy=policy,
            napcat_call=self.napcat_tuple_call,
            turn_images=inbound_images or [],
            is_global_admin=bool(is_global_admin),
            block_external_url_and_join=bool(is_privileged_dm and has_untrusted_taint),
            runtime_db_path=self.runtime_db_path,
        )

        # Phase 2: Pure Validate (ZERO writes, ZERO cooldown deductions)
        plugin_dropped = False
        raw_prose = str(plan.get("prose") or "")
        had_prose = bool(plan.get("had_prose"))
        inline_cq_map: Dict[int, str] = dict(plan.get("inline_cq_map") or {})
        reply_cq = str(plan.get("reply_cq") or "")
        turn_nonce = str(plan.get("turn_nonce") or "")

        cleaned_prose = ""
        if raw_prose:
            cleaned = _san.sanitize_outbound_prose(
                raw_prose,
                privileged=eff_rich_md,
                allow_follow_repeat=False,
            )
            if cleaned and postprocess_hook is not None:
                vis_only = _san._CQ_ANY_RE.sub("", _san._QQ_CQ_PLACEHOLDER_RE.sub("", cleaned)).strip()
                if vis_only:
                    saved_cq: List[str] = []
                    shield_nonce = secrets.token_hex(6)

                    def _shield_cq(m: Any) -> str:
                        idx = len(saved_cq)
                        saved_cq.append(m.group(0))
                        return f"\ue000QQSHIELD_{shield_nonce}_{idx}\ue001"

                    plugin_in = _san._QQ_CQ_PLACEHOLDER_RE.sub(_shield_cq, cleaned)
                    try:
                        mod_txt, drop_flag = postprocess_hook(plugin_in)
                    except Exception:
                        mod_txt, drop_flag = plugin_in, False
                    if drop_flag:
                        plugin_dropped = True
                        cleaned = ""
                    elif isinstance(mod_txt, str):
                        mod_txt = mod_txt.replace("\x00", "")
                        mod_txt = _san.strip_directives_outside_fences(mod_txt)
                        for idx, orig_tok in enumerate(saved_cq):
                            mod_txt = mod_txt.replace(f"\ue000QQSHIELD_{shield_nonce}_{idx}\ue001", orig_tok, 1)
                        mod_txt = re.sub(r"\ue000QQSHIELD_[^\ue001]*\ue001", "", mod_txt)
                        cleaned = _san.sanitize_outbound_prose(
                            mod_txt,
                            privileged=eff_rich_md,
                            allow_follow_repeat=False,
                        )
            cleaned_prose = _qq_actions._strip_raw_cq_codes(cleaned)

        # 1-for-1 nonce restoration of validated inline CQ placeholders
        if cleaned_prose and inline_cq_map and turn_nonce:
            cq_restore_re = re.compile(rf"\x00QQCQ_{turn_nonce}_([0-9]+)\x00")
            used_idxs: Set[int] = set()

            def _restore_cq_once(m: Any) -> str:
                idx = int(m.group(1))
                if idx in inline_cq_map and idx not in used_idxs:
                    used_idxs.add(idx)
                    return inline_cq_map[idx]
                return ""

            cleaned_prose = cq_restore_re.sub(_restore_cq_once, cleaned_prose)
        # Scrub any stray leftover internal placeholder markers
        if "\x00" in cleaned_prose:
            cleaned_prose = _san._QQ_CQ_PLACEHOLDER_RE.sub("", cleaned_prose).replace("\x00", "")

        prose_stripped = cleaned_prose.strip()
        if reply_cq:
            clean_text = f"{reply_cq}{prose_stripped}" if prose_stripped else ""
        else:
            clean_text = prose_stripped

        text_blocked = (
            (not clean_text)
            or _is_silent_reply(clean_text, privileged=eff_rich_md)
            or _san.is_blocked_outbound_control_message(
                clean_text,
                privileged=eff_rich_md,
                allow_follow_repeat=False,
            )
        )

        delivery: Optional[Dict[str, Any]] = None
        followups: List[Tuple[str, Dict[str, Any]]] = []
        if not plugin_dropped and not text_blocked:
            bubbles = _split_short_bubbles(prose_stripped, max_bubbles)
            first = f"{reply_cq}{bubbles[0]}" if bubbles else clean_text
            delivery = self._prepare_outbound_delivery(
                message=first,
                is_group=is_group,
                group_id=group_id,
                user_id=user_id,
                actor_role=actor_role,
                is_global_admin=bool(is_global_admin),
                reply_to_id=reply_to_id,
                policy=policy,
                env=env,
            )
            if not delivery.get("ok"):
                text_blocked = True
            for bubble in bubbles[1:]:
                candidate = self._prepare_outbound_delivery(
                    message=bubble, is_group=is_group, group_id=group_id, user_id=user_id,
                    actor_role=actor_role, is_global_admin=bool(is_global_admin), policy=policy, env=env,
                )
                if not candidate.get("ok"):
                    text_blocked = True
                    break
                followups.append((bubble, candidate))
            if followups:
                clean_text = first

        pre_actions = list(plan.get("pre_text_actions") or ())
        post_actions = list(plan.get("post_text_actions") or ())
        authorized_side_actions = bool(pre_actions or post_actions)

        # ATOMIC ABORT GATE (Red P0-2):
        # Abort with ZERO recall / ZERO post_text_actions / ZERO cooldown deduction if:
        # 1. plugin_dropped == True, OR
        # 2. had_prose == True and prose collapsed or was blocked by guard/filter!
        # Intentional pure-action turns (not had_prose and authorized_side_actions) proceed to Phase 3!
        if plugin_dropped or (had_prose and text_blocked):
            abort_meta = {
                "final_text": "",
                "executed": [],
                "blocked": list(plan.get("blocked") or ()),
                "failed": list(plan.get("failed") or ()),
                "notes": list(plan.get("notes") or ()),
                "any_action_executed": False,
                "aborted": True,
            }
            return {
                "early_result": {
                    "silent": True,
                    "sent": False,
                    "clean_text": "",
                    "meta": abort_meta,
                    "suppress_reason": "plugin_dropped" if plugin_dropped else "post_action_silent",
                    "plugin_dropped": plugin_dropped,
                }
            }

        if text_blocked and not authorized_side_actions:
            empty_meta = {
                "final_text": "",
                "executed": [],
                "blocked": list(plan.get("blocked") or ()),
                "failed": list(plan.get("failed") or ()),
                "notes": list(plan.get("notes") or ()),
                "any_action_executed": False,
            }
            return {
                "early_result": {
                    "silent": True,
                    "sent": False,
                    "clean_text": "",
                    "meta": empty_meta,
                    "suppress_reason": "post_action_silent",
                    "plugin_dropped": False,
                }
            }

        return {
            "plan": plan,
            "clean_text": "" if text_blocked else clean_text,
            "delivery": None if text_blocked else delivery,
            "followups": followups,
            "pre_actions": pre_actions,
            "post_actions": post_actions,
            "policy": policy,
            "env": env,
        }

    def _record_media_ids(self, chat_key: str, exec_res: Dict[str, Any]) -> None:
        for item in (exec_res or {}).get("sent_message_ids") or ():
            if isinstance(item, dict) and item.get("message_id"):
                self._record_bot_msg(chat_key, str(item["message_id"]), str(item.get("label") or "[媒体]"))

    def process_model_reply_sync(
        self,
        *,
        raw_reply: str,
        chat_key: str,
        is_group: bool,
        group_id: str,
        user_id: str,
        actor_role: str = "member",
        is_global_admin: bool = False,
        reply_to_id: str = "",
        inbound_images: Optional[List[bytes]] = None,
        is_ambient: bool = False,
        is_soft_call: bool = False,
        is_join: bool = False,
        has_untrusted_taint: bool = False,
        envelope_expected: bool = False,
        allow_rich_markdown: Optional[bool] = None,
        preparsed_decision: Optional[_outbound.OutboundDecision] = None,
        postprocess_hook: Optional[Callable[[str], Tuple[str, bool]]] = None,
    ) -> Dict[str, Any]:
        """Synchronous 3-Phase Plan → Validate → Commit executor (preserves test compatibility)."""
        staged = self._plan_and_validate_reply(
            raw_reply=raw_reply,
            chat_key=chat_key,
            is_group=is_group,
            group_id=group_id,
            user_id=user_id,
            actor_role=actor_role,
            is_global_admin=is_global_admin,
            reply_to_id=reply_to_id,
            inbound_images=inbound_images,
            is_ambient=is_ambient,
            is_soft_call=is_soft_call,
            is_join=is_join,
            has_untrusted_taint=has_untrusted_taint,
            envelope_expected=envelope_expected,
            allow_rich_markdown=allow_rich_markdown,
            preparsed_decision=preparsed_decision,
            postprocess_hook=postprocess_hook,
        )
        if "early_result" in staged:
            return staged["early_result"]

        if staged.get("upstream_fallback"):
            fallback_txt = staged["fallback_text"]
            send_res = self._commit_outbound_delivery(
                staged["delivery"],
                chat_key=chat_key,
                is_group=is_group,
                group_id=group_id,
                user_id=user_id,
                fallback_message=fallback_txt,
                fallback_kwargs={
                    "actor_role": actor_role,
                    "is_global_admin": bool(is_global_admin),
                    "reply_to_id": reply_to_id,
                    "policy": staged["policy"],
                    "env": staged["env"],
                },
            )
            is_sil = bool(send_res.get("silent", False))
            return {
                "silent": is_sil,
                "sent": bool(send_res.get("sent")),
                "message_id": send_res.get("message_id", ""),
                "clean_text": "" if is_sil else fallback_txt,
                "send_result": send_res,
                "meta": {"upstream_error_fallback": True},
            }

        plan = staged["plan"]
        plan_ctx = plan.get("context")
        clean_text = staged["clean_text"]
        delivery = staged["delivery"]

        # Phase 3a: pre_text_actions (recall)
        pre_res = _qq_actions.execute_planned_actions(
            staged["pre_actions"],
            context=plan_ctx,
            napcat_call=self.napcat_tuple_call,
            allow_deferred_timer=False,
            has_prose_sent=False,
        )

        # Phase 3b: send validated text payload
        send_res: Dict[str, Any] = {"sent": False, "silent": True, "message_id": ""}
        if delivery is not None:
            send_res = self._commit_outbound_delivery(
                delivery,
                chat_key=chat_key,
                is_group=is_group,
                group_id=group_id,
                user_id=user_id,
                fallback_message=clean_text,
                fallback_kwargs={
                    "actor_role": actor_role,
                    "is_global_admin": bool(is_global_admin),
                    "reply_to_id": reply_to_id,
                    "policy": staged["policy"],
                    "env": staged["env"],
                },
            )

        # Phase 3c: sequential post_text_actions (zero detached threading.Timer)
        post_res = _qq_actions.execute_planned_actions(
            staged["post_actions"],
            context=plan_ctx,
            napcat_call=self.napcat_tuple_call,
            allow_deferred_timer=False,
            has_prose_sent=bool(send_res.get("sent")),
        )
        self._record_media_ids(chat_key, post_res)

        executed = (
            (list(plan.get("inline_executed") or ()) if send_res.get("sent") else [])
            + list(pre_res.get("executed") or ())
            + list(post_res.get("executed") or ())
        )
        blocked = list(plan.get("blocked") or ()) + list(pre_res.get("blocked") or ()) + list(post_res.get("blocked") or ())
        failed = list(plan.get("failed") or ()) + list(pre_res.get("failed") or ()) + list(post_res.get("failed") or ())
        any_acted = bool(executed)
        meta = {
            "final_text": clean_text,
            "executed": executed,
            "blocked": blocked,
            "failed": failed,
            "notes": list(plan.get("notes") or ()) + list(pre_res.get("notes") or ()) + list(post_res.get("notes") or ()),
            "sent_message_ids": list(post_res.get("sent_message_ids") or ()),
            "any_action_executed": any_acted,
        }
        is_sil = (not bool(send_res.get("sent"))) and (not any_acted)
        return {
            "silent": is_sil,
            "sent": bool(send_res.get("sent")),
            "message_id": send_res.get("message_id", ""),
            "clean_text": clean_text if send_res.get("sent") else "",
            "send_result": send_res,
            "meta": meta,
        }

    async def process_model_reply(
        self,
        *,
        raw_reply: str,
        chat_key: str,
        is_group: bool,
        group_id: str,
        user_id: str,
        actor_role: str = "member",
        is_global_admin: bool = False,
        reply_to_id: str = "",
        inbound_images: Optional[List[bytes]] = None,
        is_ambient: bool = False,
        is_soft_call: bool = False,
        is_join: bool = False,
        has_untrusted_taint: bool = False,
        envelope_expected: bool = False,
        allow_rich_markdown: Optional[bool] = None,
        preparsed_decision: Optional[_outbound.OutboundDecision] = None,
        postprocess_hook: Optional[Callable[[str], Tuple[str, bool]]] = None,
        max_bubbles: int = 1,
        bubble_delay_multiplier: float = 1.0,
    ) -> Dict[str, Any]:
        """Async 3-Phase Plan → Validate → Commit using ``await asyncio.sleep(0.4)`` instead of timers."""
        staged = await asyncio.to_thread(
            self._plan_and_validate_reply,
            raw_reply=raw_reply,
            chat_key=chat_key,
            is_group=is_group,
            group_id=group_id,
            user_id=user_id,
            actor_role=actor_role,
            is_global_admin=is_global_admin,
            reply_to_id=reply_to_id,
            inbound_images=inbound_images,
            is_ambient=is_ambient,
            is_soft_call=is_soft_call,
            is_join=is_join,
            has_untrusted_taint=has_untrusted_taint,
            envelope_expected=envelope_expected,
            allow_rich_markdown=allow_rich_markdown,
            preparsed_decision=preparsed_decision,
            postprocess_hook=postprocess_hook,
            max_bubbles=max_bubbles,
        )
        if "early_result" in staged:
            return staged["early_result"]

        if staged.get("upstream_fallback"):
            fallback_txt = staged["fallback_text"]
            send_res = await asyncio.to_thread(
                self._commit_outbound_delivery,
                staged["delivery"],
                chat_key=chat_key,
                is_group=is_group,
                group_id=group_id,
                user_id=user_id,
                fallback_message=fallback_txt,
                fallback_kwargs={
                    "actor_role": actor_role,
                    "is_global_admin": bool(is_global_admin),
                    "reply_to_id": reply_to_id,
                    "policy": staged["policy"],
                    "env": staged["env"],
                },
            )
            is_sil = bool(send_res.get("silent", False))
            return {
                "silent": is_sil,
                "sent": bool(send_res.get("sent")),
                "message_id": send_res.get("message_id", ""),
                "clean_text": "" if is_sil else fallback_txt,
                "send_result": send_res,
                "meta": {"upstream_error_fallback": True},
            }

        plan = staged["plan"]
        plan_ctx = plan.get("context")
        clean_text = staged["clean_text"]
        delivery = staged["delivery"]

        # Phase 3a: pre_text_actions (recall)
        pre_res = await asyncio.to_thread(
            _qq_actions.execute_planned_actions,
            staged["pre_actions"],
            context=plan_ctx,
            napcat_call=self.napcat_tuple_call,
            allow_deferred_timer=False,
            has_prose_sent=False,
        )

        # Phase 3b: commit validated text payload
        send_res: Dict[str, Any] = {"sent": False, "silent": True, "message_id": ""}
        if delivery is not None:
            send_res = await asyncio.to_thread(
                self._commit_outbound_delivery,
                delivery,
                chat_key=chat_key,
                is_group=is_group,
                group_id=group_id,
                user_id=user_id,
                fallback_message=clean_text,
                fallback_kwargs={
                    "actor_role": actor_role,
                    "is_global_admin": bool(is_global_admin),
                    "reply_to_id": reply_to_id,
                    "policy": staged["policy"],
                    "env": staged["env"],
                },
            )

        if send_res.get("sent"):
            for bubble, candidate in staged["followups"]:
                base_delay = 0.50 + min(0.60, len(bubble) * 0.025)
                await asyncio.sleep(max(0.50, min(1.60, base_delay * bubble_delay_multiplier)))
                followup = await asyncio.to_thread(
                    self._commit_outbound_delivery, candidate,
                    chat_key=chat_key, is_group=is_group, group_id=group_id, user_id=user_id,
                    fallback_message=bubble,
                    fallback_kwargs={
                        "actor_role": actor_role, "is_global_admin": bool(is_global_admin),
                        "policy": staged["policy"], "env": staged["env"],
                    },
                )
                if not followup.get("sent"):
                    break
                clean_text += "\n" + bubble

        # Phase 3c: sequential post_text_actions with await asyncio.sleep(0.4) (NO detached threading.Timer!)
        text_sent = bool(send_res.get("sent"))
        post_executed: List[Dict[str, Any]] = []
        post_blocked: List[Dict[str, Any]] = []
        post_failed: List[Dict[str, Any]] = []
        post_notes: List[str] = []
        post_sent_mids: List[Dict[str, Any]] = []

        for act in staged["post_actions"]:
            if (
                isinstance(act, dict)
                and act.get("action") == "meme"
                and act.get("send_after_text")
                and text_sent
            ):
                await asyncio.sleep(0.4)
            step_res = await asyncio.to_thread(
                _qq_actions.execute_planned_actions,
                [act],
                context=plan_ctx,
                napcat_call=self.napcat_tuple_call,
                allow_deferred_timer=False,
                has_prose_sent=text_sent,
            )
            post_executed.extend(step_res.get("executed") or ())
            post_blocked.extend(step_res.get("blocked") or ())
            post_failed.extend(step_res.get("failed") or ())
            post_notes.extend(step_res.get("notes") or ())
            post_sent_mids.extend(step_res.get("sent_message_ids") or ())
            await asyncio.to_thread(self._record_media_ids, chat_key, step_res)

        executed = (
            (list(plan.get("inline_executed") or ()) if text_sent else [])
            + list(pre_res.get("executed") or ())
            + post_executed
        )
        blocked = list(plan.get("blocked") or ()) + list(pre_res.get("blocked") or ()) + post_blocked
        failed = list(plan.get("failed") or ()) + list(pre_res.get("failed") or ()) + post_failed
        any_acted = bool(executed)
        meta = {
            "final_text": clean_text,
            "executed": executed,
            "blocked": blocked,
            "failed": failed,
            "notes": list(plan.get("notes") or ()) + list(pre_res.get("notes") or ()) + post_notes,
            "sent_message_ids": post_sent_mids,
            "any_action_executed": any_acted,
        }
        is_sil = (not text_sent) and (not any_acted)
        return {
            "silent": is_sil,
            "sent": text_sent,
            "message_id": send_res.get("message_id", ""),
            "clean_text": clean_text if text_sent else "",
            "send_result": send_res,
            "meta": meta,
        }
