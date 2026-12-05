"""Unified outbound directive execution, permission filtering, long-msg forward & archival."""
from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from hakimi.infra import env as _env
from hakimi.infra import permissions as _perm
from hakimi.infra import sanitize as _san
from hakimi.store import messages as _store_msgs
from hakimi.store import tokens as _store_tokens
import qq_actions as _qq_actions

from . import onebot as _onebot

_SILENT_MARKERS = frozenset({"[SILENT]", "[SKIP]", "[NO_REPLY]", "[[SILENT]]"})


def _is_silent_reply(text: str) -> bool:
    s = str(text or "").strip()
    if not s:
        return True
    return s.upper() in _SILENT_MARKERS


class OutboundActionEngine:
    """Executes ``[[QQ:...]]`` directives, filters outbound payloads & archives sent replies."""

    def __init__(
        self,
        napcat: _onebot.NapCatHTTPClient,
        *,
        bot_qq_id: str = "",
        bot_msg_ids: Optional[Set[str]] = None,
        runtime_db_path: Optional[str] = None,
    ) -> None:
        self.napcat = napcat
        self.bot_qq_id = str(bot_qq_id or "").strip()
        self.bot_msg_ids: Set[str] = bot_msg_ids if bot_msg_ids is not None else set()
        self.runtime_db_path = runtime_db_path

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

    def _send_merged_forward(
        self,
        text: str,
        *,
        is_group: bool,
        group_id: str,
        user_id: str,
        nickname: str = "哈基米",
        node_max_chars: int = 1200,
    ) -> Dict[str, Any]:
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
        nodes = [
            {
                "type": "node",
                "data": {
                    "name": nickname or "哈基米",
                    "uin": self.bot_qq_id or "10000",
                    "content": ch,
                },
            }
            for ch in (chunks or [text])
        ]
        if is_group:
            gid = int(group_id) if str(group_id).isdigit() else group_id
            return self.napcat.call_api("send_group_forward_msg", {"group_id": gid, "messages": nodes})
        uid = int(user_id) if str(user_id).isdigit() else user_id
        return self.napcat.call_api("send_private_forward_msg", {"user_id": uid, "messages": nodes})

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
    ) -> Dict[str, Any]:
        """Filter ``message`` through ``qq_actions.filter_outbound_onebot_send`` and send via NapCat."""
        policy = _perm.load_policy_snapshot()
        env = _env.parse_file()

        # Optional long-message merged forward fallback aligned to bot.env.example keys
        if isinstance(message, str) and not is_repeat_follow:
            fwd_group = _env.coerce_bool(env.get("FORWARD_LONG_MSG_GROUP", "1"), True)
            fwd_dm = _env.coerce_bool(env.get("FORWARD_LONG_MSG_DM", "0"), False)
            min_chars = _env.safe_int(
                env.get("FORWARD_MIN_CHARS") or env.get("FORWARD_LONG_MSG_CHARS"), 600, min_val=150
            )
            min_lines = _env.safe_int(env.get("FORWARD_MIN_LINES"), 15, min_val=3)
            node_max = _env.safe_int(env.get("FORWARD_NODE_MAX_CHARS"), 1200, min_val=300)
            fwd_nick = str(env.get("FORWARD_NICKNAME") or "哈基米").strip() or "哈基米"
            line_cnt = message.count("\n") + 1
            if (len(message) >= min_chars or line_cnt >= min_lines) and (
                (is_group and fwd_group) or ((not is_group) and fwd_dm)
            ):
                fwd_clean = _qq_actions._strip_raw_cq_codes(message).strip() or message
                res = self._send_merged_forward(
                    fwd_clean,
                    is_group=is_group,
                    group_id=group_id,
                    user_id=user_id,
                    nickname=fwd_nick,
                    node_max_chars=node_max,
                )
                if res.get("status") == "ok" or res.get("retcode") == 0:
                    mid = str((res.get("data") or {}).get("message_id") or "")
                    self._record_bot_msg(chat_key, mid, fwd_clean)
                    _store_tokens.increment_counter("forward_sends", 1, db_path=self.runtime_db_path)
                    _store_tokens.increment_counter(counter_metric, 1, db_path=self.runtime_db_path)
                    return {"sent": True, "forwarded": True, "message_id": mid, "raw": res}

        payload_msg: Any = message
        if reply_to_id and isinstance(message, str) and not message.startswith("[CQ:reply,"):
            payload_msg = [
                {"type": "reply", "data": {"id": str(reply_to_id)}},
                {"type": "text", "data": {"text": message}},
            ]

        send_action = "send_group_msg" if is_group else "send_private_msg"
        send_params: Dict[str, Any] = (
            {"group_id": int(group_id) if str(group_id).isdigit() else group_id, "message": payload_msg}
            if is_group
            else {"user_id": int(user_id) if str(user_id).isdigit() else user_id, "message": payload_msg}
        )
        req_obj = {"action": send_action, "params": send_params}
        new_obj, drop_entirely, audit_notes = _qq_actions.filter_outbound_onebot_send(
            req_obj,
            actor_role=actor_role,
            group_id=group_id if is_group else "",
            is_dm=not is_group,
            is_repeat_follow=is_repeat_follow,
            policy=policy,
            is_global_admin=bool(is_global_admin),
        )
        if drop_entirely or not isinstance(new_obj, dict):
            return {"sent": False, "blocked": audit_notes or ["dropped_by_filter"]}

        filtered = (new_obj.get("params") or {}).get("message")
        if not filtered:
            return {"sent": False, "blocked": audit_notes or ["empty_after_filter"]}

        if is_group:
            res = self.napcat.send_group_msg(group_id, filtered)
        else:
            res = self.napcat.send_private_msg(user_id, filtered)

        ok = res.get("status") == "ok" or res.get("retcode") == 0
        mid = str((res.get("data") or {}).get("message_id") or "") if isinstance(res.get("data"), dict) else ""
        if ok:
            rendered = message if isinstance(message, str) else _onebot.extract_message_texts({"message": filtered})["rendered_text"]
            self._record_bot_msg(chat_key, mid, rendered)
            _store_tokens.increment_counter(counter_metric, 1, db_path=self.runtime_db_path)
        return {
            "sent": ok,
            "message_id": mid,
            "blocked": audit_notes,
            "raw": res,
        }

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
    ) -> Dict[str, Any]:
        """Execute ``[[QQ:...]]`` directives then send any remaining clean reply text."""
        if _is_silent_reply(raw_reply):
            return {"silent": True, "sent": False, "clean_text": "", "actions": []}

        policy = _perm.load_policy_snapshot()
        env = _env.parse_file()
        admin_ids = set(_env.split_csv(env.get("ADMIN_QQ_IDS", "")))
        out = _qq_actions.process_model_output(
            raw_reply,
            actor_role=actor_role,
            is_group=is_group,
            group_id=group_id if is_group else "",
            dm_user_id="" if is_group else user_id,
            bot_qq_id=self.bot_qq_id,
            admin_qq_ids=admin_ids,
            project_dir=_env.PROJECT_DIR,
            policy=policy,
            napcat_call=self.napcat_tuple_call,
            turn_images=inbound_images or [],
            is_global_admin=bool(is_global_admin),
        )
        clean_text = str((out or {}).get("final_text") or "").strip()
        meta = out if isinstance(out, dict) else {}

        if _is_silent_reply(clean_text):
            return {"silent": True, "sent": False, "clean_text": "", "meta": meta}

        send_res = self.send_filtered_message(
            message=clean_text,
            chat_key=chat_key,
            is_group=is_group,
            group_id=group_id,
            user_id=user_id,
            actor_role=actor_role,
            is_global_admin=bool(is_global_admin),
            reply_to_id=reply_to_id,
        )
        return {
            "silent": False,
            "sent": bool(send_res.get("sent")),
            "message_id": send_res.get("message_id", ""),
            "clean_text": clean_text,
            "send_result": send_res,
            "meta": meta,
        }

    async def process_model_reply(self, **kwargs: Any) -> Dict[str, Any]:
        return await asyncio.to_thread(self.process_model_reply_sync, **kwargs)
