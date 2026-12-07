"""Unified outbound directive execution, 3-phase atomic commit, permission filtering & archival."""
from __future__ import annotations

import asyncio
import collections
import os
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
        project_dir: str = _env.PROJECT_DIR,
        max_voice_concurrency: int = 2,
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
        self.project_dir = os.path.abspath(os.path.expanduser(project_dir)) if project_dir else _env.PROJECT_DIR
        self._voice_sem = threading.BoundedSemaphore(max(1, int(max_voice_concurrency)))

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

    def send_voice(
        self,
        *,
        chat_key: Any = "",
        is_group: Optional[bool] = None,
        group_id: Any = "",
        user_id: Any = "",
        audio_bytes: Optional[bytes] = None,
        audio_b64: Any = None,
        file_path: Any = None,
        transcript: str = "",
        project_dir: str = "",
        allowed_dirs: Optional[List[str]] = None,
        counter_metric: str = "voice_sends",
        timeout: float = 20.0,
    ) -> Dict[str, Any]:
        """Validate MP3/WAV audio (bytes / base64 / confined local file) and send as a QQ voice message."""
        if isinstance(chat_key, bool) or isinstance(group_id, bool) or isinstance(user_id, bool):
            return {"sent": False, "message_id": "", "error": "无效的发送目标参数", "status_code": 400}
        ck_raw = str(chat_key or "").strip()
        gid_raw = str(group_id or "").strip()
        uid_raw = str(user_id or "").strip()

        if ck_raw.startswith("qq:g:"):
            ck_raw = f"g:{ck_raw[5:]}"
        elif ck_raw.startswith("qq:"):
            ck_raw = f"dm:{ck_raw[3:]}"

        if ck_raw:
            if ck_raw.startswith("g:"):
                eff_is_group = True
                eff_gid = ck_raw[2:].strip()
                eff_uid = ""
                if (is_group is False) or (gid_raw and gid_raw != eff_gid) or uid_raw:
                    return {"sent": False, "message_id": "", "error": "发送目标参数冲突", "status_code": 400}
            elif ck_raw.startswith("dm:"):
                eff_is_group = False
                eff_gid = ""
                eff_uid = ck_raw[3:].strip()
                if (is_group is True) or (uid_raw and uid_raw != eff_uid) or gid_raw:
                    return {"sent": False, "message_id": "", "error": "发送目标参数冲突", "status_code": 400}
            else:
                return {"sent": False, "message_id": "", "error": "无效的 chat_key", "status_code": 400}
        elif is_group is True:
            if uid_raw:
                return {"sent": False, "message_id": "", "error": "发送目标参数冲突", "status_code": 400}
            eff_is_group, eff_gid, eff_uid = True, gid_raw, ""
        elif is_group is False:
            if gid_raw:
                return {"sent": False, "message_id": "", "error": "发送目标参数冲突", "status_code": 400}
            eff_is_group, eff_gid, eff_uid = False, "", uid_raw
        elif gid_raw and uid_raw:
            return {"sent": False, "message_id": "", "error": "group_id 与 user_id 不能同时指定", "status_code": 400}
        elif gid_raw:
            eff_is_group, eff_gid, eff_uid = True, gid_raw, ""
        elif uid_raw:
            eff_is_group, eff_gid, eff_uid = False, "", uid_raw
        else:
            return {"sent": False, "message_id": "", "error": "缺少目标群号或 QQ 号", "status_code": 400}

        target_id = eff_gid if eff_is_group else eff_uid
        if not _is_ascii_digits(target_id) or int(target_id) <= 0:
            lbl = "目标群号" if eff_is_group else "目标 QQ 号"
            return {"sent": False, "message_id": "", "error": f"无效的{lbl}", "status_code": 400}
        eff_ck = f"g:{eff_gid}" if eff_is_group else f"dm:{eff_uid}"

        if audio_b64 is not None and not isinstance(audio_b64, str):
            return {"sent": False, "message_id": "", "error": "audio_b64 必须是字符串", "status_code": 400}
        if file_path is not None and not isinstance(file_path, str):
            return {"sent": False, "message_id": "", "error": "file_path 必须是字符串", "status_code": 400}
        if audio_bytes is not None and not isinstance(audio_bytes, (bytes, bytearray)):
            return {"sent": False, "message_id": "", "error": "audio_bytes 必须是字节串", "status_code": 400}

        b64_s = (audio_b64 or "").strip() if isinstance(audio_b64, str) else ""
        fp_s = (file_path or "").strip() if isinstance(file_path, str) else ""
        has_bytes = audio_bytes is not None
        active_sources = int(has_bytes) + int(bool(b64_s)) + int(bool(fp_s))
        if active_sources == 0:
            return {
                "sent": False,
                "message_id": "",
                "chat_key": eff_ck,
                "error": "缺少音频输入（请提供 audio_b64 或 file_path）",
                "status_code": 400,
            }
        if active_sources > 1:
            return {
                "sent": False,
                "message_id": "",
                "chat_key": eff_ck,
                "error": "音频输入源冲突（audio_bytes / audio_b64 / file_path 仅能三选一）",
                "status_code": 400,
            }

        if not self._voice_sem.acquire(blocking=False):
            return {
                "sent": False,
                "message_id": "",
                "chat_key": eff_ck,
                "error": "语音发送通道繁忙，请稍后重试",
                "code": "voice_send_busy",
                "status_code": 429,
            }
        try:
            eff_proj = project_dir or self.project_dir or _env.PROJECT_DIR
            eff_dirs = allowed_dirs
            if eff_dirs is None and fp_s:
                pol = _perm.load_policy_snapshot()
                lim = _perm.get_limits(pol, group_id=eff_gid if eff_is_group else None)
                eff_dirs = lim.get("allowed_local_image_dirs") or ["workspace"]

            if has_bytes:
                raw = bytes(audio_bytes) if isinstance(audio_bytes, bytearray) else audio_bytes
                assert raw is not None
                if not raw:
                    return {"sent": False, "message_id": "", "chat_key": eff_ck, "error": "音频数据为空", "status_code": 400}
                if len(raw) > _qq_actions.MAX_AUDIO_BYTES:
                    return {"sent": False, "message_id": "", "chat_key": eff_ck, "error": "音频数据超过体积上限", "status_code": 413}
            elif b64_s:
                raw, err = _qq_actions.decode_audio_b64(b64_s)
                if not raw:
                    sc = 413 if "超过体积上限" in err else 400
                    return {"sent": False, "message_id": "", "chat_key": eff_ck, "error": err, "status_code": sc}
            else:
                raw, err = _qq_actions.resolve_allowed_local_audio(fp_s, project_dir=eff_proj, allowed_dirs=eff_dirs)
                if not raw:
                    sc = 413 if "超过体积上限" in err else 400
                    return {"sent": False, "message_id": "", "chat_key": eff_ck, "error": err, "status_code": sc}

            fmt = _qq_actions.detect_audio_format(raw)
            if not fmt:
                return {
                    "sent": False,
                    "message_id": "",
                    "chat_key": eff_ck,
                    "error": "音频内容不是有效的 MP3 或 WAV 格式",
                    "status_code": 400,
                }

            ok, data, send_err = _qq_actions.send_voice_bytes(
                raw,
                eff_is_group,
                group_id=eff_gid,
                dm_user_id=eff_uid,
                call_api=self.napcat_tuple_call,
                timeout=timeout,
            )
            if not ok:
                return {
                    "sent": False,
                    "message_id": "",
                    "chat_key": eff_ck,
                    "format": fmt,
                    "error": send_err or "NapCat 语音发送失败",
                    "status_code": 502,
                    "raw": data,
                }
            mid = _qq_actions._extract_sent_msg_id(data)
            clean_tr = str(transcript or "").strip() if isinstance(transcript, str) else ""
            archive_txt = f"[语音] {clean_tr}" if clean_tr else "[语音]"
            self._record_bot_msg(eff_ck, mid, archive_txt)
            _store_tokens.increment_counter(counter_metric, 1, db_path=self.runtime_db_path)
            return {
                "sent": True,
                "message_id": mid,
                "chat_key": eff_ck,
                "format": fmt,
                "bytes": len(raw),
                "status_code": 200,
                "raw": data,
            }
        finally:
            self._voice_sem.release()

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
        if not plugin_dropped and not text_blocked:
            delivery = self._prepare_outbound_delivery(
                message=clean_text,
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
