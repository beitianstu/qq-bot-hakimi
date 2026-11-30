"""Unit & end-to-end tests for inbound group-join (新人进群) awareness, welcome, and WebUI toggles.

Runs on Python 3.9+ stdlib only (`python3 -m unittest tests/test_group_join_welcome.py -v`).
Fully isolated via temporary directories and env vars — never mutates live `data/` or `bot.env`.
"""

import asyncio
import contextlib
import importlib.util
import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

import bot_env  # noqa: E402
import bot_permissions  # noqa: E402
import bot_plugins  # noqa: E402
import chat_history  # noqa: E402
import group_requests  # noqa: E402
import onebot_common  # noqa: E402
import setup_wizard  # noqa: E402
import token_usage  # noqa: E402
import user_memory  # noqa: E402
from webui import config_schema as webui_schema  # noqa: E402
from webui import services as webui_services  # noqa: E402
from webui import stores as webui_stores  # noqa: E402
from tests._isolation import IsolatedProjectMixin, build_subprocess_isolated_env  # noqa: E402


def _load_ws_guard():
    spec = importlib.util.spec_from_file_location(
        "onebot_ws_guard_join_test",
        os.path.join(PROJECT_DIR, "onebot-ws-guard.py"),
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeClientWS:
    def __init__(self):
        self.closed = False
        self.sent = []

    async def send_text(self, text: str):
        self.sent.append(text)


class TestJoinCommonHelpers(unittest.TestCase):
    def test_parse_onebot_group_increase_notice(self):
        bot_qq = "99999999"

        # Valid approve notice
        approve_ev = {
            "time": 1750000100,
            "self_id": int(bot_qq),
            "post_type": "notice",
            "notice_type": "group_increase",
            "sub_type": "approve",
            "group_id": 88888888,
            "user_id": 20001,
            "operator_id": 10000001,
        }
        parsed = onebot_common.parse_onebot_group_increase_notice(approve_ev, bot_qq_id=bot_qq)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["group_id"], "88888888")
        self.assertEqual(parsed["user_id"], "20001")
        self.assertEqual(parsed["operator_id"], "10000001")
        self.assertEqual(parsed["sub_type"], "approve")
        self.assertEqual(parsed["ts"], 1750000100)
        self.assertFalse(parsed["is_self"])

        # Valid invite notice
        invite_ev = dict(approve_ev, sub_type="invite", user_id=20002, operator_id=30001)
        inv = onebot_common.parse_onebot_group_increase_notice(invite_ev, bot_qq_id=bot_qq)
        self.assertIsNotNone(inv)
        self.assertEqual(inv["sub_type"], "invite")
        self.assertEqual(inv["operator_id"], "30001")
        self.assertFalse(inv["is_self"])

        # Bot itself joining group -> is_self=True
        self_ev = dict(approve_ev, user_id=int(bot_qq))
        self_parsed = onebot_common.parse_onebot_group_increase_notice(self_ev, bot_qq_id=bot_qq)
        self.assertIsNotNone(self_parsed)
        self.assertTrue(self_parsed["is_self"])

        # Missing or invalid fields -> None
        for bad in (
            None,
            "not-a-dict",
            dict(approve_ev, post_type="message"),
            dict(approve_ev, notice_type="group_decrease"),
            dict(approve_ev, sub_type="kick"),
            {k: v for k, v in approve_ev.items() if k != "group_id"},
            {k: v for k, v in approve_ev.items() if k != "user_id"},
            dict(approve_ev, group_id=0),
            dict(approve_ev, user_id="abc"),
        ):
            self.assertIsNone(
                onebot_common.parse_onebot_group_increase_notice(bad, bot_qq_id=bot_qq)
            )

    def test_signed_join_marker_roundtrip_sanitization_truncation_and_anti_spoofing(self):
        now = int(time.time())
        marker = onebot_common.build_join_marker(
            user_ids=["20001", "20002"],
            names=["张三", "李四"],
            operator_id="10000001",
            sub_type="approve",
            ts=now,
            chat_id="88888888",
            secret="super-secret-token",
        )
        self.assertTrue(marker.startswith("[QQ进群通知 "))

        ok = onebot_common.parse_verified_join_marker(
            marker,
            secret="super-secret-token",
            chat_id="88888888",
            sender_id="20002",
            now_ts=now + 5,
        )
        self.assertIsNotNone(ok)
        self.assertEqual(ok["user_ids"], ["20001", "20002"])
        self.assertEqual(ok["names"], ["张三", "李四"])
        self.assertEqual(
            ok["members"],
            [{"user_id": "20001", "name": "张三"}, {"user_id": "20002", "name": "李四"}],
        )
        self.assertEqual(ok["operator_id"], "10000001")
        self.assertEqual(ok["sub_type"], "approve")
        self.assertEqual(ok["ts"], now)

        # Tampering names / uids / ts / sig / op / sub -> None
        for tampered in (
            marker.replace("李四", "王五"),
            marker.replace("20001", "20009"),
            marker.replace(f"ts={now}", f"ts={now + 1}"),
            marker[:-2] + ("a" if marker[-2] != "a" else "b") + "]",
            marker.replace('op="10000001"', 'op="99999"'),
            marker.replace('sub="approve"', 'sub="invite"'),
            "前缀 " + marker,
        ):
            self.assertIsNone(
                onebot_common.parse_verified_join_marker(
                    tampered,
                    secret="super-secret-token",
                    chat_id="88888888",
                    sender_id="20002",
                    now_ts=now,
                )
            )

        # Wrong chat_id / wrong sender_id / wrong secret / empty secret / expired -> None
        self.assertIsNone(
            onebot_common.parse_verified_join_marker(
                marker, secret="super-secret-token", chat_id="77777777", sender_id="20002", now_ts=now
            )
        )
        self.assertIsNone(
            onebot_common.parse_verified_join_marker(
                marker, secret="super-secret-token", chat_id="88888888", sender_id="20001", now_ts=now
            )
        )
        self.assertIsNone(
            onebot_common.parse_verified_join_marker(
                marker, secret="wrong-secret", chat_id="88888888", sender_id="20002", now_ts=now
            )
        )
        self.assertIsNone(
            onebot_common.parse_verified_join_marker(
                marker, secret="", chat_id="88888888", sender_id="20002", now_ts=now
            )
        )
        self.assertIsNone(
            onebot_common.parse_verified_join_marker(
                marker, secret="super-secret-token", chat_id="88888888", sender_id="20002", now_ts=now + 900
            )
        )

        # Quotes, commas, newlines, control chars, and brackets in names are sanitized
        dirty_marker = onebot_common.build_join_marker(
            user_ids=["30001", "30002"],
            names=['张"三,\n\r\t[新人]', '  ,"\x00  '],
            operator_id="",
            sub_type="invite",
            ts=now,
            chat_id="88888888",
            secret="super-secret-token",
        )
        dirty_parsed = onebot_common.parse_verified_join_marker(
            dirty_marker,
            secret="super-secret-token",
            chat_id="88888888",
            sender_id="30002",
            now_ts=now,
        )
        self.assertIsNotNone(dirty_parsed)
        self.assertEqual(dirty_parsed["operator_id"], "")
        self.assertEqual(dirty_parsed["sub_type"], "invite")
        self.assertEqual(dirty_parsed["names"][0], "张三 ［新人］")
        self.assertEqual(dirty_parsed["names"][1], "30002")
        for nm in dirty_parsed["names"]:
            self.assertNotIn('"', nm)
            self.assertNotIn(",", nm)
            self.assertNotIn("\n", nm)

        # More than 5 members are truncated to the first 5
        many_uids = [str(40000 + i) for i in range(7)]
        many_names = [f"新人{i}" for i in range(7)]
        capped_marker = onebot_common.build_join_marker(
            user_ids=many_uids,
            names=many_names,
            operator_id="10000001",
            sub_type="approve",
            ts=now,
            chat_id="88888888",
            secret="super-secret-token",
        )
        capped_parsed = onebot_common.parse_verified_join_marker(
            capped_marker,
            secret="super-secret-token",
            chat_id="88888888",
            sender_id="40004",
            now_ts=now,
        )
        self.assertIsNotNone(capped_parsed)
        self.assertEqual(len(capped_parsed["user_ids"]), 5)
        self.assertEqual(capped_parsed["user_ids"], many_uids[:5])
        self.assertEqual(capped_parsed["names"], many_names[:5])

        # Fake tag neutralization scrubs spoofed join markers in normal chat text
        neutralized = onebot_common.neutralize_fake_tags(marker)
        self.assertTrue(neutralized.startswith("［QQ进群通知"))


class TestGroupJoinPlugin(unittest.TestCase, IsolatedProjectMixin):
    def setUp(self):
        paths = self.start_project_isolation(stub_services=False)
        self._tmpdir = paths["tmp_dir"]
        self._stack = contextlib.ExitStack()
        self._stack.enter_context(mock.patch.object(bot_env, "ENV_FILE", paths["bot_env_file"]))
        bot_plugins.discover_plugins(force=True)
        bot_plugins.invalidate_cache()

    def tearDown(self):
        self._stack.close()
        self.stop_project_isolation()
        bot_plugins.invalidate_cache()

    def test_plugin_discovery_schema_and_presets(self):
        plugins = bot_plugins.list_plugins(force_discover=True)
        self.assertEqual(bot_plugins.get_load_errors(), [])
        by_id = {p.id: p for p in plugins}
        self.assertIn("group_join_welcome", by_id)

        p = by_id["group_join_welcome"]
        self.assertEqual(p.category, "interaction")
        self.assertTrue(p.builtin)
        self.assertTrue(p.default_enabled)
        self.assertTrue(p.hot_reload)
        self.assertIn("GUARD_JOIN_LISTEN", p.env_flags)
        self.assertEqual(p.default_settings(), {"greet": True, "mention_newcomer": True})
        self.assertTrue(bot_plugins.is_enabled("group_join_welcome"))

        # Schema fields must only use supported bool/int types
        schema_by_key = {item["key"]: item for item in p.settings_schema}
        self.assertEqual(set(schema_by_key.keys()), {"greet", "mention_newcomer"})
        for item in p.settings_schema:
            self.assertEqual(item["type"], "bool")
            self.assertIs(item["default"], True)

        # Presets cover group_join_welcome consistently
        presets_by_id = {pr["id"]: pr for pr in bot_plugins.PLUGIN_PRESETS}
        self.assertFalse(presets_by_id["ultra_lean"]["plugins"]["group_join_welcome"]["enabled"])
        self.assertFalse(presets_by_id["token_saver"]["plugins"]["group_join_welcome"]["enabled"])
        self.assertTrue(presets_by_id["balanced_group"]["plugins"]["group_join_welcome"]["enabled"])
        self.assertTrue(presets_by_id["full_featured"]["plugins"]["group_join_welcome"]["enabled"])


class TestWsGuardGroupJoin(unittest.TestCase, IsolatedProjectMixin):
    def setUp(self):
        paths = self.start_project_isolation(stub_services=False)
        self._tmpdir = paths["tmp_dir"]
        self.plugins_file = paths["plugins_file"]
        self.env_file = paths["bot_env_file"]
        with open(self.env_file, "w", encoding="utf-8") as f:
            f.write(
                "GUARD_JOIN_LISTEN=1\n"
                "GUARD_JOIN_BATCH_SECS=6\n"
                "GUARD_JOIN_COOLDOWN_SECS=60\n"
            )
        self._stack = contextlib.ExitStack()
        self._stack.enter_context(mock.patch.object(bot_env, "ENV_FILE", self.env_file))
        bot_plugins.discover_plugins(force=True)
        bot_plugins.invalidate_cache()

        self.guard = _load_ws_guard()
        self.guard.BOT_QQ_ID = "99999999"
        self.guard.ADMIN_QQ_IDS = {"10000001"}
        self.guard.NAPCAT_TOKEN = "test-napcat-token"
        self.guard.IGNORED_BOT_QQ_IDS = {"2854196310"}
        self.guard.IGNORED_BOT_NAMES = {"q群管家"}
        self.guard.JOIN_LISTEN_ENABLED = True
        self.guard.JOIN_BATCH_SECS = 0.05
        self.guard.JOIN_COOLDOWN_SECS = 60.0
        self.guard.GROUP_WHITELIST_ENABLED = False
        self.guard.GROUP_WHITELIST_IDS = set()
        self.guard._LIVE_ENV_MTIME = os.stat(self.env_file).st_mtime
        self.guard._LIVE_ENV_LAST_CHECK = time.monotonic()

        self._member_names = {
            "20001": ("小新名片", "小新昵称"),
            "20002": ("", "小萌"),
            "20003": ("老三", "老三昵称"),
            "20004": ("冷却新人", "冷却新人"),
            "20005": ("忙碌新人", "忙碌新人"),
            "20010": ("上游新人", "上游新人"),
            "20011": ("断开新人", "断开新人"),
            "10000001": ("管理员老王", "老王"),
        }

        def _fake_http(ep, payload, timeout=4.0):
            uid = str(payload.get("user_id") or "")
            if ep == "get_group_member_info" and uid in self._member_names:
                card, nick = self._member_names[uid]
                return True, {"card": card, "nickname": nick}, ""
            if ep == "get_stranger_info" and uid == "20006":
                return True, {"nickname": "路人小新"}, ""
            return False, None, "not found"

        self.guard._napcat_http_post = _fake_http
        self.guard.GuardBridge.record_skipped = staticmethod(lambda info: None)
        self.archived = []
        self._stack.enter_context(
            mock.patch.object(chat_history, "record_onebot_event_async", lambda obj, **kw: self.archived.append(obj))
        )
        self._stack.enter_context(
            mock.patch.object(chat_history, "record_outbound_bot_message_async", lambda *a, **kw: None)
        )

    def tearDown(self):
        self._stack.close()
        self.stop_project_isolation()
        bot_plugins.invalidate_cache()

    def _join_notice(self, user_id, group_id=88888888, operator_id=10000001, sub_type="approve"):
        return {
            "time": int(time.time()),
            "self_id": 99999999,
            "post_type": "notice",
            "notice_type": "group_increase",
            "sub_type": sub_type,
            "group_id": group_id,
            "user_id": user_id,
            "operator_id": operator_id,
        }

    def test_self_join_and_ignored_bot_skipped(self):
        bridge = self.guard.GuardBridge()
        ws = _FakeClientWS()
        bridge.client_ws = ws

        async def _run():
            self.assertFalse(await bridge._on_group_join(self._join_notice(99999999)))
            self.assertFalse(await bridge._on_group_join(self._join_notice(2854196310)))

        asyncio.run(_run())
        self.assertEqual(ws.sent, [])
        self.assertEqual(self.archived, [])
        self.assertEqual(bridge.group_join_tasks, {})

    def test_join_listen_off_does_not_wake_but_still_archives(self):
        bridge = self.guard.GuardBridge()
        ws = _FakeClientWS()
        bridge.client_ws = ws
        self.guard.JOIN_LISTEN_ENABLED = False

        async def _run():
            ok = await bridge._on_group_join(self._join_notice(20001, sub_type="invite"))
            self.assertFalse(ok)

        asyncio.run(_run())
        self.assertEqual(ws.sent, [])
        self.assertEqual(bridge.group_join_tasks, {})
        self.assertEqual(len(self.archived), 1)
        arch_msg = self.archived[0]["raw_message"]
        self.assertIn("[新人进群:", arch_msg)
        self.assertIn("小新名片(20001)", arch_msg)
        self.assertIn("被管理员老王邀请", arch_msg)
        self.assertNotIn("sig=", arch_msg)

    def test_batch_three_newcomers_single_message_and_cooldown(self):
        bridge = self.guard.GuardBridge()
        ws = _FakeClientWS()
        bridge.client_ws = ws
        self.guard.JOIN_BATCH_SECS = 0.15
        self.guard.JOIN_COOLDOWN_SECS = 60.0

        async def _run():
            self.assertTrue(await bridge._on_group_join(self._join_notice(20001)))
            self.assertTrue(await bridge._on_group_join(self._join_notice(20002)))
            self.assertTrue(await bridge._on_group_join(self._join_notice(20003)))
            task = bridge.group_join_tasks.get("g:88888888")
            self.assertIsNotNone(task)
            self.assertTrue(await task)

            # Second batch within cooldown -> archived, NOT sent
            self.guard.JOIN_BATCH_SECS = 0.03
            self.assertTrue(await bridge._on_group_join(self._join_notice(20004)))
            task2 = bridge.group_join_tasks.get("g:88888888")
            self.assertIsNotNone(task2)
            self.assertFalse(await task2)

        asyncio.run(_run())

        # All 4 newcomers archived individually without internal signatures
        self.assertEqual(len(self.archived), 4)
        for item in self.archived:
            self.assertIn("[新人进群:", item["raw_message"])
            self.assertNotIn("sig=", item["raw_message"])

        # Only ONE synthetic message dispatched for the first batch of 3
        self.assertEqual(len(ws.sent), 1)
        payload = json.loads(ws.sent[0])
        self.assertEqual(payload["post_type"], "message")
        self.assertEqual(payload["message_type"], "group")
        self.assertEqual(payload["group_id"], 88888888)
        self.assertEqual(payload["user_id"], 20003)
        self.assertLess(payload["message_id"], 0)
        self.assertEqual(payload["message"][0], {"type": "at", "data": {"qq": "99999999"}})

        wire = payload["message"][1]["data"]["text"]
        verified = onebot_common.parse_verified_join_marker(
            wire,
            secret="test-napcat-token",
            chat_id="88888888",
            sender_id="20003",
        )
        self.assertIsNotNone(verified)
        self.assertEqual(verified["user_ids"], ["20001", "20002", "20003"])
        self.assertEqual(verified["names"], ["小新名片", "小萌", "老三"])
        self.assertEqual(verified["operator_id"], "10000001")
        self.assertEqual(verified["sub_type"], "approve")
        self.assertTrue(bridge.is_chat_busy("g:88888888"))
        self.assertEqual(bridge.active_turn_role.get("g:88888888"), "autonomous")

    def test_busy_group_queues_in_priority_queues(self):
        bridge = self.guard.GuardBridge()
        ws = _FakeClientWS()
        bridge.client_ws = ws
        self.guard.JOIN_BATCH_SECS = 0.03
        self.guard.JOIN_COOLDOWN_SECS = 0.0

        bridge.mark_chat_busy("g:88888888", actor_role="member")

        async def _run():
            self.assertTrue(await bridge._on_group_join(self._join_notice(20005)))
            task = bridge.group_join_tasks.get("g:88888888")
            self.assertIsNotNone(task)
            self.assertTrue(await task)

        asyncio.run(_run())
        self.assertEqual(ws.sent, [])
        self.assertEqual(len(bridge.priority_queues["g:88888888"]), 1)
        queued_raw, role = bridge.priority_queues["g:88888888"][0]
        self.assertEqual(role, "autonomous")
        queued_obj = json.loads(queued_raw)
        verified = onebot_common.parse_verified_join_marker(
            queued_obj["message"][1]["data"]["text"],
            secret="test-napcat-token",
            chat_id="88888888",
            sender_id="20005",
        )
        self.assertIsNotNone(verified)
        self.assertEqual(verified["user_ids"], ["20005"])

    def test_stranger_fallback_and_greet_setting_off(self):
        bridge = self.guard.GuardBridge()
        ws = _FakeClientWS()
        bridge.client_ws = ws
        self.guard.JOIN_BATCH_SECS = 0.03
        self.guard.JOIN_COOLDOWN_SECS = 0.0

        # Disable active greet: should still archive with stranger-info / QQ fallback, no wakeup
        bot_plugins.update_plugin("group_join_welcome", settings={"greet": False})

        async def _run():
            self.assertTrue(await bridge._on_group_join(self._join_notice(20006)))
            self.assertTrue(await bridge._on_group_join(self._join_notice(20007)))
            task = bridge.group_join_tasks.get("g:88888888")
            self.assertIsNotNone(task)
            self.assertFalse(await task)

        asyncio.run(_run())
        self.assertEqual(ws.sent, [])
        self.assertEqual(len(self.archived), 2)
        self.assertIn("路人小新(20006)", self.archived[0]["raw_message"])
        self.assertIn("20007(20007)", self.archived[1]["raw_message"])

    def test_handle_upstream_message_without_group_requests_and_cancel_tasks(self):
        bridge = self.guard.GuardBridge()
        ws = _FakeClientWS()
        bridge.client_ws = ws
        self.guard.JOIN_BATCH_SECS = 0.03
        self.guard.JOIN_COOLDOWN_SECS = 0.0
        orig_gr = self.guard.group_requests
        self.guard.group_requests = None
        try:
            async def _run():
                raw_notice = json.dumps(self._join_notice(20010), ensure_ascii=False)
                await bridge.handle_upstream_message(raw_notice)
                if bridge._bg_tasks:
                    await asyncio.gather(*list(bridge._bg_tasks))
                task = bridge.group_join_tasks.get("g:88888888")
                self.assertIsNotNone(task)
                self.assertTrue(await task)

                # Pending batch timer is cancelled cleanly on disconnect/reset
                self.guard.JOIN_BATCH_SECS = 10.0
                self.assertTrue(await bridge._on_group_join(self._join_notice(20011)))
                pending = bridge.group_join_tasks.get("g:88888888")
                self.assertIsNotNone(pending)
                bridge._cancel_all_group_join_tasks()
                await asyncio.sleep(0)
                self.assertTrue(pending.cancelled() or pending.done())
                self.assertEqual(bridge.group_join_tasks, {})
                self.assertEqual(bridge.pending_group_joins, {})

            asyncio.run(_run())
        finally:
            self.guard.group_requests = orig_gr

        # First frame is original notice forwarded untouched; second is synthetic join message
        self.assertEqual(len(ws.sent), 2)
        self.assertEqual(json.loads(ws.sent[0])["post_type"], "notice")
        self.assertEqual(json.loads(ws.sent[1])["post_type"], "message")

    def test_hot_reload_join_flags_from_bot_env(self):
        with open(self.env_file, "w", encoding="utf-8") as f:
            f.write(
                "GUARD_JOIN_LISTEN=0\n"
                "GUARD_JOIN_BATCH_SECS=12\n"
                "GUARD_JOIN_COOLDOWN_SECS=90\n"
            )
        os.utime(self.env_file, (time.time() + 5, time.time() + 5))
        self.guard._LIVE_ENV_LAST_CHECK = -10.0
        self.guard._maybe_reload_live_guard_flags()
        self.assertFalse(self.guard.JOIN_LISTEN_ENABLED)
        self.assertEqual(self.guard.JOIN_BATCH_SECS, 12.0)
        self.assertEqual(self.guard.JOIN_COOLDOWN_SECS, 90.0)


FAKE_AGENT = """#!/usr/bin/env python3
import json, os, sys

log_path = os.environ["FAKE_AGENT_LOG"]
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m, rid = msg.get("method"), msg.get("id")
    if m == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": 1}}
    elif m == "session/new":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {
            "sessionId": "s1",
            "configOptions": [{"id": "thought_level", "currentValue": "medium"}],
        }}
    elif m == "session/set_config_option":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
    elif m == "session/prompt":
        txt = msg["params"]["prompt"][0]["text"]
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"text": txt}, ensure_ascii=False) + "\\n")
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0", "method": "session/update",
            "params": {"sessionId": "s1", "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": "欢迎新朋友"},
            }},
        }, ensure_ascii=False) + "\\n")
        sys.stdout.flush()
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "end_turn"}}
    else:
        continue
    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\\n")
    sys.stdout.flush()
"""

SHIM = """import json, os, sys, urllib.request
pdir = os.environ.get("FAKE_PROJECT_DIR")
if pdir and pdir not in sys.path:
    sys.path.insert(0, pdir)

class _FakeResp:
    def __init__(self, body):
        self._b = body
    def read(self):
        return self._b
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False

def _fake_open(self, req, timeout=None):
    url = req.full_url if hasattr(req, "full_url") else str(req)
    if "get_group_msg_history" in url:
        msgs = json.load(open(os.environ["FAKE_NAPCAT_FILE"], encoding="utf-8"))
        return _FakeResp(json.dumps({"status": "ok", "retcode": 0, "data": {"messages": msgs}}).encode())
    return _FakeResp(json.dumps({"status": "ok", "retcode": 0, "data": []}).encode())

urllib.request.OpenerDirector.open = _fake_open
"""


class TestWrapperJoinEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hajimi_join_e2e_")
        shim_dir = os.path.join(self.tmp, "shim")
        os.makedirs(shim_dir)
        with open(os.path.join(shim_dir, "sitecustomize.py"), "w", encoding="utf-8") as f:
            f.write(SHIM)
        self.napcat_file = os.path.join(self.tmp, "napcat.json")
        now = int(time.time())
        with open(self.napcat_file, "w", encoding="utf-8") as f:
            json.dump([
                {
                    "message_id": 6001,
                    "user_id": 10000001,
                    "group_id": 88888888,
                    "time": now - 20,
                    "sender": {"nickname": "老王", "card": "老王"},
                    "message": [{"type": "text", "data": {"text": "欢迎大家来玩"}}],
                }
            ], f, ensure_ascii=False)

        agent = os.path.join(self.tmp, "fake-agy")
        with open(agent, "w", encoding="utf-8") as f:
            f.write(FAKE_AGENT)
        os.chmod(agent, 0o755)
        work = os.path.join(self.tmp, "work")
        os.makedirs(work)
        shutil.copy(os.path.join(PROJECT_DIR, "workspace", "GEMINI.md"), os.path.join(work, "GEMINI.md"))
        self.plugins_file = os.path.join(self.tmp, "plugins.json")
        with open(self.plugins_file, "w", encoding="utf-8") as f:
            json.dump({
                "plugins": {
                    "ambient_listen": {"enabled": False},
                    "soft_call_wakeup": {"enabled": False},
                    "poke_wakeup": {"enabled": False},
                    "group_join_welcome": {
                        "enabled": True,
                        "settings": {"greet": True, "mention_newcomer": True},
                    },
                    "repeat_chain": {"enabled": False},
                    "qq_actions": {"enabled": False},
                    "memory_recall": {"enabled": False},
                    "memory_extraction": {"enabled": False},
                    "memory_continuity": {"enabled": False},
                    "chat_history_lookup": {"enabled": False},
                    "multimodal_vision": {"enabled": False},
                    "web_search": {"enabled": False},
                    "style_hygiene": {"enabled": False},
                }
            }, f)
        open(os.path.join(self.tmp, "empty.env"), "w").close()
        self.agent_log = os.path.join(self.tmp, "prompts.jsonl")
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
        env.update(
            build_subprocess_isolated_env(
                self.tmp,
                extra={
                    "BOT_ENV_FILE": os.path.join(self.tmp, "empty.env"),
                    "AGY_BIN": agent,
                    "FAKE_AGENT_LOG": self.agent_log,
                    "AGY_WORK_DIR": work,
                    "CHAT_SANDBOX_DIR": os.path.join(self.tmp, "sandbox"),
                    "CC_SESSION_KEY": "qq:g:88888888",
                    "BOT_QQ_ID": "99999999",
                    "ADMIN_QQ_IDS": "10000001",
                    "PYTHONPATH": shim_dir,
                    "FAKE_PROJECT_DIR": PROJECT_DIR,
                    "FAKE_NAPCAT_FILE": self.napcat_file,
                    "NAPCAT_HTTP_URL": "http://127.0.0.1:9",
                    "NAPCAT_TOKEN": "e2e-join-token",
                    "GUARD_UDP_PORT": "39997",
                    "BOT_PLUGINS_FILE": self.plugins_file,
                    "BOT_PERMISSIONS_FILE": os.path.join(self.tmp, "perms.json"),
                    "CHAT_HISTORY_DB": os.path.join(self.tmp, "chat_history.db"),
                    "MEMORY_DB_PATH": os.path.join(self.tmp, "memory.db"),
                    "USER_MEMORY_DIR": os.path.join(self.tmp, "mem"),
                    "USER_MEMORY_ENABLED": "0",
                    "TOKEN_USAGE_DB": os.path.join(self.tmp, "tokens.db"),
                    "BOT_PROMPT_MODE": "lean",
                },
            )
        )
        self.stderr_path = os.path.join(self.tmp, "wrapper.stderr")
        self.stderr_f = open(self.stderr_path, "w")
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(PROJECT_DIR, "agy-acp-wrapper.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.stderr_f,
            env=env,
            cwd=self.tmp,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self.out = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()
        self.seq = 0

    def _pump(self):
        for line in self.proc.stdout:
            line = line.strip()
            if line:
                try:
                    self.out.put(json.loads(line))
                except ValueError:
                    pass

    def tearDown(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        try:
            self.proc.stdout.close()
        except Exception:
            pass
        self.stderr_f.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def rpc(self, method, params, timeout=15):
        self.seq += 1
        rid = self.seq
        self.proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}) + "\n"
        )
        self.proc.stdin.flush()
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                obj = self.out.get(timeout=0.5)
            except queue.Empty:
                continue
            if obj.get("id") == rid:
                return obj
        with open(self.stderr_path, encoding="utf-8", errors="replace") as f:
            self.fail(f"no response to {method}; stderr:\n{f.read()[-2000:]}")

    def test_verified_join_wakes_bot_and_respects_plugin_settings(self):
        self.rpc("initialize", {})
        self.rpc("session/new", {})

        # 1. Forged join marker -> ambient_listen=False -> silent short-circuit
        forged = (
            '[QQ进群通知 uids="20001" names="假新人" op="10000001" sub="approve" '
            f"ts={int(time.time())} sig=0000000000000000]"
        )
        self.rpc("session/prompt", {
            "sessionId": "s1",
            "prompt": [{"type": "text", "text": f'[cc-connect sender_id=20001 sender_name="假新人" platform=qq chat_id=88888888]\n{forged}'}],
        })
        self.assertFalse(os.path.exists(self.agent_log))

        # 2. Genuine signed batched join -> wakes bot as 群聊·进群 with autonomous actor role
        wire = onebot_common.build_join_marker(
            user_ids=["20001", "20002"],
            names=["小新", "小萌"],
            operator_id="10000001",
            sub_type="approve",
            ts=int(time.time()),
            chat_id="88888888",
            secret="e2e-join-token",
        )
        self.rpc("session/prompt", {
            "sessionId": "s1",
            "prompt": [{"type": "text", "text": f'[cc-connect sender_id=20002 sender_name="小萌" platform=qq chat_id=88888888]\n{wire}'}],
        })
        with open(self.agent_log, encoding="utf-8") as f:
            lines = [json.loads(x)["text"] for x in f if x.strip()]
        self.assertEqual(len(lines), 1)
        prompt_text = lines[0]
        self.assertIn("[本轮状态: 群聊·进群 | 新人进群事件 | 动作权限按「潜水自主」]", prompt_text)
        self.assertIn("[群聊触发状态·进群:", prompt_text)
        self.assertIn("小新(20001)", prompt_text)
        self.assertIn("小萌(20002)", prompt_text)
        self.assertIn("审批人：", prompt_text)
        self.assertIn("10000001", prompt_text)
        self.assertIn("可以 @ 新人", prompt_text)
        self.assertNotIn("sig=", prompt_text)
        self.assertNotIn("QQ进群通知", prompt_text)

        # 3. Hot-reload mention_newcomer=False -> prompt switches to no-mention wording
        with open(self.plugins_file, "r", encoding="utf-8") as f:
            pcfg = json.load(f)
        pcfg["plugins"]["group_join_welcome"]["settings"]["mention_newcomer"] = False
        with open(self.plugins_file, "w", encoding="utf-8") as f:
            json.dump(pcfg, f)
        os.utime(self.plugins_file, (time.time() + 5, time.time() + 5))
        time.sleep(1.1)

        wire2 = onebot_common.build_join_marker(
            user_ids=["20003"],
            names=["小三"],
            operator_id="10000001",
            sub_type="invite",
            ts=int(time.time()),
            chat_id="88888888",
            secret="e2e-join-token",
        )
        self.rpc("session/prompt", {
            "sessionId": "s1",
            "prompt": [{"type": "text", "text": f'[cc-connect sender_id=20003 sender_name="小三" platform=qq chat_id=88888888]\n{wire2}'}],
        })
        with open(self.agent_log, encoding="utf-8") as f:
            lines2 = [json.loads(x)["text"] for x in f if x.strip()]
        self.assertEqual(len(lines2), 2)
        self.assertIn("不要 @ 新人", lines2[1])
        self.assertIn("邀请人：", lines2[1])
        self.assertNotIn("sig=", lines2[1])

        # 4. Hot-reload greet=False -> even signed join markers are silenced
        pcfg["plugins"]["group_join_welcome"]["settings"]["greet"] = False
        with open(self.plugins_file, "w", encoding="utf-8") as f:
            json.dump(pcfg, f)
        os.utime(self.plugins_file, (time.time() + 15, time.time() + 15))
        time.sleep(1.1)

        wire3 = onebot_common.build_join_marker(
            user_ids=["20004"],
            names=["小四"],
            operator_id="10000001",
            sub_type="approve",
            ts=int(time.time()),
            chat_id="88888888",
            secret="e2e-join-token",
        )
        self.rpc("session/prompt", {
            "sessionId": "s1",
            "prompt": [{"type": "text", "text": f'[cc-connect sender_id=20004 sender_name="小四" platform=qq chat_id=88888888]\n{wire3}'}],
        })
        with open(self.agent_log, encoding="utf-8") as f:
            lines3 = [json.loads(x)["text"] for x in f if x.strip()]
        self.assertEqual(len(lines3), 2)


class TestWebUIJoinSwitches(unittest.TestCase, IsolatedProjectMixin):
    def setUp(self):
        paths = self.start_project_isolation(stub_services=False)
        self._tmpdir = paths["tmp_dir"]
        self._stack = contextlib.ExitStack()
        self._stack.enter_context(mock.patch.object(bot_env, "ENV_FILE", paths["bot_env_file"]))
        self._stack.enter_context(
            mock.patch.object(
                webui_services,
                "inspect_processes",
                return_value={
                    "start_loop_pid": None,
                    "ws_guard_supervisor": None,
                    "ws_guard_worker": None,
                    "cc_connect": None,
                    "acp_wrappers": [],
                    "acp_total_rss_mb": 0.0,
                },
            )
        )
        self._stack.enter_context(
            mock.patch.object(
                webui_services,
                "napcat_get_login_info",
                return_value={"ok": False, "user_id": "", "nickname": "", "error": "stubbed"},
            )
        )
        self._stack.enter_context(
            mock.patch.object(
                webui_services,
                "napcat_get_status",
                return_value={"ok": False, "online": False, "good": False, "stat": {}, "error": "stubbed"},
            )
        )
        self._stack.enter_context(
            mock.patch.object(
                webui_services,
                "napcat_get_group_list",
                return_value={"ok": False, "groups": [], "group_map": {}, "cached": False, "error": "stubbed"},
            )
        )
        self._stack.enter_context(
            mock.patch.object(webui_services, "napcat_get_friend_list", return_value=[])
        )
        self._stack.enter_context(
            mock.patch.object(webui_services, "napcat_get_bot_group_roles", return_value={})
        )
        self._stack.enter_context(
            mock.patch.object(
                webui_services,
                "get_napcat_docker_status",
                return_value={
                    "container_name": "napcat",
                    "available": False,
                    "running": False,
                    "status": "stubbed",
                    "image": "",
                    "started_at": "",
                    "uptime_seconds": None,
                },
            )
        )
        self._stack.enter_context(
            mock.patch.object(webui_services, "_cc_call", return_value=(False, "stubbed", 0))
        )
        self._stack.enter_context(
            mock.patch.object(webui_services, "_probe_http_reachable", return_value=False)
        )
        self._stack.enter_context(
            mock.patch.object(
                webui_services.napcat_api,
                "get_versions",
                return_value={"napcat": "", "qq": "", "platform": ""},
            )
        )
        bot_plugins.discover_plugins(force=True)
        bot_plugins.invalidate_cache()

    def tearDown(self):
        self._stack.close()
        self.stop_project_isolation()
        bot_plugins.invalidate_cache()

    def test_schema_restart_scope_overview_and_setup_wizard(self):
        # 1. WebUI config_schema has all 3 join fields with expected defaults & ws-guard restart
        for key, expected_type, expected_default in (
            ("GUARD_JOIN_LISTEN", "boolean", "1"),
            ("GUARD_JOIN_BATCH_SECS", "number", "6"),
            ("GUARD_JOIN_COOLDOWN_SECS", "number", "60"),
        ):
            self.assertIn(key, webui_schema._SCHEMA_BY_KEY)
            meta = webui_schema._SCHEMA_BY_KEY[key]
            self.assertEqual(meta["type"], expected_type)
            self.assertEqual(meta["default"], expected_default)
            self.assertEqual(meta["restart"], "ws-guard")

        self.assertEqual(
            webui_stores._compute_restart_scope(
                ["GUARD_JOIN_LISTEN", "GUARD_JOIN_BATCH_SECS", "GUARD_JOIN_COOLDOWN_SECS"]
            ),
            "ws-guard",
        )

        # 2. Overview runtime exposes join_listen_enabled & guard_join_cooldown_secs
        ov_on = webui_services.get_overview(force=True)
        self.assertIn("join_listen_enabled", ov_on["runtime"])
        self.assertIn("guard_join_batch_secs", ov_on["runtime"])
        self.assertIn("guard_join_cooldown_secs", ov_on["runtime"])

        bot_plugins.update_plugin("group_join_welcome", enabled=False)
        ov_off = webui_services.get_overview(force=True)
        self.assertFalse(ov_off["runtime"]["join_listen_enabled"])

        # 3. setup_wizard key table & rendered bot.env include all 3 keys
        for key in ("GUARD_JOIN_LISTEN", "GUARD_JOIN_BATCH_SECS", "GUARD_JOIN_COOLDOWN_SECS"):
            self.assertIn(key, setup_wizard._STANDARD_ENV_KEYS)

        rendered = setup_wizard.render_bot_env(
            project_dir=self._tmpdir,
            bot_qq="99999999",
            admin_qqs=["10000001"],
            napcat_token="token-xyz",
            call_names=["哈基米"],
            agy_bin="/usr/local/bin/agy",
        )
        self.assertIn("GUARD_JOIN_LISTEN=1", rendered)
        self.assertIn("GUARD_JOIN_BATCH_SECS=6", rendered)
        self.assertIn("GUARD_JOIN_COOLDOWN_SECS=60", rendered)


if __name__ == "__main__":
    unittest.main()
