"""Lurking-path pacing in onebot-ws-guard.py and the shared low-signal filter.

Covers: signal_filter (?, ？, …, emoji, filler words), the guard's inbound
classification (ignore / image_only / fingerprints), AmbientGate (NO_REPLY
back-off, resets, hourly cap, image de-dup + budget, live-conversation pass),
and the UDP done-signal compatibility with older wrappers.

Stdlib only: python3 -m unittest tests/test_guard_ambient.py -v
"""

import asyncio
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
import signal_filter  # noqa: E402
import sticker_library  # noqa: E402
import token_usage  # noqa: E402
import user_memory  # noqa: E402
from webui import config_schema, services as webui_services, stores as webui_stores  # noqa: E402
from tests._isolation import IsolatedProjectMixin, build_subprocess_isolated_env  # noqa: E402
from tests.test_prompt_diet import BOT, GID, SHIM, _gmsg  # noqa: E402


def _load_guard():
    spec = importlib.util.spec_from_file_location(
        "onebot_ws_guard_under_test", os.path.join(PROJECT_DIR, "onebot-ws-guard.py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


guard = _load_guard()
guard.log = lambda msg: None  # keep test output clean


def _group_event(segments, uid="20000001", gid="30000001"):
    return {
        "post_type": "message",
        "message_type": "group",
        "group_id": int(gid),
        "user_id": int(uid),
        "sender": {"nickname": "测试群友", "card": ""},
        "message": segments,
    }


def _text(t):
    return {"type": "text", "data": {"text": t}}


class _IsolatedGuardTestCase(IsolatedProjectMixin, unittest.TestCase):
    ISOLATION_STUB_SERVICES = True

    def setUp(self):
        paths = self.start_project_isolation(stub_services=True)
        self._env_file_patch = mock.patch.object(bot_env, "ENV_FILE", paths["bot_env_file"])
        self._env_file_patch.start()

    def tearDown(self):
        self._env_file_patch.stop()
        self.stop_project_isolation()


class TestSignalFilter(_IsolatedGuardTestCase):
    def test_noise_is_low_signal(self):
        for s in ("?", "？？？", "…", "……", "😂😂", "👍🏻", "❤️", "👨‍👩‍👧",
                  "~", "(＾▽＾)", "[表情]", "[动画表情]", "[语音]", "", "  ",
                  "哈哈哈", "草", "6666", "嗯嗯", "ok", "好的"):
            self.assertTrue(signal_filter.is_low_signal_text(s), repr(s))

    def test_content_is_not_low_signal(self):
        for s in ("怎么了", "这是什么", "明天去吃饭吗", "哈哈哈笑死我了这个",
                  "orz", "?? 你说啥", "草 这也行", "1️⃣"):
            self.assertFalse(signal_filter.is_low_signal_text(s), repr(s))


class TestGuardClassification(_IsolatedGuardTestCase):
    def setUp(self):
        super().setUp()
        self._saved = (
            guard.BOT_QQ_ID,
            list(guard.DIRECT_CALL_NAMES),
            list(guard.SOFT_CALL_CUES),
            guard.NAPCAT_TOKEN,
        )
        guard.BOT_QQ_ID = "10000009"
        guard.DIRECT_CALL_NAMES[:] = ["测试机器猫"]
        guard.SOFT_CALL_CUES[:] = []
        guard.NAPCAT_TOKEN = "test-bare-secret"

    def tearDown(self):
        try:
            guard.BOT_QQ_ID = self._saved[0]
            guard.DIRECT_CALL_NAMES[:] = self._saved[1]
            guard.SOFT_CALL_CUES[:] = self._saved[2]
            guard.NAPCAT_TOKEN = self._saved[3]
        finally:
            super().tearDown()

    def test_question_marks_and_emoji_are_ignored(self):
        for t in ("?", "？", "…", "😂😂😂", "哈哈哈"):
            info = guard.analyze_inbound_group_event(_group_event([_text(t)]), set())
            self.assertTrue(info["ignore"], t)

    def test_real_sentence_passes(self):
        info = guard.analyze_inbound_group_event(_group_event([_text("今天吃什么好呢")]), set())
        self.assertFalse(info["ignore"])
        self.assertFalse(info["image_only"])

    def test_addressed_noise_still_passes(self):
        segs = [{"type": "at", "data": {"qq": "10000009"}}, _text("？")]
        info = guard.analyze_inbound_group_event(_group_event(segs), set())
        self.assertTrue(info["priority"])
        self.assertFalse(info["ignore"])

    def test_image_only_fingerprint(self):
        segs = [{"type": "image", "data": {"file": "ABCDEF0123.jpg", "url": "https://x/download?fileid=zz&rkey=1"}}]
        info = guard.analyze_inbound_group_event(_group_event(segs), set())
        self.assertFalse(info["ignore"])
        self.assertTrue(info["image_only"])
        self.assertEqual(info["image_fps"], ["img:abcdef0123.jpg"])

    def test_image_with_text_is_not_image_only(self):
        segs = [{"type": "image", "data": {"file": "a.jpg"}}, _text("你们看这个离谱不")]
        info = guard.analyze_inbound_group_event(_group_event(segs), set())
        self.assertFalse(info["image_only"])

    def test_fingerprint_from_url_and_mface(self):
        fps = guard.image_fingerprints([
            {"type": "image", "data": {"url": "https://multimedia.example/download?appid=1&fileid=FID9&rkey=abc"}},
            {"type": "mface", "data": {"emoji_id": "e1", "emoji_package_id": "p2"}},
        ])
        self.assertEqual(fps, ["img:FID9", "mface:p2:e1"])

    def test_bare_mention_passes_with_priority_and_flag(self):
        for msg in (
            [{"type": "at", "data": {"qq": "10000009"}}],
            [{"type": "at", "data": {"qq": "10000009"}}, _text("   \n ")],
            "[CQ:at,qq=10000009]",
            "[CQ:at,qq=10000009,name=测试机器猫]",
        ):
            info = guard.analyze_inbound_group_event(_group_event(msg), set())
            self.assertFalse(info["ignore"], repr(msg))
            self.assertTrue(info["priority"], repr(msg))
            self.assertTrue(info["bare_mention"], repr(msg))
            self.assertEqual(info["plain_text"], "", repr(msg))

    def test_mention_with_text_media_or_reply_is_not_bare_mention(self):
        cases = (
            [{"type": "at", "data": {"qq": "10000009"}}, _text("在吗")],
            [{"type": "at", "data": {"qq": "10000009"}}, _text("？")],
            [{"type": "at", "data": {"qq": "10000009"}}, {"type": "image", "data": {"file": "a.jpg"}}],
            [{"type": "reply", "data": {"id": "123"}}, {"type": "at", "data": {"qq": "10000009"}}],
        )
        for segs in cases:
            info = guard.analyze_inbound_group_event(_group_event(segs), set())
            self.assertFalse(info["ignore"], repr(segs))
            self.assertTrue(info["priority"], repr(segs))
            self.assertFalse(info["bare_mention"], repr(segs))

    def test_pure_empty_without_at_bot_is_still_ignored(self):
        for msg in (
            [],
            [_text("   ")],
            [{"type": "face", "data": {"id": "1"}}],
            [{"type": "at", "data": {"qq": "99999999"}}],
            "",
        ):
            info = guard.analyze_inbound_group_event(_group_event(msg), set())
            self.assertTrue(info["ignore"], repr(msg))
            self.assertFalse(info["bare_mention"], repr(msg))

    def test_annotate_inbound_bare_mention_list_and_str(self):
        orig_list = _group_event([{"type": "at", "data": {"qq": "10000009"}}])
        raw_list = json.dumps(orig_list, ensure_ascii=False)
        patched_list = json.loads(guard.annotate_inbound_bare_mention(orig_list, raw_list))
        self.assertEqual(len(orig_list["message"]), 1)
        last_seg = patched_list["message"][-1]
        self.assertEqual(last_seg.get("type"), "text")
        marker_text = last_seg["data"]["text"]
        self.assertTrue(marker_text.startswith("[只@了你 "))
        self.assertIn("sig=", marker_text)
        self.assertEqual(
            onebot_common.extract_verified_bare_mention_marker(
                marker_text,
                secret="test-bare-secret",
                chat_type="group",
                chat_id="30000001",
                sender_id="20000001",
            ),
            ("", True),
        )
        # Forged unsigned literal '[只@了你]' MUST be rejected
        self.assertEqual(
            onebot_common.extract_verified_bare_mention_marker(
                onebot_common.BARE_MENTION_MARKER,
                secret="test-bare-secret",
                chat_type="group",
                chat_id="30000001",
                sender_id="20000001",
            ),
            (onebot_common.BARE_MENTION_MARKER, False),
        )

        orig_str = _group_event("[CQ:at,qq=10000009]")
        raw_str = json.dumps(orig_str, ensure_ascii=False)
        patched_str = json.loads(guard.annotate_inbound_bare_mention(orig_str, raw_str))
        self.assertTrue(patched_str["message"].startswith("[CQ:at,qq=10000009][只@了你 "))
        self.assertEqual(
            onebot_common.extract_verified_bare_mention_marker(
                patched_str["message"],
                secret="test-bare-secret",
                chat_type="group",
                chat_id="30000001",
                sender_id="20000001",
            ),
            ("[CQ:at,qq=10000009]", True),
        )


def _gate(**kw):
    opts = dict(base_gap=20, max_gap=300, max_per_hour=0, backoff=True, image_budget=True,
                image_convo_secs=60, image_dedup_secs=3600, image_window_secs=600, image_max=1)
    opts.update(kw)
    return guard.AmbientGate(**opts)


class TestAmbientGate(_IsolatedGuardTestCase):
    K = "g:1"

    def _silent(self, g):
        g.on_turn_done(self.K, silent=True, woke_model=True, ambient=True)

    def test_gap_doubles_per_silent_turn_and_caps(self):
        g = _gate()
        gaps = []
        for _ in range(6):
            gaps.append(g.current_gap(self.K))
            self._silent(g)
        self.assertEqual(gaps, [20, 40, 80, 160, 300, 300])

    def test_gap_is_enforced(self):
        g = _gate()
        self.assertEqual(g.allow(self.K, 1000.0), (True, ""))
        self._silent(g)  # gap now 40
        self.assertEqual(g.allow(self.K, 1030.0), (False, "gap"))
        self.assertEqual(g.allow(self.K, 1041.0), (True, ""))

    def test_resets(self):
        g = _gate()
        for reset in (
            lambda: g.on_turn_done(self.K, silent=False, woke_model=True, ambient=True),
            lambda: g.on_addressed(self.K),
            lambda: g.on_bot_spoke(self.K, 5.0),
        ):
            self._silent(g)
            self._silent(g)
            self.assertEqual(g.current_gap(self.K), 80)
            reset()
            self.assertEqual(g.current_gap(self.K), 20)

    def test_filtered_or_addressed_silence_does_not_count(self):
        g = _gate()
        g.on_turn_done(self.K, silent=True, woke_model=False, ambient=True)
        g.on_turn_done(self.K, silent=True, woke_model=True, ambient=False)
        self.assertEqual(g.current_gap(self.K), 20)

    def test_backoff_disabled_keeps_fixed_gap(self):
        g = _gate(backoff=False)
        self._silent(g)
        self._silent(g)
        self.assertEqual(g.current_gap(self.K), 20)

    def test_hourly_cap(self):
        g = _gate(base_gap=0, max_per_hour=3)
        for t in (0.0, 1.0, 2.0):
            self.assertTrue(g.allow(self.K, t)[0])
        self.assertEqual(g.allow(self.K, 3.0), (False, "hour_cap"))
        self.assertTrue(g.allow(self.K, 3601.0)[0])

    def test_active_conv_unlimited_bypasses_hourly_cap(self):
        # When active_conv_unlimited=True, live conversation follow-ups bypass hour_cap
        # and do not consume the cold ambient hourly budget.
        g = _gate(base_gap=0, max_per_hour=2, active_conv_secs=60, active_conv_unlimited=True)
        g.on_bot_spoke(self.K, 1000.0)
        for t in (1005.0, 1010.0, 1015.0, 1020.0):
            self.assertEqual(g.allow(self.K, t), (True, ""))
        # After active convo expires (>60s), cold ambient still obeys max_per_hour=2
        self.assertEqual(g.allow(self.K, 1100.0), (True, ""))
        self.assertEqual(g.allow(self.K, 1101.0), (True, ""))
        self.assertEqual(g.allow(self.K, 1102.0), (False, "hour_cap"))

        # With active_conv_unlimited=False (default), active convo is still subject to hour_cap
        g_cap = _gate(base_gap=0, max_per_hour=2, active_conv_secs=60, active_conv_unlimited=False)
        g_cap.on_bot_spoke(self.K, 1000.0)
        self.assertEqual(g_cap.allow(self.K, 1005.0), (True, ""))
        self.assertEqual(g_cap.allow(self.K, 1010.0), (True, ""))
        self.assertEqual(g_cap.allow(self.K, 1015.0), (False, "hour_cap"))

    def test_image_dedup_and_budget(self):
        g = _gate(base_gap=0)
        self.assertEqual(g.allow(self.K, 0.0, image_only=True, fingerprints=["img:a"]), (True, ""))
        # a different picture inside the 10-minute budget window
        self.assertEqual(g.allow(self.K, 100.0, image_only=True, fingerprints=["img:b"]), (False, "image_budget"))
        # same picture again within the hour (budget window already over)
        self.assertEqual(g.allow(self.K, 700.0, image_only=True, fingerprints=["img:a"]), (False, "image_dup"))
        # budget window passed
        self.assertEqual(g.allow(self.K, 800.0, image_only=True, fingerprints=["img:c"]), (True, ""))
        # text messages are never charged against the picture budget
        self.assertEqual(g.allow(self.K, 801.0), (True, ""))

    def test_pictures_pass_during_live_conversation(self):
        g = _gate(base_gap=0)
        g.on_bot_spoke(self.K, 1000.0)
        for t, fp in ((1001.0, "img:a"), (1002.0, "img:a"), (1003.0, "img:b")):
            self.assertEqual(g.allow(self.K, t, image_only=True, fingerprints=[fp]), (True, ""))
        # conversation window (60s) over: budget applies again
        self.assertTrue(g.allow(self.K, 1100.0, image_only=True, fingerprints=["img:z"])[0])
        self.assertEqual(g.allow(self.K, 1101.0, image_only=True, fingerprints=["img:y"]), (False, "image_budget"))

    def test_image_budget_disabled(self):
        g = _gate(base_gap=0, image_budget=False)
        for t in (0.0, 1.0):
            self.assertTrue(g.allow(self.K, t, image_only=True, fingerprints=["img:a"])[0])

    def test_gap_wait_matches_allow_and_is_pure(self):
        g = _gate(base_gap=20, max_gap=300, backoff=True)
        self.assertEqual(g.gap_wait(self.K, 1000.0), 0.0)
        self.assertEqual(g.allow(self.K, 1000.0), (True, ""))
        # Pure query: calling gap_wait does not mutate state
        self.assertAlmostEqual(g.gap_wait(self.K, 1005.0), 15.0)
        self.assertAlmostEqual(g.gap_wait(self.K, 1005.0), 15.0)
        self.assertEqual(g.allow(self.K, 1005.0), (False, "gap"))
        self.assertEqual(g.gap_wait(self.K, 1020.0), 0.0)
        self.assertEqual(g.allow(self.K, 1020.0), (True, ""))
        # Back-off to 40s
        self._silent(g)
        self.assertAlmostEqual(g.gap_wait(self.K, 1030.0), 30.0)
        self.assertEqual(g.allow(self.K, 1030.0), (False, "gap"))
        self.assertEqual(g.gap_wait(self.K, 1060.0), 0.0)
        self.assertEqual(g.allow(self.K, 1060.0), (True, ""))

    def test_active_conv_min_gap_caps_effective_gap(self):
        g = _gate(base_gap=30, active_conv_secs=60, active_conv_min_gap=5)
        g.on_bot_spoke(self.K, 1000.0)
        self.assertEqual(g.allow(self.K, 1001.0), (True, ""))
        # 3s later: still within 5s active_conv_min_gap
        self.assertAlmostEqual(g.gap_wait(self.K, 1004.0), 2.0)
        self.assertEqual(g.allow(self.K, 1004.0), (False, "gap"))
        # 5s later: allowed even though < base_gap (30s)
        self.assertEqual(g.gap_wait(self.K, 1006.0), 0.0)
        self.assertEqual(g.allow(self.K, 1006.0), (True, ""))
        # Even after a silent NO_REPLY bumps current_gap to 60s, active convo keeps min(60, 5)=5s
        self._silent(g)
        self.assertEqual(g.current_gap(self.K), 60.0)
        self.assertEqual(g.gap_wait(self.K, 1011.0), 0.0)
        self.assertEqual(g.allow(self.K, 1011.0), (True, ""))
        # Once active convo window (60s) expires, full current_gap (60s) applies again
        self.assertAlmostEqual(g.gap_wait(self.K, 1065.0), 6.0)
        self.assertEqual(g.allow(self.K, 1065.0), (False, "gap"))
        # When base_gap < active_conv_min_gap, min(base_gap, active_conv_min_gap) = base_gap
        g_small = _gate(base_gap=3, active_conv_secs=60, active_conv_min_gap=10)
        g_small.on_bot_spoke(self.K, 2000.0)
        self.assertEqual(g_small.effective_gap(self.K, 2005.0), 3.0)

    def test_image_only_gap_rejection_does_not_false_dedup_on_retry(self):
        g = _gate(base_gap=20, image_budget=True, image_max=1)
        self.assertEqual(g.allow(self.K, 1000.0), (True, ""))
        # Arrives inside gap: rejected by gap, not recorded as seen yet
        self.assertEqual(
            g.allow(self.K, 1005.0, image_only=True, fingerprints=["img:pic1"]),
            (False, "gap"),
        )
        # Trailing retry after gap opens: allowed (not falsely marked image_dup)
        self.assertEqual(
            g.allow(self.K, 1021.0, image_only=True, fingerprints=["img:pic1"]),
            (True, ""),
        )
        # Subsequent duplicate is properly rejected
        self.assertEqual(
            g.allow(self.K, 1050.0, image_only=True, fingerprints=["img:pic1"]),
            (False, "image_dup"),
        )


class _FakeBridge:
    def __init__(self):
        self.ambient_gate = _gate()
        self.released = []

    def schedule_chat_release(self, chat_key, silent=False):
        self.released.append((chat_key, silent))

    def mark_chat_busy(self, chat_key, actor_role="member"):
        pass


class TestUdpDoneSignal(_IsolatedGuardTestCase):
    def setUp(self):
        super().setUp()
        self._saved_tokens = (guard.NAPCAT_TOKEN, guard.GUARD_WS_TOKEN)
        guard.NAPCAT_TOKEN = "test-udp-secret"
        guard.GUARD_WS_TOKEN = ""

    def tearDown(self):
        try:
            guard.NAPCAT_TOKEN, guard.GUARD_WS_TOKEN = self._saved_tokens
        finally:
            super().tearDown()

    def _send(self, bridge, payload, *, signed=True):
        body = dict(payload)
        if signed:
            body.setdefault("ts", time.time())
            secret = guard._udp_hmac_secret()
            if secret:
                body["sig"] = guard._sign_udp_payload(body, secret)
        guard.UDPDoneProtocol(bridge).datagram_received(json.dumps(body).encode(), ("127.0.0.1", 1))

    def test_new_fields_grow_backoff(self):
        b = _FakeBridge()
        # Unsigned payload MUST be rejected when NAPCAT_TOKEN is set
        self._send(
            b,
            {"done_chat_key": "g:1", "silent": True, "woke_model": True, "ambient": True},
            signed=False,
        )
        self.assertEqual(b.ambient_gate.current_gap("g:1"), 20)
        self.assertEqual(b.released, [])

        # Tampered signature MUST be rejected
        self._send(
            b,
            {
                "done_chat_key": "g:1",
                "silent": True,
                "woke_model": True,
                "ambient": True,
                "ts": time.time(),
                "sig": "0" * 64,
            },
            signed=False,
        )
        self.assertEqual(b.ambient_gate.current_gap("g:1"), 20)
        self.assertEqual(b.released, [])

        # Properly HMAC-signed payload grows back-off and releases chat
        self._send(b, {"done_chat_key": "g:1", "silent": True, "woke_model": True, "ambient": True})
        self.assertEqual(b.ambient_gate.current_gap("g:1"), 40)
        self.assertEqual(b.released, [("g:1", True)])

    def test_old_wrapper_payload_is_compatible(self):
        b = _FakeBridge()
        # Unsigned old-format payload is rejected when NAPCAT_TOKEN is set
        self._send(b, {"done_chat_key": "g:1", "silent": True}, signed=False)
        self.assertEqual(b.released, [])

        # Signed old-format payload (omitting woke_model/ambient) releases without growing back-off
        self._send(b, {"done_chat_key": "g:1", "silent": True})
        self.assertEqual(b.ambient_gate.current_gap("g:1"), 20)
        self.assertEqual(b.released, [("g:1", True)])


class TestBlockedOutboundNotices(_IsolatedGuardTestCase):
    def setUp(self):
        super().setUp()
        self._saved_silent_idle = guard.SILENT_IDLE_RESET
        guard.SILENT_IDLE_RESET = True

    def tearDown(self):
        try:
            guard.SILENT_IDLE_RESET = self._saved_silent_idle
        finally:
            super().tearDown()

    def _group_send(self, msg):
        return {"action": "send_group_msg", "params": {"group_id": 1000000001, "message": msg}}

    def test_blocks_idle_reset_and_closing_notices(self):
        for txt in (
            "⏰ 因空闲超过 360 分钟，已自动切换到新会话。",
            "⏰ 因閒置超過 60 分鐘，已自動切換到新會話。",
            "⏰ Session auto-reset after 360 minute(s) of inactivity.",
            "⏳ 正在结束上一个会话（通常几秒钟，最多2分钟）。新会话将自动启动。",
            "⏳ Wrapping up your previous session (usually a few seconds, up to 2 minutes). Your new session will start automatically.",
        ):
            self.assertTrue(guard.is_blocked_outbound(self._group_send(txt)), txt)
            self.assertTrue(guard.is_blocked_outbound(self._group_send([_text(txt)])), txt)

    def test_respects_silent_idle_reset_toggle(self):
        guard.SILENT_IDLE_RESET = False
        notice = "⏰ 因空闲超过 360 分钟，已自动切换到新会话。"
        self.assertFalse(guard.is_blocked_outbound(self._group_send(notice)))

    def test_normal_chat_mentioning_idle_reset_is_not_blocked(self):
        for txt in (
            "刚才那个是空闲超过 360 分钟自动切换到新会话的提示",
            "冷启动之后上下文会清爽一点",
            "✅ 新会话已创建",
        ):
            self.assertFalse(guard.is_blocked_outbound(self._group_send(txt)), txt)


class _FakeWS:
    def __init__(self):
        self.sent = []
        self.closed = False

    async def send_text(self, text):
        self.sent.append(text)


class TestTrailingDispatch(_IsolatedGuardTestCase):
    GID = "30000001"
    KEY = "g:30000001"

    def setUp(self):
        super().setUp()
        self._saved = {
            "BOT_QQ_ID": guard.BOT_QQ_ID,
            "NAPCAT_TOKEN": guard.NAPCAT_TOKEN,
            "DIRECT_CALL_NAMES": list(guard.DIRECT_CALL_NAMES),
            "SOFT_CALL_CUES": list(guard.SOFT_CALL_CUES),
            "GROUP_WHITELIST_ENABLED": guard.GROUP_WHITELIST_ENABLED,
            "AMBIENT_LISTEN_ENABLED": guard.AMBIENT_LISTEN_ENABLED,
            "AMBIENT_TRAILING_ENABLED": guard.AMBIENT_TRAILING_ENABLED,
            "AMBIENT_TRAILING_MAX_WAIT_SECS": guard.AMBIENT_TRAILING_MAX_WAIT_SECS,
            "AMBIENT_MAX_AGE_SECS": guard.AMBIENT_MAX_AGE_SECS,
            "_TRAILING_DELAY_BUFFER_SECS": guard._TRAILING_DELAY_BUFFER_SECS,
            "_history_archive_enabled": guard._history_archive_enabled,
            "_maybe_reload_live_guard_flags": guard._maybe_reload_live_guard_flags,
            "_apply_ws_inbound_hooks": guard._apply_ws_inbound_hooks,
            "_plugin_enabled": guard._plugin_enabled,
        }
        guard.BOT_QQ_ID = "10000009"
        guard.NAPCAT_TOKEN = "test-trailing-secret"
        guard.DIRECT_CALL_NAMES[:] = ["测试机器猫"]
        guard.SOFT_CALL_CUES[:] = []
        guard.GROUP_WHITELIST_ENABLED = False
        guard.AMBIENT_LISTEN_ENABLED = True
        guard.AMBIENT_TRAILING_ENABLED = True
        guard.AMBIENT_TRAILING_MAX_WAIT_SECS = 90.0
        guard.AMBIENT_MAX_AGE_SECS = 60.0
        guard._TRAILING_DELAY_BUFFER_SECS = 0.02
        guard._history_archive_enabled = lambda: False
        guard._maybe_reload_live_guard_flags = lambda ambient_gate=None: None
        guard._apply_ws_inbound_hooks = lambda obj, raw, ctx: (obj, raw, False)
        guard._plugin_enabled = lambda pid, default=True: pid == "ambient_listen"

    def tearDown(self):
        try:
            guard.BOT_QQ_ID = self._saved["BOT_QQ_ID"]
            guard.NAPCAT_TOKEN = self._saved["NAPCAT_TOKEN"]
            guard.DIRECT_CALL_NAMES[:] = self._saved["DIRECT_CALL_NAMES"]
            guard.SOFT_CALL_CUES[:] = self._saved["SOFT_CALL_CUES"]
            guard.GROUP_WHITELIST_ENABLED = self._saved["GROUP_WHITELIST_ENABLED"]
            guard.AMBIENT_LISTEN_ENABLED = self._saved["AMBIENT_LISTEN_ENABLED"]
            guard.AMBIENT_TRAILING_ENABLED = self._saved["AMBIENT_TRAILING_ENABLED"]
            guard.AMBIENT_TRAILING_MAX_WAIT_SECS = self._saved["AMBIENT_TRAILING_MAX_WAIT_SECS"]
            guard.AMBIENT_MAX_AGE_SECS = self._saved["AMBIENT_MAX_AGE_SECS"]
            guard._TRAILING_DELAY_BUFFER_SECS = self._saved["_TRAILING_DELAY_BUFFER_SECS"]
            guard._history_archive_enabled = self._saved["_history_archive_enabled"]
            guard._maybe_reload_live_guard_flags = self._saved["_maybe_reload_live_guard_flags"]
            guard._apply_ws_inbound_hooks = self._saved["_apply_ws_inbound_hooks"]
            guard._plugin_enabled = self._saved["_plugin_enabled"]
        finally:
            super().tearDown()

    def _make_bridge(self, **gate_kw):
        bridge = guard.GuardBridge()
        ws = _FakeWS()
        skipped = []
        bridge.client_ws = ws
        bridge.ambient_gate = _gate(**gate_kw)
        bridge.record_skipped = lambda info: skipped.append(info)
        return bridge, ws, skipped

    async def _cleanup(self, bridge):
        tasks = list(bridge.trailing_tasks.values()) + list(bridge.release_tasks.values())
        for t in tasks:
            if t and not t.done():
                t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def _raw_text(self, text, uid="20000001"):
        return json.dumps(_group_event([_text(text)], uid=uid, gid=self.GID), ensure_ascii=False)

    def test_trailing_dispatches_after_gap_without_record_skipped(self):
        async def _run():
            bridge, ws, skipped = self._make_bridge(base_gap=0.06, backoff=False)
            try:
                await bridge.handle_upstream_message(self._raw_text("第一条聊天内容"))
                self.assertEqual(len(ws.sent), 1)
                bridge.busy_chats.clear()

                await bridge.handle_upstream_message(self._raw_text("第二条收尾消息"))
                self.assertEqual(len(ws.sent), 1)
                self.assertEqual(skipped, [])
                self.assertIn(self.KEY, bridge.trailing_tasks)

                task = bridge.trailing_tasks[self.KEY]
                await asyncio.wait_for(task, timeout=2.0)

                self.assertEqual(len(ws.sent), 2)
                self.assertEqual(
                    json.loads(ws.sent[1])["message"][0]["data"]["text"],
                    "第二条收尾消息",
                )
                self.assertEqual(skipped, [])
                self.assertNotIn(self.KEY, bridge.trailing_tasks)
            finally:
                await self._cleanup(bridge)

        asyncio.run(_run())

    def test_trailing_coalesces_multiple_messages_and_records_old_once(self):
        async def _run():
            bridge, ws, skipped = self._make_bridge(base_gap=0.08, backoff=False)
            try:
                await bridge.handle_upstream_message(self._raw_text("第一条开场消息"))
                self.assertEqual(len(ws.sent), 1)
                bridge.busy_chats.clear()

                await bridge.handle_upstream_message(self._raw_text("第二条中间消息"))
                await bridge.handle_upstream_message(self._raw_text("第三条中间消息"))
                await bridge.handle_upstream_message(self._raw_text("第四条最后消息"))

                self.assertEqual([s["plain_text"] for s in skipped], ["第二条中间消息", "第三条中间消息"])
                task = bridge.trailing_tasks[self.KEY]
                await asyncio.wait_for(task, timeout=2.0)

                self.assertEqual(len(ws.sent), 2)
                self.assertEqual(
                    json.loads(ws.sent[1])["message"][0]["data"]["text"],
                    "第四条最后消息",
                )
                self.assertEqual([s["plain_text"] for s in skipped], ["第二条中间消息", "第三条中间消息"])
            finally:
                await self._cleanup(bridge)

        asyncio.run(_run())

    def test_trailing_drops_when_wait_exceeds_max_wait_or_max_age(self):
        async def _run():
            # Case 1: wait > AMBIENT_TRAILING_MAX_WAIT_SECS
            guard.AMBIENT_TRAILING_MAX_WAIT_SECS = 90.0
            guard.AMBIENT_MAX_AGE_SECS = 300.0
            bridge, ws, skipped = self._make_bridge(base_gap=180.0, backoff=False)
            try:
                await bridge.handle_upstream_message(self._raw_text("开场第一句"))
                bridge.busy_chats.clear()
                await bridge.handle_upstream_message(self._raw_text("退避太长被丢弃"))
                self.assertEqual(len(ws.sent), 1)
                self.assertEqual([s["plain_text"] for s in skipped], ["退避太长被丢弃"])
                self.assertEqual(bridge.trailing_tasks, {})
                self.assertEqual(bridge.latest_ambient, {})
            finally:
                await self._cleanup(bridge)

            # Case 2: wait > AMBIENT_MAX_AGE_SECS
            guard.AMBIENT_TRAILING_MAX_WAIT_SECS = 90.0
            guard.AMBIENT_MAX_AGE_SECS = 60.0
            bridge2, ws2, skipped2 = self._make_bridge(base_gap=70.0, backoff=False)
            try:
                await bridge2.handle_upstream_message(self._raw_text("开场第一句"))
                bridge2.busy_chats.clear()
                await bridge2.handle_upstream_message(self._raw_text("超保鲜期被丢弃"))
                self.assertEqual(len(ws2.sent), 1)
                self.assertEqual([s["plain_text"] for s in skipped2], ["超保鲜期被丢弃"])
                self.assertEqual(bridge2.trailing_tasks, {})
                self.assertEqual(bridge2.latest_ambient, {})
            finally:
                await self._cleanup(bridge2)

        asyncio.run(_run())

    def test_drain_next_uses_max_age_and_reschedules_trailing(self):
        async def _run():
            guard.AMBIENT_MAX_AGE_SECS = 60.0
            guard.AMBIENT_TRAILING_MAX_WAIT_SECS = 90.0

            # 1) Stale (> 60s) is dropped and recorded once
            bridge, ws, skipped = self._make_bridge(base_gap=0.0, backoff=False)
            try:
                ev = _group_event([_text("超龄旧消息")], gid=self.GID)
                info = guard.analyze_inbound_group_event(ev, set())
                bridge.latest_ambient[self.KEY] = (
                    json.dumps(ev, ensure_ascii=False),
                    False,
                    time.time() - 65.0,
                    info,
                )
                await bridge.drain_next(self.KEY)
                self.assertEqual(ws.sent, [])
                self.assertEqual([s["plain_text"] for s in skipped], ["超龄旧消息"])

                # 2) 40s old (> old 25s hardcode, <= 60s max_age) still dispatches
                ev2 = _group_event([_text("四十秒新鲜消息")], gid=self.GID)
                info2 = guard.analyze_inbound_group_event(ev2, set())
                bridge.latest_ambient[self.KEY] = (
                    json.dumps(ev2, ensure_ascii=False),
                    False,
                    time.time() - 40.0,
                    info2,
                )
                await bridge.drain_next(self.KEY)
                self.assertEqual(len(ws.sent), 1)
                self.assertEqual(len(skipped), 1)
            finally:
                await self._cleanup(bridge)

            # 3) Fresh message blocked by gap in drain_next is put back and scheduled
            bridge2, ws2, skipped2 = self._make_bridge(base_gap=0.06, backoff=False)
            try:
                bridge2.ambient_gate.last_dispatch[self.KEY] = time.time()
                ev3 = _group_event([_text("排完队继续等尾沿")], gid=self.GID)
                info3 = guard.analyze_inbound_group_event(ev3, set())
                bridge2.latest_ambient[self.KEY] = (
                    json.dumps(ev3, ensure_ascii=False),
                    False,
                    time.time(),
                    info3,
                )
                await bridge2.drain_next(self.KEY)
                self.assertEqual(ws2.sent, [])
                self.assertEqual(skipped2, [])
                self.assertIn(self.KEY, bridge2.latest_ambient)
                self.assertIn(self.KEY, bridge2.trailing_tasks)

                task = bridge2.trailing_tasks[self.KEY]
                await asyncio.wait_for(task, timeout=2.0)
                self.assertEqual(len(ws2.sent), 1)
                self.assertEqual(skipped2, [])
            finally:
                await self._cleanup(bridge2)

            # 4) age + wait > MAX_AGE in drain_next is dropped and recorded once
            bridge3, ws3, skipped3 = self._make_bridge(base_gap=10.0, backoff=False)
            try:
                bridge3.ambient_gate.last_dispatch[self.KEY] = time.time()
                ev4 = _group_event([_text("等完就超龄的消息")], gid=self.GID)
                info4 = guard.analyze_inbound_group_event(ev4, set())
                bridge3.latest_ambient[self.KEY] = (
                    json.dumps(ev4, ensure_ascii=False),
                    False,
                    time.time() - 55.0,
                    info4,
                )
                await bridge3.drain_next(self.KEY)
                self.assertEqual(ws3.sent, [])
                self.assertEqual([s["plain_text"] for s in skipped3], ["等完就超龄的消息"])
                self.assertEqual(bridge3.trailing_tasks, {})
            finally:
                await self._cleanup(bridge3)

        asyncio.run(_run())

    def test_hour_cap_and_disabled_trailing_drop_immediately(self):
        async def _run():
            # hour_cap drops directly even when trailing is enabled
            bridge, ws, skipped = self._make_bridge(base_gap=0.0, max_per_hour=1, backoff=False)
            try:
                await bridge.handle_upstream_message(self._raw_text("小时内第一句"))
                bridge.busy_chats.clear()
                await bridge.handle_upstream_message(self._raw_text("触及小时上限"))
                self.assertEqual(len(ws.sent), 1)
                self.assertEqual([s["plain_text"] for s in skipped], ["触及小时上限"])
                self.assertEqual(bridge.trailing_tasks, {})
                self.assertEqual(bridge.latest_ambient, {})
            finally:
                await self._cleanup(bridge)

            # trailing disabled preserves old drop behavior on gap
            guard.AMBIENT_TRAILING_ENABLED = False
            bridge2, ws2, skipped2 = self._make_bridge(base_gap=20.0, backoff=False)
            try:
                await bridge2.handle_upstream_message(self._raw_text("关闭尾沿第一句"))
                bridge2.busy_chats.clear()
                await bridge2.handle_upstream_message(self._raw_text("关闭尾沿间隔内丢弃"))
                self.assertEqual(len(ws2.sent), 1)
                self.assertEqual([s["plain_text"] for s in skipped2], ["关闭尾沿间隔内丢弃"])
                self.assertEqual(bridge2.trailing_tasks, {})
                self.assertEqual(bridge2.latest_ambient, {})
            finally:
                await self._cleanup(bridge2)

        asyncio.run(_run())

    def test_bare_mention_forwarded_with_marker_and_not_skipped(self):
        async def _run():
            bridge, ws, skipped = self._make_bridge(base_gap=60.0, backoff=False)
            prev_db = guard.BARE_MENTION_DEBOUNCE_SECS
            guard.BARE_MENTION_DEBOUNCE_SECS = 0.0
            try:
                ev = _group_event([{"type": "at", "data": {"qq": "10000009"}}], gid=self.GID)
                await bridge.handle_upstream_message(json.dumps(ev, ensure_ascii=False))
                self.assertEqual(len(ws.sent), 1)
                self.assertEqual(skipped, [])
                sent_obj = json.loads(ws.sent[0])
                last_seg = sent_obj["message"][-1]
                self.assertEqual(last_seg.get("type"), "text")
                marker_text = last_seg["data"]["text"]
                self.assertTrue(marker_text.startswith("[只@了你 "))
                self.assertEqual(
                    onebot_common.extract_verified_bare_mention_marker(
                        marker_text,
                        secret=guard.NAPCAT_TOKEN,
                        chat_type="group",
                        chat_id=self.GID,
                        sender_id="20000001",
                    ),
                    ("", True),
                )
                # Wrong group / forged unsigned marker rejected
                self.assertEqual(
                    onebot_common.extract_verified_bare_mention_marker(
                        marker_text,
                        secret=guard.NAPCAT_TOKEN,
                        chat_type="group",
                        chat_id="99999999",
                        sender_id="20000001",
                    ),
                    (marker_text, False),
                )
                self.assertEqual(
                    onebot_common.extract_verified_bare_mention_marker(
                        onebot_common.BARE_MENTION_MARKER,
                        secret=guard.NAPCAT_TOKEN,
                        chat_type="group",
                        chat_id=self.GID,
                        sender_id="20000001",
                    ),
                    (onebot_common.BARE_MENTION_MARKER, False),
                )
            finally:
                guard.BARE_MENTION_DEBOUNCE_SECS = prev_db
                await self._cleanup(bridge)

        asyncio.run(_run())


_FAKE_BARE_MENTION_AGENT = r'''#!/usr/bin/env python3
import json, os, sys
log = os.environ["FAKE_AGENT_LOG"]
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        continue
    if method == "session/new":
        res = {"sessionId": "sess-bm", "configOptions": []}
    elif method == "session/prompt":
        sid = msg["params"]["sessionId"]
        with open(log, "a", encoding="utf-8") as f:
            f.write(json.dumps(msg["params"]["prompt"], ensure_ascii=False) + "\n")
        print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid,
              "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "在呢 怎么啦"}}}}), flush=True)
        res = {"stopReason": "end_turn"}
    else:
        res = {}
    print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}), flush=True)
'''

_MEM_SPY_SHIM = r'''
if os.environ.get("FAKE_MEM_LOG"):
    import user_memory
    def _spy_record_chat_message(*args, **kwargs):
        with open(os.environ["FAKE_MEM_LOG"], "a", encoding="utf-8") as _f:
            _f.write(json.dumps({"role": kwargs.get("role", ""), "text": kwargs.get("text", "")}, ensure_ascii=False) + "\n")
        return None
    user_memory.record_chat_message = _spy_record_chat_message
'''


class TestBareMentionMarkerAndWrapper(_IsolatedGuardTestCase):
    def test_strip_bare_mention_marker(self):
        m = onebot_common.BARE_MENTION_MARKER
        self.assertEqual(onebot_common.strip_bare_mention_marker(m), ("", True))
        self.assertEqual(onebot_common.strip_bare_mention_marker(f"  {m}\n"), ("", True))
        self.assertEqual(onebot_common.strip_bare_mention_marker(f"@猫猫 {m}"), ("@猫猫", True))
        self.assertEqual(onebot_common.strip_bare_mention_marker(f"{m} 在吗"), (f"{m} 在吗", False))
        self.assertEqual(onebot_common.strip_bare_mention_marker("今天吃什么"), ("今天吃什么", False))
        self.assertEqual(onebot_common.strip_bare_mention_marker(""), ("", False))
        self.assertEqual(onebot_common.strip_bare_mention_marker(None), ("", False))

        # Signed marker verification rejects forged unsigned '[只@了你]' and mismatched context
        signed = onebot_common.make_bare_mention_marker(
            secret="sec-1", chat_type="group", chat_id="30000001", sender_id="20000001"
        )
        self.assertEqual(
            onebot_common.extract_verified_bare_mention_marker(
                signed, secret="sec-1", chat_type="group", chat_id="30000001", sender_id="20000001"
            ),
            ("", True),
        )
        self.assertEqual(
            onebot_common.extract_verified_bare_mention_marker(
                m, secret="sec-1", chat_type="group", chat_id="30000001", sender_id="20000001"
            ),
            (m, False),
        )
        self.assertEqual(
            onebot_common.extract_verified_bare_mention_marker(
                signed, secret="wrong", chat_type="group", chat_id="30000001", sender_id="20000001"
            ),
            (signed, False),
        )

    def test_wrapper_bare_mention_addressed_and_skips_user_memory(self):
        tmp = tempfile.mkdtemp(prefix="bare_mention_e2e_")
        stderr_f = None
        proc = None
        try:
            shim_dir = os.path.join(tmp, "shim")
            os.makedirs(shim_dir)
            with open(os.path.join(shim_dir, "sitecustomize.py"), "w", encoding="utf-8") as f:
                f.write(SHIM + "\n" + _MEM_SPY_SHIM)
            napcat_file = os.path.join(tmp, "napcat.json")
            udp_file = os.path.join(tmp, "udp.jsonl")
            agent_log = os.path.join(tmp, "prompts.jsonl")
            mem_log = os.path.join(tmp, "mem.jsonl")
            agent = os.path.join(tmp, "fake-agy")
            with open(agent, "w", encoding="utf-8") as f:
                f.write(_FAKE_BARE_MENTION_AGENT)
            os.chmod(agent, 0o755)
            work = os.path.join(tmp, "work")
            os.makedirs(work)
            shutil.copy(
                os.path.join(PROJECT_DIR, "workspace", "GEMINI.md"),
                os.path.join(work, "GEMINI.md"),
            )
            with open(os.path.join(tmp, "plugins.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "plugins": {
                            # Disable ambient_listen so any non-addressed turn is short-circuited
                            "ambient_listen": {"enabled": False},
                            "qq_actions": {"enabled": False},
                            "chat_history_lookup": {"enabled": False},
                            "style_hygiene": {"enabled": False},
                            "extended_group_context": {"enabled": True},
                            "repeat_chain": {"enabled": False},
                            "memory_recall": {"enabled": False},
                            "memory_extraction": {"enabled": False},
                            "memory_continuity": {"enabled": False},
                            "soft_call_wakeup": {"enabled": False},
                            "multimodal_vision": {"enabled": False},
                            "web_search": {"enabled": False},
                        }
                    },
                    f,
                )
            open(os.path.join(tmp, "empty.env"), "w").close()
            env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
            env.update(
                build_subprocess_isolated_env(
                    tmp,
                    extra={
                        "BOT_ENV_FILE": os.path.join(tmp, "empty.env"),
                        "AGY_BIN": agent,
                        "FAKE_AGENT_LOG": agent_log,
                        "FAKE_MEM_LOG": mem_log,
                        "AGY_WORK_DIR": work,
                        "CHAT_SANDBOX_DIR": os.path.join(tmp, "sandbox"),
                        "CC_SESSION_KEY": f"qq:g:{GID}",
                        "BOT_QQ_ID": str(BOT),
                        "ADMIN_QQ_IDS": "10000001",
                        "PYTHONPATH": shim_dir,
                        "FAKE_PROJECT_DIR": PROJECT_DIR,
                        "FAKE_NAPCAT_FILE": napcat_file,
                        "FAKE_UDP_FILE": udp_file,
                        "NAPCAT_HTTP_URL": "http://127.0.0.1:9",
                        "NAPCAT_TOKEN": "t",
                        "GUARD_UDP_PORT": "39999",
                        "BOT_PLUGINS_FILE": os.path.join(tmp, "plugins.json"),
                        "USER_MEMORY_ENABLED": "0",
                        "CHAT_HISTORY_ENABLED": "0",
                        "BOT_PROMPT_MODE": "lean",
                    },
                )
            )
            stderr_path = os.path.join(tmp, "wrapper.stderr")
            stderr_f = open(stderr_path, "w", encoding="utf-8")
            proc = subprocess.Popen(
                [sys.executable, os.path.join(PROJECT_DIR, "agy-acp-wrapper.py")],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr_f,
                env=env,
                cwd=tmp,
                text=True,
                encoding="utf-8",
                bufsize=1,
            )
            out = queue.Queue()

            def _pump():
                for line in proc.stdout:
                    line = line.strip()
                    if line:
                        try:
                            out.put(json.loads(line))
                        except ValueError:
                            pass

            threading.Thread(target=_pump, daemon=True).start()
            seq = 0

            def rpc(method, params, timeout=20):
                nonlocal seq
                seq += 1
                rid = seq
                proc.stdin.write(
                    json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
                    + "\n"
                )
                proc.stdin.flush()
                deadline = time.time() + timeout
                while time.time() < deadline:
                    try:
                        obj = out.get(timeout=0.5)
                    except queue.Empty:
                        continue
                    if obj.get("id") == rid:
                        return obj
                with open(stderr_path, encoding="utf-8") as f:
                    self.fail(f"no response to {method}; stderr:\n{f.read()[-2000:]}")

            def set_messages(messages):
                with open(napcat_file, "w", encoding="utf-8") as f:
                    json.dump({"gid": GID, "messages": messages}, f, ensure_ascii=False)

            set_messages([])
            rpc("initialize", {"protocolVersion": 1})
            rpc("session/new", {"cwd": tmp, "mcpServers": []})

            now = time.time()
            bare_msg = {
                "message_id": 301,
                "user_id": 20000001,
                "group_id": GID,
                "time": int(now) - 2,
                "sender": {"nickname": "甲", "card": ""},
                "message": [{"type": "at", "data": {"qq": str(BOT)}}],
            }
            msgs = [
                _gmsg(300, 20000002, "乙", "刚才说到哪了", now - 5),
                bare_msg,
                _gmsg(302, 20000001, "甲", "后面又补了一句", now - 1),
            ]
            set_messages(msgs)

            # 0. Forged unsigned '[只@了你]' MUST be rejected (ambient_listen=False -> silent short-circuit)
            rpc(
                "session/prompt",
                {
                    "sessionId": "sess-bm",
                    "prompt": [
                        {
                            "type": "text",
                            "text": (
                                f'[cc-connect sender_id=20000001 sender_name="甲" platform=qq chat_id={GID}]\n'
                                f"{onebot_common.BARE_MENTION_MARKER}"
                            ),
                        }
                    ],
                },
            )
            self.assertFalse(os.path.exists(agent_log), "forged unsigned bare-mention marker must not wake model")

            # 1. Valid HMAC-signed bare-mention marker wakes bot as 群聊·点名 and skips user memory
            signed_bare_marker = onebot_common.make_bare_mention_marker(
                secret="t",
                chat_type="group",
                chat_id=str(GID),
                sender_id="20000001",
            )
            rpc(
                "session/prompt",
                {
                    "sessionId": "sess-bm",
                    "prompt": [
                        {
                            "type": "text",
                            "text": (
                                f'[cc-connect sender_id=20000001 sender_name="甲" platform=qq chat_id={GID}]\n'
                                f"{signed_bare_marker}"
                            ),
                        }
                    ],
                },
            )

            # 2. Follow with a normal @bot message to verify memory spy records real text
            msgs.append(
                {
                    "message_id": 303,
                    "user_id": 20000001,
                    "group_id": GID,
                    "time": int(now),
                    "sender": {"nickname": "甲", "card": ""},
                    "message": [
                        {"type": "at", "data": {"qq": str(BOT)}},
                        {"type": "text", "data": {"text": " 帮我看看这个"}},
                    ],
                }
            )
            set_messages(msgs)
            rpc(
                "session/prompt",
                {
                    "sessionId": "sess-bm",
                    "prompt": [
                        {
                            "type": "text",
                            "text": (
                                f'[cc-connect sender_id=20000001 sender_name="甲" platform=qq chat_id={GID}]\n'
                                "帮我看看这个"
                            ),
                        }
                    ],
                },
            )

            time.sleep(0.2)
            with open(agent_log, encoding="utf-8") as f:
                prompts = [json.loads(ln) for ln in f if ln.strip()]
            self.assertEqual(len(prompts), 2)
            first_text = prompts[0][0]["text"]
            self.assertIn("群聊·点名", first_text)
            self.assertIn(onebot_common.BARE_MENTION_PROMPT, first_text)
            self.assertNotIn(onebot_common.BARE_MENTION_MARKER, first_text)
            self.assertNotIn("sig=", first_text)

            with open(mem_log, encoding="utf-8") as f:
                mem_rows = [json.loads(ln) for ln in f if ln.strip()]
            user_mem_texts = [r["text"] for r in mem_rows if r.get("role") == "user"]
            # Turn 0 (forged unsigned '[只@了你]') was treated as plain unaddressed text (recorded but didn't wake model);
            # Turn 1 (verified HMAC-signed bare-mention marker) woke model AND skipped user_memory recording;
            # Turn 2 ('帮我看看这个') woke model and recorded real text.
            self.assertEqual(user_mem_texts, [onebot_common.BARE_MENTION_MARKER, "帮我看看这个"])
            self.assertFalse(any("sig=" in t or onebot_common.BARE_MENTION_PROMPT in t for t in user_mem_texts))

            with open(udp_file, encoding="utf-8") as f:
                udp_events = [json.loads(ln) for ln in f if ln.strip()]
            self.assertEqual(len(udp_events), 3)
            # Event 0: forged unsigned marker silently rejected
            self.assertTrue(udp_events[0]["silent"])
            self.assertFalse(udp_events[0]["woke_model"])
            # Event 1: verified signed bare-mention marker woke model as addressed
            self.assertFalse(udp_events[1]["silent"])
            self.assertTrue(udp_events[1]["woke_model"])
            self.assertFalse(udp_events[1]["ambient"])
        finally:
            if proc is not None:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
                try:
                    proc.stdout.close()
                except Exception:
                    pass
            if stderr_f is not None:
                stderr_f.close()
            shutil.rmtree(tmp, ignore_errors=True)


class TestMissedMsgsConfigAndWizardSync(_IsolatedGuardTestCase):
    NEW_KEYS = (
        "GUARD_AMBIENT_TRAILING",
        "GUARD_AMBIENT_TRAILING_MAX_WAIT_SECS",
        "GUARD_AMBIENT_MAX_AGE_SECS",
    )

    def test_schema_and_stores_validation_for_new_keys(self):
        for k in self.NEW_KEYS:
            self.assertIn(k, config_schema._SCHEMA_BY_KEY)
            self.assertEqual(config_schema._SCHEMA_BY_KEY[k]["restart"], "ws-guard")

        self.assertEqual(config_schema._SCHEMA_BY_KEY["GUARD_AMBIENT_TRAILING"]["type"], "boolean")
        self.assertEqual(config_schema._SCHEMA_BY_KEY["GUARD_AMBIENT_TRAILING"]["default"], "1")
        self.assertEqual(
            config_schema._SCHEMA_BY_KEY["GUARD_AMBIENT_TRAILING_MAX_WAIT_SECS"]["default"], "90"
        )
        self.assertEqual(
            config_schema._SCHEMA_BY_KEY["GUARD_AMBIENT_MAX_AGE_SECS"]["default"], "60"
        )

        norm, changed = webui_stores._validate_env_updates(
            {
                "GUARD_AMBIENT_TRAILING": False,
                "GUARD_AMBIENT_TRAILING_MAX_WAIT_SECS": "45",
                "GUARD_AMBIENT_MAX_AGE_SECS": "50",
            },
            current_env={},
        )
        self.assertEqual(norm["GUARD_AMBIENT_TRAILING"], "0")
        self.assertEqual(norm["GUARD_AMBIENT_TRAILING_MAX_WAIT_SECS"], "45")
        self.assertEqual(norm["GUARD_AMBIENT_MAX_AGE_SECS"], "50")
        self.assertEqual(webui_stores._compute_restart_scope(changed), "ws-guard")

    def test_setup_wizard_and_env_examples_include_new_keys(self):
        for k in self.NEW_KEYS:
            self.assertIn(k, setup_wizard._STANDARD_ENV_KEYS)

        rendered = setup_wizard.render_bot_env(
            project_dir=PROJECT_DIR,
            bot_qq="1234567890",
            admin_qqs=["1000000001"],
            napcat_token="token_test_12345678",
            call_names=["哈基米"],
            agy_bin="/usr/local/bin/agy",
        )
        for k in self.NEW_KEYS:
            self.assertIn(f"{k}=", rendered)

        for rel in ("bot.env.example", os.path.join("installer", "templates", "bot.env.example")):
            with open(os.path.join(PROJECT_DIR, rel), "r", encoding="utf-8") as f:
                text = f.read()
            for k in self.NEW_KEYS:
                self.assertIn(f"{k}=", text, f"{k} missing in {rel}")

    def test_hot_reload_updates_trailing_and_active_conv_gate_in_place(self):
        saved = {
            "ENV_FILE": bot_env.ENV_FILE,
            "_LIVE_ENV_LAST_CHECK": guard._LIVE_ENV_LAST_CHECK,
            "_LIVE_ENV_MTIME": guard._LIVE_ENV_MTIME,
            "AMBIENT_LISTEN_ENABLED": guard.AMBIENT_LISTEN_ENABLED,
            "AMBIENT_DISPATCH_MIN_GAP_SECS": guard.AMBIENT_DISPATCH_MIN_GAP_SECS,
            "AMBIENT_BACKOFF_ENABLED": guard.AMBIENT_BACKOFF_ENABLED,
            "AMBIENT_MAX_GAP_SECS": guard.AMBIENT_MAX_GAP_SECS,
            "AMBIENT_MAX_PER_HOUR": guard.AMBIENT_MAX_PER_HOUR,
            "AMBIENT_TRAILING_ENABLED": guard.AMBIENT_TRAILING_ENABLED,
            "AMBIENT_TRAILING_MAX_WAIT_SECS": guard.AMBIENT_TRAILING_MAX_WAIT_SECS,
            "AMBIENT_MAX_AGE_SECS": guard.AMBIENT_MAX_AGE_SECS,
            "ACTIVE_CONV_WINDOW_SECS": guard.ACTIVE_CONV_WINDOW_SECS,
            "ACTIVE_CONV_MIN_GAP_SECS": guard.ACTIVE_CONV_MIN_GAP_SECS,
            "ACTIVE_CONV_MAX_PER_WINDOW": guard.ACTIVE_CONV_MAX_PER_WINDOW,
            "ACTIVE_CONV_UNLIMITED": guard.ACTIVE_CONV_UNLIMITED,
            "GROUP_WHITELIST_ENABLED": guard.GROUP_WHITELIST_ENABLED,
            "GROUP_WHITELIST_IDS": set(guard.GROUP_WHITELIST_IDS),
            "SILENT_IDLE_RESET": guard.SILENT_IDLE_RESET,
            "POKE_LISTEN_ENABLED": guard.POKE_LISTEN_ENABLED,
            "POKE_COOLDOWN_SECS": guard.POKE_COOLDOWN_SECS,
            "JOIN_LISTEN_ENABLED": guard.JOIN_LISTEN_ENABLED,
            "JOIN_BATCH_SECS": guard.JOIN_BATCH_SECS,
            "JOIN_COOLDOWN_SECS": guard.JOIN_COOLDOWN_SECS,
            "VISION_QUOTED_IMAGES": guard.VISION_QUOTED_IMAGES,
            "FORWARD_MSG_READ_ENABLED": guard.FORWARD_MSG_READ_ENABLED,
            "FORWARD_MSG_READ_IMAGES": guard.FORWARD_MSG_READ_IMAGES,
        }
        tmp = tempfile.mkdtemp(prefix="guard_hot_reload_")
        try:
            env_path = os.path.join(tmp, "bot.env")
            with open(env_path, "w", encoding="utf-8") as f:
                f.write(
                    "GUARD_AMBIENT_TRAILING=1\n"
                    "GUARD_AMBIENT_TRAILING_MAX_WAIT_SECS=90\n"
                    "GUARD_AMBIENT_MAX_AGE_SECS=60\n"
                    "ACTIVE_CONV_WINDOW_SECS=60\n"
                    "ACTIVE_CONV_MIN_GAP_SECS=10\n"
                    "ACTIVE_CONV_MAX_PER_WINDOW=1\n"
                )
            bot_env.ENV_FILE = env_path
            guard._LIVE_ENV_MTIME = None
            guard._LIVE_ENV_LAST_CHECK = -10.0
            guard.AMBIENT_TRAILING_ENABLED = True
            guard.AMBIENT_TRAILING_MAX_WAIT_SECS = 90.0
            guard.AMBIENT_MAX_AGE_SECS = 60.0
            guard.ACTIVE_CONV_WINDOW_SECS = 60.0
            guard.ACTIVE_CONV_MIN_GAP_SECS = 10.0
            guard.ACTIVE_CONV_MAX_PER_WINDOW = 1
            guard.ACTIVE_CONV_UNLIMITED = False

            gate = _gate(
                base_gap=30,
                active_conv_secs=60,
                active_conv_min_gap=10,
                active_conv_unlimited=False,
            )
            gate.last_dispatch["g:1"] = 1000.0
            gate.silent_streak["g:1"] = 2

            # First load records initial mtime
            guard._maybe_reload_live_guard_flags(gate)

            # Update env file with a newer mtime
            with open(env_path, "w", encoding="utf-8") as f:
                f.write(
                    "GUARD_AMBIENT_TRAILING=0\n"
                    "GUARD_AMBIENT_TRAILING_MAX_WAIT_SECS=45\n"
                    "GUARD_AMBIENT_MAX_AGE_SECS=35\n"
                    "ACTIVE_CONV_WINDOW_SECS=90\n"
                    "ACTIVE_CONV_MIN_GAP_SECS=4\n"
                    "ACTIVE_CONV_MAX_PER_WINDOW=0\n"
                )
            st = os.stat(env_path)
            os.utime(env_path, (st.st_atime, st.st_mtime + 5.0))
            guard._LIVE_ENV_LAST_CHECK = -10.0

            guard._maybe_reload_live_guard_flags(gate)

            self.assertFalse(guard.AMBIENT_TRAILING_ENABLED)
            self.assertEqual(guard.AMBIENT_TRAILING_MAX_WAIT_SECS, 45.0)
            self.assertEqual(guard.AMBIENT_MAX_AGE_SECS, 35.0)
            self.assertEqual(gate.active_conv_secs, 90.0)
            self.assertEqual(gate.active_conv_min_gap, 4.0)
            self.assertTrue(gate.active_conv_unlimited)
            # Existing gate state must remain intact
            self.assertEqual(gate.last_dispatch["g:1"], 1000.0)
            self.assertEqual(gate.silent_streak["g:1"], 2)
        finally:
            bot_env.ENV_FILE = saved["ENV_FILE"]
            guard._LIVE_ENV_LAST_CHECK = saved["_LIVE_ENV_LAST_CHECK"]
            guard._LIVE_ENV_MTIME = saved["_LIVE_ENV_MTIME"]
            guard.AMBIENT_LISTEN_ENABLED = saved["AMBIENT_LISTEN_ENABLED"]
            guard.AMBIENT_DISPATCH_MIN_GAP_SECS = saved["AMBIENT_DISPATCH_MIN_GAP_SECS"]
            guard.AMBIENT_BACKOFF_ENABLED = saved["AMBIENT_BACKOFF_ENABLED"]
            guard.AMBIENT_MAX_GAP_SECS = saved["AMBIENT_MAX_GAP_SECS"]
            guard.AMBIENT_MAX_PER_HOUR = saved["AMBIENT_MAX_PER_HOUR"]
            guard.AMBIENT_TRAILING_ENABLED = saved["AMBIENT_TRAILING_ENABLED"]
            guard.AMBIENT_TRAILING_MAX_WAIT_SECS = saved["AMBIENT_TRAILING_MAX_WAIT_SECS"]
            guard.AMBIENT_MAX_AGE_SECS = saved["AMBIENT_MAX_AGE_SECS"]
            guard.ACTIVE_CONV_WINDOW_SECS = saved["ACTIVE_CONV_WINDOW_SECS"]
            guard.ACTIVE_CONV_MIN_GAP_SECS = saved["ACTIVE_CONV_MIN_GAP_SECS"]
            guard.ACTIVE_CONV_MAX_PER_WINDOW = saved["ACTIVE_CONV_MAX_PER_WINDOW"]
            guard.ACTIVE_CONV_UNLIMITED = saved["ACTIVE_CONV_UNLIMITED"]
            guard.GROUP_WHITELIST_ENABLED = saved["GROUP_WHITELIST_ENABLED"]
            guard.GROUP_WHITELIST_IDS = saved["GROUP_WHITELIST_IDS"]
            guard.SILENT_IDLE_RESET = saved["SILENT_IDLE_RESET"]
            guard.POKE_LISTEN_ENABLED = saved["POKE_LISTEN_ENABLED"]
            guard.POKE_COOLDOWN_SECS = saved["POKE_COOLDOWN_SECS"]
            guard.JOIN_LISTEN_ENABLED = saved["JOIN_LISTEN_ENABLED"]
            guard.JOIN_BATCH_SECS = saved["JOIN_BATCH_SECS"]
            guard.JOIN_COOLDOWN_SECS = saved["JOIN_COOLDOWN_SECS"]
            guard.VISION_QUOTED_IMAGES = saved["VISION_QUOTED_IMAGES"]
            guard.FORWARD_MSG_READ_ENABLED = saved["FORWARD_MSG_READ_ENABLED"]
            guard.FORWARD_MSG_READ_IMAGES = saved["FORWARD_MSG_READ_IMAGES"]
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
