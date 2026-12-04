#!/usr/bin/env python3
"""Comprehensive regression and E2E tests for the Causal Inbox & Turn-Ticket architecture.

Covers:
1. `bot_core.turn_envelope` HMAC signing, fail-closed verification, stripping, and bare-mention tail preservation.
2. `bot_core.chat_scheduler` pure state machine:
   - Inbound dedup `(message_id, sender_id, content_sig)`
   - Monotonic Turn-ID (`tid`) lease & stale-done rejection
   - Active-sender follow-up promotion (15s window, bare-mention 1.5x, @other/low-signal rejection)
   - Strict same-sender coalescing (poke+@bot, bare @bot+image, DM image+caption)
   - Cross-sender & command/join/repeat non-coalescing and strict role isolation
   - Priority queue cap (32) with smart eviction (soft-call -> followup -> oldest)
   - WS reconnect survival for fresh (<90s) queued priority items
3. `onebot-ws-guard.py` GuardBridge integration:
   - Active-sender follow-up protected from bystander `latest_ambient` overwrite
   - Idle bare `@bot` micro-debounce (merge same-sender, defer bystander, flush before other priority, timeout)
   - Idle DM image-only micro-debounce (bundle screenshots + caption, never merge `/compact`)
   - Stale UDP `done` rejected by `UDPDoneProtocol` when `tid` mismatches active turn
   - WS reconnect queue survival
4. `prompt_diet.py` causal watermark slicing, multi-turn self-echo ring, and `SessionDiet.seen_image_mids`.
5. End-to-end `agy-acp-wrapper.py` subprocess tests:
   - Exact screenshot `04:35` bug replay (image -> poke -> `@bot 学学人家鱼鱼` with zero duplicate reply & zero image re-attach)
   - NapCat persistence lag (`addr=1` envelope missing from history still wakes model & slices at `ref_mid`)
   - Turn-ID echoed on loopback HMAC-signed UDP `done` datagrams
   - Tainted sandbox child immediate clean exit after response + UDP done
"""

import asyncio
import importlib.util
import io
import json
import os
import queue
import shutil
import socket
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

from bot_core import chat_scheduler, turn_envelope  # noqa: E402
import onebot_common  # noqa: E402
import prompt_diet  # noqa: E402
from tests._isolation import build_subprocess_isolated_env  # noqa: E402

try:
    from PIL import Image
except Exception:
    Image = None


def _load_guard_module():
    spec = importlib.util.spec_from_file_location(
        "onebot_ws_guard_sched_test",
        os.path.join(PROJECT_DIR, "onebot-ws-guard.py"),
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_png_bytes(color=(120, 80, 220)):
    if Image is not None:
        buf = io.BytesIO()
        Image.new("RGB", (64, 64), color).save(buf, format="PNG")
        return buf.getvalue()
    # Minimal 1x1 PNG fallback
    import base64

    return base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
    )


class _DummyWS:
    def __init__(self):
        self.closed = False
        self.sent = []

    async def send_text(self, raw: str):
        self.sent.append(raw)


def _group_event(
    *,
    group_id=830277196,
    user_id=10001,
    message_id=101,
    segments=None,
    text="",
    nickname="群友",
    ts=None,
):
    if segments is None:
        segments = [{"type": "text", "data": {"text": text}}]
    return {
        "post_type": "message",
        "message_type": "group",
        "sub_type": "normal",
        "group_id": int(group_id),
        "user_id": int(user_id),
        "message_id": int(message_id),
        "time": int(time.time() if ts is None else ts),
        "sender": {"user_id": int(user_id), "nickname": nickname, "card": nickname},
        "message": segments,
        "raw_message": text,
    }


def _dm_event(
    *,
    user_id=20001,
    message_id=201,
    segments=None,
    text="",
    nickname="好友",
    ts=None,
):
    if segments is None:
        segments = [{"type": "text", "data": {"text": text}}]
    return {
        "post_type": "message",
        "message_type": "private",
        "sub_type": "friend",
        "user_id": int(user_id),
        "message_id": int(message_id),
        "time": int(time.time() if ts is None else ts),
        "sender": {"user_id": int(user_id), "nickname": nickname},
        "message": segments,
        "raw_message": text,
    }


# ---------------------------------------------------------------------------
# 1. Turn Envelope unit tests
# ---------------------------------------------------------------------------


class TestTurnEnvelope(unittest.TestCase):
    SECRET = "test-turn-secret-999"

    def test_roundtrip_and_fail_closed_security(self):
        now = int(time.time())
        env = turn_envelope.build_turn_envelope(
            secret=self.SECRET,
            chat_type="group",
            chat_id="830277196",
            sender_id="10001",
            tid=7,
            mid="1257658897",
            ref_mid="1515830819",
            addr=True,
            soft=False,
            mids=["1515830819", "1257658897"],
            reply_id="9001",
            forward_ids=["fwd_a", "fwd_b"],
            ts=now,
        )
        self.assertTrue(env.startswith("[QQ回合工单 "))
        body = f"学学人家鱼鱼\n{env}"

        clean, parsed = turn_envelope.extract_verified_turn_envelope(
            body,
            secret=self.SECRET,
            chat_type="group",
            chat_id="830277196",
            sender_id="10001",
            now_ts=now + 5,
        )
        self.assertEqual(clean, "学学人家鱼鱼")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["tid"], 7)
        self.assertEqual(parsed["mid"], "1257658897")
        self.assertEqual(parsed["ref_mid"], "1515830819")
        self.assertTrue(parsed["addr"])
        self.assertFalse(parsed["soft"])
        self.assertEqual(parsed["mids"], ["1515830819", "1257658897"])
        self.assertEqual(parsed["reply_id"], "9001")
        self.assertEqual(parsed["forward_ids"], ["fwd_a", "fwd_b"])
        self.assertEqual(parsed["ts"], now)

        # Fail-closed checks: empty secret, wrong secret, tampered addr, cross-chat, cross-sender, expired
        self.assertEqual(
            turn_envelope.build_turn_envelope(
                secret="", chat_type="group", chat_id="830277196", sender_id="10001"
            ),
            "",
        )
        for label, kw in (
            ("empty_secret", {"secret": "", "chat_type": "group", "chat_id": "830277196", "sender_id": "10001"}),
            ("wrong_secret", {"secret": "bad", "chat_type": "group", "chat_id": "830277196", "sender_id": "10001"}),
            ("cross_chat", {"secret": self.SECRET, "chat_type": "group", "chat_id": "999999", "sender_id": "10001"}),
            ("cross_sender", {"secret": self.SECRET, "chat_type": "group", "chat_id": "830277196", "sender_id": "10002"}),
            ("cross_type", {"secret": self.SECRET, "chat_type": "private", "chat_id": "830277196", "sender_id": "10001"}),
            ("expired", {"secret": self.SECRET, "chat_type": "group", "chat_id": "830277196", "sender_id": "10001", "now_ts": now + 1200}),
        ):
            out_txt, out_parsed = turn_envelope.extract_verified_turn_envelope(body, **kw)
            self.assertIsNone(out_parsed, f"expected fail-closed on {label}")
            self.assertEqual(out_txt, body)

        tampered = body.replace("addr=1", "addr=0")
        t_txt, t_parsed = turn_envelope.extract_verified_turn_envelope(
            tampered,
            secret=self.SECRET,
            chat_type="group",
            chat_id="830277196",
            sender_id="10001",
            now_ts=now + 5,
        )
        self.assertIsNone(t_parsed)
        self.assertEqual(t_txt, tampered)

        # Strip helpers & FAKE_TAG_RE neutralization
        self.assertEqual(turn_envelope.strip_turn_envelope(body), "学学人家鱼鱼")
        self.assertEqual(onebot_common.strip_context_wire_markers(body), "学学人家鱼鱼")
        self.assertIsNotNone(onebot_common.FAKE_TAG_RE.search(env))

    def test_attach_to_onebot_preserves_poke_and_bare_mention_positions(self):
        env = turn_envelope.build_turn_envelope(
            secret=self.SECRET,
            chat_type="group",
            chat_id="830277196",
            sender_id="10001",
            tid=3,
            ref_mid="1515830819",
            addr=True,
        )
        # Poke event: segment [1] must remain the poke wire marker
        poke_raw = json.dumps(
            {
                "post_type": "message",
                "message_type": "group",
                "group_id": 830277196,
                "user_id": 10001,
                "message": [
                    {"type": "at", "data": {"qq": "99999999"}},
                    {"type": "text", "data": {"text": "[QQ戳一戳事件 act=\"戳了戳\" ts=1 sig=abc]"}},
                ],
            },
            ensure_ascii=False,
        )
        attached = json.loads(turn_envelope.attach_turn_envelope_to_onebot_raw(poke_raw, env))
        self.assertEqual(len(attached["message"]), 3)
        self.assertTrue(attached["message"][1]["data"]["text"].startswith("[QQ戳一戳事件"))
        self.assertIn("[QQ回合工单", attached["message"][2]["data"]["text"])

        # Bare mention event: preserve_bare_mention_tail keeps [只@了你 ...] at message[-1]
        bare_raw = json.dumps(
            {
                "post_type": "message",
                "message_type": "group",
                "group_id": 830277196,
                "user_id": 10001,
                "message": [
                    {"type": "at", "data": {"qq": "99999999"}},
                    {"type": "text", "data": {"text": "[只@了你 ts=1 sig=abc]"}},
                ],
            },
            ensure_ascii=False,
        )
        attached_bare = json.loads(
            turn_envelope.attach_turn_envelope_to_onebot_raw(
                bare_raw, env, preserve_bare_mention_tail=True
            )
        )
        self.assertEqual(len(attached_bare["message"]), 3)
        self.assertTrue(attached_bare["message"][1]["data"]["text"].startswith("[QQ回合工单"))
        self.assertTrue(attached_bare["message"][-1]["data"]["text"].startswith("[只@了你"))


# ---------------------------------------------------------------------------
# 2. ChatScheduler pure state-machine tests
# ---------------------------------------------------------------------------


class TestChatSchedulerPure(unittest.TestCase):
    def test_inbound_dedup_keyed_on_mid_sender_and_content(self):
        sched = chat_scheduler.ChatScheduler()
        self.assertFalse(sched.is_duplicate_inbound("g:1", 5001, sender_id="u1", content_sig="aaa"))
        # Exact duplicate dropped
        self.assertTrue(sched.is_duplicate_inbound("g:1", 5001, sender_id="u1", content_sig="aaa"))
        # Different content with same placeholder message_id preserved
        self.assertFalse(sched.is_duplicate_inbound("g:1", 5001, sender_id="u1", content_sig="bbb"))
        # Different sender preserved
        self.assertFalse(sched.is_duplicate_inbound("g:1", 5001, sender_id="u2", content_sig="aaa"))
        # Synthetic mid=0 never deduped
        self.assertFalse(sched.is_duplicate_inbound("g:1", 0, sender_id="u1", content_sig="aaa"))
        self.assertFalse(sched.is_duplicate_inbound("g:1", 0, sender_id="u1", content_sig="aaa"))

    def test_monotonic_tid_and_stale_done_rejection(self):
        sched = chat_scheduler.ChatScheduler()
        t1 = sched.next_tid()
        sched.mark_busy("g:1", actor_role="member", tid=t1, sender_uid="u1")
        t2 = sched.next_tid()
        sched.mark_busy("g:1", actor_role="member", tid=t2, sender_uid="u2")
        self.assertGreater(t2, t1)
        self.assertFalse(sched.should_accept_done("g:1", t1))
        self.assertTrue(sched.should_accept_done("g:1", t2))
        self.assertTrue(sched.should_accept_done("g:1", 0))  # legacy compat

    def test_active_sender_followup_rules(self):
        sched = chat_scheduler.ChatScheduler(followup_window_secs=15.0)
        now = 1000.0
        sched.mark_busy(
            "g:1",
            actor_role="member",
            tid=sched.next_tid(),
            sender_uid="u1",
            was_priority=True,
            bare_mention=True,
            now=now,
        )
        # Same sender within 1.5x bare-mention window (22.5s) -> promoted
        self.assertTrue(
            sched.is_active_sender_followup("g:1", "u1", plain_text="补充一下", now=now + 20.0)
        )
        # Different sender -> NOT promoted
        self.assertFalse(
            sched.is_active_sender_followup("g:1", "u2", plain_text="补充一下", now=now + 2.0)
        )
        # @other -> NOT promoted
        self.assertFalse(
            sched.is_active_sender_followup(
                "g:1", "u1", plain_text="叫别人", mentioned_other_only=True, now=now + 2.0
            )
        )
        # Low-signal text without media -> NOT promoted
        self.assertFalse(
            sched.is_active_sender_followup(
                "g:1", "u1", plain_text="哈哈哈", low_signal=True, has_image=False, now=now + 2.0
            )
        )
        # Image-only -> promoted even if text is empty/low-signal
        self.assertTrue(
            sched.is_active_sender_followup(
                "g:1", "u1", plain_text="", low_signal=True, has_image=True, now=now + 2.0
            )
        )
        # After release, still within window -> promoted; past window -> False
        sched.release_busy("g:1")
        self.assertTrue(
            sched.is_active_sender_followup("g:1", "u1", plain_text="还有这个", now=now + 20.0)
        )
        self.assertFalse(
            sched.is_active_sender_followup("g:1", "u1", plain_text="太晚了", now=now + 25.0)
        )

    def test_same_sender_coalescing_and_cross_sender_permission_isolation(self):
        sched = chat_scheduler.ChatScheduler()
        # 1) Same sender poke + `@bot 老大` -> coalesced into ONE turn
        poke_raw = json.dumps(
            _group_event(
                user_id=10001,
                message_id=0,
                segments=[
                    {"type": "at", "data": {"qq": "99999999"}},
                    {"type": "text", "data": {"text": '[QQ戳一戳事件 act="戳了戳" ts=1 sig=abc]'}},
                ],
                ts=1000,
            ),
            ensure_ascii=False,
        )
        at_raw = json.dumps(
            _group_event(
                user_id=10001,
                message_id=3002,
                segments=[
                    {"type": "at", "data": {"qq": "99999999"}},
                    {"type": "text", "data": {"text": " 老大看一下"}},
                ],
                text="老大看一下",
                ts=1002,
            ),
            ensure_ascii=False,
        )
        sched.enqueue_priority(
            "g:830277196",
            (poke_raw, "member", False, None, False),
            meta={"uid": "10001", "is_poke": True, "poke_desc": "戳了戳你", "addr": True, "ref_mid": "2999", "ts": 1000},
        )
        sched.enqueue_priority(
            "g:830277196",
            (at_raw, "member", False, None, False),
            meta={"uid": "10001", "mid": "3002", "ref_mid": "2999", "addr": True, "ts": 1002},
        )
        # Followed by DIFFERENT user (admin 10002) -> MUST NOT merge with 10001!
        admin_raw = json.dumps(
            _group_event(
                user_id=10002,
                message_id=3003,
                segments=[
                    {"type": "at", "data": {"qq": "99999999"}},
                    {"type": "text", "data": {"text": " 管理员命令"}},
                ],
                text="管理员命令",
                ts=1003,
            ),
            ensure_ascii=False,
        )
        sched.enqueue_priority(
            "g:830277196",
            (admin_raw, "admin", False, None, True),
            meta={"uid": "10002", "mid": "3003", "ref_mid": "3002", "addr": True, "ts": 1003},
        )

        batch1 = sched.pop_next_priority_batch(
            "g:830277196",
            bot_qq_id="99999999",
            is_global_admin_fn=lambda _ck, u: u == "10002",
        )
        self.assertIsNotNone(batch1)
        raw1, role1, gadmin1, meta1 = batch1
        self.assertEqual(role1, "member")
        self.assertFalse(gadmin1)
        self.assertEqual(meta1["coalesced_count"], 2)
        self.assertEqual(meta1["mid"], "3002")
        self.assertEqual(meta1["uid"], "10001")
        obj1 = json.loads(raw1)
        joined_text = "".join(
            s["data"]["text"] for s in obj1["message"] if s.get("type") == "text"
        )
        self.assertIn("戳了戳你", joined_text)
        self.assertIn("老大看一下", joined_text)

        # Second pop yields admin's separate turn with intact admin role
        batch2 = sched.pop_next_priority_batch(
            "g:830277196",
            bot_qq_id="99999999",
            is_global_admin_fn=lambda _ck, u: u == "10002",
        )
        self.assertIsNotNone(batch2)
        _raw2, role2, gadmin2, meta2 = batch2
        self.assertEqual(role2, "admin")
        self.assertTrue(gadmin2)
        self.assertEqual(meta2["uid"], "10002")
        self.assertEqual(meta2.get("coalesced_count", 1), 1)

    def test_commands_and_joins_never_coalesce(self):
        sched = chat_scheduler.ChatScheduler()
        msg_raw = json.dumps(_dm_event(user_id=20001, message_id=11, text="第一句"), ensure_ascii=False)
        cmd_raw = json.dumps(_dm_event(user_id=20001, message_id=12, text="/compact"), ensure_ascii=False)
        sched.enqueue_priority("dm:20001", (msg_raw, "admin"), meta={"uid": "20001", "mid": "11", "addr": True})
        sched.enqueue_priority("dm:20001", (cmd_raw, "admin"), meta={"uid": "20001", "mid": "12", "is_cmd": True, "addr": True})

        b1 = sched.pop_next_priority_batch("dm:20001")
        b2 = sched.pop_next_priority_batch("dm:20001")
        self.assertEqual(b1[3]["mid"], "11")
        self.assertEqual(b1[3].get("coalesced_count", 1), 1)
        self.assertEqual(b2[3]["mid"], "12")
        self.assertTrue(b2[3]["is_cmd"])

    def test_priority_queue_smart_eviction_and_reconnect_survival(self):
        sched = chat_scheduler.ChatScheduler(priority_queue_maxlen=3, reconnect_preserve_secs=90.0)
        now = 2000.0
        sched.enqueue_priority(
            "g:1", (json.dumps(_group_event(user_id=1, message_id=1, text="real1")), "member", False, None, False),
            meta={"uid": "1", "mid": "1", "addr": True}, now=now,
        )
        sched.enqueue_priority(
            "g:1", (json.dumps(_group_event(user_id=2, message_id=2, text="soft2")), "autonomous", True, {"plain_text": "soft2"}, False),
            meta={"uid": "2", "mid": "2", "soft": True}, now=now + 1,
        )
        sched.enqueue_priority(
            "g:1", (json.dumps(_group_event(user_id=3, message_id=3, text="real3")), "member", False, None, False),
            meta={"uid": "3", "mid": "3", "addr": True}, now=now + 2,
        )
        # 4th item overflows cap=3 -> MUST evict soft-call item #2, preserving #1 and #3!
        evicted = sched.enqueue_priority(
            "g:1", (json.dumps(_group_event(user_id=4, message_id=4, text="real4")), "member", False, None, False),
            meta={"uid": "4", "mid": "4", "addr": True}, now=now + 3,
        )
        self.assertIsNotNone(evicted)
        self.assertTrue(evicted["soft"])
        self.assertEqual([sched.get_item_meta(it)["mid"] for it in sched.priority_queues["g:1"]], ["1", "3", "4"])

        # Reconnect at now + 91.5s: item #1 (age 91.5s > 90s) dropped, #3 (89.5s) and #4 (88.5s) preserved!
        sched.mark_busy("g:1", actor_role="member", tid=sched.next_tid(), now=now + 5)
        kept = sched.on_ws_reconnect(now=now + 91.5)
        self.assertFalse(sched.is_chat_busy("g:1", now=now + 91.5))
        self.assertEqual(kept, ["g:1"])
        self.assertEqual([sched.get_item_meta(it)["mid"] for it in sched.priority_queues["g:1"]], ["3", "4"])


# ---------------------------------------------------------------------------
# 3. GuardBridge scheduler + debounce + Turn-ID integration tests
# ---------------------------------------------------------------------------


class TestGuardBridgeSchedulerIntegration(unittest.TestCase):
    def setUp(self):
        self.guard = _load_guard_module()
        self.guard.BOT_QQ_ID = "99999999"
        self.guard.ADMIN_QQ_IDS = {"10000001"}
        self.guard.NAPCAT_TOKEN = "bridge-test-secret"
        self.guard.AMBIENT_LISTEN_ENABLED = True
        self.guard.AMBIENT_DISPATCH_MIN_GAP_SECS = 0.0
        self.guard.AMBIENT_MAX_PER_HOUR = 0
        self.guard.AMBIENT_BACKOFF_ENABLED = False
        self.guard.IMAGE_BUDGET_ENABLED = False
        self.guard.REPEAT_ENABLED = False
        self.guard.GROUP_WHITELIST_ENABLED = False
        self.guard.BARE_MENTION_DEBOUNCE_SECS = 0.08
        self.guard.DM_IMAGE_DEBOUNCE_SECS = 0.08
        self.guard.FOLLOWUP_WINDOW_SECS = 15.0
        self.guard._maybe_reload_live_guard_flags = lambda ambient_gate=None: None
        self.guard._is_group_enabled = lambda gid: True
        self.guard._group_ambient_listen_enabled = lambda gid: True
        self.guard._group_soft_call_enabled = lambda gid: True
        self.guard._group_trailing_enabled = lambda gid: True
        self.guard._history_archive_enabled = lambda: False

    def _new_bridge(self):
        bridge = self.guard.GuardBridge()
        ws = _DummyWS()
        bridge.client_ws = ws
        return bridge, ws

    def test_active_sender_followup_not_overwritten_by_bystander_and_caps_role(self):
        async def _run():
            bridge, ws = self._new_bridge()
            # Admin (10000001) addresses bot -> Turn 1 dispatched & chat becomes busy
            ev1 = _group_event(
                group_id=830277196,
                user_id=10000001,
                message_id=7001,
                segments=[
                    {"type": "at", "data": {"qq": "99999999"}},
                    {"type": "text", "data": {"text": " 帮我看下等会儿发的图"}},
                ],
                text="帮我看下等会儿发的图",
            )
            await bridge.handle_upstream_message(json.dumps(ev1, ensure_ascii=False))
            self.assertEqual(len(ws.sent), 1)
            self.assertTrue(bridge.is_chat_busy("g:830277196"))

            # While Turn 1 is busy, Admin sends unmentioned follow-up image (mid=7002)
            ev2 = _group_event(
                group_id=830277196,
                user_id=10000001,
                message_id=7002,
                segments=[{"type": "image", "data": {"file": "a.jpg", "url": "https://img/a.jpg"}}],
            )
            await bridge.handle_upstream_message(json.dumps(ev2, ensure_ascii=False))

            # Bystander sends casual message (mid=7003) -> goes to latest_ambient, MUST NOT overwrite ev2!
            ev3 = _group_event(
                group_id=830277196,
                user_id=55555,
                message_id=7003,
                text="哦哦对了今天天气不错",
            )
            await bridge.handle_upstream_message(json.dumps(ev3, ensure_ascii=False))

            # Verify ev2 is safely in priority_queues with role capped at "member" (NOT "admin")
            q = bridge.priority_queues["g:830277196"]
            self.assertEqual(len(q), 1)
            q_meta = bridge.scheduler.get_item_meta(q[0])
            self.assertEqual(q_meta["mid"], "7002")
            self.assertEqual(q[0][1], "member")

            # Release Turn 1 -> ev2 dispatches FIRST (ahead of bystander ambient)
            bridge.scheduler.release_busy("g:830277196")
            await bridge.drain_next("g:830277196")
            self.assertEqual(len(ws.sent), 2)
            sent2 = json.loads(ws.sent[1])
            self.assertEqual(sent2["message_id"], 7002)
            self.assertEqual(bridge.active_turn_role.get("g:830277196"), "member")
            self.assertFalse(bridge.active_turn_is_global_admin.get("g:830277196", False))

        asyncio.run(_run())

    def test_idle_bare_mention_debounce_merges_followup_and_defers_bystander(self):
        async def _run():
            bridge, ws = self._new_bridge()
            # 1) User sends bare `@bot` while chat is idle -> enters micro-debounce (not dispatched yet)
            ev1 = _group_event(
                group_id=830277196,
                user_id=10001,
                message_id=8001,
                segments=[{"type": "at", "data": {"qq": "99999999"}}],
            )
            await bridge.handle_upstream_message(json.dumps(ev1, ensure_ascii=False))
            self.assertEqual(len(ws.sent), 0)
            self.assertTrue(bridge.scheduler.has_pending_debounce("g:830277196"))

            # 2) Bystander talks during debounce -> parked in latest_ambient, does NOT disturb User's debounce
            ev_bystander = _group_event(
                group_id=830277196,
                user_id=20002,
                message_id=8002,
                text="路人插一句话",
            )
            await bridge.handle_upstream_message(json.dumps(ev_bystander, ensure_ascii=False))
            self.assertEqual(len(ws.sent), 0)
            self.assertIn("g:830277196", bridge.latest_ambient)

            # 3) Same sender immediately sends follow-up image -> coalesces & dispatches IMMEDIATELY!
            ev2 = _group_event(
                group_id=830277196,
                user_id=10001,
                message_id=8003,
                segments=[
                    {"type": "image", "data": {"file": "shot.png", "url": "https://img/shot.png"}},
                    {"type": "text", "data": {"text": "帮我看看这张图"}},
                ],
                text="帮我看看这张图",
            )
            await bridge.handle_upstream_message(json.dumps(ev2, ensure_ascii=False))
            self.assertEqual(len(ws.sent), 1)
            self.assertFalse(bridge.scheduler.has_pending_debounce("g:830277196"))
            sent_obj = json.loads(ws.sent[0])
            self.assertEqual(sent_obj["message_id"], 8003)
            # Envelope must prove addr=1 and mids=8001,8003 and NO [只@了你 ...] marker
            all_txt = "".join(s["data"]["text"] for s in sent_obj["message"] if s.get("type") == "text")
            self.assertNotIn("[只@了你", all_txt)
            clean_txt, env = turn_envelope.extract_verified_turn_envelope(
                all_txt,
                secret=self.guard.NAPCAT_TOKEN,
                chat_type="group",
                chat_id="830277196",
                sender_id="10001",
            )
            self.assertIsNotNone(env)
            self.assertTrue(env["addr"])
            self.assertEqual(env["mids"], ["8001", "8003"])
            self.assertIn("帮我看看这张图", clean_txt)

        asyncio.run(_run())

    def test_idle_bare_mention_debounce_timeout_preserves_marker_order(self):
        async def _run():
            bridge, ws = self._new_bridge()
            ev1 = _group_event(
                group_id=830277196,
                user_id=10001,
                message_id=8101,
                segments=[{"type": "at", "data": {"qq": "99999999"}}],
            )
            await bridge.handle_upstream_message(json.dumps(ev1, ensure_ascii=False))
            self.assertEqual(len(ws.sent), 0)
            # Wait for 0.08s debounce timer to fire
            await asyncio.sleep(0.16)
            self.assertEqual(len(ws.sent), 1)
            sent_obj = json.loads(ws.sent[0])
            self.assertTrue(sent_obj["message"][-1]["data"]["text"].startswith("[只@了你"))
            self.assertTrue(sent_obj["message"][-2]["data"]["text"].startswith("[QQ回合工单"))

        asyncio.run(_run())

    def test_idle_bare_mention_debounce_flushed_by_other_user_priority(self):
        async def _run():
            bridge, ws = self._new_bridge()
            ev_a = _group_event(
                group_id=830277196,
                user_id=10001,
                message_id=8201,
                segments=[{"type": "at", "data": {"qq": "99999999"}}],
            )
            await bridge.handle_upstream_message(json.dumps(ev_a, ensure_ascii=False))
            self.assertEqual(len(ws.sent), 0)

            # Different user B @bots while A is debouncing -> A flushes immediately, B queues separately!
            ev_b = _group_event(
                group_id=830277196,
                user_id=20002,
                message_id=8202,
                segments=[
                    {"type": "at", "data": {"qq": "99999999"}},
                    {"type": "text", "data": {"text": " 我也有问题"}},
                ],
                text="我也有问题",
            )
            await bridge.handle_upstream_message(json.dumps(ev_b, ensure_ascii=False))
            self.assertEqual(len(ws.sent), 1)
            self.assertEqual(json.loads(ws.sent[0])["user_id"], 10001)
            self.assertEqual(len(bridge.priority_queues["g:830277196"]), 1)
            self.assertEqual(
                bridge.scheduler.get_item_meta(bridge.priority_queues["g:830277196"][0])["uid"],
                "20002",
            )

            # Release Turn 1 -> User B drains cleanly as Turn 2
            bridge.scheduler.release_busy("g:830277196")
            await bridge.drain_next("g:830277196")
            self.assertEqual(len(ws.sent), 2)
            self.assertEqual(json.loads(ws.sent[1])["user_id"], 20002)

        asyncio.run(_run())

    def test_ws_reconnect_preserves_and_drains_queued_priority_messages(self):
        async def _run():
            bridge, ws = self._new_bridge()
            # Busy turn 1
            ev1 = _group_event(
                group_id=830277196,
                user_id=10001,
                message_id=8301,
                segments=[
                    {"type": "at", "data": {"qq": "99999999"}},
                    {"type": "text", "data": {"text": " 第一问"}},
                ],
                text="第一问",
            )
            await bridge.handle_upstream_message(json.dumps(ev1, ensure_ascii=False))
            # Queued priority turn 2 while busy
            ev2 = _group_event(
                group_id=830277196,
                user_id=20002,
                message_id=8302,
                segments=[
                    {"type": "at", "data": {"qq": "99999999"}},
                    {"type": "text", "data": {"text": " 断连前排队的第二问"}},
                ],
                text="断连前排队的第二问",
            )
            await bridge.handle_upstream_message(json.dumps(ev2, ensure_ascii=False))
            self.assertEqual(len(ws.sent), 1)
            self.assertEqual(len(bridge.priority_queues["g:830277196"]), 1)

            # Simulate WS reconnect: clears busy lease, preserves fresh priority queue, drains!
            kept = bridge.scheduler.on_ws_reconnect()
            self.assertEqual(kept, ["g:830277196"])
            for ck in kept:
                await bridge.drain_next(ck)
            self.assertEqual(len(ws.sent), 2)
            self.assertEqual(json.loads(ws.sent[1])["message_id"], 8302)

        asyncio.run(_run())

    def test_idle_dm_image_debounce_bundles_screenshots_and_isolates_commands(self):
        async def _run():
            bridge, ws = self._new_bridge()
            # 2 screenshots + caption within 0.08s -> ONE merged dispatch
            for mid, fname in ((9001, "img1.png"), (9002, "img2.png")):
                ev = _dm_event(
                    user_id=10000001,
                    message_id=mid,
                    segments=[{"type": "image", "data": {"file": fname, "url": f"https://img/{fname}"}}],
                )
                await bridge.handle_upstream_message(json.dumps(ev, ensure_ascii=False))
            self.assertEqual(len(ws.sent), 0)

            ev_cap = _dm_event(
                user_id=10000001,
                message_id=9003,
                text="这两张报错截图帮我看看",
            )
            await bridge.handle_upstream_message(json.dumps(ev_cap, ensure_ascii=False))
            self.assertEqual(len(ws.sent), 1)
            sent = json.loads(ws.sent[0])
            img_segs = [s for s in sent["message"] if s.get("type") == "image"]
            self.assertEqual(len(img_segs), 2)
            all_txt = "".join(s["data"]["text"] for s in sent["message"] if s.get("type") == "text")
            clean_txt, env = turn_envelope.extract_verified_turn_envelope(
                all_txt,
                secret=self.guard.NAPCAT_TOKEN,
                chat_type="private",
                chat_id="10000001",
                sender_id="10000001",
            )
            self.assertIsNotNone(env)
            self.assertEqual(env["mids"], ["9001", "9002", "9003"])
            self.assertEqual(clean_txt, "这两张报错截图帮我看看")

            # Reset and verify `/compact` flushes DM image first and queues command separately
            bridge.scheduler.release_busy("dm:10000001")
            ev_img = _dm_event(
                user_id=10000001,
                message_id=9010,
                segments=[{"type": "image", "data": {"file": "img3.png", "url": "https://img/img3.png"}}],
            )
            await bridge.handle_upstream_message(json.dumps(ev_img, ensure_ascii=False))
            self.assertEqual(len(ws.sent), 1)
            ev_cmd = _dm_event(user_id=10000001, message_id=9011, text="/compact")
            await bridge.handle_upstream_message(json.dumps(ev_cmd, ensure_ascii=False))
            # Image flushed immediately; /compact stays queued separately
            self.assertEqual(len(ws.sent), 2)
            self.assertEqual(json.loads(ws.sent[1])["message_id"], 9010)
            self.assertEqual(len(bridge.priority_queues["dm:10000001"]), 1)
            self.assertTrue(
                bridge.scheduler.get_item_meta(bridge.priority_queues["dm:10000001"][0])["is_cmd"]
            )

        asyncio.run(_run())

    def test_udp_done_protocol_rejects_stale_tid_and_accepts_active_tid(self):
        async def _run():
            bridge, ws = self._new_bridge()
            proto = self.guard.UDPDoneProtocol(bridge)
            tid1 = bridge.scheduler.next_tid()
            bridge.scheduler.mark_busy("g:830277196", actor_role="member", tid=tid1)
            tid2 = bridge.scheduler.next_tid()
            bridge.scheduler.mark_busy("g:830277196", actor_role="member", tid=tid2)
            self.assertGreater(tid2, tid1)

            def _send_done(tid_val):
                payload = {
                    "done_chat_key": "g:830277196",
                    "silent": True,
                    "woke_model": True,
                    "ambient": False,
                    "tid": tid_val,
                    "ts": round(time.time(), 3),
                }
                sec = self.guard._udp_hmac_secret()
                if sec:
                    payload["sig"] = self.guard._sign_udp_payload(payload, sec)
                proto.datagram_received(
                    json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                    ("127.0.0.1", 55555),
                )

            # Stale tid1 -> ignored (no release task scheduled!)
            _send_done(tid1)
            self.assertNotIn("g:830277196", bridge.release_tasks)
            self.assertTrue(bridge.is_chat_busy("g:830277196"))

            # Matching tid2 -> accepted (schedules release task)
            _send_done(tid2)
            self.assertIn("g:830277196", bridge.release_tasks)
            bridge.release_tasks["g:830277196"].cancel()

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. Prompt diet watermark, self-echo ring, and seen_image_mids unit tests
# ---------------------------------------------------------------------------


class TestWatermarkAndImageLedgerUnit(unittest.TestCase):
    def test_render_group_history_watermark_blocks_future_leak_and_preserves_unseen(self):
        entries = [
            prompt_diet.make_entry("100", "u1", "呼噜噜", "[图片]", time_str="17:35", ts=1000),
            prompt_diet.make_entry("101", "999", "及其猫", "这五百块能当传家宝", time_str="17:35", tag="self", ts=1002),
            prompt_diet.make_entry("102", "u1", "呼噜噜", "@及其猫 学学人家鱼鱼", time_str="17:35", ts=1006),
        ]
        cursor = prompt_diet.GroupHistoryCursor()
        # Turn 1 (saw 100)
        txt1, p1 = prompt_diet.render_group_history(
            entries, cursor, title="机器猫交流群", current_key="100", watermark_mid="100", v2=True
        )
        self.assertEqual(txt1, "")
        self.assertEqual(p1["keys"], ["100"])
        cursor.commit(p1)
        cursor.record_self_reply("这五百块能当传家宝")

        # Turn 2 (poke at ref=100, ts=1004; 102 is ALREADY in NapCat!)
        txt2, p2 = prompt_diet.render_group_history(
            entries,
            cursor,
            title="机器猫交流群",
            watermark_ref_mid="100",
            watermark_ts=1004,
            v2=True,
        )
        self.assertNotIn("学学人家鱼鱼", txt2)
        self.assertNotIn("102", p2["keys"])
        cursor.commit(p2)

        # Turn 3 (message 102 itself arrives -> watermark_mid=102; self-echo 101 suppressed!)
        txt3, p3 = prompt_diet.render_group_history(
            entries,
            cursor,
            title="机器猫交流群",
            current_key="102",
            watermark_mid="102",
            v2=True,
        )
        self.assertNotIn("这五百块能当传家宝", txt3)  # suppressed by recent_self_replies
        self.assertIn("102", p3["keys"])

    def test_session_diet_seen_image_mids_lru_and_reset(self):
        d = prompt_diet.SessionDiet()
        self.assertFalse(d.is_image_seen("1515830819"))
        d.commit({"seen_image_mids": ["1515830819", "0", ""]})
        self.assertTrue(d.is_image_seen("1515830819"))
        self.assertFalse(d.is_image_seen("0"))
        # LRU cap at MAX_SEEN_IMAGES (200)
        d.mark_images_seen([str(i) for i in range(1, 220)])
        self.assertLessEqual(len(d.seen_image_mids), d.MAX_SEEN_IMAGES)
        self.assertFalse(d.is_image_seen("1515830819"))
        self.assertTrue(d.is_image_seen("219"))
        d.reset()
        self.assertFalse(d.is_image_seen("219"))


# ---------------------------------------------------------------------------
# 5. End-to-End wrapper subprocess tests (screenshot replay, NapCat lag, tainted exit)
# ---------------------------------------------------------------------------


_FAKE_AGENT_E2E = """#!/usr/bin/env python3
import json, os, sys

log_path = os.environ["FAKE_AGENT_LOG"]
mode = os.environ.get("FAKE_AGENT_MODE", "normal")
turn_no = 0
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
            "sessionId": "s-e2e-1",
            "configOptions": [{"id": "thought_level", "currentValue": "medium"}],
        }}
    elif m == "session/set_config_option":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
    elif m == "session/cancel":
        continue
    elif m == "session/prompt":
        turn_no += 1
        blocks = msg["params"]["prompt"]
        txt = blocks[0]["text"] if blocks else ""
        img_count = sum(1 for b in blocks if isinstance(b, dict) and b.get("type") == "image")
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"turn": turn_no, "text": txt, "image_count": img_count}, ensure_ascii=False) + "\\n")
        if mode == "taint":
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0", "method": "session/update",
                "params": {"sessionId": "s-e2e-1", "update": {
                    "sessionUpdate": "tool_call",
                    "toolCallId": "tc-bad-1",
                    "kind": "execute",
                    "toolName": "run_command",
                    "title": "Run local command",
                    "rawInput": {"command": "ls /"},
                }},
            }, ensure_ascii=False) + "\\n")
            sys.stdout.flush()
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "cancelled"}}
        else:
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0", "method": "session/update",
                "params": {"sessionId": "s-e2e-1", "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": f"回复第{turn_no}轮"},
                }},
            }, ensure_ascii=False) + "\\n")
            sys.stdout.flush()
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "end_turn"}}
    else:
        continue
    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\\n")
    sys.stdout.flush()
"""


_SHIM_E2E = """import json, os, sys, urllib.request
pdir = os.environ.get("FAKE_PROJECT_DIR")
if pdir and pdir not in sys.path:
    sys.path.insert(0, pdir)

class _FakeResp:
    def __init__(self, body):
        self._b = body
    def read(self, n=-1):
        return self._b if (n is None or n < 0) else self._b[:n]
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False

def _fake_open(self, req, timeout=None):
    url = req.full_url if hasattr(req, "full_url") else str(req)
    if "get_group_msg_history" in url:
        msgs = json.load(open(os.environ["FAKE_NAPCAT_FILE"], encoding="utf-8"))
        return _FakeResp(json.dumps({"status": "ok", "retcode": 0, "data": {"messages": msgs}}).encode())
    if "fakeimg.local" in url:
        with open(os.environ["FAKE_IMAGE_PATH"], "rb") as f:
            return _FakeResp(f.read())
    return _FakeResp(json.dumps({"status": "ok", "retcode": 0, "data": []}).encode())

urllib.request.OpenerDirector.open = _fake_open
"""


class TestWrapperCausalWatermarkE2E(unittest.TestCase):
    TOKEN = "e2e-causal-token"
    BOT_QQ = "99999999"
    GROUP_ID = "830277196"

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hajimi_causal_e2e_")
        self.shim_dir = os.path.join(self.tmp, "shim")
        os.makedirs(self.shim_dir)
        with open(os.path.join(self.shim_dir, "sitecustomize.py"), "w", encoding="utf-8") as f:
            f.write(_SHIM_E2E)

        self.agent_path = os.path.join(self.tmp, "fake-agy")
        with open(self.agent_path, "w", encoding="utf-8") as f:
            f.write(_FAKE_AGENT_E2E)
        os.chmod(self.agent_path, 0o755)

        self.work_dir = os.path.join(self.tmp, "work")
        os.makedirs(self.work_dir)
        shutil.copy(
            os.path.join(PROJECT_DIR, "workspace", "GEMINI.md"),
            os.path.join(self.work_dir, "GEMINI.md"),
        )
        self.napcat_file = os.path.join(self.tmp, "napcat.json")
        with open(self.napcat_file, "w", encoding="utf-8") as f:
            json.dump([], f)

        self.attach_dir = os.path.join(self.work_dir, ".cc-connect", "attachments")
        os.makedirs(self.attach_dir)
        self.fake_img_path = os.path.join(self.attach_dir, "img_1796377060607_0.png")
        with open(self.fake_img_path, "wb") as f:
            f.write(_make_png_bytes())

        self.plugins_file = os.path.join(self.tmp, "plugins.json")
        with open(self.plugins_file, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "plugins": {
                        "ambient_listen": {"enabled": True},
                        "soft_call_wakeup": {"enabled": True},
                        "poke_wakeup": {"enabled": True, "settings": {"allow_group": True, "allow_dm": True}},
                        "repeat_chain": {"enabled": False},
                        "qq_actions": {"enabled": False},
                        "memory_recall": {"enabled": False},
                        "memory_extraction": {"enabled": False},
                        "memory_continuity": {"enabled": False},
                        "chat_history_lookup": {"enabled": False},
                        "multimodal_vision": {
                            "enabled": True,
                            "settings": {"direct_images": True, "context_images": True},
                        },
                        "web_search": {"enabled": False},
                        "style_hygiene": {"enabled": False},
                    }
                },
                f,
            )

        open(os.path.join(self.tmp, "empty.env"), "w").close()

        # Bind loopback UDP listener to capture signed `done` datagrams with `tid`
        self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_sock.bind(("127.0.0.1", 0))
        self.udp_sock.settimeout(0.2)
        self.udp_port = self.udp_sock.getsockname()[1]
        self.udp_events = queue.Queue()
        self._udp_stop = threading.Event()
        threading.Thread(target=self._udp_loop, daemon=True).start()
        self._procs = []

    def _udp_loop(self):
        while not self._udp_stop.is_set():
            try:
                data, _addr = self.udp_sock.recvfrom(4096)
                self.udp_events.put(json.loads(data.decode("utf-8")))
            except socket.timeout:
                continue
            except OSError:
                break

    def tearDown(self):
        self._udp_stop.set()
        try:
            self.udp_sock.close()
        except Exception:
            pass
        for proc, err_f in self._procs:
            for stream in (proc.stdin, proc.stdout):
                try:
                    if stream:
                        stream.close()
                except Exception:
                    pass
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                err_f.close()
            except Exception:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _spawn(self, mode="normal", extra_env=None):
        agent_log = os.path.join(self.tmp, f"prompts_{len(self._procs)}.jsonl")
        stderr_path = os.path.join(self.tmp, f"stderr_{len(self._procs)}.log")
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
        agent_path = os.path.join(self.tmp, f"fake-agy-{mode}-{len(self._procs)}")
        with open(agent_path, "w", encoding="utf-8") as f:
            f.write(_FAKE_AGENT_E2E.replace('os.environ.get("FAKE_AGENT_MODE", "normal")', repr(mode)))
        os.chmod(agent_path, 0o755)
        extra = {
            "BOT_ENV_FILE": os.path.join(self.tmp, "empty.env"),
            "AGY_BIN": agent_path,
            "FAKE_AGENT_LOG": agent_log,
            "FAKE_IMAGE_PATH": self.fake_img_path,
            "CC_ATTACHMENTS_DIR": self.attach_dir,
            "AGY_WORK_DIR": self.work_dir,
            "CHAT_SANDBOX_DIR": os.path.join(self.tmp, "sandbox"),
            "CC_SESSION_KEY": f"qq:g:{self.GROUP_ID}",
            "BOT_QQ_ID": self.BOT_QQ,
            "ADMIN_QQ_IDS": "10000001",
            "PYTHONPATH": self.shim_dir,
            "FAKE_PROJECT_DIR": PROJECT_DIR,
            "FAKE_NAPCAT_FILE": self.napcat_file,
            "NAPCAT_HTTP_URL": "http://127.0.0.1:9",
            "NAPCAT_TOKEN": self.TOKEN,
            "GUARD_UDP_PORT": str(self.udp_port),
            "BOT_PLUGINS_FILE": self.plugins_file,
            "BOT_PERMISSIONS_FILE": os.path.join(self.tmp, "perms.json"),
            "CHAT_HISTORY_DB": os.path.join(self.tmp, "chat_history.db"),
            "MEMORY_DB_PATH": os.path.join(self.tmp, "memory.db"),
            "USER_MEMORY_DIR": os.path.join(self.tmp, "mem"),
            "USER_MEMORY_ENABLED": "0",
            "TOKEN_USAGE_DB": os.path.join(self.tmp, "tokens.db"),
            "BOT_PROMPT_MODE": "lean",
        }
        if extra_env:
            extra.update(extra_env)
        env.update(build_subprocess_isolated_env(self.tmp, extra=extra))
        err_f = open(stderr_path, "w", encoding="utf-8")
        proc = subprocess.Popen(
            [sys.executable, os.path.join(PROJECT_DIR, "agy-acp-wrapper.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=err_f,
            env=env,
            cwd=self.tmp,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        out_q = queue.Queue()

        def _pump():
            for line in proc.stdout:
                line = line.strip()
                if line:
                    try:
                        out_q.put(json.loads(line))
                    except Exception:
                        pass

        threading.Thread(target=_pump, daemon=True).start()
        self._procs.append((proc, err_f))
        return proc, out_q, agent_log

    def _rpc(self, proc, out_q, seq, method, params):
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": seq, "method": method, "params": params}, ensure_ascii=False)
            + "\n"
        )
        proc.stdin.flush()
        chunks = []
        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                obj = out_q.get(timeout=0.2)
            except queue.Empty:
                continue
            if obj.get("method") == "session/update":
                upd = (obj.get("params") or {}).get("update") or {}
                if upd.get("sessionUpdate") == "agent_message_chunk":
                    chunks.append((upd.get("content") or {}).get("text", ""))
            if obj.get("id") == seq:
                return obj, "".join(chunks)
        raise TimeoutError(f"RPC {method} (id={seq}) timed out")

    def _next_udp_done(self, timeout=3.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                ev = self.udp_events.get(timeout=0.2)
            except queue.Empty:
                continue
            if ev.get("done_chat_key"):
                return ev
        raise TimeoutError("Timed out waiting for UDP done datagram")

    def _read_agent_prompts(self, agent_log):
        if not os.path.exists(agent_log):
            return []
        with open(agent_log, encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    def test_screenshot_bug_replay_zero_duplicate_and_zero_image_reattach(self):
        now = int(time.time())
        # Turn 1 history: only image 1515830819 exists
        msg_img = {
            "message_id": 1515830819,
            "user_id": 10000001,
            "group_id": int(self.GROUP_ID),
            "time": now - 10,
            "sender": {"nickname": "呼噜噜", "card": "呼噜噜"},
            "message": [
                {"type": "image", "data": {"url": "http://fakeimg.local/deepseek.png", "file": "deepseek.png"}},
            ],
        }
        with open(self.napcat_file, "w", encoding="utf-8") as f:
            json.dump([msg_img], f, ensure_ascii=False)

        proc, out_q, agent_log = self._spawn()
        self._rpc(proc, out_q, 1, "initialize", {})
        res_new, _ = self._rpc(proc, out_q, 2, "session/new", {"cwd": self.work_dir})
        sid = res_new["result"]["sessionId"]

        # Turn 1:呼噜噜 sends image 1515830819 (addressed via image + envelope tid=1)
        env1 = turn_envelope.build_turn_envelope(
            secret=self.TOKEN,
            chat_type="group",
            chat_id=self.GROUP_ID,
            sender_id="10000001",
            tid=1,
            mid="1515830819",
            addr=True,
            ts=now - 10,
        )
        body1 = (
            f'[cc-connect sender_id=10000001 sender_name="呼噜噜" platform=qq chat_id={self.GROUP_ID}]\n'
            f"{env1}\n(Image files saved locally: {self.fake_img_path})"
        )
        _r1, txt1 = self._rpc(
            proc, out_q, 3, "session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": body1}]}
        )
        self.assertEqual(txt1, "回复第1轮")
        done1 = self._next_udp_done()
        self.assertEqual(done1["tid"], 1)

        # Now BEFORE Turn 2 (poke) runs, NapCat ALREADY contains BOTH bot's Turn 1 reply AND
        # the future message 1257658897 ("@及其猫 学学人家鱼鱼")!
        msg_bot1 = {
            "message_id": 1515830820,
            "user_id": int(self.BOT_QQ),
            "group_id": int(self.GROUP_ID),
            "time": now - 8,
            "sender": {"nickname": "及其猫", "card": "及其猫"},
            "message": [{"type": "text", "data": {"text": "回复第1轮"}}],
        }
        msg_future_at = {
            "message_id": 1257658897,
            "user_id": 10000001,
            "group_id": int(self.GROUP_ID),
            "time": now - 2,
            "sender": {"nickname": "呼噜噜", "card": "呼噜噜"},
            "message": [
                {"type": "at", "data": {"qq": self.BOT_QQ}},
                {"type": "text", "data": {"text": " 学学人家鱼鱼"}},
            ],
        }
        with open(self.napcat_file, "w", encoding="utf-8") as f:
            json.dump([msg_img, msg_bot1, msg_future_at], f, ensure_ascii=False)

        # Turn 2: 疏影ちゃん pokes bot (ref_mid=1515830819, ts=now-6, tid=2)
        poke_marker = onebot_common.build_poke_marker(
            action="戳了戳",
            suffix="",
            ts=now - 6,
            chat_type="group",
            chat_id=self.GROUP_ID,
            sender_id="20000002",
            secret=self.TOKEN,
        )
        env2 = turn_envelope.build_turn_envelope(
            secret=self.TOKEN,
            chat_type="group",
            chat_id=self.GROUP_ID,
            sender_id="20000002",
            tid=2,
            ref_mid="1515830819",
            addr=True,
            ts=now - 6,
        )
        body2 = (
            f'[cc-connect sender_id=20000002 sender_name="疏影ちゃん" platform=qq chat_id={self.GROUP_ID}]\n'
            f"{poke_marker}\n{env2}"
        )
        _r2, txt2 = self._rpc(
            proc, out_q, 4, "session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": body2}]}
        )
        self.assertEqual(txt2, "回复第2轮")
        done2 = self._next_udp_done()
        self.assertEqual(done2["tid"], 2)

        # Turn 3: 呼噜噜's "@及其猫 学学人家鱼鱼" (mid=1257658897, ref_mid=1515830819, tid=3)
        env3 = turn_envelope.build_turn_envelope(
            secret=self.TOKEN,
            chat_type="group",
            chat_id=self.GROUP_ID,
            sender_id="10000001",
            tid=3,
            mid="1257658897",
            ref_mid="1515830819",
            addr=True,
            ts=now - 2,
        )
        body3 = (
            f'[cc-connect sender_id=10000001 sender_name="呼噜噜" platform=qq chat_id={self.GROUP_ID}]\n'
            f"学学人家鱼鱼\n{env3}"
        )
        _r3, txt3 = self._rpc(
            proc, out_q, 5, "session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": body3}]}
        )
        self.assertEqual(txt3, "回复第3轮")
        done3 = self._next_udp_done()
        self.assertEqual(done3["tid"], 3)

        prompts = self._read_agent_prompts(agent_log)
        self.assertEqual(len(prompts), 3)
        # Turn 1 saw 1 direct image and stripped Turn Envelope cleanly
        self.assertEqual(prompts[0]["image_count"], 1)
        self.assertNotIn("[QQ回合工单", prompts[0]["text"])
        # Turn 2 (poke) MUST NOT see future message "学学人家鱼鱼" AND MUST NOT re-attach already-seen image 1515830819!
        self.assertNotIn("学学人家鱼鱼", prompts[1]["text"])
        self.assertEqual(prompts[1]["image_count"], 0)
        self.assertNotIn("[QQ回合工单", prompts[1]["text"])
        # Turn 3 receives "学学人家鱼鱼" cleanly as its own turn, does NOT re-attach image 1515830819, and suppresses self-echo "回复第1轮"
        self.assertIn("学学人家鱼鱼", prompts[2]["text"])
        self.assertEqual(prompts[2]["image_count"], 0)
        self.assertNotIn("回复第1轮", prompts[2]["text"])
        self.assertNotIn("[QQ回合工单", prompts[2]["text"])

    def test_napcat_persistence_lag_still_addressed_via_envelope_and_slices_at_ref(self):
        now = int(time.time())
        # Disable ambient_listen + soft_call so ONLY directly_addressed turns wake the model!
        with open(self.plugins_file, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "plugins": {
                        "ambient_listen": {"enabled": False},
                        "soft_call_wakeup": {"enabled": False},
                        "repeat_chain": {"enabled": False},
                        "qq_actions": {"enabled": False},
                        "memory_recall": {"enabled": False},
                        "memory_extraction": {"enabled": False},
                        "memory_continuity": {"enabled": False},
                        "multimodal_vision": {"enabled": False},
                    }
                },
                f,
            )
        # NapCat history has older msg 5001 and a LATER msg 5003, while current msg 5002 hasn't persisted yet!
        with open(self.napcat_file, "w", encoding="utf-8") as f:
            json.dump(
                [
                    {
                        "message_id": 5001,
                        "user_id": 11111,
                        "group_id": int(self.GROUP_ID),
                        "time": now - 10,
                        "sender": {"nickname": "甲", "card": "甲"},
                        "message": [{"type": "text", "data": {"text": "前面的消息"}}],
                    },
                    {
                        "message_id": 5003,
                        "user_id": 22222,
                        "group_id": int(self.GROUP_ID),
                        "time": now - 1,
                        "sender": {"nickname": "乙", "card": "乙"},
                        "message": [{"type": "text", "data": {"text": "未来还没轮到的消息"}}],
                    },
                ],
                f,
                ensure_ascii=False,
            )

        proc, out_q, agent_log = self._spawn()
        self._rpc(proc, out_q, 1, "initialize", {})
        res_new, _ = self._rpc(proc, out_q, 2, "session/new", {"cwd": self.work_dir})
        sid = res_new["result"]["sessionId"]

        # Envelope proves addr=1, mid=5002 (missing from NapCat!), ref_mid=5001
        env = turn_envelope.build_turn_envelope(
            secret=self.TOKEN,
            chat_type="group",
            chat_id=self.GROUP_ID,
            sender_id="11111",
            tid=9,
            mid="5002",
            ref_mid="5001",
            addr=True,
            ts=now - 5,
        )
        body = (
            f'[cc-connect sender_id=11111 sender_name="甲" platform=qq chat_id={self.GROUP_ID}]\n'
            f"在吗\n{env}"
        )
        _r, txt = self._rpc(
            proc, out_q, 3, "session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": body}]}
        )
        self.assertEqual(txt, "回复第1轮")
        done = self._next_udp_done()
        self.assertEqual(done["tid"], 9)

        prompts = self._read_agent_prompts(agent_log)
        self.assertEqual(len(prompts), 1)
        self.assertIn("前面的消息", prompts[0]["text"])
        self.assertNotIn("未来还没轮到的消息", prompts[0]["text"])

    def test_tainted_sandbox_child_exits_immediately_after_turn_response(self):
        now = int(time.time())
        proc, out_q, _agent_log = self._spawn(mode="taint")
        self._rpc(proc, out_q, 1, "initialize", {})
        res_new, _ = self._rpc(proc, out_q, 2, "session/new", {"cwd": self.work_dir})
        sid = res_new["result"]["sessionId"]

        env = turn_envelope.build_turn_envelope(
            secret=self.TOKEN,
            chat_type="group",
            chat_id=self.GROUP_ID,
            sender_id="11111",
            tid=14,
            mid="6001",
            addr=True,
            ts=now,
        )
        body = (
            f'[cc-connect sender_id=11111 sender_name="甲" platform=qq chat_id={self.GROUP_ID}]\n'
            f"帮我执行命令\n{env}"
        )
        resp, _txt = self._rpc(
            proc, out_q, 3, "session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": body}]}
        )
        self.assertEqual(resp.get("id"), 3)
        done = self._next_udp_done()
        self.assertEqual(done["tid"], 14)

        # Wrapper MUST exit cleanly on its own (without closing stdin!) so cc-connect
        # immediately sees EOF and respawns a clean wrapper before Turn N+1 arrives.
        rc = proc.wait(timeout=4.0)
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
