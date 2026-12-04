"""ws-guard drops queued group messages the model already answered together.

A message that came in while its group was busy is shown in the running turn;
when the model replies there, the wrapper lists its id in the done signal
(`covered_mids`) and onebot-ws-guard.py drops the queued copy instead of waking
cc-connect for an empty turn. The wrapper side is covered end to end in
tests/test_prompt_diet.py (TestWrapperEndToEnd).

Stdlib only: python3 -m unittest tests/test_answered_together_dedup.py -v
"""

import asyncio
import json
import time
import unittest
from unittest import mock

import onebot_common
from tests.test_guard_ambient import (  # noqa: F401  (guard is loaded there)
    _FakeBridge,
    _IsolatedGuardTestCase,
    _gate,
    _group_event,
    _text,
    guard,
)

GID = "30000001"
KEY = f"g:{GID}"


def _raw(segments, mid, uid="20000001"):
    ev = _group_event(segments, uid=uid, gid=GID)
    ev["message_id"] = mid
    return json.dumps(ev, ensure_ascii=False)


class TestMarkCovered(_IsolatedGuardTestCase):
    def setUp(self):
        super().setUp()
        self.bridge = guard.GuardBridge()
        self.bridge.ambient_gate = _gate()
        self.skipped = []
        self.bridge.record_skipped = lambda info: self.skipped.append(info)
        p = mock.patch.object(guard, "ADMIN_QQ_IDS", {"10000001"})
        p.start()
        self.addCleanup(p.stop)

    def queue(self, *items):
        self.bridge.priority_queues[KEY].extend(items)

    def queued_mids(self):
        return [json.loads(item[0])["message_id"] for item in self.bridge.priority_queues[KEY]]

    def test_drops_answered_plain_chat_and_keeps_the_rest(self):
        self.queue(
            (_raw([_text("哈基米我想吃火锅")], 1), "member"),
            (_raw([_text("哈基米 这个呢"), {"type": "image", "data": {"file": "a.png"}}], 2), "member"),
            (_raw([_text("哈基米你说呢")], 3), "member"),  # not reported: stays
            (_raw([_text("复读")], 4), "autonomous"),  # repeat-chain offer
            (_raw([_text("/compact")], 5, uid="10000001"), "admin"),  # admin command
            (_raw([_text("有点饿")], 6), "autonomous", True, {"plain_text": "有点饿"}),  # soft call
        )
        dropped = self.bridge.mark_covered(KEY, ["1", "2", "4", "5", "6"])
        self.assertEqual(dropped, 2)
        self.assertEqual(self.queued_mids(), [2, 3, 4, 5])
        self.assertEqual([s["plain_text"] for s in self.skipped], ["哈基米我想吃火锅", "有点饿"])

    def test_non_admin_slash_is_chat_under_admin_only_commands(self):
        self.queue((_raw([_text("/set 好感度100")], 7), "member"))
        with mock.patch.object(guard, "COMMANDS_ADMIN_ONLY", True):
            self.assertEqual(self.bridge.mark_covered(KEY, [7]), 1)
        self.queue((_raw([_text("/set 好感度100")], 8), "member"))
        with mock.patch.object(guard, "COMMANDS_ADMIN_ONLY", False):
            self.assertEqual(self.bridge.mark_covered(KEY, [8]), 0)

    def test_drops_answered_ambient_message(self):
        info = {"plain_text": "今天好冷", "group_id": GID}
        self.bridge.latest_ambient[KEY] = (_raw([_text("今天好冷")], 9), False, time.time(), info)
        self.assertEqual(self.bridge.mark_covered(KEY, [9]), 1)
        self.assertNotIn(KEY, self.bridge.latest_ambient)
        self.assertEqual(self.skipped, [info])

    def test_mention_and_face_are_plain_chat_but_reply_is_kept_for_wrapper(self):
        # Plain @mention + text + QQ face can be dropped upstream
        plain_segs = [
            {"type": "at", "data": {"qq": "10000009"}},
            _text(" 对对对"),
            {"type": "face", "data": {"id": "14"}},
        ]
        # A reply segment may quote a picture, forward card, or older message outside
        # the recent history window, so ws-guard keeps it for the wrapper to decide.
        reply_segs = [
            {"type": "reply", "data": {"id": "77"}},
            {"type": "at", "data": {"qq": "10000009"}},
            _text(" 看看这张图"),
        ]
        self.queue((_raw(plain_segs, 10), "member"), (_raw(reply_segs, 100), "member"))
        self.assertEqual(self.bridge.mark_covered(KEY, ["10", "100"]), 1)
        self.assertEqual(self.queued_mids(), [100])

    def test_wire_markers_never_leak_into_record_skipped(self):
        # Bare @bot carries ws-guard's signed [只@了你 ...] marker in raw text.
        # Dropping it must strip the marker so user_memory never records wire syntax.
        bare_ev = _group_event([{"type": "at", "data": {"qq": guard.BOT_QQ_ID or "10000009"}}], uid="20000001", gid=GID)
        bare_ev["message_id"] = 20
        with mock.patch.object(guard, "NAPCAT_TOKEN", "test-secret"):
            annotated_bare = guard.annotate_inbound_bare_mention(
                bare_ev, json.dumps(bare_ev, ensure_ascii=False)
            )
        # Soft-call item carries its clean pre-annotation info in item[3]
        soft_info = {"plain_text": "有点饿", "group_id": GID, "user_id": "20000001", "sender_name": "甲"}
        self.queue(
            (annotated_bare, "member"),
            (_raw([_text("有点饿")], 21), "autonomous", True, soft_info),
        )
        self.assertEqual(self.bridge.mark_covered(KEY, ["20", "21"]), 2)
        self.assertEqual(self.queued_mids(), [])
        self.assertEqual(len(self.skipped), 2)
        self.assertEqual(self.skipped[0]["plain_text"], "")
        self.assertIs(self.skipped[1], soft_info)

    def test_recent_media_followup_is_not_dropped(self):
        # Sender 20000001 posts an image; their follow-up "@bot 看看" must not be dropped
        img_ev = _group_event([{"type": "image", "data": {"file": "a.png"}}], uid="20000001", gid=GID)
        img_ev["message_id"] = 30
        self.bridge._note_inbound_group_media(KEY, img_ev)
        self.queue(
            (_raw([_text("哈基米 看看")], 31, uid="20000001"), "member"),  # same sender within 65s
            (_raw([_text("哈基米 看看上面那张图")], 32, uid="20000002"), "member"),  # other sender + image cue
            (_raw([_text("哈基米 中午吃啥")], 33, uid="20000002"), "member"),  # other sender, unrelated
        )
        self.assertEqual(self.bridge.mark_covered(KEY, ["31", "32", "33"]), 1)
        self.assertEqual(self.queued_mids(), [31, 32])

        # Group forward card followed by a forward-cue question must not be dropped either
        fwd_ev = _group_event([{"type": "forward", "data": {"id": "fwd_99"}}], uid="20000003", gid=GID)
        fwd_ev["message_id"] = 34
        self.bridge._note_inbound_group_media(KEY, fwd_ev)
        self.queue((_raw([_text("哈基米 总结一下上面那个转发")], 35, uid="20000004"), "member"))
        self.assertEqual(self.bridge.mark_covered(KEY, ["35"]), 0)
        self.assertIn(35, self.queued_mids())

    def test_late_arriving_and_drain_next_covered_messages_are_dropped(self):
        class _FakeWS:
            closed = False
            def __init__(self):
                self.sent = []
            async def send_text(self, s):
                self.sent.append(s)

        self.bridge.client_ws = _FakeWS()
        # Message 40 is reported covered BEFORE arriving over WebSocket
        self.bridge.mark_covered(KEY, ["40", "41"])
        asyncio.run(self.bridge.handle_upstream_message(_raw([_text("哈基米晚到测试")], 40)))
        self.assertEqual(self.bridge.client_ws.sent, [])
        self.assertEqual(self.queued_mids(), [])
        self.assertEqual([s["plain_text"] for s in self.skipped], ["哈基米晚到测试"])

        # Message 41 enters the priority queue after mark_covered; drain_next must purge it
        self.queue((_raw([_text("哈基米滞后入队")], 41), "member"))
        asyncio.run(self.bridge.drain_next(KEY))
        self.assertEqual(self.bridge.client_ws.sent, [])
        self.assertEqual(self.queued_mids(), [])
        self.assertEqual([s["plain_text"] for s in self.skipped], ["哈基米晚到测试", "哈基米滞后入队"])

    def test_ignores_bad_ids_private_chats_and_expired_reports(self):
        self.queue((_raw([_text("哈基米在吗")], 11), "member"))
        self.assertEqual(self.bridge.mark_covered(KEY, ["11; DROP", "abc", None]), 0)
        self.assertEqual(self.bridge.mark_covered("dm:20000001", ["11"]), 0)
        self.assertEqual(self.bridge.mark_covered(KEY, "11"), 0)  # not a list
        self.assertEqual(self.queued_mids(), [11])

        self.bridge.mark_covered(KEY, ["12"])
        self.bridge.covered_mids[KEY]["12"] -= guard.COVERED_TTL_SECS + 1
        self.queue((_raw([_text("哈基米还在吗")], 12), "member"))
        self.assertEqual(self.bridge.purge_covered(KEY), 0)
        self.assertEqual(self.queued_mids(), [11, 12])

    def test_report_book_is_bounded(self):
        total = guard._COVERED_MAX_PER_SIGNAL + 10
        self.bridge.mark_covered(KEY, [str(i) for i in range(total)])
        self.assertEqual(len(self.bridge.covered_mids[KEY]), guard._COVERED_MAX_PER_SIGNAL)
        # Keeps the newest ids when a signal exceeds the per-signal cap
        self.assertIn(str(total - 1), self.bridge.covered_mids[KEY])
        self.assertNotIn("0", self.bridge.covered_mids[KEY])
        for start in range(0, guard.COVERED_MAX_PER_CHAT * 2, guard._COVERED_MAX_PER_SIGNAL):
            self.bridge.mark_covered(
                KEY, [str(i) for i in range(start, start + guard._COVERED_MAX_PER_SIGNAL)]
            )
        self.assertEqual(len(self.bridge.covered_mids[KEY]), guard.COVERED_MAX_PER_CHAT)


class _RecordingBridge(_FakeBridge):
    def __init__(self):
        super().__init__()
        self.events = []

    def mark_covered(self, chat_key, mids):
        self.events.append(("covered", chat_key, list(mids)))

    def schedule_chat_release(self, chat_key, silent=False):
        self.events.append(("release", chat_key))
        super().schedule_chat_release(chat_key, silent=silent)


class TestDoneSignalCarriesCovered(_IsolatedGuardTestCase):
    def setUp(self):
        super().setUp()
        saved = (guard.NAPCAT_TOKEN, guard.GUARD_WS_TOKEN)
        guard.NAPCAT_TOKEN, guard.GUARD_WS_TOKEN = "test-udp-secret", ""
        self.addCleanup(lambda: setattr(guard, "NAPCAT_TOKEN", saved[0]))
        self.addCleanup(lambda: setattr(guard, "GUARD_WS_TOKEN", saved[1]))

    def send(self, bridge, payload, signed=True):
        body = dict(payload, ts=time.time())
        if signed:
            body["sig"] = guard._sign_udp_payload(body, guard._udp_hmac_secret())
        guard.UDPDoneProtocol(bridge).datagram_received(json.dumps(body).encode(), ("127.0.0.1", 1))

    def test_covered_is_applied_before_the_release_drains_the_queue(self):
        b = _RecordingBridge()
        self.send(b, {"done_chat_key": KEY, "silent": False, "woke_model": True, "covered_mids": ["5", "6"]})
        self.assertEqual(b.events, [("covered", KEY, ["5", "6"]), ("release", KEY)])

    def test_unsigned_covered_is_ignored(self):
        b = _RecordingBridge()
        self.send(b, {"done_chat_key": KEY, "covered_mids": ["5"]}, signed=False)
        self.assertEqual(b.events, [])

    def test_done_without_covered_only_releases(self):
        b = _RecordingBridge()
        self.send(b, {"done_chat_key": KEY, "silent": True})
        self.assertEqual(b.events, [("release", KEY)])


if __name__ == "__main__":
    unittest.main()
