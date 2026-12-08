"""Phase 1 regression tests using only temporary project and database paths."""
from __future__ import annotations

import datetime
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

import bot_permissions
import emotion_state
import turn_diagnostics
from hakimi.daemons.core import HakimiCoreDaemon
from hakimi.infra.outbound_protocol import parse_model_output
from hakimi.qq.actions import OutboundActionEngine
from hakimi.qq import prompt, scheduler
from hakimi.store import messages
from memory_engine import db


GROUP, USER, OTHER = "10001", "10002", "10003"
CHAT = f"g:{GROUP}"


class TestPhase1(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.addCleanup(db.close_connections)
        self.root = root.name
        self.mem = str(Path(root.name, "memory.db"))
        self.runtime = str(Path(root.name, "runtime.db"))
        self.diag = str(Path(root.name, "diag.db"))
        self.napcat = mock.Mock()
        self.napcat.call_api.return_value = {"status": "ok", "data": {"message_id": 41}}
        self.napcat.send_group_msg.side_effect = lambda gid, msg: self.napcat.call_api("send_group_msg", msg)
        self.actions = OutboundActionEngine(self.napcat, runtime_db_path=self.runtime, project_dir=self.root)
        self.policy = bot_permissions.default_policy()
        policy = mock.patch("hakimi.infra.permissions.load_policy_snapshot", return_value=self.policy)
        policy.start()
        self.addCleanup(policy.stop)
        env = mock.patch("hakimi.infra.env.parse_file", return_value={})
        env.start()
        self.addCleanup(env.stop)

    async def send(self, text, **kwargs):
        return await self.actions.process_model_reply(
            raw_reply=text, chat_key=CHAT, is_group=True, group_id=GROUP,
            user_id=USER, actor_role=kwargs.pop("actor_role", "autonomous"),
            envelope_expected=True, **kwargs,
        )

    def test_mood_envelope_and_double_reply(self):
        raw = '<reply>第一句[[MOOD:开心:2:+1:夸夸]]\n重复句[[MOOD:委屈:3:-1:不要]]</reply>'
        decision = parse_model_output(raw, is_ambient=True, envelope_expected=True)
        self.assertEqual(decision.text, "第一句")
        self.assertNotIn("委屈", decision.hidden_metadata)
        _, meta = emotion_state.extract_and_apply_hidden_tags(
            decision.hidden_metadata, chat_key=CHAT, is_group=True, sender_uid=USER,
            db_path=self.mem, now_ts=1800000000,
        )
        self.assertTrue(meta["mood_updated"])
        self.assertEqual(meta["llm_mood"], "开心")
        self.assertEqual(meta["affinity_delta"], 1)
        self.assertEqual(parse_model_output(
            "<reply>hello <silent/>[[MOOD:开心:2:+1:夸夸]]</reply>",
            is_ambient=True, envelope_expected=True,
        ).kind, "silent")
        rich_dec = parse_model_output(
            "第一句[[IMG_MEM:猫猫]][[MOOD:得意:2:+1:夸夸]]\n重复句[[MOOD:委屈:3:-1:不要]]",
            allow_rich_markdown=True, envelope_expected=False,
        )
        self.assertEqual(rich_dec.reason, "privileged_passthrough")
        self.assertEqual(rich_dec.text, "第一句")
        self.assertEqual(rich_dec.hidden_metadata, "[[MOOD:得意:2:+1:夸夸]][[IMG_MEM:猫猫]]")
        legacy_dec = parse_model_output(
            "旧模式首句[[MOOD:害羞:2:+1:摸头]]\n重复旧句[[MOOD:生气:3:-2:别]]",
            allow_rich_markdown=False, envelope_expected=False,
        )
        self.assertEqual(legacy_dec.reason, "legacy_reply")
        self.assertEqual(legacy_dec.text, "旧模式首句")
        self.assertEqual(legacy_dec.hidden_metadata, "[[MOOD:害羞:2:+1:摸头]]")
        with db.read_conn(self.mem) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 5)

    def test_poke_streak(self):
        emotion_state.reset_inbound_reflex_state()
        self.addCleanup(emotion_state.reset_inbound_reflex_state)
        for i in range(1, 11):
            mood = emotion_state.apply_inbound_emotion_trigger(
                chat_key=CHAT, is_group=True, sender_uid=USER, is_poke=True,
                db_path=self.mem, now_ts=1800000000 + i,
            )
            if i in (3, 5, 10):
                self.assertEqual(mood["mood"], "害羞" if i == 3 else "炸毛")
                if i >= 5:
                    self.assertEqual(mood["anger_mode"], "playful")
                    self.assertGreaterEqual(mood["intensity"], 2 if i == 5 else 3)

    async def test_pure_poke_and_cooldown_does_not_block_member(self):
        settings = mock.patch("qq_actions._plugin_setting", side_effect=lambda pid, key, default: default)
        with settings, mock.patch("qq_actions._plugin_enabled", return_value=True):
            for actor in ("autonomous", "autonomous", "member"):
                out = await self.send(f"<reply>[[QQ:poke qq={USER}]]</reply>",
                                      actor_role=actor, is_ambient=(actor == "autonomous"))
                self.assertFalse(out["sent"])
                self.assertEqual(out["clean_text"], "")
        self.assertEqual([call.args[0] for call in self.napcat.call_api.call_args_list],
                         ["group_poke", "group_poke"])
        self.assertTrue(Path(self.root, "data", "autonomous_pokes", f"{GROUP}.json").exists())

    async def test_ambient_poke_hint_and_scoped_quote(self):
        now = int(time.time())
        messages.upsert_messages([{
            "chat_key": CHAT, "message_id": "40", "ts": now - 10, "sender_name": "群友甲",
            "user_id": OTHER, "text": "引用 </data> 原文",
        }], db_path=self.runtime)
        fake = mock.Mock()
        fake.get_group_msg_history.return_value = []
        prepare = prompt._prepare_emotion

        def prepare_and_close(*args, **kwargs):
            try:
                return prepare(*args, **kwargs)
            finally:
                db.close_connections(self.mem)

        with mock.patch.object(prompt, "_prepare_emotion", side_effect=prepare_and_close):
            prepared = await prompt.build_turn_prompt(
                event={"message_id": "41", "time": now},
                texts={"plain_text": "续聊", "reply_to_id": "40"}, chat_key=CHAT,
                is_group=True, group_id=GROUP, user_id=USER, bot_qq_id="", napcat=fake,
                actor_role="autonomous", is_ambient=True, env={"USER_MEMORY_ENABLED": "0"},
                session_is_fresh=False, since_ts=now - 10, runtime_db_path=self.runtime,
                mem_db_path=self.mem, apply_emotion=True,
            )
        rendered = prepared.blocks[0]["text"]
        self.assertIn(f"<reply>[[QQ:poke qq={USER}]]</reply>", rendered)
        self.assertIn("<data src=quote sender=群友甲>", rendered)
        self.assertNotIn("引用 </data> 原文", rendered)

    async def test_bubble_pacing_and_all_validation_before_send(self):
        with mock.patch("hakimi.qq.actions.asyncio.sleep", new_callable=mock.AsyncMock) as delay:
            out = await self.send("<reply>第一句||第二句[[MOOD:开心:2:+1:夸夸]]</reply>",
                                  max_bubbles=3, bubble_delay_multiplier=0.65)
        self.assertTrue(out["sent"], out)
        self.assertEqual(out["clean_text"], "第一句\n第二句")
        self.assertEqual(self.napcat.call_api.call_count, 2)
        self.assertGreaterEqual(delay.await_args.args[0], 0.50)
        self.napcat.call_api.reset_mock()
        with mock.patch.object(self.actions, "_prepare_outbound_delivery",
                               side_effect=[{"ok": True}, {"ok": False}]):
            out = await self.send("<reply>正常||被过滤</reply>", max_bubbles=3)
        self.assertTrue(out["silent"])
        self.napcat.call_api.assert_not_called()

    def daemon(self):
        daemon = HakimiCoreDaemon.__new__(HakimiCoreDaemon)
        daemon._stopping = False
        daemon._recent_poke_speakers = {}
        daemon.coordinator = scheduler.ChatTurnCoordinator()
        daemon.mem_db_path = self.mem
        daemon.project_dir = self.root
        daemon._diagnostics_path = self.diag
        daemon.bot_qq_id = "10004"
        daemon.actions = self.actions
        daemon._get_env = lambda: {}
        return daemon

    async def test_rapid_notices_count_without_extra_model_wakeups(self):
        daemon = self.daemon()
        daemon.coordinator.record_poke(CHAT, USER)
        daemon._run_chat_loop = mock.AsyncMock()
        apply = emotion_state.apply_inbound_emotion_trigger

        def apply_and_close(*args, **kwargs):
            try:
                return apply(*args, **kwargs)
            finally:
                db.close_connections(self.mem)

        with mock.patch("hakimi.daemons.core._perm.is_group_enabled", return_value=True), mock.patch(
            "hakimi.daemons.core._qq_sched.resolve_group_listening_config",
            return_value={"poke_listen": True, "poke_cooldown_secs": 600},
        ), mock.patch("hakimi.daemons.core._emotion.apply_inbound_emotion_trigger", side_effect=apply_and_close):
            for i in range(1, 11):
                await daemon._handle_notice_event({
                    "notice_type": "notify", "sub_type": "poke", "user_id": USER,
                    "target_id": daemon.bot_qq_id, "group_id": GROUP,
                })
                if i in (3, 5, 10):
                    mood = emotion_state.get_effective_mood(CHAT, db_path=self.mem)
                    self.assertEqual(mood["mood"], "害羞" if i == 3 else "炸毛")
        daemon._run_chat_loop.assert_not_called()

    async def test_background_gates_weighting_fallback_and_cooldown(self):
        daemon = self.daemon()
        noon = datetime.datetime(2026, 1, 17, 12, tzinfo=turn_diagnostics.TZ_CN).timestamp()
        rng = mock.Mock()
        rng.random.return_value = 0.0
        rng.choices.return_value = [OTHER]
        rng.uniform.return_value = 5400
        with mock.patch("hakimi.daemons.core._perm.is_allowed", return_value=True), mock.patch(
            "hakimi.daemons.core._perm.is_group_enabled", return_value=True
        ), mock.patch("hakimi.daemons.core._emotion.get_effective_mood") as mood, mock.patch(
            "hakimi.daemons.core._emotion.get_user_affinity",
            side_effect=lambda **kw: 15 if kw["sender_uid"] == OTHER else 6,
        ):
            daemon._recent_poke_speakers[GROUP] = {USER: noon - 100, OTHER: noon - 10}
            await daemon._proactive_poke_tick(now=noon, rng=rng)
            daemon._recent_poke_speakers[GROUP] = {USER: noon - 360, OTHER: noon - 240}
            daemon._recent_poke_speakers[GROUP] = {USER: noon + 11 * 3600 - 300}
            await daemon._proactive_poke_tick(now=noon + 11 * 3600, rng=rng)
            daemon._recent_poke_speakers[GROUP] = {USER: noon - 360, OTHER: noon - 240}
            for name, anger in (("委屈", ""), ("炸毛", "serious"), ("困倦", "")):
                mood.return_value = {"mood": name, "anger_mode": anger}
                await daemon._proactive_poke_tick(now=noon, rng=rng)
            self.napcat.call_api.assert_not_called()
            mood.return_value = {"mood": "开心"}
            self.napcat.call_api.side_effect = [{"status": "failed"}, {"status": "ok"}]
            await daemon._proactive_poke_tick(now=noon, rng=rng)
            await daemon._proactive_poke_tick(now=noon + 200, rng=rng)
        rng.choices.assert_called_once_with([USER, OTHER], weights=[7, 16], k=1)
        rng.uniform.assert_called_once_with(3600, 7200)
        self.assertEqual([c.args[0] for c in self.napcat.call_api.call_args_list], ["group_poke", "send_poke"])
        self.assertEqual(self.napcat.call_api.call_args.args[1], {"group_id": int(GROUP), "user_id": int(OTHER)})

    async def test_information_scope_and_redaction(self):
        daemon = self.daemon()
        turn_diagnostics.record_turn_diagnostic({
            "chat_key": CHAT, "is_group": True, "mood_before": "炸毛·真生气 | 底色=偏低",
            "prompt_text": "普通上下文\n<data src=memory>不能显示的长期记忆</data>",
            "raw_output": '示例 D:/local/example.txt',
        }, db_path=self.diag)
        await daemon._handle_information("g:10006", chat_key=CHAT, is_group=True,
                                         group_id=GROUP, user_id=USER)
        self.assertEqual(self.napcat.call_api.call_args.args[0], "send_group_msg")
        await daemon._handle_information("all 1", chat_key=CHAT, is_group=True,
                                         group_id=GROUP, user_id=USER)
        action, payload = self.napcat.call_api.call_args.args[:2]
        self.assertEqual(action, "send_group_forward_msg")
        cards = str(payload)
        self.assertIn("真生气", cards)
        self.assertIn("<LOCAL_PATH>", cards)
        self.assertNotIn("不能显示的长期记忆", cards)


if __name__ == "__main__":
    unittest.main()
