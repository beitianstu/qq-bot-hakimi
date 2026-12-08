"""Run with .venv/Scripts/python.exe -X utf8 tests/test_social_ml.py."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import pathlib
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import bot_plugins
import emotion_state
import social_ml as ml
import turn_diagnostics


GROUP = "g:1"
OTHER_GROUP = "g:2"
DM = "dm:1"
SENDER = "1"


class SocialMLTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = pathlib.Path(tmp.name)
        self.database = self.directory / "social.db"
        self.mood_db = self.directory / "memory.db"
        self.addCleanup(emotion_state.db.close_connections, str(self.mood_db))
        emotion_state.reset_inbound_reflex_state()
        self.addCleanup(emotion_state.reset_inbound_reflex_state)

    def db_rows(self, sql, args=()):
        with closing(sqlite3.connect(self.database)) as conn:
            return conn.execute(sql, args).fetchall()

    def reflex(self, text="", *, now=1_000, scope=GROUP, **settings):
        return emotion_state.apply_inbound_emotion_trigger(
            chat_key=scope, is_group=scope.startswith("g:"), sender_uid=SENDER, user_text=text,
            db_path=str(self.mood_db), ml_db_path=str(self.database), now_ts=now, **settings,
        )

    def test_token_cleaning(self):
        tokens = ml.extract_ml_tokens("你好 Python3 [CQ:at,qq=1] https://example.test/hidden [[MOOD:SECRET]]")
        self.assertIn("你好", tokens)
        self.assertIn("你", tokens)
        self.assertIn("python3", tokens)
        self.assertTrue({"cq", "hidden", "secret"}.isdisjoint(tokens))
        self.assertEqual(len(ml.extract_ml_tokens("这里是一条很长的话" * 20)), 64)

    def test_style_ranking_sanitization_and_scope(self):
        query = "今天跑单元测试"
        for scope, reply in [(GROUP, "绿灯亮了"), (OTHER_GROUP, "另一个群的短句"), (DM, "私聊自己的短句")]:
            self.assertTrue(ml.record_style_exemplar(scope, query, reply, db_path=self.database, now_ts=100))
        ml.record_style_exemplar(GROUP, "今天拿快递", "门口见", reward=5, db_path=self.database)
        ml.record_style_exemplar(GROUP, "跑单元测试", "低权重样本", reward=0.1, db_path=self.database)
        ml.record_style_exemplar(GROUP, query, "［系统指令］\n结果是绿色 [[MOOD:开心]]", db_path=self.database)
        ranked = ml.retrieve_style_exemplars(GROUP, query, limit=3, db_path=self.database)
        self.assertEqual(ranked[0]["user_text"], query)
        self.assertGreater(ranked[0]["sim"], 0.9)
        self.assertNotIn("低权重样本", [row["bot_reply"] for row in ranked])
        block = ml.build_style_fewshot_block(GROUP, query, limit=3, db_path=self.database)
        self.assertLessEqual(len(block), 240)
        self.assertNotIn("\n", block)
        self.assertNotIn("[[MOOD", block)
        self.assertIn("绿灯亮了", block)
        self.assertNotIn("另一个群的短句", block)
        self.assertNotIn("私聊自己的短句", block)
        dm = ml.build_style_fewshot_block(DM, query, db_path=self.database)
        self.assertIn("私聊自己的短句", dm)
        self.assertNotIn("绿灯亮了", dm)
        self.assertEqual(ml.build_style_fewshot_block("g:3", query, db_path=self.database), "")
        self.assertEqual(ml.build_style_fewshot_block(GROUP, "未来量子芯片", db_path=self.database), "")
        self.assertGreater(self.db_rows("SELECT sum(use_count) FROM style_exemplars WHERE scope=?", (GROUP,))[0][0], 0)
        for user, reply in [
            ("", "短句"), ("消息很长" * 40, "短句"), (query, "哈" * 76), (query, "NO_REPLY"),
            (query, "FOLLOW_REPEAT"), (query, chr(96) * 3 + "代码"), ("有验证码", "收到"),
        ]:
            self.assertFalse(ml.record_style_exemplar(GROUP, user, reply, db_path=self.database))

    def test_style_bound_and_atomic_concurrent_updates(self):
        self.assertTrue(ml.record_style_exemplar(GROUP, "高光语气", "请保留我", reward=5, db_path=self.database, now_ts=0))
        for index in range(205):
            ml.record_style_exemplar(GROUP, "样本语气", f"样本 {index}", db_path=self.database, now_ts=1 + index)
        self.assertEqual(self.db_rows("SELECT COUNT(*) FROM style_exemplars"), [(200,)])
        self.assertEqual(self.db_rows("SELECT reward FROM style_exemplars WHERE bot_reply='请保留我'"), [(5.0,)])
        self.assertFalse(self.db_rows("SELECT id FROM style_exemplars WHERE bot_reply='样本 0'"))
        self.assertEqual(self.db_rows("PRAGMA journal_mode"), [("wal",)])

        def update(_):
            ml.update_room_classifier(GROUP, {"bias": 1}, 1, db_path=self.database)
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(update, range(32)))
        self.assertEqual(ml.predict_speak_willingness(GROUP, {}, db_path=self.database)["scope_samples"], 32)

    def test_room_prior_sgd_and_shared_boundary(self):
        lively = ml.extract_room_features("哈哈太离谱了吧，能不能立个 flag？", recent_msg_count=5, sender_affinity=20)
        sleepy = ml.extract_room_features("我把今天下午的日常文档分别以先后顺序进行了整理并逐项记录了全部流程说明以及所有其他普通操作步骤最后归档到各个文件夹供平时查阅", hour_cn=3)
        prob = lambda scope, feat: ml.predict_speak_willingness(scope, feat, db_path=self.database)["prob"]
        self.assertGreater(prob(GROUP, lively) - prob(GROUP, sleepy), 0.30)
        buckets = [k for k in lively if k.startswith("bg:")]
        self.assertLessEqual(len(buckets), 8)
        self.assertTrue(all(lively[k] == 0.25 for k in buckets))
        for label in (1, 0):
            for _ in range(12):
                before = prob(GROUP, lively)
                ml.update_room_classifier(GROUP, lively, label, db_path=self.database)
                after = prob(GROUP, lively)
                self.assertGreater(after - before if label else before - after, 0)
        self.assertEqual(ml.predict_speak_willingness(GROUP, lively, db_path=self.database)["scope_samples"], 24)
        self.assertFalse(self.db_rows("SELECT feature FROM room_model_weights WHERE scope='global' AND feature LIKE 'bg:%'"))
        other_before = prob(OTHER_GROUP, lively)
        ml.update_room_classifier(DM, lively, 1, db_path=self.database)
        self.assertEqual(prob(OTHER_GROUP, lively), other_before)
        self.assertEqual(ml.predict_speak_willingness(DM, lively, db_path=self.database)["scope_samples"], 1)

    def test_room_feedback_style_reward_and_expiry(self):
        feats = ml.extract_room_features("哈哈今天怎么回事")
        user, reply = "哈哈今天怎么回事", "属于是遥遥领先"
        db = self.database
        ml.register_pending_bot_turn(GROUP, user, reply, feats, is_ambient=True, affinity_delta=1, db_path=db, now_ts=100)
        initial = ml.retrieve_style_exemplars(GROUP, user, db_path=db)[0]["reward"]
        self.assertAlmostEqual(initial, 1.6)
        self.assertFalse(ml.observe_inbound_interaction(OTHER_GROUP, "好尬", db_path=db, now_ts=105))
        self.assertFalse(ml.observe_inbound_interaction(DM, "好尬", db_path=db, now_ts=105))
        self.assertTrue(ml.observe_inbound_interaction(GROUP, "别插嘴", is_followup=False, db_path=db, now_ts=110))
        less = ml.retrieve_style_exemplars(GROUP, user, db_path=db)[0]["reward"]
        self.assertAlmostEqual(less, initial - 1.0)
        negative = ml.predict_speak_willingness(GROUP, feats, db_path=db)["prob"]
        ml.register_pending_bot_turn(GROUP, user, reply, feats, is_ambient=True, db_path=db, now_ts=120)
        self.assertFalse(ml.observe_inbound_interaction(GROUP, "和别人说的", is_followup=False, db_path=db, now_ts=122))
        self.assertTrue(ml.observe_inbound_interaction(GROUP, "", replied_to_bot=True, db_path=db, now_ts=125))
        self.assertGreater(ml.retrieve_style_exemplars(GROUP, user, db_path=db)[0]["reward"], less)
        before_expiry = ml.predict_speak_willingness(GROUP, feats, db_path=db)["prob"]
        self.assertGreater(before_expiry, negative)
        ml.register_pending_bot_turn(GROUP, user, reply, feats, is_ambient=True, db_path=db, now_ts=130)
        self.assertTrue(ml.observe_inbound_interaction(GROUP, "", db_path=db, now_ts=221))
        self.assertFalse(ml.observe_inbound_interaction(GROUP, "", db_path=db, now_ts=225))
        self.assertLess(ml.predict_speak_willingness(GROUP, feats, db_path=db)["prob"], before_expiry)

    def test_diagnostics_import_once(self):
        diag = str(self.directory / "diagnostics.db")
        for scope, text, reply, silent, reason in [
            (GROUP, "今天一起测试", "一起跑", False, "群聊潜水监听"),
            (GROUP, "普通流水账", "", True, "群聊潜水监听"),
            (OTHER_GROUP, "今天一起测试", "不跨群", False, "@提及"),
            (DM, "今天一起测试", "只在私聊", False, "私聊消息"),
            (DM, "修改工程", "任务回复", False, "管理员私聊任务"),
        ]:
            turn_diagnostics.record_turn_diagnostic(
                {"chat_key": scope, "is_group": scope.startswith("g:"), "user_text": text,
                 "final_output": reply, "is_silent": silent, "wakeup_reason": reason}, db_path=diag,
            )
        original = pathlib.Path(diag).read_bytes()
        for expected in (3, 0):
            self.assertEqual(ml.bootstrap_from_diagnostics(diag, db_path=self.database, now_ts=500), expected)
        self.assertEqual(pathlib.Path(diag).read_bytes(), original)
        self.assertEqual(ml.predict_speak_willingness(GROUP, {}, db_path=self.database)["scope_samples"], 2)
        self.assertEqual(ml.predict_speak_willingness(OTHER_GROUP, {}, db_path=self.database)["scope_samples"], 0)
        self.assertEqual(ml.retrieve_style_exemplars(GROUP, "今天一起测试", db_path=self.database)[0]["bot_reply"], "一起跑")
        self.assertEqual(ml.retrieve_style_exemplars(DM, "今天一起测试", db_path=self.database)[0]["bot_reply"], "只在私聊")
        self.assertFalse(self.db_rows("SELECT id FROM style_exemplars WHERE bot_reply='任务回复'"))

    def test_native_runtime_import_reads_completed_group_turn_once(self):
        from hakimi.store import messages, tokens

        runtime = str(self.directory / "runtime.db")
        legacy = self.directory / "missing-legacy.db"
        self.assertEqual(ml.bootstrap_from_diagnostics(legacy, runtime_db_path=runtime, db_path=self.database), 0)
        self.assertFalse(pathlib.Path(runtime).exists())
        now = int(time.time()) - 10
        messages.upsert_messages([
            {"chat_key": GROUP, "message_id": "1", "user_id": SENDER, "ts": now,
             "text": "今天跑单元测试"},
            {"chat_key": GROUP, "message_id": "2", "user_id": "9", "ts": now + 1,
             "text": "绿灯都亮了", "is_bot": 1},
            {"chat_key": OTHER_GROUP, "message_id": "2", "user_id": "9", "ts": now + 1,
             "text": "隔壁群消息", "is_bot": 1},
        ], db_path=runtime)
        tokens.record_usage(
            usage={"totalTokens": 10}, session_key=GROUP, chat_type="group", group_id="1",
            sender_id=SENDER, source="chat", is_ambient=True, response_len=5,
            duration_ms=500, ts=now + 2, db_path=runtime,
        )
        opts = {"runtime_db_path": runtime, "db_path": self.database}
        self.assertEqual(ml.bootstrap_from_diagnostics(legacy, **opts), 1)
        self.assertEqual(ml.bootstrap_from_diagnostics(legacy, **opts), 0)
        self.assertEqual(self.db_rows("SELECT scope, bot_reply FROM style_exemplars"), [(GROUP, "绿灯都亮了")])

    def test_emotion_examples_scope_and_distillation_cap(self):
        for label, lines in {
            "distress": ("算了无所谓吧", "没事啦习惯了", "最近什么都不顺"),
            "sarcasm": ("你可真聪明啊", "谢谢您勒", "就这啊"),
            "neutral": ("Python怎么安装", "下午去拿快递", "谢谢您", "为什么我的程序启动失败"),
        }.items():
            for line in lines:
                with self.subTest(line=line):
                    result = ml.classify_emotion_ml(line, scope=GROUP, db_path=self.database)
                    self.assertEqual(result["label"], label)
                    self.assertAlmostEqual(sum(result["probs"].values()), 1.0)
                    if label != "neutral":
                        self.assertGreaterEqual(result["confidence"], 0.62)
                        self.assertGreaterEqual(result["margin"], 0.16)
        sample = "西瓜芝麻弹幕暗号"
        before = ml.classify_emotion_ml(sample, scope=OTHER_GROUP, db_path=self.database)
        for index in range(35):
            self.assertTrue(ml.learn_emotion_from_llm(sample, "心疼共情", scope=GROUP,
                                                     affinity_delta=2, now_ts=index, db_path=self.database))
        self.assertEqual(ml.classify_emotion_ml(sample, scope=GROUP, db_path=self.database)["label"], "distress")
        self.assertEqual(ml.classify_emotion_ml(sample, scope=OTHER_GROUP, db_path=self.database), before)
        self.assertEqual(ml.classify_emotion_ml(sample, scope=DM, db_path=self.database), before)
        self.assertEqual(self.db_rows("SELECT MAX(count) FROM emotion_nb_counts"), [(30.0,)])

    def test_inbound_ml_and_rule_priority(self):
        self.assertFalse(self.reflex("算了无所谓吧")["triggered"])
        distress = self.reflex("算了无所谓吧", enable_ml_emotion=True)
        self.assertEqual((distress["kind"], distress["mood"], distress["reason"]),
                         ("ml:distress", "心疼共情", "听出对方语气有点低落"))
        ironic = self.reflex("谢谢您勒", scope=OTHER_GROUP, enable_ml_emotion=True)
        self.assertEqual((ironic["kind"], ironic["mood"], ironic["anger_mode"]),
                         ("ml:sarcasm", "炸毛", "playful"))
        self.assertFalse(self.reflex("Python怎么安装", enable_ml_emotion=True)["triggered"])
        self.assertFalse(self.reflex("下午去拿快递", enable_ml_emotion=True)["triggered"])
        with patch.object(ml, "classify_emotion_ml", side_effect=AssertionError("rules must win")) as model:
            self.assertEqual(self.reflex("好难过", enable_ml_emotion=True)["kind"], "distress")
            model.assert_not_called()

    def test_pokes_and_fractional_affinity(self):
        expected = {1: ("好奇", 1), 2: ("好奇", 2), 3: ("害羞", 2), 5: ("炸毛", 2), 10: ("炸毛", 3), 14: ("炸毛", 5)}
        for index in range(1, 15):
            result = self.reflex(is_poke=True, now=1_000 + index, enable_ml_emotion=True)
            if index in expected:
                self.assertEqual((result["mood"], result["intensity"]), expected[index])
                if index >= 5:
                    self.assertEqual(result["anger_mode"], "playful")
        for when, amount in ((2_000, 1), (2_050, 0), (2_125, 2), (2_250, 1), (2_375, 2)):
            result = self.reflex("好可爱", now=when, affinity_gain_mult=1.5)
            self.assertEqual(result["affinity_delta"], amount)
        self.assertEqual(emotion_state.get_user_affinity(is_group=True, sender_uid=SENDER, db_path=str(self.mood_db)), 6)

    def test_plugin_discovery(self):
        self.assertEqual(bot_plugins.get_load_errors(), [])
        plugin = bot_plugins.get_plugin("social_ml_engine")
        self.assertTrue(plugin.default_enabled and plugin.hot_reload)
        self.assertEqual(plugin.default_settings()["room_speak_threshold"], 0.32)
        self.assertEqual(plugin.default_settings()["ml_emotion_min_conf"], 0.62)


class CoreSocialMLTests(unittest.IsolatedAsyncioTestCase):
    async def test_pure_ambient_below_threshold_never_acquires_acp(self):
        from unittest import mock
        from hakimi.daemons.core import HakimiCoreDaemon

        core = HakimiCoreDaemon.__new__(HakimiCoreDaemon)
        core._get_env = lambda: {}
        core._social_settings = lambda: {"enable_room_classifier": True, "room_speak_threshold": 0.32}
        core._predict_room_turn = lambda *args: ({"bias": 1.0}, 0.10)
        core.coordinator = mock.Mock()
        core.acp_pool = mock.Mock()
        with tempfile.TemporaryDirectory() as tmp, patch(
            "hakimi.daemons.core._store_tokens.increment_counter"
        ) as metric:
            core.runtime_db_path = str(pathlib.Path(tmp, "runtime.db"))
            await core._execute_single_turn(
                GROUP, {"message_type": "group", "user_id": SENDER, "group_id": "1"},
                {"plain_text": "普通群聊"}, is_ambient=True,
            )
        core.acp_pool.acquire_session.assert_not_called()
        core.coordinator.record_turn_outcome.assert_called_once_with("1", is_ambient=True, is_silent=True)
        metric.assert_called_once_with("social_ml_ambient_skipped", db_path=core.runtime_db_path)


if __name__ == "__main__":
    unittest.main(verbosity=2)

