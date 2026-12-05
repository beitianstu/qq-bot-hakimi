#!/usr/bin/env python3
"""Unit and regression tests for v2.1 memory hardening (Pre-L0 redaction, Schema v4,
anti-feedback firewall, causal taint, epoch tombstones, anti-echo recall, DLQ, budget
breaker, and read-only wiki export).
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
import time
import unittest
from unittest import mock

import chat_history
import token_usage
from memory_engine import (
    anti_feedback,
    consolidate,
    db,
    ingest,
    quality_gate,
    retrieve,
    wiki_export,
)


class MemoryV2HardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "memory.db")
        self.hist_db = os.path.join(self._tmp.name, "chat_history.db")
        self.usage_db = os.path.join(self._tmp.name, "token_usage.db")
        db.init_db(self.db_path)

    def tearDown(self) -> None:
        db.close_connections()
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # 1. Pre-L0 Secret Redaction & secure_delete
    # ------------------------------------------------------------------
    def test_pre_l0_redaction_preserves_urls_and_scrubs_secrets(self) -> None:
        raw = (
            "看这个视频 https://www.bilibili.com/video/BV1xx411c7mD "
            "我的 key 是 sk-proj1234567890abcdef 密码：myPass9988 "
            "手机号 13812345678 身份证 11010519900307123X"
        )
        red = quality_gate.redact_sensitive_text(raw)
        self.assertIn("https://www.bilibili.com/video/BV1xx411c7mD", red)
        self.assertNotIn("sk-proj1234567890abcdef", red)
        self.assertNotIn("myPass9988", red)
        self.assertNotIn("13812345678", red)
        self.assertNotIn("11010519900307123X", red)
        self.assertIn("[REDACTED:SECRET]", red)
        self.assertIn("[REDACTED:PHONE]", red)
        self.assertIn("[REDACTED:ID]", red)

    def test_ingest_and_chat_history_redact_before_persistence(self) -> None:
        now = int(time.time())
        ingest.record_message(
            chat_key="dm:10001",
            role="user",
            text="这是我的token: sk-abcdef1234567890 和手机号 13912345678 链接 https://example.com/a",
            sender_uid="10001",
            sender_name="Alice",
            is_group=False,
            ts=now,
            db_path=self.db_path,
        )
        with db.read_conn(self.db_path) as conn:
            row = conn.execute("SELECT text FROM raw_messages LIMIT 1").fetchone()
            self.assertIsNotNone(row)
            self.assertNotIn("sk-abcdef1234567890", row["text"])
            self.assertNotIn("13912345678", row["text"])
            self.assertIn("https://example.com/a", row["text"])

        # chat_history synthetic out: cleanup still matches redacted text
        chat_history.upsert_records(
            [
                {
                    "chat_key": "dm:10001",
                    "message_id": "out:1:1",
                    "ts": now,
                    "user_id": "999",
                    "sender_name": "Bot",
                    "is_bot": 1,
                    "text": "请勿泄露 sk-abcdef1234567890",
                    "source": "live",
                },
                {
                    "chat_key": "dm:10001",
                    "message_id": "12345678",
                    "ts": now + 1,
                    "user_id": "999",
                    "sender_name": "Bot",
                    "is_bot": 1,
                    "text": "请勿泄露 sk-abcdef1234567890",
                    "source": "live",
                },
            ],
            db_path=self.hist_db,
        )
        hconn = sqlite3.connect(self.hist_db)
        try:
            hrows = hconn.execute("SELECT message_id, text FROM messages").fetchall()
            self.assertEqual(len(hrows), 1)
            self.assertEqual(hrows[0][0], "12345678")
            self.assertNotIn("sk-abcdef1234567890", hrows[0][1])
            self.assertIn("[REDACTED:SECRET]", hrows[0][1])
        finally:
            hconn.close()

    # ------------------------------------------------------------------
    # 2. Schema v4 & Backfill Migration
    # ------------------------------------------------------------------
    def test_schema_v4_columns_and_secure_delete(self) -> None:
        with db.read_conn(self.db_path) as conn:
            self.assertEqual(db.get_meta(conn, "schema_version"), "4")
            sd = conn.execute("PRAGMA secure_delete;").fetchone()[0]
            self.assertEqual(int(sd), 1)
            mcols = {str(r[1]) for r in conn.execute("PRAGMA table_info(memories)").fetchall()}
            for col in (
                "polarity",
                "disclosure_policy",
                "evidence_origin",
                "valid_from",
                "valid_until",
                "distinct_sessions_json",
            ):
                self.assertIn(col, mcols)
            t_exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_tombstones'"
            ).fetchone()
            self.assertIsNotNone(t_exists)

    # ------------------------------------------------------------------
    # 3. Anti-Feedback Firewall (Pragmatics, Spans, Causal Taint, Tombstones)
    # ------------------------------------------------------------------
    def test_firewall_blocks_play_along_laundering_and_sarcasm_allows_open_qa(self) -> None:
        base_ts = int(time.time()) - 300
        # Case A: Bot jokes "养十只猫" -> User plays along -> MUST BE BLOCKED
        r_bot = ingest.record_message(
            chat_key="dm:20001",
            role="assistant",
            text="你平时养十只猫每天铲屎肯定累死了吧",
            sender_uid="bot",
            is_group=False,
            ts=base_ts,
            db_path=self.db_path,
        )
        r_user = ingest.record_message(
            chat_key="dm:20001",
            role="user",
            text="哈哈对啊要是真养十只猫我工资都不够买猫粮的",
            sender_uid="20001",
            sender_name="Alice",
            is_group=False,
            ts=base_ts + 5,
            db_path=self.db_path,
        )
        # Case B: Bot asks open question -> User gives concrete answer -> MUST BE ALLOWED
        r_open_q = ingest.record_message(
            chat_key="dm:20001",
            role="assistant",
            text="对了你平时喜欢吃什么菜呀？",
            sender_uid="bot",
            is_group=False,
            ts=base_ts + 20,
            db_path=self.db_path,
        )
        r_open_a = ingest.record_message(
            chat_key="dm:20001",
            role="user",
            text="我超级喜欢吃重庆麻辣火锅，每周必去一次",
            sender_uid="20001",
            sender_name="Alice",
            is_group=False,
            ts=base_ts + 25,
            db_path=self.db_path,
        )
        # Case C: Sarcastic doge cue -> blocked for stable
        r_sarc = ingest.record_message(
            chat_key="dm:20001",
            role="user",
            text="明天我就全款买法拉利去上班 [表情:狗头]",
            sender_uid="20001",
            sender_name="Alice",
            is_group=False,
            ts=base_ts + 35,
            db_path=self.db_path,
        )
        self.assertTrue(all(x["recorded"] for x in (r_bot, r_user, r_open_q, r_open_a, r_sarc)))

        def _fake_llm(_prompt: str):
            return {
                "window_handoff": {"summary": "聊了宠物和火锅", "open_threads": ""},
                "ops": [
                    {
                        "op": "add",
                        "owner_uid": "20001",
                        "scope_type": "dm",
                        "kind": "stable",
                        "category": "生活",
                        "text": "平时家里养了十只猫每天铲屎",
                        "keywords": ["十只猫", "铲屎"],
                        "importance": 3,
                        "pragmatic_mode": "literal_assertion",
                        "evidence_spans": [{"msg_id": r_user["msg_id"], "quote": "养十只猫"}],
                    },
                    {
                        "op": "add",
                        "owner_uid": "20001",
                        "scope_type": "dm",
                        "kind": "stable",
                        "category": "饮食",
                        "text": "非常喜欢吃重庆麻辣火锅，每周去一次",
                        "keywords": ["重庆麻辣火锅", "火锅"],
                        "importance": 3,
                        "pragmatic_mode": "literal_assertion",
                        "evidence_spans": [{"msg_id": r_open_a["msg_id"], "quote": "重庆麻辣火锅"}],
                    },
                    {
                        "op": "add",
                        "owner_uid": "20001",
                        "scope_type": "dm",
                        "kind": "stable",
                        "category": "消费",
                        "text": "明天要全款买法拉利去上班",
                        "keywords": ["法拉利"],
                        "importance": 3,
                        "pragmatic_mode": "literal_assertion",
                        "evidence_spans": [{"msg_id": r_sarc["msg_id"], "quote": "全款买法拉利"}],
                    },
                    {
                        "op": "add",
                        "owner_uid": "20001",
                        "scope_type": "dm",
                        "kind": "stable",
                        "category": "职业",
                        "text": "在火星宇航局担任首席火箭工程师",
                        "keywords": ["火星宇航局"],
                        "importance": 4,
                        "pragmatic_mode": "literal_assertion",
                        "evidence_spans": [{"msg_id": r_open_a["msg_id"], "quote": "火星宇航局"}],
                    },
                ],
                "relations": [],
                "profile_updates": [],
            }

        res = consolidate.consolidate_window(
            "dm:20001",
            db_path=self.db_path,
            llm_fn=_fake_llm,
            now_ts=base_ts + 60,
        )
        self.assertTrue(res["consolidated"])
        self.assertEqual(res["added"], 1)
        self.assertEqual(res["rejected"], 3)
        with db.read_conn(self.db_path) as conn:
            texts = [r[0] for r in conn.execute("SELECT text FROM memories WHERE status='active'").fetchall()]
            self.assertEqual(len(texts), 1)
            self.assertIn("重庆麻辣火锅", texts[0])

    def test_epoch_tombstone_blocks_replay_but_allows_future_real_life_update(self) -> None:
        t0 = 1760000000
        with db.write_tx(self.db_path) as conn:
            anti_feedback.record_false_claim_tombstone(
                conn,
                scope="dm:30001",
                owner_uid="30001",
                group_id="",
                fact_key="",
                text="家里养了十只橘猫",
                retracted_at_ts=t0,
                cause_event_uid="evt_deny",
                now=t0,
            )
            # Historical replay (event_ts <= t0) MUST be blocked even for user_spontaneous
            blk_old = anti_feedback.check_tombstone_block(
                conn,
                scope="dm:30001",
                owner_uid="30001",
                group_id="",
                fact_key="",
                text="家里养了十只橘猫",
                event_ts=t0 - 100,
                evidence_origin="user_spontaneous",
                pragmatic_mode="literal_assertion",
            )
            self.assertIsNotNone(blk_old)
            self.assertEqual(blk_old["reason"], "tombstone_historical_block")

            # Future low-trust echo (event_ts > t0) MUST still be blocked
            blk_low = anti_feedback.check_tombstone_block(
                conn,
                scope="dm:30001",
                owner_uid="30001",
                group_id="",
                fact_key="",
                text="家里养了十只橘猫",
                event_ts=t0 + 86400 * 30,
                evidence_origin="group_observed",
                pragmatic_mode="literal_assertion",
            )
            self.assertIsNotNone(blk_low)

            # Future explicit spontaneous user disclosure (event_ts > t0) MUST be allowed
            blk_new = anti_feedback.check_tombstone_block(
                conn,
                scope="dm:30001",
                owner_uid="30001",
                group_id="",
                fact_key="",
                text="家里养了十只橘猫",
                event_ts=t0 + 86400 * 120,
                evidence_origin="user_spontaneous",
                pragmatic_mode="literal_assertion",
            )
            self.assertIsNone(blk_new)

    def test_third_party_group_observed_confidence_capped(self) -> None:
        c_grp = anti_feedback.compute_capped_confidence(
            "group_observed", "user_stated", ["s1", "s2", "s3", "s4", "s5"]
        )
        c_inf = anti_feedback.compute_capped_confidence(
            "user_spontaneous", "model_inferred", ["s1", "s2", "s3"]
        )
        c_self = anti_feedback.compute_capped_confidence(
            "user_spontaneous", "user_stated", ["s1", "s2"]
        )
        self.assertLessEqual(c_grp, 0.65)
        self.assertLessEqual(c_inf, 0.50)
        self.assertAlmostEqual(c_self, 0.84, places=3)

    def test_group_transitive_laundering_blocked_and_real_update_allowed(self) -> None:
        t0 = 1760000000
        # Transitive group laundering: Member B jokes -> Owner A replies "对对对"
        ext_msgs = [
            {"id": 10, "role": "user", "sender_uid": "88888", "text": "小明平时养了十只猫", "ts": t0},
        ]
        owner_msg = {"id": 11, "role": "user", "sender_uid": "77777", "text": "对对对哈哈", "ts": t0 + 2}
        res_taint = anti_feedback.classify_causal_origin(
            candidate_text="小明平时养了十只猫",
            owner_uid="77777",
            pragmatic_mode="literal_assertion",
            cited_msgs=[owner_msg],
            window_messages=[*ext_msgs, owner_msg],
            recent_recalled_texts=[],
            recent_external_msgs=ext_msgs,
        )
        self.assertTrue(res_taint["tainted_echo"])

        # Real state update after bot mentions old city -> allowed via info gain!
        ext_city = [
            {"id": 20, "role": "assistant", "sender_uid": "bot", "text": "你现在住在上海对吧", "ts": t0 + 10},
        ]
        owner_city = {
            "id": 21,
            "role": "user",
            "sender_uid": "77777",
            "text": "对了下个月我要从上海搬去杭州工作了",
            "ts": t0 + 15,
        }
        res_upd = anti_feedback.classify_causal_origin(
            candidate_text="下个月从上海搬去杭州工作",
            owner_uid="77777",
            pragmatic_mode="literal_assertion",
            cited_msgs=[owner_city],
            window_messages=[*ext_city, owner_city],
            recent_recalled_texts=["目前住在上海"],
            recent_external_msgs=ext_city,
        )
        self.assertFalse(res_upd["tainted_echo"])

    # ------------------------------------------------------------------
    # 4. Anti-Echo, Disclosure Policy, Anaphora Fast-Path & FTS5 Wiki
    # ------------------------------------------------------------------
    def test_retrieval_disclosure_policy_cooldown_anaphora_and_fts_wiki(self) -> None:
        now = int(time.time())
        with db.write_tx(self.db_path) as conn:
            # Implicit-only allergy memory
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "keywords_json, importance, proof_count, occurred_at, last_mentioned_ts, last_recalled_ts, "
                "status, created_at, updated_at, polarity, disclosure_policy, evidence_origin) "
                "VALUES ('m_allergy', 'dm:40001', '40001', '', 'stable', '饮食', '', '对花生和海鲜严重过敏不能碰', "
                "'[\"花生\",\"海鲜\",\"过敏\"]', 5, 2, '2026-11-01', ?, 0, 'active', ?, ?, 'allergy', 'implicit_only', 'user_spontaneous')",
                (now - 3600, now - 3600, now - 3600),
            )
            # On-request-only private memory
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "keywords_json, importance, proof_count, occurred_at, last_mentioned_ts, last_recalled_ts, "
                "status, created_at, updated_at, polarity, disclosure_policy, evidence_origin) "
                "VALUES ('m_private', 'dm:40001', '40001', '', 'episodic', '情感', '', '去年秋天分手后很难过了一段时间', "
                "'[\"分手\",\"难过\"]', 3, 1, '2026-10-01', ?, 0, 'active', ?, ?, 'affirmative', 'on_request_only', 'user_spontaneous')",
                (now - 3600, now - 3600, now - 3600),
            )
            # Open thread for anaphora fast-path
            conn.execute(
                "INSERT INTO session_handoffs(window_id, chat_key, scope, msg_start_id, msg_end_id, summary, open_threads, created_at) "
                "VALUES ('w_anaph', 'dm:40001', 'dm:40001', 1, 5, '聊了周末聚餐', '推荐了西湖边一家叫山外山的杭帮菜馆', ?)",
                (now - 600,),
            )
            db.rebuild_fts_index(conn)

        # Direct query for allergy renders implicit_only hint
        rec_allergy = retrieve.build_recall_blocks(
            sender_id="40001",
            query="今晚聚餐吃花生海鲜怎么样",
            is_group=False,
            db_path=self.db_path,
            now_ts=now,
        )
        self.assertIn("隐式遵守·勿主动提及", rec_allergy["l2_block"])

        # Anaphora query with no direct keyword hits pulls open_threads fast-path
        rec_anaph = retrieve.build_recall_blocks(
            sender_id="40001",
            query="上次说的那个地方叫啥来着",
            is_group=False,
            db_path=self.db_path,
            now_ts=now,
        )
        self.assertTrue(rec_anaph["gate_info"].get("anaphora_open_threads"))
        self.assertIn("山外山", rec_anaph["l2_block"])

        # FTS5-backed query_wiki_page returns matching active DM memory and logs recall_trace
        wk = retrieve.query_wiki_page(
            "花生过敏",
            is_group=False,
            user_id="40001",
            db_path=self.db_path,
        )
        self.assertEqual(len(wk["items"]), 1)
        self.assertEqual(wk["items"][0]["id"], "m_allergy")
        with db.read_conn(self.db_path) as conn:
            tr_cnt = conn.execute(
                "SELECT COUNT(*) FROM recall_traces WHERE chat_key = 'dm:40001' AND gate_info_json LIKE '%wiki_lookup%'"
            ).fetchone()[0]
            self.assertGreaterEqual(tr_cnt, 1)

    # ------------------------------------------------------------------
    # 5. Triple-Bound Flush, Repeat Folding, Poison-Pill DLQ, Budget Breaker & Wiki Export
    # ------------------------------------------------------------------
    def test_triple_bound_flush_and_repeat_chain_folding(self) -> None:
        now = int(time.time())
        for i in range(21):
            ingest.record_message(
                chat_key="g:50001",
                role="user",
                text=f"今天群里讨论第{i}个方案，大家都很认真在推进",
                sender_uid=str(50010 + (i % 3)),
                sender_name="群友",
                is_group=True,
                group_id="50001",
                ts=now - 10 + (i % 5),
                db_path=self.db_path,
                dedup_window_secs=0,
            )
        # Idle is only 5s (< 10m), yet max_pending_msgs=20 triggers flush!
        ready = ingest.find_idle_windows(
            db_path=self.db_path,
            idle_mins=10.0,
            now_ts=now,
            max_pending_msgs=20,
        )
        self.assertIn("g:50001", ready)

        # Repeat-chain folding
        spam = [
            {"id": i, "role": "user", "sender_uid": str(i), "text": "确实+1"}
            for i in range(1, 6)
        ]
        folded = anti_feedback.collapse_repeat_chain_messages(spam)
        self.assertEqual(len(folded), 1)
        self.assertIn("×5", folded[0]["text"])

    def test_poison_pill_dlq_unblocks_cursor(self) -> None:
        now = int(time.time())
        r1 = ingest.record_message(
            chat_key="dm:60001",
            role="user",
            text="这是一条会导致上游安全拦截的毒丸消息测试内容",
            sender_uid="60001",
            is_group=False,
            ts=now - 20,
            db_path=self.db_path,
        )
        r2 = ingest.record_message(
            chat_key="dm:60001",
            role="user",
            text="我最喜欢喝冰美式咖啡，每天早上都要来一杯",
            sender_uid="60001",
            is_group=False,
            ts=now - 10,
            db_path=self.db_path,
        )
        # Simulate 4 consecutive failures (bisects 2 -> 1 -> quarantines poison row r1)
        last_res = {}
        for step in range(5):
            last_res = consolidate.consolidate_window(
                "dm:60001",
                db_path=self.db_path,
                llm_fn=lambda _p: None,
                now_ts=now + step * 1000,
                respect_backoff=False,
            )
            if last_res.get("reason") == "dlq_quarantined":
                break
        self.assertEqual(last_res.get("reason"), "dlq_quarantined")
        self.assertEqual(last_res.get("quarantined_msg_id"), r1["msg_id"])

        # Subsequent healthy message r2 now consolidates cleanly!
        ok_res = consolidate.consolidate_window(
            "dm:60001",
            db_path=self.db_path,
            llm_fn=lambda _p: {
                "window_handoff": {"summary": "喜欢喝冰美式", "open_threads": ""},
                "ops": [
                    {
                        "op": "add",
                        "owner_uid": "60001",
                        "scope_type": "dm",
                        "kind": "stable",
                        "category": "饮食",
                        "text": "每天早上喜欢喝冰美式咖啡",
                        "keywords": ["冰美式", "咖啡"],
                        "importance": 3,
                    }
                ],
                "relations": [],
                "profile_updates": [],
            },
            now_ts=now + 6000,
        )
        self.assertTrue(ok_res["consolidated"])
        self.assertEqual(ok_res["added"], 1)
        with db.read_conn(self.db_path) as conn:
            d1 = conn.execute("SELECT distilled FROM raw_messages WHERE id = ?", (r1["msg_id"],)).fetchone()[0]
            d2 = conn.execute("SELECT distilled FROM raw_messages WHERE id = ?", (r2["msg_id"],)).fetchone()[0]
            self.assertEqual(d1, db.RAW_DISTILLED_DLQ)
            self.assertEqual(d2, db.RAW_DISTILLED_DONE)

    def test_daily_token_budget_circuit_breaker_and_readonly_wiki_export(self) -> None:
        now = int(time.time())
        token_usage.record_usage(
            source="memory_extract",
            usage={"input_tokens": 10000, "output_tokens": 2000, "total_tokens": 12000},
            ts=now,
            db_path=self.usage_db,
        )
        used = token_usage.get_daily_source_tokens(
            ("memory_extract", "memory_sleep"), db_path=self.usage_db
        )
        self.assertEqual(used, 12000)

        ingest.record_message(
            chat_key="dm:70001",
            role="user",
            text="我最近在准备软件工程毕业设计，计划明年五月答辩",
            sender_uid="70001",
            is_group=False,
            ts=now,
            db_path=self.db_path,
        )
        with mock.patch.dict(os.environ, {"MEMORY_DAILY_TOKEN_BUDGET": "10000", "TOKEN_USAGE_DB": self.usage_db}):
            res = consolidate.consolidate_window("dm:70001", db_path=self.db_path, now_ts=now + 5)
            self.assertFalse(res["consolidated"])
            self.assertEqual(res["reason"], "daily_budget_exceeded")

        # Read-only wiki export + dirty-file guard
        with db.write_tx(self.db_path) as conn:
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "keywords_json, importance, proof_count, occurred_at, last_mentioned_ts, last_recalled_ts, "
                "status, created_at, updated_at, source_event_ids_json) "
                "VALUES ('m_exp', 'user_public', '70001', '', 'stable', '饮食', '', '喜欢无糖乌龙茶', "
                "'[\"乌龙茶\"]', 3, 1, '2026-11-16', ?, 0, 'active', ?, ?, '[\"evt_abc123\"]')",
                (now, now, now),
            )
        wiki_dir = os.path.join(self._tmp.name, "wiki_out")
        exp1 = wiki_export.export_readonly_wiki(wiki_dir, db_path=self.db_path)
        self.assertEqual(len(exp1["written"]), 1)
        out_file = exp1["written"][0]
        with open(out_file, "r", encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("generated_sha256:", content)
        self.assertIn("ledger://evt_abc123", content)

        # Re-export unchanged -> unchanged
        exp2 = wiki_export.export_readonly_wiki(wiki_dir, db_path=self.db_path)
        self.assertEqual(len(exp2["unchanged"]), 1)

        # Simulate human edit -> MUST skip instead of clobbering!
        with open(out_file, "a", encoding="utf-8") as fh:
            fh.write("\n- 人工手写补充笔记\n")
        exp3 = wiki_export.export_readonly_wiki(wiki_dir, db_path=self.db_path)
        self.assertEqual(len(exp3["skipped_dirty"]), 1)
        with open(out_file, "r", encoding="utf-8") as fh:
            self.assertIn("人工手写补充笔记", fh.read())


if __name__ == "__main__":
    unittest.main()
