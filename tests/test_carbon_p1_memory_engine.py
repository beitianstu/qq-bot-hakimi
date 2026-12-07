#!/usr/bin/env python3
"""Unit tests for Carbon P1 Memory Engine V3 fixes (Anti-Friendly-Fire, CAS & 5k-50k Scalability).

Covers all 6 fixes:
  1. [表情:捂脸] / [表情:偷笑] friendly-fire + narrowed directional window_has_sarcasm_contamination (P1-1a)
  2. Disabled coarse allow_bucket_only=True in 'never' cascade while preserving paraphrase scrubbing (P1-1b)
  3. Preserving funny "过敏" QQ group nicknames in ingest.py while still blocking 'never'/tombstones/PII (P1-1c)
  4. Clause-level false/fake/瞎说的/胡说的 handling in firewall.py (P1-1d)
  5. Moving heavy nickname checks out of write_tx in ingest.py + optimistic CAS in ledger.py (P1-1e)
  6. 5k-50k scalability (_load_known_groups, stratified Channel C, per-chat sleep_cycle) & zero-cycle
     register_token_recorder hook + AST Architecture B DAG invariant check (P1-1f).
"""

from __future__ import annotations

import ast
import datetime
import json
import os
import sqlite3
import tempfile
import time
import unittest
from unittest import mock

from memory_engine import (
    consolidate,
    db,
    embedder,
    firewall,
    ingest,
    ledger,
    retrieve,
    sleep as sleep_mod,
    wiki,
)


class _CarbonP1Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="carbon_p1_mem_")
        self.db_path = os.path.join(self._tmpdir.name, "memory.db")
        db.init_db(self.db_path)
        retrieve.clear_session_state()

    def tearDown(self) -> None:
        retrieve.clear_session_state()
        db.close_connections(self.db_path)
        self._tmpdir.cleanup()


class TestFix1SarcasmAndWindowContamination(_CarbonP1Base):
    """P1-1a: Remove 捂脸/偷笑 false positives & narrow directional sarcasm bubble window."""

    def test_wulian_and_touxiao_sincere_statements_pass_firewall(self) -> None:
        msgs = [
            {
                "id": 1,
                "role": "user",
                "sender_uid": "1001",
                "text": "我下个月要考研了还没复习完[表情:捂脸]",
                "ts": 1000,
            },
            {
                "id": 2,
                "role": "user",
                "sender_uid": "1001",
                "text": "我对芒果严重过敏上次误吃进医院了[表情:捂脸]",
                "ts": 1020,
            },
            {
                "id": 3,
                "role": "user",
                "sender_uid": "1001",
                "text": "其实我周末偷偷去学了烘焙[表情:偷笑]",
                "ts": 1040,
            },
        ]
        by_id = {m["id"]: m for m in msgs}

        for m, cand, quote in (
            (msgs[0], "下个月要考研还没复习完", "我下个月要考研了还没复习完"),
            (msgs[1], "对芒果严重过敏上次误吃进医院", "我对芒果严重过敏上次误吃进医院了"),
            (msgs[2], "周末去学了烘焙", "我周末偷偷去学了烘焙"),
        ):
            self.assertFalse(firewall.detect_sarcasm_cue(m["text"]))
            self.assertFalse(firewall.has_whole_message_disqualifier(m["text"]))
            span = firewall.verify_evidence_spans(
                [{"msg_id": m["id"], "quote": quote}],
                by_id,
                "1001",
                candidate_text=cand,
                window_messages=msgs,
            )
            self.assertTrue(span["verified"], f"span failed for {cand}: {span}")
            self.assertFalse(span["has_sarcasm_cue"], f"false sarcasm for {cand}")
            verdict = firewall.evaluate_write_firewall(
                None,
                op_type="add",
                op={"evidence_spans": [{"msg_id": m["id"], "quote": quote}]},
                target_scope="user_public",
                owner_uid="1001",
                kind="stable",
                text=cand,
                messages_by_id=by_id,
                window_messages=msgs,
            )
            self.assertTrue(verdict["allowed"], f"verdict blocked for {cand}: {verdict}")

        # Genuine sarcasm cues MUST still be detected
        for sarc_txt in (
            "我是火星首富[表情:狗头]",
            "明天买下地球[表情:滑稽]",
            "我一天睡25小时[表情:斜眼笑]",
            "我是外星人[表情:doge]",
            "哈哈开玩笑的",
            "我在反串呢",
            "正话反说反话啦",
            "纯瞎编的",
            "I am Batman /s",
        ):
            self.assertTrue(firewall.detect_sarcasm_cue(sarc_txt), f"missed sarcasm cue: {sarc_txt}")

    def test_distant_doge_does_not_poison_sincere_message(self) -> None:
        # [狗头] 100s and 6 bubbles earlier MUST NOT poison a sincere message
        win = [
            {"id": 1, "role": "user", "sender_uid": "1001", "text": "[表情:狗头]", "ts": 1000},
            {"id": 2, "role": "user", "sender_uid": "2002", "text": "哈哈哈哈笑死", "ts": 1020},
            {"id": 3, "role": "user", "sender_uid": "3003", "text": "聊点正经的吧", "ts": 1040},
            {"id": 4, "role": "user", "sender_uid": "2002", "text": "大家考研复习怎么样", "ts": 1060},
            {"id": 5, "role": "user", "sender_uid": "3003", "text": "数学还没刷完", "ts": 1080},
            {"id": 6, "role": "user", "sender_uid": "2002", "text": "英语作文好难", "ts": 1090},
            {"id": 7, "role": "user", "sender_uid": "1001", "text": "我下个月要考研了还没复习完", "ts": 1100},
        ]
        by_id = {m["id"]: m for m in win}
        span = firewall.verify_evidence_spans(
            [{"msg_id": 7, "quote": "我下个月要考研了还没复习完"}],
            by_id,
            "1001",
            candidate_text="下个月要考研还没复习完",
            window_messages=win,
        )
        self.assertTrue(span["verified"])
        self.assertFalse(span["has_sarcasm_cue"])

        # Same speaker, 1 bubble later, but 90s later (>45s) MUST NOT poison
        win_slow = [
            {"id": 10, "role": "user", "sender_uid": "1001", "text": "我下个月要考研了", "ts": 2000},
            {"id": 11, "role": "user", "sender_uid": "1001", "text": "[表情:狗头]", "ts": 2090},
        ]
        span_slow = firewall.verify_evidence_spans(
            [{"msg_id": 10, "quote": "我下个月要考研了"}],
            {m["id"]: m for m in win_slow},
            "1001",
            candidate_text="下个月要考研",
            window_messages=win_slow,
        )
        self.assertFalse(span_slow["has_sarcasm_cue"])

        # Different speaker's immediate [狗头] MUST NOT poison speaker 1001's sincere message
        win_other = [
            {"id": 20, "role": "user", "sender_uid": "1001", "text": "我下个月要考研了", "ts": 3000},
            {"id": 21, "role": "user", "sender_uid": "2002", "text": "[表情:狗头]", "ts": 3003},
        ]
        span_other = firewall.verify_evidence_spans(
            [{"msg_id": 20, "quote": "我下个月要考研了"}],
            {m["id"]: m for m in win_other},
            "1001",
            candidate_text="下个月要考研",
            window_messages=win_other,
        )
        self.assertFalse(span_other["has_sarcasm_cue"])

    def test_immediate_same_speaker_followup_and_setup_still_caught(self) -> None:
        # Follow-up within 2 bubbles & 30s
        win_fu = [
            {"id": 30, "role": "user", "sender_uid": "1001", "text": "我刚全款买了三颗火星", "ts": 4000},
            {"id": 31, "role": "user", "sender_uid": "2002", "text": "真的假的", "ts": 4010},
            {"id": 32, "role": "user", "sender_uid": "1001", "text": "[表情:狗头]", "ts": 4025},
        ]
        by_id_fu = {m["id"]: m for m in win_fu}
        verdict = firewall.evaluate_write_firewall(
            None,
            op_type="add",
            op={"evidence_spans": [{"msg_id": 30, "quote": "刚全款买了三颗火星"}]},
            target_scope="user_public",
            owner_uid="1001",
            kind="stable",
            text="全款买了三颗火星",
            messages_by_id=by_id_fu,
            window_messages=win_fu,
        )
        self.assertFalse(verdict["allowed"])
        self.assertEqual(verdict["reason"], "sarcasm_cue_detected")

        # Immediate explicit joke setup 1 bubble & <=20s BEFORE claim
        win_setup = [
            {"id": 40, "role": "user", "sender_uid": "1001", "text": "哈哈开个玩笑", "ts": 5000},
            {"id": 41, "role": "user", "sender_uid": "1001", "text": "我其实是火星国王", "ts": 5012},
        ]
        span_setup = firewall.verify_evidence_spans(
            [{"msg_id": 41, "quote": "我其实是火星国王"}],
            {m["id"]: m for m in win_setup},
            "1001",
            candidate_text="是火星国王",
            window_messages=win_setup,
        )
        self.assertTrue(span_setup["has_sarcasm_cue"])


class TestFix2NeverCascadeNoBucketFriendlyFire(_CarbonP1Base):
    """P1-1b: Disable coarse allow_bucket_only=True while preserving concrete paraphrase scrubbing."""

    def test_never_hospitalization_preserves_unrelated_medical_but_scrubs_paraphrase(self) -> None:
        now = db.now_ts()
        with db.write_tx(self.db_path) as conn:
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "keywords_json, importance, proof_count, status, created_at, updated_at, disclosure_policy) "
                "VALUES "
                "('m_never_hosp', 'dm:1001', '1001', '', 'stable', '健康', 'health.chemo', "
                " '去年因为胃癌住院做过化疗', '[\"胃癌\",\"住院\",\"化疗\"]', 5, 1, 'active', ?, ?, 'never'),"
                "('m_pub_allergy', 'user_public', '1001', '9001', 'stable', '饮食', 'diet.peanut', "
                " '对花生严重过敏', '[\"花生\",\"过敏\"]', 4, 2, 'active', ?, ?, 'implicit_only'),"
                "('m_pub_eye', 'user_public', '1001', '9001', 'stable', '健康', 'health.lasik', "
                " '刚做完近视手术恢复得很好', '[\"近视手术\"]', 3, 1, 'active', ?, ?, 'normal'),"
                "('m_paraphrase', 'user_public', '1001', '9001', 'stable', '健康', 'health.other', "
                " '之前胃癌住院化疗过一阵子', '[\"胃癌\",\"化疗\"]', 4, 1, 'active', ?, ?, 'normal')",
                (now, now, now, now, now, now, now, now),
            )
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "keywords_json, importance, proof_count, status, created_at, updated_at, disclosure_policy) "
                "VALUES "
                "('m_never_sal', 'dm:1001', '1001', '', 'stable', '财务', 'fin.salary', "
                " '目前月薪五万元', '[\"月薪\"]', 4, 1, 'active', ?, ?, 'never'),"
                "('m_pub_mortgage', 'user_public', '1001', '9001', 'stable', '生活', 'fin.mortgage', "
                " '每月还房贷三千块', '[\"房贷\"]', 3, 1, 'active', ?, ?, 'normal')",
                (now, now, now, now),
            )
            conn.execute(
                "INSERT INTO profiles(profile_key, scope, entity_id, nicknames_json, summary, updated_at, profile_updated_at) "
                "VALUES ('user_public:1001', 'user_public', '1001', '[\"小明\"]', "
                " '对花生过敏，去年胃癌住院做过化疗，每月还房贷三千块', ?, ?)",
                (now, now),
            )

        with db.read_conn(self.db_path) as rconn:
            plan = ledger.plan_never_scrub_actions(
                rconn,
                [
                    ("m_never_hosp", "1001", "dm:1001", "去年因为胃癌住院做过化疗", "health.chemo"),
                    ("m_never_sal", "1001", "dm:1001", "目前月薪五万元", "fin.salary"),
                ],
            )
        ledger.apply_never_scrub_actions(self.db_path, plan, now_ts=now + 1)

        with db.read_conn(self.db_path) as conn:
            policies = {
                r["id"]: r["disclosure_policy"]
                for r in conn.execute("SELECT id, disclosure_policy FROM memories").fetchall()
            }
            prof_sum = conn.execute(
                "SELECT summary FROM profiles WHERE profile_key = 'user_public:1001'"
            ).fetchone()["summary"]

        # Unrelated same-bucket public facts MUST be preserved!
        self.assertEqual(policies["m_pub_allergy"], "implicit_only")
        self.assertEqual(policies["m_pub_eye"], "normal")
        self.assertEqual(policies["m_pub_mortgage"], "normal")
        # Genuine paraphrase of the 'never' fact MUST still be upgraded to 'never'!
        self.assertEqual(policies["m_paraphrase"], "never")
        # Profile summary scrubs ONLY the actual 'never' clause while preserving unrelated clauses
        self.assertNotIn("化疗", prof_sum)
        self.assertNotIn("胃癌", prof_sum)
        self.assertIn("花生过敏", prof_sum)
        self.assertIn("房贷", prof_sum)


class TestFix3AllergyNicknamesPreserved(_CarbonP1Base):
    """P1-1c: Funny '过敏' QQ group nicknames preserved unless matching 'never'/tombstone/PII."""

    def test_funny_allergy_nicknames_preserved_and_never_or_tombstone_still_blocked(self) -> None:
        now = db.now_ts()
        # Seed existing profile with prior nicknames & summary to ensure multi-nick/cross-field
        # checks don't kill standalone funny "过敏" nicknames either.
        with db.write_tx(self.db_path) as conn:
            conn.execute(
                "INSERT INTO profiles(profile_key, scope, entity_id, nicknames_json, relationship, summary, updated_at) "
                "VALUES ('user_public:2001', 'user_public', '2001', '[\"阿明\",\"小明\"]', '熟人', '喜欢打羽毛球', ?)",
                (now - 100,),
            )

        for idx, nick in enumerate(("芒果过敏患者", "酒精过敏星人", "对上班过敏")):
            uid = str(2001 + idx)
            res = ingest.record_message(
                chat_key="g:9001",
                role="user",
                text=f"今天天气不错啊第{idx}条消息",
                sender_uid=uid,
                sender_name=nick,
                is_group=True,
                group_id="9001",
                ts=now + idx,
                db_path=self.db_path,
            )
            self.assertTrue(res["recorded"])
            with db.read_conn(self.db_path) as conn:
                raw_row = conn.execute(
                    "SELECT sender_name FROM raw_messages WHERE id = ?", (res["msg_id"],)
                ).fetchone()
                prof_row = conn.execute(
                    "SELECT nicknames_json FROM profiles WHERE profile_key = ?",
                    (f"user_public:{uid}",),
                ).fetchone()
            self.assertEqual(raw_row["sender_name"], nick)
            self.assertIn(nick, db.json_loads_safe(prof_row["nicknames_json"], []))

        # Nickname matching an active 'never' spec MUST still be stripped
        with db.write_tx(self.db_path) as conn:
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "status, created_at, updated_at, disclosure_policy) "
                "VALUES ('m_nv_mango', 'dm:3001', '3001', '', 'stable', '健康', 'health.mango', "
                " '对芒果严重过敏', 'active', ?, ?, 'never')",
                (now, now),
            )
        res_nv = ingest.record_message(
            chat_key="g:9001",
            role="user",
            text="大家好我是新来的群友",
            sender_uid="3001",
            sender_name="芒果过敏患者",
            is_group=True,
            group_id="9001",
            ts=now + 10,
            db_path=self.db_path,
        )
        self.assertTrue(res_nv["recorded"])
        with db.read_conn(self.db_path) as conn:
            raw_nv = conn.execute(
                "SELECT sender_name FROM raw_messages WHERE id = ?", (res_nv["msg_id"],)
            ).fetchone()
            prof_nv = conn.execute(
                "SELECT nicknames_json FROM profiles WHERE profile_key = 'user_public:3001'"
            ).fetchone()
        self.assertEqual(raw_nv["sender_name"], "")
        self.assertNotIn("芒果过敏患者", db.json_loads_safe(prof_nv["nicknames_json"], []))

        # Nickname matching an active tombstone MUST still be stripped
        with db.write_tx(self.db_path) as conn:
            conn.execute(
                "INSERT INTO memory_tombstones(scope, owner_uid, group_id, fact_key, normalized_text, "
                "retracted_at_ts, reason, created_at) "
                "VALUES ('user_public', '3002', '', 'health.mango', '对芒果过敏', ?, 'user_denied', ?)",
                (now, now),
            )
        res_tb = ingest.record_message(
            chat_key="g:9001",
            role="user",
            text="大家好我也是群友",
            sender_uid="3002",
            sender_name="芒果过敏患者",
            is_group=True,
            group_id="9001",
            ts=now + 11,
            db_path=self.db_path,
        )
        with db.read_conn(self.db_path) as conn:
            raw_tb = conn.execute(
                "SELECT sender_name FROM raw_messages WHERE id = ?", (res_tb["msg_id"],)
            ).fetchone()
        self.assertEqual(raw_tb["sender_name"], "")

        # High-risk PII nickname MUST still be stripped
        res_pii = ingest.record_message(
            chat_key="g:9001",
            role="user",
            text="测试手机号昵称",
            sender_uid="3003",
            sender_name="13812345678",
            is_group=True,
            group_id="9001",
            ts=now + 12,
            db_path=self.db_path,
        )
        with db.read_conn(self.db_path) as conn:
            raw_pii = conn.execute(
                "SELECT sender_name FROM raw_messages WHERE id = ?", (res_pii["msg_id"],)
            ).fetchone()
        self.assertEqual(raw_pii["sender_name"], "")


class TestFix4ClauseLevelDisqualifiers(_CarbonP1Base):
    """P1-1d: Clause-level false/fake/瞎说的/胡说的 handling."""

    def test_tech_chatter_with_false_and_fake_passes_firewall(self) -> None:
        msgs = [
            {"id": 1, "role": "user", "sender_uid": "1001", "text": "我写 Python 习惯显式判断 is False", "ts": 1000},
            {"id": 2, "role": "user", "sender_uid": "1001", "text": "我平时用 fake 数据测接口", "ts": 1020},
            {"id": 3, "role": "user", "sender_uid": "1001", "text": "我常用 `is False` 和 faker 生成 fake data 测接口", "ts": 1040},
        ]
        by_id = {m["id"]: m for m in msgs}
        for m, cand, quote in (
            (msgs[0], "写 Python 习惯显式判断 is False", "我写 Python 习惯显式判断 is False"),
            (msgs[1], "平时用 fake 数据测接口", "我平时用 fake 数据测接口"),
            (msgs[2], "常用 faker 生成 fake data 测接口", "常用 `is False` 和 faker 生成 fake data 测接口"),
        ):
            self.assertFalse(firewall.has_whole_message_disqualifier(m["text"]))
            self.assertFalse(firewall.has_message_disclaimer_or_meta_denial(m["text"]))
            verdict = firewall.evaluate_write_firewall(
                None,
                op_type="add",
                op={"evidence_spans": [{"msg_id": m["id"], "quote": quote}]},
                target_scope="user_public",
                owner_uid="1001",
                kind="stable",
                text=cand,
                messages_by_id=by_id,
                window_messages=msgs,
            )
            self.assertTrue(verdict["allowed"], f"tech message blocked: {m['text']} -> {verdict}")

    def test_self_correction_after_xiashuo_passes_while_single_clause_and_en_meta_blocked(self) -> None:
        msg_corr = {
            "id": 10,
            "role": "user",
            "sender_uid": "1001",
            "text": "刚才他们说我住北京那是瞎说的，我其实一直住在深圳",
            "ts": 2000,
        }
        self.assertFalse(firewall.has_whole_message_disqualifier(msg_corr["text"]))
        # Affirmative correction clause AFTER '瞎说的' MUST pass
        v_sz = firewall.evaluate_write_firewall(
            None,
            op_type="add",
            op={"evidence_spans": [{"msg_id": 10, "quote": "我其实一直住在深圳"}]},
            target_scope="user_public",
            owner_uid="1001",
            kind="stable",
            text="一直住在深圳",
            messages_by_id={10: msg_corr},
            window_messages=[msg_corr],
        )
        self.assertTrue(v_sz["allowed"], f"correction after 瞎说的 blocked: {v_sz}")

        # Denied Beijing claim BEFORE/ON '瞎说的' MUST be blocked
        v_bj = firewall.evaluate_write_firewall(
            None,
            op_type="add",
            op={"evidence_spans": [{"msg_id": 10, "quote": "我住北京"}]},
            target_scope="user_public",
            owner_uid="1001",
            kind="stable",
            text="住在北京",
            messages_by_id={10: msg_corr},
            window_messages=[msg_corr],
        )
        self.assertFalse(v_bj["allowed"])

        # Single-clause pure disqualifier MUST still be blocked
        msg_pure = {"id": 11, "role": "user", "sender_uid": "1001", "text": "我住北京那是瞎说的", "ts": 2010}
        v_pure = firewall.evaluate_write_firewall(
            None,
            op_type="add",
            op={"evidence_spans": [{"msg_id": 11, "quote": "我住北京"}]},
            target_scope="user_public",
            owner_uid="1001",
            kind="stable",
            text="住在北京",
            messages_by_id={11: msg_pure},
            window_messages=[msg_pure],
        )
        self.assertFalse(v_pure["allowed"])

        # Trailing '胡说的' MUST still be blocked
        msg_trail = {"id": 12, "role": "user", "sender_uid": "1001", "text": "我住在上海，刚才胡说的", "ts": 2020}
        v_trail = firewall.evaluate_write_firewall(
            None,
            op_type="add",
            op={"evidence_spans": [{"msg_id": 12, "quote": "我住在上海"}]},
            target_scope="user_public",
            owner_uid="1001",
            kind="stable",
            text="住在上海",
            messages_by_id={12: msg_trail},
            window_messages=[msg_trail],
        )
        self.assertFalse(v_trail["allowed"])

        # Explicit English meta-retractions MUST still be blocked
        for en_bad in ("I live on Mars, that's fake", "it's false", "all fake", "fake", "false"):
            self.assertTrue(
                firewall.has_whole_message_disqualifier(en_bad),
                f"missed English meta-retraction: {en_bad}",
            )


class TestFix5IngestLockAndLedgerCAS(_CarbonP1Base):
    """P1-1e: Nickname checks run OUTSIDE write_tx + optimistic CAS on profiles & handoffs."""

    def test_ingest_nickname_check_runs_outside_write_tx(self) -> None:
        tx_states: list[bool] = []
        orig_fn = ingest._is_profile_nickname_blocked

        def _spy(conn: sqlite3.Connection, nickname: str, **kwargs):
            tx_states.append(bool(conn.in_transaction))
            return orig_fn(conn, nickname, **kwargs)

        with mock.patch.object(ingest, "_is_profile_nickname_blocked", side_effect=_spy):
            res = ingest.record_message(
                chat_key="g:9001",
                role="user",
                text="测试写入事务锁外执行昵称检查",
                sender_uid="1001",
                sender_name="阿星",
                is_group=True,
                group_id="9001",
                group_name="测试技术群",
                db_path=self.db_path,
            )
        self.assertTrue(res["recorded"])
        self.assertEqual(len(tx_states), 2)  # sender_name + group_name
        self.assertEqual(tx_states, [False, False])

    def test_apply_never_scrub_actions_cas_preserves_concurrent_profile_and_handoff_edits(self) -> None:
        t0 = 1_700_000_000
        with db.write_tx(self.db_path) as conn:
            conn.execute(
                "INSERT INTO profiles(profile_key, scope, entity_id, nicknames_json, relationship, summary, "
                "updated_at, profile_updated_at) "
                "VALUES ('user_public:1001', 'user_public', '1001', '[\"小明\"]', '朋友', "
                " '去年胃癌住院化疗，喜欢打羽毛球', ?, ?)",
                (t0, t0),
            )
            conn.execute(
                "INSERT INTO session_handoffs(window_id, chat_key, scope, summary, open_threads, created_at) "
                "VALUES ('w_nv_1', 'g:9001', 'group:9001', '聊到胃癌住院化疗，约好周末打球', '周末打球', ?)",
                (t0,),
            )

        with db.read_conn(self.db_path) as rconn:
            plan = ledger.plan_never_scrub_actions(
                rconn, [("m_nv", "1001", "dm:1001", "去年胃癌住院化疗", "health.chemo")]
            )
        self.assertEqual(len(plan["profile_ops"]), 1)
        self.assertEqual(len(plan["handoff_ops"]), 1)

        # Simulate concurrent WebUI edit between plan and apply!
        with db.write_tx(self.db_path) as conn:
            conn.execute(
                "UPDATE profiles SET summary = ?, updated_at = ?, profile_updated_at = ? "
                "WHERE profile_key = 'user_public:1001'",
                ("去年胃癌住院化疗，喜欢打羽毛球，最近在学钢琴", t0 + 5, t0 + 5),
            )
            conn.execute(
                "UPDATE session_handoffs SET summary = ? WHERE window_id = 'w_nv_1'",
                ("聊到胃癌住院化疗，约好周末打球，还讨论了新咖啡店",),
            )

        res = ledger.apply_never_scrub_actions(self.db_path, plan, now_ts=t0 + 10)
        self.assertGreaterEqual(res["cas_retries"], 1)

        with db.read_conn(self.db_path) as conn:
            prof = conn.execute(
                "SELECT summary FROM profiles WHERE profile_key = 'user_public:1001'"
            ).fetchone()["summary"]
            ho = conn.execute(
                "SELECT summary FROM session_handoffs WHERE window_id = 'w_nv_1'"
            ).fetchone()["summary"]

        # Concurrent benign edits MUST be preserved while 'never' clause is STILL scrubbed!
        self.assertNotIn("胃癌", prof)
        self.assertNotIn("化疗", prof)
        self.assertIn("喜欢打羽毛球", prof)
        self.assertIn("最近在学钢琴", prof)

        self.assertNotIn("胃癌", ho)
        self.assertNotIn("化疗", ho)
        self.assertIn("新咖啡店", ho)

    def test_apply_retract_scrub_actions_cas_preserves_concurrent_profile_edit(self) -> None:
        t0 = 1_700_000_000
        with db.write_tx(self.db_path) as conn:
            conn.execute(
                "INSERT INTO profiles(profile_key, scope, entity_id, nicknames_json, relationship, summary, "
                "updated_at, profile_updated_at) "
                "VALUES ('user_public:1002', 'user_public', '1002', '[\"小红\"]', '群友', "
                " '养了三只布偶猫，喜欢摄影', ?, ?)",
                (t0, t0),
            )

        retract_spec = {
            "mem_id": "m_ret_1",
            "scope": "user_public",
            "owner_uid": "1002",
            "fact_key": "pet.cat",
            "text": "养了三只布偶猫",
            "now_ts": t0 + 2,
            "retracted_at_ts": t0 + 2,
            "tombstone_id": 1,
        }
        with db.read_conn(self.db_path) as rconn:
            plan = ledger.plan_retract_scrub_actions(rconn, retract_spec)
        self.assertEqual(len(plan["profile_ops"]), 1)

        # Simulate concurrent WebUI edit adding benign info (and removing or keeping bad info)
        with db.write_tx(self.db_path) as conn:
            conn.execute(
                "UPDATE profiles SET summary = ?, updated_at = ?, profile_updated_at = ? "
                "WHERE profile_key = 'user_public:1002'",
                ("养了三只布偶猫，喜欢摄影，擅长弹吉他", t0 + 6, t0 + 6),
            )

        res = ledger.apply_retract_scrub_actions(self.db_path, plan, now_ts=t0 + 10)
        self.assertGreaterEqual(res["cas_retries"], 1)

        with db.read_conn(self.db_path) as conn:
            prof = conn.execute(
                "SELECT summary FROM profiles WHERE profile_key = 'user_public:1002'"
            ).fetchone()["summary"]
        self.assertNotIn("布偶猫", prof)
        self.assertIn("喜欢摄影", prof)
        self.assertIn("擅长弹吉他", prof)


class TestFix6ScalabilitySleepAndTokenHook(_CarbonP1Base):
    """P1-1f: _load_known_groups, stratified Channel C, per-chat sleep_cycle, token hook & DAG."""

    def test_load_known_groups_avoids_scanning_raw_messages(self) -> None:
        now = db.now_ts()
        with db.write_tx(self.db_path) as conn:
            conn.execute(
                "INSERT INTO profiles(profile_key, scope, entity_id, nicknames_json, summary, updated_at) "
                "VALUES ('group:8001', 'group:8001', '8001', '[\"技术群\"]', '后端讨论', ?)",
                (now,),
            )
            conn.execute(
                "INSERT INTO group_members(group_id, user_id, last_seen_ts) VALUES ('8002', '1001', ?)",
                (now,),
            )
            conn.execute(
                "INSERT INTO session_handoffs(window_id, chat_key, scope, summary, open_threads, created_at) "
                "VALUES ('w_g3', 'g:8003', 'group:8003', '讨论周末爬山', '', ?)",
                (now,),
            )
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, text, "
                "status, created_at, updated_at) "
                "VALUES ('m_g4', 'group:8004', '', '8004', 'group_event', '活动', '群里举办线上桌游', 'active', ?, ?)",
                (now, now),
            )

        traced_sql: list[str] = []
        with db.read_conn(self.db_path) as conn:
            conn.set_trace_callback(traced_sql.append)
            try:
                known, summaries = retrieve._load_known_groups(conn)
            finally:
                conn.set_trace_callback(None)

        self.assertIn("8001", known)
        self.assertEqual(known["8001"], "技术群")
        self.assertEqual(summaries["8001"], "后端讨论")
        self.assertIn("8002", known)
        self.assertIn("8003", known)
        self.assertIn("8004", known)
        self.assertFalse(
            any("raw_messages" in sql.lower() for sql in traced_sql),
            f"_load_known_groups unexpectedly scanned raw_messages: {traced_sql}",
        )

    def test_stratified_channel_c_recalls_6month_old_stable_memory_past_1500_newer_rows(self) -> None:
        now = db.now_ts()
        old_ts = now - 180 * 86400  # 6 months ago
        target_vec = [1.0, 0.0, 0.0, 0.0]
        noise_vec = [0.0, 1.0, 0.0, 0.0]
        target_blob = embedder.pack_embedding(target_vec)
        noise_blob = embedder.pack_embedding(noise_vec)

        with db.write_tx(self.db_path) as conn:
            # 1 six-month-old stable high-importance memory (different phrasing so FTS won't hit)
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "keywords_json, importance, proof_count, last_mentioned_ts, status, embedding, "
                "created_at, updated_at, disclosure_policy, evidence_origin) "
                "VALUES ('m_old_stable', 'dm:5001', '5001', '', 'stable', '习惯', 'habit.coffee', "
                " '早晨醒来必须手冲一杯埃塞俄比亚耶加雪菲', '[\"手冲\",\"咖啡\"]', 5, 3, ?, 'active', ?, ?, ?, "
                " 'normal', 'user_spontaneous')",
                (old_ts, target_blob, old_ts, old_ts),
            )
            # 1600 newer episodic rows (> 1500 cap!) with orthogonal embeddings
            bulk = [
                (
                    f"m_ep_{i}",
                    "dm:5001",
                    "5001",
                    "",
                    "episodic",
                    "日常",
                    f"第{i}天路过便利店买了一瓶矿泉水",
                    "[]",
                    2,
                    1,
                    now - (1600 - i),
                    "active",
                    noise_blob,
                    now - (1600 - i),
                    now - (1600 - i),
                    "normal",
                    "user_spontaneous",
                )
                for i in range(1600)
            ]
            conn.executemany(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, text, "
                "keywords_json, importance, proof_count, last_mentioned_ts, status, embedding, "
                "created_at, updated_at, disclosure_policy, evidence_origin) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                bulk,
            )

        res = retrieve.build_recall_blocks(
            sender_id="5001",
            sender_name="阿明",
            query="早上提神饮品推荐",
            is_group=False,
            db_path=self.db_path,
            embed_fn=lambda _q: target_vec,
        )
        selected_ids = [m["id"] for m in (res.get("selected") or [])]
        self.assertIn("m_old_stable", selected_ids)

    def test_sleep_cycle_processes_idle_chat_while_night_owl_chat_is_active(self) -> None:
        now = int(datetime.datetime(2026, 6, 10, 4, 0, tzinfo=db.TZ_CN).timestamp())
        ts_65d = now - 65 * 86400
        ts_4h = now - 4 * 3600
        ts_1m = now - 60

        # Idle group g:1001: stale episodic memory + near-duplicate stable memories + old activity
        with db.write_tx(self.db_path) as conn:
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, text, "
                "importance, proof_count, last_mentioned_ts, status, created_at, updated_at) "
                "VALUES "
                "('m_idle_stale', 'group:1001', '', '1001', 'group_event', '活动', '两个月前群里一起看流星雨', "
                " 3, 1, ?, 'active', ?, ?),"
                "('m_idle_dup1', 'group:1001', '', '1001', 'stable', '群规', '群里每周五晚上九点开黑打狼人杀', "
                " 4, 2, ?, 'active', ?, ?),"
                "('m_idle_dup2', 'group:1001', '', '1001', 'stable', '群规', '群里每周五晚上九点开黑打狼人杀哦', "
                " 3, 1, ?, 'active', ?, ?),"
                "('m_active_stale', 'group:9999', '', '9999', 'group_event', '活动', '两个月前夜猫子群举办唱歌活动', "
                " 3, 1, ?, 'active', ?, ?)",
                (ts_65d, ts_65d, ts_65d, ts_4h, ts_4h, ts_4h, ts_4h, ts_4h, ts_4h, ts_65d, ts_65d, ts_65d),
            )
            db.set_meta(conn, "last_inbound_ts:g:1001", str(ts_4h), updated_at=ts_4h)

        # Night-owl group g:9999 received a message 1 minute ago (sets global last_inbound_ts to now - 60!)
        ingest.record_message(
            chat_key="g:9999",
            role="user",
            text="凌晨三点五十九分还在水群",
            sender_uid="9001",
            sender_name="夜猫子",
            is_group=True,
            group_id="9999",
            ts=ts_1m,
            db_path=self.db_path,
        )

        # 1. should_run_sleep MUST be ready because g:1001 is idle!
        ok, reason = sleep_mod.should_run_sleep(self.db_path, now_ts=now, min_quiet_mins=30)
        self.assertTrue(ok, f"expected ready despite active g:9999, got {reason}")
        self.assertEqual(reason, "ready")

        # 2. run_sleep_cycle processes g:1001 while skipping active g:9999
        rep1 = sleep_mod.run_sleep_cycle(
            db_path=self.db_path, force=False, llm_fn=False, now_ts=now, min_quiet_mins=30
        )
        self.assertTrue(rep1["ran"])
        self.assertFalse(rep1["interrupted"])
        self.assertEqual(rep1["archived_count"], 1)
        self.assertEqual(rep1["merged_duplicates"], 1)
        self.assertIn("g:9999", rep1["skipped_active_chats"])

        with db.read_conn(self.db_path) as conn:
            st_idle = conn.execute("SELECT status FROM memories WHERE id = 'm_idle_stale'").fetchone()["status"]
            st_active = conn.execute("SELECT status FROM memories WHERE id = 'm_active_stale'").fetchone()["status"]
        self.assertEqual(st_idle, "archived")
        self.assertEqual(st_active, "active")

        # 3. Immediate re-check while g:9999 is still active does NOT busy-loop
        ok2, reason2 = sleep_mod.should_run_sleep(self.db_path, now_ts=now + 120, min_quiet_mins=30)
        self.assertFalse(ok2)
        self.assertEqual(reason2, "not_quiet_enough")

        # 4. Once g:9999 becomes quiet (>30 min later), it catches up and completes the daily cycle!
        ts_later = now + 45 * 60
        ok3, reason3 = sleep_mod.should_run_sleep(self.db_path, now_ts=ts_later, min_quiet_mins=30)
        self.assertTrue(ok3)
        self.assertEqual(reason3, "ready")
        rep2 = sleep_mod.run_sleep_cycle(
            db_path=self.db_path, force=False, llm_fn=False, now_ts=ts_later, min_quiet_mins=30
        )
        self.assertTrue(rep2["ran"])
        self.assertEqual(rep2["archived_count"], 1)
        with db.read_conn(self.db_path) as conn:
            st_active2 = conn.execute("SELECT status FROM memories WHERE id = 'm_active_stale'").fetchone()["status"]
        self.assertEqual(st_active2, "archived")
        ok4, reason4 = sleep_mod.should_run_sleep(self.db_path, now_ts=ts_later + 60, min_quiet_mins=30)
        self.assertFalse(ok4)
        self.assertEqual(reason4, "already_ran_today")

    def test_register_token_recorder_hook_captures_usage(self) -> None:
        captured: list[dict] = []

        def _rec(**kwargs):
            captured.append(dict(kwargs))

        prev_rec = consolidate.register_token_recorder(_rec)
        prev_runner = consolidate.set_acp_oneshot_runner(
            lambda *a, **kw: (
                json.dumps({"ok": True}),
                {"input_tokens": 123, "output_tokens": 45},
                "",
            )
        )
        try:
            out = consolidate.call_agy_json(
                prompt="hello",
                json_schema={"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]},
                transport="acp",
                usage_meta={"chat_key": "g:9001", "source": "memory_extract"},
            )
            self.assertEqual(out, {"ok": True})
            self.assertEqual(len(captured), 1)
            self.assertEqual(captured[0]["usage"], {"input_tokens": 123, "output_tokens": 45})
            self.assertEqual(captured[0]["chat_key"], "g:9001")
            self.assertEqual(captured[0]["source"], "memory_extract")

            # Per-call token_recorder overrides global hook cleanly
            per_call: list[dict] = []
            out2 = consolidate.call_agy_json(
                prompt="hello2",
                json_schema={"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]},
                transport="acp",
                usage_meta={"chat_key": "dm:1001", "source": "memory_sleep"},
                token_recorder=lambda **kw: per_call.append(dict(kw)),
            )
            self.assertEqual(out2, {"ok": True})
            self.assertEqual(len(per_call), 1)
            self.assertEqual(per_call[0]["chat_key"], "dm:1001")
            self.assertEqual(len(captured), 1)
        finally:
            consolidate.set_acp_oneshot_runner(prev_runner)
            consolidate.register_token_recorder(prev_rec)

    def test_architecture_b_dag_zero_forbidden_imports_in_memory_engine(self) -> None:
        forbidden_prefixes = (
            "hakimi.store",
            "hakimi.acp",
            "hakimi.qq",
            "hakimi.daemons",
            "webui",
        )
        me_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "memory_engine")
        violations: list[str] = []
        for fname in sorted(os.listdir(me_dir)):
            if not fname.endswith(".py"):
                continue
            fpath = os.path.join(me_dir, fname)
            with open(fpath, "r", encoding="utf-8") as fh:
                tree = ast.parse(fh.read(), filename=fpath)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        mod = str(alias.name or "")
                        if any(mod == p or mod.startswith(p + ".") for p in forbidden_prefixes):
                            violations.append(f"{fname}:{node.lineno} import {mod}")
                elif isinstance(node, ast.ImportFrom):
                    mod = str(node.module or "")
                    if any(mod == p or mod.startswith(p + ".") for p in forbidden_prefixes):
                        violations.append(f"{fname}:{node.lineno} from {mod} import ...")
        self.assertEqual(violations, [], f"Architecture B DAG violations found: {violations}")


class TestRound1AuditP1Fixes(_CarbonP1Base):
    """Final Audit Round-1 P1 regression tests (P1-1 .. P1-4)."""

    def test_p1_1_sleep_cycle_no_busy_loop_with_active_group_and_idle_user_public(self) -> None:
        now = int(datetime.datetime(2026, 6, 11, 3, 5, tzinfo=db.TZ_CN).timestamp())
        ts_4h = now - 4 * 3600
        ts_1m = now - 60

        # Idle user 1001 in user_public with conflicting facts (triggers Phase 2 LLM) + profile refresh (Phase 3 LLM)
        with db.write_tx(self.db_path) as conn:
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "importance, proof_count, last_mentioned_ts, status, created_at, updated_at, disclosure_policy, "
                "evidence_origin, provenance) VALUES "
                "('m_u1_a', 'user_public', '1001', '', 'stable', '职业', 'career.role', '目前在做前端工程开发', "
                " 4, 2, ?, 'active', ?, ?, 'normal', 'user_spontaneous', 'user_stated'),"
                "('m_u1_b', 'user_public', '1001', '', 'stable', '职业', 'career.role', '转岗去做后端系统开发', "
                " 4, 2, ?, 'active', ?, ?, 'normal', 'user_spontaneous', 'user_stated'),"
                "('m_g200', 'group:200', '', '200', 'group_event', '活动', 'grp.event', '两个月前群里举办桌游聚会', "
                " 3, 1, ?, 'active', ?, ?, 'normal', 'user_spontaneous', 'user_stated')",
                (
                    ts_4h - 600, ts_4h - 600, ts_4h - 600,
                    ts_4h, ts_4h, ts_4h,
                    now - 70 * 86400, now - 70 * 86400, now - 70 * 86400,
                ),
            )
            db.upsert_profile_touch(
                conn, "user_public:1001", "user_public", "1001", "小明", group_id="100", ts=ts_4h
            )

        # Night-owl chat g:200 is actively chatting at 03:04
        ingest.record_message(
            chat_key="g:200",
            role="user",
            text="凌晨三点还在肝项目呢",
            sender_uid="9001",
            sender_name="熬夜选手",
            is_group=True,
            group_id="200",
            ts=ts_1m,
            db_path=self.db_path,
        )

        llm_calls: list[str] = []

        def fake_llm(prompt: str) -> dict:
            llm_calls.append(prompt[:40])
            if "decision" in prompt or "冲突" in prompt or "newer_supersedes_older" in prompt:
                return {"decision": "keep_both", "reason": "both relevant"}
            return {"summary": "负责前端与后端系统开发", "relationship": "常驻群友"}

        # Tick 1 (03:05): idle user_public:1001 is ready to sleep while g:200 is skipped
        ok1, reason1 = sleep_mod.should_run_sleep(self.db_path, now_ts=now, min_quiet_mins=30)
        self.assertTrue(ok1, f"tick 1 should be ready, got {reason1}")
        self.assertEqual(reason1, "ready")

        rep1 = sleep_mod.run_sleep_cycle(
            db_path=self.db_path, force=False, llm_fn=fake_llm, now_ts=now, min_quiet_mins=30
        )
        self.assertTrue(rep1["ran"])
        self.assertFalse(rep1["interrupted"])
        self.assertIn("g:200", rep1["skipped_active_chats"])
        self.assertGreaterEqual(len(llm_calls), 1)
        calls_after_tick1 = len(llm_calls)

        today = db.today_str(now)
        with db.read_conn(self.db_path) as conn:
            self.assertEqual(db.get_meta(conn, "last_sleep_date:u:1001", ""), today)
            self.assertEqual(db.get_meta(conn, "last_sleep_date:g:200", ""), "")

        # Tick 2 (03:06): g:200 still active -> MUST NOT busy-loop or re-invoke LLM on user_public:1001!
        ok2, reason2 = sleep_mod.should_run_sleep(self.db_path, now_ts=now + 60, min_quiet_mins=30)
        self.assertFalse(ok2, f"tick 2 must not busy-loop, got {(ok2, reason2)}")
        self.assertEqual(reason2, "not_quiet_enough")

        # Tick 3 (03:07): another message in g:200 -> STILL no busy-loop, zero extra LLM calls!
        ingest.record_message(
            chat_key="g:200",
            role="user",
            text="还没写完继续肝",
            sender_uid="9001",
            sender_name="熬夜选手",
            is_group=True,
            group_id="200",
            ts=now + 110,
            db_path=self.db_path,
        )
        ok3, reason3 = sleep_mod.should_run_sleep(self.db_path, now_ts=now + 120, min_quiet_mins=30)
        self.assertFalse(ok3, f"tick 3 must not busy-loop, got {(ok3, reason3)}")
        self.assertEqual(reason3, "not_quiet_enough")
        self.assertEqual(len(llm_calls), calls_after_tick1)

        # Tick 4 (03:50): once g:200 & u:9001 quiet down (>30m), catch up ONLY g:200 without re-running u:1001!
        ts_later = now + 45 * 60
        ok4, reason4 = sleep_mod.should_run_sleep(self.db_path, now_ts=ts_later, min_quiet_mins=30)
        self.assertTrue(ok4)
        self.assertEqual(reason4, "ready")
        rep2 = sleep_mod.run_sleep_cycle(
            db_path=self.db_path, force=False, llm_fn=fake_llm, now_ts=ts_later, min_quiet_mins=30
        )
        self.assertTrue(rep2["ran"])
        self.assertEqual(rep2["archived_count"], 1)
        # u:1001 already slept today -> Phase 2/3 must not re-run LLM on u:1001!
        self.assertEqual(len(llm_calls), calls_after_tick1)

        ok5, reason5 = sleep_mod.should_run_sleep(self.db_path, now_ts=ts_later + 60, min_quiet_mins=30)
        self.assertFalse(ok5)
        self.assertEqual(reason5, "already_ran_today")

    def test_p1_2_wiki_promote_and_rollback_no_coarse_bucket_overwipe_or_group_poisoning(self) -> None:
        now = 1760000000
        # Seed user 1001's active 'never' memories in finance & medical buckets
        with db.write_tx(self.db_path) as conn:
            db.upsert_profile_touch(
                conn, "user_public:1001", "user_public", "1001", "小明", group_id="100", ts=now - 1000
            )
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "keywords_json, importance, proof_count, status, created_at, updated_at, disclosure_policy, "
                "evidence_origin, provenance, root_lineage_id) VALUES "
                "('nv_loan', 'dm:1001', '1001', '', 'stable', '财务', 'finance.mortgage', "
                " '小明背了五十万房贷', '[\"房贷\"]', 5, 1, 'active', ?, ?, 'never', 'user_spontaneous', 'user_stated', 'nv_loan'),"
                "('nv_dep', 'dm:1001', '1001', '', 'stable', '健康', 'health.depression', "
                " '小明之前去看过抑郁症', '[\"抑郁症\"]', 5, 1, 'active', ?, ?, 'never', 'user_spontaneous', 'user_stated', 'nv_dep')",
                (now - 500, now - 500, now - 500, now - 500),
            )

        # Stage wiki v1 with:
        #   - unrelated finance candidate for user 1001 ("月底发工资买显卡")
        #   - unrelated medical/sleep candidate for user 1001 ("晚上喝咖啡失眠")
        #   - unrelated shared group memory (owner_uid='', "群里大家约好月底发工资一起吃火锅")
        #   - genuine paraphrase of the mortgage 'never' secret (MUST still become 'never'!)
        st1 = wiki.stage_wiki_candidate(
            [
                {
                    "id": "w1_gpu",
                    "scope": "user_public",
                    "owner_uid": "1001",
                    "group_id": "",
                    "kind": "stable",
                    "category": "兴趣",
                    "fact_key": "hobby.gpu",
                    "text": "月底发工资打算买新显卡",
                    "keywords": ["工资", "显卡"],
                    "importance": 4,
                    "proof_count": 2,
                    "disclosure_policy": "normal",
                    "evidence_origin": "user_spontaneous",
                    "provenance": "user_stated",
                },
                {
                    "id": "w1_coffee",
                    "scope": "user_public",
                    "owner_uid": "1001",
                    "group_id": "",
                    "kind": "stable",
                    "category": "习惯",
                    "fact_key": "habit.coffee",
                    "text": "晚上喝咖啡容易失眠",
                    "keywords": ["咖啡", "失眠"],
                    "importance": 3,
                    "proof_count": 2,
                    "disclosure_policy": "normal",
                    "evidence_origin": "user_spontaneous",
                    "provenance": "user_stated",
                },
                {
                    "id": "w1_grp_hotpot",
                    "scope": "group:100",
                    "owner_uid": "",
                    "group_id": "100",
                    "kind": "group_event",
                    "category": "聚餐",
                    "fact_key": "group.hotpot",
                    "text": "群里大家约好月底发工资一起吃火锅",
                    "keywords": ["工资", "火锅"],
                    "importance": 4,
                    "proof_count": 2,
                    "disclosure_policy": "normal",
                    "evidence_origin": "user_spontaneous",
                    "provenance": "user_stated",
                },
                {
                    "id": "w1_paraphrase",
                    "scope": "user_public",
                    "owner_uid": "1001",
                    "group_id": "",
                    "kind": "stable",
                    "category": "日常",
                    "fact_key": "daily.stress",
                    "text": "小明背了五十万房贷压力特别大",
                    "keywords": ["房贷"],
                    "importance": 4,
                    "proof_count": 1,
                    "disclosure_policy": "normal",
                    "evidence_origin": "user_spontaneous",
                    "provenance": "user_stated",
                },
            ],
            db_path=self.db_path,
            now_ts_val=now,
        )
        v1 = int(st1["version"])
        prom1 = wiki.promote_wiki_candidate(v1, db_path=self.db_path, now_ts_val=now + 10)
        self.assertTrue(prom1["ok"], f"promote v1 failed: {prom1}")

        with db.read_conn(self.db_path) as conn:
            rows_v1 = {
                r["id"]: (r["status"], r["disclosure_policy"])
                for r in conn.execute(
                    "SELECT id, status, disclosure_policy FROM memories WHERE id LIKE 'w1_%'"
                ).fetchall()
            }
            fts_ids_v1 = {
                r["mem_id"]
                for r in conn.execute(
                    "SELECT mem_id FROM memories_fts WHERE mem_id LIKE 'w1_%'"
                ).fetchall()
            }
        # All 3 unrelated rows remain normal + FTS-indexed; genuine paraphrase becomes 'never' + scrubbed from FTS!
        self.assertEqual(rows_v1["w1_gpu"], ("active", "normal"))
        self.assertEqual(rows_v1["w1_coffee"], ("active", "normal"))
        self.assertEqual(rows_v1["w1_grp_hotpot"], ("active", "normal"))
        self.assertEqual(rows_v1["w1_paraphrase"][1], "never")
        self.assertIn("w1_gpu", fts_ids_v1)
        self.assertIn("w1_coffee", fts_ids_v1)
        self.assertIn("w1_grp_hotpot", fts_ids_v1)
        self.assertNotIn("w1_paraphrase", fts_ids_v1)

        # Promote v2 so v1 becomes wiki_archived, then rollback to v1 and verify zero coarse-bucket poisoning!
        st2 = wiki.stage_wiki_candidate(
            [
                {
                    "id": "w2_gpu",
                    "scope": "user_public",
                    "owner_uid": "1001",
                    "group_id": "",
                    "kind": "stable",
                    "category": "兴趣",
                    "fact_key": "hobby.gpu",
                    "text": "改买新款游戏掌机",
                    "keywords": ["掌机"],
                    "importance": 4,
                    "proof_count": 2,
                    "disclosure_policy": "normal",
                    "evidence_origin": "user_spontaneous",
                    "provenance": "user_stated",
                },
                {
                    "id": "w2_grp",
                    "scope": "group:100",
                    "owner_uid": "",
                    "group_id": "100",
                    "kind": "group_event",
                    "category": "聚餐",
                    "fact_key": "group.hotpot",
                    "text": "群里改约下周吃烧烤",
                    "keywords": ["烧烤"],
                    "importance": 4,
                    "proof_count": 2,
                    "disclosure_policy": "normal",
                    "evidence_origin": "user_spontaneous",
                    "provenance": "user_stated",
                },
            ],
            db_path=self.db_path,
            parent_version=v1,
            now_ts_val=now + 20,
        )
        v2 = int(st2["version"])
        prom2 = wiki.promote_wiki_candidate(v2, db_path=self.db_path, now_ts_val=now + 30)
        self.assertTrue(prom2["ok"], f"promote v2 failed: {prom2}")

        rb = wiki.rollback_wiki_version(v1, db_path=self.db_path, now_ts_val=now + 40)
        self.assertTrue(rb["ok"], f"rollback to v1 failed: {rb}")

        with db.read_conn(self.db_path) as conn:
            rows_rb = {
                r["id"]: (r["status"], r["disclosure_policy"])
                for r in conn.execute(
                    "SELECT id, status, disclosure_policy FROM memories WHERE id LIKE 'w1_%'"
                ).fetchall()
            }
            fts_ids_rb = {
                r["mem_id"]
                for r in conn.execute(
                    "SELECT mem_id FROM memories_fts WHERE mem_id LIKE 'w1_%'"
                ).fetchall()
            }
        self.assertEqual(rows_rb["w1_gpu"], ("active", "normal"))
        self.assertEqual(rows_rb["w1_coffee"], ("active", "normal"))
        self.assertEqual(rows_rb["w1_grp_hotpot"], ("active", "normal"))
        self.assertIn("w1_gpu", fts_ids_rb)
        self.assertIn("w1_coffee", fts_ids_rb)
        self.assertIn("w1_grp_hotpot", fts_ids_rb)
        self.assertNotIn("w1_paraphrase", fts_ids_rb)

    def test_p1_3_funny_allergy_nickname_preserves_upsert_profile_and_recall_scrub(self) -> None:
        now = 1760000000
        # 1. User speaks with funny allergy group card "芒果过敏患者"
        ingest.record_message(
            chat_key="g:100",
            role="user",
            text="大家好我平时写Python和打羽毛球",
            sender_uid="4001",
            sender_name="芒果过敏患者",
            is_group=True,
            group_id="100",
            ts=now,
            db_path=self.db_path,
        )

        # 2. upsert_profile with nicknames=None MUST succeed (not bricked by stored funny nickname!)
        res = ledger.upsert_profile(
            profile_key="user_public:4001",
            scope="user_public",
            entity_id="4001",
            nicknames=None,
            relationship="群友",
            summary="平时喜欢写Python和打羽毛球",
            now_ts=now + 10,
            db_path=self.db_path,
        )
        self.assertTrue(res.get("ok"), f"upsert_profile failed for funny nickname user: {res}")

        # 3. _scrub_profile_fields_for_display MUST preserve nickname, relationship, and summary!
        with db.read_conn(self.db_path) as conn:
            prof = conn.execute(
                "SELECT nicknames_json, relationship, summary, updated_at FROM profiles WHERE profile_key = 'user_public:4001'"
            ).fetchone()
        self.assertIsNotNone(prof)
        clean_nick, clean_rel, clean_summ = retrieve._scrub_profile_fields_for_display(
            prof["nicknames_json"],
            prof["relationship"],
            prof["summary"],
            scope_val="user_public",
            entity_id="4001",
            prof_eff_ts=int(prof["updated_at"] or 0),
        )
        self.assertEqual(clean_nick, "芒果过敏患者")
        self.assertEqual(clean_rel, "群友")
        self.assertEqual(clean_summ, "平时喜欢写Python和打羽毛球")

        # Also test explicit funny nickname list upsert ("酒精过敏星人", "对上班过敏")
        res_multi = ledger.upsert_profile(
            profile_key="user_public:4001",
            scope="user_public",
            entity_id="4001",
            nicknames=["芒果过敏患者", "酒精过敏星人", "对上班过敏"],
            relationship="群友",
            summary="平时喜欢写Python和打羽毛球",
            now_ts=now + 20,
            db_path=self.db_path,
        )
        self.assertTrue(res_multi.get("ok"), f"explicit funny nicknames rejected: {res_multi}")
        cn2, cr2, cs2 = retrieve._scrub_profile_fields_for_display(
            ["芒果过敏患者", "酒精过敏星人", "对上班过敏"],
            "群友",
            "平时喜欢写Python和打羽毛球",
            scope_val="user_public",
            entity_id="4001",
            prof_eff_ts=now + 20,
        )
        self.assertEqual(cn2, "对上班过敏")
        self.assertEqual(cr2, "群友")
        self.assertEqual(cs2, "平时喜欢写Python和打羽毛球")

        # 4. End-to-end recall L0 block preserves the profile cleanly
        rec = retrieve.build_recall_blocks(
            sender_id="4001",
            sender_name="芒果过敏患者",
            query="周末去打羽毛球吗",
            is_group=True,
            group_id="100",
            db_path=self.db_path,
            now_ts=now + 30,
        )
        self.assertIn("平时喜欢写Python和打羽毛球", rec["l0_block"])

        # 5. Security invariants: cross-field split attacks & explicit 'never' MUST still be blocked/wiped!
        # 5a. 2-way split across nick + summary ("花生过" + "敏严重")
        split_2 = ledger.upsert_profile(
            profile_key="user_public:4002",
            scope="user_public",
            entity_id="4002",
            nicknames=["花生过"],
            relationship="群友",
            summary="敏严重不能碰",
            now_ts=now + 40,
            db_path=self.db_path,
        )
        self.assertFalse(split_2.get("ok"))
        self.assertEqual(split_2.get("reason"), "restricted_disclosure_l0_blocked")
        sn_2, sr_2, ss_2 = retrieve._scrub_profile_fields_for_display(
            ["花生过"],
            "群友",
            "敏严重不能碰",
            scope_val="user_public",
            entity_id="4002",
            prof_eff_ts=now + 40,
        )
        self.assertEqual(sn_2, "")
        self.assertEqual(ss_2, "")

        # 5b. 3-way split across nick + relationship + summary ("al" + "ler" + "gy")
        split_3 = ledger.upsert_profile(
            profile_key="user_public:4003",
            scope="user_public",
            entity_id="4003",
            nicknames=["al"],
            relationship="ler",
            summary="gy",
            now_ts=now + 40,
            db_path=self.db_path,
        )
        self.assertFalse(split_3.get("ok"))
        self.assertEqual(split_3.get("reason"), "restricted_disclosure_l0_blocked")
        sn_3, sr_3, ss_3 = retrieve._scrub_profile_fields_for_display(
            ["al"],
            "ler",
            "gy",
            scope_val="user_public",
            entity_id="4003",
            prof_eff_ts=now + 40,
        )
        self.assertEqual((sn_3, sr_3, ss_3), ("", "", ""))

        # 5c. Multi-nick split (["花生过", "敏患者"])
        split_n = ledger.upsert_profile(
            profile_key="user_public:4004",
            scope="user_public",
            entity_id="4004",
            nicknames=["花生过", "敏患者"],
            relationship="群友",
            summary="爱打游戏",
            now_ts=now + 40,
            db_path=self.db_path,
        )
        self.assertFalse(split_n.get("ok"))
        self.assertEqual(split_n.get("reason"), "restricted_disclosure_l0_blocked")

        # 5d. Explicit active 'never' memory on user 4001 still blocks "芒果过敏患者"
        with db.write_tx(self.db_path) as conn:
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, text, "
                "status, created_at, updated_at, disclosure_policy) VALUES "
                "('nv_mango_4001', 'dm:4001', '4001', '', 'stable', '健康', '对芒果严重过敏', "
                " 'active', ?, ?, 'never')",
                (now + 50, now + 50),
            )
            never_specs = ledger.load_active_never_match_specs(conn)
        blk_nv = ledger.upsert_profile(
            profile_key="user_public:4001",
            scope="user_public",
            entity_id="4001",
            nicknames=["芒果过敏患者"],
            relationship="群友",
            summary="平时喜欢写Python和打羽毛球",
            now_ts=now + 60,
            db_path=self.db_path,
        )
        self.assertFalse(blk_nv.get("ok"))
        self.assertEqual(blk_nv.get("reason"), "active_never_policy_protected")
        sn_nv, sr_nv, ss_nv = retrieve._scrub_profile_fields_for_display(
            ["芒果过敏患者"],
            "群友",
            "平时喜欢写Python和打羽毛球",
            scope_val="user_public",
            entity_id="4001",
            prof_eff_ts=now + 60,
            active_never_specs=never_specs,
        )
        self.assertEqual(sn_nv, "")
        self.assertEqual(sr_nv, "群友")
        self.assertEqual(ss_nv, "平时喜欢写Python和打羽毛球")

    def test_p1_4_5k_memories_plus_10_never_specs_recall_scalability(self) -> None:
        now = 1760000000
        topics = [
            ("饮食", "周末打算去市中心新开的重庆火锅店聚餐", '["火锅","聚餐"]'),
            ("游戏", "昨晚通宵打艾尔登法环终于过了女武神", '["游戏","艾尔登法环"]'),
            ("编程", "最近在用Python重写后端微服务架构", '["Python","后端"]'),
            ("运动", "每周三晚上去体育馆打两个小时羽毛球", '["羽毛球","运动"]'),
            ("电影", "上周去IMAX看了科幻新片特效太震撼了", '["电影","科幻"]'),
            ("音乐", "最近单曲循环一首老摇滚现场版吉他独奏", '["音乐","摇滚"]'),
            ("旅行", "计划国庆假期去川西自驾看雪山和湖泊", '["旅行","川西"]'),
            ("读书", "正在读三体第二部黑暗森林觉得构思绝妙", '["读书","三体"]'),
            ("宠物", "家里橘猫今天又把键盘线咬断了很无奈", '["橘猫","宠物"]'),
            ("学习", "每天早上背五十个日语单词准备考级", '["日语","学习"]'),
        ]
        secrets = [
            "小明去年胃癌住院做过化疗",
            "小红暗恋隔壁班班长三年",
            "老张背了五十万房贷压力很大",
            "阿强之前患抑郁症休学一年",
            "小李和前女友分手后非常难过",
            "王总公司资金链断裂欠债累累",
            "小赵秘密准备跳槽去海外工作",
            "老陈家庭矛盾严重准备离婚",
            "小周确诊焦虑症一直在吃药",
            "阿杰偷偷卖掉收藏还信用卡",
        ]
        with db.write_tx(self.db_path) as conn:
            rows = []
            for i in range(5000):
                ts = now - i * 60
                cat, txt, kw = topics[i % len(topics)]
                rows.append((
                    f"m_{i:05d}",
                    "group:100",
                    "",
                    "100",
                    "episodic" if i % 5 else "stable",
                    cat,
                    f"topic.{i}",
                    f"记录{i}：{txt}",
                    kw,
                    3 if i % 10 else 4,
                    1,
                    ts,
                    "active",
                    ts,
                    ts,
                    "normal",
                ))
            conn.executemany(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "keywords_json, importance, proof_count, last_mentioned_ts, status, created_at, updated_at, "
                "disclosure_policy) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                rows,
            )
            # Also insert 1 group row paraphrasing a 'never' secret (MUST still be blocked!)
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "keywords_json, importance, proof_count, last_mentioned_ts, status, created_at, updated_at, "
                "disclosure_policy) VALUES "
                "('m_leak_test', 'group:100', '', '100', 'stable', '聚餐', 'leak.test', "
                " '周末去吃重庆火锅听说老张背了五十万房贷压力很大', '[\"火锅\",\"房贷\"]', 5, 3, ?, 'active', ?, ?, 'normal')",
                (now, now, now),
            )
            for j, sec in enumerate(secrets):
                conn.execute(
                    "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                    "keywords_json, importance, proof_count, last_mentioned_ts, status, created_at, updated_at, "
                    "disclosure_policy) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        f"nv_{j}", f"dm:{5000 + j}", f"{5000 + j}", "", "stable", "隐私",
                        f"secret.{j}", sec, "[]", 5, 1, now, "active", now, now, "never",
                    ),
                )

        # Warm call to populate regex/module caches, then measure steady-state hot-path latency
        retrieve.build_recall_blocks(
            sender_id="1001",
            sender_name="小明",
            query="周末去吃重庆火锅聚餐",
            is_group=True,
            group_id="100",
            db_path=self.db_path,
            now_ts=now,
        )
        retrieve.clear_session_state()
        t0 = time.perf_counter()
        res = retrieve.build_recall_blocks(
            sender_id="1001",
            sender_name="小明",
            query="周末去吃重庆火锅聚餐",
            is_group=True,
            group_id="100",
            db_path=self.db_path,
            now_ts=now,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(
            elapsed_ms,
            150.0,
            f"5k-memory + 10-never build_recall_blocks too slow: {elapsed_ms:.1f}ms",
        )
        sel_ids = {m["id"] for m in res["selected"]}
        self.assertGreater(len(sel_ids), 0)
        self.assertNotIn("m_leak_test", sel_ids)
        self.assertNotIn("房贷", res["l2_block"])


if __name__ == "__main__":
    unittest.main()
