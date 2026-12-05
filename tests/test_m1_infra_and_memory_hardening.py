"""M1 verification tests: hakimi/infra Layer 0 + memory_engine v2.1 hardening."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
import unittest

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

from hakimi.infra import env as h_env  # noqa: E402
from hakimi.infra import locks as h_locks  # noqa: E402
from hakimi.infra import plugin_host as h_phost  # noqa: E402
from hakimi.infra import plugins as h_plugins  # noqa: E402
from hakimi.infra import sanitize as h_san  # noqa: E402
from hakimi.infra import sqlite as h_sql  # noqa: E402
from memory_engine import consolidate, db, ingest, retrieve, sleep, wiki  # noqa: E402
from tests._isolation import IsolatedProjectMixin  # noqa: E402


class TestM1InfraAndMemoryHardening(IsolatedProjectMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.paths = self.start_project_isolation(stub_services=False)
        self.db_path = self.paths["memory_db"]
        db.init_db(self.db_path)

    def tearDown(self) -> None:
        consolidate.set_acp_oneshot_runner(None)
        db.close_connections()
        self.stop_project_isolation()

    def test_infra_sanitize_redos_and_large_chunking(self) -> None:
        # >16KB payload with secret at the tail must be scrubbed cleanly & fast (<0.5s)
        pad = ("hello world ordinary chat text " * 700)
        secret_tail = " my api_key = sk-abcdefghijklmnop123456 and phone 13812345678"
        t0 = time.monotonic()
        out = h_san.redact_sensitive_text(pad + secret_tail)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5)
        self.assertNotIn("sk-abcdefghijklmnop123456", out)
        self.assertNotIn("13812345678", out)
        self.assertIn("[REDACTED:SECRET]", out)
        self.assertIn("[REDACTED:PHONE]", out)

    def test_sleep_v4_privacy_and_merge(self) -> None:
        now = db.now_ts()
        old_ts = now - 90 * 86400
        with db.write_tx(self.db_path) as conn:
            # 1. Phase 1b DLQ/pending protection
            conn.execute(
                "INSERT INTO raw_messages(chat_key, scope, group_id, sender_uid, role, text, ts, distilled, window_id) "
                "VALUES ('g:100', 'group:100', '100', '2001', 'user', 'pending row', ?, 0, '')",
                (old_ts,),
            )
            conn.execute(
                "INSERT INTO raw_messages(chat_key, scope, group_id, sender_uid, role, text, ts, distilled, window_id) "
                "VALUES ('g:100', 'group:100', '100', '2001', 'user', 'dlq row', ?, 3, 'dlq_1')",
                (old_ts,),
            )
            conn.execute(
                "INSERT INTO raw_messages(chat_key, scope, group_id, sender_uid, role, text, ts, distilled, window_id) "
                "VALUES ('g:100', 'group:100', '100', '2001', 'user', 'done row', ?, 1, 'w1')",
                (old_ts,),
            )
            # 2. Phase 3 L0 privacy filter targets
            db.upsert_profile_touch(conn, "user_public:2001", "user_public", "2001", "Alice", group_id="100", ts=now)
            for mid, txt, dp, orig, prov in (
                ("m_ok", "Alice 喜欢喝拿铁", "normal", "user_spontaneous", "user_stated"),
                ("m_imp", "Alice 对花生严重过敏", "implicit_only", "user_spontaneous", "user_stated"),
                ("m_req", "Alice 去年经历过分手低谷", "on_request_only", "user_spontaneous", "user_stated"),
                ("m_inf", "Alice 可能讨厌加班", "normal", "model_inferred", "model_inferred"),
                ("m_rea", "Alice 附和过喜欢猫", "normal", "reactive_to_bot", "user_stated"),
            ):
                conn.execute(
                    "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, text, "
                    "importance, proof_count, status, created_at, updated_at, last_mentioned_ts, "
                    "provenance, confidence, disclosure_policy, evidence_origin, distinct_sessions_json) "
                    "VALUES (?, 'user_public', '2001', '', 'stable', '偏好', ?, 4, 1, 'active', ?, ?, ?, ?, 0.78, ?, ?, '[\"g:100:2026-12-01\"]')",
                    (mid, txt, now, now, now, prov, dp, orig),
                )
            # 3. Phase 2a near-duplicate pair in same session with differing disclosure_policy & origin
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, text, "
                "importance, proof_count, status, created_at, updated_at, last_mentioned_ts, "
                "provenance, confidence, disclosure_policy, evidence_origin, distinct_sessions_json) "
                "VALUES ('m_dup1', 'user_public', '2002', '', 'stable', '习惯', 'Bob 每天早上八点喝美式咖啡', "
                "3, 1, 'active', ?, ?, ?, 'user_stated', 0.78, 'normal', 'user_spontaneous', '[\"g:100:2026-12-01\"]')",
                (now - 60, now - 60, now - 60),
            )
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, text, "
                "importance, proof_count, status, created_at, updated_at, last_mentioned_ts, "
                "provenance, confidence, disclosure_policy, evidence_origin, distinct_sessions_json) "
                "VALUES ('m_dup2', 'user_public', '2002', '', 'stable', '习惯', 'Bob 每天早上八点喝美式咖啡提神', "
                "3, 1, 'active', ?, ?, ?, 'user_stated', 0.58, 'implicit_only', 'group_observed', '[\"g:100:2026-12-01\"]')",
                (now - 30, now - 30, now - 30),
            )

        # Phase 1b with retention=30 days must delete ONLY distilled=1, keeping 0 and 3!
        os.environ["MEMORY_RAW_RETENTION_DAYS"] = "30"
        try:
            _arch, purged, _tr, _au, _ho = sleep._phase1_expiry_and_cleanup(self.db_path, now)
        finally:
            os.environ["MEMORY_RAW_RETENTION_DAYS"] = "0"
        self.assertEqual(purged, 1)
        with db.read_conn(self.db_path) as conn:
            rem_dist = sorted(int(r[0]) for r in conn.execute("SELECT distilled FROM raw_messages").fetchall())
        self.assertEqual(rem_dist, [0, 3])

        # Phase 2a near-dup merge: strictest disclosure_policy, highest origin, NO single-session proof_count inflation
        merged, _cr, _cf, _intr = sleep._phase2_dedup_and_conflicts(
            self.db_path, now, llm_fn=False, is_interrupted=lambda: False
        )
        self.assertEqual(merged, 1)
        with db.read_conn(self.db_path) as conn:
            surv = conn.execute(
                "SELECT proof_count, disclosure_policy, evidence_origin, distinct_sessions_json "
                "FROM memories WHERE owner_uid = '2002' AND status = 'active'"
            ).fetchone()
        self.assertIsNotNone(surv)
        self.assertEqual(int(surv["proof_count"]), 1)
        self.assertEqual(surv["disclosure_policy"], "implicit_only")
        self.assertEqual(surv["evidence_origin"], "user_spontaneous")

        # Phase 3 L0 privacy guard: prompt MUST only see m_ok, NEVER implicit_only/on_request_only/model_inferred/reactive_to_bot
        seen_prompts: list[str] = []

        def _capture_llm(prompt: str, *_args, **_kwargs):
            seen_prompts.append(prompt)
            return {"summary": "喜欢拿铁的群友", "relationship": "熟人"}

        refreshed, _intr2 = sleep._phase3_profile_refresh(
            self.db_path, now, llm_fn=_capture_llm, is_interrupted=lambda: False
        )
        self.assertGreaterEqual(refreshed, 1)
        alice_prompts = [p for p in seen_prompts if "拿铁" in p]
        self.assertEqual(len(alice_prompts), 1)
        self.assertNotIn("花生", alice_prompts[0])
        self.assertNotIn("分手", alice_prompts[0])
        self.assertNotIn("加班", alice_prompts[0])
        self.assertNotIn("附和", alice_prompts[0])

    def test_stage_wiki_candidate_preserves_v4_columns(self) -> None:
        res = wiki.stage_wiki_candidate(
            [
                {
                    "id": "wk_v4_1",
                    "scope": "user_public",
                    "owner_uid": "3001",
                    "text": "对海鲜过敏",
                    "disclosure_policy": "implicit_only",
                    "evidence_origin": "user_spontaneous",
                    "distinct_sessions": ["g:100:2026-12-01"],
                }
            ],
            db_path=self.db_path,
        )
        self.assertTrue(res["ok"])
        with db.read_conn(self.db_path) as conn:
            row = conn.execute(
                "SELECT disclosure_policy, evidence_origin, distinct_sessions_json FROM memories WHERE id = 'wk_v4_1'"
            ).fetchone()
        self.assertEqual(row["disclosure_policy"], "implicit_only")
        self.assertEqual(row["evidence_origin"], "user_spontaneous")
        self.assertIn("g:100:2026-12-01", row["distinct_sessions_json"])

    def test_wiki_and_profile_preview_render_disclosure_policy(self) -> None:
        now = db.now_ts()
        with db.write_tx(self.db_path) as conn:
            db.upsert_profile_touch(conn, "user_public:4001", "user_public", "4001", "Carol", group_id="500", ts=now)
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, text, "
                "importance, proof_count, status, created_at, updated_at, last_mentioned_ts, disclosure_policy) "
                "VALUES ('m_dp_1', 'user_public', '4001', '', 'stable', '健康', '对芒果过敏', 5, 2, 'active', ?, ?, ?, 'implicit_only')",
                (now, now, now),
            )
            conn.execute(
                "INSERT INTO memories(id, scope, owner_uid, group_id, kind, category, text, "
                "importance, proof_count, status, created_at, updated_at, last_mentioned_ts, disclosure_policy) "
                "VALUES ('m_dp_2', 'user_public', '4001', '', 'stable', '往事', '小时候转学过三次', 4, 2, 'active', ?, ?, ?, 'on_request_only')",
                (now, now, now),
            )
        prev = retrieve.build_profile_preview_block("4001", "Carol", is_group=True, db_path=self.db_path)
        self.assertIn("隐式遵守·勿主动提及", prev)
        self.assertIn("仅被问及时提及", prev)
        wk = retrieve.query_wiki_page("芒果", is_group=True, group_id="500", user_id="4001", db_path=self.db_path, record_trace=False)
        self.assertIn("隐式遵守·勿主动提及", wk["block"])

    def test_consolidate_acp_runner_seam_preserves_dlq_and_format_retry(self) -> None:
        now = db.now_ts()
        ingest.record_message(
            chat_key="dm:5001",
            is_group=False,
            sender_uid="5001",
            sender_name="Dave",
            text="我最近每天都在练习弹吉他准备年底演出",
            ts=now - 10,
            db_path=self.db_path,
        )
        # 1. Transient errors via acp_runner must NEVER quarantine into DLQ (distilled stays 0)
        os.environ["MEMORY_AGY_TRANSPORT"] = "acp"
        for err_msg in ("timeout", "acp_error: 429 rate limited", "acp_error: 503 unavailable", "spawn_failed: OSError", "tool_call_aborted", "process_exited"):
            consolidate.set_acp_oneshot_runner(lambda *_a, _e=err_msg, **_kw: ("", None, _e))
            res = consolidate.consolidate_window("dm:5001", db_path=self.db_path, llm_fn=None, force=True, now_ts=now)
            self.assertEqual(res.get("reason"), "llm_failed")
            with db.write_tx(self.db_path) as conn:
                # Clear backoff between simulated transient failures
                conn.execute("DELETE FROM meta_kv WHERE key = 'consolidate_fail:dm:5001'")
                d_vals = [int(r[0]) for r in conn.execute("SELECT distilled FROM raw_messages WHERE chat_key='dm:5001'").fetchall()]
            self.assertEqual(d_vals, [0], f"Transient error {err_msg} wrongly entered DLQ!")

        # 2. Bad JSON on attempt 1 triggers [格式纠偏] on attempt 2 via acp_runner
        calls: list[str] = []

        def _retry_runner(blocks, **_kw):
            prompt_txt = blocks[0]["text"]
            calls.append(prompt_txt)
            if len(calls) == 1:
                return "not valid json", {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15}, ""
            return json.dumps({"window_handoff": {"summary": "Dave 练吉他"}, "ops": []}), {"input_tokens": 12, "output_tokens": 8, "total_tokens": 20}, ""

        consolidate.set_acp_oneshot_runner(_retry_runner)
        res2 = consolidate.consolidate_window("dm:5001", db_path=self.db_path, llm_fn=None, force=True, now_ts=now)
        self.assertTrue(res2.get("consolidated"))
        self.assertEqual(len(calls), 2)
        self.assertIn("[JSON Schema]", calls[0])
        self.assertIn("[格式纠偏]", calls[1])

    def test_plugin_ast_audit_and_lazy_host(self) -> None:
        ok_bad, viols = h_plugins.ast_audit_plugin_source("import subprocess\nimport os\nx = os.environ\n")
        self.assertFalse(ok_bad)
        self.assertIn("forbidden_import:subprocess", viols)
        self.assertIn("forbidden_os_environ", viols)
        ok_good, viols2 = h_plugins.ast_audit_plugin_source("def on_ws_inbound(obj, ctx):\n    return obj, False\n")
        self.assertTrue(ok_good)
        self.assertEqual(viols2, [])

        async def _run() -> None:
            # Zero processes when no third-party plugins configured
            host_empty = h_phost.PluginHostClient(plugin_paths=[])
            p_out, drop = await host_empty.run_hook("on_ws_inbound", {"a": 1}, {})
            self.assertEqual(p_out, {"a": 1})
            self.assertFalse(drop)
            self.assertFalse(host_empty.is_running)

            # With 1 safe plugin, lazy-starts scrubbed subprocess and executes hook
            with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tf:
                tf.write("def on_ws_inbound(obj, ctx):\n    obj = dict(obj)\n    obj['tagged'] = True\n    return obj, False\n")
                p_path = tf.name
            host = h_phost.PluginHostClient(plugin_paths=[p_path], hook_timeout=3.0)
            try:
                out, dropped = await host.run_hook("on_ws_inbound", {"msg": "hi"}, {})
                self.assertFalse(dropped)
                self.assertTrue(out.get("tagged"))
                self.assertTrue(host.is_running)
            finally:
                await host.stop()
                os.unlink(p_path)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
