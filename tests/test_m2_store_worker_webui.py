#!/usr/bin/env python3
"""Tests for M2/M3: runtime.db migration, hakimi-worker DLQ bridge, WebUI v2.1 control plane,
native async ACPClient, ACPSessionPool, and lazy MediaHelperClient.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import sqlite3
import struct
import sys
import tempfile
import textwrap
import time
import unittest
import zlib
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import memory_engine.db as mem_db
from hakimi.acp import client as acp_client
from hakimi.acp import media_helper as acp_media
from hakimi.acp import pool as acp_pool
from hakimi.daemons import worker as hakimi_worker
from hakimi.store import jobs as store_jobs
from hakimi.store import messages as store_messages
from hakimi.store import migrate as store_migrate
from hakimi.store import runtime_db
from hakimi.store import tokens as store_tokens
from webui import memory_store as webui_mem
from webui import stores as webui_stores


def _make_1x1_png() -> bytes:
    """Create a valid 1x1 red RGB PNG using stdlib zlib/struct only."""
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = _chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    raw = b"\x00\xff\x00\x00"
    idat = _chunk(b"IDAT", zlib.compress(raw))
    iend = _chunk(b"IEND", b"")
    return sig + ihdr + idat + iend


class TestRuntimeDbMigration(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = os.path.join(self._tmp.name, "data")
        os.makedirs(self.data_dir, exist_ok=True)
        self._seed_legacy_data()

    def tearDown(self):
        self._tmp.cleanup()

    def _seed_legacy_data(self):
        # 1. chat_history.db (exact live schema)
        ch = sqlite3.connect(os.path.join(self.data_dir, "chat_history.db"))
        ch.executescript(
            """
            CREATE TABLE messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_key TEXT NOT NULL,
                message_id TEXT NOT NULL,
                message_seq TEXT NOT NULL DEFAULT '',
                ts INTEGER NOT NULL,
                user_id TEXT NOT NULL DEFAULT '',
                sender_name TEXT NOT NULL DEFAULT '',
                is_bot INTEGER NOT NULL DEFAULT 0,
                reply_to_id TEXT NOT NULL DEFAULT '',
                text TEXT NOT NULL DEFAULT '',
                has_image INTEGER NOT NULL DEFAULT 0,
                image_urls TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'live',
                UNIQUE(chat_key, message_id)
            );
            INSERT INTO messages(chat_key, message_id, ts, user_id, sender_name, is_bot, text, source)
            VALUES
              ('g:100', 'm1', 1700000001, '2001', 'Alice', 0, 'hello world', 'live'),
              ('g:100', 'm2', 1700000002, 'bot', '哈基米', 1, 'hi there', 'bot');
            """
        )
        ch.commit()
        ch.close()

        # 2. token_usage.db (exact live schema)
        tu = sqlite3.connect(os.path.join(self.data_dir, "token_usage.db"))
        tu.executescript(
            """
            CREATE TABLE token_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                day_key TEXT NOT NULL,
                hour_key TEXT NOT NULL DEFAULT '',
                session_key TEXT NOT NULL,
                chat_type TEXT NOT NULL,
                group_id TEXT NOT NULL DEFAULT '',
                sender_id TEXT NOT NULL DEFAULT '',
                sender_name TEXT NOT NULL DEFAULT '',
                agent_session_id TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL,
                precision TEXT NOT NULL DEFAULT 'exact',
                model TEXT NOT NULL DEFAULT '',
                thought_level TEXT NOT NULL DEFAULT '',
                input_tokens INTEGER NOT NULL DEFAULT 0,
                cached_read_tokens INTEGER NOT NULL DEFAULT 0,
                cached_write_tokens INTEGER NOT NULL DEFAULT 0,
                output_tokens INTEGER NOT NULL DEFAULT 0,
                thought_tokens INTEGER NOT NULL DEFAULT 0,
                total_tokens INTEGER NOT NULL DEFAULT 0,
                context_used INTEGER NOT NULL DEFAULT 0,
                context_size INTEGER NOT NULL DEFAULT 0,
                is_silent INTEGER NOT NULL DEFAULT 0,
                is_ambient INTEGER NOT NULL DEFAULT 0,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                response_len INTEGER NOT NULL DEFAULT 0,
                external_key TEXT NOT NULL UNIQUE
            );
            INSERT INTO token_events(ts, day_key, session_key, chat_type, group_id, source, total_tokens, external_key)
            VALUES
              (1700000010, '2026-12-05', 'onebot:100:2001', 'group', '100', 'chat', 1234, 'dk1'),
              (1700000020, '2026-12-05', 'g:100', 'group', '100', 'memory_consolidate', 567, 'dk2');
            CREATE TABLE sync_state (key TEXT PRIMARY KEY, val TEXT NOT NULL);
            INSERT INTO sync_state(key, val) VALUES ('cursor', '42');
            """
        )
        tu.commit()
        tu.close()

        # 3. group_requests.db
        gr = sqlite3.connect(os.path.join(self.data_dir, "group_requests.db"))
        gr.executescript(
            """
            CREATE TABLE group_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                flag TEXT NOT NULL UNIQUE,
                group_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                sub_type TEXT NOT NULL DEFAULT 'add',
                comment TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                created_at INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO group_requests(flag, group_id, user_id, comment, status, created_at, updated_at)
            VALUES ('flag_1', '100', '3001', 'let me in', 'pending', 1700000030, 1700000030);
            CREATE TABLE request_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                request_id INTEGER DEFAULT NULL,
                flag TEXT NOT NULL DEFAULT '',
                group_id TEXT NOT NULL DEFAULT '',
                payload_json TEXT NOT NULL DEFAULT '{}',
                created_at INTEGER NOT NULL
            );
            INSERT INTO request_events(event_type, request_id, flag, group_id, payload_json, created_at)
            VALUES ('created', 1, 'flag_1', '100', '{}', 1700000030);
            """
        )
        gr.commit()
        gr.close()

        # 4. stickers/index.json & agy_session_alias.json
        st_dir = os.path.join(self.data_dir, "stickers")
        os.makedirs(st_dir, exist_ok=True)
        with open(os.path.join(st_dir, "index.json"), "w", encoding="utf-8") as f:
            json.dump(
                {
                    "items": {
                        "st_1": {
                            "id": "st_1",
                            "filename": "cat.png",
                            "sha256": "abc123",
                            "enabled": True,
                            "description": "happy cat",
                            "tags": ["开心", "猫"],
                        }
                    }
                },
                f,
            )
        with open(os.path.join(self.data_dir, "agy_session_alias.json"), "w", encoding="utf-8") as f:
            json.dump(
                {
                    "cc-sid-1": {
                        "current": "sid-abc",
                        "turns_since_rollover": 4,
                        "untrusted_taint": ["dm:123"],
                    }
                },
                f,
            )

    def test_migrate_backup_verify_idempotent_and_export(self):
        rt_path = os.path.join(self.data_dir, "runtime.db")
        res1 = store_migrate.migrate_legacy_to_runtime_db(self.data_dir, runtime_db_path=rt_path)
        self.assertTrue(res1["ok"], res1)
        self.assertTrue(os.path.isdir(res1["backup_dir"]))
        self.assertTrue(os.path.isfile(os.path.join(res1["backup_dir"], "chat_history.db")))
        self.assertEqual(res1["counts"]["messages"]["target"], 2)
        self.assertEqual(res1["counts"]["token_events"]["target"], 2)
        self.assertEqual(res1["counts"]["group_requests"]["target"], 1)
        self.assertEqual(res1["counts"]["stickers"]["target"], 1)
        # SYS-H8: migrate.py no longer writes dead alias:<sid> rows into runtime.db:sessions
        self.assertEqual(res1["counts"]["sessions_alias"]["source"], 1)
        self.assertEqual(res1["counts"]["sessions_alias"]["target"], 0)
        self.assertEqual(res1["counts"]["sessions_alias"]["skipped"], 1)
        with runtime_db.read_conn(rt_path) as conn:
            alias_rows = conn.execute(
                "SELECT COUNT(*) FROM sessions WHERE chat_key LIKE 'alias:%'"
            ).fetchone()[0]
            self.assertEqual(alias_rows, 0)

        # Idempotency on second run
        res2 = store_migrate.migrate_legacy_to_runtime_db(
            self.data_dir, runtime_db_path=rt_path, create_backup=False
        )
        self.assertTrue(res2["ok"], res2)
        self.assertEqual(res2["counts"]["messages"]["target"], 2)
        self.assertEqual(res2["counts"]["token_events"]["target"], 2)

        # Verify covering index idx_te_day_source and daily query
        self.assertEqual(
            store_tokens.get_daily_source_tokens(["memory_consolidate"], day_key="2026-12-05", db_path=rt_path),
            567,
        )
        with runtime_db.read_conn(rt_path) as conn:
            plan_rows = conn.execute(
                "EXPLAIN QUERY PLAN SELECT COALESCE(SUM(total_tokens), 0) "
                "FROM token_events WHERE day_key = '2026-12-05' AND source = 'chat'"
            ).fetchall()
            plan_str = " ".join(str(tuple(r)) for r in plan_rows)
            self.assertIn("idx_te_day_source", plan_str)

        # Verify FTS5 search on migrated messages
        hits = store_messages.search_fts("g:100", "hello", db_path=rt_path)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["message_id"], "m1")

        # Verify export_legacy_snapshot rollback tool
        export_dir = os.path.join(self._tmp.name, "exported")
        exp = store_migrate.export_legacy_snapshot(rt_path, export_dir)
        self.assertTrue(exp["ok"], exp)
        self.assertEqual(exp["exported"]["messages"], 2)
        self.assertEqual(exp["exported"]["token_events"], 2)
        self.assertEqual(exp["exported"]["group_requests"], 1)
        self.assertTrue(os.path.isfile(os.path.join(export_dir, "chat_history.db")))


class TestHakimiWorkerDLQBridge(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.rt_db = os.path.join(self._tmp.name, "runtime.db")
        self.mem_db = os.path.join(self._tmp.name, "memory.db")
        runtime_db.init_db(self.rt_db)
        mem_db.init_db(self.mem_db)

    def tearDown(self):
        self._tmp.cleanup()

    def _enqueue_and_claim(self, chat_key="g:100"):
        store_jobs.enqueue(
            "memory_consolidate",
            {"chat_key": chat_key},
            dedup_key=f"mem_cons:{chat_key}",
            db_path=self.rt_db,
        )
        job = store_jobs.claim_next(
            worker_pid=os.getpid(),
            job_types=("memory_consolidate",),
            db_path=self.rt_db,
        )
        self.assertIsNotNone(job)
        return job

    def test_all_six_consolidate_result_mappings(self):
        ck = "g:100"

        # 1. dlq_quarantined -> mark done & immediately re-enqueue same chat_key
        job1 = self._enqueue_and_claim(ck)
        with mock.patch("memory_engine.consolidate.consolidate_window", return_value={"consolidated": False, "reason": "dlq_quarantined"}):
            hakimi_worker.handle_memory_consolidate_job(job1, mem_db_path=self.mem_db, runtime_db_path=self.rt_db)
        with runtime_db.read_conn(self.rt_db) as conn:
            r1 = conn.execute("SELECT status FROM worker_jobs WHERE id = ?", (job1["id"],)).fetchone()
            self.assertEqual(r1["status"], "done")
            pending = conn.execute(
                "SELECT id, status, run_after FROM worker_jobs WHERE dedup_key = ? AND status = 'pending'",
                (f"mem_cons:{ck}",),
            ).fetchall()
            self.assertEqual(len(pending), 1)

        # 2. backoff / llm_failed -> reschedule to consolidate_fail:<ck>.next_retry_ts without bumping attempts
        future_ts = int(time.time()) + 300
        with mem_db.write_tx(self.mem_db) as mconn:
            mem_db.set_meta(mconn, f"consolidate_fail:{ck}", json.dumps({"next_retry_ts": future_ts, "count": 2}))
        job2 = store_jobs.claim_next(worker_pid=os.getpid(), job_types=("memory_consolidate",), db_path=self.rt_db)
        orig_attempts = job2["attempts"]
        with mock.patch("memory_engine.consolidate.consolidate_window", return_value={"consolidated": False, "reason": "llm_failed"}):
            hakimi_worker.handle_memory_consolidate_job(job2, mem_db_path=self.mem_db, runtime_db_path=self.rt_db)
        with runtime_db.read_conn(self.rt_db) as conn:
            r2 = conn.execute("SELECT status, run_after, attempts FROM worker_jobs WHERE id = ?", (job2["id"],)).fetchone()
            self.assertEqual(r2["status"], "pending")
            self.assertEqual(r2["run_after"], future_ts)
            self.assertEqual(r2["attempts"], orig_attempts)

        # 3. lease_busy -> reschedule now + 5 without bumping attempts
        ck3 = "g:103"
        job3 = self._enqueue_and_claim(ck3)
        now_before = int(time.time())
        with mock.patch("memory_engine.consolidate.consolidate_window", return_value={"consolidated": False, "reason": "lease_busy"}):
            hakimi_worker.handle_memory_consolidate_job(job3, mem_db_path=self.mem_db, runtime_db_path=self.rt_db)
        with runtime_db.read_conn(self.rt_db) as conn:
            r3 = conn.execute("SELECT status, run_after, attempts FROM worker_jobs WHERE id = ?", (job3["id"],)).fetchone()
            self.assertEqual(r3["status"], "pending")
            self.assertGreaterEqual(r3["run_after"], now_before + 4)
            self.assertEqual(r3["attempts"], job3["attempts"])

        # 4. daily_budget_exceeded -> reschedule to next Beijing midnight
        ck4 = "g:104"
        job4 = self._enqueue_and_claim(ck4)
        with mock.patch("memory_engine.consolidate.consolidate_window", return_value={"consolidated": False, "reason": "daily_budget_exceeded"}):
            hakimi_worker.handle_memory_consolidate_job(job4, mem_db_path=self.mem_db, runtime_db_path=self.rt_db)
        with runtime_db.read_conn(self.rt_db) as conn:
            r4 = conn.execute("SELECT status, run_after FROM worker_jobs WHERE id = ?", (job4["id"],)).fetchone()
            self.assertEqual(r4["status"], "pending")
            self.assertGreater(r4["run_after"], int(time.time()))

        # 5. no_pending -> done
        ck5 = "g:105"
        job5 = self._enqueue_and_claim(ck5)
        with mock.patch("memory_engine.consolidate.consolidate_window", return_value={"consolidated": False, "reason": "no_pending"}):
            hakimi_worker.handle_memory_consolidate_job(job5, mem_db_path=self.mem_db, runtime_db_path=self.rt_db)
        with runtime_db.read_conn(self.rt_db) as conn:
            r5 = conn.execute("SELECT status FROM worker_jobs WHERE id = ?", (job5["id"],)).fetchone()
            self.assertEqual(r5["status"], "done")

        # 6. Chunked <=200 purge
        with runtime_db.write_tx(self.rt_db) as conn:
            conn.execute("UPDATE worker_jobs SET finished_at = 1 WHERE status = 'done'")
        deleted = store_jobs.purge_old_done(older_than_secs=60, chunk_size=200, db_path=self.rt_db)
        self.assertGreaterEqual(deleted, 2)

    def test_sleep_skip_llm_and_rollover_generation_zero(self):
        from hakimi.store import sessions as store_sessions
        # 1. memory_sleep with skip_llm=True passes llm_fn=False
        store_jobs.enqueue("memory_sleep", {"force": True, "skip_llm": True}, db_path=self.rt_db)
        sleep_job = store_jobs.claim_next(os.getpid(), job_types=("memory_sleep",), db_path=self.rt_db)
        self.assertIsNotNone(sleep_job)
        fake_pool = mock.MagicMock()
        worker = hakimi_worker.HakimiWorkerDaemon(
            project_dir=self._tmp.name,
            runtime_db_path=self.rt_db,
            mem_db_path=self.mem_db,
            warm_pool=fake_pool,
        )
        with mock.patch("memory_engine.sleep.run_sleep_cycle", return_value={"ok": True}) as m_sleep:
            worker._handle_memory_sleep(sleep_job)
            m_sleep.assert_called_once()
            self.assertIs(m_sleep.call_args.kwargs.get("llm_fn"), False)

        # 2. rollover_summary stages pending_summary when session_generation matches CAS
        sess_init = store_sessions.upsert_session("g:777", active_agy_sid="sid-0", db_path=self.rt_db)
        gen = int(sess_init["session_generation"])
        store_messages.upsert_messages(
            [{"chat_key": "g:777", "message_id": "m1", "ts": int(time.time()), "user_id": "101", "sender_name": "A", "text": "聊了聊游戏"}],
            db_path=self.rt_db,
        )
        fake_pool.run_oneshot_sync.return_value = ("聊过游戏话题", {"total_tokens": 12}, "")
        store_jobs.enqueue("rollover_summary", {"chat_key": "g:777", "session_generation": gen}, db_path=self.rt_db)
        roll_job = store_jobs.claim_next(os.getpid(), job_types=("rollover_summary",), db_path=self.rt_db)
        worker._handle_rollover_summary(roll_job)
        sess = store_sessions.get_session("g:777", db_path=self.rt_db)
        self.assertIn("聊过游戏话题", sess.get("pending_summary") or "")


class TestWebUIDLQAndDMRedact(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.mem_db = os.path.join(self._tmp.name, "memory.db")
        self.rt_db = os.path.join(self._tmp.name, "runtime.db")
        mem_db.init_db(self.mem_db)
        runtime_db.init_db(self.rt_db)

        self._patches = [
            mock.patch.object(webui_stores, "_get_memory_db_path", return_value=self.mem_db),
            mock.patch.object(
                webui_stores,
                "parse_bot_env",
                return_value={
                    "USER_MEMORY_ENABLED": "1",
                    "CORE_ENGINE": "native",
                    "RUNTIME_DB_PATH": self.rt_db,
                    "ADMIN_QQ_IDS": "999999",
                },
            ),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    def test_dm_redaction_and_disclosure_policy_occ_and_tombstone(self):
        uid = "123456"
        secret_key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
        gh_token = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD"

        res = webui_mem.update_memory(
            uid,
            {
                "dm_profile": {
                    "summary": f"my key is {secret_key}",
                    "relationship": "friend",
                    "facts": [
                        {
                            "text": f"uses token {gh_token} for ci",
                            "disclosure_policy": "implicit_only",
                        },
                        {
                            "text": "likes ramen",
                            "disclosure_policy": "on_request_only",
                        },
                    ],
                    "inside_jokes": [],
                },
                "dm_nicknames": [f"nick {secret_key}"],
            },
        )
        dm_prof = res["record"]["dm_profile"]
        self.assertNotIn(secret_key, dm_prof["summary"])
        self.assertNotIn(gh_token, dm_prof["facts"][0]["text"])
        self.assertFalse(any(secret_key in n for n in res["record"]["dm_nicknames"]))

        dp_by_text = {it["text"]: it["disclosure_policy"] for it in dm_prof["facts"]}
        self.assertEqual(dp_by_text.get("likes ramen"), "on_request_only")

        # OCC hash MUST include disclosure_policy
        old_rev = res["revisions"]["dm"]
        ramen_item = next(it for it in dm_prof["facts"] if it["text"] == "likes ramen")
        res2 = webui_mem.update_memory(
            uid,
            {
                "dm_profile": {
                    "summary": dm_prof["summary"],
                    "relationship": dm_prof["relationship"],
                    "facts": [
                        {
                            "id": ramen_item["id"],
                            "text": ramen_item["text"],
                            "disclosure_policy": "normal",
                        }
                    ],
                    "inside_jokes": [],
                },
                "revisions": {"dm": old_rev},
                "retract_false_claim": True,
            },
        )
        self.assertNotEqual(res2["revisions"]["dm"], old_rev)

        # Updating again with stale old_rev MUST raise 409
        with self.assertRaises(webui_mem.StoreError) as cm:
            webui_mem.update_memory(
                uid,
                {
                    "dm_profile": res2["record"]["dm_profile"],
                    "revisions": {"dm": old_rev},
                },
            )
        self.assertEqual(cm.exception.status_code, 409)

        # Retracted omitted item created a tombstone
        tombs = webui_mem.list_memory_tombstones()
        self.assertEqual(tombs["total"], 1)
        tid = tombs["items"][0]["id"]
        stats = webui_mem.get_memory_summary_stats()["stats"]
        self.assertEqual(stats["tombstones_count"], 1)

        del_res = webui_mem.delete_memory_tombstone(tid)
        self.assertTrue(del_res["deleted"])
        self.assertEqual(webui_mem.list_memory_tombstones()["total"], 0)

    def test_dlq_atomic_replay_discard_and_delete_memory(self):
        uid = "222333"
        ck = f"dm:{uid}"
        now = int(time.time())
        with mem_db.write_tx(self.mem_db) as conn:
            cur1 = conn.execute(
                "INSERT INTO raw_messages(chat_key, scope, group_id, sender_uid, sender_name, role, text, ts, distilled, window_id) "
                "VALUES (?, ?, '', ?, 'Bob', 'user', 'poison msg 1', ?, 3, 'w1')",
                (ck, ck, uid, now),
            )
            mid1 = int(cur1.lastrowid)
            cur2 = conn.execute(
                "INSERT INTO raw_messages(chat_key, scope, group_id, sender_uid, sender_name, role, text, ts, distilled, window_id) "
                "VALUES (?, ?, '', ?, 'Bob', 'user', 'poison msg 2', ?, 3, 'w2')",
                (ck, ck, uid, now + 1),
            )
            mid2 = int(cur2.lastrowid)
            mem_db.set_meta(conn, f"consolidate_fail:{ck}", json.dumps({"count": 3, "next_retry_ts": now + 9999}))

        dlq = webui_mem.list_dlq_messages()
        self.assertEqual(dlq["total"], 2)
        self.assertEqual(webui_mem.get_memory_summary_stats()["stats"]["dlq_count"], 2)

        # Atomic replay: distilled 3->0, window_id='', consolidate_fail deleted, worker_job enqueued
        rep = webui_mem.replay_dlq_message(mid1)
        self.assertTrue(rep["replayed"])
        self.assertGreater(rep["job_id"], 0)
        with mem_db.read_conn(self.mem_db) as conn:
            row = conn.execute("SELECT distilled, window_id FROM raw_messages WHERE id = ?", (mid1,)).fetchone()
            self.assertEqual(row["distilled"], 0)
            self.assertEqual(row["window_id"], "")
            self.assertEqual(mem_db.get_meta(conn, f"consolidate_fail:{ck}", ""), "")
        with runtime_db.read_conn(self.rt_db) as rconn:
            j = rconn.execute("SELECT job_type, dedup_key, status FROM worker_jobs WHERE id = ?", (rep["job_id"],)).fetchone()
            self.assertEqual(j["job_type"], "memory_consolidate")
            self.assertEqual(j["dedup_key"], f"mem_cons:{ck}")
            self.assertEqual(j["status"], "pending")

        # Discard mid2: 3 -> 2
        disc = webui_mem.discard_dlq_message(mid2)
        self.assertTrue(disc["discarded"])
        with mem_db.read_conn(self.mem_db) as conn:
            row2 = conn.execute("SELECT distilled FROM raw_messages WHERE id = ?", (mid2,)).fetchone()
            self.assertEqual(row2["distilled"], 2)

        # delete_memory covers distilled IN (0, 3) and clears consolidate_fail:dm:{uid}
        with mem_db.write_tx(self.mem_db) as conn:
            conn.execute(
                "INSERT INTO raw_messages(chat_key, scope, group_id, sender_uid, sender_name, role, text, ts, distilled) "
                "VALUES ('g:555', 'group:555', '555', ?, 'Bob', 'user', 'group dlq', ?, 3)",
                (uid, now + 5),
            )
            mem_db.set_meta(conn, f"consolidate_fail:{ck}", json.dumps({"count": 1}))
        webui_mem.delete_memory(uid)
        with mem_db.read_conn(self.mem_db) as conn:
            rem = conn.execute(
                "SELECT COUNT(*) FROM raw_messages WHERE sender_uid = ? AND distilled IN (0, 3)",
                (uid,),
            ).fetchone()[0]
            self.assertEqual(rem, 0)
            self.assertEqual(mem_db.get_meta(conn, f"consolidate_fail:{ck}", ""), "")


class TestACPClientPoolAndMediaHelper(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.home_dir = os.path.join(self._tmp.name, "agy_home")
        os.makedirs(self.home_dir, exist_ok=True)
        self.rt_db = os.path.join(self._tmp.name, "runtime.db")
        runtime_db.init_db(self.rt_db)
        self.mock_acp_script = os.path.join(self._tmp.name, "mock_agy.py")
        with open(self.mock_acp_script, "w", encoding="utf-8") as f:
            f.write(
                textwrap.dedent(
                    """\
                    import json, os, sys
                    cfg_order = []
                    sess_counter = 0
                    gdir = ""
                    argv = sys.argv[1:]
                    for i, a in enumerate(argv):
                        if a == "--gemini-dir" and i + 1 < len(argv):
                            gdir = argv[i + 1]
                    cli_dir = os.path.join(gdir or os.environ.get("HOME", ""), "antigravity-cli")
                    conv_dir = os.path.join(cli_dir, "conversations")
                    os.makedirs(conv_dir, exist_ok=True)
                    unknown_resp_code = None
                    def send(obj):
                        sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\\n")
                        sys.stdout.flush()
                    for line in sys.stdin:
                        line = line.strip()
                        if not line:
                            continue
                        msg = json.loads(line)
                        mid = msg.get("id")
                        method = msg.get("method", "")
                        params = msg.get("params") or {}
                        if mid == "srv-2" and "error" in msg:
                            unknown_resp_code = msg["error"].get("code")
                            continue
                        if method == "initialize":
                            send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1}})
                        elif method == "session/new":
                            sess_counter += 1
                            sid = f"00000000-0000-4000-8000-{os.getpid() % 100000000:08d}{sess_counter:04d}"
                            with open(os.path.join(conv_dir, f"{sid}.db"), "w") as df:
                                df.write("x")
                            send({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": sid}})
                        elif method == "session/set_config_option":
                            cfg_order.append((params.get("configId"), params.get("value")))
                            send({"jsonrpc": "2.0", "id": mid, "result": {"ok": True}})
                        elif method == "session/load":
                            sid = params.get("sessionId")
                            send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "REPLAY_NOISE"}}}})
                            send({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": sid}})
                        elif method == "session/prompt":
                            sid = params.get("sessionId")
                            blocks = params.get("prompt") or []
                            txt = " ".join(b.get("text", "") for b in blocks if b.get("type") == "text")
                            if "TRIGGER_PERM" in txt:
                                send({"jsonrpc": "2.0", "id": "srv-2", "method": "unknown/server_method", "params": {}})
                                send({"jsonrpc": "2.0", "id": "srv-1", "method": "session/request_permission", "params": {"sessionId": sid, "toolCall": {"title": "run_shell_command"}, "options": [{"optionId": "allow", "kind": "allow_once"}]}})
                                continue
                            send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": f"ECHO:{txt}|CFG:{json.dumps(cfg_order)}"}}}})
                            send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn", "usage": {"inputTokens": 10, "outputTokens": 5, "totalTokens": 15}}})
                        elif method == "session/cancel":
                            pass
                        elif method == "session/close":
                            send({"jsonrpc": "2.0", "id": mid, "result": {"closed": True}})
                    """
                )
            )
        self.mock_wrapper = os.path.join(self._tmp.name, "agy-mock")
        with open(self.mock_wrapper, "w", encoding="utf-8") as f:
            f.write(f"#!/bin/sh\nexec {sys.executable} {self.mock_acp_script} \"$@\"\n")
        os.chmod(self.mock_wrapper, 0o755)

    def tearDown(self):
        self._tmp.cleanup()

    def test_acp_client_async_order_replay_mute_fail_closed_and_gc(self):
        async def _run():
            c = acp_client.ACPClient(
                agy_bin=self.mock_wrapper,
                cwd=self._tmp.name,
                agent="hajimi-chat",
                gemini_dir=self.home_dir,
                privileged=False,
            )
            await c.start()
            sid = await c.new_session()
            await c.configure_session(sid, model="gemini-4-neon", thought_level="medium")
            text, usage, err = await c.prompt(sid, [{"type": "text", "text": "hello"}], timeout=10.0)
            self.assertEqual(err, "")
            self.assertIn("ECHO:hello", text)
            self.assertEqual(usage["total_tokens"], 15)
            # Verify model was set strictly BEFORE thought_level
            self.assertIn('[["model", "gemini-4-neon"], ["thought_level", "medium"]]', text)

            # session/load replay noise must NOT leak into subsequent prompt
            self.assertTrue(await c.load_session(sid))
            text2, _, err2 = await c.prompt(sid, [{"type": "text", "text": "after-load"}], timeout=10.0)
            self.assertEqual(err2, "")
            self.assertNotIn("REPLAY_NOISE", text2)
            self.assertIn("ECHO:after-load", text2)

            # session/close + 4-artifact GC removes owned .db
            db_artifact = os.path.join(self.home_dir, "antigravity-cli", "conversations", f"{sid}.db")
            self.assertTrue(os.path.isfile(db_artifact))
            self.assertTrue(await c.close_session(sid, gc_artifacts=True))
            self.assertFalse(os.path.exists(db_artifact))

            # Fail-closed permission abort on group sandbox kills stalled process fast
            sid2 = await c.new_session()
            t0 = time.monotonic()
            _, _, err_perm = await c.prompt(
                sid2,
                [{"type": "text", "text": "TRIGGER_PERM"}],
                timeout=15.0,
                abort_kill_grace=0.3,
            )
            self.assertEqual(err_perm, "permission_request_rejected")
            self.assertLess(time.monotonic() - t0, 5.0)
            await c.stop()

        asyncio.run(_run())

    def test_acp_session_pool_isolation_and_warm_worker_adapter(self):
        async def _run():
            pool = acp_pool.ACPSessionPool(
                agy_bin=self.mock_wrapper,
                chat_cwd=self._tmp.name,
                admin_cwd=self._tmp.name,
                gemini_dir=self.home_dir,
                max_sessions_per_proc=2,
                runtime_db_path=self.rt_db,
            )
            try:
                g_client, g_sid, _ = await pool.acquire_session("g:100", privileged=False)
                dm_client, dm_sid, _ = await pool.acquire_session("dm:999", privileged=True)
                self.assertNotEqual(g_client.pid, dm_client.pid)
                self.assertNotEqual(g_sid, dm_sid)
            finally:
                await pool.stop_all()

        asyncio.run(_run())

        worker_pool = acp_pool.WarmWorkerACPPool(
            agy_bin=self.mock_wrapper,
            worker_cwd=self._tmp.name,
            gemini_dir=self.home_dir,
        )
        try:
            text, usage, err = worker_pool.run_oneshot_sync(
                [{"type": "text", "text": "json please"}],
                model="gemini-4-neon",
                thought_level="low",
                timeout=10.0,
            )
            self.assertEqual(err, "")
            self.assertIn("ECHO:json please", text)
            self.assertEqual(usage["total_tokens"], 15)
        finally:
            worker_pool.stop_sync_bridge()

    def test_media_helper_lazy_subprocess(self):
        png_bytes = _make_1x1_png()

        async def _run():
            helper = acp_media.MediaHelperClient(idle_secs=30.0, project_dir=_ROOT)
            try:
                out = await helper.normalize_image(png_bytes, max_dim=128)
                self.assertTrue(out.get("ok"), out)
                self.assertGreater(len(out.get("b64", "")), 0)
                self.assertIn(out.get("mime"), ("image/png", "image/jpeg", "image/webp"))
                decoded = base64.b64decode(out["b64"])
                self.assertGreater(len(decoded), 10)
            finally:
                await helper.stop()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
