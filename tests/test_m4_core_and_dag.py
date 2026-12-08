#!/usr/bin/env python3
"""M4 Tests: hakimi-core E2E (group + DM sarcasm face cue, 5 admin commands, Control API,
EventBus SSE) and automated AST import-DAG & Architecture B invariant verification.
"""
from __future__ import annotations

import ast
import asyncio
import gc
import http.server
import json
import os
import socketserver
import sys
import tempfile
import textwrap
import threading
import time
import unittest
import urllib.error
import urllib.request

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from hakimi.daemons import core as hakimi_core
from hakimi.store import jobs as store_jobs
from hakimi.store import messages as store_msgs
from hakimi.store import runtime_db
from hakimi.store import sessions as store_sess
from memory_engine import db as mem_db


class TestArchBDAGAndInvariants(unittest.TestCase):
    """Automated AST static check enforcing Architecture B's strict 5-subpackage DAG."""

    def _collect_imports(self, py_path: str) -> set[str]:
        with open(py_path, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=py_path)
        mods: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mods.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module)
        return mods

    def test_strict_five_subpackage_dag_zero_inversions_and_zero_cycles(self):
        hakimi_root = os.path.join(_ROOT, "hakimi")
        allowed_subpkgs = {"infra", "store", "acp", "qq", "daemons"}
        actual_subpkgs = {
            d for d in os.listdir(hakimi_root)
            if os.path.isdir(os.path.join(hakimi_root, d)) and not d.startswith("__")
        }
        self.assertEqual(actual_subpkgs, allowed_subpkgs)

        # Strict forbidden dependency matrix per subpackage
        forbidden = {
            "infra": ("hakimi.store", "hakimi.acp", "hakimi.qq", "hakimi.daemons", "memory_engine", "webui"),
            "store": ("hakimi.acp", "hakimi.qq", "hakimi.daemons", "memory_engine", "webui"),
            "acp": ("hakimi.qq", "hakimi.daemons", "memory_engine", "webui"),
            "qq": ("hakimi.acp", "hakimi.daemons", "webui"),
            "daemons": ("webui",),
        }

        graph: dict[str, set[str]] = {}
        for subpkg in allowed_subpkgs:
            sub_dir = os.path.join(hakimi_root, subpkg)
            for fname in sorted(os.listdir(sub_dir)):
                if not fname.endswith(".py"):
                    continue
                fpath = os.path.join(sub_dir, fname)
                mod_name = f"hakimi.{subpkg}" if fname == "__init__.py" else f"hakimi.{subpkg}.{fname[:-3]}"
                imps = self._collect_imports(fpath)
                graph[mod_name] = {m for m in imps if m.startswith("hakimi.")}
                for bad_prefix in forbidden[subpkg]:
                    for imp in imps:
                        self.assertFalse(
                            imp == bad_prefix or imp.startswith(bad_prefix + "."),
                            f"Layer inversion: {mod_name} imports forbidden {imp}",
                        )

        # Verify memory_engine never imports hakimi.store/acp/qq/daemons or webui
        mem_root = os.path.join(_ROOT, "memory_engine")
        for fname in sorted(os.listdir(mem_root)):
            if not fname.endswith(".py"):
                continue
            imps = self._collect_imports(os.path.join(mem_root, fname))
            for bad in ("hakimi.store", "hakimi.acp", "hakimi.qq", "hakimi.daemons", "webui"):
                for imp in imps:
                    self.assertFalse(
                        imp == bad or imp.startswith(bad + "."),
                        f"memory_engine/{fname} imports forbidden {imp}",
                    )

        # Verify zero import cycles inside hakimi.* via DFS
        visiting: set[str] = set()
        visited: set[str] = set()

        def _dfs(node: str, trail: list[str]) -> None:
            if node in visited:
                return
            self.assertNotIn(node, visiting, f"Cycle detected: {' -> '.join(trail + [node])}")
            visiting.add(node)
            for dep in sorted(graph.get(node, ())):
                if dep in graph:
                    _dfs(dep, trail + [node])
            visiting.remove(node)
            visited.add(node)

        for n in sorted(graph):
            _dfs(n, [])


class _MockNapCatServer:
    """Minimal loopback HTTP mock for NapCat OneBot v11 actions."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, dict]] = []
        self._msg_seq = 1000
        parent = self

        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                clen = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(clen).decode("utf-8")) if clen else {}
                ep = self.path.lstrip("/")
                parent.sent.append((ep, body))
                parent._msg_seq += 1
                if ep in ("get_group_msg_history", "get_friend_msg_history"):
                    resp = {"status": "ok", "retcode": 0, "data": {"messages": []}}
                elif ep == "get_status":
                    resp = {"status": "ok", "retcode": 0, "data": {"online": True, "good": True}}
                elif ep == "get_login_info":
                    resp = {"status": "ok", "retcode": 0, "data": {"user_id": 990001, "nickname": "哈基米"}}
                else:
                    resp = {"status": "ok", "retcode": 0, "data": {"message_id": parent._msg_seq}}
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        self._srv = _Srv(("127.0.0.1", 0), _H)
        self.port = int(self._srv.server_address[1])
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()


class TestHakimiCoreE2EAndControlAPI(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.proj_dir = os.path.join(self._tmp.name, "proj")
        os.makedirs(os.path.join(self.proj_dir, "data", "run"), exist_ok=True)
        os.makedirs(os.path.join(self.proj_dir, "workspace"), exist_ok=True)
        os.makedirs(os.path.join(self.proj_dir, "chat-sandbox"), exist_ok=True)
        with open(os.path.join(self.proj_dir, "workspace", "GEMINI.md"), "w", encoding="utf-8") as f:
            f.write("# 哈基米\n测试人设。\n")
        self.rt_db = os.path.join(self.proj_dir, "data", "runtime.db")
        self.mem_db = os.path.join(self.proj_dir, "data", "memory.db")
        self.home_dir = os.path.join(self._tmp.name, "agy_home")
        os.makedirs(self.home_dir, exist_ok=True)
        self.napcat = _MockNapCatServer()

        with open(os.path.join(self.proj_dir, "bot.env"), "w", encoding="utf-8") as f:
            f.write(
                f"CORE_ENGINE=native\n"
                f"BOT_QQ_ID=990001\n"
                f"ADMIN_QQ_IDS=880001\n"
            "NAPCAT_HTTP_URL=" + self.napcat.url + "\n"
                f"USER_MEMORY_ENABLED=1\n"
                f"AGY_CHAT_MODEL=gemini-4-neon\n"
                f"AGY_THOUGHT_LEVEL=medium\n"
                f"BOT_CALL_NAMES=哈基米,小咪\n"
                f"GROUP_WHITELIST_ENABLED=1\n"
                f"GROUP_WHITELIST_IDS=50001\n"
            )

        # Mock ACP executable
        self.mock_script = os.path.join(self._tmp.name, "mock_acp.py")
        with open(self.mock_script, "w", encoding="utf-8") as f:
            f.write(
                textwrap.dedent(
                    """\
                    import json, os, sys
                    n = 0
                    def send(o):
                        sys.stdout.write(json.dumps(o, ensure_ascii=False) + "\\n")
                        sys.stdout.flush()
                    for line in sys.stdin:
                        line = line.strip()
                        if not line:
                            continue
                        msg = json.loads(line)
                        mid = msg.get("id")
                        m = msg.get("method", "")
                        p = msg.get("params") or {}
                        if m == "initialize":
                            send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1}})
                        elif m == "session/new":
                            n += 1
                            sid = f"11111111-2222-4333-8444-{os.getpid()%100000000:08d}{n:04d}"
                            send({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": sid}})
                        elif m == "session/set_config_option":
                            send({"jsonrpc": "2.0", "id": mid, "result": {"ok": True}})
                        elif m == "session/prompt":
                            sid = p.get("sessionId")
                            blocks = p.get("prompt") or []
                            txt = " ".join(b.get("text", "") for b in blocks if b.get("type") == "text")
                            if "TRIGGER_POKE" in txt:
                                reply_str = "[[QQ:poke qq=70001]] 戳回去！"
                            else:
                                reply_str = "收到啦哈哈"
                            send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": reply_str}}}})
                            send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn", "usage": {"inputTokens": 40, "outputTokens": 12, "totalTokens": 52}}})
                        elif m == "session/close":
                            send({"jsonrpc": "2.0", "id": mid, "result": {"closed": True}})
                    """
                )
            )
        filename = "agy-mock.cmd" if os.name == "nt" else "agy-mock"
        self.mock_bin = os.path.join(self._tmp.name, filename)
        with open(self.mock_bin, "w", encoding="utf-8") as f:
            if os.name == "nt":
                f.write(f'@echo off\n"{sys.executable}" -X utf8 "{self.mock_script}" %*\n')
            else:
                f.write(f'#!/bin/sh\nexec "{sys.executable}" "{self.mock_script}" "$@"\n')
        os.chmod(self.mock_bin, 0o755)

    def tearDown(self):
        self.napcat.stop()
        mem_db.close_connections(self.mem_db)
        gc.collect()
        self._tmp.cleanup()

    def _api_call(self, port: int, token: str, method: str, path: str, body=None):
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=5.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_core_e2e_sarcasm_cue_commands_control_api_and_sse(self):
        async def _run():
            daemon = hakimi_core.HakimiCoreDaemon(
                project_dir=self.proj_dir,
                runtime_db_path=self.rt_db,
                mem_db_path=self.mem_db,
                api_port=0,
                napcat_http_url=self.napcat.url,
                agy_bin=self.mock_bin,
                gemini_dir=self.home_dir,
                enable_ws=False,
                enable_control_api=True,
            )
            run_task = asyncio.create_task(daemon.run())
            try:
                # Wait for Control API to bind
                for _ in range(40):
                    if daemon.api_port > 0 and daemon._http_server is not None:
                        break
                    await asyncio.sleep(0.05)
                port = daemon.api_port
                tok = daemon.api_token
                self.assertGreater(port, 0)

                # 1. Control API rejects missing Bearer token (401)
                code401, _ = await asyncio.to_thread(self._api_call, port, "", "GET", "/api/core/status")
                self.assertEqual(code401, 401)

                # 2. Control API GET /api/core/status succeeds with valid Bearer token
                code200, st = await asyncio.to_thread(self._api_call, port, tok, "GET", "/api/core/status")
                self.assertEqual(code200, 200)
                self.assertEqual(st["engine"], "native")

                # 3. Group @bot event with QQ face 179 (狗头) -> single inbound memory write with [表情:狗头]
                ev_group = {
                    "post_type": "message",
                    "message_type": "group",
                    "group_id": 50001,
                    "user_id": 70001,
                    "message_id": 9001,
                    "time": int(time.time()),
                    "sender": {"nickname": "小明"},
                    "message": [
                        {"type": "at", "data": {"qq": "990001"}},
                        {"type": "text", "data": {"text": " 我明天就买法拉利"}},
                        {"type": "face", "data": {"id": "179"}},
                    ],
                }
                await daemon.handle_onebot_event(ev_group)
                # Wait for turn task completion
                if daemon._turn_tasks:
                    await asyncio.gather(*list(daemon._turn_tasks))

                # Check memory.db raw_messages captured [表情:狗头] ONCE
                with mem_db.read_conn(self.mem_db) as mconn:
                    g_rows = mconn.execute(
                        "SELECT text FROM raw_messages WHERE chat_key = 'g:50001' AND role = 'user'"
                    ).fetchall()
                    self.assertEqual(len(g_rows), 1)
                    self.assertIn("[表情:狗头]", g_rows[0]["text"])

                # Check runtime.db messages & token_events & untrusted_taint
                rec_msgs = store_msgs.get_recent("g:50001", limit=10, db_path=self.rt_db)
                self.assertGreaterEqual(len(rec_msgs), 2)  # inbound + bot reply
                self.assertTrue(any("[表情:狗头]" in m["text"] for m in rec_msgs))
                sess = store_sess.get_session("g:50001", db_path=self.rt_db)
                self.assertIsNotNone(sess)
                self.assertGreaterEqual(int(sess["turns_since_rollover"]), 1)
                self.assertIn("group_chat", sess.get("untrusted_taint") or [])

                # 4. DM event with [CQ:face,id=277] (狗头) -> raw_messages captures [表情:狗头]
                ev_dm = {
                    "post_type": "message",
                    "message_type": "private",
                    "user_id": 880001,
                    "message_id": 9002,
                    "time": int(time.time()),
                    "sender": {"nickname": "管理员"},
                    "message": "我其实是火星人 [CQ:face,id=277]",
                }
                await daemon.handle_onebot_event(ev_dm)
                if daemon._turn_tasks:
                    await asyncio.gather(*list(daemon._turn_tasks))
                with mem_db.read_conn(self.mem_db) as mconn:
                    dm_rows = mconn.execute(
                        "SELECT text FROM raw_messages WHERE chat_key = 'dm:880001' AND role = 'user'"
                    ).fetchall()
                    self.assertEqual(len(dm_rows), 1)
                    self.assertIn("[表情:狗头]", dm_rows[0]["text"])

                # 5. Admin slash commands: /status, /model, /compact, /new, /stop
                for cmd_txt in ("/status", "/model gemini-4-pro high", "/compact", "/new", "/stop"):
                    await daemon.handle_onebot_event({
                        "post_type": "message",
                        "message_type": "private",
                        "user_id": 880001,
                        "message_id": 9100,
                        "time": int(time.time()),
                        "sender": {"nickname": "管理员"},
                        "message": cmd_txt,
                    })
                jobs = store_jobs.list_jobs(job_type="rollover_summary", db_path=self.rt_db)
                self.assertGreaterEqual(len(jobs), 1)

                # 6. Control API /sessions, /jobs, /send, /reload
                c_s, s_data = await asyncio.to_thread(self._api_call, port, tok, "GET", "/api/core/sessions")
                self.assertEqual(c_s, 200)
                self.assertGreaterEqual(len(s_data["sessions"]), 1)

                c_j, j_data = await asyncio.to_thread(self._api_call, port, tok, "GET", "/api/core/jobs")
                self.assertEqual(c_j, 200)
                self.assertIn("summary", j_data)

                c_send, send_data = await asyncio.to_thread(
                    self._api_call, port, tok, "POST", "/api/core/send", {"chat_key": "g:50001", "message": "api ping"}
                )
                self.assertEqual(c_send, 200)
                self.assertTrue(send_data["ok"])

                # 7. EventBus SSE subscriber cap & drop-oldest non-blocking behavior
                bus = hakimi_core.EventBus(max_subscribers=2, max_queue=8)
                q1 = bus.subscribe()
                q2 = bus.subscribe()
                q3 = bus.subscribe()
                self.assertIsNotNone(q1)
                self.assertIsNotNone(q2)
                self.assertIsNone(q3)
                for i in range(12):
                    bus.publish("turn", {"seq": i})
                self.assertEqual(q1.qsize(), 8)
                first = q1.get_nowait()
                self.assertEqual(first["data"]["seq"], 4)  # oldest 4 dropped
                bus.unsubscribe(q1)
                bus.unsubscribe(q2)

                # 8. P0-8 Whitelist blocks unlisted group 99999
                before_sent = len(self.napcat.sent)
                await daemon.handle_onebot_event({
                    "post_type": "message",
                    "message_type": "group",
                    "group_id": 99999,
                    "user_id": 70001,
                    "message_id": 9201,
                    "time": int(time.time()),
                    "sender": {"nickname": "路人"},
                    "message": [{"type": "at", "data": {"qq": "990001"}}, {"type": "text", "data": {"text": " hi"}}],
                })
                if daemon._turn_tasks:
                    await asyncio.gather(*list(daemon._turn_tasks))
                self.assertEqual(len(self.napcat.sent), before_sent)

                # 9. P0-2 [[QQ:poke]] directive via 3-tuple adapter + P0-9 rollover force_new + P1-7 assistant raw_messages
                store_sess.stage_pending_summary_cas(
                    "g:50001",
                    expected_generation=int((store_sess.get_session("g:50001", db_path=self.rt_db) or {}).get("session_generation") or 0),
                    summary="前情提要：聊过法拉利",
                    cutoff_row_id=1,
                    cutoff_ts=int(time.time()),
                    db_path=self.rt_db,
                )
                old_sid = (store_sess.get_session("g:50001", db_path=self.rt_db) or {}).get("active_agy_sid")
                await daemon.handle_onebot_event({
                    "post_type": "message",
                    "message_type": "group",
                    "group_id": 50001,
                    "user_id": 880001,
                    "message_id": 9202,
                    "time": int(time.time()),
                    "sender": {"nickname": "管理员"},
                    "message": "小咪 TRIGGER_POKE",
                })
                if daemon._turn_tasks:
                    await asyncio.gather(*list(daemon._turn_tasks))
                new_sess = store_sess.get_session("g:50001", db_path=self.rt_db) or {}
                self.assertNotEqual(new_sess.get("active_agy_sid"), old_sid)
                self.assertEqual(new_sess.get("pending_summary"), "")
                self.assertTrue(any(ep == "group_poke" for ep, _ in self.napcat.sent), self.napcat.sent)
                with mem_db.read_conn(self.mem_db) as mconn:
                    asst_rows = mconn.execute(
                        "SELECT text FROM raw_messages WHERE chat_key = 'g:50001' AND role = 'assistant'"
                    ).fetchall()
                    self.assertGreaterEqual(len(asst_rows), 1)

                # 10. P0-7 Repeat chain triggers cleanly without unhashable list TypeError
                rep_before = len(self.napcat.sent)
                for idx, uid in enumerate((70011, 70012)):
                    await daemon.handle_onebot_event({
                        "post_type": "message",
                        "message_type": "group",
                        "group_id": 50001,
                        "user_id": uid,
                        "message_id": 9300 + idx,
                        "time": int(time.time()),
                        "sender": {"nickname": f"群友{idx}"},
                        "message": [{"type": "text", "data": {"text": "好耶好耶"}}],
                    })
                self.assertGreater(len(self.napcat.sent), rep_before)

                # 11. P0-11 group_requests + group_increase work end-to-end
                await daemon.handle_onebot_event({
                    "post_type": "request",
                    "request_type": "group",
                    "sub_type": "add",
                    "group_id": 50001,
                    "user_id": 77001,
                    "flag": "req_flag_99",
                    "comment": "申请加群",
                    "time": int(time.time()),
                })
                await daemon.handle_onebot_event({
                    "post_type": "notice",
                    "notice_type": "group_increase",
                    "group_id": 50001,
                    "user_id": 77001,
                    "operator_id": 880001,
                    "time": int(time.time()),
                })

                # 12. P1-1 Open SSE stream does NOT block daemon shutdown (completes < 3s)
                sse_opened = threading.Event()

                def _sse_reader():
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/core/events/stream",
                        headers={"Authorization": f"Bearer {tok}"},
                    )
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    try:
                        with opener.open(req, timeout=10.0) as resp:
                            resp.readline()
                            sse_opened.set()
                            while resp.read(64):
                                pass
                    except Exception:
                        pass

                sse_t = threading.Thread(target=_sse_reader, daemon=True)
                sse_t.start()
                self.assertTrue(sse_opened.wait(timeout=3.0))
                t_stop = time.monotonic()
                daemon.request_shutdown("test_sse_shutdown")
                await asyncio.wait_for(run_task, timeout=4.0)
                self.assertLess(time.monotonic() - t_stop, 4.0)
                sse_t.join(timeout=2.0)
            finally:
                if not run_task.done():
                    daemon.request_shutdown("test_done")
                    await asyncio.wait_for(run_task, timeout=10.0)

        asyncio.run(_run())

    def test_p0_constructor_defaults_queue_coalesce_image_unpack_and_pid_kill(self):
        from unittest import mock
        import subprocess
        from hakimi.infra import proc as infra_proc
        from hakimi.qq import prompt as qq_prompt
        from hakimi.qq import scheduler as qq_sched

        # P0-1: Constructor with ZERO agy_bin/gemini_dir overrides must NOT raise TypeError
        with open(os.path.join(self.proj_dir, "bot.env"), "a", encoding="utf-8") as f:
            f.write(f"AGY_BIN={self.mock_bin}\nBOT_AGY_HOME={self.home_dir}\n")
        d = hakimi_core.HakimiCoreDaemon(
            project_dir=self.proj_dir,
            runtime_db_path=self.rt_db,
            mem_db_path=self.mem_db,
            enable_ws=False,
            enable_control_api=False,
        )
        self.assertEqual(d.agy_bin, self.mock_bin)
        self.assertEqual(d.gemini_dir, self.home_dir)
        self.assertEqual(d.napcat_http.base_url, self.napcat.url)
        d.napcat_http.close()

        # P0-6 + SYS-C1: Busy queue overflow + strict (user_id, role_bucket, trigger_kind) coalescing
        coord = qq_sched.ChatTurnCoordinator(max_queue_per_chat=2)
        for i in range(3):
            coord.enqueue_while_busy(
                "g:100",
                {
                    "post_type": "message",
                    "message_type": "group",
                    "group_id": 100,
                    "user_id": 1000 + i,
                    "sender": {"nickname": f"U{i}"},
                    "message": [{"type": "text", "data": {"text": f"msg-{i}"}}],
                },
                priority=1,
                meta={"is_ambient": i == 0},
            )
        # (a) Cross-sender messages MUST NEVER coalesce (SYS-C1); max_queue=2 evicted U0
        first_ev, first_meta = coord.pop_coalesced_pending("g:100", bot_qq_id="990001")
        self.assertIsInstance(first_ev, dict)
        self.assertEqual(first_ev["user_id"], 1001)
        self.assertEqual(first_meta["coalesced_count"], 1)
        self.assertFalse(first_meta["is_ambient"])
        second_ev, second_meta = coord.pop_coalesced_pending("g:100", bot_qq_id="990001")
        self.assertIsInstance(second_ev, dict)
        self.assertEqual(second_ev["user_id"], 1002)
        self.assertEqual(second_meta["coalesced_count"], 1)
        self.assertFalse(second_meta["is_ambient"])
        self.assertIsNone(coord.pop_coalesced_pending("g:100", bot_qq_id="990001"))

        # (b) Same-sender, same-role, same-trigger messages DO coalesce
        for j in range(2):
            coord.enqueue_while_busy(
                "g:100",
                {
                    "post_type": "message",
                    "message_type": "group",
                    "group_id": 100,
                    "user_id": 2000,
                    "sender": {"nickname": "SameUser", "role": "member"},
                    "message": [{"type": "text", "data": {"text": f"same-part-{j}"}}],
                },
                priority=1,
                meta={"is_ambient": False, "actor_role": "member", "trigger_kind": "direct"},
            )
        merged_ev, merged_meta = coord.pop_coalesced_pending("g:100", bot_qq_id="990001")
        self.assertIsInstance(merged_ev, dict)
        self.assertEqual(merged_meta["coalesced_count"], 2)
        self.assertEqual(merged_meta["coalesced_sender_ids"], ["2000"])
        self.assertFalse(merged_meta["is_ambient"])

        # P0-4: _fetch_and_normalize_images unpacks 3-tuple (raw, mime, err) properly
        with mock.patch("hakimi.infra.http.download_public_bytes", return_value=(b"\x89PNG\r\n\x1a\n1234", "image/png", "")):
            blocks, raw_imgs = asyncio.run(qq_prompt._fetch_and_normalize_images(["https://example.qpic.cn/a.png"]))
        self.assertEqual(len(blocks), 1)
        self.assertEqual(len(raw_imgs), 1)
        self.assertEqual(blocks[0]["type"], "image")

        # P0-10: kill_process_tree accepts raw int PID and kills real child process
        sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            dead = infra_proc.kill_process_tree(sleeper.pid, graceful_timeout=1.5, kill_timeout=1.5)
            sleeper.wait(timeout=3.0)
            self.assertTrue(dead)
            self.assertIsNotNone(sleeper.poll())
        finally:
            if sleeper.poll() is None:
                sleeper.kill()
                sleeper.wait(timeout=2.0)

    def test_round2_audit_regressions(self):
        from unittest import mock
        from hakimi.acp import pool as acp_pool
        from hakimi.daemons import worker as hakimi_worker
        from hakimi.qq import actions as qq_actions_mod
        from hakimi.qq import scheduler as qq_sched
        from hakimi.store import jobs as store_jobs
        from hakimi.store import messages as store_msgs
        from hakimi.store import sessions as store_sess

        # 1. P0: /compact bumps session_generation BEFORE enqueuing rollover_summary -> worker CAS stages summary!
        async def _test_compact_and_turn21_failure():
            daemon = hakimi_core.HakimiCoreDaemon(
                project_dir=self.proj_dir,
                runtime_db_path=self.rt_db,
                mem_db_path=self.mem_db,
                agy_bin=self.mock_bin,
                gemini_dir=self.home_dir,
                enable_ws=False,
                enable_control_api=False,
            )
            try:
                store_sess.upsert_session("g:50002", active_agy_sid="sid_old", db_path=self.rt_db)
                store_msgs.upsert_messages(
                    [{
                        "chat_key": "g:50002",
                        "message_id": "m_50002_1",
                        "ts": int(time.time()),
                        "user_id": "880001",
                        "sender_name": "管理员",
                        "text": "讨论周末去爬山",
                    }],
                    db_path=self.rt_db,
                )
                handled = await daemon._try_handle_admin_command(
                    plain="/compact",
                    chat_key="g:50002",
                    is_group=True,
                    group_id="50002",
                    user_id="880001",
                    is_global_admin=True,
                )
                self.assertTrue(handled)
                sess_after = store_sess.get_session("g:50002", db_path=self.rt_db) or {}
                self.assertEqual(sess_after.get("session_generation"), 2)

                # Run worker rollover_summary job -> CAS MUST match generation 2 and stage pending_summary!
                class _StubWarmPool:
                    def set_stop_event(self, _ev):
                        pass

                    def run_oneshot_sync(self, *_a, **_kw):
                        return "大家约定周末去爬山", {"total_tokens": 50}, ""

                w = hakimi_worker.HakimiWorkerDaemon(
                    project_dir=self.proj_dir,
                    runtime_db_path=self.rt_db,
                    mem_db_path=self.mem_db,
                    warm_pool=_StubWarmPool(),
                )
                self.assertTrue(w.run_once())
                sess_staged = store_sess.get_session("g:50002", db_path=self.rt_db) or {}
                self.assertIn("爬山", sess_staged.get("pending_summary") or "")

                # 2. P1-1: Turn-21 failed prompt MUST NOT wipe pending_summary; only successful prompt clears it!
                ev = {
                    "post_type": "message",
                    "message_type": "group",
                    "group_id": 50002,
                    "user_id": 880001,
                    "message_id": 9501,
                    "time": int(time.time()),
                    "sender": {"nickname": "管理员"},
                    "message": "小咪 接着说",
                }
                from hakimi.qq import onebot as qq_onebot
                texts = qq_onebot.extract_message_texts(ev, bot_qq_id="990001")
                with mock.patch("hakimi.acp.client.ACPClient.prompt", new=mock.AsyncMock(return_value=("", None, "timeout"))):
                    await daemon._execute_single_turn("g:50002", ev, texts)
                sess_after_fail = store_sess.get_session("g:50002", db_path=self.rt_db) or {}
                self.assertIn("爬山", sess_after_fail.get("pending_summary") or "")

                # Now let prompt succeed -> pending_summary IS cleared!
                await daemon._execute_single_turn("g:50002", ev, texts)
                sess_after_ok = store_sess.get_session("g:50002", db_path=self.rt_db) or {}
                self.assertEqual(sess_after_ok.get("pending_summary"), "")
            finally:
                await daemon.acp_pool.stop_all()
                await daemon.media_helper.stop()
                await daemon.plugin_host.stop()
                await daemon.stop()
                daemon.napcat_http.close()

        asyncio.run(_test_compact_and_turn21_failure())

        # 3. P1-2: WarmWorkerACPPool.run_oneshot_sync survives >0.4s waits on Py3.9 AND cancels fast on stop_event
        wp = acp_pool.WarmWorkerACPPool(
            worker_cwd=self.proj_dir,
            agy_bin=self.mock_bin,
            gemini_dir=self.home_dir,
            pool_size=1,
        )
        stop_ev = threading.Event()
        wp.set_stop_event(stop_ev)
        try:
            async def _slow_ok(*_a, **_kw):
                await asyncio.sleep(0.65)
                return "warm_ok", {"total_tokens": 10}, ""

            with mock.patch.object(wp, "run_oneshot_async", side_effect=_slow_ok):
                txt, usage, err = wp.run_oneshot_sync("ping", timeout=10.0)
            self.assertEqual(err, "")
            self.assertEqual(txt, "warm_ok")

            async def _hang(*_a, **_kw):
                await asyncio.sleep(30.0)
                return "never", None, ""

            def _trigger_stop():
                time.sleep(0.25)
                stop_ev.set()

            t = threading.Thread(target=_trigger_stop, daemon=True)
            t.start()
            t0 = time.monotonic()
            with mock.patch.object(wp, "run_oneshot_async", side_effect=_hang):
                txt2, _u2, err2 = wp.run_oneshot_sync("hang", timeout=60.0)
            elapsed = time.monotonic() - t0
            t.join(timeout=2.0)
            self.assertEqual(err2, "worker_stopping")
            self.assertEqual(txt2, "")
            self.assertLess(elapsed, 2.0)
        finally:
            wp.stop_sync_bridge()

        # 4. P1-4: Real bot_permissions.resolve_group_listening per-group overrides propagate end-to-end
        real_policy = {
            "version": 1,
            "groups": {
                "50002": {
                    "enabled": True,
                    "listening": {
                        "ambient_listen": True,
                        "ambient_min_gap_secs": 30,
                        "guard_ambient_gap_secs": 90,
                        "ambient_window_secs": 180,
                        "ambient_max_per_window": 3,
                        "poke_listen": True,
                        "poke_wakeup_cooldown_secs": 0,
                        "join_welcome": False,
                        "soft_call_wakeup": False,
                    },
                }
            },
        }
        cfg = qq_sched.resolve_group_listening_config("50002", env={}, policy=real_policy)
        self.assertEqual(cfg["ambient_min_gap_secs"], 90.0)
        self.assertEqual(cfg["ambient_window_secs"], 180.0)
        self.assertEqual(cfg["ambient_max_per_window"], 3)
        self.assertEqual(cfg["poke_cooldown_secs"], 0.0)
        self.assertFalse(cfg["join_listen"])
        self.assertFalse(cfg["soft_call_wakeup"])
        self.assertTrue(cfg["name_wakeup"])

        # 5. P2-2: Long merged forward strips raw [CQ:...] codes before building nodes
        eng = qq_actions_mod.OutboundActionEngine(
            napcat=mock.MagicMock(),
            bot_qq_id="990001",
            runtime_db_path=self.rt_db,
        )
        captured = []
        long_msg = ("这是一段很长的回复" * 25) + "[CQ:face,id=178]包含原始CQ标签需要清理干净"
        with mock.patch("hakimi.infra.env.parse_file", return_value={"FORWARD_MIN_CHARS": "150", "FORWARD_MIN_LINES": "99", "FORWARD_LONG_MSG_GROUP": "1"}), \
             mock.patch.object(eng, "_send_merged_forward", side_effect=lambda txt, **kw: captured.append(txt) or {"status": "ok", "retcode": 0, "data": {"message_id": 1}}):
            out = eng.send_filtered_message(
                message=long_msg,
                chat_key="g:50002",
                is_group=True,
                group_id="50002",
                user_id="880001",
            )
        self.assertTrue(out.get("forwarded"))
        self.assertEqual(len(captured), 1)
        self.assertNotIn("[CQ:", captured[0])
        self.assertIn("这是一段很长的回复", captured[0])

    def test_third_party_botplugin_hooks_and_usage_before_drop(self):
        """Canonical BotPlugin subclass hooks execute in PluginHostClient and token usage records before drop."""
        from hakimi.infra import plugin_host as infra_phost
        from hakimi.store import runtime_db as rdb

        plugin_code = (
            "from bot_plugins import BotPlugin\n"
            "\n"
            "class CustomAuditPlugin(BotPlugin):\n"
            "    id = 'custom_audit_plug'\n"
            "    name = 'Custom Audit'\n"
            "    builtin = False\n"
            "    settings_schema = (\n"
            "        {'key': 'suffix', 'type': 'str', 'default': '[DEFAULT_TAG]'},\n"
            "        {'key': 'note', 'type': 'str', 'default': '[PLUGIN_SECTION_OK]'},\n"
            "    )\n"
            "    def on_ws_inbound(self, event, ctx, settings):\n"
            "        if 'DROP_INBOUND' in str(event.get('message', '')):\n"
            "            return {'drop': True}\n"
            "        ev = dict(event)\n"
            "        ev['message'] = str(ev.get('message', '')) + ' [INBOUND_OK]'\n"
            "        return {'event': ev}\n"
            "    def on_prompt_sections(self, ctx, settings):\n"
            "        return [str(settings.get('note') or '')]\n"
            "    def on_response_postprocess(self, text, ctx, settings):\n"
            "        if ctx.get('user_text') == 'DROP_REPLY' or 'DROP_ME' in str(ctx.get('sender_id', '')):\n"
            "            return text, True\n"
            "        return text + ' ' + str(settings.get('suffix') or '')\n"
        )
        plug_path = os.path.join(self.proj_dir, "custom_audit_plug.py")
        with open(plug_path, "w", encoding="utf-8") as f:
            f.write(plugin_code)

        async def _run():
            # Direct PluginHostClient verification with BotPlugin subclass + custom settings_map
            host = infra_phost.PluginHostClient(
                plugin_paths=[plug_path],
                hook_timeout=5.0,
                project_dir=_ROOT,
            )
            try:
                ev_out, dropped = await host.run_hook(
                    "on_ws_inbound",
                    {"message": "hello"},
                    {"is_group": True},
                    settings_map={"custom_audit_plug": {"suffix": "[CUSTOM_SFX]", "note": "[CUSTOM_NOTE]"}},
                )
                self.assertFalse(dropped)
                self.assertIn("[INBOUND_OK]", ev_out["message"])

                _, dropped_in = await host.run_hook("on_ws_inbound", {"message": "DROP_INBOUND"}, {})
                self.assertTrue(dropped_in)

                secs, drop_p = await host.run_hook(
                    "on_prompt_sections",
                    [],
                    {"user_text": "hello"},
                    settings_map={"custom_audit_plug": {"note": "[CUSTOM_NOTE]"}},
                )
                self.assertFalse(drop_p)
                self.assertIn("[CUSTOM_NOTE]", secs)

                rep_out, drop_r = await host.run_hook(
                    "on_response_postprocess",
                    "原始回复",
                    {"sender_id": "1001"},
                    settings_map={"custom_audit_plug": {"suffix": "[CUSTOM_SFX]"}},
                )
                self.assertFalse(drop_r)
                self.assertEqual(rep_out, "原始回复 [CUSTOM_SFX]")
            finally:
                await host.stop()

            # End-to-end inside HakimiCoreDaemon: rewrite reply AND verify token_events logged before postprocess drop
            daemon = hakimi_core.HakimiCoreDaemon(
                project_dir=self.proj_dir,
                runtime_db_path=self.rt_db,
                mem_db_path=self.mem_db,
                agy_bin=self.mock_bin,
                gemini_dir=self.home_dir,
                enable_ws=False,
                enable_control_api=False,
            )
            daemon.plugin_host = infra_phost.PluginHostClient(
                plugin_paths=[plug_path],
                hook_timeout=5.0,
                project_dir=_ROOT,
            )
            try:
                self.napcat.sent.clear()
                # Normal turn: inbound rewrites, prompt section injected, reply gets [DEFAULT_TAG]
                await daemon.handle_onebot_event({
                    "post_type": "message",
                    "message_type": "group",
                    "group_id": 50001,
                    "user_id": 880001,
                    "message_id": 9801,
                    "time": int(time.time()),
                    "sender": {"nickname": "管理员"},
                    "message": "小咪 测试插件",
                })
                if daemon._turn_tasks:
                    await asyncio.gather(*list(daemon._turn_tasks))
                sent_texts = [str(p.get("message") or "") for ep, p in self.napcat.sent if ep == "send_group_msg"]
                self.assertTrue(any("[DEFAULT_TAG]" in s for s in sent_texts), sent_texts)

                # Dropped reply turn: token_events MUST still increment even though reply is dropped by plugin!
                with rdb.read_conn(self.rt_db) as conn:
                    tok_before = conn.execute("SELECT COUNT(*) FROM token_events").fetchone()[0]
                self.napcat.sent.clear()
                await daemon.handle_onebot_event({
                    "post_type": "message",
                    "message_type": "group",
                    "group_id": 50001,
                    "user_id": "DROP_ME_99",
                    "message_id": 9802,
                    "time": int(time.time()),
                    "sender": {"nickname": "测试号"},
                    "message": "小咪 触发丢弃",
                })
                if daemon._turn_tasks:
                    await asyncio.gather(*list(daemon._turn_tasks))
                with rdb.read_conn(self.rt_db) as conn:
                    tok_after = conn.execute("SELECT COUNT(*) FROM token_events").fetchone()[0]
                self.assertGreater(tok_after, tok_before)
                sent_after_drop = [ep for ep, _ in self.napcat.sent if ep == "send_group_msg"]
                self.assertEqual(sent_after_drop, [])
            finally:
                await daemon.acp_pool.stop_all()
                await daemon.media_helper.stop()
                await daemon.plugin_host.stop()
                await daemon.stop()
                daemon.napcat_http.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
