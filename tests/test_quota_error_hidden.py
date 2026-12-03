"""Out-of-quota notices from Antigravity never reach a group / ordinary DM.

When the account runs out of quota, agy answers a prompt with text such as
"⚠ Individual quota reached. Please upgrade your subscription to increase your
limits. Resets in 51s." (as if it were the model's reply), or with a JSON-RPC
error that cc-connect would post as "❌ 错误: ...". Outside the admin's own DM the
bot stays silent instead: no raw error and no "这个我接不住" stand-in either.
"""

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

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

from memory_engine import quality_gate  # noqa: E402
from tests._isolation import build_subprocess_isolated_env  # noqa: E402
from tests.test_security_boundaries import _load_script_isolated  # noqa: E402

ADMIN = "10000001"
MEMBER = "20000002"
QUOTA_TEXT = (
    "⚠ Individual quota reached. Please upgrade your subscription to increase "
    "your limits. Resets in 51s."
)

FAKE_AGENT = r'''#!/usr/bin/env python3
import json, os, sys

# The wrapper filters the child env; FAKE_AGENT_LOG is the one test var let through.
base = os.environ["FAKE_AGENT_LOG"]
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m, rid = msg.get("method"), msg.get("id")
    if rid is None:
        continue
    if m == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": 1}}
    elif m == "session/new":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"sessionId": "s1", "configOptions": []}}
    elif m == "session/prompt":
        mode = open(base + ".mode", encoding="utf-8").read().strip()
        sid = msg["params"]["sessionId"]
        if mode == "rpc_error":
            resp = {"jsonrpc": "2.0", "id": rid, "error": {
                "code": -32000,
                "message": "RESOURCE_EXHAUSTED: Individual quota reached. Resets in 3m10s.",
            }}
        else:
            text = open(base + ".text", encoding="utf-8").read()
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0", "method": "session/update",
                "params": {"sessionId": sid, "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": text},
                }},
            }, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "end_turn"}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
    sys.stdout.flush()
'''

PLUGINS_OFF = (
    "ambient_listen", "soft_call_wakeup", "poke_wakeup", "group_join_welcome",
    "repeat_chain", "qq_actions", "memory_recall", "memory_extraction",
    "memory_continuity", "chat_history_lookup", "multimodal_vision", "web_search",
    "style_hygiene",
)


class TestQuotaErrorDetection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w = _load_script_isolated("agy-acp-wrapper.py", "_sec_agy_wrapper")

    def test_quota_notices_are_errors(self):
        for text in (
            QUOTA_TEXT,
            "Individual quota reached. Resets in 6m53s.",
            "❌ You have exhausted your capacity on this model. Your quota will reset after 2h3m.",
            "RESOURCE_EXHAUSTED",
            "Error 429: Too Many Requests",
            "Rate limit exceeded, please try again later.",
        ):
            with self.subTest(text=text):
                self.assertTrue(self.w.is_quota_error_text(text))
                self.assertTrue(self.w.is_upstream_error_text(text))

    def test_icon_prefixed_generic_errors_still_caught(self):
        self.assertTrue(self.w.is_upstream_error_text("⚠ Something went wrong"))
        self.assertFalse(self.w.is_quota_error_text("⚠ Something went wrong"))

    def test_real_replies_left_alone(self):
        for text in (
            "Pro的额度比免费档宽裕不少的 日常聊天只要注意控一下上下文长度 一般还是够用的",
            "撞到 Individual quota reached 了吧 等几分钟就恢复",
            "lol",
            "GG",
            "nice " * 100 + "quota exceeded",  # long English text: not a one-line notice
        ):
            with self.subTest(text=text[:30]):
                self.assertFalse(self.w.is_quota_error_text(text))

    def test_quota_rpc_error(self):
        self.assertTrue(self.w.quota_rpc_error_text(
            {"error": {"code": -32000, "message": "Individual quota reached. Resets in 51s."}}
        ))
        self.assertTrue(self.w.quota_rpc_error_text(
            {"error": {"code": -32603, "message": "internal", "data": {"status": "RESOURCE_EXHAUSTED"}}}
        ))
        self.assertEqual(self.w.quota_rpc_error_text(
            {"error": {"code": -32000, "message": "acp: read closed: EOF"}}
        ), "")
        self.assertEqual(self.w.quota_rpc_error_text({"result": {"stopReason": "end_turn"}}), "")

    def test_memory_gate_drops_quota_notice(self):
        self.assertTrue(quality_gate.is_unworthy_storage_text(QUOTA_TEXT, role="assistant"))


class _WrapperRun:
    def __init__(self, session_key):
        self.tmp = tempfile.mkdtemp(prefix="hajimi_quota_")
        agent = os.path.join(self.tmp, "fake-agy")
        with open(agent, "w", encoding="utf-8") as f:
            f.write(FAKE_AGENT)
        os.chmod(agent, 0o755)
        work = os.path.join(self.tmp, "work")
        os.makedirs(work)
        shutil.copy(os.path.join(PROJECT_DIR, "workspace", "GEMINI.md"), os.path.join(work, "GEMINI.md"))
        plugins_file = os.path.join(self.tmp, "plugins.json")
        with open(plugins_file, "w", encoding="utf-8") as f:
            json.dump({"plugins": {k: {"enabled": False} for k in PLUGINS_OFF}}, f)
        env_file = os.path.join(self.tmp, "bot.env")
        with open(env_file, "w", encoding="utf-8") as f:
            f.write("AGY_THOUGHT_LEVEL=\n")
        self.base = os.path.join(self.tmp, "agent")
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
        env.update(
            build_subprocess_isolated_env(
                self.tmp,
                extra={
                    "BOT_ENV_FILE": env_file,
                    "AGY_BIN": agent,
                    "FAKE_AGENT_LOG": self.base,
                    "AGY_WORK_DIR": work,
                    "CHAT_SANDBOX_DIR": os.path.join(self.tmp, "sandbox"),
                    "CC_SESSION_KEY": session_key,
                    "BOT_QQ_ID": "99999999",
                    "ADMIN_QQ_IDS": ADMIN,
                    "NAPCAT_HTTP_URL": "http://127.0.0.1:9",
                    "NAPCAT_TOKEN": "e2e-quota-token",
                    "GUARD_UDP_PORT": "39995",
                    "BOT_PLUGINS_FILE": plugins_file,
                    "BOT_PERMISSIONS_FILE": os.path.join(self.tmp, "perms.json"),
                    "CHAT_HISTORY_DB": os.path.join(self.tmp, "chat_history.db"),
                    "MEMORY_DB_PATH": os.path.join(self.tmp, "memory.db"),
                    "USER_MEMORY_DIR": os.path.join(self.tmp, "mem"),
                    "USER_MEMORY_ENABLED": "0",
                    "TOKEN_USAGE_DB": os.path.join(self.tmp, "tokens.db"),
                    "BOT_PROMPT_MODE": "lean",
                },
            )
        )
        self.stderr_path = os.path.join(self.tmp, "wrapper.stderr")
        self.stderr_f = open(self.stderr_path, "w")
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(PROJECT_DIR, "agy-acp-wrapper.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.stderr_f,
            env=env,
            cwd=self.tmp,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self.out = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()
        self.seq = 0
        self.rpc("initialize", {})
        self.rpc("session/new", {})

    def _pump(self):
        for line in self.proc.stdout:
            line = line.strip()
            if line:
                try:
                    self.out.put(json.loads(line))
                except ValueError:
                    pass

    def stderr(self):
        self.stderr_f.flush()
        with open(self.stderr_path, encoding="utf-8", errors="replace") as f:
            return f.read()

    def rpc(self, method, params, timeout=15):
        """Return (response, text chunks the wrapper sent to cc-connect)."""
        self.seq += 1
        rid = self.seq
        self.proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}) + "\n"
        )
        self.proc.stdin.flush()
        chunks = []
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                obj = self.out.get(timeout=0.5)
            except queue.Empty:
                continue
            upd = (obj.get("params") or {}).get("update") or {}
            if obj.get("method") == "session/update" and upd.get("sessionUpdate") == "agent_message_chunk":
                chunks.append((upd.get("content") or {}).get("text") or "")
            if obj.get("id") == rid:
                return obj, chunks
        raise AssertionError(f"no response to {method}; stderr:\n{self.stderr()[-2000:]}")

    def say(self, sender, agent_mode, agent_text=""):
        with open(self.base + ".mode", "w", encoding="utf-8") as f:
            f.write(agent_mode)
        with open(self.base + ".text", "w", encoding="utf-8") as f:
            f.write(agent_text)
        text = f'[cc-connect sender_id={sender} sender_name="群友" platform=qq chat_id={sender}]\n在吗'
        return self.rpc("session/prompt", {"sessionId": "s1", "prompt": [{"type": "text", "text": text}]})

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        try:
            self.proc.stdout.close()
        except Exception:
            pass
        self.stderr_f.close()
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestQuotaErrorHiddenEndToEnd(unittest.TestCase):
    def run_as(self, session_key):
        run = _WrapperRun(session_key)
        self.addCleanup(run.close)
        return run

    def test_member_dm_quota_text_is_silent(self):
        run = self.run_as(f"qq:{MEMBER}")
        resp, chunks = run.say(MEMBER, "text", QUOTA_TEXT)
        self.assertIn("result", resp)
        said = "".join(chunks)
        self.assertNotIn("quota", said)
        self.assertNotIn("接不住", said)
        self.assertEqual(said.strip(), "NO_REPLY")
        self.assertIn("suppressed upstream quota text", run.stderr())

    def test_member_dm_quota_rpc_error_is_silent(self):
        run = self.run_as(f"qq:{MEMBER}")
        resp, chunks = run.say(MEMBER, "rpc_error")
        self.assertNotIn("error", resp)
        self.assertEqual(resp["result"], {"stopReason": "end_turn"})
        self.assertEqual("".join(chunks).strip(), "NO_REPLY")
        self.assertIn("suppressed upstream quota error", run.stderr())

    def test_member_dm_normal_reply_unaffected(self):
        run = self.run_as(f"qq:{MEMBER}")
        _, chunks = run.say(MEMBER, "text", "在呢")
        self.assertEqual("".join(chunks).strip(), "在呢")

    def test_admin_dm_still_sees_raw_quota_notice(self):
        run = self.run_as(f"qq:{ADMIN}")
        _, chunks = run.say(ADMIN, "text", QUOTA_TEXT)
        self.assertIn("Individual quota reached", "".join(chunks))
        resp, _ = run.say(ADMIN, "rpc_error")
        self.assertIn("error", resp)


if __name__ == "__main__":
    unittest.main()
