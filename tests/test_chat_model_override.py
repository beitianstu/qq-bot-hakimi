"""AGY_CHAT_MODEL: the wrapper pushes the chat model to each agy session and hot-reloads it.

`agy acp` ignores the "model" in settings.json, so switching the bot's model means a
session/set_config_option(model) per session, sent before the thought level (a model
switch resets the level to the family default).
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

import setup_wizard  # noqa: E402
from tests._isolation import IsolatedProjectMixin, build_subprocess_isolated_env  # noqa: E402
from webui import config_schema  # noqa: E402
from webui import stores as webui_stores  # noqa: E402

ADMIN = "10000001"

FAKE_AGENT = """#!/usr/bin/env python3
import json, os, sys

# The wrapper filters the child env; FAKE_AGENT_LOG is the one test var let through.
base = os.environ["FAKE_AGENT_LOG"]
cfg_log, prompt_log = base + ".cfg", base + ".prompts"
try:
    reject = open(base + ".reject", encoding="utf-8").read().strip()
except OSError:
    reject = ""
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
            "sessionId": "s1",
            "configOptions": [{"id": "model", "currentValue": "gemini-4-neon-high"}],
        }}
    elif m == "session/set_config_option":
        p = msg["params"]
        with open(cfg_log, "a", encoding="utf-8") as f:
            f.write(json.dumps([p["configId"], p["value"]]) + "\\n")
        if p["configId"] == "model" and p["value"] == reject:
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "unknown model"}}
        else:
            resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
    elif m == "session/prompt":
        with open(prompt_log, "a", encoding="utf-8") as f:
            f.write("prompt\\n")
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0", "method": "session/update",
            "params": {"sessionId": "s1", "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": "在呢"},
            }},
        }, ensure_ascii=False) + "\\n")
        sys.stdout.flush()
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "end_turn"}}
    else:
        continue
    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\\n")
    sys.stdout.flush()
"""

PLUGINS_OFF = (
    "ambient_listen", "soft_call_wakeup", "poke_wakeup", "group_join_welcome",
    "repeat_chain", "qq_actions", "memory_recall", "memory_extraction",
    "memory_continuity", "chat_history_lookup", "multimodal_vision", "web_search",
    "style_hygiene",
)


class TestChatModelOverride(unittest.TestCase):
    def start(self, env_text, reject_model=""):
        self.tmp = tempfile.mkdtemp(prefix="hajimi_chat_model_")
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
        self.env_file = os.path.join(self.tmp, "bot.env")
        with open(self.env_file, "w", encoding="utf-8") as f:
            f.write(env_text)
        base = os.path.join(self.tmp, "agent")
        self.cfg_log, self.prompt_log = base + ".cfg", base + ".prompts"
        if reject_model:
            with open(base + ".reject", "w", encoding="utf-8") as f:
                f.write(reject_model)
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
        env.update(
            build_subprocess_isolated_env(
                self.tmp,
                extra={
                    "BOT_ENV_FILE": self.env_file,
                    "AGY_BIN": agent,
                    "FAKE_AGENT_LOG": base,
                    "AGY_WORK_DIR": work,
                    "CHAT_SANDBOX_DIR": os.path.join(self.tmp, "sandbox"),
                    "CC_SESSION_KEY": f"qq:{ADMIN}",
                    "BOT_QQ_ID": "99999999",
                    "ADMIN_QQ_IDS": ADMIN,
                    "NAPCAT_HTTP_URL": "http://127.0.0.1:9",
                    "NAPCAT_TOKEN": "e2e-model-token",
                    "GUARD_UDP_PORT": "39996",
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

    def tearDown(self):
        if not hasattr(self, "proc"):
            return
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

    def rpc(self, method, params, timeout=15):
        self.seq += 1
        rid = self.seq
        self.proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}) + "\n"
        )
        self.proc.stdin.flush()
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                obj = self.out.get(timeout=0.5)
            except queue.Empty:
                continue
            if obj.get("id") == rid:
                return obj
        with open(self.stderr_path, encoding="utf-8", errors="replace") as f:
            self.fail(f"no response to {method}; stderr:\n{f.read()[-2000:]}")

    def mention(self, body="在吗"):
        # An admin DM always reaches the agent (no group silence gating).
        text = f'[cc-connect sender_id={ADMIN} sender_name="管理员" platform=qq chat_id={ADMIN}]\n{body}'
        return self.rpc("session/prompt", {"sessionId": "s1", "prompt": [{"type": "text", "text": text}]})

    def cfg_calls(self):
        if not os.path.exists(self.cfg_log):
            return []
        with open(self.cfg_log, encoding="utf-8") as f:
            return [tuple(json.loads(x)) for x in f if x.strip()]

    def prompts_seen(self):
        if not os.path.exists(self.prompt_log):
            return 0
        with open(self.prompt_log, encoding="utf-8") as f:
            return sum(1 for x in f if x.strip())

    def rewrite_env(self, text):
        with open(self.env_file, "w", encoding="utf-8") as f:
            f.write(text)
        later = time.time() + 5
        os.utime(self.env_file, (later, later))
        time.sleep(1.0)  # past the wrapper's 0.8 s stat throttle

    def test_unset_sends_no_model_switch(self):
        self.start("AGY_THOUGHT_LEVEL=medium\n")
        self.mention()
        self.assertGreaterEqual(self.prompts_seen(), 1)
        self.assertNotIn("model", [c[0] for c in self.cfg_calls()])

    def test_model_pushed_before_level_and_hot_reloaded(self):
        self.start("AGY_THOUGHT_LEVEL=medium\nAGY_CHAT_MODEL=gemini-4-hydrogen\n")
        calls = self.cfg_calls()
        self.assertEqual(calls[:2], [("model", "gemini-4-hydrogen"), ("thought_level", "medium")])

        # Same model on later turns: no repeat switch.
        self.mention()
        self.assertGreaterEqual(self.prompts_seen(), 1)
        self.assertEqual(
            [c for c in self.cfg_calls() if c[0] == "model"], [("model", "gemini-4-hydrogen")]
        )

        # bot.env changes -> next turn switches back and re-applies the thought level.
        self.rewrite_env("AGY_THOUGHT_LEVEL=medium\nAGY_CHAT_MODEL=gemini-4-neon\n")
        n_before = len(self.cfg_calls())
        self.mention("再来")
        after = self.cfg_calls()[n_before:]
        self.assertGreaterEqual(len(after), 2)
        self.assertEqual(after[0], ("model", "gemini-4-neon"))
        self.assertEqual(after[1][0], "thought_level")

    def test_rejected_model_is_not_retried_every_turn(self):
        self.start(
            "AGY_THOUGHT_LEVEL=medium\nAGY_CHAT_MODEL=gemini-4-bogus\n",
            reject_model="gemini-4-bogus",
        )
        self.mention()
        self.mention("还在吗")
        self.assertEqual(
            [c for c in self.cfg_calls() if c[0] == "model"], [("model", "gemini-4-bogus")]
        )
        self.assertGreaterEqual(self.prompts_seen(), 2)
        with open(self.stderr_path, encoding="utf-8", errors="replace") as f:
            self.assertIn("AGY_CHAT_MODEL='gemini-4-bogus' rejected", f.read())


class TestChatModelWebUI(IsolatedProjectMixin, unittest.TestCase):
    """AGY_CHAT_MODEL is editable in the WebUI and saving it needs no restart."""

    def setUp(self):
        self.iso_paths = self.start_project_isolation(stub_services=True)
        with open(self.iso_paths["bot_env_file"], "w", encoding="utf-8") as fh:
            fh.write("BOT_QQ_ID=1000000001\nADMIN_QQ_IDS=10001\nAGY_THOUGHT_LEVEL=medium\n")

    def tearDown(self):
        self.stop_project_isolation()

    def test_schema_entry(self):
        meta = config_schema._SCHEMA_BY_KEY["AGY_CHAT_MODEL"]
        self.assertEqual(meta["type"], "text")
        self.assertEqual(meta["restart"], "none")
        self.assertIn("AGY_CHAT_MODEL", config_schema.HOT_RELOAD_ENV_KEYS)

    def test_save_writes_env_without_restart(self):
        res = webui_stores.update_bot_env({"AGY_CHAT_MODEL": "gemini-4-hydrogen"})
        self.assertEqual(res["restart_scope"], "none")
        self.assertEqual(webui_stores.parse_bot_env().get("AGY_CHAT_MODEL"), "gemini-4-hydrogen")

        wb = webui_stores.update_workbench(env_updates={"AGY_CHAT_MODEL": "gemini-4-neon"})
        self.assertEqual(wb["restart_scope"], "none")
        self.assertEqual(webui_stores.parse_bot_env().get("AGY_CHAT_MODEL"), "gemini-4-neon")

        # Mixed with a key that does need a restart -> still a full restart.
        wb = webui_stores.update_workbench(
            env_updates={"AGY_CHAT_MODEL": "gemini-4-hydrogen", "AGY_THOUGHT_LEVEL": "high"}
        )
        self.assertEqual(wb["restart_scope"], "full")

        with self.assertRaises(config_schema.StoreError):
            webui_stores.update_bot_env({"AGY_CHAT_MODEL": "bad\nmodel"})

    def test_workbench_offers_families_and_keeps_custom_value(self):
        state = webui_stores.get_workbench_state()
        self.assertEqual(
            state["chat_model_options"][:3],
            ["gemini-4-neon", "gemini-4-hydrogen", "gemini-4-carbon"],
        )
        webui_stores.update_bot_env({"AGY_CHAT_MODEL": "claude-sonnet-5-5"})
        self.assertIn("claude-sonnet-5-5", webui_stores.get_workbench_state()["chat_model_options"])

    def test_setup_wizard_keeps_value_in_agy_section(self):
        self.assertIn("AGY_CHAT_MODEL", setup_wizard._STANDARD_ENV_KEYS)
        rendered = setup_wizard.render_bot_env(
            project_dir=self.iso_paths["tmp_dir"],
            bot_qq="99999999",
            admin_qqs=["10000001"],
            napcat_token="token-xyz",
            call_names=["哈基米"],
            agy_bin="/usr/local/bin/agy",
            existing_env={"AGY_CHAT_MODEL": "gemini-4-hydrogen"},
        )
        self.assertIn("AGY_CHAT_MODEL=gemini-4-hydrogen", rendered)
        self.assertNotIn("其他自定义项", rendered)


if __name__ == "__main__":
    unittest.main()
