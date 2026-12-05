"""Unified group thought_level tests: prevent KV-cache splitting in group chats.

Switching ``thought_level`` mid-session partitions upstream prompt KV cache, causing
repeated cold misses. Group chats should stay on a single unified ``thought_level``
across ambient lurking, addressed replies, and admin messages, while admin private
DMs still escalate to ``AGY_TASK_THOUGHT_LEVEL`` (e.g. ``xhigh``) for task requests.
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
from tests._isolation import build_subprocess_isolated_env  # noqa: E402
from webui import config_schema  # noqa: E402

ADMIN = "10000001"
MEMBER = "20000002"
GROUP_ID = "555001"

FAKE_AGENT = """#!/usr/bin/env python3
import json, os, sys

base = os.environ["FAKE_AGENT_LOG"]
cfg_log, prompt_log = base + ".cfg", base + ".prompts"
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m, rid = msg.get("method"), msg.get("id")
    if m == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": 1}}
    elif m == "session/new":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"sessionId": "s1"}}
    elif m == "session/set_config_option":
        p = msg["params"]
        with open(cfg_log, "a", encoding="utf-8") as f:
            f.write(json.dumps([p["configId"], p["value"]]) + "\\n")
        resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
    elif m == "session/prompt":
        p = msg["params"]
        txt = ""
        if isinstance(p.get("prompt"), list) and p["prompt"]:
            txt = str(p["prompt"][0].get("text") or "")
        with open(prompt_log, "a", encoding="utf-8") as f:
            f.write(json.dumps(txt, ensure_ascii=False) + "\\n")
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0", "method": "session/update",
            "params": {"sessionId": "s1", "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": "好的收到"},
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
    "soft_call_wakeup", "poke_wakeup", "group_join_welcome",
    "repeat_chain", "qq_actions", "memory_recall", "memory_extraction",
    "memory_continuity", "chat_history_lookup", "multimodal_vision", "web_search",
    "style_hygiene",
)


class _WrapperHarness(unittest.TestCase):
    def start_wrapper(self, *, session_key, env_text, ambient_enabled=True):
        self.tmp = tempfile.mkdtemp(prefix="hajimi_unified_tl_")
        agent = os.path.join(self.tmp, "fake-agy")
        with open(agent, "w", encoding="utf-8") as f:
            f.write(FAKE_AGENT)
        os.chmod(agent, 0o755)
        work = os.path.join(self.tmp, "work")
        os.makedirs(work)
        shutil.copy(
            os.path.join(PROJECT_DIR, "workspace", "GEMINI.md"),
            os.path.join(work, "GEMINI.md"),
        )
        plugins_cfg = {k: {"enabled": False} for k in PLUGINS_OFF}
        plugins_cfg["ambient_listen"] = {"enabled": bool(ambient_enabled)}
        plugins_file = os.path.join(self.tmp, "plugins.json")
        with open(plugins_file, "w", encoding="utf-8") as f:
            json.dump({"plugins": plugins_cfg}, f)
        env_file = os.path.join(self.tmp, "bot.env")
        with open(env_file, "w", encoding="utf-8") as f:
            f.write(env_text)
        base = os.path.join(self.tmp, "agent")
        self.cfg_log, self.prompt_log = base + ".cfg", base + ".prompts"
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
        env.update(
            build_subprocess_isolated_env(
                self.tmp,
                extra={
                    "BOT_ENV_FILE": env_file,
                    "AGY_BIN": agent,
                    "FAKE_AGENT_LOG": base,
                    "AGY_WORK_DIR": work,
                    "CHAT_SANDBOX_DIR": os.path.join(self.tmp, "sandbox"),
                    "CC_SESSION_KEY": session_key,
                    "BOT_QQ_ID": "99999999",
                    "ADMIN_QQ_IDS": ADMIN,
                    "NAPCAT_HTTP_URL": "http://127.0.0.1:9",
                    "NAPCAT_TOKEN": "e2e-tl-token",
                    "GUARD_UDP_PORT": "39995",
                    "BOT_PLUGINS_FILE": plugins_file,
                    "BOT_PERMISSIONS_FILE": os.path.join(self.tmp, "perms.json"),
                    "CHAT_HISTORY_DB": os.path.join(self.tmp, "chat_history.db"),
                    "MEMORY_DB_PATH": os.path.join(self.tmp, "memory.db"),
                    "USER_MEMORY_DIR": os.path.join(self.tmp, "mem"),
                    "USER_MEMORY_ENABLED": "0",
                    "TOKEN_USAGE_DB": os.path.join(self.tmp, "tokens.db"),
                    "BOT_PROMPT_MODE": "v4",
                    "AMBIENT_MIN_GAP_SECS": "0",
                    "AMBIENT_MAX_PER_WINDOW": "0",
                    "ACTIVE_CONV_MIN_GAP_SECS": "0",
                    "ACTIVE_CONV_MAX_PER_WINDOW": "0",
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

    def send_chat(self, sender_id, sender_name, chat_id, body):
        text = (
            f'[cc-connect sender_id={sender_id} sender_name="{sender_name}" '
            f'platform=qq chat_id={chat_id}]\n{body}'
        )
        return self.rpc("session/prompt", {"sessionId": "s1", "prompt": [{"type": "text", "text": text}]})

    def thought_level_calls(self):
        if not os.path.exists(self.cfg_log):
            return []
        with open(self.cfg_log, encoding="utf-8") as f:
            items = [tuple(json.loads(x)) for x in f if x.strip()]
        return [v for k, v in items if k == "thought_level"]

    def prompts_seen(self):
        if not os.path.exists(self.prompt_log):
            return []
        with open(self.prompt_log, encoding="utf-8") as f:
            return [json.loads(x) for x in f if x.strip()]


class TestUnifiedGroupThoughtLevel(_WrapperHarness):
    def test_group_keeps_single_thought_level_for_lurk_mention_and_admin_task(self):
        # AGY_LURK_THOUGHT_LEVEL intentionally omitted -> must default to AGY_THOUGHT_LEVEL (medium)
        self.start_wrapper(
            session_key=f"qq:g:{GROUP_ID}",
            env_text=(
                "AGY_THOUGHT_LEVEL=medium\n"
                "AGY_TASK_THOUGHT_LEVEL=xhigh\n"
                "BOT_SILENCE_JUDGE_MODE=off\n"
            ),
        )
        # 1. Unaddressed ambient group turn
        self.send_chat(MEMBER, "路人甲", GROUP_ID, "今晚大家准备吃什么夜宵啊")
        # 2. Addressed group mention
        self.send_chat(MEMBER, "路人甲", GROUP_ID, "哈基米 你觉得呢")
        # 3. Admin task-like message in group chat -> stays medium (no xhigh cache split)
        self.send_chat(ADMIN, "管理员", GROUP_ID, "哈基米 帮我分析一下 Python 脚本报错的原因")

        prompts = self.prompts_seen()
        self.assertEqual(len(prompts), 3)
        # Only the initial session/new set_config_option("thought_level", "medium") should occur
        self.assertEqual(self.thought_level_calls(), ["medium"])
        # Task formatting tag is still preserved on the admin's technical question
        self.assertIn("·任务", prompts[2])

    def test_admin_private_dm_still_escalates_to_task_thought_level(self):
        self.start_wrapper(
            session_key=f"qq:{ADMIN}",
            env_text=(
                "AGY_THOUGHT_LEVEL=medium\n"
                "AGY_LURK_THOUGHT_LEVEL=medium\n"
                "AGY_TASK_THOUGHT_LEVEL=xhigh\n"
                "BOT_SILENCE_JUDGE_MODE=off\n"
            ),
        )
        # 1. Casual admin DM -> medium
        self.send_chat(ADMIN, "管理员", ADMIN, "在吗")
        # 2. Task request in admin private DM -> escalates to xhigh
        self.send_chat(ADMIN, "管理员", ADMIN, "帮我写一个 Python 脚本分析日志报错")

        self.assertEqual(len(self.prompts_seen()), 2)
        self.assertEqual(self.thought_level_calls(), ["medium", "xhigh"])


class TestCacheFriendlyDefaults(unittest.TestCase):
    def test_builtin_presets_do_not_split_group_thought_level(self):
        for preset in config_schema.BUILTIN_PRESETS:
            env = preset.get("env") or {}
            if "AGY_LURK_THOUGHT_LEVEL" in env and "AGY_THOUGHT_LEVEL" in env:
                self.assertEqual(
                    env["AGY_LURK_THOUGHT_LEVEL"],
                    env["AGY_THOUGHT_LEVEL"],
                    f"preset {preset['id']!r} splits group KV cache with mismatched thought_level",
                )

    def test_setup_wizard_defaults_lurk_thought_level_to_medium(self):
        with tempfile.TemporaryDirectory() as tmp:
            rendered = setup_wizard.render_bot_env(
                project_dir=tmp,
                bot_qq="99999999",
                admin_qqs=[ADMIN],
                napcat_token="tok",
                call_names=["哈基米"],
                agy_bin="/usr/local/bin/agy",
            )
        self.assertIn("AGY_THOUGHT_LEVEL=medium", rendered)
        self.assertIn("AGY_LURK_THOUGHT_LEVEL=medium", rendered)
        self.assertIn("AGY_TASK_THOUGHT_LEVEL=xhigh", rendered)


if __name__ == "__main__":
    unittest.main()
