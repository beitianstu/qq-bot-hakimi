"""Tests for Step 3.1: lean chat agent file generation (chat-sandbox/.agents/agents/hajimi-chat.md).

Stdlib only: python3 -m unittest tests/test_lean_agent.py -v
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

import bot_env  # noqa: E402
import bot_plugins  # noqa: E402
import bot_runner  # noqa: E402
from webui import stores as webui_stores  # noqa: E402
from tests._isolation import IsolatedProjectMixin, build_subprocess_isolated_env  # noqa: E402

FAKE_AGENT = r"""#!/usr/bin/env python3
import json, os, sys
log = os.environ["FAKE_AGENT_LOG"]
with open(log, "a", encoding="utf-8") as f:
    f.write(json.dumps({"argv": sys.argv[1:]}) + "\n")
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps({"line": line}) + "\n")
    if msg.get("id") is not None:
        res = {"sessionId": "11111111-2222-3333-4444-555555555555"} if msg.get("method") == "session/new" else {"configOptions": []}
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
"""


class LeanChatAgentSyncTests(IsolatedProjectMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.paths = self.start_project_isolation()
        self.addCleanup(self.stop_project_isolation)
        self.tmp = os.path.realpath(self.paths["tmp_dir"])
        self.work_dir = os.path.join(self.tmp, "workspace")
        self.sandbox_dir = os.path.join(self.tmp, "chat-sandbox")
        os.makedirs(self.work_dir, exist_ok=True)
        os.makedirs(self.sandbox_dir, exist_ok=True)
        with open(os.path.join(self.work_dir, "GEMINI.md"), "w", encoding="utf-8") as f:
            f.write("# 哈基米人设\n\n第一版内容。\n")

        env_patch = mock.patch.dict(
            os.environ,
            {
                "CC_SESSION_KEY": "qq:g:30000001",
                "AGY_WORK_DIR": self.work_dir,
                "CHAT_SANDBOX_DIR": self.sandbox_dir,
            },
            clear=False,
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)

        spec = importlib.util.spec_from_file_location(
            "agy_acp_wrapper_lean_agent_test", os.path.join(PROJECT_DIR, "agy-acp-wrapper.py")
        )
        self.wrapper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.wrapper)

    def test_prepare_chat_sandbox_writes_updates_and_is_idempotent(self) -> None:
        self.wrapper.prepare_chat_sandbox()
        sb_gemini = os.path.join(self.sandbox_dir, "GEMINI.md")
        agent_md = os.path.join(self.sandbox_dir, ".agents", "agents", "hajimi-chat.md")
        self.assertTrue(os.path.isfile(sb_gemini))
        self.assertTrue(os.path.isfile(agent_md))

        with open(sb_gemini, encoding="utf-8") as f:
            compiled = f.read()
        with open(agent_md, encoding="utf-8") as f:
            agent_text = f.read()
        self.assertEqual(agent_text, bot_plugins.render_lean_chat_agent_md(compiled))
        self.assertIn("第一版内容。", agent_text)

        # Second call with unchanged GEMINI.md must NOT trigger atomic_replace
        os.utime(agent_md, (1234567890, 1234567890))
        before_mtime = os.stat(agent_md).st_mtime_ns
        with mock.patch.object(self.wrapper, "atomic_replace", wraps=self.wrapper.atomic_replace) as spy:
            self.wrapper.prepare_chat_sandbox()
            self.assertEqual(spy.call_count, 0)
        self.assertEqual(os.stat(agent_md).st_mtime_ns, before_mtime)

        # Updating workspace/GEMINI.md propagates to hajimi-chat.md
        with open(os.path.join(self.work_dir, "GEMINI.md"), "w", encoding="utf-8") as f:
            f.write("# 哈基米人设\n\n第二版更新。\n")
        self.wrapper.prepare_chat_sandbox()
        with open(agent_md, encoding="utf-8") as f:
            self.assertIn("第二版更新。", f.read())

    def test_doctor_item_6_ignores_dot_agents_directory(self) -> None:
        self.wrapper.prepare_chat_sandbox()
        self.assertTrue(os.path.isdir(os.path.join(self.sandbox_dir, ".agents")))
        buf = io.StringIO()
        with mock.patch.object(bot_runner, "_check_pillow", return_value=(True, "10.0")), \
                mock.patch.object(bot_runner, "_inspect_napcat_docker", return_value={"docker_installed": False, "docker_running": False, "container_running": False, "status": "none"}), \
                mock.patch.object(bot_runner, "_tcp_port_open", return_value=False), \
                mock.patch.object(bot_runner, "collect_status", return_value={
                    "processes": {"ws_guard": {"running": False}, "cc_connect": {"running": False}, "webui": {"running": False}},
                    "ports": {"ws_guard": {"reachable": False}, "cc_management": {"reachable": False}, "webui": {"reachable": False}},
                }), \
                mock.patch.object(bot_runner, "_probe_version", return_value=(True, "1.0")), \
                mock.patch.object(bot_runner, "_is_executable", return_value=True), \
                contextlib.redirect_stdout(buf):
            bot_runner.cmd_doctor(self.tmp)
        out = buf.getvalue()
        self.assertIn("[OK] 6. 人设与沙箱同步", out)
        self.assertNotIn(".agents", out)

    def test_webui_sandbox_clean_allows_lean_agent_and_catches_unexpected_files(self) -> None:
        self.wrapper.prepare_chat_sandbox()
        sb_gemini = os.path.join(self.sandbox_dir, "GEMINI.md")
        ws_gemini = os.path.join(self.work_dir, "GEMINI.md")

        with mock.patch.object(webui_stores, "WORKSPACE_DIR", self.work_dir), \
                mock.patch.object(webui_stores, "GEMINI_PATH", ws_gemini), \
                mock.patch.object(webui_stores, "SANDBOX_DIR", self.sandbox_dir), \
                mock.patch.object(webui_stores, "SANDBOX_GEMINI_PATH", sb_gemini):
            # 1. GEMINI.md + .agents/agents/hajimi-chat.md (+ OS junk) must be treated as clean
            with open(os.path.join(self.sandbox_dir, ".DS_Store"), "wb") as f:
                f.write(b"junk")
            sync = webui_stores.get_persona_sync_status()
            self.assertTrue(sync["in_sync"])
            self.assertTrue(sync["sandbox_clean"])
            self.assertEqual(sync["sandbox_extra_files"], [])

            persona = webui_stores.get_persona()
            self.assertTrue(persona["sandbox"]["clean"])
            self.assertEqual(persona["sandbox_extra_files"], [])

            ws = webui_stores.list_workspace()
            self.assertTrue(ws["sandbox_clean"])
            self.assertEqual(ws["sandbox_extra_files"], [])

            # 2. Extra files in root, hidden dotfiles, or inside .agents/ must still be caught
            leak_root = os.path.join(self.sandbox_dir, "leak.txt")
            leak_hidden = os.path.join(self.sandbox_dir, ".env")
            leak_agents = os.path.join(self.sandbox_dir, ".agents", "secret.txt")
            leak_nested = os.path.join(self.sandbox_dir, ".agents", "agents", "other.md")
            for p in (leak_root, leak_hidden, leak_agents, leak_nested):
                with open(p, "w", encoding="utf-8") as f:
                    f.write("unexpected\n")

            expected = [".agents/agents/other.md", ".agents/secret.txt", ".env", "leak.txt"]
            sync_dirty = webui_stores.get_persona_sync_status()
            self.assertFalse(sync_dirty["sandbox_clean"])
            self.assertEqual(sync_dirty["sandbox_extra_files"], expected)

            ws_dirty = webui_stores.list_workspace()
            self.assertFalse(ws_dirty["sandbox_clean"])
            self.assertEqual(ws_dirty["sandbox_extra_files"], expected)

            for p in (leak_root, leak_hidden, leak_agents, leak_nested):
                os.unlink(p)
            self.assertTrue(webui_stores.get_persona_sync_status()["sandbox_clean"])

            # 3. Symlinks posing as hajimi-chat.md or .agents must be rejected
            if hasattr(os, "symlink"):
                agent_md = os.path.join(self.sandbox_dir, ".agents", "agents", "hajimi-chat.md")
                os.unlink(agent_md)
                os.symlink(ws_gemini, agent_md)
                sync_sym = webui_stores.get_persona_sync_status()
                self.assertFalse(sync_sym["sandbox_clean"])
                self.assertEqual(sync_sym["sandbox_extra_files"], [".agents/agents/hajimi-chat.md"])

    @unittest.skipIf(os.name == "nt", "fake agent script uses POSIX shebang")
    def test_wrapper_command_and_traffic_match_backup_byte_for_byte(self) -> None:
        backup_wrapper = os.path.join(PROJECT_DIR, "backup", "agy-split", "3.1", "agy-acp-wrapper.py")
        fake_agy = os.path.join(self.tmp, "fake-agy")
        with open(fake_agy, "w", encoding="utf-8") as f:
            f.write(FAKE_AGENT)
        os.chmod(fake_agy, 0o755)
        empty_env = os.path.join(self.tmp, "empty.env")
        with open(empty_env, "w", encoding="utf-8") as f:
            f.write("")

        def _run(wrapper_script: str, tag: str):
            log_path = os.path.join(self.tmp, f"agent_{tag}.jsonl")
            sb_dir = os.path.join(self.tmp, f"sb_{tag}")
            env = {k: os.environ[k] for k in ("PATH", "LANG", "TMPDIR") if k in os.environ}
            env["PYTHONPATH"] = PROJECT_DIR
            env.update(build_subprocess_isolated_env(self.tmp, extra={
                "BOT_ENV_FILE": empty_env,
                "AGY_BIN": fake_agy,
                "FAKE_AGENT_LOG": log_path,
                "AGY_WORK_DIR": self.work_dir,
                "CHAT_SANDBOX_DIR": sb_dir,
                "CC_SESSION_KEY": "qq:g:30000001",
                "BOT_QQ_ID": "10000009",
                "ADMIN_QQ_IDS": "10000001",
                "NAPCAT_HTTP_URL": "http://127.0.0.1:9",
                "NAPCAT_TOKEN": "t",
                "GUARD_UDP_PORT": "39999",
                "USER_MEMORY_ENABLED": "0",
            }))
            out_q: "queue.Queue[str]" = queue.Queue()
            proc = subprocess.Popen(
                [sys.executable, wrapper_script, "--flag", "v"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env, cwd=self.tmp, text=True, encoding="utf-8", bufsize=1,
            )
            pump = threading.Thread(target=lambda: [out_q.put(ln) for ln in proc.stdout], daemon=True)
            pump.start()
            resps = []
            try:
                for i, (m, p) in enumerate([
                    ("initialize", {"protocolVersion": 1}),
                    ("session/new", {"cwd": "/x", "mcpServers": []}),
                ], 1):
                    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": m, "params": p}) + "\n")
                    proc.stdin.flush()
                    while True:
                        ln = out_q.get(timeout=15)
                        resps.append(ln)
                        if json.loads(ln).get("id") == i:
                            break
            finally:
                proc.stdin.close()
                proc.wait(timeout=10)
                pump.join(timeout=5)
                proc.stdout.close()
                proc.stderr.close()
            with open(log_path, encoding="utf-8") as f:
                notes = [json.loads(ln) for ln in f]
            # Normalize sandbox dir name for fair comparison
            norm_notes = [json.loads(json.dumps(n).replace(sb_dir, "<SB>")) for n in notes]
            return norm_notes, resps, sb_dir

        notes_new, resps_new, sb_new = _run(os.path.join(PROJECT_DIR, "agy-acp-wrapper.py"), "new")
        self.assertEqual(notes_new[0]["argv"], ["acp", "--flag", "v"])
        self.assertNotIn("--agent", notes_new[0]["argv"])
        self.assertTrue(os.path.isfile(os.path.join(sb_new, ".agents", "agents", "hajimi-chat.md")))

        if os.path.isfile(backup_wrapper):
            notes_old, resps_old, _ = _run(backup_wrapper, "old")
            self.assertEqual(notes_new, notes_old)
            self.assertEqual(resps_new, resps_old)


if __name__ == "__main__":
    unittest.main()
