"""Optional ACP backends and persona selection in an isolated project."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import bot_runner
from hakimi.acp import backend
from hakimi.acp.client import ACPClient
from hakimi.infra import env


class PortBackendTests(unittest.IsolatedAsyncioTestCase):
    def test_argv_uses_backend_specific_flags_and_custom_command(self):
        with tempfile.TemporaryDirectory() as name, mock.patch.dict(os.environ, {"APPDATA": ""}), mock.patch(
            "hakimi.acp.backend.shutil.which", return_value=None,
        ):
            agy, cwd = backend.launch_command({}, agy_bin="test-agy", gemini_dir="gemini", agent="hajimi-chat")
            self.assertEqual(agy, ["test-agy", "acp", "--gemini-dir", "gemini", "--agent", "hajimi-chat"])
            self.assertEqual(cwd, "")
            dsh, _ = backend.launch_command({"ACP_AGENT": "dsh"}, agy_bin="test-agy", agent="hajimi-chat")
            self.assertEqual(dsh, ["dsh", "--profile", "acp"])
            Path(name, "package.json").write_text('{"scripts":{"dsh":"node example.js"}}', encoding="utf-8")
            source, actual_cwd = backend.launch_command(
                {"ACP_AGENT": "dsh", "ACP_AGENT_CWD": name}, agy_bin="test-agy",
            )
            self.assertEqual(source, ["pnpm", "dsh", "--profile", "acp"])
            self.assertEqual(actual_cwd, name)
            custom, _ = backend.launch_command(
                {"ACP_AGENT": "dsh", "ACP_AGENT_CMD": f'"{sys.executable}" --flag="split argument"'},
                agy_bin="test-agy",
            )
            self.assertEqual(custom, [sys.executable, "--flag=split argument"])

    async def test_dsh_selects_wire_tuple_then_negotiates_reasoning(self):
        with tempfile.TemporaryDirectory() as root:
            client = ACPClient(cwd=root, agy_bin="fake-agy", backend_env={"ACP_AGENT": "dsh"})
            reply = {"result": {"sessionId": "fake-dsh-session", "configOptions": [
                {"id": "model", "options": [{"group": "GPT", "options": [
                    {"value": '["test-provider","test-model"]', "name": "Test Model"},
                ]}]},
                {"id": "reasoning_effort", "options": [{"value": "low"}, {"value": "high"}]},
            ]}}
            with mock.patch.object(client, "rpc", new=mock.AsyncMock(side_effect=[reply, {"result": None}, {}])) as rpc:
                sid = await client.new_session()
                await client.configure_session(sid, model='[ "test-provider", "test-model" ]', thought_level="medium")
            self.assertEqual([call.args[0] for call in rpc.call_args_list],
                             ["session/new", "session/set_config_option", "session/set_config_option"])
            self.assertEqual(rpc.call_args_list[1].args[1]["value"], '["test-provider","test-model"]')
            self.assertEqual(rpc.call_args_list[2].args[1]["configId"], "reasoning_effort")
            self.assertEqual(rpc.call_args_list[2].args[1]["value"], "high")
            self.assertEqual(backend.match_model_value("test-provider/test-model", [
                ('["test-provider","test-model"]', "Test Model"),
            ]), '["test-provider","test-model"]')

    def test_persona_model_precedence_and_clean_cli_sync(self):
        with tempfile.TemporaryDirectory() as root:
            p = Path(root)
            for directory in ("docs", "workspace"):
                (p / directory).mkdir()
            (p / "workspace/GEMINI.md").write_text("基础备用人设", encoding="utf-8")
            (p / "docs/GEMINI_GPT龙娘.md").write_text("# 测试龙娘人设\n\n## 二、你是谁\n- 测试龙娘人设\n", encoding="utf-8")
            (p / "docs/GEMINI_DeepSeek鲸鱼娘.md").write_text("# 测试鲸鱼娘人设\n\n## 二、你是谁\n- 测试鲸鱼娘人设\n", encoding="utf-8")
            cfg = p / "bot.env"
            cfg.write_text("PERSONA_AUTO_SWITCH=1\nCHAT_MODEL=provider/deepseek-demo\nAGY_CHAT_MODEL=gpt-demo\n",
                           encoding="utf-8")
            self.assertEqual(Path(env.persona_paths(root, env=env.parse_file(str(cfg)))[0]).name,
                             "GEMINI_DeepSeek鲸鱼娘.md")
            self.assertTrue(bot_runner.sync_sandbox(root, quiet=True))
            sandbox = p / "chat-sandbox"
            self.assertEqual({f.name for f in sandbox.iterdir()}, {"GEMINI.md", ".agents"})
            self.assertIn("测试鲸鱼娘人设", (sandbox / "GEMINI.md").read_text(encoding="utf-8"))
            cfg.write_text("PERSONA_AUTO_SWITCH=1\nAGY_CHAT_MODEL=gpt-demo\n", encoding="utf-8")
            self.assertTrue(bot_runner.sync_sandbox(root, quiet=True))
            self.assertIn("测试龙娘人设", (sandbox / "GEMINI.md").read_text(encoding="utf-8"))
            self.assertEqual((p / "workspace/GEMINI.md").read_text(encoding="utf-8"), "基础备用人设")
