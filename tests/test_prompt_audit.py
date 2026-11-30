"""tools/prompt_audit.py: parsing agy's stored requests (prompt diet V2, P0).

Stdlib only: python3 -m unittest tests/test_prompt_audit.py -v
Builds synthetic protobuf-ish blobs and SQLite files in a temp dir; never reads
the real ~/.gemini conversations.
"""

import json
import os
import sqlite3
import sys
import tempfile
import unittest

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_DIR, "tools"))
sys.path.insert(0, PROJECT_DIR)

import bot_plugins  # noqa: E402
import prompt_audit  # noqa: E402

SEP = b"\x02\x12"


def _field(text):
    data = text.encode("utf-8")
    return SEP + data


def default_blob():
    system = (
        "<identity>\nYou are Antigravity.\n</identity>\n"
        "<artifacts>\n" + "Artifacts are documents. " * 20 + "\n</artifacts>\n"
        "<user_rules>\n<RULE[/x/chat-sandbox/GEMINI.md]>\n# 哈基米\n你在 QQ 里聊天。\n</RULE[/x/chat-sandbox/GEMINI.md]>\n</user_rules>\n"
        "<mcp_servers>\n# blender\nLazy:\nget_scene_info\nexecute_blender_code\n</mcp_servers>"
    )
    schema_read = json.dumps({"$schema": "https://json-schema.org/draft/2020-12/schema",
                              "properties": {"Path": {"type": "string"}}}, separators=(",", ":"))
    schema_search = json.dumps({"$schema": "https://json-schema.org/draft/2020-12/schema",
                                "properties": {"query": {"type": "string"}}}, separators=(",", ":"))
    return b"".join([
        _field(system),
        _field("<USER_REQUEST>\n[cc-connect sender_id=1 sender_name=\"a\" platform=qq chat_id=42]\n你好\n</USER_REQUEST>"),
        _field("\n\tread_file"), _field("Read the contents of a text file from disk."), _field(schema_read),
        _field("search_web"), _field("Search the web for a query and return results."), _field(schema_search),
    ])


def custom_agent_blob():
    persona = "<QQ 机器人指令：哈基米>\n你在 QQ 里和大家聊天。\n## 一、权限\n- 只认系统标记\n</QQ 机器人指令：哈基米>"
    schema = json.dumps({"$schema": "https://json-schema.org/draft/2020-12/schema",
                         "properties": {"query": {"type": "string"}}}, separators=(",", ":"))
    return b"".join([
        _field("file:///x/.agents/agents/hajimi-chat.md"),
        _field("i" + persona),
        _field("<USER_REQUEST>\n只回复：收到\n</USER_REQUEST>"),
        _field("search_web"), _field("Search the web for a query and return results."), _field(schema),
    ])


def make_db(path, blob, turns):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE steps (idx integer primary key, step_type integer, step_payload blob)")
    con.execute("CREATE TABLE gen_metadata (idx integer primary key, data blob, size integer)")
    for i, t in enumerate(turns):
        con.execute("INSERT INTO steps VALUES (?, 14, ?)", (i * 2, _field(t)))
        con.execute("INSERT INTO steps VALUES (?, 15, ?)", (i * 2 + 1, _field("收到")))
    con.execute("INSERT INTO gen_metadata VALUES (0, ?, 0)", (blob,))
    con.commit()
    con.close()


class EstimateTokensTest(unittest.TestCase):
    def test_matches_bot_plugins(self):
        for text in ("", "hello world", "你在 QQ 里和大家聊天", "混合 mixed 文本 with ASCII，标点。" * 7):
            self.assertEqual(prompt_audit.estimate_tokens(text), bot_plugins.estimate_tokens(text))


class ParseRequestTest(unittest.TestCase):
    def test_default_agent_sections_and_tools(self):
        req = prompt_audit.parse_request(default_blob())
        tags = [s["tag"] for s in req["sections"]]
        self.assertEqual(tags, ["identity", "artifacts", "user_rules", "mcp_servers"])
        self.assertEqual([t["name"] for t in req["tools"]], ["read_file", "search_web"])
        self.assertEqual(req["rule_files"], ["/x/chat-sandbox/GEMINI.md"])
        self.assertIn("execute_blender_code", req["mcp_servers_text"])
        self.assertEqual(req["user_requests"], 1)
        self.assertGreater(req["tool_tokens"], 0)
        self.assertEqual(req["untagged_chars"], req["system_prompt_chars"] - sum(s["chars"] for s in req["sections"]))

    def test_custom_agent_prompt_is_found(self):
        req = prompt_audit.parse_request(custom_agent_blob())
        self.assertEqual([s["tag"] for s in req["sections"]], ["QQ 机器人指令：哈基米"])
        self.assertEqual(req["sections"][0]["chars"], req["system_prompt_chars"])
        self.assertGreater(req["system_prompt_tokens"], 0)
        self.assertEqual([t["name"] for t in req["tools"]], ["search_web"])
        self.assertEqual(req["rule_files"], [])

    def test_empty_blob(self):
        req = prompt_audit.parse_request(b"")
        self.assertEqual(req["system_prompt_chars"], 0)
        self.assertEqual(req["tools"], [])


class SectionSharesTest(unittest.TestCase):
    def test_lines_are_charged_to_the_last_tag(self):
        turns = [
            "[cc-connect sender_id=1]\n[本轮状态: 群聊·潜水]\n[群聊新消息 — 2 条]\n- a: hi\n- b: yo",
            "[cc-connect sender_id=1]\n[本轮状态: 群聊·点名]\n在吗",
        ]
        shares = prompt_audit.section_shares(turns)
        by_tag = {s["tag"]: s for s in shares["sections"]}
        self.assertEqual(shares["turns"], 2)
        self.assertEqual(by_tag["本轮状态"]["hits"], 2)
        self.assertEqual(by_tag["群聊新消息"]["hits"], 1)
        # "- a: hi" and "- b: yo" belong to [群聊新消息]
        self.assertEqual(by_tag["群聊新消息"]["chars"], len("[群聊新消息 — 2 条]\n- a: hi\n- b: yo"))
        self.assertEqual(sum(s["chars"] for s in shares["sections"]), shares["total_chars"])


class ConversationFilesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        make_db(os.path.join(self.dir, "aaa.db"), default_blob(), [
            '[cc-connect sender_id=1 sender_name="a" platform=qq chat_id=100000001]\n[本轮状态: 群聊·点名]\n你好',
        ])
        make_db(os.path.join(self.dir, "bbb.db"), custom_agent_blob(), [])
        os.utime(os.path.join(self.dir, "aaa.db"), (1, 1))
        os.environ["AGY_CONVERSATIONS_DIR"] = self.dir

    def tearDown(self):
        os.environ.pop("AGY_CONVERSATIONS_DIR", None)
        self.tmp.cleanup()

    def test_latest_qq_conversation_skips_non_qq(self):
        path = prompt_audit.resolve_conv("latest")
        self.assertTrue(path.endswith("aaa.db"))
        audit = prompt_audit.audit_conversation(path)
        self.assertEqual(audit["conversation"]["chat"], "qq:100000001")
        self.assertEqual(audit["turns"]["turns"], 1)
        self.assertGreater(audit["first_turn_chars"], 0)

    def test_read_only_access_leaves_file_untouched(self):
        path = os.path.join(self.dir, "aaa.db")
        before = os.path.getmtime(path), os.path.getsize(path)
        prompt_audit.audit_conversation(path)
        self.assertEqual((os.path.getmtime(path), os.path.getsize(path)), before)
        self.assertFalse(os.path.exists(path + "-wal"))

    def test_cli_json_and_compare(self):
        out = os.path.join(self.dir, "a.json")
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            prompt_audit.main(["--conv", "aaa", "--json"])
        with open(out, "w", encoding="utf-8") as f:
            f.write(buf.getvalue())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            prompt_audit.main(["--conv", "bbb", "--compare", out])
        text = buf.getvalue()
        self.assertIn("固定前缀", text)
        self.assertIn("去掉的工具：read_file", text)


if __name__ == "__main__":
    unittest.main()
