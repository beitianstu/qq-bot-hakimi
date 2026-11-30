"""Tests for agy_session_alias.py (docs/AGY_SPLIT_RUNBOOK.md, step 3.2).

Stdlib only: python3 -m unittest tests/test_agy_session_alias.py -v
"""

from __future__ import annotations

import ast
import glob
import json
import os
import stat
import sys
import tempfile
import threading
import unittest

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

import agy_home  # noqa: E402
import agy_session_alias  # noqa: E402
import build_packages  # noqa: E402

S1 = "11111111-1111-4111-8111-111111111111"
S2 = "22222222-2222-4222-8222-222222222222"
S3 = "33333333-3333-4333-8333-333333333333"
S4 = "44444444-4444-4444-8444-444444444444"
S5 = "55555555-5555-4555-8555-555555555555"


class AgySessionAliasTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agy_alias_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = os.path.realpath(self._tmp.name)
        self.alias_file = os.path.join(self.tmp, "data", "agy_session_alias.json")

    def test_unmapped_roundtrip_and_rollover_history(self) -> None:
        self.assertEqual(agy_session_alias.resolve(S1, alias_file=self.alias_file), (S1, None))
        self.assertIsNone(agy_session_alias.reverse(S2, alias_file=self.alias_file))

        self.assertTrue(agy_session_alias.record_rollover(S1, S2, "hajimi-chat", alias_file=self.alias_file))
        self.assertEqual(agy_session_alias.resolve(S1, alias_file=self.alias_file), (S2, "hajimi-chat"))
        self.assertEqual(agy_session_alias.reverse(S2, alias_file=self.alias_file), S1)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(self.alias_file).st_mode), 0o600)

        # Second rollover on same cc_sid updates current and preserves history
        self.assertTrue(agy_session_alias.record_rollover(S1, S3, "default", alias_file=self.alias_file))
        self.assertEqual(agy_session_alias.resolve(S1, alias_file=self.alias_file), (S3, "default"))
        self.assertEqual(agy_session_alias.reverse(S3, alias_file=self.alias_file), S1)
        self.assertIsNone(agy_session_alias.reverse(S2, alias_file=self.alias_file))

        with open(self.alias_file, encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data[S1]["history"], [S1, S2])
        self.assertIsInstance(data[S1]["updated_at"], int)

    def test_multi_hop_chain_and_cycle_protection(self) -> None:
        os.makedirs(os.path.dirname(self.alias_file), exist_ok=True)
        with open(self.alias_file, "w", encoding="utf-8") as f:
            json.dump(
                {
                    S1: {"current": S2, "agent": "hajimi-chat", "history": [S1], "updated_at": 100},
                    S2: {"current": S3, "agent": "default", "history": [S2], "updated_at": 200},
                },
                f,
            )
        self.assertEqual(agy_session_alias.resolve(S1, alias_file=self.alias_file), (S3, "default"))
        # Multi-hop reverse must return the root cc_sid (S1), not intermediate S2
        self.assertEqual(agy_session_alias.reverse(S3, alias_file=self.alias_file), S1)
        # Adding S3 -> S1 would create a cycle and must be rejected
        self.assertFalse(agy_session_alias.record_rollover(S3, S1, "hajimi-chat", alias_file=self.alias_file))

        # Hand-crafted cycle on disk must never infinite-loop or return self in reverse()
        with open(self.alias_file, "w", encoding="utf-8") as f:
            json.dump(
                {
                    S1: {"current": S2, "agent": "hajimi-chat", "history": [S1], "updated_at": 100},
                    S2: {"current": S1, "agent": "hajimi-chat", "history": [S2], "updated_at": 101},
                },
                f,
            )
        self.assertEqual(agy_session_alias.resolve(S1, alias_file=self.alias_file), (S1, None))
        self.assertIsNone(agy_session_alias.reverse(S1, alias_file=self.alias_file))

        # Malformed entry & NaN timestamp must not match self or crash reverse()
        with open(self.alias_file, "w", encoding="utf-8") as f:
            f.write(
                '{'
                f'"{S1}": {{"current": "not-a-uuid", "agent": "hajimi-chat", "updated_at": NaN}}, '
                f'"{S3}": {{"current": "{S4}", "agent": "hajimi-chat", "updated_at": Infinity}}'
                '}'
            )
        self.assertIsNone(agy_session_alias.reverse(S1, alias_file=self.alias_file))
        self.assertEqual(agy_session_alias.reverse(S4, alias_file=self.alias_file), S3)

    def test_invalid_ids_and_agents_are_rejected(self) -> None:
        for bad_cc, bad_new, bad_agent in (
            ("not-a-uuid", S2, "hajimi-chat"),
            (S1, "../escape", "hajimi-chat"),
            (S1, S1, "hajimi-chat"),
            (S1, S2, "unknown-agent"),
            ("", S2, "default"),
        ):
            with self.subTest(cc=bad_cc, new=bad_new, agent=bad_agent):
                self.assertFalse(
                    agy_session_alias.record_rollover(bad_cc, bad_new, bad_agent, alias_file=self.alias_file)
                )
        self.assertFalse(os.path.exists(self.alias_file))
        self.assertEqual(agy_session_alias.resolve("../bad", alias_file=self.alias_file), ("../bad", None))
        self.assertIsNone(agy_session_alias.reverse("../bad", alias_file=self.alias_file))

    def test_corrupt_json_is_backed_up_and_treated_as_empty(self) -> None:
        os.makedirs(os.path.dirname(self.alias_file), exist_ok=True)
        with open(self.alias_file, "w", encoding="utf-8") as f:
            f.write("{broken json")
        self.assertEqual(agy_session_alias.resolve(S1, alias_file=self.alias_file), (S1, None))
        backups = glob.glob(self.alias_file + ".corrupt-*")
        self.assertEqual(len(backups), 1)
        self.assertFalse(os.path.exists(self.alias_file))

        # Subsequent write recovers cleanly
        self.assertTrue(agy_session_alias.record_rollover(S1, S2, "hajimi-chat", alias_file=self.alias_file))
        self.assertEqual(agy_session_alias.resolve(S1, alias_file=self.alias_file), (S2, "hajimi-chat"))

        # 0-byte and non-dict JSON files are also quarantined (including via reverse())
        for bad_payload in ("", "[]"):
            with open(self.alias_file, "w", encoding="utf-8") as f:
                f.write(bad_payload)
            self.assertIsNone(agy_session_alias.reverse(S2, alias_file=self.alias_file))
            self.assertFalse(os.path.exists(self.alias_file))

    def test_concurrent_writers_preserve_both_entries(self) -> None:
        errors = []

        def _worker(cc_sid: str, target_sid: str) -> None:
            try:
                for _ in range(15):
                    ok = agy_session_alias.record_rollover(
                        cc_sid, target_sid, "hajimi-chat", alias_file=self.alias_file
                    )
                    if not ok:
                        errors.append(f"failed {cc_sid}")
            except Exception as exc:
                errors.append(repr(exc))

        t1 = threading.Thread(target=_worker, args=(S1, S2))
        t2 = threading.Thread(target=_worker, args=(S3, S4))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)
        self.assertEqual(errors, [])
        self.assertEqual(agy_session_alias.resolve(S1, alias_file=self.alias_file), (S2, "hajimi-chat"))
        self.assertEqual(agy_session_alias.resolve(S3, alias_file=self.alias_file), (S4, "hajimi-chat"))

    def test_interoperates_with_agy_home_referenced_session_ids(self) -> None:
        sessions_dir = os.path.join(self.tmp, "sessions")
        os.makedirs(sessions_dir, exist_ok=True)
        with open(os.path.join(sessions_dir, "qq.json"), "w", encoding="utf-8") as f:
            json.dump(
                {
                    "sessions": {
                        "qq:g:1": {
                            "agent_session_id": S1,
                            "past_agent_session_ids": [S4],
                        }
                    }
                },
                f,
            )
        self.assertTrue(agy_session_alias.record_rollover(S1, S2, "hajimi-chat", alias_file=self.alias_file))
        self.assertTrue(agy_session_alias.record_rollover(S1, S3, "hajimi-chat", alias_file=self.alias_file))
        self.assertTrue(agy_session_alias.record_rollover(S4, S5, "default", alias_file=self.alias_file))

        refs = agy_home.referenced_session_ids(sessions_dir, alias_file=self.alias_file)
        self.assertEqual(refs, {S3: "current", S5: "past"})

    def test_packaging_and_stdlib_only_imports(self) -> None:
        self.assertIn("agy_session_alias.py", build_packages.CORE_PY_FILES)
        with open(os.path.join(PROJECT_DIR, "agy_session_alias.py"), encoding="utf-8") as f:
            tree = ast.parse(f.read())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.split(".")[0])
        allowed = {"__future__", "json", "math", "os", "re", "sys", "tempfile", "threading", "time", "typing"}
        self.assertEqual(names - allowed, {"file_lock"})


if __name__ == "__main__":
    unittest.main()
