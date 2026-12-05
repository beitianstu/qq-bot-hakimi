"""Tests for agy_oneshot.py (docs/AGY_SPLIT_RUNBOOK.md, step 2.1).

Stdlib only: python3 -m unittest tests/test_agy_oneshot.py -v
Uses a fake ACP agent script; never invokes the real `agy` binary or touches
live `~/.gemini`, `bot.env`, or `data/`.
"""

from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import signal
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

import agy_oneshot  # noqa: E402
import bot_env  # noqa: E402
import build_packages  # noqa: E402


FAKE_ONESHOT_AGENT = r'''#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import time

mode = os.environ.get("FAKE_MODE", "ok")
log_path = os.environ.get("FAKE_LOG", "")
child_pid_file = os.environ.get("FAKE_CHILD_PID_FILE", "")


def log(obj):
    if not log_path:
        return
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")


log({
    "event": "start",
    "argv": sys.argv[1:],
    "cwd": os.getcwd(),
    "env_keys": sorted(os.environ.keys()),
    "has_bot_agy_home": "BOT_AGY_HOME" in os.environ,
    "has_napcat_token": "NAPCAT_TOKEN" in os.environ,
})


def send(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


sid = "11111111-2222-3333-4444-555555555555"

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    log({"event": "recv", "msg": msg})
    mid = msg.get("id")
    method = msg.get("method")

    if method == "session/cancel":
        log({"event": "cancelled", "params": msg.get("params")})
        continue

    if mid is None:
        continue

    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1}})
    elif method == "session/new":
        send({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": sid}})
    elif method == "session/set_config_option":
        if mode == "config_error":
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "unsupported"}})
        else:
            send({"jsonrpc": "2.0", "id": mid, "result": {}})
    elif method == "session/prompt":
        if mode == "ok" or mode == "config_error":
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": sid,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": '{"ok": '},
                    },
                },
            })
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": sid,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": "true}"},
                    },
                },
            })
            send({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "stopReason": "end_turn",
                    "usage": {
                        "inputTokens": 420,
                        "cachedReadTokens": 120,
                        "outputTokens": 35,
                        "thoughtTokens": 10,
                        "totalTokens": 575,
                    },
                },
            })
        elif mode == "permission_reject":
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": sid,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": "partial text should be dropped"},
                    },
                },
            })
            send({
                "jsonrpc": "2.0",
                "id": 9001,
                "method": "session/request_permission",
                "params": {
                    "sessionId": sid,
                    "options": [
                        {"optionId": "allow_once", "kind": "allow_once"},
                        {"optionId": "reject_once", "kind": "reject_once"},
                    ],
                },
            })
            # Read rejection & cancel until stdin closes
            while True:
                resp_line = sys.stdin.readline()
                if not resp_line:
                    break
                log({"event": "after_perm", "msg": json.loads(resp_line)})
            break
        elif mode == "permission_cancel_fallback":
            send({
                "jsonrpc": "2.0",
                "id": 9002,
                "method": "session/request_permission",
                "params": {
                    "sessionId": sid,
                    "options": [{"optionId": "allow_once", "kind": "allow_once"}],
                },
            })
            while True:
                resp_line = sys.stdin.readline()
                if not resp_line:
                    break
                log({"event": "after_perm", "msg": json.loads(resp_line)})
            break
        elif mode == "tool_call":
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": sid,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": "partial before tool"},
                    },
                },
            })
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": sid,
                    "update": {"sessionUpdate": "tool_call", "name": "run_command"},
                },
            })
            while True:
                resp_line = sys.stdin.readline()
                if not resp_line:
                    break
                log({"event": "after_tool", "msg": json.loads(resp_line)})
            break
        elif mode == "tool_call_update":
            send({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": sid,
                    "update": {"sessionUpdate": "tool_call_update", "status": "running"},
                },
            })
            while True:
                resp_line = sys.stdin.readline()
                if not resp_line:
                    break
                log({"event": "after_tool", "msg": json.loads(resp_line)})
            break
        elif mode == "hang_with_grandchild":
            gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            if child_pid_file:
                with open(child_pid_file, "w", encoding="utf-8") as f:
                    f.write(json.dumps({"child": os.getpid(), "grandchild": gc.pid}))
            time.sleep(60)
        elif mode == "early_exit":
            sys.stderr.write("fatal crash at /Users/secretuser/private/path.db\n")
            sys.stderr.flush()
            sys.exit(2)
        elif mode == "rpc_error_with_path":
            send({
                "jsonrpc": "2.0",
                "id": mid,
                "error": {"code": -32001, "message": "failed reading /Users/secretuser/work/secret.txt"},
            })
    else:
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
'''


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


@unittest.skipIf(os.name == "nt", "fake ACP agent script uses POSIX shebang")
class AgyOneshotTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="agy_oneshot_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = os.path.realpath(self._tmp.name)
        self.user_home = os.path.join(self.tmp, "user")
        self.default_gemini = os.path.join(self.user_home, ".gemini")
        self.bot_home = os.path.join(self.tmp, "bot-agy-home")
        self.work_cwd = os.path.join(self.tmp, "work_cwd")
        os.makedirs(os.path.join(self.default_gemini, "antigravity-cli"), exist_ok=True)
        os.makedirs(self.work_cwd, exist_ok=True)
        with open(
            os.path.join(self.default_gemini, "antigravity-cli", "settings.json"),
            "w",
            encoding="utf-8",
        ) as f:
            f.write('{"model": "gemini-4-neon"}')

        self.fake_bin = os.path.join(self.tmp, "fake-agy")
        with open(self.fake_bin, "w", encoding="utf-8") as f:
            f.write(FAKE_ONESHOT_AGENT)
        os.chmod(self.fake_bin, 0o755)
        self.log_path = os.path.join(self.tmp, "agent.jsonl")

        env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": self.user_home,
                "USERPROFILE": self.user_home,
                "NAPCAT_TOKEN": "super-secret-token",
            },
            clear=False,
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)
        os.environ.pop("BOT_AGY_HOME", None)

        warned_patch = mock.patch.object(bot_env, "_BOT_AGY_HOME_WARNED", set())
        warned_patch.start()
        self.addCleanup(warned_patch.stop)

    def _read_log(self):
        if not os.path.exists(self.log_path):
            return []
        with open(self.log_path, encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    def _sandbox_env_with_test_vars(self, mode="ok", extra=None):
        base = bot_env.build_sandbox_subprocess_env()
        base["FAKE_MODE"] = mode
        base["FAKE_LOG"] = self.log_path
        if extra:
            base.update(extra)
        return base

    def test_normal_response_usage_and_config_forwarding(self):
        os.environ["BOT_AGY_HOME"] = self.bot_home
        started = []
        exited = []
        text, usage, err = agy_oneshot.run_oneshot(
            [{"type": "text", "text": "hello memory"}],
            cwd=self.work_cwd,
            agy_bin=self.fake_bin,
            agent="hajimi-memory",
            model="gemini-4-neon",
            thought_level="low",
            timeout=15.0,
            env=self._sandbox_env_with_test_vars("ok"),
            extra_args=("--extra-flag", "1"),
            on_proc_start=started.append,
            on_proc_exit=exited.append,
        )
        self.assertEqual(err, "")
        self.assertEqual(text, '{"ok": true}')
        self.assertEqual(
            usage,
            {
                "input_tokens": 420,
                "cached_read_tokens": 120,
                "cached_write_tokens": 0,
                "output_tokens": 35,
                "thought_tokens": 10,
                "total_tokens": 575,
            },
        )
        self.assertEqual(len(started), 1)
        self.assertEqual(exited, started)

        # ensure_home seeded settings.json before launching agy
        seeded = os.path.join(self.bot_home, "antigravity-cli", "settings.json")
        self.assertTrue(os.path.isfile(seeded))
        with open(seeded, encoding="utf-8") as f:
            self.assertEqual(f.read(), '{"model": "gemini-4-neon"}')

        events = self._read_log()
        start_ev = events[0]
        self.assertEqual(
            start_ev["argv"],
            ["acp", "--gemini-dir", self.bot_home, "--agent", "hajimi-memory", "--extra-flag", "1"],
        )
        self.assertFalse(start_ev["has_bot_agy_home"])
        self.assertFalse(start_ev["has_napcat_token"])

        methods = [e["msg"]["method"] for e in events if e.get("event") == "recv"]
        self.assertEqual(
            methods,
            [
                "initialize",
                "session/new",
                "session/set_config_option",
                "session/set_config_option",
                "session/prompt",
            ],
        )
        cfg_calls = [
            e["msg"]["params"]
            for e in events
            if e.get("event") == "recv" and e["msg"].get("method") == "session/set_config_option"
        ]
        self.assertEqual(
            [(c["configId"], c["value"]) for c in cfg_calls],
            [("model", "gemini-4-neon"), ("thought_level", "low")],
        )

    def test_default_env_never_leaks_bot_agy_home_or_secrets(self):
        os.environ["BOT_AGY_HOME"] = self.bot_home
        # Create a tiny wrapper script that records env keys to a fixed file without needing env vars
        record_file = os.path.join(self.tmp, "default_env_check.json")
        spy_bin = os.path.join(self.tmp, "spy-agy")
        with open(spy_bin, "w", encoding="utf-8") as f:
            f.write(
                f"#!/usr/bin/env python3\n"
                f"import json, os, sys\n"
                f"with open({record_file!r}, 'w', encoding='utf-8') as out:\n"
                f"    json.dump({{'keys': sorted(os.environ.keys()), 'argv': sys.argv[1:]}}, out)\n"
                f"for line in sys.stdin:\n"
                f"    msg = json.loads(line)\n"
                f"    mid, m = msg.get('id'), msg.get('method')\n"
                f"    if mid is None: continue\n"
                f"    if m == 'session/new': res = {{'sessionId': 's1'}}\n"
                f"    elif m == 'session/prompt':\n"
                f"        print(json.dumps({{'jsonrpc':'2.0','method':'session/update','params':{{'sessionId':'s1','update':{{'sessionUpdate':'agent_message_chunk','content':{{'type':'text','text':'hi'}}}}}}}}), flush=True)\n"
                f"        res = {{'stopReason':'end_turn'}}\n"
                f"    else: res = {{}}\n"
                f"    print(json.dumps({{'jsonrpc':'2.0','id':mid,'result':res}}), flush=True)\n"
            )
        os.chmod(spy_bin, 0o755)
        text, usage, err = agy_oneshot.run_oneshot(
            "plain text prompt", cwd=self.work_cwd, agy_bin=spy_bin, timeout=15.0
        )
        self.assertEqual(err, "")
        self.assertEqual(text, "hi")
        self.assertIsNone(usage)
        with open(record_file, encoding="utf-8") as f:
            rec = json.load(f)
        self.assertNotIn("BOT_AGY_HOME", rec["keys"])
        self.assertNotIn("NAPCAT_TOKEN", rec["keys"])
        self.assertEqual(rec["argv"], ["acp", "--gemini-dir", self.bot_home])

    def test_non_fatal_set_config_option_error_continues_to_prompt(self):
        text, _, err = agy_oneshot.run_oneshot(
            "hi",
            cwd=self.work_cwd,
            agy_bin=self.fake_bin,
            model="bad-model",
            thought_level="low",
            env=self._sandbox_env_with_test_vars("config_error"),
        )
        self.assertEqual(err, "")
        self.assertEqual(text, '{"ok": true}')

    def test_permission_request_is_rejected_and_aborted_without_partial_text(self):
        for mode, expected_outcome in (
            ("permission_reject", {"outcome": "selected", "optionId": "reject_once"}),
            ("permission_cancel_fallback", {"outcome": "cancelled"}),
        ):
            with self.subTest(mode=mode):
                if os.path.exists(self.log_path):
                    os.unlink(self.log_path)
                text, usage, err = agy_oneshot.run_oneshot(
                    "do something",
                    cwd=self.work_cwd,
                    agy_bin=self.fake_bin,
                    timeout=10.0,
                    env=self._sandbox_env_with_test_vars(mode),
                )
                self.assertEqual(text, "")
                self.assertIsNone(usage)
                self.assertIn("permission", err)
                events = self._read_log()
                after = [e["msg"] for e in events if e.get("event") == "after_perm"]
                self.assertTrue(after)
                self.assertEqual(after[0]["result"]["outcome"], expected_outcome)
                self.assertTrue(any(m.get("method") == "session/cancel" for m in after))

    def test_tool_call_and_update_abort_immediately_with_cancel(self):
        for mode in ("tool_call", "tool_call_update"):
            with self.subTest(mode=mode):
                if os.path.exists(self.log_path):
                    os.unlink(self.log_path)
                text, usage, err = agy_oneshot.run_oneshot(
                    "run shell",
                    cwd=self.work_cwd,
                    agy_bin=self.fake_bin,
                    timeout=10.0,
                    env=self._sandbox_env_with_test_vars(mode),
                )
                self.assertEqual(text, "")
                self.assertIsNone(usage)
                self.assertIn("tool_call", err)
                events = self._read_log()
                after = [e["msg"] for e in events if e.get("event") == "after_tool"]
                self.assertTrue(any(m.get("method") == "session/cancel" for m in after))

    def test_timeout_kills_entire_process_group_including_grandchild(self):
        pid_file = os.path.join(self.tmp, "pids.json")
        started = []
        exited = []
        t0 = time.monotonic()
        text, usage, err = agy_oneshot.run_oneshot(
            "hang",
            cwd=self.work_cwd,
            agy_bin=self.fake_bin,
            timeout=1.5,
            env=self._sandbox_env_with_test_vars(
                "hang_with_grandchild", {"FAKE_CHILD_PID_FILE": pid_file}
            ),
            on_proc_start=started.append,
            on_proc_exit=exited.append,
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(text, "")
        self.assertIsNone(usage)
        self.assertEqual(err, "timeout")
        self.assertLess(elapsed, 6.0)
        self.assertEqual(len(started), 1)
        self.assertEqual(exited, started)

        self.assertTrue(os.path.isfile(pid_file))
        with open(pid_file, encoding="utf-8") as f:
            pids = json.load(f)
        # Wait briefly for kernel reaping
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and (_pid_alive(pids["child"]) or _pid_alive(pids["grandchild"])):
            time.sleep(0.05)
        self.assertFalse(_pid_alive(pids["child"]), "child process still alive")
        self.assertFalse(_pid_alive(pids["grandchild"]), "grandchild process leaked")

    def test_spawn_failure_never_raises_and_does_not_call_exit_without_start(self):
        started = []
        exited = []
        text, usage, err = agy_oneshot.run_oneshot(
            "hi",
            cwd=self.work_cwd,
            agy_bin=os.path.join(self.tmp, "no-such-agy-binary"),
            on_proc_start=started.append,
            on_proc_exit=exited.append,
        )
        self.assertEqual(text, "")
        self.assertIsNone(usage)
        self.assertTrue(err.startswith("spawn_failed"))
        self.assertNotIn(self.tmp, err)
        self.assertEqual(started, [])
        self.assertEqual(exited, [])

    def test_error_messages_strip_local_paths(self):
        for mode in ("early_exit", "rpc_error_with_path"):
            with self.subTest(mode=mode):
                text, usage, err = agy_oneshot.run_oneshot(
                    "hi",
                    cwd=self.work_cwd,
                    agy_bin=self.fake_bin,
                    timeout=10.0,
                    env=self._sandbox_env_with_test_vars(mode),
                )
                self.assertEqual(text, "")
                self.assertIsNone(usage)
                self.assertTrue(err)
                self.assertNotIn("/Users/secretuser", err)
                self.assertNotIn(self.tmp, err)

    def test_invalid_inputs_and_ensure_home_failure_never_raise(self):
        self.assertEqual(agy_oneshot.run_oneshot("", cwd=self.work_cwd)[2], "empty_prompt")
        self.assertEqual(agy_oneshot.run_oneshot([], cwd=self.work_cwd)[2], "empty_prompt")
        self.assertEqual(agy_oneshot.run_oneshot("hi", cwd="")[2], "invalid_cwd")
        self.assertEqual(agy_oneshot.run_oneshot("hi", cwd=self.work_cwd, agent="--bad")[2], "invalid_agent")

        # File blocking BOT_AGY_HOME causes ensure_home to fail gracefully with path-free stderr
        blocker = os.path.join(self.tmp, "blocked-home")
        with open(blocker, "w", encoding="utf-8") as f:
            f.write("not a dir")
        os.environ["BOT_AGY_HOME"] = blocker
        err_io = io.StringIO()
        with contextlib.redirect_stderr(err_io):
            text, _, err = agy_oneshot.run_oneshot(
                "hi",
                cwd=self.work_cwd,
                agy_bin=self.fake_bin,
                env=self._sandbox_env_with_test_vars("ok"),
            )
        self.assertEqual(err, "")
        self.assertEqual(text, '{"ok": true}')
        self.assertIn("agy home setup failed", err_io.getvalue())
        self.assertNotIn(self.tmp, err_io.getvalue())

    def test_review_hardening_explicit_env_scrub_str_extra_args_and_inf_usage(self):
        # 1. Explicit env still scrubs BOT_AGY_HOME
        os.environ["BOT_AGY_HOME"] = self.bot_home
        custom_env = self._sandbox_env_with_test_vars("ok", {"BOT_AGY_HOME": "/should/be/stripped"})
        text, _, err = agy_oneshot.run_oneshot(
            "hi", cwd=self.work_cwd, agy_bin=self.fake_bin, env=custom_env
        )
        self.assertEqual(err, "")
        self.assertEqual(text, '{"ok": true}')
        events = self._read_log()
        self.assertFalse(events[0]["has_bot_agy_home"])

        # 2. Bare string extra_args is rejected instead of iterating characters
        _, _, err_str = agy_oneshot.run_oneshot("hi", cwd=self.work_cwd, extra_args="--bad")
        self.assertEqual(err_str, "invalid_extra_args")

        # 3. Non-finite usage values do not raise OverflowError
        self.assertEqual(
            agy_oneshot._normalize_usage({"inputTokens": float("inf"), "outputTokens": 12}),
            {
                "input_tokens": 0,
                "cached_read_tokens": 0,
                "cached_write_tokens": 0,
                "output_tokens": 12,
                "thought_tokens": 0,
                "total_tokens": 12,
            },
        )

        # 4. Path straddling truncation boundary is redacted BEFORE slicing
        long_err = ("x" * 195) + "/Users/secretuser/deep/private.db"
        sanitized = agy_oneshot._sanitize_error_text(long_err, 80, tail=True)
        self.assertNotIn("secretuser", sanitized)
        self.assertNotIn("private.db", sanitized)


class AgyOneshotPackagingAndImportsTests(unittest.TestCase):
    def test_is_packaged_in_core_py_files(self):
        self.assertIn("agy_oneshot.py", build_packages.CORE_PY_FILES)

    def test_only_stdlib_and_project_imports(self):
        with open(os.path.join(PROJECT_DIR, "agy_oneshot.py"), encoding="utf-8") as f:
            tree = ast.parse(f.read())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.split(".")[0])
        allowed_stdlib = {
            "__future__", "atexit", "json", "math", "os", "queue", "re", "signal",
            "subprocess", "sys", "threading", "time", "typing",
        }
        self.assertEqual(names - allowed_stdlib, {"agy_home", "bot_core", "bot_env"})


if __name__ == "__main__":
    unittest.main()
