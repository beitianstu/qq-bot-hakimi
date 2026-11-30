#!/usr/bin/env python3
"""Isolated unit tests for bot_runner.py (Phase 4 regression suite).

Covers:
- PID JSON metadata read/write + backward-compatible legacy plain-integer .pid parsing
- PID-reuse protection in _verify_pid_identity / _is_managed_pid_alive / terminate_pid
- Runtime log rotation (_rotate_log_if_needed, _RotatingLogWriter, _start_log_pump)
- .venv symlink interpreter probing (_is_same_python_env, _check_pillow, _probe_python_version)
- _find_orphan_webui_pids port word-boundary regex (8765 vs 87650 / 18765)
- _build_project_env dangerous env key and CR/LF/NUL value filtering
- _build_docker_env secret stripping and ASCII BOT_QQ_ID validation
- lifecycle.lock concurrency contention & re-acquisition + exponential backoff helper
- validate_config consistency checks & sync_sandbox compilation
- _build_webui_open_url / _webui_settings token & IPv6 [::1] handling

Runs strictly inside tempfile.TemporaryDirectory via IsolatedProjectMixin.
Never touches live data/, bot.env, config.toml, napcat/, or real system PIDs.
"""
from __future__ import annotations

import io
import json
import os
import signal
import subprocess
import sys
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
import file_lock  # noqa: E402
from tests._isolation import IsolatedProjectMixin  # noqa: E402


class _BotRunnerTestBase(IsolatedProjectMixin, unittest.TestCase):
    """Base TestCase providing full isolated project directory per test."""

    def setUp(self) -> None:
        self.paths = self.start_project_isolation()
        self.proj_dir = self.paths["tmp_dir"]
        self._env_file_patch = mock.patch.object(
            bot_env, "ENV_FILE", self.paths["bot_env_file"]
        )
        self._env_file_patch.start()

    def tearDown(self) -> None:
        self._env_file_patch.stop()
        self.stop_project_isolation()


class TestPidMetadataAndReuseProtection(_BotRunnerTestBase):
    """PID metadata JSON/legacy parsing and PID-reuse kill protection."""

    def test_pid_json_metadata_roundtrip_and_remove_pid(self) -> None:
        pid_file = os.path.join(self.paths["run_dir"], "ws-guard-worker.pid")
        bot_runner._write_pid(
            pid_file,
            54321,
            role="ws-guard-worker",
            project_dir=self.proj_dir,
            create_time="lstart:Mon Jan 01 12:00:00 2026",
        )

        with open(pid_file, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        self.assertEqual(raw["pid"], 54321)
        self.assertEqual(raw["role"], "ws-guard-worker")
        self.assertEqual(raw["create_time"], "lstart:Mon Jan 01 12:00:00 2026")
        self.assertEqual(raw["project_dir"], os.path.abspath(self.proj_dir))

        meta = bot_runner._read_pid_meta(pid_file)
        self.assertIsNotNone(meta)
        self.assertEqual(meta["pid"], 54321)
        self.assertEqual(meta["role"], "ws-guard-worker")
        self.assertEqual(meta["create_time"], "lstart:Mon Jan 01 12:00:00 2026")
        self.assertEqual(meta["project_dir"], os.path.abspath(self.proj_dir))
        self.assertFalse(meta["legacy"])
        self.assertEqual(bot_runner._read_pid(pid_file), 54321)

        # _remove_pid with mismatched expected_pid must preserve the file
        bot_runner._remove_pid(pid_file, expected_pid=99999)
        self.assertTrue(os.path.isfile(pid_file))

        # _remove_pid with matching expected_pid deletes the file
        bot_runner._remove_pid(pid_file, expected_pid=54321)
        self.assertFalse(os.path.exists(pid_file))

    def test_legacy_plain_integer_pid_parsing_and_invalid_inputs(self) -> None:
        legacy_file = os.path.join(self.paths["run_dir"], "legacy.pid")
        with open(legacy_file, "w", encoding="utf-8") as fh:
            fh.write("42424\n")

        meta = bot_runner._read_pid_meta(legacy_file)
        self.assertEqual(
            meta,
            {
                "pid": 42424,
                "create_time": None,
                "role": "",
                "project_dir": "",
                "legacy": True,
            },
        )
        self.assertEqual(bot_runner._read_pid(legacy_file), 42424)

        # UTF-8 BOM legacy pid file is also accepted
        bom_file = os.path.join(self.paths["run_dir"], "legacy_bom.pid")
        with open(bom_file, "wb") as fh:
            fh.write(b"\xef\xbb\xbf67890\n")
        meta_bom = bot_runner._read_pid_meta(bom_file)
        self.assertIsNotNone(meta_bom)
        self.assertEqual(meta_bom["pid"], 67890)
        self.assertTrue(meta_bom["legacy"])

        # Malformed / dangerous / non-ASCII-digit files must return None
        bad_payloads = [
            "",
            "   \n",
            "0",
            "-42",
            "not-a-pid",
            "12345²",
            "{invalid json",
            "[12345]",
            '{"pid": true}',
            '{"pid": 0}',
            '{"pid": -10}',
            '{"pid": "abc"}',
        ]
        for idx, payload in enumerate(bad_payloads):
            bad_path = os.path.join(self.paths["run_dir"], f"bad_{idx}.pid")
            with open(bad_path, "w", encoding="utf-8") as fh:
                fh.write(payload)
            with self.subTest(payload=payload):
                self.assertIsNone(bot_runner._read_pid_meta(bad_path))
                self.assertIsNone(bot_runner._read_pid(bad_path))

        self.assertIsNone(
            bot_runner._read_pid_meta(os.path.join(self.paths["run_dir"], "missing.pid"))
        )

    def test_terminate_pid_refuses_signal_on_create_time_mismatch(self) -> None:
        fake_pid = 987654
        expected_meta = {
            "pid": fake_pid,
            "create_time": "lstart:Mon Jan 01 10:00:00 2026",
            "role": "ws-guard-worker",
            "project_dir": self.proj_dir,
            "legacy": False,
        }
        stop_file = os.path.join(self.paths["run_dir"], "ws-guard-supervisor.stop")
        guard_cmd = f"/usr/bin/python3 {os.path.join(self.proj_dir, 'onebot-ws-guard.py')}"

        with mock.patch.object(bot_runner, "_is_alive_reaping", return_value=True), \
             mock.patch.object(
                 bot_runner,
                 "_get_process_create_time",
                 return_value="lstart:Tue Jan 02 15:30:00 2026",
             ), \
             mock.patch.object(bot_runner, "_get_process_cmdline", return_value=guard_cmd), \
             mock.patch("os.kill") as mock_kill, \
             mock.patch("os.killpg", create=True) as mock_killpg:
            ok = bot_runner.terminate_pid(
                fake_pid,
                timeout=1.0,
                tree=True,
                expected_meta=expected_meta,
                expected_role="ws-guard-worker",
                expected_project_dir=self.proj_dir,
                stop_file=stop_file,
            )

        self.assertTrue(ok)
        mock_kill.assert_not_called()
        mock_killpg.assert_not_called()
        self.assertFalse(os.path.exists(stop_file))

    def test_terminate_pid_refuses_signal_on_cmdline_or_project_dir_mismatch(self) -> None:
        fake_pid = 876543
        other_proj = os.path.join(os.path.dirname(self.proj_dir), "unrelated_other_project_xyz")
        cases = [
            # Unrelated process reused the PID
            ("ws-guard-worker", "/usr/bin/sleep 3600"),
            # Same script name, but belonging to another project directory
            ("ws-guard-worker", f"/usr/bin/python3 {os.path.join(other_proj, 'onebot-ws-guard.py')}"),
            # cc-connect for a different project's config.toml
            ("cc-connect", f"/opt/cc-connect --config {os.path.join(other_proj, 'config.toml')}"),
            # ws-guard supervisor for another --project-dir
            (
                "ws-guard-supervisor",
                f"/usr/bin/python3 bot_runner.py --project-dir {other_proj} --supervise-ws-guard",
            ),
            # webui role expecting webui.server, but PID is unrelated python
            ("webui", "/usr/bin/python3 -m http.server 8765"),
            # cmdline unavailable and create_time unverified -> fail-closed
            ("ws-guard-worker", None),
        ]

        for role, live_cmdline in cases:
            with self.subTest(role=role, live_cmdline=live_cmdline):
                with mock.patch.object(bot_runner, "_is_alive_reaping", return_value=True), \
                     mock.patch.object(bot_runner, "_get_process_create_time", return_value=None), \
                     mock.patch.object(bot_runner, "_get_process_cmdline", return_value=live_cmdline), \
                     mock.patch("os.kill") as mock_kill, \
                     mock.patch("os.killpg", create=True) as mock_killpg:
                    ok = bot_runner.terminate_pid(
                        fake_pid,
                        timeout=1.0,
                        tree=True,
                        expected_role=role,
                        expected_project_dir=self.proj_dir,
                    )
                self.assertTrue(ok)
                mock_kill.assert_not_called()
                mock_killpg.assert_not_called()

    def test_terminate_pid_signals_only_when_identity_matches_and_never_self(self) -> None:
        # Never signal own PID or invalid PIDs
        with mock.patch("os.kill") as mock_kill:
            self.assertTrue(bot_runner.terminate_pid(os.getpid(), timeout=0.5))
            self.assertTrue(bot_runner.terminate_pid(0, timeout=0.5))
            self.assertTrue(bot_runner.terminate_pid(-1, timeout=0.5))
            mock_kill.assert_not_called()

        if os.name == "nt":
            self.skipTest("POSIX signal path assertion")

        fake_pid = 765432
        expected_ct = "lstart:Wed Jan 03 08:00:00 2026"
        expected_meta = {
            "pid": fake_pid,
            "create_time": expected_ct,
            "role": "ws-guard-worker",
            "project_dir": self.proj_dir,
            "legacy": False,
        }
        matching_cmd = f"/usr/bin/python3 {os.path.join(self.proj_dir, 'onebot-ws-guard.py')}"
        stop_file = os.path.join(self.paths["run_dir"], "ws-guard-supervisor.stop")

        # Alive during initial check, exits right after SIGTERM
        alive_seq = [True, False]
        with mock.patch.object(bot_runner, "_is_alive_reaping", side_effect=alive_seq), \
             mock.patch.object(bot_runner, "_get_process_create_time", return_value=expected_ct), \
             mock.patch.object(bot_runner, "_get_process_cmdline", return_value=matching_cmd), \
             mock.patch.object(bot_runner, "_posix_child_pids", return_value=[]), \
             mock.patch("os.getpgid", return_value=111111), \
             mock.patch("os.kill") as mock_kill:
            ok = bot_runner.terminate_pid(
                fake_pid,
                timeout=1.0,
                tree=False,
                expected_meta=expected_meta,
                expected_role="ws-guard-worker",
                expected_project_dir=self.proj_dir,
                stop_file=stop_file,
            )

        self.assertTrue(ok)
        mock_kill.assert_called_once_with(fake_pid, signal.SIGTERM)
        self.assertTrue(os.path.isfile(stop_file))

    def test_is_managed_pid_alive_checks_identity(self) -> None:
        pid_file = os.path.join(self.paths["run_dir"], "cc-connect.pid")
        bot_runner._write_pid(
            pid_file,
            654321,
            role="cc-connect",
            project_dir=self.proj_dir,
            create_time="proc:1234567",
        )

        # Mismatched process -> treated as not alive
        with mock.patch.object(file_lock, "is_pid_alive", return_value=True), \
             mock.patch.object(bot_runner, "_get_process_create_time", return_value="proc:9999999"), \
             mock.patch.object(bot_runner, "_get_process_cmdline", return_value="/bin/zsh"):
            pid, meta = bot_runner._is_managed_pid_alive(
                pid_file, role="cc-connect", project_dir=self.proj_dir
            )
        self.assertIsNone(pid)
        self.assertIsNone(meta)

        # Matching process -> returns (pid, meta)
        good_cmd = f"/opt/cc-connect --config {os.path.join(self.proj_dir, 'config.toml')}"
        with mock.patch.object(file_lock, "is_pid_alive", return_value=True), \
             mock.patch.object(bot_runner, "_get_process_create_time", return_value="proc:1234567"), \
             mock.patch.object(bot_runner, "_get_process_cmdline", return_value=good_cmd):
            pid, meta = bot_runner._is_managed_pid_alive(
                pid_file, role="cc-connect", project_dir=self.proj_dir
            )
        self.assertEqual(pid, 654321)
        self.assertIsNotNone(meta)
        self.assertEqual(meta["role"], "cc-connect")

        # Verified create_time allows fallback when cmdline inspection returns None
        with mock.patch.object(file_lock, "is_pid_alive", return_value=True), \
             mock.patch.object(bot_runner, "_get_process_create_time", return_value="proc:1234567"), \
             mock.patch.object(bot_runner, "_get_process_cmdline", return_value=None):
            pid2, _ = bot_runner._is_managed_pid_alive(
                pid_file, role="cc-connect", project_dir=self.proj_dir
            )
        self.assertEqual(pid2, 654321)


class TestRuntimeLogRotation(_BotRunnerTestBase):
    """Runtime log rotation with _RotatingLogWriter and _start_log_pump."""

    def test_rotating_log_writer_produces_numbered_backups_and_caps_count(self) -> None:
        log_path = os.path.join(self.paths["data_dir"], "runtime.log")
        tee = io.StringIO()
        writer = bot_runner._RotatingLogWriter(
            log_path, max_bytes=64, backups=3, tee_stream=tee
        )
        try:
            # Write enough lines (each ~22 bytes) to trigger > 6 rotations
            for i in range(25):
                writer.write_line(f"entry-{i:03d}-payload-abcdef")
        finally:
            writer.close()

        # Writing after close must be a safe no-op
        writer.write_line("after-close-ignored")

        self.assertTrue(os.path.isfile(log_path))
        self.assertTrue(os.path.isfile(f"{log_path}.1"))
        self.assertTrue(os.path.isfile(f"{log_path}.2"))
        self.assertTrue(os.path.isfile(f"{log_path}.3"))
        self.assertFalse(os.path.exists(f"{log_path}.4"))
        self.assertFalse(os.path.exists(f"{log_path}.5"))

        # Each rotated backup stays within threshold (<= max_bytes)
        for idx in (1, 2, 3):
            sz = os.path.getsize(f"{log_path}.{idx}")
            self.assertGreater(sz, 0)
            self.assertLessEqual(sz, 64)

        # Latest written entry appears in active log or .1, and tee got all 25 entries
        combined_recent = ""
        for p in (log_path, f"{log_path}.1"):
            with open(p, "r", encoding="utf-8") as fh:
                combined_recent += fh.read()
        self.assertIn("entry-024-payload-abcdef", combined_recent)
        self.assertNotIn("after-close-ignored", combined_recent)
        self.assertIn("entry-000-payload-abcdef", tee.getvalue())
        self.assertIn("entry-024-payload-abcdef", tee.getvalue())

    def test_start_log_pump_streams_pipe_and_rotates_backups(self) -> None:
        log_path = os.path.join(self.paths["data_dir"], "pumped.log")
        payload = "".join(f"pump-line-{i:03d}-0123456789\n" for i in range(30)).encode("utf-8")
        pipe = io.BytesIO(payload)
        writer = bot_runner._RotatingLogWriter(log_path, max_bytes=80, backups=3)
        try:
            t = bot_runner._start_log_pump(pipe, writer)
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive())
        finally:
            writer.close()

        self.assertTrue(os.path.isfile(f"{log_path}.1"))
        self.assertTrue(os.path.isfile(f"{log_path}.2"))
        self.assertTrue(os.path.isfile(f"{log_path}.3"))
        self.assertFalse(os.path.exists(f"{log_path}.4"))

        # Tail helper reads recent lines accurately
        tail = bot_runner._read_tail_lines(f"{log_path}.1", count=2)
        self.assertTrue(1 <= len(tail) <= 2)


class TestVenvSymlinkProbe(_BotRunnerTestBase):
    """Distinguishing symlinked .venv/bin/python3 from system Python via abspath/sys.prefix."""

    def test_symlinked_venv_python_not_equated_via_realpath(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX symlink .venv test")

        venv_dir = os.path.join(self.proj_dir, ".venv")
        venv_bin = os.path.join(venv_dir, "bin")
        os.makedirs(venv_bin, exist_ok=True)
        with open(os.path.join(venv_dir, "pyvenv.cfg"), "w", encoding="utf-8") as fh:
            fh.write("home = /usr/bin\ninclude-system-site-packages = false\n")

        venv_py = os.path.join(venv_bin, "python3")
        real_sys_py = os.path.realpath(sys.executable)
        os.symlink(real_sys_py, venv_py)

        # Confirm both resolve to the EXACT same real binary via realpath
        self.assertEqual(os.path.realpath(venv_py), real_sys_py)

        # _is_same_python_env MUST return False (abspath & sys.prefix differ)
        self.assertFalse(bot_runner._is_same_python_env(venv_py))

        # _check_pillow MUST invoke subprocess probe on venv_py instead of in-process import
        with mock.patch.object(
            bot_runner, "_probe_version", return_value=(True, "11.0.0")
        ) as mock_probe:
            ok, ver = bot_runner._check_pillow(venv_py, {"PATH": "/usr/bin"})
        self.assertTrue(ok)
        self.assertEqual(ver, "11.0.0")
        mock_probe.assert_called_once()
        self.assertEqual(mock_probe.call_args[0][0][0], venv_py)

        # _probe_python_version MUST probe venv_py via subprocess and parse returned version
        with mock.patch.object(
            bot_runner, "_probe_version", return_value=(True, "3.11.9")
        ) as mock_probe_ver:
            tup, ver_str = bot_runner._probe_python_version(venv_py, {"PATH": "/usr/bin"})
        self.assertEqual(tup, (3, 11, 9))
        self.assertEqual(ver_str, "3.11.9")
        mock_probe_ver.assert_called_once()
        self.assertEqual(mock_probe_ver.call_args[0][0][0], venv_py)

    def test_is_same_python_env_checks_sys_prefix_when_abspath_matches(self) -> None:
        venv_dir = os.path.join(self.proj_dir, "fake_venv")
        venv_bin = os.path.join(venv_dir, "bin")
        os.makedirs(venv_bin, exist_ok=True)
        venv_py = os.path.join(venv_bin, "python3")
        with open(venv_py, "w", encoding="utf-8") as fh:
            fh.write("")
        with open(os.path.join(venv_dir, "pyvenv.cfg"), "w", encoding="utf-8") as fh:
            fh.write("home = /usr/bin\n")

        # Same executable path + matching sys.prefix -> True
        with mock.patch.object(sys, "executable", venv_py), \
             mock.patch.object(sys, "prefix", venv_dir):
            self.assertTrue(bot_runner._is_same_python_env(venv_py))
            with mock.patch.object(bot_runner, "_probe_version") as mock_probe:
                tup, ver_str = bot_runner._probe_python_version(venv_py, {})
            mock_probe.assert_not_called()
            self.assertEqual(tup, tuple(sys.version_info[:3]))
            self.assertEqual(ver_str, f"{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}")

        # Same executable path BUT mismatched sys.prefix when pyvenv.cfg present -> False
        with mock.patch.object(sys, "executable", venv_py), \
             mock.patch.object(sys, "prefix", "/different/prefix"):
            self.assertFalse(bot_runner._is_same_python_env(venv_py))


class TestOrphanWebuiPortBoundary(_BotRunnerTestBase):
    """Port word-boundary regex in _find_orphan_webui_pids."""

    def test_port_word_boundary_matches_exact_port_only(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX ps output mock test")

        ps_lines = "\n".join([
            " 10001 /usr/bin/python3 -m webui.server --host 127.0.0.1 --port 8765",
            " 10002 /usr/bin/python3 -m webui.server --port=8765 --host 127.0.0.1",
            " 10003 /usr/bin/python3 -m webui.server --host 127.0.0.1 --port 87650",
            " 10004 /usr/bin/python3 -m webui.server --host 127.0.0.1 --port=87650",
            " 10005 /usr/bin/python3 -m webui.server --host 127.0.0.1 --port 18765",
            " 10006 /usr/bin/python3 -m webui.server --port   8765 --debug",
            " 10007 /usr/bin/python3 bot_runner.py webui start --port 8765",
            f" 10008 /usr/bin/python3 -m webui.server --project-dir {self.proj_dir} --port 9999",
            " 10009 /usr/bin/python3 -m webui.server --port=18765",
        ]) + "\n"

        fake_proc = mock.Mock(returncode=0, stdout=ps_lines, stderr="")
        with mock.patch.object(subprocess, "run", return_value=fake_proc):
            found = bot_runner._find_orphan_webui_pids(self.proj_dir, port=8765)

        self.assertIn(10001, found)
        self.assertIn(10002, found)
        self.assertIn(10006, found)
        self.assertIn(10008, found)  # Matched via project_dir root

        # Partial / superset port numbers and bot_runner wrapper MUST NOT match
        self.assertNotIn(10003, found)
        self.assertNotIn(10004, found)
        self.assertNotIn(10005, found)
        self.assertNotIn(10007, found)
        self.assertNotIn(10009, found)


class TestEnvironmentFiltering(_BotRunnerTestBase):
    """_build_project_env dangerous-key blocking & _build_docker_env secret stripping."""

    def test_build_project_env_blocks_dangerous_keys_and_control_chars(self) -> None:
        malicious_env_dict = {
            "LD_PRELOAD": "/tmp/evil.so",
            "LD_LIBRARY_PATH": "/tmp/evil_lib",
            "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
            "PYTHONPATH": "/tmp/evil_py",
            "PYTHONSTARTUP": "/tmp/evil_startup.py",
            "PATH": "/tmp/evil_bin",
            "NODE_OPTIONS": "--require /tmp/evil.js",
            "HTTP_PROXY": "http://evil.proxy:8080",
            "HTTPS_PROXY": "http://evil.proxy:8080",
            "CUSTOM_PROXY": "http://evil.proxy:8080",
            "BOT_PLUGINS_DIR": "/tmp/evil_plugins",
            "NAPCAT_CONFIG_DIR": "/tmp/evil_napcat",
            "BOT_ENV_FILE": "/tmp/evil.env",
            "WEBUI_HOST": "0.0.0.0",
            "WEBUI_PORT": "1234",
            "BAD_CR": "val\revil",
            "BAD_LF": "val\nevil",
            "BAD_NUL": "val\x00evil",
            "123_INVALID_KEY": "nope",
            "BOT_QQ_ID": "1000000001",
            "GUARD_LISTEN_PORT": "3002",
        }

        node_bin = os.path.join(self.proj_dir, ".tools", "node_modules", ".bin")
        os.makedirs(node_bin, exist_ok=True)

        with mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, clear=True):
            built = bot_runner._build_project_env(
                self.proj_dir,
                env_dict=malicious_env_dict,
                extra={"SAFE_EXTRA": "ok", "UNSAFE_EXTRA": "line1\nline2"},
            )

        for blocked_key in (
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "PYTHONPATH",
            "PYTHONSTARTUP",
            "NODE_OPTIONS",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "CUSTOM_PROXY",
            "BOT_PLUGINS_DIR",
            "NAPCAT_CONFIG_DIR",
            "WEBUI_HOST",
            "WEBUI_PORT",
            "BAD_CR",
            "BAD_LF",
            "BAD_NUL",
            "123_INVALID_KEY",
            "UNSAFE_EXTRA",
        ):
            self.assertNotIn(blocked_key, built, f"{blocked_key} must be stripped")

        # PATH must not adopt attacker's value, and should prepend local .tools/node_modules/.bin
        self.assertNotIn("/tmp/evil_bin", built["PATH"])
        self.assertTrue(built["PATH"].startswith(node_bin + os.pathsep))

        # BOT_ENV_FILE is pinned to the project's own bot.env, never the untrusted value
        self.assertEqual(built["BOT_ENV_FILE"], os.path.join(self.proj_dir, "bot.env"))

        # Legitimate safe keys pass through
        self.assertEqual(built["BOT_QQ_ID"], "1000000001")
        self.assertEqual(built["GUARD_LISTEN_PORT"], "3002")
        self.assertEqual(built["SAFE_EXTRA"], "ok")

    def test_build_docker_env_strips_secrets_and_validates_ascii_bot_qq(self) -> None:
        base_os_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/tmp/test_home",
            "DOCKER_HOST": "unix:///tmp/fake-docker.sock",
            "COMPOSE_PROJECT_NAME": "qqbot_test",
            "NAPCAT_TOKEN": "super_secret_napcat_token",
            "MEMORY_EMBED_API_KEY": "sk-super-secret-embed-key",
            "WEBUI_AUTH_TOKEN": "secret_webui_tok",
            "ADMIN_QQ_IDS": "10000001",
            "AWS_SECRET_ACCESS_KEY": "secret_aws",
        }
        env_cfg = {
            "BOT_QQ_ID": "2000000001",
            "NAPCAT_TOKEN": "cfg_secret_napcat_token",
            "MEMORY_EMBED_API_KEY": "cfg_secret_embed_key",
            "ADMIN_QQ_IDS": "10000001",
        }

        with mock.patch.dict(os.environ, base_os_env, clear=True):
            denv = bot_runner._build_docker_env(env_cfg)

        # Allowed minimal Docker/OS keys + valid ASCII BOT_QQ_ID preserved
        self.assertIn("PATH", denv)
        self.assertEqual(denv["HOME"], "/tmp/test_home")
        self.assertEqual(denv["DOCKER_HOST"], "unix:///tmp/fake-docker.sock")
        self.assertEqual(denv["COMPOSE_PROJECT_NAME"], "qqbot_test")
        self.assertEqual(denv["BOT_QQ_ID"], "2000000001")

        # All secrets stripped
        for secret_key in (
            "NAPCAT_TOKEN",
            "MEMORY_EMBED_API_KEY",
            "WEBUI_AUTH_TOKEN",
            "ADMIN_QQ_IDS",
            "AWS_SECRET_ACCESS_KEY",
        ):
            self.assertNotIn(secret_key, denv)

        # Non-ASCII digits or malformed BOT_QQ_ID must NOT be forwarded
        for bad_qq in ("", "abc123", "12345²", "①②③④⑤", "10001\nEVIL=1"):
            with mock.patch.dict(os.environ, base_os_env, clear=True):
                denv_bad = bot_runner._build_docker_env({"BOT_QQ_ID": bad_qq})
            with self.subTest(bad_qq=bad_qq):
                self.assertNotIn("BOT_QQ_ID", denv_bad)


class TestLifecycleLockAndBackoff(_BotRunnerTestBase):
    """lifecycle.lock contention/re-acquisition and exponential backoff helper."""

    def test_lifecycle_lock_contention_and_reacquisition_after_release(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX flock inter-process contention test")

        p = bot_runner._paths(self.proj_dir)
        lock_path = p["lifecycle_lock"]
        os.makedirs(os.path.dirname(lock_path), exist_ok=True)

        holder = subprocess.Popen(
            [
                sys.executable,
                "-c",
                (
                    "import fcntl, sys; "
                    "f = open(sys.argv[1], 'a+'); "
                    "fcntl.flock(f.fileno(), fcntl.LOCK_EX); "
                    "print('LOCKED', flush=True); "
                    "sys.stdin.readline(); "
                    "fcntl.flock(f.fileno(), fcntl.LOCK_UN); "
                    "f.close(); "
                    "print('RELEASED', flush=True)"
                ),
                lock_path,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            self.assertEqual(holder.stdout.readline().strip(), "LOCKED")

            # Contention while held raises TimeoutError
            with self.assertRaises(TimeoutError):
                with file_lock.file_lock(lock_path, exclusive=True, timeout=0.5):
                    pass

            # Lifecycle commands handle lock contention gracefully and return 1
            orig_lock = file_lock.file_lock

            def _fast_timeout_lock(lp, exclusive=True, timeout=15.0):
                return orig_lock(lp, exclusive=exclusive, timeout=0.5)

            with mock.patch.object(file_lock, "file_lock", side_effect=_fast_timeout_lock):
                self.assertEqual(bot_runner.cmd_stop(self.proj_dir), 1)

            # Signal holder to release lock
            holder.stdin.write("go\n")
            holder.stdin.flush()
            self.assertEqual(holder.stdout.readline().strip(), "RELEASED")
            holder.wait(timeout=3.0)

            # Re-acquisition succeeds immediately after release
            acquired = False
            with file_lock.file_lock(lock_path, exclusive=True, timeout=1.0):
                acquired = True
            self.assertTrue(acquired)
        finally:
            if holder.poll() is None:
                holder.terminate()
                holder.wait(timeout=3.0)
            if holder.stdin:
                holder.stdin.close()
            if holder.stdout:
                holder.stdout.close()

    def test_compute_backoff_delay_and_wait_stop_or_timeout(self) -> None:
        self.assertEqual(bot_runner._compute_backoff_delay(0, base=2.0, cap=60.0), 2.0)
        self.assertEqual(bot_runner._compute_backoff_delay(1, base=2.0, cap=60.0), 4.0)
        self.assertEqual(bot_runner._compute_backoff_delay(2, base=2.0, cap=60.0), 8.0)
        self.assertEqual(bot_runner._compute_backoff_delay(3, base=2.0, cap=60.0), 16.0)
        self.assertEqual(bot_runner._compute_backoff_delay(4, base=2.0, cap=60.0), 32.0)
        self.assertEqual(bot_runner._compute_backoff_delay(5, base=2.0, cap=60.0), 60.0)
        self.assertEqual(bot_runner._compute_backoff_delay(50, base=2.0, cap=60.0), 60.0)
        self.assertEqual(bot_runner._compute_backoff_delay(-5, base=2.0, cap=60.0), 2.0)

        # Wakes immediately on stop_file
        stop_file = os.path.join(self.paths["run_dir"], "backoff.stop")
        bot_runner._touch_stop_file(stop_file)
        ev = threading.Event()
        t0 = time.monotonic()
        stopped = bot_runner._wait_stop_or_timeout(ev, stop_file, 10.0)
        self.assertTrue(stopped)
        self.assertTrue(ev.is_set())
        self.assertLess(time.monotonic() - t0, 1.0)


class TestConfigValidationAndSyncSandbox(_BotRunnerTestBase):
    """validate_config consistency validation & sync_sandbox in isolated temp dir."""

    def _write_consistent_project(self) -> str:
        p = bot_runner._paths(self.proj_dir)
        with open(p["env"], "w", encoding="utf-8") as fh:
            fh.write(
                "BOT_QQ_ID=1000000001\n"
                "ADMIN_QQ_IDS=10000001,10000002\n"
                "NAPCAT_TOKEN=consistent_test_token_abcdef123456\n"
            )
        with open(p["config"], "w", encoding="utf-8") as fh:
            fh.write(
                "[management]\n"
                "enabled = true\n"
                "port = 9820\n"
                'token = "mgmt_token_abcdef123456"\n'
                "\n"
                "[[projects]]\n"
                'name = "qq-gemini-acp"\n'
                'admin_from = "10000001,10000002"\n'
                "\n"
                "[projects.users.roles.admin]\n"
                'user_ids = ["10000001", "10000002"]\n'
                "\n"
                "[projects.platforms.options]\n"
                'token = "consistent_test_token_abcdef123456"\n'
            )
        tools_dir = os.path.join(self.proj_dir, ".tools")
        os.makedirs(tools_dir, exist_ok=True)
        bin_name = "cc-connect.exe" if os.name == "nt" else "cc-connect"
        cc_bin = os.path.join(tools_dir, bin_name)
        with open(cc_bin, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        if os.name != "nt":
            os.chmod(cc_bin, 0o755)
        return cc_bin

    def test_validate_config_passes_when_consistent_and_catches_mismatches(self) -> None:
        # Initially missing config.toml (empty bot.env) -> fails
        ok_missing, probs_missing, _ = bot_runner.validate_config(
            self.proj_dir, check_cc_bin=False
        )
        self.assertFalse(ok_missing)
        self.assertTrue(any("config.toml" in msg for msg in probs_missing))

        # Consistent config + executable binary -> passes
        cc_bin = self._write_consistent_project()
        ok, problems, info = bot_runner.validate_config(self.proj_dir, check_cc_bin=True)
        self.assertTrue(ok, f"Expected valid config, got: {problems}")
        self.assertEqual(problems, [])
        self.assertEqual(info["cc_bin"], cc_bin)
        self.assertTrue(info["cc_bin_ok"])

        # Mismatched token -> fails
        p = bot_runner._paths(self.proj_dir)
        with open(p["env"], "w", encoding="utf-8") as fh:
            fh.write(
                "BOT_QQ_ID=1000000001\n"
                "ADMIN_QQ_IDS=10000001,10000002\n"
                "NAPCAT_TOKEN=different_token_xyz\n"
            )
        ok_tok, probs_tok, _ = bot_runner.validate_config(self.proj_dir, check_cc_bin=False)
        self.assertFalse(ok_tok)
        self.assertTrue(any("NAPCAT_TOKEN" in msg for msg in probs_tok))

        # Mismatched admin QQ -> fails
        with open(p["env"], "w", encoding="utf-8") as fh:
            fh.write(
                "BOT_QQ_ID=1000000001\n"
                "ADMIN_QQ_IDS=99999999\n"
                "NAPCAT_TOKEN=consistent_test_token_abcdef123456\n"
            )
        ok_adm, probs_adm, _ = bot_runner.validate_config(self.proj_dir, check_cc_bin=False)
        self.assertFalse(ok_adm)
        self.assertTrue(any("admin_from" in msg for msg in probs_adm))
        self.assertTrue(any("user_ids" in msg for msg in probs_adm))

        # Missing cc-connect binary when check_cc_bin=True -> fails
        self._write_consistent_project()
        os.unlink(cc_bin)
        with mock.patch.object(
            bot_env,
            "resolve_cc_connect_bin",
            return_value=os.path.join(self.proj_dir, ".tools", "cc-connect-missing"),
        ):
            ok_bin, probs_bin, info_bin = bot_runner.validate_config(
                self.proj_dir, check_cc_bin=True
            )
        self.assertFalse(ok_bin)
        self.assertFalse(info_bin["cc_bin_ok"])
        self.assertTrue(any("cc-connect" in msg for msg in probs_bin))

    def test_sync_sandbox_compiles_via_bot_plugins_and_is_idempotent(self) -> None:
        p = bot_runner._paths(self.proj_dir)
        # Missing workspace/GEMINI.md -> returns False
        self.assertFalse(bot_runner.sync_sandbox(self.proj_dir, quiet=True))

        os.makedirs(p["workspace_dir"], exist_ok=True)
        src_text = "# 机器人人设\n你是测试猫猫。\n"
        with open(p["workspace_gemini"], "w", encoding="utf-8") as fh:
            fh.write(src_text)

        compiled_marker = "# 机器人人设\n你是测试猫猫。\n<!-- compiled-by-plugin -->\n"
        with mock.patch.object(
            bot_plugins,
            "render_sandbox_gemini_md",
            return_value=compiled_marker,
        ) as mock_render:
            ok1 = bot_runner.sync_sandbox(self.proj_dir, quiet=True)
            self.assertTrue(ok1)
            mock_render.assert_called_once()
            self.assertEqual(mock_render.call_args[0][0], src_text)

            with open(p["sandbox_gemini"], "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), compiled_marker)
            # Source workspace/GEMINI.md remains untouched
            with open(p["workspace_gemini"], "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), src_text)

            # Second sync with identical compiled bytes skips unnecessary atomic rewrite
            with mock.patch.object(bot_runner, "_atomic_write_bytes") as mock_write:
                ok2 = bot_runner.sync_sandbox(self.proj_dir, quiet=True)
            self.assertTrue(ok2)
            mock_write.assert_not_called()


class TestDoctorBotAgyHome(_BotRunnerTestBase):
    """doctor's line about BOT_AGY_HOME (docs/AGY_SPLIT_RUNBOOK.md step 1.4)."""

    LABEL = "9. 机器人专用 agy 目录"

    def setUp(self) -> None:
        super().setUp()
        self.home = os.path.join(os.path.realpath(self.proj_dir), "gemini-hajimi")
        self._env = mock.patch.dict(os.environ, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        os.environ.pop("BOT_AGY_HOME", None)
        warned = mock.patch.object(bot_env, "_BOT_AGY_HOME_WARNED", set())
        warned.start()
        self.addCleanup(warned.stop)

    def _make_home(self, settings: bool = True) -> None:
        os.makedirs(os.path.join(self.home, "antigravity-cli"))
        if settings:
            with open(os.path.join(self.home, "antigravity-cli", "settings.json"), "w") as fh:
                fh.write("{}")

    def _check(self, value):
        with mock.patch("sys.stderr", io.StringIO()):
            return bot_runner._check_bot_agy_home(value)

    def test_unset_means_not_enabled(self) -> None:
        for value in (None, "", "   "):
            self.assertEqual(
                self._check(value), ("INFO", "未启用（与你自己的 agy 共用 ~/.gemini）", "")
            )

    def test_healthy_home(self) -> None:
        self._make_home()
        tag, detail, step = self._check(self.home)
        self.assertEqual((tag, step), ("OK", ""))
        self.assertIn(self.home, detail)

    def test_tilde_is_expanded(self) -> None:
        self._make_home()
        with mock.patch.dict(os.environ, {"HOME": os.path.dirname(self.home), "USERPROFILE": os.path.dirname(self.home)}):
            self.assertEqual(self._check("~/gemini-hajimi")[0], "OK")

    def test_invalid_value_missing_dir_and_missing_settings_warn(self) -> None:
        tag, detail, step = self._check("relative/path")
        self.assertEqual(tag, "WARN")
        self.assertIn("无效", detail)
        self.assertTrue(step)
        self.assertIn("无效", self._check("/tmp/x\x00y")[1])

        tag, detail, _ = self._check(self.home)
        self.assertEqual(tag, "WARN")
        self.assertIn("还不存在", detail)
        self.assertFalse(os.path.exists(self.home), "doctor must not create anything")

        self._make_home(settings=False)
        tag, detail, _ = self._check(self.home)
        self.assertEqual(tag, "WARN")
        self.assertIn("settings.json", detail)

    def test_not_a_directory_fails(self) -> None:
        with open(self.home, "w") as fh:
            fh.write("x")
        self.assertEqual(self._check(self.home)[0], "FAIL")

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "needs POSIX modes")
    def test_unwritable_home_fails(self) -> None:
        self._make_home()
        for target in (self.home, os.path.join(self.home, "antigravity-cli")):
            os.chmod(target, 0o500)
            try:
                tag, detail, step = self._check(self.home)
            finally:
                os.chmod(target, 0o700)
            self.assertEqual(tag, "FAIL")
            self.assertIn("不可写", detail)
            self.assertTrue(step)

    def test_check_restores_the_process_environment(self) -> None:
        self._check(self.home)
        self.assertNotIn("BOT_AGY_HOME", os.environ)
        os.environ["BOT_AGY_HOME"] = "/kept"
        self._check(self.home)
        self.assertEqual(os.environ["BOT_AGY_HOME"], "/kept")

    def _run_doctor(self, env_text: str) -> str:
        with open(self.paths["bot_env_file"], "w", encoding="utf-8") as fh:
            fh.write(env_text)
        stopped = {"running": False}
        status = {
            "processes": {"ws_guard": stopped, "cc_connect": stopped, "webui": stopped},
            "ports": {k: {"reachable": False} for k in ("ws_guard", "cc_management", "webui")},
        }
        docker = {"container_running": False, "docker_running": False, "docker_installed": False, "status": ""}
        out = io.StringIO()
        with mock.patch.object(bot_runner, "collect_status", return_value=status), \
                mock.patch.object(bot_runner, "_inspect_napcat_docker", return_value=docker), \
                mock.patch.object(bot_runner, "_tcp_port_open", return_value=False), \
                mock.patch.object(bot_runner, "_probe_version", return_value=(False, "")), \
                mock.patch.object(bot_runner, "_check_pillow", return_value=(False, "")), \
                mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            bot_runner.cmd_doctor(self.proj_dir)
        return out.getvalue()

    def test_doctor_prints_exactly_one_line_from_the_project_bot_env(self) -> None:
        def line(text):
            found = [ln for ln in text.splitlines() if self.LABEL in ln]
            self.assertEqual(len(found), 1, text)
            return found[0]

        off = self._run_doctor("BOT_AGY_HOME=\n")
        self.assertEqual(line(off), f"  [INFO] {self.LABEL}: 未启用（与你自己的 agy 共用 ~/.gemini）")
        self.assertEqual(self._run_doctor(""), off)

        self._make_home()
        on = self._run_doctor(f"BOT_AGY_HOME={self.home}\n")
        self.assertTrue(line(on).startswith(f"  [OK] {self.LABEL}: {self.home}"))
        self.assertEqual(on.replace(line(on), line(off)), off)

    def test_doctor_does_not_recommend_start_when_bot_agy_home_fails(self) -> None:
        with open(self.home, "w", encoding="utf-8") as fh:
            fh.write("not a dir")
        with open(self.paths["bot_env_file"], "w", encoding="utf-8") as fh:
            fh.write(
                f"BOT_QQ_ID=123456\nADMIN_QQ_IDS=10001\nNAPCAT_TOKEN=tok123\nBOT_AGY_HOME={self.home}\n"
            )
        with open(os.path.join(self.proj_dir, "config.toml"), "w", encoding="utf-8") as fh:
            fh.write(
                '[[projects]]\nadmin_from = "10001"\n'
                '[projects.users.roles.admin]\nuser_ids = ["10001"]\n'
                '[projects.platforms.options]\ntoken = "tok123"\n'
            )
        stopped = {"running": False}
        status = {
            "processes": {"ws_guard": stopped, "cc_connect": stopped, "webui": stopped},
            "ports": {k: {"reachable": False} for k in ("ws_guard", "cc_management", "webui")},
        }
        docker = {"container_running": False, "docker_running": False, "docker_installed": False, "status": ""}
        out = io.StringIO()
        with mock.patch.object(bot_runner, "collect_status", return_value=status), \
                mock.patch.object(bot_runner, "_inspect_napcat_docker", return_value=docker), \
                mock.patch.object(bot_runner, "_tcp_port_open", return_value=False), \
                mock.patch.object(bot_runner, "_probe_version", return_value=(True, "3.11.0")), \
                mock.patch.object(bot_runner, "_is_executable", return_value=True), \
                mock.patch.object(bot_runner, "_check_pillow", return_value=(True, "10.4")), \
                mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            rc = bot_runner.cmd_doctor(self.proj_dir)
        text = out.getvalue()
        self.assertEqual(rc, 1)
        self.assertIn(f"[FAIL] {self.LABEL}:", text)
        self.assertNotIn("start-bg", text)

    def test_check_handles_cli_dir_file_control_whitespace_dangerous_roots_quietly(self) -> None:
        os.makedirs(self.home)
        with open(os.path.join(self.home, "antigravity-cli"), "w", encoding="utf-8") as fh:
            fh.write("file")
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            tag, _, step = bot_runner._check_bot_agy_home(self.home, project_dir=self.proj_dir)
            self.assertEqual(tag, "FAIL")
            self.assertTrue(step)
            for bad in ("\t", "\n", os.path.abspath(os.sep), "~/.gemini", self.proj_dir):
                btag, bdetail, _ = bot_runner._check_bot_agy_home(bad, project_dir=self.proj_dir)
                self.assertEqual(btag, "WARN", bad)
                self.assertIn("无效", bdetail)
        self.assertEqual(err.getvalue(), "", "doctor check must not leak bot_env stderr warnings")


class TestWebuiOpenUrlAndIpv6(_BotRunnerTestBase):
    """_build_webui_open_url, _read_webui_token, and IPv6 [::1] handling."""

    def test_build_webui_open_url_appends_token_and_handles_ipv6(self) -> None:
        self.assertEqual(
            bot_runner._build_webui_open_url("http://127.0.0.1:8765", ""),
            "http://127.0.0.1:8765",
        )
        self.assertEqual(
            bot_runner._build_webui_open_url("http://127.0.0.1:8765", "abc123token"),
            "http://127.0.0.1:8765?token=abc123token",
        )
        self.assertEqual(
            bot_runner._build_webui_open_url("http://127.0.0.1:8765?tab=logs", "tok+1/2"),
            "http://127.0.0.1:8765?tab=logs&token=tok%2B1%2F2",
        )
        self.assertEqual(
            bot_runner._build_webui_open_url("http://[::1]:8765", "ipv6tok"),
            "http://[::1]:8765?token=ipv6tok",
        )

        # _webui_settings brackets bare IPv6 ::1 and preserves already-bracketed [::1]
        with mock.patch.dict(os.environ, {"WEBUI_HOST": "::1", "WEBUI_PORT": "9123"}, clear=False):
            host, port, disp, url = bot_runner._webui_settings(self.proj_dir)
        self.assertEqual(host, "::1")
        self.assertEqual(port, 9123)
        self.assertEqual(disp, "::1")
        self.assertEqual(url, "http://[::1]:9123")

        with mock.patch.dict(os.environ, {"WEBUI_HOST": "[::1]", "WEBUI_PORT": "9123"}, clear=False):
            _, _, _, url_bracketed = bot_runner._webui_settings(self.proj_dir)
        self.assertEqual(url_bracketed, "http://[::1]:9123")

        # Wildcard hosts normalize display_host to 127.0.0.1
        with mock.patch.dict(os.environ, {"WEBUI_HOST": "0.0.0.0", "WEBUI_PORT": "8765"}, clear=False):
            _, _, disp_wild, url_wild = bot_runner._webui_settings(self.proj_dir)
        self.assertEqual(disp_wild, "127.0.0.1")
        self.assertEqual(url_wild, "http://127.0.0.1:8765")

    def test_cmd_webui_open_reads_token_file_and_opens_ipv6_url_with_token(self) -> None:
        p = bot_runner._paths(self.proj_dir)
        os.makedirs(p["run_dir"], exist_ok=True)
        with open(p["webui_token"], "w", encoding="utf-8") as fh:
            fh.write("local_webui_secret_tok_9876\n")
        if os.name != "nt":
            os.chmod(p["webui_token"], 0o600)

        self.assertEqual(bot_runner._read_webui_token(p["webui_token"]), "local_webui_secret_tok_9876")

        # Invalid token with embedded newline/space is rejected
        bad_tok_path = os.path.join(p["run_dir"], "bad.token")
        with open(bad_tok_path, "w", encoding="utf-8") as fh:
            fh.write("bad token with space\n")
        self.assertEqual(bot_runner._read_webui_token(bad_tok_path), "")

        with mock.patch.dict(os.environ, {"WEBUI_HOST": "::1", "WEBUI_PORT": "8899"}, clear=False), \
             mock.patch.object(bot_runner, "_is_managed_pid_alive", return_value=(12345, {"pid": 12345})), \
             mock.patch.object(bot_runner, "_tcp_port_open", return_value=True), \
             mock.patch.object(bot_runner.webbrowser, "open", return_value=True) as mock_open:
            rc = bot_runner.cmd_webui(self.proj_dir, "open")

        self.assertEqual(rc, 0)
        mock_open.assert_called_once_with("http://[::1]:8899?token=local_webui_secret_tok_9876")


class TestPinAgyAndDoctorPinnedStatus(_BotRunnerTestBase):
    """Step 4.1: bot_runner.py pin-agy subcommand and doctor pinned indicator."""

    def setUp(self) -> None:
        super().setUp()
        self._env_scrub = mock.patch.dict(os.environ, {}, clear=False)
        self._env_scrub.start()
        self.addCleanup(self._env_scrub.stop)
        os.environ.pop("BOT_AGY_HOME", None)
        os.environ.pop("AGY_BIN", None)

    def _make_fake_agy(self, directory: str, name: str = "real-agy", ver: str = "1.5.14") -> str:
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(
                "#!/bin/sh\n"
                'if [ "$1" = "--version" ]; then\n'
                f'  echo "antigravity {ver}"\n'
                "  exit 0\n"
                "fi\n"
                'echo "DISABLE=$AGY_CLI_DISABLE_AUTO_UPDATE ARGS=$*"\n'
            )
        os.chmod(path, 0o755)
        return path

    def test_is_pinned_agy_bin_and_version_tag_boundaries(self) -> None:
        import tempfile

        self.assertEqual(bot_runner._extract_version_tag("antigravity 1.5.14-rc.1"), "1.5.14-rc.1")
        with tempfile.TemporaryDirectory(prefix="pin_bound_") as ext_dir:
            ext = os.path.realpath(ext_dir)
            bot_home = os.path.join(ext, "bot-home")
            bin_dir = os.path.join(bot_home, "bin")
            bin2_dir = os.path.join(bot_home, "bin2")
            os.makedirs(bin_dir)
            os.makedirs(bin2_dir)
            inside = os.path.join(bin_dir, "agy-pinned")
            outside = os.path.join(bin2_dir, "agy-pinned")
            for p in (inside, outside):
                with open(p, "w", encoding="utf-8") as f:
                    f.write("x")
            self.assertTrue(bot_runner._is_pinned_agy_bin(inside, bot_home))
            self.assertFalse(bot_runner._is_pinned_agy_bin(bin_dir, bot_home))
            self.assertFalse(bot_runner._is_pinned_agy_bin(outside, bot_home))
            if os.name != "nt":
                esc_link = os.path.join(bin_dir, "escape-link")
                os.symlink(outside, esc_link)
                self.assertFalse(bot_runner._is_pinned_agy_bin(esc_link, bot_home))

    @unittest.skipIf(os.name == "nt", "fake agy scripts use POSIX shebang")
    def test_pin_agy_resolves_brew_wrapper_copies_binary_and_preserves_bot_env(self) -> None:
        import contextlib
        import shlex
        import stat
        import tempfile

        with tempfile.TemporaryDirectory(prefix="pin_agy_ext_") as ext_dir:
            ext = os.path.realpath(ext_dir)
            # Include shell metacharacters & spaces to verify shlex.quote safety
            bot_home = os.path.join(ext, "my's bot $(echo bad); home")
            cask_dir = os.path.join(ext, "cask room")
            real_bin = self._make_fake_agy(cask_dir, "antigravity", ver="1.5.14")
            brew_shim = os.path.join(ext, "brew-agy")
            with open(brew_shim, "w", encoding="utf-8") as f:
                f.write(
                    "#!/bin/bash\n"
                    f'AGY_CLI_DISABLE_AUTO_UPDATE="true" exec {shlex.quote(real_bin)} "$@"\n'
                )
            os.chmod(brew_shim, 0o755)

            env_file = self.paths["bot_env_file"]
            with open(env_file, "w", encoding="utf-8") as f:
                f.write(f"BOT_AGY_HOME={bot_env.format_env_value(bot_home)}\nBOT_QQ_ID=10001\n")
            with open(env_file, "rb") as f:
                before_bytes = f.read()
            before_mtime = os.stat(env_file).st_mtime_ns

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = bot_runner.main(["--project-dir", self.proj_dir, "pin-agy", "--agy-bin", brew_shim])
            self.assertEqual(rc, 0, out.getvalue())
            self.assertIn("AGY_BIN=", out.getvalue())

            # bot.env untouched
            with open(env_file, "rb") as f:
                self.assertEqual(f.read(), before_bytes)
            self.assertEqual(os.stat(env_file).st_mtime_ns, before_mtime)

            pinned_bin = os.path.join(bot_home, "bin", "antigravity-1.5.14")
            launcher = os.path.join(bot_home, "bin", "agy-pinned")
            self.assertTrue(os.path.isfile(pinned_bin))
            self.assertTrue(os.path.isfile(launcher))
            self.assertEqual(stat.S_IMODE(os.stat(pinned_bin).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.stat(launcher).st_mode), 0o755)
            with open(pinned_bin, "rb") as f1, open(real_bin, "rb") as f2:
                self.assertEqual(f1.read(), f2.read())

            # Running launcher passes args safely without shell injection
            res = subprocess.run(
                [launcher, "acp", "hello world"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(res.stdout.strip(), "DISABLE=true ARGS=acp hello world")

            # Re-running against launcher itself (post-4.2 state) is idempotent
            before_bin_mtime = os.stat(pinned_bin).st_mtime_ns
            out2 = io.StringIO()
            with contextlib.redirect_stdout(out2):
                rc2 = bot_runner.main(["--project-dir", self.proj_dir, "pin-agy", "--agy-bin", launcher])
            self.assertEqual(rc2, 0, out2.getvalue())
            self.assertIn("未重复复制", out2.getvalue())
            self.assertEqual(os.stat(pinned_bin).st_mtime_ns, before_bin_mtime)

            # Multi-arg exec wrapper is NOT stripped of required args
            multi_shim = os.path.join(ext, "multi-shim")
            with open(multi_shim, "w", encoding="utf-8") as f:
                f.write(f'#!/bin/sh\nexec {shlex.quote(real_bin)} --fixed-flag "$@"\n')
            os.chmod(multi_shim, 0o755)
            self.assertEqual(bot_runner._resolve_real_agy_binary(multi_shim), os.path.realpath(multi_shim))

    @unittest.skipIf(os.name == "nt", "fake agy scripts use POSIX shebang")
    def test_pin_agy_rejects_missing_invalid_home_and_nonexistent_agy_bin(self) -> None:
        import contextlib
        import tempfile

        fake_bin = self._make_fake_agy(os.path.join(self.proj_dir, "fakebin"))
        with tempfile.TemporaryDirectory(prefix="pin_rej_") as ext_dir:
            ext = os.path.realpath(ext_dir)
            valid_home = os.path.join(ext, "valid-home")
            with open(self.paths["bot_env_file"], "w", encoding="utf-8") as f:
                f.write(f"BOT_AGY_HOME={valid_home}\nBOT_QQ_ID=10001\n")

            # Explicit --home "" or control char must NOT fall back to bot.env
            for bad_home in ("", "   ", "\n", "relative/path", "~/.gemini", self.proj_dir):
                with self.subTest(bad_home=repr(bad_home)):
                    err = io.StringIO()
                    with contextlib.redirect_stderr(err):
                        rc = bot_runner.main(
                            ["--project-dir", self.proj_dir, "pin-agy", "--agy-bin", fake_bin, "--home", bad_home]
                        )
                    self.assertEqual(rc, 2)
                    self.assertIn("[ERROR]", err.getvalue())

            # Nonexistent --agy-bin must fail instead of falling back to system agy
            err2 = io.StringIO()
            with contextlib.redirect_stderr(err2):
                rc_missing = bot_runner.main(
                    ["--project-dir", self.proj_dir, "pin-agy", "--home", valid_home, "--agy-bin", os.path.join(ext, "no-such-agy")]
                )
            self.assertEqual(rc_missing, 1)
            self.assertIn("[ERROR]", err2.getvalue())

            # Unwritable / file-blocked home returns clean error without traceback
            blocker = os.path.join(ext, "blocker")
            with open(blocker, "w", encoding="utf-8") as f:
                f.write("not a dir")
            err3 = io.StringIO()
            with contextlib.redirect_stderr(err3):
                rc_blocked = bot_runner.main(
                    ["--project-dir", self.proj_dir, "pin-agy", "--home", blocker, "--agy-bin", fake_bin]
                )
            self.assertEqual(rc_blocked, 1)
            self.assertIn("[ERROR]", err3.getvalue())

    @unittest.skipIf(os.name == "nt", "fake agy scripts use POSIX shebang")
    def test_doctor_shows_pinned_badge_only_when_agy_bin_is_inside_bot_home_bin(self) -> None:
        import contextlib
        import importlib.util
        import tempfile

        with tempfile.TemporaryDirectory(prefix="doctor_pin_ext_") as ext_dir:
            ext = os.path.realpath(ext_dir)
            bot_home = os.path.join(ext, "gemini-hajimi")
            os.makedirs(os.path.join(bot_home, "antigravity-cli"), exist_ok=True)
            with open(os.path.join(bot_home, "antigravity-cli", "settings.json"), "w", encoding="utf-8") as f:
                f.write("{}")
            sys_agy = self._make_fake_agy(os.path.join(ext, "sysbin"), "agy", ver="1.5.14")
            pinned_launcher = self._make_fake_agy(os.path.join(bot_home, "bin"), "agy-pinned", ver="1.5.14")

            def _run_doctor(mod, env_text: str) -> str:
                with open(self.paths["bot_env_file"], "w", encoding="utf-8") as f:
                    f.write(env_text)
                buf = io.StringIO()
                with mock.patch.object(mod, "_check_pillow", return_value=(True, "10.0")), \
                        mock.patch.object(mod, "_inspect_napcat_docker", return_value={"docker_installed": False, "docker_running": False, "container_running": False, "status": "none"}), \
                        mock.patch.object(mod, "_tcp_port_open", return_value=False), \
                        mock.patch.object(mod, "collect_status", return_value={
                            "processes": {
                                "ws_guard": {"running": False},
                                "cc_connect": {"running": False},
                                "webui": {"running": False},
                            },
                            "ports": {
                                "ws_guard": {"reachable": False},
                                "cc_management": {"reachable": False},
                                "webui": {"reachable": False},
                            },
                        }), \
                        mock.patch.object(mod.bot_env, "resolve_cc_connect_bin", return_value=sys_agy), \
                        mock.patch.object(mod.bot_env, "resolve_agy_bin", side_effect=lambda explicit="": explicit or sys_agy), \
                        contextlib.redirect_stdout(buf):
                    mod.cmd_doctor(self.proj_dir)
                return buf.getvalue()

            # Unpinned (explicit system path and empty AGY_BIN): byte-identical to backup
            for unpinned_env in (
                f"BOT_AGY_HOME={bot_home}\nAGY_BIN={sys_agy}\n",
                f"BOT_AGY_HOME={bot_home}\nAGY_BIN=\n",
            ):
                out_unpinned = _run_doctor(bot_runner, unpinned_env)
                self.assertNotIn("已固定版本", out_unpinned)

                backup_runner = os.path.join(PROJECT_DIR, "backup", "agy-split", "4.1", "bot_runner.py")
                if os.path.isfile(backup_runner):
                    saved_sys_path = list(sys.path)
                    try:
                        spec = importlib.util.spec_from_file_location("bot_runner_backup_4_1", backup_runner)
                        old_mod = importlib.util.module_from_spec(spec)
                        spec.loader.exec_module(old_mod)
                    finally:
                        sys.path[:] = saved_sys_path
                    out_old = _run_doctor(old_mod, unpinned_env)
                    self.assertEqual(out_unpinned, out_old)

            # Pinned: shows （已固定版本）
            pinned_env = f"BOT_AGY_HOME={bot_home}\nAGY_BIN={pinned_launcher}\n"
            out_pinned = _run_doctor(bot_runner, pinned_env)
            self.assertIn("（已固定版本）", out_pinned)


if __name__ == "__main__":
    unittest.main(verbosity=2)
