"""BOT_AGY_HOME: the bot-only agy root (docs/AGY_SPLIT_RUNBOOK.md, stage 1).

Stdlib only: python3 -m unittest tests/test_agy_home.py -v
Never reads or writes the real ~/.gemini, bot.env or data/.
"""

import argparse
import ast
import contextlib
import importlib.util
import io
import json
import os
import queue
import shutil
import sqlite3
import stat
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

import agy_home  # noqa: E402
import bot_env  # noqa: E402
import build_packages  # noqa: E402
from tests._isolation import IsolatedProjectMixin, build_subprocess_isolated_env  # noqa: E402
from webui import config_schema  # noqa: E402

KEY = "BOT_AGY_HOME"
EXAMPLE_FILES = ("bot.env.example", os.path.join("installer", "templates", "bot.env.example"))


class _AgyHomeEnvCase(unittest.TestCase):
    """Each test picks its own BOT_AGY_HOME; a value in the live bot.env never leaks in."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="agy_home_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = os.path.realpath(self._tmp.name)
        self.home = os.path.join(self.tmp, "user")
        os.makedirs(self.home)

        env_patch = mock.patch.dict(
            os.environ, {"HOME": self.home, "USERPROFILE": self.home}, clear=False
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)
        os.environ.pop(KEY, None)

        warned_patch = mock.patch.object(bot_env, "_BOT_AGY_HOME_WARNED", set())
        warned_patch.start()
        self.addCleanup(warned_patch.stop)

    def resolve(self, value=None):
        """Return (resolved path, args, stderr text) for one BOT_AGY_HOME value."""
        if value is None:
            os.environ.pop(KEY, None)
        elif "\x00" in value:
            # os.environ itself refuses NUL, so hand the module a plain dict instead.
            fake = dict(os.environ)
            fake[KEY] = value
            err = io.StringIO()
            with mock.patch.object(bot_env.os, "environ", fake), contextlib.redirect_stderr(err):
                return bot_env.resolve_bot_agy_home(), bot_env.agy_home_args(), err.getvalue()
        else:
            os.environ[KEY] = value
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            return bot_env.resolve_bot_agy_home(), bot_env.agy_home_args(), err.getvalue()


class ResolveBotAgyHomeTests(_AgyHomeEnvCase):
    def test_unset_empty_and_blank_mean_disabled_without_warning(self):
        for value in (None, "", "   "):
            with self.subTest(value=value):
                self.assertEqual(self.resolve(value), ("", [], ""))

    def test_tilde_is_expanded(self):
        want = os.path.join(self.home, ".gemini-hajimi")
        self.assertEqual(
            self.resolve("~/.gemini-hajimi"), (want, ["--gemini-dir", want], "")
        )

    def test_absolute_path_is_kept(self):
        want = os.path.join(self.tmp, "bot root")
        self.assertEqual(self.resolve(want), (want, ["--gemini-dir", want], ""))

    def test_surrounding_spaces_and_dot_segments_are_normalised(self):
        want = os.path.join(self.tmp, "b")
        messy = "  " + os.path.join(self.tmp, "a", "..", "b") + os.sep + "  "
        path, args, err = self.resolve(messy)
        self.assertEqual((path, args, err), (want, ["--gemini-dir", want], ""))
        self.assertTrue(os.path.isabs(path))

    def test_resolving_never_creates_the_directory(self):
        path, _, _ = self.resolve("~/.gemini-hajimi")
        self.assertFalse(os.path.exists(path))

    def test_relative_paths_are_rejected_with_one_warning_line(self):
        for value in (
            ".gemini-hajimi",
            "./x",
            "../x",
            "x/y",
            "--gemini-dir=/tmp/x",
            "~no_such_user_hajimi_test/x",
        ):
            with self.subTest(value=value):
                bot_env._BOT_AGY_HOME_WARNED.clear()
                path, args, err = self.resolve(value)
                self.assertEqual((path, args), ("", []))
                self.assertEqual(err.count("\n"), 1, err)
                self.assertIn(KEY, err)

    def test_control_characters_are_rejected_with_one_warning_line(self):
        base = os.path.join(self.tmp, "x")
        for bad in ("\n", "\r", "\t", "\x00", "\x1b", "\x7f", "\x85", " ", " "):
            for value in (base + bad + "y", base + bad, bad + base):
                with self.subTest(value=ascii(value)):
                    bot_env._BOT_AGY_HOME_WARNED.clear()
                    path, args, err = self.resolve(value)
                    self.assertEqual((path, args), ("", []))
                    self.assertEqual(err.count("\n"), 1, ascii(err))
                    self.assertIn(KEY, err)

    def test_control_characters_coming_from_home_are_rejected(self):
        os.environ["HOME"] = os.environ["USERPROFILE"] = self.home + "\nx"
        path, args, err = self.resolve("~/.gemini-hajimi")
        self.assertEqual((path, args), ("", []))
        self.assertEqual(err.count("\n"), 1, ascii(err))

    def test_warning_never_echoes_the_rejected_value(self):
        for value in ("secret-user-name/rel", os.path.join(self.tmp, "secret-user-name") + "\nx"):
            with self.subTest(value=ascii(value)):
                bot_env._BOT_AGY_HOME_WARNED.clear()
                _, _, err = self.resolve(value)
                self.assertTrue(err)
                self.assertNotIn("secret-user-name", err)
                self.assertNotIn(self.tmp, err)

    def test_same_problem_is_only_reported_once_per_process(self):
        _, _, first = self.resolve("rel/path")
        _, _, second = self.resolve("rel/path")
        self.assertEqual(first.count("\n"), 1)
        self.assertEqual(second, "")

    def test_args_are_a_fresh_list_each_call(self):
        _, args, _ = self.resolve("~/.gemini-hajimi")
        args.append("junk")
        self.assertEqual(len(bot_env.agy_home_args()), 2)
        os.environ.pop(KEY, None)
        bot_env.agy_home_args().append("junk")
        self.assertEqual(bot_env.agy_home_args(), [])

    def test_dangerous_roots_are_rejected(self):
        proj = bot_env.PROJECT_DIR
        bad_values = [
            os.path.abspath(os.sep),
            "~",
            self.home,
            "~/.gemini",
            "~/.gemini/nested",
            proj,
            os.path.dirname(proj),
            os.path.join(proj, "data"),
            os.path.join(proj, "data", "agy"),
            os.path.join(proj, "backup", "agy"),
            os.path.join(proj, "workspace"),
        ]
        for value in bad_values:
            with self.subTest(value=value):
                bot_env._BOT_AGY_HOME_WARNED.clear()
                path, args, err = self.resolve(value)
                self.assertEqual((path, args), ("", []))
                self.assertEqual(err.count("\n"), 1, err)
                self.assertNotIn(self.tmp, err)
                self.assertNotIn(proj, err)

    def test_validate_bot_agy_home_is_pure(self):
        os.environ[KEY] = "/kept-env"
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            path, reason = bot_env.validate_bot_agy_home("relative/bad")
        self.assertEqual(path, "")
        self.assertTrue(reason)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(os.environ[KEY], "/kept-env")


class BotAgyHomeLoadingTests(_AgyHomeEnvCase):
    def test_value_is_loaded_from_bot_env_file(self):
        env_file = os.path.join(self.tmp, "bot.env")
        with open(env_file, "w", encoding="utf-8") as f:
            f.write("BOT_AGY_HOME=~/.gemini-hajimi\n")
        self.assertTrue(bot_env.load(env_file))
        self.assertEqual(
            bot_env.resolve_bot_agy_home(), os.path.join(self.home, ".gemini-hajimi")
        )

    def test_never_passed_to_sandbox_subprocess_env(self):
        value = os.path.join(self.tmp, "bot-root")
        os.environ[KEY] = value
        for env in (
            bot_env.build_sandbox_subprocess_env(),
            bot_env.build_sandbox_subprocess_env(extra={KEY: value, "bot_agy_home": value}),
            bot_env.build_sandbox_subprocess_env(isolated_home=os.path.join(self.tmp, "iso")),
        ):
            self.assertNotIn(KEY, {k.upper() for k in env})
            self.assertNotIn(value, env.values())

    def test_sandbox_env_is_identical_with_and_without_the_setting(self):
        without = bot_env.build_sandbox_subprocess_env()
        os.environ[KEY] = os.path.join(self.tmp, "bot-root")
        self.assertEqual(bot_env.build_sandbox_subprocess_env(), without)


class BotAgyHomeTemplateTests(unittest.TestCase):
    def test_examples_ship_it_empty_with_the_suggested_value_in_a_comment(self):
        for rel in EXAMPLE_FILES:
            with self.subTest(file=rel):
                path = os.path.join(PROJECT_DIR, rel)
                self.assertEqual(bot_env.parse_file(path).get(KEY), "")
                with open(path, "r", encoding="utf-8") as f:
                    lines = f.read().splitlines()
                self.assertEqual(lines.count(KEY + "="), 1)
                comments = []
                for line in reversed(lines[: lines.index(KEY + "=")]):
                    if not line.startswith("#"):
                        break
                    comments.append(line)
                self.assertIn("~/.gemini-hajimi", "\n".join(comments))

    def test_both_examples_stay_identical(self):
        contents = []
        for rel in EXAMPLE_FILES:
            with open(os.path.join(PROJECT_DIR, rel), "rb") as f:
                contents.append(f.read())
        self.assertEqual(contents[0], contents[1])

    def test_webui_schema_lists_it_under_advanced_and_needs_restart(self):
        groups = [
            grp
            for grp in config_schema.CONFIG_SCHEMA
            if any(item["key"] == KEY for item in grp["fields"])
        ]
        self.assertEqual([grp["title"] for grp in groups], ["高级"])
        item = config_schema._SCHEMA_BY_KEY[KEY]
        self.assertEqual(item["type"], "text")
        self.assertEqual(item["restart"], "full")
        self.assertIn("重启", item["desc"])
        self.assertNotIn(KEY, config_schema._READONLY_ENV_KEYS)
        # No schema default: WebUI must keep showing "empty" when the key is absent.
        self.assertNotIn(KEY, config_schema._ENV_DEFAULTS)


# ---------------------------------------------------------------------------
# agy_home.py (step 1.2)
# ---------------------------------------------------------------------------

SID = "0f7e4194-4302-43d4-809f-d425446cead1"
SID2 = "17d29bd2-aaaa-4bbb-8ccc-0123456789ab"
SID3 = "75e189c8-aaaa-4bbb-8ccc-0123456789ab"
SID4 = "d7a2cfc7-aaaa-4bbb-8ccc-0123456789ab"


def snapshot(root):
    """{relative path: (type, content, mtime_ns)} for everything under ``root``."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            full = os.path.join(dirpath, name)
            st = os.lstat(full)
            rel = os.path.relpath(full, root)
            if stat.S_ISREG(st.st_mode):
                with open(full, "rb") as f:
                    out[rel] = ("file", f.read(), st.st_mtime_ns)
            elif stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", os.readlink(full), 0)
            else:
                out[rel] = ("dir", None, 0)
    return out


def files_only(root):
    return sorted(k for k, v in snapshot(root).items() if v[0] != "dir")


class _TwoRootsCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="agy_home_roots_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = os.path.realpath(self._tmp.name)
        self.default = os.path.join(self.tmp, "gemini")
        self.home = os.path.join(self.tmp, "gemini-hajimi")
        os.makedirs(os.path.join(self.default, "antigravity-cli", "conversations"))
        delay = mock.patch.object(agy_home, "COPY_RETRY_DELAY_SECS", 0)
        delay.start()
        self.addCleanup(delay.stop)

    def path(self, root, *parts):
        return os.path.join(root, "antigravity-cli", *parts)

    def db(self, root, sid=SID):
        return self.path(root, "conversations", sid + ".db")

    def write(self, path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data.encode("utf-8") if isinstance(data, str) else data)

    def make_db(self, root, turns, sid=SID, wal_turns=()):
        """WAL-mode db holding ``turns``; ``wal_turns`` are committed only to the -wal,
        the state a killed agy process leaves behind."""
        build = tempfile.mkdtemp(prefix="build_", dir=self.tmp)
        src = os.path.join(build, "x.db")
        conn = sqlite3.connect(src, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
        conn.execute("CREATE TABLE steps (t TEXT)")
        conn.executemany("INSERT INTO steps VALUES (?)", [(t,) for t in turns])
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.executemany("INSERT INTO steps VALUES (?)", [(t,) for t in wal_turns])
        dst = self.db(root, sid)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        for suffix in ("", "-wal") if wal_turns else ("",):
            if os.path.exists(dst + suffix):
                os.unlink(dst + suffix)
            shutil.copyfile(src + suffix, dst + suffix)
        conn.close()
        shutil.rmtree(build)

    def make_group(self, root, turns, sid=SID, wal_turns=(), tag="v1"):
        self.make_db(root, turns, sid, wal_turns)
        self.write(self.path(root, "brain", sid, "scratch", "note.txt"), "note " + tag)
        self.write(self.path(root, "brain", sid, ".system_generated", "logs", "t.jsonl"), "log " + tag)
        self.write(self.path(root, "annotations", sid + ".pbtxt"), "ann " + tag)
        self.write(self.path(root, "implicit", sid + ".pb"), b"\x00imp " + tag.encode())

    def turns(self, root, sid=SID):
        """Read turns from a throwaway copy so the checked root is not touched."""
        probe = tempfile.mkdtemp(prefix="probe_", dir=self.tmp)
        try:
            for suffix in ("", "-wal"):
                if os.path.exists(self.db(root, sid) + suffix):
                    shutil.copyfile(self.db(root, sid) + suffix, os.path.join(probe, "x.db" + suffix))
            conn = sqlite3.connect(os.path.join(probe, "x.db"))
            try:
                return [r[0] for r in conn.execute("SELECT t FROM steps ORDER BY rowid")]
            finally:
                conn.close()
        finally:
            shutil.rmtree(probe)

    def sync(self, sid=SID):
        return agy_home.sync_conversation(sid, self.home, self.default)

    def assert_no_staging(self):
        for root in (self.home, self.default):
            self.assertEqual([k for k in snapshot(root) if ".hajimi-tmp-" in k], [])

    def assert_not_imported(self, sid=SID):
        self.assertEqual([k for k in files_only(self.home) if sid in k and "hajimi-imports" not in k], [])
        self.assert_no_staging()


class EnsureHomeTests(_TwoRootsCase):
    def settings(self, root):
        return self.path(root, "settings.json")

    def test_creates_layout_and_seeds_settings(self):
        self.write(self.settings(self.default), '{"model":"neon"}')
        os.chmod(self.settings(self.default), 0o600)
        before = snapshot(self.default)
        result = agy_home.ensure_home(self.home, self.default)
        self.assertEqual(result, {"ok": True, "settings": "copied", "error": ""})
        self.assertTrue(os.path.isdir(os.path.join(self.home, "antigravity-cli")))
        self.assertTrue(os.path.isdir(os.path.join(self.home, "config")))
        with open(self.settings(self.home), encoding="utf-8") as f:
            self.assertEqual(f.read(), '{"model":"neon"}')
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(self.settings(self.home)).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(self.home).st_mode), 0o700)
        self.assertEqual(snapshot(self.default), before)
        self.assert_no_staging()

    def test_never_overwrites_existing_settings(self):
        self.write(self.settings(self.default), "from default")
        self.write(self.settings(self.home), "bot's own")
        before = snapshot(self.home)
        for _ in range(2):
            self.assertEqual(agy_home.ensure_home(self.home, self.default)["settings"], "kept")
        after = snapshot(self.home)
        self.assertEqual({k: after[k] for k in before}, before)

    def test_missing_source_settings_is_fine(self):
        result = agy_home.ensure_home(self.home, self.default)
        self.assertEqual(result, {"ok": True, "settings": "source_missing", "error": ""})

    def test_disabled_and_errors_never_raise_or_leak_paths(self):
        self.assertEqual(agy_home.ensure_home("", self.default)["error"], "disabled")
        self.write(self.home, "a file is in the way")
        result = agy_home.ensure_home(self.home, self.default)
        self.assertFalse(result["ok"])
        self.assertTrue(result["error"])
        self.assertNotIn(self.tmp, result["error"])

    def test_same_root_is_rejected_without_touching_default(self):
        before = snapshot(self.default)
        result = agy_home.ensure_home(self.default, self.default)
        self.assertEqual(result, {"ok": False, "settings": "", "error": "same_root"})
        self.assertEqual(snapshot(self.default), before)


class SyncConversationTests(_TwoRootsCase):
    def test_imports_whole_group_when_home_lacks_it(self):
        self.make_group(self.default, ["a", "b"])
        self.make_group(self.default, ["other"], sid=SID2)
        before = snapshot(self.default)
        result = self.sync()
        self.assertEqual(result["status"], "imported")
        self.assertEqual(result["direction"], "default->home")
        self.assertEqual(result["copied"], ["brain", "annotations", "implicit", "db"])
        self.assertEqual(result["error"], "")
        self.assertEqual(snapshot(self.default), before)
        got = {k: v[1] for k, v in snapshot(self.home).items() if SID in k and v[0] == "file"}
        got.pop(os.path.join("hajimi-imports", SID + ".json"))
        want = {k: v[1] for k, v in before.items() if SID in k and v[0] == "file"}
        self.assertEqual(got, want)  # without a -wal the .db is byte-identical too
        self.assertFalse([k for k in snapshot(self.home) if SID2 in k])
        self.assert_no_staging()

    def test_turns_living_only_in_the_wal_are_carried_over(self):
        self.make_group(self.default, ["a"], wal_turns=["b", "c"])
        before = snapshot(self.default)
        self.assertGreater(os.path.getsize(self.db(self.default) + "-wal"), 0)
        self.assertEqual(self.sync()["status"], "imported")
        self.assertFalse(os.path.exists(self.db(self.home) + "-wal"))
        self.assertEqual(self.turns(self.home), ["a", "b", "c"])
        self.assertEqual(snapshot(self.default), before)

    def test_existing_home_copy_is_never_touched_whatever_the_mtimes(self):
        for home_time, default_time in ((1000, 2000), (2000, 1000), (1000, 1000)):
            with self.subTest(home=home_time, default=default_time):
                self.make_group(self.default, ["from default"], tag="default")
                self.make_group(self.home, ["from home"], tag="home")
                os.utime(self.db(self.home), (home_time, home_time))
                os.utime(self.db(self.default), (default_time, default_time))
                before = snapshot(self.home), snapshot(self.default)
                result = self.sync()
                self.assertEqual((result["status"], result["copied"]), ("already_present", []))
                self.assertEqual((snapshot(self.home), snapshot(self.default)), before)

    def test_conversation_only_in_home_is_not_written_back(self):
        self.make_group(self.home, ["new in home"])
        before = snapshot(self.home), snapshot(self.default)
        self.assertEqual(self.sync()["status"], "already_present")
        self.assertEqual((snapshot(self.home), snapshot(self.default)), before)

    def test_conversation_in_neither_root(self):
        before = snapshot(self.default)
        self.assertEqual(self.sync()["status"], "source_missing")
        self.assertEqual(snapshot(self.default), before)
        self.assertFalse(os.path.exists(self.home))

    def test_repeated_calls_are_idempotent(self):
        self.make_group(self.default, ["a"], wal_turns=["b"])
        self.assertEqual(self.sync()["status"], "imported")
        before = snapshot(self.home)
        for _ in range(3):
            self.assertEqual(self.sync()["status"], "already_present")
        self.assertEqual(snapshot(self.home), before)

    def test_invalid_ids_do_nothing(self):
        self.make_group(self.default, ["a"])
        self.write(os.path.join(self.default, "antigravity-cli", "evil.db"), "x")
        before = snapshot(self.default)
        for sid in (
            None, 7, "", "evil", "../evil", SID + "\n", SID + "/..", "../" + SID, SID[:-1],
            SID + "0", SID.replace("-", ""), SID.replace("0", "g"), SID + "\x00", [SID],
        ):
            with self.subTest(sid=ascii(sid)):
                self.assertEqual(self.sync(sid)["status"], "invalid_id")
        self.assertEqual(snapshot(self.default), before)
        self.assertFalse(os.path.exists(self.home))

    def test_disabled_and_same_root(self):
        self.make_group(self.default, ["a"])
        before = snapshot(self.default)
        self.assertEqual(agy_home.sync_conversation(SID, "", self.default)["status"], "disabled")
        link = os.path.join(self.tmp, "alias")
        os.symlink(self.default, link)
        for same in (self.default, self.default + os.sep, link):
            self.assertEqual(agy_home.sync_conversation(SID, same, self.default)["status"], "same_root")
        self.assertEqual(snapshot(self.default), before)

    def test_missing_attachments_are_fine(self):
        self.make_db(self.default, ["a"])
        self.write(self.path(self.default, "annotations", SID + ".pbtxt"), "ann")
        result = self.sync()
        self.assertEqual((result["status"], result["copied"]), ("imported", ["annotations", "db"]))
        self.assertFalse(os.path.exists(self.path(self.home, "brain", SID)))
        self.assertFalse(os.path.exists(self.path(self.home, "implicit", SID + ".pb")))

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "needs POSIX modes")
    def test_works_on_a_source_tree_that_cannot_be_written(self):
        self.make_group(self.default, ["a"], wal_turns=["b"])
        before = snapshot(self.default)
        paths = [self.default] + [os.path.join(self.default, k) for k in before]
        modes = {p: stat.S_IMODE(os.lstat(p).st_mode) for p in paths}
        try:
            for p in reversed(paths):
                os.chmod(p, 0o500 if os.path.isdir(p) else 0o400)
            self.assertEqual(self.sync()["status"], "imported")
        finally:
            for p in paths:
                os.chmod(p, modes[p])
        self.assertEqual(snapshot(self.default), before)
        self.assertEqual(self.turns(self.home), ["a", "b"])

    def test_source_files_are_only_opened_read_only(self):
        self.make_group(self.default, ["a"], wal_turns=["b"])
        opened, connected = [], []
        real_open, real_connect = os.open, sqlite3.connect

        def spy_open(path, flags, *a, **kw):
            opened.append((str(path), flags))
            return real_open(path, flags, *a, **kw)

        def spy_connect(path, *a, **kw):
            connected.append(str(path))
            return real_connect(path, *a, **kw)

        with mock.patch.object(agy_home.os, "open", spy_open), \
                mock.patch.object(agy_home.sqlite3, "connect", spy_connect):
            self.assertEqual(self.sync()["status"], "imported")
        source = [flags for path, flags in opened if path.startswith(self.default + os.sep)]
        self.assertTrue(source)
        for flags in source:
            self.assertEqual(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND), 0)
        self.assertTrue(connected)
        for path in connected:
            self.assertTrue(path.startswith(self.home + os.sep), "SQLite must only open the copy")

    def test_corrupt_database_is_not_imported(self):
        self.make_group(self.default, ["x" * 3000] * 40)
        with open(self.db(self.default), "r+b") as f:
            f.seek(4096 * 2)
            f.write(b"\xff" * 4096 * 3)
        result = self.sync()
        self.assertEqual(result["status"], "unstable")
        self.assertTrue(result["error"])
        self.assert_not_imported()

    def test_damage_only_integrity_check_can_see_is_not_imported(self):
        path = self.db(self.default)
        conn = sqlite3.connect(path, isolation_level=None)
        conn.execute("CREATE TABLE steps (t TEXT)")
        conn.execute("CREATE INDEX steps_t ON steps (t)")
        conn.execute("INSERT INTO steps VALUES ('needle-aaaa')")
        conn.close()
        with open(path, "rb") as f:
            data = f.read()
        self.assertEqual(data.count(b"needle-aaaa"), 2)  # table row + index entry
        at = data.rindex(b"needle-aaaa")
        self.write(path, data[:at] + b"needle-zzzz" + data[at + 11:])
        self.assertEqual(self.turns(self.default), ["needle-aaaa"])  # still opens and reads
        result = self.sync()
        self.assertEqual(result["status"], "unstable")
        self.assertIn("完整性", result["error"])
        self.assert_not_imported()

    def _sync_recording_sql(self, busy=False):
        statements, real_connect = [], sqlite3.connect

        class Conn:
            def __init__(self, path, *a, **kw):
                self._conn = real_connect(path, *a, **kw)

            def execute(self, sql):
                statements.append(sql)
                if busy and "wal_checkpoint" in sql:
                    return self._conn.execute("SELECT 1, -1, -1")
                return self._conn.execute(sql)

            def close(self):
                self._conn.close()

        with mock.patch.object(agy_home.sqlite3, "connect", Conn):
            return self.sync(), statements

    def test_copy_is_checkpointed_explicitly_then_checked(self):
        self.make_group(self.default, ["a"], wal_turns=["b"])
        result, statements = self._sync_recording_sql()
        self.assertEqual(result["status"], "imported")
        self.assertEqual(statements, ["PRAGMA wal_checkpoint(TRUNCATE)", "PRAGMA integrity_check"])

    def test_incomplete_checkpoint_is_not_imported(self):
        self.make_group(self.default, ["a"], wal_turns=["b"])
        result, _ = self._sync_recording_sql(busy=True)
        self.assertEqual(result["status"], "unstable")
        self.assertIn("checkpoint", result["error"])
        self.assert_not_imported()

    def test_non_sqlite_file_is_not_imported(self):
        self.write(self.db(self.default), "not a database at all" * 100)
        self.assertEqual(self.sync()["status"], "unstable")
        self.assert_not_imported()

    def test_zero_byte_db_is_not_imported(self):
        self.write(self.db(self.default), b"")
        result = self.sync()
        self.assertEqual(result["status"], "unstable")
        self.assertTrue(result["error"])
        self.assert_not_imported()

    def test_unfinished_rollback_journal_is_not_imported(self):
        self.make_db(self.default, ["a"])
        self.write(self.db(self.default) + "-journal", "hot journal")
        self.assertEqual(self.sync()["status"], "unstable")
        self.assert_not_imported()

    def _sync_with_source_changes(self, changes, mutate):
        real, left, attempts = agy_home._copy_regular, [changes], []

        def flaky(src, dst):
            st = real(src, dst)
            if src == self.db(self.default):
                attempts.append(1)
                if left[0] > 0:
                    left[0] -= 1
                    mutate()
            return st

        with mock.patch.object(agy_home, "_copy_regular", flaky):
            return self.sync(), len(attempts)

    def test_source_changing_once_is_retried(self):
        self.make_group(self.default, ["a"])
        result, attempts = self._sync_with_source_changes(1, lambda: self.make_db(self.default, ["a", "late"]))
        self.assertEqual((result["status"], attempts), ("imported", 2))
        self.assertEqual(self.turns(self.home), ["a", "late"])
        self.assert_no_staging()

    def test_source_that_keeps_changing_is_left_alone(self):
        mutations = {
            "db size": lambda: self.make_db(self.default, ["a", "y" * 9000]),
            "db mtime only": lambda: os.utime(self.db(self.default), ns=(1, next(ticks))),
            "wal": lambda: self.write(self.db(self.default) + "-wal", "w" * next(ticks)),
            "attachment": lambda: self.write(self.path(self.default, "brain", SID, "new-%d" % next(ticks)), "n"),
        }
        for name, mutate in mutations.items():
            with self.subTest(name):
                ticks = iter(range(1, 100))
                shutil.rmtree(self.default)
                self.make_group(self.default, ["a"])
                if name == "db size":
                    sizes = iter(range(1, 100))
                    mutate = lambda: self.make_db(self.default, ["y" * 9000 * next(sizes)])  # noqa: E731
                result, attempts = self._sync_with_source_changes(99, mutate)
                self.assertEqual((result["status"], attempts), ("unstable", agy_home.COPY_ATTEMPTS))
                self.assert_not_imported()

    def test_failure_while_copying_leaves_no_partial_files(self):
        self.make_group(self.default, ["a"])
        real, calls = agy_home._copy_regular, []

        def fail_third(src, dst):
            calls.append(src)
            if len(calls) == 3:
                with open(dst, "wb") as f:
                    f.write(b"half")
                raise OSError(28, "No space left on device", dst)
            return real(src, dst)

        with mock.patch.object(agy_home, "_copy_regular", fail_third):
            result = self.sync()
        self.assertEqual(result["status"], "error")
        self.assertIn("No space left", result["error"])
        self.assertNotIn(self.tmp, result["error"])
        self.assert_not_imported()
        self.assertEqual(self.sync()["status"], "imported")

    def test_failure_while_publishing_is_rolled_back(self):
        self.make_group(self.default, ["a"])
        self.write(self.db(self.home) + "-wal", "stale wal")
        real = os.rename

        def fail_on_db(src, dst):
            if dst == self.db(self.home):
                raise PermissionError(13, "Permission denied", dst)
            return real(src, dst)

        with mock.patch.object(agy_home.os, "rename", fail_on_db):
            result = self.sync()
        self.assertEqual(result["status"], "error")
        self.assertNotIn(self.tmp, result["error"])
        self.assertEqual(
            [k for k in files_only(self.home) if SID in k and "hajimi-imports" not in k],
            [os.path.join("antigravity-cli", "conversations", SID + ".db-wal")],
        )
        # Failed publish must not leave a stale hajimi-imports record behind.
        self.assertFalse(os.path.exists(os.path.join(self.home, agy_home.IMPORTS_DIR, SID + ".json")))
        self.assert_no_staging()

    def test_db_is_published_last(self):
        self.make_group(self.default, ["a"])
        real, order = os.rename, []

        def spy(src, dst):
            order.append(dst)
            return real(src, dst)

        with mock.patch.object(agy_home.os, "rename", spy):
            self.sync()
        self.assertEqual(order[-1], self.db(self.home))
        self.assertEqual(len(order), 4)

    def test_leftovers_without_a_db_are_archived_not_mixed_or_deleted(self):
        self.make_group(self.default, ["a"])
        self.write(self.db(self.home) + "-wal", "stale wal")
        self.write(self.path(self.home, "brain", SID, "old.txt"), "old")
        self.assertEqual(self.sync()["status"], "imported")
        self.assertFalse(os.path.exists(self.db(self.home) + "-wal"))
        self.assertFalse(os.path.exists(self.path(self.home, "brain", SID, "old.txt")))
        self.assertEqual(self.turns(self.home), ["a"])
        archived = {os.path.basename(k): v[1] for k, v in snapshot(self.home).items()
                    if k.startswith("hajimi-archive") and v[0] == "file"}
        self.assertEqual(archived, {SID + ".db-wal": b"stale wal", "old.txt": b"old"})

    def test_symlinks_are_never_followed(self):
        secret = os.path.join(self.tmp, "secret")
        self.write(os.path.join(secret, "key.txt"), "top secret")
        self.make_group(self.default, ["a"])
        os.symlink(os.path.join(secret, "key.txt"), self.path(self.default, "brain", SID, "file-link"))
        os.symlink(secret, self.path(self.default, "brain", SID, "dir-link"))
        self.assertEqual(self.sync()["status"], "imported")
        for rel, (_, content, _) in snapshot(self.home).items():
            self.assertNotIn("link", rel)
            self.assertNotEqual(content, b"top secret")

        self.make_db(self.default, ["real"], sid=SID2)
        os.symlink(self.db(self.default, SID2), self.db(self.default, SID3))
        self.assertEqual(self.sync(SID3)["status"], "source_missing")

    def test_parallel_calls_import_once(self):
        self.make_group(self.default, ["a"], wal_turns=["b"])
        results, barrier = [], threading.Barrier(4)

        def run():
            barrier.wait()
            results.append(self.sync()["status"])

        threads = [threading.Thread(target=run) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(results), ["already_present"] * 3 + ["imported"])
        self.assertEqual(self.turns(self.home), ["a", "b"])
        self.assertFalse(os.path.exists(os.path.join(self.home, "hajimi-archive")))

    def test_different_sessions_import_concurrently(self):
        self.make_group(self.default, ["s1"], sid=SID)
        self.make_group(self.default, ["s2"], sid=SID2)
        real_copy = agy_home._copy_regular
        both_copying = threading.Barrier(2, timeout=5.0)
        db_paths = {self.db(self.default, SID), self.db(self.default, SID2)}

        def synced_copy(src, dst):
            if src in db_paths:
                both_copying.wait()
            return real_copy(src, dst)

        results = {}

        def worker(sid):
            results[sid] = self.sync(sid)["status"]

        with mock.patch.object(agy_home, "_copy_regular", synced_copy):
            threads = [threading.Thread(target=worker, args=(sid,)) for sid in (SID, SID2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(results, {SID: "imported", SID2: "imported"})
        self.assertEqual(self.turns(self.home, SID), ["s1"])
        self.assertEqual(self.turns(self.home, SID2), ["s2"])

    def test_legacy_pb_conversations_are_not_moved(self):
        self.make_group(self.default, ["a"])
        self.write(self.path(self.default, "conversations", SID + ".pb"), b"\x01opaque")
        self.assertEqual(self.sync()["status"], "imported")
        self.assertFalse(os.path.exists(self.path(self.home, "conversations", SID + ".pb")))


class RestoreTests(_TwoRootsCase):
    def setUp(self):
        super().setUp()
        self.sessions_dir = os.path.join(self.tmp, "sessions")
        self.alias_file = os.path.join(self.tmp, "agy_session_alias.json")
        self.cmdlines = ["/sbin/launchd", "python -m webui.server --port 8765"]
        self._procs_patch = mock.patch.object(agy_home, "_list_process_cmdlines", lambda: self.cmdlines)
        self._procs_patch.start()
        self.addCleanup(self._procs_patch.stop)
        self.write_sessions({"s1": {"agent_session_id": SID}})

    def write_sessions(self, sessions, name="qq.json"):
        self.write(os.path.join(self.sessions_dir, name), json.dumps({"sessions": sessions}))

    def restore(self, *flags, home=None):
        argv = ["restore", "--default-root", self.default, "--sessions-dir", self.sessions_dir,
                "--alias-file", self.alias_file, "--home", self.home if home is None else home]
        out = io.StringIO()
        code = agy_home.cmd_restore(agy_home._build_parser().parse_args(argv + list(flags)), out=out)
        return code, out.getvalue()

    def both(self):
        return snapshot(self.home), snapshot(self.default)

    def under(self, root, top):
        return {k: v[1] for k, v in snapshot(root).items() if k.startswith(top) and v[0] == "file"}

    def advance_home(self, turns, sid=SID, wal_turns=()):
        """The bot kept talking in its own root."""
        self.make_group(self.home, turns, sid=sid, wal_turns=wal_turns, tag="home")

    def test_referenced_ids(self):
        self.write_sessions({
            "s1": {"agent_session_id": SID, "past_agent_session_ids": [SID2, "junk", None]},
            "s2": {"agent_session_id": "", "past_agent_session_ids": None},
            "s3": "junk",
        })
        self.write_sessions({"s9": {"agent_session_id": SID2, "past_agent_session_ids": [SID]}}, "b.json")
        self.assertEqual(
            agy_home.referenced_session_ids(self.sessions_dir), {SID: "current", SID2: "current"}
        )

    def test_unreadable_inputs_stop_everything(self):
        self.advance_home(["a"])
        cases = {
            "bad json": lambda: self.write(os.path.join(self.sessions_dir, "bad.json"), "{"),
            "wrong shape": lambda: self.write(os.path.join(self.sessions_dir, "bad.json"), "[]"),
            "no files": lambda: shutil.rmtree(self.sessions_dir),
            "bad alias": lambda: self.write(self.alias_file, "{"),
            "bad alias id": lambda: self.write(self.alias_file, json.dumps({SID: {"current": "../x"}})),
        }
        for name, break_it in cases.items():
            with self.subTest(name):
                shutil.rmtree(self.sessions_dir, ignore_errors=True)
                if os.path.exists(self.alias_file):
                    os.unlink(self.alias_file)
                self.write_sessions({"s1": {"agent_session_id": SID}})
                break_it()
                before = self.both()
                code, text = self.restore("--apply")
                self.assertEqual(code, 2, text)
                self.assertEqual(self.both(), before)

    def test_preview_is_the_default_and_changes_nothing(self):
        self.make_group(self.default, ["a"])
        self.sync()
        self.advance_home(["a", "b"])
        for cmdlines in (self.cmdlines, ["/x/.tools/cc-connect --config /x/config.toml"], None):
            self.cmdlines = cmdlines
            before = self.both()
            code, text = self.restore()
            self.assertEqual(code, 0)
            self.assertIn(SID, text)
            self.assertIn("预览", text)
            self.assertEqual(self.both(), before)

    def test_apply_is_refused_while_the_bot_runs_or_cannot_be_checked(self):
        self.advance_home(["a"])
        for cmdlines in (
            ["/x/.tools/cc-connect --config /x/config.toml"],
            ["cc-connect"],
            ["C:\\x\\.tools\\cc-connect.exe --config C:\\x\\config.toml"],
            ["python /x/agy-acp-wrapper.py"],
            ["python /x/bot_runner.py --project-dir /x --supervise-cc"],
            ["/opt/homebrew/bin/agy acp --gemini-dir " + self.home],
            None,
        ):
            with self.subTest(cmdlines=cmdlines):
                self.cmdlines = cmdlines
                before = self.both()
                code, text = self.restore("--apply")
                self.assertEqual(code, 3)
                self.assertIn("拒绝", text)
                self.assertEqual(self.both(), before)

    def test_unrelated_processes_do_not_block(self):
        self.cmdlines = [
            "python -m webui.server", "/opt/homebrew/bin/agy", "less patches/cc-connect-local.patch",
            "/opt/homebrew/bin/agy acp --gemini-dir /somewhere/else",
        ]
        self.assertEqual(agy_home.bot_running_reason(self.home), "")

    def test_process_listing_failures_count_as_unknown(self):
        self._procs_patch.stop()
        for effect in (OSError("blocked"), [mock.Mock(returncode=1, stdout="")], [mock.Mock(returncode=0, stdout="")]):
            with mock.patch.object(agy_home.subprocess, "run", side_effect=effect):
                self.assertIsNone(agy_home._list_process_cmdlines())

    def test_bot_running_reason_handles_quoted_start_and_home_prefix_boundaries(self):
        for cmdline in (
            "python -m bot_runner --supervise-cc",
            "python -m bot_runner --supervise-ws-guard",
            "python onebot-ws-guard.py",
            "/x/onebot-ws-guard.py",
            '"cc-connect.exe" --config config.toml',
            "python3 bot_runner.py start",
            "python3 bot_runner.py start-bg",
            f"/opt/homebrew/bin/agy acp --gemini-dir {self.home}",
        ):
            with self.subTest(blocking=cmdline):
                self.cmdlines = [cmdline]
                self.assertTrue(agy_home.bot_running_reason(self.home))
        # A different directory sharing the same prefix must not falsely block.
        self.cmdlines = [f"/opt/homebrew/bin/agy acp --gemini-dir {self.home}-other"]
        self.assertEqual(agy_home.bot_running_reason(self.home), "")

    def test_multi_hop_alias_chain_and_bad_alias_entries(self):
        self.write(self.alias_file, json.dumps({
            SID: {"current": SID2},
            SID2: {"current": SID3},
        }))
        self.assertEqual(agy_home.referenced_session_ids(self.sessions_dir, self.alias_file), {SID3: "current"})

        for bad in (
            {SID: "not-a-dict"},
            {SID: {}},
            {SID: {"current": None}},
            {SID: {"current": SID2}, SID2: {"current": SID}},
        ):
            with self.subTest(bad=bad):
                self.write(self.alias_file, json.dumps(bad))
                with self.assertRaises(ValueError):
                    agy_home.referenced_session_ids(self.sessions_dir, self.alias_file)

    def test_zero_byte_home_db_cannot_overwrite_default_on_restore(self):
        self.make_group(self.default, ["keep-me"])
        self.sync()
        self.write(self.db(self.home), b"")
        before_default = snapshot(self.default)
        code, text = self.restore("--apply")
        self.assertEqual(code, 1, text)
        self.assertIn("失败", text)
        self.assertEqual(snapshot(self.default), before_default)

    def test_apply_carries_back_backs_up_and_archives(self):
        self.write_sessions({
            "s1": {"agent_session_id": SID, "past_agent_session_ids": [SID3]},
            "s2": {"agent_session_id": SID2},
        })
        self.make_group(self.default, ["a"], wal_turns=["a2"], tag="default")
        self.sync()
        self.advance_home(["a", "a2", "b"], wal_turns=["c"])
        self.advance_home(["born in home"], sid=SID2)
        self.advance_home(["past"], sid=SID3)
        self.advance_home(["memory one-off"], sid=SID4)
        old_default = {k: v[1] for k, v in snapshot(self.default).items() if v[0] == "file"}
        home_group = {k: v[1] for k, v in snapshot(self.home).items()
                      if v[0] == "file" and SID4 not in k and not k.startswith(".")}

        code, text = self.restore("--apply")
        self.assertEqual(code, 0, text)

        self.assertEqual(self.turns(self.default), ["a", "a2", "b", "c"])
        self.assertFalse(os.path.exists(self.db(self.default) + "-wal"))
        self.assertEqual(self.turns(self.default, SID2), ["born in home"])
        self.assertEqual(self.turns(self.default, SID3), ["past"])
        with open(self.path(self.default, "annotations", SID + ".pbtxt")) as f:
            self.assertEqual(f.read(), "ann home")

        self.assertFalse([k for k in snapshot(self.default) if SID4 in k])
        self.assertEqual(self.turns(self.home, SID4), ["memory one-off"])
        self.assertNotIn(SID4, text)

        def strip(paths):  # <top>/<stamp>/<original relative path>
            return {os.path.join(*k.split(os.sep)[2:]): v for k, v in paths.items()}

        self.assertEqual(strip(self.under(self.default, "hajimi-restore-backup")), old_default)
        self.assertEqual(strip(self.under(self.home, "hajimi-archive")), home_group)
        for sid in (SID, SID2, SID3):
            self.assertFalse(os.path.exists(self.db(self.home, sid)))
        self.assert_no_staging()

    def test_reenabling_after_a_restore_imports_the_latest(self):
        self.make_group(self.default, ["a"])
        self.sync()
        self.advance_home(["a", "b"])
        self.assertEqual(self.restore("--apply")[0], 0)
        self.make_group(self.default, ["a", "b", "after rollback"])
        self.assertEqual(self.sync()["status"], "imported")
        self.assertEqual(self.turns(self.home), ["a", "b", "after rollback"])
        self.advance_home(["a", "b", "after rollback", "again"])
        self.assertEqual(self.restore("--apply")[0], 0)
        self.assertEqual(self.turns(self.default), ["a", "b", "after rollback", "again"])

    def test_default_copy_changed_since_import_is_skipped_unless_asked(self):
        self.make_group(self.default, ["a"])
        self.sync()
        self.advance_home(["a", "home"])
        self.make_group(self.default, ["a", "someone else wrote this"])
        before = self.both()
        code, text = self.restore("--apply")
        self.assertEqual(code, 0)
        self.assertIn("跳过", text)
        self.assertEqual(self.both(), before)

        code, _ = self.restore("--apply", "--include-conflicts")
        self.assertEqual(code, 0)
        self.assertEqual(self.turns(self.default), ["a", "home"])
        self.assertTrue(any(k.endswith(SID + ".db") for k in self.under(self.default, "hajimi-restore-backup")))

    def test_default_copy_without_import_record_is_a_conflict(self):
        self.make_group(self.default, ["default"])
        self.advance_home(["home"])
        rows = agy_home.plan_restore(self.home, self.default, {SID: "current"})
        self.assertEqual([r["action"] for r in rows], ["conflict"])

    def test_empty_wal_created_by_a_reader_is_not_a_conflict(self):
        self.make_group(self.default, ["a"])
        self.sync()
        self.write(self.db(self.default) + "-wal", "")
        self.write(self.db(self.default) + "-shm", "x")
        rows = agy_home.plan_restore(self.home, self.default, {SID: "current"})
        self.assertEqual([r["action"] for r in rows], ["replace"])

    def test_alias_file_selects_the_current_conversation(self):
        self.write(self.alias_file, json.dumps({SID: {"current": SID2, "agent": "hajimi-chat", "history": [SID3]}}))
        self.assertEqual(agy_home.referenced_session_ids(self.sessions_dir, self.alias_file), {SID2: "current"})
        for sid in (SID, SID2, SID3):
            self.advance_home([sid], sid=sid)
        self.assertEqual(self.restore("--apply")[0], 0)
        self.assertEqual(self.turns(self.default, SID2), [SID2])
        for sid in (SID, SID3):
            self.assertFalse(os.path.exists(self.db(self.default, sid)))
            self.assertTrue(os.path.exists(self.db(self.home, sid)))

    def test_one_failure_does_not_damage_either_side(self):
        self.write_sessions({"s1": {"agent_session_id": SID}, "s2": {"agent_session_id": SID2}})
        self.make_group(self.default, ["a"])
        self.sync()
        self.advance_home(["a", "b"])
        self.write(self.db(self.home), "corrupted" * 500)
        self.advance_home(["fine"], sid=SID2)
        home_before = {k: v for k, v in snapshot(self.home).items() if SID in k}
        default_before = snapshot(self.default)
        code, text = self.restore("--apply")
        self.assertEqual(code, 1, text)
        self.assertIn("失败", text)
        self.assertEqual({k: v for k, v in snapshot(self.home).items() if SID in k}, home_before)
        after = snapshot(self.default)
        self.assertEqual({k: after[k] for k in default_before if SID in k},
                         {k: v for k, v in default_before.items() if SID in k})
        self.assertEqual(self.turns(self.default, SID2), ["fine"])
        self.assert_no_staging()

    def test_home_falls_back_to_bot_agy_home_and_is_required(self):
        self.advance_home(["a"])
        with mock.patch.dict(os.environ, {KEY: self.home}):
            code, text = self.restore(home="")
        self.assertEqual(code, 0)
        self.assertIn(SID, text)
        with mock.patch.dict(os.environ, {KEY: ""}):
            code, text = self.restore(home="")
        self.assertEqual(code, 2)
        self.assertIn("--home", text)
        self.assertEqual(self.restore(home=os.path.join(self.tmp, "nope"))[0], 2)
        self.assertEqual(self.restore("--apply", home=self.default)[0], 2)


class AgyHomeModuleTests(unittest.TestCase):
    def test_only_stdlib_and_project_imports(self):
        with open(os.path.join(PROJECT_DIR, "agy_home.py"), encoding="utf-8") as f:
            tree = ast.parse(f.read())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                names.add(node.module.split(".")[0])
        self.assertEqual(names - {
            "argparse", "glob", "json", "os", "re", "shutil", "sqlite3", "stat",
            "subprocess", "sys", "tempfile", "threading", "time",
        }, {"file_lock", "bot_env"})

    def test_is_packaged(self):
        self.assertIn("agy_home.py", build_packages.CORE_PY_FILES)

    def test_importing_has_no_default_action(self):
        self.assertIsInstance(agy_home._build_parser(), argparse.ArgumentParser)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            agy_home._build_parser().parse_args([])


# ---------------------------------------------------------------------------
# agy-acp-wrapper.py (step 1.3): real wrapper process, fake ACP agent
# ---------------------------------------------------------------------------

ADMIN = "10000001"
GROUP_KEY = "qq:g:30000001"
ADMIN_DM_KEY = "qq:" + ADMIN
FAKE_AGENT = r"""#!/usr/bin/env python3
import json, os, sys
log = os.environ["FAKE_AGENT_LOG"]
def note(obj):
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj) + "\n")
argv = sys.argv[1:]
home = argv[argv.index("--gemini-dir") + 1] if "--gemini-dir" in argv else ""
note({"argv": argv, "env_keys": sorted(os.environ)})
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    sid = (msg.get("params") or {}).get("sessionId") or ""
    db = os.path.join(home, "antigravity-cli", "conversations", sid + ".db")
    note({"line": line, "method": msg.get("method"), "db_in_home": bool(home and os.path.isfile(db))})
    if msg.get("id") is not None:
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"configOptions": []}}), flush=True)
"""


@unittest.skipIf(os.name == "nt", "fake agent is a POSIX script")
class WrapperAgyHomeTests(_TwoRootsCase):
    def setUp(self):
        super().setUp()
        self.user = os.path.join(self.tmp, "user")
        self.default = os.path.join(self.user, ".gemini")
        os.makedirs(os.path.join(self.default, "antigravity-cli", "conversations"))
        self.write(self.path(self.default, "settings.json"), '{"model":"neon"}')
        self.agent = os.path.join(self.tmp, "fake-agy")
        self.write(self.agent, FAKE_AGENT)
        os.chmod(self.agent, 0o755)
        self.work = os.path.join(self.tmp, "work")
        self.write(os.path.join(self.work, "GEMINI.md"), "# persona\n")
        self.write(os.path.join(self.tmp, "empty.env"), "")
        self.agent_log = os.path.join(self.tmp, "agent.jsonl")

    def run_wrapper(self, requests, session_key=GROUP_KEY, bot_agy_home=None, args=("--flag", "v")):
        """Run one wrapper process; return (agent notes, client responses, stderr)."""
        if os.path.exists(self.agent_log):
            os.unlink(self.agent_log)
        env = {k: os.environ[k] for k in ("PATH", "LANG", "TMPDIR") if k in os.environ}
        env.update(build_subprocess_isolated_env(self.tmp, extra={
            "HOME": self.user,
            "BOT_ENV_FILE": os.path.join(self.tmp, "empty.env"),
            "AGY_BIN": self.agent,
            "FAKE_AGENT_LOG": self.agent_log,
            "AGY_WORK_DIR": self.work,
            "CHAT_SANDBOX_DIR": os.path.join(self.tmp, "sandbox"),
            "CC_SESSION_KEY": session_key,
            "BOT_QQ_ID": "10000009",
            "ADMIN_QQ_IDS": ADMIN,
            "NAPCAT_HTTP_URL": "http://127.0.0.1:9",
            "NAPCAT_TOKEN": "t",
            "GUARD_UDP_PORT": "39999",
            "USER_MEMORY_ENABLED": "0",
        }))
        if bot_agy_home is not None:
            env[KEY] = bot_agy_home
        stderr_path = os.path.join(self.tmp, "wrapper.stderr")
        out, responses = queue.Queue(), []
        with open(stderr_path, "w") as stderr_f:
            proc = subprocess.Popen(
                [sys.executable, os.path.join(PROJECT_DIR, "agy-acp-wrapper.py"), *args],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr_f,
                env=env, cwd=self.tmp, text=True, encoding="utf-8", bufsize=1,
            )
            pump = threading.Thread(target=lambda: [out.put(ln) for ln in proc.stdout], daemon=True)
            pump.start()
            try:
                for i, (method, params) in enumerate(requests, 1):
                    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}) + "\n")
                    proc.stdin.flush()
                    deadline = time.time() + 20
                    while True:
                        try:
                            line = out.get(timeout=max(0.1, deadline - time.time()))
                        except queue.Empty:
                            with open(stderr_path) as f:
                                self.fail(f"no response to {method}:\n{f.read()[-3000:]}")
                        responses.append(line)
                        if json.loads(line).get("id") == i:
                            break
            finally:
                proc.stdin.close()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                pump.join(timeout=5)
                proc.stdout.close()
        with open(self.agent_log, encoding="utf-8") as f:
            notes = [json.loads(ln) for ln in f]
        with open(stderr_path, encoding="utf-8") as f:
            return notes, responses, f.read()

    def load(self, method="session/load", sid=SID):
        return [("initialize", {"protocolVersion": 1}), (method, {"sessionId": sid, "cwd": "/x", "mcpServers": []})]

    def note_for(self, notes, method):
        return [n for n in notes if n.get("method") == method][0]

    def test_unset_or_empty_keeps_command_and_traffic_as_before(self):
        self.make_group(self.default, ["a"])
        before = snapshot(self.default)
        for key, cwd in ((GROUP_KEY, os.path.join(self.tmp, "sandbox")), (ADMIN_DM_KEY, self.work)):
            for value in (None, "", "relative/ignored"):
                with self.subTest(session=key, value=value):
                    notes, responses, err = self.run_wrapper(self.load(), key, value)
                    self.assertEqual(notes[0]["argv"], ["acp", "--flag", "v"])
                    # After a load the wrapper also sets the thought level on its own.
                    for extra in notes[3:]:
                        self.assertEqual(extra["method"], "session/set_config_option")
                    self.assertEqual([n["line"] for n in notes[1:3]], [
                        '{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 1}}',
                        '{"jsonrpc": "2.0", "id": 2, "method": "session/load", "params": '
                        + json.dumps({"sessionId": SID, "cwd": cwd, "mcpServers": []}) + "}",
                    ])
                    self.assertEqual(len(responses), 2)
                    self.assertNotIn("agy home", err)
                    self.assertEqual(snapshot(self.default), before)
                    self.assertFalse(os.path.exists(self.home))

    def test_both_session_kinds_use_the_bot_root(self):
        for key in (GROUP_KEY, ADMIN_DM_KEY):
            with self.subTest(session=key):
                notes, _, _ = self.run_wrapper(self.load()[:1], key, self.home)
                self.assertEqual(notes[0]["argv"], ["acp", "--gemini-dir", self.home, "--flag", "v"])
                with open(self.path(self.home, "settings.json")) as f:
                    self.assertEqual(f.read(), '{"model":"neon"}')
                self.assertTrue(os.path.isdir(os.path.join(self.home, "config")))

    def test_tilde_value_is_expanded_and_not_exported_to_the_sandbox_agent(self):
        notes, _, _ = self.run_wrapper(self.load()[:1], GROUP_KEY, "~/.gemini-hajimi")
        self.assertEqual(notes[0]["argv"][:3], ["acp", "--gemini-dir", os.path.join(self.user, ".gemini-hajimi")])
        self.assertNotIn(KEY, notes[0]["env_keys"])

    def test_load_and_resume_import_before_forwarding(self):
        for key in (GROUP_KEY, ADMIN_DM_KEY):
            for method in ("session/load", "session/resume"):
                with self.subTest(session=key, method=method):
                    shutil.rmtree(self.home, ignore_errors=True)
                    self.make_group(self.default, ["a"], wal_turns=["b"])
                    self.make_group(self.default, ["not loaded"], sid=SID2)
                    before = snapshot(self.default)
                    notes, responses, err = self.run_wrapper(self.load(method), key, self.home)
                    self.assertTrue(self.note_for(notes, method)["db_in_home"])
                    self.assertEqual(self.turns(self.home), ["a", "b"])
                    self.assertFalse([k for k in snapshot(self.home) if SID2 in k])
                    self.assertEqual(snapshot(self.default), before)
                    lines = [ln for ln in err.splitlines() if "agy home import" in ln]
                    self.assertEqual(len(lines), 1)
                    self.assertIn("status=imported", lines[0])
                    self.assertNotIn(self.tmp, lines[0])
                    self.assertNotIn("agy home", "".join(responses))

    def test_session_already_in_the_bot_root_is_left_alone(self):
        self.make_group(self.default, ["stale"])
        self.make_group(self.home, ["kept", "talking"])
        before = snapshot(self.default), {k: v for k, v in snapshot(self.home).items() if SID in k}
        _, _, err = self.run_wrapper(self.load(), GROUP_KEY, self.home)
        self.assertIn("status=already_present", err)
        self.assertEqual((snapshot(self.default), {k: v for k, v in snapshot(self.home).items() if SID in k}), before)

    def test_new_session_and_prompts_do_not_import(self):
        self.make_group(self.default, ["a"])
        requests = [("initialize", {}), ("session/new", {"cwd": "/x", "mcpServers": []}),
                    ("session/close", {"sessionId": SID})]
        _, _, err = self.run_wrapper(requests, GROUP_KEY, self.home)
        self.assertNotIn("agy home import", err)
        self.assertFalse(os.path.exists(self.db(self.home)))

    def test_failed_import_is_still_forwarded_and_stays_out_of_the_chat(self):
        cases = {
            "corrupt source": (SID, lambda: self.write(self.db(self.default), "junk" * 500), "status=unstable"),
            "missing source": (SID2, lambda: None, "status=source_missing"),
            "invalid id": ("../../evil", lambda: None, "status=invalid_id"),
            "home blocked": (SID3, lambda: (self.make_group(self.default, ["a"], sid=SID3),
                                            shutil.rmtree(self.home, ignore_errors=True),
                                            self.write(self.home, "a file is in the way")), "status=error"),
        }
        for name, (sid, arrange, expected) in cases.items():
            with self.subTest(name):
                arrange()
                notes, responses, err = self.run_wrapper(self.load(sid=sid), GROUP_KEY, self.home)
                forwarded = json.loads(self.note_for(notes, "session/load")["line"])
                self.assertEqual(forwarded["params"]["sessionId"], sid)
                self.assertEqual([json.loads(r)["id"] for r in responses], [1, 2])
                self.assertIn(expected, err)
                for line in err.splitlines():
                    if "agy home" in line:
                        self.assertNotIn(self.tmp, line)


class WrapperSandboxCommandTests(IsolatedProjectMixin, unittest.TestCase):
    def setUp(self):
        paths = self.start_project_isolation()
        self.addCleanup(self.stop_project_isolation)
        self.tmp = os.path.realpath(paths["tmp_dir"])
        env = mock.patch.dict(os.environ, {"CC_SESSION_KEY": GROUP_KEY})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(KEY, None)
        os.environ.pop("FAKE_AGENT_LOG", None)
        spec = importlib.util.spec_from_file_location(
            "agy_acp_wrapper_agy_home_test", os.path.join(PROJECT_DIR, "agy-acp-wrapper.py")
        )
        self.wrapper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.wrapper)
        os.environ.pop(KEY, None)  # importing may have loaded bot.env

    def build(self, sandbox_exec):
        real_isfile = os.path.isfile
        with mock.patch.object(self.wrapper, "SANDBOX_EXEC_ENABLED", sandbox_exec), \
                mock.patch.object(self.wrapper, "PRIVILEGED_SESSION", False), \
                mock.patch.object(self.wrapper.sys, "platform", "darwin"), \
                mock.patch.object(self.wrapper.os.path, "isfile",
                                  lambda p: p == "/usr/bin/sandbox-exec" or real_isfile(p)):
            cmd, profile = self.wrapper._build_sandbox_child_cmd(
                "/bin/agy", ["--flag"], os.path.join(self.tmp, "sandbox"), os.path.join(self.tmp, "project")
            )
        if not profile:
            return cmd, None
        self.addCleanup(os.unlink, profile)
        with open(profile, encoding="utf-8") as f:
            return [c if c != profile else "<profile>" for c in cmd], f.read()

    def test_command_without_sandbox_exec(self):
        self.assertEqual(self.build(False), (["/bin/agy", "acp", "--flag"], None))
        home = os.path.join(self.tmp, "bot-root")
        os.environ[KEY] = home
        self.assertEqual(self.build(False), (["/bin/agy", "acp", "--gemini-dir", home, "--flag"], None))

    def test_sandbox_exec_profile_gains_only_the_bot_root(self):
        cmd_off, profile_off = self.build(True)
        self.assertEqual(cmd_off, ["/usr/bin/sandbox-exec", "-f", "<profile>", "/bin/agy", "acp", "--flag"])
        home = os.path.join(self.tmp, "bot-root")
        os.environ[KEY] = home
        cmd_on, profile_on = self.build(True)
        self.assertEqual(
            cmd_on,
            ["/usr/bin/sandbox-exec", "-f", "<profile>", "/bin/agy", "acp", "--gemini-dir", home, "--flag"],
        )
        rule = f'    (subpath "{home}")'
        self.assertNotIn(rule, profile_off)
        write_part = profile_on.split("(deny file-read*")[0]
        self.assertIn(rule, write_part)
        self.assertEqual(profile_on.replace("\n" + rule, ""), profile_off)

    def test_sandbox_exec_profile_escapes_the_bot_root(self):
        os.environ[KEY] = os.path.join(self.tmp, 'a")(allow file-write* (subpath "/")')
        _, profile = self.build(True)
        self.assertNotIn('(subpath "/")', profile)
        self.assertIn('a\\")(allow', profile)

    def test_dangerous_bot_agy_home_never_enters_sandbox_exec_profile(self):
        cmd_off, profile_off = self.build(True)
        proj = os.path.join(self.tmp, "project")
        bad_roots = [
            os.path.abspath(os.sep),
            "~",
            "~/.gemini",
            proj,
            self.tmp,
            os.path.join(proj, "data", "agy"),
            os.path.join(proj, "backup", "agy"),
        ]
        for bad in bad_roots:
            with self.subTest(bad=bad):
                os.environ[KEY] = bad
                with mock.patch("sys.stderr", io.StringIO()):
                    cmd, profile = self.build(True)
                self.assertEqual(cmd, cmd_off)
                self.assertEqual(profile, profile_off)


class WebUiBotAgyHomeIntegrationTests(IsolatedProjectMixin, unittest.TestCase):
    """WebUI validation, preset exclusion, live env sync, and settings.js advanced card."""

    def setUp(self):
        paths = self.start_project_isolation()
        self.addCleanup(self.stop_project_isolation)
        self.tmp = os.path.realpath(paths["tmp_dir"])
        self.user = os.path.join(self.tmp, "user")
        os.makedirs(self.user)
        env = mock.patch.dict(os.environ, {"HOME": self.user, "USERPROFILE": self.user}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(KEY, None)

    def test_validate_env_updates_rejects_invalid_and_dangerous_bot_agy_home(self):
        from webui import stores

        norm, _ = stores._validate_env_updates({KEY: "~/.gemini-hajimi"}, current_env={})
        self.assertEqual(norm[KEY], "~/.gemini-hajimi")
        norm_empty, _ = stores._validate_env_updates({KEY: ""}, current_env={KEY: "~/.gemini-hajimi"})
        self.assertEqual(norm_empty[KEY], "")

        for bad in ("relative/dir", os.path.abspath(os.sep), "~", "~/.gemini", os.path.join(bot_env.PROJECT_DIR, "data", "x")):
            with self.subTest(bad=bad):
                with self.assertRaises(stores.StoreError):
                    stores._validate_env_updates({KEY: bad}, current_env={})

    def test_custom_presets_never_capture_or_restore_bot_agy_home(self):
        from webui import stores

        rec = stores._sanitize_custom_preset_record({
            "id": "custom-1",
            "name": "测试预设",
            "env": {KEY: "~/.gemini-hajimi", "REPEAT_ENABLED": "1"},
            "toml": {},
        })
        self.assertIsNotNone(rec)
        self.assertNotIn(KEY, rec["env"])
        self.assertEqual(rec["env"]["REPEAT_ENABLED"], "1")

    def test_live_sync_and_runner_env_reflect_bot_env_on_disk(self):
        from webui import memory_store, services, stores

        memory_store._sync_live_memory_runtime_config({KEY: "~/.gemini-hajimi"})
        self.assertEqual(os.environ.get(KEY), "~/.gemini-hajimi")
        memory_store._sync_live_memory_runtime_config({})
        self.assertNotIn(KEY, os.environ)

        # Simulate stale WebUI os.environ while bot.env has BOT_AGY_HOME commented out / removed.
        os.environ[KEY] = os.path.join(self.user, ".gemini-hajimi")
        seen_envs = []

        def fake_run(cmd, **kwargs):
            seen_envs.append(dict(kwargs.get("env") or {}))
            return mock.Mock(returncode=0, stdout="ok", stderr="")

        with mock.patch.object(stores, "parse_bot_env", return_value={}), \
                mock.patch.object(services.subprocess, "run", fake_run):
            services._run_bot_runner("status")
        self.assertEqual(len(seen_envs), 1)
        self.assertNotIn(KEY, seen_envs[0])

        with mock.patch.object(stores, "parse_bot_env", return_value={KEY: "~/.gemini-hajimi"}):
            stores._sync_live_bot_agy_home_from_disk()
        self.assertEqual(os.environ.get(KEY), "~/.gemini-hajimi")

    def test_settings_js_renders_dedicated_advanced_card(self):
        with open(os.path.join(PROJECT_DIR, "webui", "static", "views", "settings.js"), encoding="utf-8") as f:
            js = f.read()
        self.assertIn("f.schemaGroup === 'advanced'", js)
        self.assertIn("renderFieldsCard('高级'", js)


if __name__ == "__main__":
    unittest.main()
