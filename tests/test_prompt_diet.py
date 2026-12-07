"""Incremental group history + rule-block de-duplication (prompt_diet.py).

Stdlib only: python3 -m unittest tests/test_prompt_diet.py -v
Runs entirely in a temp dir (never touches live data/).
"""

import os
import sys
import unittest
from unittest import mock

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

import bot_env  # noqa: E402
import prompt_diet  # noqa: E402
from tests._isolation import IsolatedProjectMixin  # noqa: E402


def E(key, uid, name, text, t="12:00", tag=""):
    return prompt_diet.make_entry(key=key, uid=uid, name=name, text=text, time_str=t, tag=tag)


class _IsolatedDietTestCase(IsolatedProjectMixin, unittest.TestCase):
    ISOLATION_STUB_SERVICES = True

    def setUp(self):
        paths = self.start_project_isolation(stub_services=True)
        self._env_file_patch = mock.patch.object(bot_env, "ENV_FILE", paths["bot_env_file"])
        self._env_file_patch.start()

    def tearDown(self):
        self._env_file_patch.stop()
        self.stop_project_isolation()


class TestGroupHistory(_IsolatedDietTestCase):
    def setUp(self):
        super().setUp()
        self.c = prompt_diet.GroupHistoryCursor()
        self.base = [
            E("1", "111", "甲", "早上好", "09:00"),
            E("2", "222", "乙", "今天吃什么", "09:00"),
            E("3", "999", "机器猫", "火锅？", "09:01", tag="self"),
            E("4", "111", "甲", "好啊", "09:02"),  # current message
        ]

    def test_first_turn_is_full_with_roster_and_without_current(self):
        text, pending = prompt_diet.render_group_history(self.base, self.c, "测试群(1)", current_key="4")
        self.assertIn("[群聊近期消息记录", text)
        self.assertIn("[群成员: 甲=111，乙=222]", text)
        self.assertIn("- [09:00] 甲: 早上好", text)
        self.assertIn("- 乙: 今天吃什么", text)  # same minute: no repeated time
        self.assertIn("- [09:01] 你: 火锅？", text)
        self.assertNotIn("好啊", text)
        self.assertNotIn("111)", text)  # no name(QQ) on every line
        self.assertTrue(pending["full"])

    def test_delta_only_new_messages_and_new_people(self):
        _, p = prompt_diet.render_group_history(self.base, self.c, "g", current_key="4")
        self.c.commit(p)
        more = self.base + [E("5", "222", "乙", "走起", "09:03"), E("6", "333", "丙", "带我一个", "09:03"),
                            E("7", "111", "甲", "那就这样", "09:04")]
        text, p2 = prompt_diet.render_group_history(more, self.c, "g", current_key="7")
        self.assertTrue(text.startswith("[群聊新消息 — 你上一轮之后新增的 2 条]"))
        self.assertIn("[群成员新增: 丙=333]", text)
        self.assertIn("- [09:03] 乙: 走起", text)
        self.assertIn("- 丙: 带我一个", text)
        for old in ("早上好", "今天吃什么", "火锅？", "好啊", "那就这样"):
            self.assertNotIn(old, text)
        self.assertFalse(p2["full"])

    def test_nothing_new_renders_nothing(self):
        _, p = prompt_diet.render_group_history(self.base, self.c, "g", current_key="4")
        self.c.commit(p)
        text, _ = prompt_diet.render_group_history(self.base, self.c, "g", current_key="4")
        self.assertEqual(text, "")

    def test_uncommitted_turn_is_resent(self):
        prompt_diet.render_group_history(self.base, self.c, "g", current_key="4")  # never committed
        text, _ = prompt_diet.render_group_history(self.base, self.c, "g", current_key="4")
        self.assertIn("[群聊近期消息记录", text)

    def test_gap_note_when_window_has_no_overlap(self):
        _, p = prompt_diet.render_group_history(self.base, self.c, "g", current_key="4")
        self.c.commit(p)
        fresh = [E(str(k), "222", "乙", f"消息{k}", "10:00") for k in range(10, 15)]
        text, _ = prompt_diet.render_group_history(fresh, self.c, "g")
        self.assertIn("更早还有没显示的消息", text)
        self.assertNotIn("[群成员新增", text)  # 乙 already known

    def test_delta_is_capped(self):
        _, p = prompt_diet.render_group_history(self.base, self.c, "g", current_key="4", full_limit=3)
        self.c.commit(p)
        more = self.base + [E(str(k), "222", "乙", f"m{k}", "10:00") for k in range(10, 20)]
        text, _ = prompt_diet.render_group_history(more, self.c, "g", full_limit=3)
        self.assertEqual(text.count("\n- "), 3)
        self.assertIn("更早还有没显示的消息", text)

    def test_same_name_gets_suffix(self):
        entries = [E("1", "11110001", "小明", "a"), E("2", "22220002", "小明", "b")]
        text, _ = prompt_diet.render_group_history(entries, self.c, "g")
        self.assertIn("小明#0001=11110001", text)
        self.assertIn("小明#0002=22220002", text)

    def test_reset_makes_next_turn_full(self):
        _, p = prompt_diet.render_group_history(self.base, self.c, "g", current_key="4")
        self.c.commit(p)
        self.c.reset()
        text, _ = prompt_diet.render_group_history(self.base, self.c, "g", current_key="4")
        self.assertIn("[群聊近期消息记录", text)
        self.assertIn("[群成员:", text)

    def test_delta_disabled_is_always_full(self):
        _, p = prompt_diet.render_group_history(self.base, self.c, "g", current_key="4", delta=False)
        self.c.commit(p)
        text, _ = prompt_diet.render_group_history(self.base, self.c, "g", current_key="4", delta=False)
        self.assertIn("[群聊近期消息记录", text)

    def _queued_window(self):
        # 甲's "好啊"(4) waited in the queue while the bot answered (7) and
        # 乙(5) / 丙(6) kept talking
        return self.base + [
            E("7", "999", "机器猫", "那就火锅", "09:02", tag="self"),
            E("5", "222", "乙", "走起", "09:03"),
            E("6", "333", "丙", "@机器猫 带我一个", "09:03"),
        ]

    def test_messages_after_current_are_marked_and_tracked(self):
        _, p = prompt_diet.render_group_history(self.base[:3], self.c, "g", current_key="3")
        self.c.commit(p)
        text, p2 = prompt_diet.render_group_history(self._queued_window(), self.c, "g", current_key="4")
        self.assertTrue(text.startswith("[群聊新消息 — 你上一轮之后新增的 3 条]"))  # marker not counted
        marker = text.index(prompt_diet.LATER_MESSAGES_MARKER)
        self.assertLess(marker, text.index("那就火锅"))
        self.assertLess(marker, text.index("走起"))
        self.assertEqual(p2["later_keys"], ["5", "6"])  # own reply is never "answered"

    def test_replied_turn_covers_later_messages(self):
        _, p = prompt_diet.render_group_history(self._queued_window(), self.c, "g", current_key="4")
        p["replied"] = True
        self.c.commit(p)
        self.assertTrue(self.c.is_covered("6"))
        self.assertTrue(self.c.is_covered("5"))
        self.assertFalse(self.c.is_covered("4"))
        self.assertFalse(self.c.is_covered("3"))
        self.c.reset()  # the reply is already in the chat: a context reset keeps it
        self.assertTrue(self.c.is_covered("6"))

    def test_silent_turn_covers_nothing(self):
        _, p = prompt_diet.render_group_history(self._queued_window(), self.c, "g", current_key="4")
        p["replied"] = False
        self.c.commit(p)
        self.assertFalse(self.c.is_covered("6"))

    def test_no_marker_without_later_messages(self):
        text, p = prompt_diet.render_group_history(self.base, self.c, "g", current_key="4")
        self.assertNotIn(prompt_diet.LATER_MESSAGES_MARKER, text)
        self.assertEqual(p["later_keys"], [])
        text2, p2 = prompt_diet.render_group_history(self.base, self.c, "g", current_key="")
        self.assertNotIn(prompt_diet.LATER_MESSAGES_MARKER, text2)
        self.assertEqual(p2["later_keys"], [])

    def test_v2_marker_inside_chat_data(self):
        text, _ = prompt_diet.render_group_history(self._queued_window(), self.c, "g", current_key="4", v2=True)
        self.assertIn(prompt_diet.LATER_MESSAGES_MARKER, text)
        self.assertLess(text.index(prompt_diet.LATER_MESSAGES_MARKER), text.index("</data>"))

    def test_uncertain_current_key_does_not_track_later(self):
        text, p = prompt_diet.render_group_history(
            self._queued_window(), self.c, "g", current_key="4", track_later=False
        )
        self.assertNotIn(prompt_diet.LATER_MESSAGES_MARKER, text)
        self.assertEqual(p["later_keys"], [])

    def test_admin_tag_in_roster(self):
        entries = [E("1", "555", "管", "hi", tag="admin")]
        text, _ = prompt_diet.render_group_history(entries, self.c, "g")
        self.assertIn("管=555(管理员)", text)


class TestStaticBlocks(_IsolatedDietTestCase):
    def test_send_once_then_only_dynamic(self):
        s = prompt_diet.StaticBlockDedup()
        items = [(None, "动态"), ("style", "风格"), ("perm:member", "权限")]
        texts, p = s.select(items)
        self.assertEqual(texts, ["动态", "风格", "权限"])
        s.commit(p)
        texts, p = s.select(items)
        self.assertEqual(texts, ["动态"])

    def test_changed_text_is_resent(self):
        s = prompt_diet.StaticBlockDedup()
        _, p = s.select([("perm:member", "权限 v1")])
        s.commit(p)
        texts, _ = s.select([("perm:member", "权限 v2")])
        self.assertEqual(texts, ["权限 v2"])

    def test_uncommitted_is_resent(self):
        s = prompt_diet.StaticBlockDedup()
        s.select([("style", "风格")])
        texts, _ = s.select([("style", "风格")])
        self.assertEqual(texts, ["风格"])

    def test_periodic_refresh(self):
        s = prompt_diet.StaticBlockDedup()
        _, p = s.select([("style", "风格")])
        s.commit(p)
        for _ in range(2):
            self.assertFalse(s.due_refresh(3))
            _, p = s.select([("style", "风格")])
            s.commit(p)
        self.assertTrue(s.due_refresh(3))
        texts, p = s.select([("style", "风格")], force=True)
        self.assertEqual(texts, ["风格"])
        s.commit(p)
        self.assertFalse(s.due_refresh(3))

    def test_reset(self):
        d = prompt_diet.SessionDiet()
        _, p = d.static.select([("style", "风格")])
        d.commit({"static": p, "history": None})
        d.reset()
        texts, _ = d.static.select([("style", "风格")])
        self.assertEqual(texts, ["风格"])


if __name__ == "__main__":
    unittest.main()
