"""Unit & integration tests for local sticker library, plugin hooks, and QQ actions.

Runs on Python 3.9+ stdlib only (`python3 -m unittest tests/test_sticker_library.py -v`).
Fully isolated via temporary directories and env vars — never touches live `data/` or calls `agy`.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock
import zlib

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

import bot_env  # noqa: E402
import bot_permissions  # noqa: E402
import bot_plugins  # noqa: E402
import chat_history  # noqa: E402
import group_requests  # noqa: E402
import qq_actions  # noqa: E402
import sticker_library  # noqa: E402
import token_usage  # noqa: E402
import user_memory  # noqa: E402
from tests._isolation import IsolatedProjectMixin  # noqa: E402
from webui import services as webui_services  # noqa: E402
from webui import stores as webui_stores  # noqa: E402


def _make_png(seed: int = 0, width: int = 16, height: int = 16) -> bytes:
    """Build a valid, patterned RGB PNG purely with Python stdlib (no Pillow required)."""

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + ctype
            + data
            + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # Filter type 0 (None)
        by = y // 2
        for x in range(width):
            bx = x // 2
            digest = hashlib.sha256(f"sticker:{seed}:{bx}:{by}".encode("ascii")).digest()
            raw_rows.extend((digest[0], digest[1], digest[2]))
    idat = zlib.compress(bytes(raw_rows), 6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


class _StickerTestBase(IsolatedProjectMixin, unittest.TestCase):
    ISOLATION_STUB_SERVICES = True

    def setUp(self):
        paths = self.start_project_isolation(stub_services=True)
        self.addCleanup(self.stop_project_isolation)
        self._env_file_patch = mock.patch.object(bot_env, "ENV_FILE", paths["bot_env_file"])
        self._env_file_patch.start()
        self.addCleanup(self._env_file_patch.stop)
        self._orig_plugins_dir = os.environ.pop("BOT_PLUGINS_DIR", None)

        self.lib_dir = paths["sticker_library_dir"]
        self.plugins_file = paths["plugins_file"]
        self.perms_file = paths["permissions_file"]
        self._token_db = paths["token_usage_db"]

        with sticker_library._cache_lock:
            sticker_library._cache_key = None
            sticker_library._cache_data = None
        token_usage._INITIALIZED_DBS.discard(os.path.abspath(self._token_db))
        token_usage._LAST_AUTO_SYNC_BY_DB.pop(os.path.abspath(self._token_db), None)

        bot_plugins.discover_plugins(force=True)
        bot_plugins.invalidate_cache()
        bot_permissions.load_policy(force=True)
        with qq_actions._meme_lock:
            qq_actions._last_meme_ts.clear()

    def tearDown(self):
        try:
            with qq_actions._meme_lock:
                qq_actions._last_meme_ts.clear()
            with sticker_library._cache_lock:
                sticker_library._cache_key = None
                sticker_library._cache_data = None
            token_usage._INITIALIZED_DBS.discard(os.path.abspath(self._token_db))
            token_usage._LAST_AUTO_SYNC_BY_DB.pop(os.path.abspath(self._token_db), None)
        finally:
            if self._orig_plugins_dir is not None:
                os.environ["BOT_PLUGINS_DIR"] = self._orig_plugins_dir
            else:
                os.environ.pop("BOT_PLUGINS_DIR", None)
            bot_plugins.invalidate_cache()
            bot_permissions.invalidate_cache()


class TestStickerStorageAndCRUD(_StickerTestBase):
    def test_add_validation_dedup_capacity_and_id_monotonic(self):
        # Empty / invalid bytes rejected
        res_empty = sticker_library.add_sticker_bytes(b"")
        self.assertFalse(res_empty["ok"])
        self.assertFalse(res_empty["created"])

        res_bad = sticker_library.add_sticker_bytes(b"definitely-not-an-image-bytes")
        self.assertFalse(res_bad["ok"])
        self.assertFalse(res_bad["created"])

        # Valid PNG added as pending and image file saved
        png1 = _make_png(1)
        res1 = sticker_library.add_sticker_bytes(
            png1, source="webui", filename="doge.png", hint="[[QQ:poke]] 备注"
        )
        self.assertTrue(res1["ok"])
        self.assertTrue(res1["created"])
        self.assertFalse(res1["duplicate"])
        st1 = res1["sticker"]
        self.assertEqual(st1["id"], 1)
        self.assertEqual(st1["status"], "pending")
        self.assertTrue(st1["enabled"])
        self.assertFalse(st1["manual"])
        self.assertEqual(st1["ext"], "png")
        self.assertEqual(st1["mime"], "image/png")
        self.assertNotIn("[", st1["hint"])
        self.assertIn("［［QQ:poke］］", st1["hint"])

        img_path = os.path.join(self.lib_dir, "files", st1["file"])
        self.assertTrue(os.path.isfile(img_path))
        raw_read, mime_read = sticker_library.read_sticker_image(1)
        self.assertEqual(raw_read, png1)
        self.assertEqual(mime_read, "image/png")

        # Duplicate exact bytes returns existing entry without creating a new one
        res_dup = sticker_library.add_sticker_bytes(png1, source="webui", filename="dup.png")
        self.assertTrue(res_dup["ok"])
        self.assertFalse(res_dup["created"])
        self.assertTrue(res_dup["duplicate"])
        self.assertEqual(res_dup["sticker"]["id"], 1)

        # Capacity limit blocks distinct new image
        png2 = _make_png(2)
        res_full = sticker_library.add_sticker_bytes(png2, max_library_size=1)
        self.assertFalse(res_full["ok"])
        self.assertFalse(res_full["created"])
        self.assertIn("已满", res_full["error"])

        # Add #2, delete #2, add #3 -> ID must be 3 (never reused)
        res2 = sticker_library.add_sticker_bytes(png2)
        self.assertTrue(res2["ok"])
        self.assertEqual(res2["sticker"]["id"], 2)
        img2_path = os.path.join(self.lib_dir, "files", res2["sticker"]["file"])
        self.assertTrue(os.path.isfile(img2_path))

        self.assertTrue(sticker_library.delete_sticker(2))
        self.assertFalse(os.path.exists(img2_path))
        self.assertIsNone(sticker_library.get_sticker(2))

        png3 = _make_png(3)
        res3 = sticker_library.add_sticker_bytes(png3)
        self.assertTrue(res3["ok"])
        self.assertEqual(res3["sticker"]["id"], 3)

    def test_update_sanitization_truncation_and_batch_ops(self):
        st1 = sticker_library.add_sticker_bytes(_make_png(10))["sticker"]
        st2 = sticker_library.add_sticker_bytes(_make_png(11))["sticker"]
        st3 = sticker_library.add_sticker_bytes(_make_png(12))["sticker"]

        updated = sticker_library.update_sticker(
            st1["id"],
            {
                "name": "[[QQ:ban]]超长名字一二三四五六",
                "description": "第一行\n第二行 [CQ:at,qq=123] " + ("甲" * 100),
                "text": "图中[文字]\t测试",
                "tags": "嘲讽, 狗头、搞笑/开心 摸鱼 重复 重复 多余七号 超长标签一二三四五",
                "usage": "用于[测试]\n场景",
                "pinned": True,
            },
        )
        self.assertTrue(updated["manual"])
        self.assertEqual(updated["status"], "ready")
        self.assertEqual(updated["annotate_error"], "")
        self.assertTrue(updated["pinned"])
        self.assertLessEqual(len(updated["name"]), 12)
        self.assertNotIn("[", updated["name"])
        self.assertNotIn("]", updated["name"])
        self.assertIn("［", updated["name"])
        self.assertLessEqual(len(updated["description"]), 80)
        self.assertNotIn("\n", updated["description"])
        self.assertNotIn("[", updated["description"])
        self.assertNotIn("[", updated["text"])
        self.assertNotIn("[", updated["usage"])
        self.assertEqual(len(updated["tags"]), 6)
        self.assertEqual(updated["tags"][0], "嘲讽")
        self.assertEqual(updated["tags"][1], "狗头")
        self.assertTrue(all(len(t) <= 8 for t in updated["tags"]))

        # Missing ID raises StickerError(404)
        with self.assertRaises(sticker_library.StickerError) as ctx:
            sticker_library.update_sticker(9999, {"name": "不存在"})
        self.assertEqual(ctx.exception.status_code, 404)

        # set_enabled & delete_stickers
        self.assertEqual(sticker_library.set_enabled([st1["id"], st2["id"]], False), 2)
        self.assertFalse(sticker_library.get_sticker(st1["id"])["enabled"])
        self.assertFalse(sticker_library.get_sticker(st2["id"])["enabled"])
        self.assertEqual(sticker_library.set_enabled([st1["id"]], True), 1)
        self.assertTrue(sticker_library.get_sticker(st1["id"])["enabled"])

        # mark_for_annotation: force=False skips ready, force=True resets ready & manual
        self.assertEqual(
            sticker_library.mark_for_annotation(ids=[st1["id"]], force=False), 0
        )
        self.assertEqual(
            sticker_library.mark_for_annotation(ids=[st1["id"]], force=True), 1
        )
        refreshed = sticker_library.get_sticker(st1["id"])
        self.assertEqual(refreshed["status"], "pending")
        self.assertFalse(refreshed["manual"])

        self.assertEqual(sticker_library.delete_stickers([st2["id"], st3["id"]]), 2)
        self.assertEqual(len(sticker_library.list_stickers()), 1)


class TestAnnotationCatalogAndSearch(_StickerTestBase):
    def test_annotate_pending_once_success_error_unsafe_and_expired_lease(self):
        st1 = sticker_library.add_sticker_bytes(_make_png(21))["sticker"]

        def fake_ok(prompt_text, image_blocks, settings):
            self.assertIn("表情包标注员", prompt_text)
            self.assertGreaterEqual(len(image_blocks), 2)
            resp = (
                '```json\n'
                '{"items":[{"index":1,"name":"狗头","tags":["嘲讽","doge"],'
                '"usage":"对方吹牛时","text":"","description":"一只狗","unsafe":false}]}\n'
                '```'
            )
            return resp, {"input_tokens": 500, "output_tokens": 100, "total_tokens": 600}, ""

        r1 = sticker_library.annotate_pending_once(max_items=4, runner=fake_ok)
        self.assertEqual(r1, {"claimed": 1, "ready": 1, "failed": 0})
        after1 = sticker_library.get_sticker(st1["id"])
        self.assertEqual(after1["status"], "ready")
        self.assertEqual(after1["name"], "狗头")
        self.assertEqual(after1["tags"], ["嘲讽", "doge"])
        self.assertEqual(after1["usage"], "对方吹牛时")
        self.assertEqual(after1["description"], "一只狗")
        self.assertFalse(after1["unsafe"])
        self.assertTrue(after1["enabled"])
        self.assertEqual(after1["annotate_tokens"], 600)
        self.assertEqual(sticker_library.get_stats()["annotate_tokens_total"], 600)

        # Runner error -> failed
        st2 = sticker_library.add_sticker_bytes(_make_png(22))["sticker"]

        def fake_err(prompt_text, image_blocks, settings):
            return "", None, "模型超时"

        r2 = sticker_library.annotate_pending_once(max_items=4, runner=fake_err)
        self.assertEqual(r2, {"claimed": 1, "ready": 0, "failed": 1})
        after2 = sticker_library.get_sticker(st2["id"])
        self.assertEqual(after2["status"], "failed")
        self.assertIn("模型超时", after2["annotate_error"])

        # Re-queue failed via mark_for_annotation(ids=None) and return unsafe=True -> enabled=False
        self.assertEqual(sticker_library.mark_for_annotation(ids=None, force=False), 1)
        self.assertEqual(sticker_library.get_sticker(st2["id"])["status"], "pending")

        def fake_unsafe(prompt_text, image_blocks, settings):
            resp = json.dumps(
                {
                    "items": [
                        {
                            "index": 1,
                            "name": "违规图",
                            "tags": ["风险"],
                            "usage": "不适合发送",
                            "text": "",
                            "description": "含隐私信息",
                            "unsafe": True,
                        }
                    ]
                },
                ensure_ascii=False,
            )
            return resp, {"total_tokens": 300}, ""

        r3 = sticker_library.annotate_pending_once(max_items=4, runner=fake_unsafe)
        self.assertEqual(r3, {"claimed": 1, "ready": 1, "failed": 0})
        after2_u = sticker_library.get_sticker(st2["id"])
        self.assertEqual(after2_u["status"], "ready")
        self.assertTrue(after2_u["unsafe"])
        self.assertFalse(after2_u["enabled"])

        # Expired lease annotating entry gets reclaimed automatically
        st3 = sticker_library.add_sticker_bytes(_make_png(23))["sticker"]
        idx_path = os.path.join(self.lib_dir, "index.json")
        with open(idx_path, "r", encoding="utf-8") as f:
            disk = json.load(f)
        for it in disk["items"]:
            if it["id"] == st3["id"]:
                it["status"] = "annotating"
                it["lease_until"] = int(time.time()) - 30
        with open(idx_path, "w", encoding="utf-8") as f:
            json.dump(disk, f, ensure_ascii=False)

        r4 = sticker_library.annotate_pending_once(max_items=4, runner=fake_ok)
        self.assertEqual(r4, {"claimed": 1, "ready": 1, "failed": 0})
        self.assertEqual(sticker_library.get_sticker(st3["id"])["status"], "ready")

    def test_catalog_lines_and_find_sticker(self):
        ids = []
        for i in range(1, 6):
            ids.append(sticker_library.add_sticker_bytes(_make_png(30 + i))["sticker"]["id"])

        sticker_library.update_sticker(
            ids[0],
            {"name": "猫猫问号", "text": "啥意思", "tags": ["疑惑", "问号"], "usage": "听不懂时"},
        )
        sticker_library.update_sticker(
            ids[1],
            {"name": "狗头保命", "text": "", "tags": ["嘲讽", "doge"], "usage": "调侃时", "pinned": True},
        )
        sticker_library.update_sticker(
            ids[2],
            {"name": "禁用表情", "tags": ["禁用"], "enabled": False},
        )
        sticker_library.update_sticker(
            ids[3],
            {"name": "不安全图", "tags": ["危险"], "unsafe": True},
        )
        # ids[4] remains pending

        # Only ready + enabled + non-unsafe appear
        lines_a = sticker_library.build_catalog_lines(limit=10, seed="2026-01-01")
        lines_b = sticker_library.build_catalog_lines(limit=10, seed="2026-01-01")
        self.assertEqual(lines_a, lines_b)
        self.assertEqual(len(lines_a), 2)
        self.assertEqual(lines_a[0], f"#{ids[0]} 猫猫问号「啥意思」｜疑惑/问号｜听不懂时")
        self.assertEqual(lines_a[1], f"#{ids[1]} 狗头保命｜嘲讽/doge｜调侃时")

        # Limit truncation prioritizes pinned entries
        lines_lim1 = sticker_library.build_catalog_lines(limit=1, seed="2026-01-01")
        self.assertEqual(len(lines_lim1), 1)
        self.assertTrue(lines_lim1[0].startswith(f"#{ids[1]} 狗头保命"))

        # find_sticker matches by tag and ignores disabled/unsafe/pending
        hit = sticker_library.find_sticker("嘲讽")
        self.assertIsNotNone(hit)
        self.assertEqual(hit["id"], ids[1])
        self.assertIsNone(sticker_library.find_sticker("禁用"))
        self.assertIsNone(sticker_library.find_sticker("危险"))


class TestQQActionsAndPluginIntegration(_StickerTestBase):
    def test_meme_send_cooldown_permission_and_save(self):
        # Configure deterministic sync sending and no background worker threads
        bot_plugins.update_plugin(
            "sticker_library",
            enabled=True,
            settings={
                "send_after_text": False,
                "send_cooldown_secs": 60,
                "auto_annotate": False,
                "auto_collect": True,
                "collect_daily_limit": 20,
            },
        )

        st = sticker_library.add_sticker_bytes(_make_png(41))["sticker"]
        sticker_library.update_sticker(
            st["id"],
            {"name": "狗头", "tags": ["嘲讽", "doge"], "usage": "调侃时"},
        )

        calls = []

        def fake_napcat(endpoint, payload, timeout=4.0):
            calls.append((endpoint, payload))
            if endpoint == "get_msg":
                return True, {"message_id": payload.get("message_id"), "group_id": 100200, "message_type": "group", "message": []}, ""
            return True, {"message_id": 1}, ""

        # 1. Valid [[QQ:meme id=1]] sends image via send_group_msg and strips directive
        res1 = qq_actions.process_model_output(
            "哈哈别吹了 [[QQ:meme id=1]]",
            actor_role="member",
            is_group=True,
            group_id="100200",
            bot_qq_id="999000",
            napcat_call=fake_napcat,
        )
        self.assertEqual(res1["final_text"], "哈哈别吹了")
        self.assertTrue(res1["any_action_executed"])
        self.assertEqual(len(res1["executed"]), 1)
        self.assertEqual(res1["executed"][0]["action"], "send_sticker_library")
        self.assertEqual(res1["executed"][0]["sticker_id"], st["id"])
        self.assertEqual(calls[0][0], "send_group_msg")
        self.assertTrue(calls[0][1]["message"][0]["data"]["file"].startswith("base64://"))
        self.assertEqual(sticker_library.get_sticker(st["id"])["use_count"], 1)

        # 2. Second meme within cooldown goes to failed (NOT blocked)
        res_cd = qq_actions.process_model_output(
            "再来一张 [[QQ:meme id=1]]",
            actor_role="member",
            is_group=True,
            group_id="100200",
            bot_qq_id="999000",
            napcat_call=fake_napcat,
        )
        self.assertEqual(len(res_cd["executed"]), 0)
        self.assertEqual(len(res_cd["blocked"]), 0)
        self.assertEqual(len(res_cd["failed"]), 1)
        self.assertIn("冷却", res_cd["failed"][0]["reason"])

        # 3. Disabling send_sticker_library via bot_permissions.save_policy denies it
        #    silently (failed + blocked flag), so an empty reply never turns into
        #    the wrapper's "这个权限我这边没开哦" fallback for a self-initiated sticker
        with qq_actions._meme_lock:
            qq_actions._last_meme_ts.clear()
        pol = copy.deepcopy(bot_permissions.load_policy(force=True))
        pol["global"]["send_sticker_library"]["enabled"] = False
        bot_permissions.save_policy(pol)

        res_blk = qq_actions.process_model_output(
            "[[QQ:meme id=1]]",
            actor_role="member",
            is_group=True,
            group_id="100200",
            bot_qq_id="999000",
            napcat_call=fake_napcat,
        )
        self.assertEqual(len(res_blk["executed"]), 0)
        self.assertEqual(res_blk["blocked"], [])
        self.assertEqual(len(res_blk["failed"]), 1)
        self.assertEqual(res_blk["failed"][0]["action"], "send_sticker_library")
        self.assertTrue(res_blk["failed"][0].get("blocked"))
        self.assertEqual(res_blk["final_text"], "")

        # 3b. Non-ASCII digit ids ("²", "①") must never raise inside the directive loop
        pol["global"]["send_sticker_library"]["enabled"] = True
        bot_permissions.save_policy(pol)
        for weird in ("²", "①", "１"):
            with qq_actions._meme_lock:
                qq_actions._last_meme_ts.clear()
            res_weird = qq_actions.process_model_output(
                f"[[QQ:meme id={weird}]] [[QQ:meme_save img={weird}]]",
                actor_role="member",
                is_group=True,
                group_id="100200",
                bot_qq_id="999000",
                napcat_call=fake_napcat,
                turn_images=[_make_png(7)],
            )
            self.assertEqual(res_weird["executed"], [])
            reasons = [f.get("reason") for f in res_weird["failed"]]
            self.assertIn("表情包库里没有这个表情", reasons)
        self.assertIsNone(sticker_library.get_sticker("²"))

        # 4. [[QQ:meme_save img=1]] collects turn_images into library as source="chat"
        #    and auto-enables by default (enabled=True, review_status="approved")
        png_chat = _make_png(42)
        res_save = qq_actions.process_model_output(
            '好图收了 [[QQ:meme_save img=1 note="可爱猫猫"]]',
            actor_role="member",
            is_group=True,
            group_id="100200",
            bot_qq_id="999000",
            napcat_call=fake_napcat,
            turn_images=[png_chat],
        )
        self.assertEqual(res_save["final_text"], "好图收了")
        self.assertEqual(len(res_save["executed"]), 1)
        self.assertEqual(res_save["executed"][0]["action"], "collect_sticker")
        saved_id = res_save["executed"][0]["sticker_id"]
        saved_entry = sticker_library.get_sticker(saved_id)
        self.assertIsNotNone(saved_entry)
        self.assertEqual(saved_entry["source"], "chat")
        self.assertEqual(saved_entry["source_chat"], "group:100200")
        self.assertEqual(saved_entry["status"], "pending")
        self.assertTrue(saved_entry["enabled"])
        self.assertEqual(saved_entry["review_status"], "approved")
        self.assertEqual(saved_entry["hint"], "可爱猫猫")
        self.assertEqual(sticker_library.count_collected_today(), 1)

        # 5. STICKER_AUTO_APPROVE_NON_ADMIN=0 opts into pending-review gating for non-admin collects
        with mock.patch.dict(os.environ, {"STICKER_AUTO_APPROVE_NON_ADMIN": "0"}):
            png_gated = _make_png(43)
            res_gated = qq_actions.process_model_output(
                '待审入库 [[QQ:meme_save img=1 note="人工审核"]]',
                actor_role="member",
                is_group=True,
                group_id="100200",
                bot_qq_id="999000",
                napcat_call=fake_napcat,
                turn_images=[png_gated],
            )
            self.assertEqual(len(res_gated["executed"]), 1)
            gated_entry = sticker_library.get_sticker(res_gated["executed"][0]["sticker_id"])
            self.assertIsNotNone(gated_entry)
            self.assertFalse(gated_entry["enabled"])
            self.assertEqual(gated_entry["review_status"], "pending")

    def test_plugin_prompt_sections_and_stability(self):
        plugin = bot_plugins.get_plugin("sticker_library")
        self.assertIsNotNone(plugin)
        settings = bot_plugins.get_settings("sticker_library")

        st = sticker_library.add_sticker_bytes(_make_png(51))["sticker"]
        sticker_library.update_sticker(
            st["id"],
            {"name": "点赞猫", "tags": ["夸奖", "点赞"], "usage": "夸对方很棒时"},
        )

        ctx_normal = {
            "is_group": True,
            "is_dm": False,
            "group_id": "100200",
            "actor_role": "member",
            "is_lurking": False,
            "is_task": False,
            "image_count": 0,
        }
        sec1 = plugin.on_prompt_sections(ctx_normal, settings)
        sec2 = plugin.on_prompt_sections(ctx_normal, settings)
        self.assertEqual(len(sec1), 1)
        self.assertIn("[表情包库]", sec1[0])
        self.assertIn("#1 点赞猫", sec1[0])
        # Same day, identical output for prompt_diet dedup
        self.assertEqual(sec1, sec2)

        # is_task=True returns empty
        ctx_task = dict(ctx_normal, is_task=True, image_count=2)
        self.assertEqual(plugin.on_prompt_sections(ctx_task, settings), [])

        # image_count=2 includes [表情包收藏] mentioning 图1~图2
        ctx_imgs = dict(ctx_normal, image_count=2)
        sec_imgs = plugin.on_prompt_sections(ctx_imgs, settings)
        self.assertEqual(len(sec_imgs), 2)
        self.assertIn("[表情包库]", sec_imgs[0])
        self.assertIn("[表情包收藏]", sec_imgs[1])
        self.assertIn("图1~图2", sec_imgs[1])


class TestVisionCallUsesBotAgyHome(_StickerTestBase):
    """BOT_AGY_HOME reaches the annotation process (docs/AGY_SPLIT_RUNBOOK.md step 1.4)."""

    def setUp(self):
        super().setUp()
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sticker_agy_home_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.user = os.path.join(self.tmp, "user")
        os.makedirs(os.path.join(self.user, ".gemini", "antigravity-cli"))
        with open(os.path.join(self.user, ".gemini", "antigravity-cli", "settings.json"), "w") as f:
            f.write('{"model":"neon"}')
        env = mock.patch.dict(os.environ, {"HOME": self.user, "USERPROFILE": self.user})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("BOT_AGY_HOME", None)
        warned = mock.patch.object(bot_env, "_BOT_AGY_HOME_WARNED", set())
        warned.start()
        self.addCleanup(warned.stop)

    def _spawned(self):
        """Return (command, env, settings.json present at spawn time, agent_md text) of the one Popen call."""
        seen = []

        def fake_popen(cmd, **kwargs):
            home = cmd[cmd.index("--gemini-dir") + 1] if "--gemini-dir" in cmd else ""
            seeded = bool(home) and os.path.isfile(os.path.join(home, "antigravity-cli", "settings.json"))
            cwd = kwargs.get("cwd") or ""
            agent_path = os.path.join(cwd, ".agents", "agents", "hajimi-sticker-annotator.md")
            agent_md = ""
            if os.path.isfile(agent_path):
                with open(agent_path, encoding="utf-8") as af:
                    agent_md = af.read()
            seen.append((cmd, kwargs["env"], seeded, agent_md))
            raise OSError("not started in tests")

        with mock.patch.object(sticker_library.subprocess, "Popen", fake_popen), \
                mock.patch.object(bot_env, "resolve_agy_bin", return_value="/bin/agy"):
            text, usage, err = sticker_library._acp_vision_call("p", [], {})
        self.assertEqual((text, usage, err), ("", None, "未找到 agy 命令或启动失败"))
        self.assertEqual(len(seen), 1)
        return seen[0]

    def test_command_is_unchanged_when_disabled(self):
        for value in (None, "", "relative/ignored"):
            os.environ.pop("BOT_AGY_HOME", None)
            if value is not None:
                os.environ["BOT_AGY_HOME"] = value
            with mock.patch("sys.stderr"):
                cmd, _, _, agent_md = self._spawned()
            self.assertEqual(cmd, ["/bin/agy", "acp", "--agent", "hajimi-sticker-annotator"])
            self.assertIn("excludeDefaultComponents: true", agent_md)
            self.assertIn("inheritMcp: false", agent_md)
            self.assertIn("tools: []", agent_md)
            self.assertIn("subagent: false", agent_md)
            self.assertIn("hidden: true", agent_md)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["user"])
        self.assertEqual(os.listdir(self.user), [".gemini"])

    def test_command_and_seeded_settings_when_enabled(self):
        os.environ["BOT_AGY_HOME"] = "~/.gemini-hajimi"
        cmd, env, seeded, agent_md = self._spawned()
        self.assertEqual(
            cmd,
            [
                "/bin/agy",
                "acp",
                "--gemini-dir",
                os.path.join(self.user, ".gemini-hajimi"),
                "--agent",
                "hajimi-sticker-annotator",
            ],
        )
        self.assertNotIn("BOT_AGY_HOME", env)
        self.assertTrue(seeded, "settings.json must exist before agy first starts in the new root")
        self.assertIn("name: hajimi-sticker-annotator", agent_md)

    def test_ensure_home_failure_logs_without_leaking_path(self):
        import io

        blocked = os.path.join(self.user, "blocked-file")
        with open(blocked, "w") as f:
            f.write("x")
        os.environ["BOT_AGY_HOME"] = blocked
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            self._spawned()
        self.assertIn("agy home setup failed", err.getvalue())
        self.assertNotIn(self.tmp, err.getvalue())


class TestStickerIndexResilience(_StickerTestBase):
    def test_corrupt_index_is_backed_up_before_overwrite(self):
        res = sticker_library.add_sticker_bytes(_make_png(1))
        self.assertTrue(res["created"])
        index_path = os.path.join(self.lib_dir, "index.json")
        with open(index_path, "w", encoding="utf-8") as f:
            f.write("{ this is not json")
        sticker_library._cache_key = None
        sticker_library._cache_data = None

        # Reads degrade to an empty library instead of raising
        self.assertEqual(sticker_library.list_stickers(), [])

        # The next write keeps a copy of the unreadable file instead of silently wiping it
        res2 = sticker_library.add_sticker_bytes(_make_png(2))
        self.assertTrue(res2["ok"])
        backups = [n for n in os.listdir(self.lib_dir) if n.startswith("index.json.corrupt-")]
        self.assertEqual(len(backups), 1)
        with open(os.path.join(self.lib_dir, backups[0]), encoding="utf-8") as f:
            self.assertEqual(f.read(), "{ this is not json")
        self.assertEqual(len(sticker_library.list_stickers()), 1)

    def test_parse_sid_rejects_non_ascii_digits(self):
        for bad in ("²", "①", "１２", "-1", "0", "", "1.5", None, True):
            self.assertIsNone(sticker_library._parse_sid(bad), repr(bad))
        self.assertEqual(sticker_library._parse_sid("12"), 12)
        self.assertEqual(sticker_library._parse_sid(7), 7)

    def test_non_admin_review_gating_and_auto_approve_override(self):
        # Default: chat collection auto-enables (enabled=True, review_status="approved")
        res_default = sticker_library.add_sticker_bytes(
            _make_png(63), source="chat", source_chat="group:100200", actor_role="member"
        )
        self.assertTrue(res_default["ok"])
        self.assertTrue(res_default["sticker"]["enabled"])
        self.assertEqual(res_default["sticker"]["review_status"], "approved")

        # Opt-in gating: STICKER_AUTO_APPROVE_NON_ADMIN=0 puts non-admin chat collects in pending review
        with mock.patch.dict(os.environ, {"STICKER_AUTO_APPROVE_NON_ADMIN": "0"}):
            res_member = sticker_library.add_sticker_bytes(
                _make_png(61), source="chat", source_chat="group:100200", actor_role="member"
            )
            self.assertTrue(res_member["ok"])
            st_m = res_member["sticker"]
            self.assertFalse(st_m["enabled"])
            self.assertEqual(st_m["review_status"], "pending")
            # Pending review sticker is excluded from catalog & find_sticker even if annotated
            sticker_library.update_sticker(
                st_m["id"],
                {"name": "待审图", "tags": ["待审"], "enabled": False, "review_status": "pending"},
            )
            self.assertIsNone(sticker_library.find_sticker("待审"))
            self.assertFalse(any("待审图" in line for line in sticker_library.build_catalog_lines(limit=10)))

            # Admin chat collection is still immediately approved when gating is on
            res_admin = sticker_library.add_sticker_bytes(
                _make_png(62), source="chat", source_chat="group:100200", actor_role="admin"
            )
            self.assertTrue(res_admin["ok"])
            self.assertTrue(res_admin["sticker"]["enabled"])
            self.assertEqual(res_admin["sticker"]["review_status"], "approved")

    def test_decompression_bomb_and_corrupt_image_rejected(self):
        def _png_header_only(width: int, height: int, idat_bytes: bytes = b"") -> bytes:
            def _chunk(ctype: bytes, data: bytes) -> bytes:
                return (
                    struct.pack(">I", len(data))
                    + ctype
                    + data
                    + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
                )

            ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
            return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat_bytes) + _chunk(b"IEND", b"")

        # 1. Single-edge oversize PNG header (5000x100 > MAX_IMAGE_DIM)
        bomb_edge = _png_header_only(5000, 100)
        res_edge = sticker_library.add_sticker_bytes(bomb_edge)
        self.assertFalse(res_edge["ok"])
        self.assertFalse(res_edge["created"])

        # 2. Pixel-count bomb within edge limit (4096x4096 = 16,777,216 > MAX_IMAGE_PIXELS=16,000,000)
        bomb_pixels = _png_header_only(4096, 4096)
        res_pix = sticker_library.add_sticker_bytes(bomb_pixels)
        self.assertFalse(res_pix["ok"])
        self.assertFalse(res_pix["created"])

        # 3. Truncated / corrupt PNG header rejected
        corrupt_hdr = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00"
        res_hdr = sticker_library.add_sticker_bytes(corrupt_hdr)
        self.assertFalse(res_hdr["ok"])
        self.assertFalse(res_hdr["created"])

        # 4. Valid 16x16 IHDR with corrupt IDAT payload rejected when Pillow is installed
        corrupt_idat = _png_header_only(16, 16, b"not-valid-zlib-stream")
        if sticker_library.Image is not None:
            res_idat = sticker_library.add_sticker_bytes(corrupt_idat)
            self.assertFalse(res_idat["ok"])
            self.assertFalse(res_idat["created"])

        # None of the rejected inputs persisted files or index items
        self.assertEqual(sticker_library.list_stickers(), [])
        fdir = os.path.join(self.lib_dir, "files")
        if os.path.isdir(fdir):
            self.assertEqual(os.listdir(fdir), [])

    def test_symlink_and_path_traversal_rejected(self):
        # Traversal / malformed filenames rejected directly
        for bad_name in ("../outside.png", "/etc/passwd", "sub/1.png", "..\\outside.png", "1.png\x00.jpg", ""):
            self.assertIsNone(sticker_library._safe_sticker_file_path(bad_name, allow_missing=True), repr(bad_name))

        # Add a real sticker first
        st = sticker_library.add_sticker_bytes(_make_png(71))["sticker"]
        fdir = os.path.join(self.lib_dir, "files")
        outside_path = os.path.join(os.path.dirname(self.lib_dir), "outside_secret.png")
        with open(outside_path, "wb") as f:
            f.write(_make_png(72))

        # Symlink inside files/ pointing outside MUST be rejected
        if hasattr(os, "symlink"):
            link_name = "999_evil.png"
            link_path = os.path.join(fdir, link_name)
            try:
                os.symlink(outside_path, link_path)
            except OSError:
                link_path = ""
            if link_path:
                self.assertIsNone(sticker_library._safe_sticker_file_path(link_name, base_dir=fdir))
                self.assertEqual(sticker_library._read_safe_image_file(link_name, base_dir=fdir), (None, ""))

                # Even if index.json is tampered to reference the symlink or a traversal path, read_sticker_image fails closed
                idx_path = os.path.join(self.lib_dir, "index.json")
                with open(idx_path, "r", encoding="utf-8") as f:
                    disk = json.load(f)
                disk["items"][0]["file"] = link_name
                with open(idx_path, "w", encoding="utf-8") as f:
                    json.dump(disk, f, ensure_ascii=False)
                with sticker_library._cache_lock:
                    sticker_library._cache_key = None
                    sticker_library._cache_data = None
                self.assertEqual(sticker_library.read_sticker_image(st["id"]), (None, ""))

                disk["items"][0]["file"] = "../outside_secret.png"
                with open(idx_path, "w", encoding="utf-8") as f:
                    json.dump(disk, f, ensure_ascii=False)
                with sticker_library._cache_lock:
                    sticker_library._cache_key = None
                    sticker_library._cache_data = None
                self.assertEqual(sticker_library.read_sticker_image(st["id"]), (None, ""))


if __name__ == "__main__":
    unittest.main()
