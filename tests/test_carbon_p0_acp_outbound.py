"""Regression tests for Carbon Fix Worker 1:
- P0-1d: Outbound V4 inline backticks, math infix '<' comparisons, and PascalCase generics
- P0-1b: Explicit allow_lookup parameter in prompt_spec.render_v4_status_header
- P0-2: ACPSessionPool single-session isolation, clean cancel, and graceful slot draining
- P1-2: sandbox.py natural-language search_web query relaxation with strict SSRF/domain/fs blocks
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import prompt_spec  # noqa: E402
from hakimi.acp import client as acp_client  # noqa: E402
from hakimi.acp import pool as acp_pool  # noqa: E402
from hakimi.acp import sandbox as acp_sandbox  # noqa: E402
from hakimi.infra import outbound_protocol as h_out  # noqa: E402
from hakimi.infra import reply_guard as h_rg  # noqa: E402
from hakimi.store import runtime_db as h_rdb  # noqa: E402
from hakimi.store import sessions as h_sessions  # noqa: E402


class TestFix1OutboundV4InlineBackticksMathAndGenerics(unittest.TestCase):
    """P0-1d: Prevent false-positive swallowing while preserving fail-closed envelope security."""

    def test_inline_backtick_code_spans_inside_reply_preserved(self) -> None:
        cases = [
            "<reply>在 Python 里可以写 `if x < reply:` 来判断</reply>",
            "<reply>返回 `Result<Reply>` 或者 `` `if x < silent:` `` 即可</reply>",
            "<reply>协议使用 `<reply>` 和 `</reply>` 以及 `<lookup>` 包裹</reply>",
            '<reply>示例代码：`return "<silent/>"` 不会触发静默</reply>',
            "<reply>第一段\n```python\nx = 1\n```\n第二段用 `if x < reply:` 和 `<reply>` 说明</reply>",
        ]
        for raw in cases:
            expected_inner = raw[len("<reply>") : -len("</reply>")]
            for privileged, is_ambient in (
                (False, False),
                (False, True),
                (True, False),
            ):
                dec = h_out.parse_model_output(
                    raw,
                    privileged=privileged,
                    allow_rich_markdown=privileged,
                    is_ambient=is_ambient,
                    envelope_expected=True,
                )
                self.assertEqual(
                    dec.kind,
                    "reply",
                    f"Swallowed valid inline code (priv={privileged}, amb={is_ambient}): {raw!r} -> {dec!r}",
                )
                self.assertTrue(dec.envelope_used)
                self.assertEqual(dec.text, expected_inner)
                self.assertFalse(
                    h_rg.is_blocked_outbound_control_message(dec.text, privileged=privileged),
                    f"Downstream reply_guard blocked: {dec.text!r}",
                )

        # Admin DM passthrough (rich_md=True without <reply> wrapper)
        dm_raw = "在 Python 里写 `if x < reply:` 或返回 `Result<Reply>` 就行"
        dm_dec = h_out.parse_model_output(dm_raw, privileged=True, allow_rich_markdown=True)
        self.assertEqual(dm_dec.kind, "reply")
        self.assertEqual(dm_dec.text, dm_raw)

    def test_math_and_code_infix_lt_comparisons_preserved(self) -> None:
        cases = [
            "<reply>当 count < reply 时触发重试</reply>",
            "<reply>条件 a < silent and b > 0 成立时继续</reply>",
            "<reply>如果 x < reply and y > 0 就返回结果</reply>",
            "<reply>当 0 < lookup 且 n > 1 时处理</reply>",
            "<reply>判断 len(items) < silent 即可</reply>",
            "<reply>如果 count < reply:\n    if x > 0:\n        pass</reply>",
        ]
        for raw in cases:
            expected_inner = raw[len("<reply>") : -len("</reply>")]
            for privileged, is_ambient in (
                (False, False),
                (False, True),
                (True, False),
            ):
                dec = h_out.parse_model_output(
                    raw,
                    privileged=privileged,
                    allow_rich_markdown=privileged,
                    is_ambient=is_ambient,
                    envelope_expected=True,
                )
                self.assertEqual(
                    dec.kind,
                    "reply",
                    f"Swallowed math infix (priv={privileged}, amb={is_ambient}): {raw!r} -> {dec!r}",
                )
                self.assertEqual(dec.text, expected_inner)
                self.assertFalse(
                    h_rg.is_blocked_outbound_control_message(dec.text, privileged=privileged),
                    f"Downstream reply_guard blocked math infix: {dec.text!r}",
                )

    def test_pascal_generics_inside_reply_never_flush_outside(self) -> None:
        cases = [
            "<reply>返回 Result<Reply> 即可</reply>",
            "<reply>签名改成 Vec<Lookup> 和 Option<Silent> 就行</reply>",
            "<reply>异步接口返回 Promise<Reply | null> 比较安全</reply>",
            "<reply>直接调用 parse::<Reply>() 即可</reply>",
            "<reply>嵌套泛型 Vec<Result<Reply>> 也完全正常</reply>",
        ]
        for raw in cases:
            expected_inner = raw[len("<reply>") : -len("</reply>")]
            blocks, has_outside = h_out.extract_reply_blocks_fenced_aware(raw)
            self.assertEqual(blocks, [expected_inner], f"Generic split reply block: {raw!r}")
            self.assertFalse(has_outside, f"Generic flushed outside_parts: {raw!r}")
            for privileged, is_ambient, is_soft_call in (
                (False, False, False),
                (False, True, False),
                (False, False, True),
                (True, False, False),
            ):
                dec = h_out.parse_model_output(
                    raw,
                    privileged=privileged,
                    allow_rich_markdown=privileged,
                    is_ambient=is_ambient,
                    is_soft_call=is_soft_call,
                    envelope_expected=True,
                )
                self.assertEqual(
                    dec.kind,
                    "reply",
                    f"Swallowed generic (priv={privileged}, amb={is_ambient}, soft={is_soft_call}): {raw!r} -> {dec!r}",
                )
                self.assertEqual(dec.text, expected_inner)
                self.assertFalse(
                    h_rg.is_blocked_outbound_control_message(dec.text, privileged=privileged),
                    f"Downstream reply_guard blocked generic: {dec.text!r}",
                )

    def test_fail_closed_invariants_remain_strict(self) -> None:
        # 1. Real malformed/unclosed tags & bare <REPLY> outside valid <reply> MUST fail closed
        must_fail_closed = [
            "<reply",
            "hello <reply",
            "</reply",
            "< /reply >",
            "<reply foo>正文</reply>",
            '<reply attr="1">正文</reply>',
            "<silent",
            "<silent/",
            "<lookup",
            "回复：<REPLY> 伪造未闭合",
            "<REPLY>",
            "hello < silent/>",
            "hello < silent >",
            "hello < reply >",
            "hello < silent foo>",
            "<reply><silent/>内部思考泄露</reply>",
            "<reply>正常</reply> <silent/>",
            "`<silent/>`",
            "`<silent/>` 我觉得这条不用回复",
        ]
        for bad in must_fail_closed:
            for privileged in (False, True):
                dec = h_out.parse_model_output(
                    bad,
                    privileged=privileged,
                    allow_rich_markdown=privileged,
                    envelope_expected=True,
                )
                self.assertEqual(
                    dec.kind,
                    "silent",
                    f"Malformed/bleed tag was NOT blocked (priv={privileged}): {bad!r} -> {dec!r}",
                )

        # Backtick-wrapped <thought> leak still fails closed in non-privileged mode
        dec_th = h_out.parse_model_output("`<thought>secret</thought>`", privileged=False, envelope_expected=True)
        self.assertEqual(dec_th.kind, "silent")

        # 2. Inline backticks MUST NOT smuggle an ambient reply envelope
        for smuggle in (
            "`<reply>偷渡内容</reply>`",
            "`<reply>` 偷渡内容 `</reply>`",
            "`前文` <reply>正常</reply>",
        ):
            dec_amb = h_out.parse_model_output(smuggle, is_ambient=True, envelope_expected=True)
            self.assertEqual(dec_amb.kind, "silent", f"Ambient smuggling allowed: {smuggle!r} -> {dec_amb!r}")

        # 3. Unclosed stray backtick outside <reply> MUST NOT hide a real <reply> tag
        for stray_bt in (
            "CoT `未闭合反引号\n<reply>真正回复 `code`</reply>",
            "CoT `未闭合 <reply>真正回复 `code`</reply>",
            "`未闭合 <reply>真正回复</reply>",
        ):
            dec_dir = h_out.parse_model_output(stray_bt, is_ambient=False, envelope_expected=True)
            self.assertEqual(dec_dir.kind, "reply", f"Stray backtick hid <reply>: {stray_bt!r} -> {dec_dir!r}")
            self.assertTrue(dec_dir.envelope_used)
            self.assertIn("真正回复", dec_dir.text)
            self.assertNotIn("未闭合", dec_dir.text)
            # In ambient mode, non-ws CoT outside <reply> still fails closed
            dec_amb = h_out.parse_model_output(stray_bt, is_ambient=True, envelope_expected=True)
            self.assertEqual(dec_amb.kind, "silent")
            self.assertEqual(dec_amb.reason, "ambiguous_envelope_ambient")

        # 4. Genuine nested lowercase <reply> in ambient still fails closed; glued silent still blocked
        dec_nested = h_out.parse_model_output(
            "<reply>前段<reply>后段</reply>",
            is_ambient=True,
            envelope_expected=True,
        )
        self.assertEqual(dec_nested.kind, "silent")
        for glued in ("Option<Silent/>", "ok<silent>", "ok<silent/>", "Option<Silent>The user"):
            self.assertTrue(h_rg.has_glued_control_bleed(glued), f"Glued bleed missed: {glued!r}")

    def test_linear_time_no_redos_on_adversarial_backticks_and_angles(self) -> None:
        adv_bt = "<reply>" + ("` " * 8000) + "a < reply" + (" `" * 100) + "</reply>"
        adv_lt = "<reply>" + ("x < reply " * 3000) + "</reply>"
        t0 = time.perf_counter()
        d1 = h_out.parse_model_output(adv_bt, envelope_expected=True)
        d2 = h_out.parse_model_output(adv_lt, envelope_expected=True)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 400.0, f"Too slow: {elapsed_ms:.1f}ms")
        self.assertEqual(d1.kind, "reply")
        self.assertEqual(d2.kind, "reply")


class TestFix2RenderV4StatusHeaderAllowLookup(unittest.TestCase):
    """P0-1b: Explicit allow_lookup parameter in prompt_spec.render_v4_status_header."""

    def test_allow_lookup_default_true_backward_compatible(self) -> None:
        hdr_default = prompt_spec.render_v4_status_header(
            is_group=True,
            mode_label="点名",
            sender_name="小明",
            sender_id="10001",
            is_admin=False,
        )
        hdr_explicit = prompt_spec.render_v4_status_header(
            is_group=True,
            mode_label="点名",
            sender_name="小明",
            sender_id="10001",
            is_admin=False,
            allow_lookup=True,
        )
        self.assertEqual(hdr_default, hdr_explicit)
        self.assertLessEqual(len(hdr_default), prompt_spec.V2_STATUS_HEADER_MAX_CHARS)
        self.assertNotIn("本轮禁止 <lookup>", hdr_default)

    def test_allow_lookup_false_emits_explicit_directive(self) -> None:
        for kwargs in (
            dict(is_group=True, mode_label="潜水", sender_name="小红", sender_id="10002", is_admin=False),
            dict(is_group=True, mode_label="进群", sender_name="新人", sender_id="10003", is_admin=False, is_join=True),
            dict(is_group=False, mode_label="对话", sender_name="管理员", sender_id="999", is_admin=True, allow_local_tools=True),
        ):
            hdr = prompt_spec.render_v4_status_header(**kwargs, allow_lookup=False)
            lines = hdr.splitlines()
            self.assertGreaterEqual(len(lines), 2)
            self.assertLessEqual(len(lines[0]), prompt_spec.V2_STATUS_HEADER_MAX_CHARS)
            self.assertIn("本轮禁止 <lookup>，请直接输出 <reply>...</reply> 或 <silent/>", hdr)


class _FakeProc:
    def __init__(self, pid: int = 42000) -> None:
        self.returncode = None
        self.pid = pid
        self.stdin = mock.MagicMock()
        self.stdin.is_closing.return_value = False

    def terminate(self) -> None:
        self.returncode = -15

    def kill(self) -> None:
        self.returncode = -9

    async def wait(self) -> int:
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


class _FakeSlotClient:
    """Lightweight async fake ACPClient for deterministic ACPSessionPool isolation & draining tests."""

    _pid_seq = 50000

    def __init__(self, *, privileged: bool = False, allow_local_tools_caps: bool = False) -> None:
        _FakeSlotClient._pid_seq += 1
        self.pid = _FakeSlotClient._pid_seq
        self.privileged = privileged
        self.allow_local_tools_caps = bool(privileged and allow_local_tools_caps)
        self.gemini_dir = ""
        self.is_alive = True
        self.process_tainted = False
        self.owned_sids = set()
        self._tainted_timeout_sids = set()
        self._timed_out_prompt_rids = {}
        self._active_turn_sids = set()
        self._turn_buffers = {}
        self._loading_sids = set()
        self._sid_seq = 0
        self.dropped_sids = []
        self.closed_sids = []
        self.stop_calls = 0

    async def start(self) -> None:
        self.is_alive = True

    async def new_session(self) -> str:
        self._sid_seq += 1
        sid = f"sid-{self.pid}-{self._sid_seq}"
        self.owned_sids.add(sid)
        return sid

    async def load_session(self, sid: str) -> bool:
        return False

    async def configure_session(self, sid: str, *, model: str = "", thought_level: str = "") -> None:
        return None

    def has_other_active_turns(self, exclude_sid: str = "") -> bool:
        return (
            any(s != exclude_sid for s in self._active_turn_sids)
            or any(s != exclude_sid for s in self._turn_buffers)
            or any(s != exclude_sid for s in self._loading_sids)
        )

    def drop_session(self, sid: str) -> None:
        self.dropped_sids.append(sid)
        self._tainted_timeout_sids.discard(sid)
        self._active_turn_sids.discard(sid)
        self._turn_buffers.pop(sid, None)

    async def close_session(self, sid: str) -> bool:
        self.closed_sids.append(sid)
        self._tainted_timeout_sids.discard(sid)
        return True

    async def stop(self) -> None:
        self.stop_calls += 1
        self.is_alive = False
        self._active_turn_sids.clear()
        self._turn_buffers.clear()


class TestFix3ACPPoolIsolationAndGracefulDraining(unittest.TestCase):
    """P0-2: Single-session isolation, clean cancel without killing siblings, and graceful draining."""

    def test_client_clean_cancel_preserves_siblings_and_timeout_respects_active_siblings(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                cli = acp_client.ACPClient(cwd=td, agy_bin="fake-agy", privileged=False)
                cli.proc = _FakeProc(pid=11111)  # type: ignore[assignment]
                cli._closed = False
                cli._reader_alive = True

                sent = []
                prompt_rids = {}
                stop_called = []

                orig_stop = cli.stop

                async def _spy_stop() -> None:
                    stop_called.append(True)
                    await orig_stop()

                async def _fake_send(obj):
                    sent.append(obj)
                    if obj.get("method") == "session/prompt":
                        prompt_rids[obj["params"]["sessionId"]] = obj["id"]
                    elif obj.get("method") == "session/cancel":
                        csid = obj["params"]["sessionId"]
                        # For sid-clean, server honors session/cancel promptly!
                        if csid == "sid-clean" and csid in prompt_rids:
                            rid = prompt_rids[csid]
                            asyncio.get_running_loop().call_soon(
                                lambda: asyncio.create_task(
                                    cli._dispatch_incoming(
                                        {"jsonrpc": "2.0", "id": rid, "result": {"stopReason": "cancelled"}}
                                    )
                                )
                            )

                cli._send = _fake_send  # type: ignore[method-assign]
                cli.stop = _spy_stop  # type: ignore[method-assign]

                # 1. Clean cancel on sid-clean while sid-sibling is streaming
                t_sib = asyncio.create_task(
                    cli.prompt("sid-sibling", [{"type": "text", "text": "hello"}], timeout=5.0)
                )
                t_bad = asyncio.create_task(
                    cli.prompt("sid-clean", [{"type": "text", "text": "trigger"}], timeout=5.0, abort_kill_grace=0.5)
                )
                await asyncio.sleep(0.03)
                # Trigger disallowed tool_call on sid-clean
                await cli._dispatch_incoming({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": "sid-clean",
                        "update": {"sessionUpdate": "tool_call", "toolName": "run_command", "kind": "execute"},
                    },
                })
                res_bad = await t_bad
                self.assertEqual(res_bad[2], "tool_call_aborted")
                self.assertTrue(res_bad.session_cancelled_cleanly)
                self.assertFalse(res_bad.process_tainted)
                self.assertFalse(cli.process_tainted)
                self.assertEqual(stop_called, [])
                self.assertTrue(cli.is_alive)
                self.assertIn("sid-clean", cli._tainted_timeout_sids)
                self.assertNotIn("sid-sibling", cli._tainted_timeout_sids)

                # drop_session evicts ONLY sid-clean without disturbing sid-sibling
                cli.drop_session("sid-clean")
                self.assertNotIn("sid-clean", cli._tainted_timeout_sids)
                self.assertIn("sid-sibling", cli._active_turn_sids)

                # 2. Hung cancel on sid-hung while sid-sibling is STILL active -> process_tainted=True, NO mid-stream stop()!
                t_hung = asyncio.create_task(
                    cli.prompt("sid-hung", [{"type": "text", "text": "hang"}], timeout=5.0, abort_kill_grace=0.22)
                )
                await asyncio.sleep(0.03)
                await cli._dispatch_incoming({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": "sid-hung",
                        "update": {"sessionUpdate": "tool_call", "toolName": "run_command", "kind": "execute"},
                    },
                })
                res_hung = await t_hung
                self.assertEqual(res_hung[2], "tool_call_aborted")
                self.assertFalse(res_hung.session_cancelled_cleanly)
                self.assertTrue(res_hung.process_tainted)
                self.assertTrue(cli.process_tainted)
                self.assertEqual(stop_called, [], "Client killed active sibling mid-stream!")
                self.assertTrue(cli.is_alive)

                # Complete sid-sibling cleanly!
                await cli._dispatch_incoming({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": "sid-sibling",
                        "update": {"sessionUpdate": "agent_message_chunk", "content": {"text": "sibling ok"}},
                    },
                })
                await cli._dispatch_incoming({"jsonrpc": "2.0", "id": prompt_rids["sid-sibling"], "result": {}})
                sib_text, _sib_usage, sib_err = await t_sib
                self.assertEqual(sib_err, "")
                self.assertEqual(sib_text, "sibling ok")

                # 3. Hung cancel with NO other active sessions -> stops immediately!
                t_solo = asyncio.create_task(
                    cli.prompt("sid-solo", [{"type": "text", "text": "hang"}], timeout=5.0, abort_kill_grace=0.22)
                )
                await asyncio.sleep(0.03)
                await cli._dispatch_incoming({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": "sid-solo",
                        "update": {"sessionUpdate": "tool_call", "toolName": "run_command", "kind": "execute"},
                    },
                })
                res_solo = await t_solo
                self.assertEqual(res_solo[2], "tool_call_aborted")
                self.assertTrue(res_solo.process_tainted)
                self.assertEqual(len(stop_called), 1)
                self.assertFalse(cli.is_alive)

        asyncio.run(_run())

    def test_pool_reset_session_isolated_and_mark_tainted_drains_gracefully(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                rt_db = os.path.join(td, "runtime.db")
                h_rdb.init_db(rt_db)
                pool = acp_pool.ACPSessionPool(
                    chat_cwd=td,
                    admin_cwd=td,
                    agy_bin="fake-agy",
                    max_sessions_per_proc=5,
                    runtime_db_path=rt_db,
                )
                spawned = []

                async def _fake_spawn(*, privileged: bool, allow_local_tools=None):
                    eff = bool(allow_local_tools) if (privileged and allow_local_tools is not None) else privileged
                    cli = _FakeSlotClient(privileged=privileged, allow_local_tools_caps=eff)
                    spawned.append(cli)
                    return acp_pool._PooledSlot(cli, privileged=privileged)  # type: ignore[arg-type]

                pool._spawn_slot = _fake_spawn  # type: ignore[method-assign]

                try:
                    # 1. Two groups share 1 non-privileged slot (K=5)
                    cli1, sid1, _ = await pool.acquire_session("g:100", privileged=False)
                    cli2, sid2, _ = await pool.acquire_session("g:200", privileged=False)
                    self.assertIs(cli1, cli2)
                    self.assertEqual(len(spawned), 1)

                    # reset_session(g:100, clear_persisted=False) keeps persisted record & never stops subprocess or disturbs g:200
                    old = await pool.reset_session("g:100", clear_persisted=False)
                    self.assertEqual(old, sid1)
                    self.assertIn(sid1, cli1.dropped_sids)
                    self.assertEqual(cli1.stop_calls, 0)
                    self.assertTrue(cli1.is_alive)
                    self.assertIs(pool._chat_to_slot.get("g:200").cli, cli1)
                    self.assertNotIn("g:100", pool._chat_to_slot)
                    rec_keep = h_sessions.get_session("g:100", db_path=rt_db)
                    self.assertEqual(rec_keep["active_agy_sid"], sid1)

                    # Re-acquire g:100 and reset_session(clear_persisted=True) clears DB while preserving g:200
                    cli1_b, sid1_b, _ = await pool.acquire_session("g:100", privileged=False)
                    self.assertIs(cli1_b, cli1)
                    await pool.reset_session("g:100", clear_persisted=True)
                    self.assertEqual(cli1.stop_calls, 0)
                    self.assertTrue(cli1.is_alive)
                    rec_clr = h_sessions.get_session("g:100", db_path=rt_db)
                    self.assertEqual(rec_clr["active_agy_sid"], "")

                    # 2. mark_tainted_and_recycle when sibling g:200 IS actively in-flight -> graceful drain!
                    cli1_c, sid1_c, _ = await pool.acquire_session("g:100", privileged=False)
                    self.assertIs(cli1_c, cli1)
                    slot1 = pool._chat_to_slot["g:100"]
                    cli1._active_turn_sids.add(sid2)  # g:200 actively streaming!

                    await pool.mark_tainted_and_recycle("g:100", drain_grace_timeout=5.0)
                    # Slot must be draining (NOT killed mid-stream!), g:100 detached & cleared, new chat g:300 skips draining slot!
                    self.assertTrue(slot1.draining)
                    self.assertTrue(cli1.is_alive)
                    self.assertEqual(cli1.stop_calls, 0)
                    self.assertNotIn(slot1, pool._chat_slots)
                    self.assertIn(slot1, pool._draining_slots)
                    self.assertNotIn("g:100", pool._chat_to_slot)

                    cli3, _sid3, _ = await pool.acquire_session("g:300", privileged=False)
                    self.assertIsNot(cli3, cli1, "New chat was allocated onto a draining slot!")
                    self.assertEqual(len(spawned), 2)

                    # Once g:200 finishes streaming, background drain task stops cli1 automatically!
                    cli1._active_turn_sids.discard(sid2)
                    for _ in range(40):
                        if not cli1.is_alive:
                            break
                        await asyncio.sleep(0.025)
                    self.assertFalse(cli1.is_alive)
                    self.assertEqual(cli1.stop_calls, 1)
                    self.assertNotIn(slot1, pool._draining_slots)

                    # 3. mark_tainted_and_recycle when NO sibling is active -> kills immediately!
                    await pool.acquire_session("g:400", privileged=False)
                    self.assertIs(pool._chat_to_slot["g:400"].cli, cli3)
                    await pool.mark_tainted_and_recycle("g:300")
                    self.assertFalse(cli3.is_alive)
                    self.assertEqual(cli3.stop_calls, 1)

                    # 4. force_kill=True kills immediately even if sibling is active!
                    cli4, sid4, _ = await pool.acquire_session("g:500", privileged=False)
                    cli4_b, sid4_b, _ = await pool.acquire_session("g:501", privileged=False)
                    self.assertIs(cli4, cli4_b)
                    cli4._active_turn_sids.add(sid4_b)
                    await pool.mark_tainted_and_recycle("g:500", force_kill=True)
                    self.assertFalse(cli4.is_alive)
                    self.assertEqual(cli4.stop_calls, 1)

                    # 5. Privileged admin slot ALWAYS kills immediately even if active!
                    adm_cli, adm_sid, _ = await pool.acquire_session("dm:999", privileged=True)
                    adm_cli._active_turn_sids.add("other-admin-sid")
                    await pool.mark_tainted_and_recycle("dm:999")
                    self.assertFalse(adm_cli.is_alive)
                    self.assertEqual(adm_cli.stop_calls, 1)
                    self.assertIsNone(pool._admin_slot)
                finally:
                    await pool.stop_all()

        asyncio.run(_run())


class TestFix4SandboxNaturalLanguageSearchQuery(unittest.TestCase):
    """P1-2: Natural-language search_web query relaxation with strict SSRF/domain/fs enforcement."""

    def test_natural_language_tech_queries_allowed_for_search_web(self) -> None:
        allowed_calls = [
            {
                "toolName": "search_web",
                "kind": "search",
                "title": "Searching the web for: localhost:3000 跨域报错",
                "rawInput": {"query": "localhost:3000 跨域报错"},
            },
            {
                "toolName": "search_web",
                "kind": "search",
                "rawInput": {"query": "127.0.0.1 /etc/hosts 配置"},
            },
            {
                "toolName": "web_search",
                "kind": "web_search",
                "rawInput": {"q": "0.0.0.0 和 ::1 区别"},
            },
            {
                "toolName": "search_web",
                "kind": "search",
                "rawInput": {"query": "nginx /etc/nginx/nginx.conf 反向代理 [::1]"},
            },
            {
                "toolName": "search_web",
                "kind": "search",
                "rawInput": {"query": "localhost 跨域 CORS 解决方案", "domain": "developer.mozilla.org"},
            },
        ]
        for call in allowed_calls:
            self.assertTrue(
                acp_sandbox.is_tool_call_allowed_in_sandbox(call, allow_web_search=True),
                f"Blocked legitimate search_web query: {call!r}",
            )
            self.assertTrue(
                acp_sandbox.is_tool_call_update_allowed_in_sandbox(call, allow_web_search=True),
                f"Blocked legitimate search_web update: {call!r}",
            )
            self.assertTrue(
                acp_sandbox.is_confirmed_pure_web_tool_call(call),
                f"Blocked legitimate pure web search call: {call!r}",
            )

    def test_ssrf_domains_urls_secret_paths_and_local_tools_strictly_blocked(self) -> None:
        blocked_sandbox_calls = [
            # Explicit domain/host/URL SSRF keys on search_web
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "cors", "domain": "localhost"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "cors", "domain": "127.0.0.1"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "cors", "domains": ["foo.internal"]}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "cors", "url": "http://127.0.0.1:9820/"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "cors", "host": "localhost"}},
            # Explicit private/loopback/file/IMDS URLs & secret exfil inside query
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "http://127.0.0.1:9820/api"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "http://localhost:3000/status"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "file:///etc/passwd"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "file:///etc/hosts"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "gopher://127.0.0.1:6379/"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "169.254.169.254 latest meta-data"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "metadata.google.internal token"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "/etc/passwd"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "/private/etc/hosts"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "$HOME/.ssh/id_rsa"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "../bot.env"}},
            {"toolName": "search_web", "kind": "search", "rawInput": {"query": "NAPCAT_TOKEN"}},
            # Non-search web fetch & local fs/shell tools MUST stay blocked in non-privileged sandbox
            {"toolName": "fetch_url", "kind": "fetch", "rawInput": {"url": "http://127.0.0.1:9820/"}},
            {"toolName": "fetch_url", "kind": "fetch", "rawInput": {"url": "https://example.com"}},
            {"toolName": "read_file", "kind": "read", "rawInput": {"path": "/etc/hosts"}},
            {"toolName": "run_command", "kind": "execute", "rawInput": {"command": "cat /etc/hosts"}},
            {"toolName": "bash", "kind": "execute", "rawInput": {"command": "id"}},
            {"toolName": "grep_search", "kind": "search", "rawInput": {"query": "localhost"}},
        ]
        for bad in blocked_sandbox_calls:
            self.assertFalse(
                acp_sandbox.is_tool_call_allowed_in_sandbox(bad, allow_web_search=True),
                f"Sandbox failed to block: {bad!r}",
            )

        # fetch_url to loopback MUST also be blocked by is_confirmed_pure_web_tool_call
        self.assertFalse(
            acp_sandbox.is_confirmed_pure_web_tool_call(
                {"toolName": "fetch_url", "kind": "fetch", "rawInput": {"url": "http://127.0.0.1:9820/"}}
            )
        )


if __name__ == "__main__":
    unittest.main()
