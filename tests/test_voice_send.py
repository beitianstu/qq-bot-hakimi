#!/usr/bin/env python3
"""Isolated unit & E2E tests for MP3/WAV -> QQ Voice (OneBot v11 record) sending interface."""
from __future__ import annotations

import base64
import http.client
import http.server
import json
import os
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

import bot_env  # noqa: E402,F401
import bot_permissions  # noqa: E402,F401
import bot_plugins  # noqa: E402,F401
from hakimi.daemons import core as hakimi_core  # noqa: E402
from hakimi.infra import http as hakimi_http  # noqa: E402
from hakimi.qq import actions as hakimi_actions  # noqa: E402
from hakimi.qq import onebot as hakimi_onebot  # noqa: E402
from hakimi.store import messages as store_msgs  # noqa: E402
from hakimi.store import tokens as store_tokens  # noqa: E402
import qq_actions  # noqa: E402
from tests._isolation import IsolatedProjectMixin  # noqa: E402
from webui import server as webui_server  # noqa: E402


def make_wav_bytes(
    *,
    sample_rate: int = 24000,
    channels: int = 1,
    fmt_tag: int = 1,
    bits_per_sample: int = 16,
    pcm_payload: bytes = b"\x00\x10" * 120,
    odd_info_chunk: bool = False,
    streaming_size: bool = False,
) -> bytes:
    byte_rate = sample_rate * channels * (bits_per_sample // 8)
    block_align = channels * (bits_per_sample // 8)
    fmt_body = struct.pack("<HHIIHH", fmt_tag, channels, sample_rate, byte_rate, block_align, bits_per_sample)
    chunks = [b"fmt " + struct.pack("<I", len(fmt_body)) + fmt_body]
    if odd_info_chunk:
        # 5-byte odd chunk body + 1 pad byte per RIFF word alignment
        odd_body = b"hajim"
        chunks.append(b"JUNK" + struct.pack("<I", len(odd_body)) + odd_body + b"\x00")
    data_sz = 0xFFFFFFFF if streaming_size else len(pcm_payload)
    chunks.append(b"data" + struct.pack("<I", data_sz) + pcm_payload)
    body = b"WAVE" + b"".join(chunks)
    riff_sz = 0xFFFFFFFF if streaming_size else len(body)
    return b"RIFF" + struct.pack("<I", riff_sz) + body


def make_mp3_frame(*, version_bits: int = 3, bitrate_idx: int = 9, srate_idx: int = 0, pad: int = 0) -> bytes:
    """Synthesize an exact-length MPEG Layer III frame matching the MPEG-1/2/2.5 frame length formula."""
    b0 = 0xFF
    b1 = 0xE0 | ((version_bits & 0x03) << 3) | (0x01 << 1) | 0x01
    b2 = ((bitrate_idx & 0x0F) << 4) | ((srate_idx & 0x03) << 2) | ((pad & 0x01) << 1)
    b3 = 0xC0  # mono
    sr = qq_actions._MP3_SRATES[version_bits][srate_idx]
    if version_bits == 3:
        br = qq_actions._MP3_BITRATES_V1[bitrate_idx] * 1000
        flen = (144 * br) // sr + pad
    else:
        br = qq_actions._MP3_BITRATES_V2[bitrate_idx] * 1000
        flen = (72 * br) // sr + pad
    hdr = bytes([b0, b1, b2, b3])
    return hdr + (b"\x55" * (flen - 4))


def make_id3v2_tag(payload: bytes, *, version_major: int = 4, with_footer: bool = False) -> bytes:
    n = len(payload)
    synchsafe = bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F])
    flags = 0x10 if with_footer else 0x00
    hdr = b"ID3" + bytes([version_major, 0, flags]) + synchsafe
    footer = (b"3DI" + bytes([version_major, 0, flags]) + synchsafe) if with_footer else b""
    return hdr + payload + footer


class _MockNapCatHTTP:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.fail_next = False
        self._seq = 8000

    def start(self) -> str:
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                clen = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(clen).decode("utf-8")) if clen else {}
                ep = self.path.lstrip("/")
                parent.calls.append((ep, body))
                if parent.fail_next:
                    parent.fail_next = False
                    resp = {"status": "failed", "retcode": 1200, "message": "voice_convert_failed"}
                else:
                    parent._seq += 1
                    resp = {"status": "ok", "retcode": 0, "data": {"message_id": parent._seq}}
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        self._srv = _Srv(("127.0.0.1", 0), _Handler)
        self.port = int(self._srv.server_address[1])
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()


class TestAudioValidationAndSecurity(unittest.TestCase):
    def test_wav_variants_and_riff_spoofing_rejection(self) -> None:
        # Standard PCM16, Float32, odd-chunk word-aligned WAV, and streaming 0xFFFFFFFF WAV
        self.assertEqual(qq_actions.detect_audio_format(make_wav_bytes()), "wav")
        self.assertEqual(qq_actions.detect_audio_format(make_wav_bytes(fmt_tag=3, bits_per_sample=32)), "wav")
        self.assertEqual(qq_actions.detect_audio_format(make_wav_bytes(odd_info_chunk=True)), "wav")
        self.assertEqual(qq_actions.detect_audio_format(make_wav_bytes(streaming_size=True)), "wav")

        # Reject WEBP, AVI, and zero-data WAV
        webp = b"RIFF" + struct.pack("<I", 40) + b"WEBP" + (b"\x00" * 36)
        avi = b"RIFF" + struct.pack("<I", 40) + b"AVI " + (b"\x00" * 36)
        empty_data_wav = make_wav_bytes(pcm_payload=b"")
        self.assertEqual(qq_actions.detect_audio_format(webp), "")
        self.assertEqual(qq_actions.detect_audio_format(avi), "")
        self.assertEqual(qq_actions.detect_audio_format(empty_data_wav), "")

        # Reject 300 empty RIFF subchunks (chunk loop DoS protection)
        many_chunks = b"RIFF" + struct.pack("<I", 4000) + b"WAVE" + (b"JUNK\x00\x00\x00\x00" * 300)
        self.assertEqual(qq_actions.detect_audio_format(many_chunks), "")

    def test_mp3_mpeg1_mpeg2_mpeg25_id3v24_footer_and_forgery_rejection(self) -> None:
        # MPEG-1 Layer III (44.1kHz, 128kbps)
        mp3_v1 = make_mp3_frame(version_bits=3, bitrate_idx=9, srate_idx=0) * 2
        self.assertEqual(qq_actions.detect_audio_format(mp3_v1), "mp3")

        # MPEG-2 Layer III (24kHz, 48kbps — Edge-TTS / OpenAI TTS profile, coeff=72)
        mp3_v2 = make_mp3_frame(version_bits=2, bitrate_idx=6, srate_idx=1) * 2
        self.assertEqual(qq_actions.detect_audio_format(mp3_v2), "mp3")

        # MPEG-2.5 Layer III (11.025kHz, 32kbps)
        mp3_v25 = make_mp3_frame(version_bits=0, bitrate_idx=4, srate_idx=0) * 2
        self.assertEqual(qq_actions.detect_audio_format(mp3_v25), "mp3")

        # Stacked ID3v2.4 tag with 10-byte 3DI footer + zero padding + MPEG-2 frames
        tagged = (
            make_id3v2_tag(b"TIT2\x00\x00\x00\x06\x00\x00hajimi", version_major=4, with_footer=True)
            + (b"\x00" * 64)
            + mp3_v2
        )
        self.assertEqual(qq_actions.detect_audio_format(tagged), "mp3")

        # Single-frame ultra-short MP3 (exact EOF and ID3v1 TAG trailer)
        one_frame = make_mp3_frame(version_bits=2, bitrate_idx=6, srate_idx=1)
        self.assertEqual(qq_actions.detect_audio_format(one_frame), "mp3")
        self.assertEqual(qq_actions.detect_audio_format(one_frame + b"TAG" + (b"\x00" * 125)), "mp3")

        # Reject truncated fake high-bitrate single frame (next_pos > len(raw))
        self.assertEqual(qq_actions.detect_audio_format(b"\xff\xfb\x90\x00" + b"random_short_bytes"), "")
        # Reject ADTS AAC header (layer == 0b00)
        adts_aac = b"\xff\xf1\x50\x80\x02\x1f\xfc" + (b"\x11" * 128)
        self.assertEqual(qq_actions.detect_audio_format(adts_aac), "")
        # Reject ID3-only header with zero audio frames
        self.assertEqual(qq_actions.detect_audio_format(make_id3v2_tag(b"padding_only" * 4)), "")

    def test_local_audio_confinement_fifo_and_outbound_filter_invariant(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = os.path.join(td, "workspace")
            data_dir = os.path.join(td, "data")
            os.makedirs(ws, exist_ok=True)
            os.makedirs(data_dir, exist_ok=True)

            wav_bytes = make_wav_bytes()
            good_wav = os.path.join(ws, "voice.wav")
            with open(good_wav, "wb") as f:
                f.write(wav_bytes)

            secret_wav = os.path.join(data_dir, "secret.wav")
            with open(secret_wav, "wb") as f:
                f.write(wav_bytes)

            # Allowed workspace path (both relative to workspace and workspace/...)
            loaded, err = qq_actions.resolve_allowed_local_audio("voice.wav", project_dir=td)
            self.assertEqual(err, "")
            self.assertEqual(loaded, wav_bytes)

            # Blocked traversal to data/ or outside project_dir
            bad1, err1 = qq_actions.resolve_allowed_local_audio("../data/secret.wav", project_dir=td)
            self.assertIsNone(bad1)
            self.assertTrue(err1)

            # Blocked symlink escape from workspace/ -> data/
            sym_p = os.path.join(ws, "escape.wav")
            os.symlink(secret_wav, sym_p)
            bad_sym, _ = qq_actions.resolve_allowed_local_audio("escape.wav", project_dir=td)
            self.assertIsNone(bad_sym)

            # Non-blocking rejection of named pipe (FIFO) inside workspace/
            if hasattr(os, "mkfifo"):
                fifo_p = os.path.join(ws, "pipe.wav")
                os.mkfifo(fifo_p)
                bad_fifo, fifo_err = qq_actions.resolve_allowed_local_audio("pipe.wav", project_dir=td)
                self.assertIsNone(bad_fifo)
                self.assertIn("常规文件", fifo_err)

        # Model outbound gateway filter MUST still block raw [CQ:record,...] and record segments!
        b64 = base64.b64encode(make_wav_bytes()).decode("ascii")
        _, drop_cq, notes_cq = qq_actions.filter_outbound_onebot_send(
            {"action": "send_group_msg", "params": {"group_id": 12345, "message": f"[CQ:record,file=base64://{b64}]"}},
            actor_role="admin",
            group_id="12345",
            is_global_admin=True,
        )
        self.assertTrue(drop_cq)
        self.assertIn("blocked:cq_record", notes_cq)

        _, drop_seg, notes_seg = qq_actions.filter_outbound_onebot_send(
            {
                "action": "send_group_msg",
                "params": {"group_id": 12345, "message": [{"type": "record", "data": {"file": f"base64://{b64}"}}]},
            },
            actor_role="admin",
            group_id="12345",
            is_global_admin=True,
        )
        self.assertTrue(drop_seg)
        self.assertIn("blocked:seg_record", notes_seg)


class TestKeepAliveHalfClosedSocketEviction(unittest.TestCase):
    def test_pool_evicts_peer_closed_socket_and_updates_timeout(self) -> None:
        accepted: list[socket.socket] = []
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def _server_loop():
            for idx in range(2):
                conn, _ = srv.accept()
                accepted.append(conn)
                conn.recv(4096)
                body = b'{"ok":true}'
                resp = (
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n".encode("ascii")
                    + body
                )
                conn.sendall(resp)
                if idx == 0:
                    # Simulate Node.js 5s keepAliveTimeout closing idle socket from server side
                    conn.close()

        t = threading.Thread(target=_server_loop, daemon=True)
        t.start()
        pool = hakimi_http.KeepAliveHTTPPool(max_per_origin=2)
        try:
            st1, d1 = pool.post_json(f"http://127.0.0.1:{port}/test", {"a": 1}, timeout=3.0)
            self.assertEqual(st1, 200)
            self.assertEqual(d1, {"ok": True})
            # Wait briefly for FIN to arrive on loopback, then execute non-idempotent POST with longer timeout
            accepted[0].close()
            st2, d2 = pool.post_json(f"http://127.0.0.1:{port}/test", {"a": 2}, timeout=19.0, idempotent=False)
            self.assertEqual(st2, 200)
            self.assertEqual(d2, {"ok": True})
            self.assertEqual(len(accepted), 2)
        finally:
            pool.close_all()
            for s in accepted:
                try:
                    s.close()
                except OSError:
                    pass
            srv.close()


class TestCoreAndWebUIVoiceEndpoints(IsolatedProjectMixin, unittest.TestCase):
    AUTH_TOKEN = "voice_test_webui_token_0123456789abcdef"

    def setUp(self) -> None:
        self.iso = self.start_project_isolation(
            stub_services=True,
            extra_env={"WEBUI_AUTH_TOKEN": self.AUTH_TOKEN},
        )
        self.mock_napcat = _MockNapCatHTTP()
        self.napcat_url = self.mock_napcat.start()
        os.makedirs(os.path.join(self.iso["tmp_dir"], "workspace"), exist_ok=True)

        self.daemon = hakimi_core.HakimiCoreDaemon(
            project_dir=self.iso["tmp_dir"],
            runtime_db_path=os.path.join(self.iso["data_dir"], "runtime.db"),
            mem_db_path=self.iso["memory_db"],
            api_port=0,
            api_token="core_voice_secret_tok",
            napcat_http_url=self.napcat_url,
            enable_ws=False,
            enable_control_api=True,
        )
        import asyncio

        self.loop = asyncio.new_event_loop()
        self.daemon.loop = self.loop
        self._loop_thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self._loop_thread.start()
        self.core_port = self.daemon.start_control_api()

        with open(self.iso["bot_env_file"], "w", encoding="utf-8") as f:
            f.write(
                f"BOT_QQ_ID=990001\n"
                f"ADMIN_QQ_IDS=10001\n"
                f"NAPCAT_HTTP_URL={self.napcat_url}\n"
                f"CORE_API_PORT={self.core_port}\n"
                f"CORE_API_TOKEN=core_voice_secret_tok\n"
            )

        self.webui_srv = webui_server.create_server(
            host="127.0.0.1", port=0, auth_token=self.AUTH_TOKEN, require_auth=True
        )
        self.webui_port = int(self.webui_srv.server_address[1])
        self._webui_thread = threading.Thread(target=self.webui_srv.serve_forever, daemon=True)
        self._webui_thread.start()

    def tearDown(self) -> None:
        self.webui_srv.shutdown()
        self.webui_srv.server_close()
        self.daemon.stop_control_api()
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._loop_thread.join(timeout=2.0)
        self.loop.close()
        self.daemon.napcat_http.close()
        self.mock_napcat.stop()
        self.stop_project_isolation()

    def _post_core(self, payload: dict) -> tuple[int, dict]:
        raw = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.core_port}/api/core/send-voice",
            data=raw,
            headers={
                "Authorization": "Bearer core_voice_secret_tok",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return int(resp.status), json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return int(exc.code), json.loads(exc.read().decode("utf-8"))

    def _post_webui(self, payload: dict, *, include_xrw: bool = True) -> tuple[int, dict]:
        raw = json.dumps(payload).encode("utf-8")
        hdrs = {
            "Host": f"127.0.0.1:{self.webui_port}",
            "Origin": f"http://127.0.0.1:{self.webui_port}",
            "Authorization": f"Bearer {self.AUTH_TOKEN}",
            "Content-Type": "application/json",
        }
        if include_xrw:
            hdrs["X-Requested-With"] = "XMLHttpRequest"
        conn = http.client.HTTPConnection("127.0.0.1", self.webui_port, timeout=5.0)
        try:
            conn.request(
                "POST",
                "/api/sessions/send-voice",
                body=raw,
                headers=hdrs,
            )
            resp = conn.getresponse()
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()

    def test_e2e_mp3_and_wav_send_archival_and_error_codes(self) -> None:
        # 0. WebUI CSRF guard enforced on /api/sessions/send-voice
        mp3_raw = make_mp3_frame(version_bits=2, bitrate_idx=6, srate_idx=1) * 3
        mp3_b64 = "data:audio/mpeg;base64," + base64.b64encode(mp3_raw).decode("ascii")
        st_csrf, _ = self._post_webui({"chat_key": "g:555001", "audio_b64": mp3_b64}, include_xrw=False)
        self.assertEqual(st_csrf, 403)

        # 1. Base64 MP3 via WebUI -> hakimi-core -> NapCat record segment
        st, body = self._post_webui(
            {"chat_key": "g:555001", "audio_b64": mp3_b64, "transcript": "你好呀"}
        )
        self.assertEqual(st, 200, body)
        self.assertTrue(body["data"]["sent"])
        self.assertEqual(body["data"]["format"], "mp3")
        mid = body["data"]["message_id"]
        self.assertIn(mid, self.daemon.bot_msg_ids)

        ep, nc_payload = self.mock_napcat.calls[-1]
        self.assertEqual(ep, "send_group_msg")
        self.assertEqual(nc_payload["group_id"], 555001)
        self.assertEqual(nc_payload["message"][0]["type"], "record")
        self.assertTrue(nc_payload["message"][0]["data"]["file"].startswith("base64://"))

        # Verify runtime.db archival & voice_sends counter
        recent = store_msgs.get_recent("g:555001", limit=5, db_path=self.daemon.runtime_db_path)
        self.assertEqual(recent[-1]["text"], "[语音] 你好呀")
        counters = store_tokens.get_analytics_summary(db_path=self.daemon.runtime_db_path)["counters"]
        self.assertEqual(counters.get("voice_sends"), 1)

        # 2. Workspace local WAV file via Core Control API -> DM
        wav_raw = make_wav_bytes()
        wav_path = os.path.join(self.iso["tmp_dir"], "workspace", "hello.wav")
        with open(wav_path, "wb") as f:
            f.write(wav_raw)
        st2, body2 = self._post_core({"user_id": "10001", "file": "hello.wav"})
        self.assertEqual(st2, 200, body2)
        self.assertTrue(body2["ok"])
        self.assertEqual(body2["format"], "wav")
        ep2, nc_payload2 = self.mock_napcat.calls[-1]
        self.assertEqual(ep2, "send_private_msg")
        self.assertEqual(nc_payload2["user_id"], 10001)

        # 3. Conflict (XOR) & bad format -> 400
        st_xor, _ = self._post_webui(
            {"chat_key": "g:555001", "audio_b64": mp3_b64, "file": "hello.wav"}
        )
        self.assertEqual(st_xor, 400)

        st_bad, _ = self._post_core(
            {"chat_key": "g:555001", "audio_b64": base64.b64encode(b"not_audio_at_all" * 4).decode()}
        )
        self.assertEqual(st_bad, 400)

        # 4. Oversized audio -> 413
        with mock.patch.object(qq_actions, "MAX_AUDIO_BYTES", 64):
            st_big, _ = self._post_core({"user_id": "10001", "file": "hello.wav"})
            self.assertEqual(st_big, 413)

        # 5. Voice semaphore saturated -> 429 voice_send_busy
        self.daemon.actions._voice_sem.acquire()
        self.daemon.actions._voice_sem.acquire()
        try:
            st_busy, body_busy = self._post_core({"user_id": "10001", "file": "hello.wav"})
            self.assertEqual(st_busy, 429)
            self.assertEqual(body_busy.get("code"), "voice_send_busy")
        finally:
            self.daemon.actions._voice_sem.release()
            self.daemon.actions._voice_sem.release()

        # 6. NapCat send failure -> 502 (NEVER false 200 OK!)
        self.mock_napcat.fail_next = True
        st_fail, body_fail = self._post_webui({"user_id": "10001", "file": "hello.wav"})
        self.assertEqual(st_fail, 502, body_fail)
        self.assertFalse(body_fail.get("ok", True))

        # 7. WebUI direct NapCat fallback when hakimi-core is offline and channel="napcat"
        self.daemon.stop_control_api()
        st_fb, body_fb = self._post_webui({"user_id": "10001", "file": "hello.wav", "channel": "napcat"})
        self.assertEqual(st_fb, 200, body_fb)
        self.assertTrue(body_fb["data"]["fallback_used"])
        self.assertEqual(body_fb["data"]["channel"], "napcat")
        self.assertEqual(body_fb["data"]["format"], "wav")


if __name__ == "__main__":
    unittest.main()
