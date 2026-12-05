"""Direct NapCat OneBot v11 WebSocket + HTTP client, shared QQ face aliases & 3-way text extraction.

Strictly separates every inbound message into 3 representations:
1. ``plain_text`` — clean text without CQ tags (commands, wakeup, ambient signal gate).
2. ``memory_text`` — ``plain_text`` plus sarcasm/tone cues such as ``[表情:狗头]``
   (written ONCE at inbound into ``memory.db:raw_messages`` with ``auto_consolidate=False``).
3. ``rendered_text`` — verbatim searchable transcript for ``runtime.db:messages``
   reusing the same shared ``QQ_FACE_ALIASES`` table.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import struct
import time
import urllib.parse
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional, Set, Tuple

from hakimi.infra import env as _env
from hakimi.infra import http as _http
from hakimi.infra import sanitize as _san

# Shared QQ face ID -> canonical Chinese alias table (covers both segment arrays & CQ strings).
QQ_FACE_ALIASES: Dict[str, str] = {
    "277": "狗头",
    "179": "狗头",
    "178": "斜眼笑",
    "264": "捂脸",
    "20": "偷笑",
    "182": "笑哭",
    "176": "小纠结",
    "187": "幽灵",
    "212": "托腮",
    "262": "脑阔疼",
    "265": "辣眼睛",
    "285": "摸鱼",
    "297": "拜谢",
    "306": "牛气冲天",
    "318": "崇拜",
    "319": "比心",
    "320": "庆祝",
    "324": "吃糖",
    "332": "举牌",
    "339": "舔屏",
}

_CQ_RE = re.compile(r"\[CQ:([a-zA-Z0-9_-]+)(?:,([^\]]*))?\]")
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_WS_FRAME_BYTES = 16 * 1024 * 1024


def _unescape_cq(text: str) -> str:
    if not text:
        return ""
    return (
        str(text)
        .replace("&#44;", ",")
        .replace("&#91;", "[")
        .replace("&#93;", "]")
        .replace("&amp;", "&")
    )


def _parse_cq_params(raw_params: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in str(raw_params or "").split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        if k:
            out[k] = _unescape_cq(v)
    return out


def format_face_cue(face_id: Any = "", face_text: Any = "") -> str:
    """Format a QQ face into ``[表情:<alias>]`` (or ``[表情:<id>]`` / ``[表情]``)."""
    txt = str(face_text or "").strip().lstrip("/")
    if txt:
        return f"[表情:{txt[:24]}]"
    fid = str(face_id or "").strip()
    alias = QQ_FACE_ALIASES.get(fid)
    if alias:
        return f"[表情:{alias}]"
    if fid:
        return f"[表情:{fid}]"
    return "[表情]"


def _normalize_segments(raw_msg: Any) -> List[Dict[str, Any]]:
    if isinstance(raw_msg, list):
        return [s for s in raw_msg if isinstance(s, dict)]
    if isinstance(raw_msg, dict):
        return [raw_msg]
    if isinstance(raw_msg, str):
        segs: List[Dict[str, Any]] = []
        pos = 0
        for m in _CQ_RE.finditer(raw_msg):
            if m.start() > pos:
                segs.append({"type": "text", "data": {"text": raw_msg[pos : m.start()]}})
            segs.append({"type": m.group(1).strip().lower(), "data": _parse_cq_params(m.group(2) or "")})
            pos = m.end()
        if pos < len(raw_msg):
            segs.append({"type": "text", "data": {"text": raw_msg[pos:]}})
        return segs
    return []


def extract_message_texts(
    event: Dict[str, Any],
    *,
    bot_qq_id: str = "",
    bot_msg_ids: Optional[Set[str]] = None,
    member_map: Optional[Dict[str, str]] = None,
    sticker_vision_on: bool = True,
    forward_read_on: bool = True,
) -> Dict[str, Any]:
    """Extract strict 3-way text views and structured flags from a OneBot v11 message event."""
    bot_qq = str(bot_qq_id or "").strip()
    bot_mids = bot_msg_ids or set()
    mmap = member_map or {}
    raw_msg = event.get("message")
    if raw_msg is None:
        raw_msg = event.get("raw_message", "")
    segs = _normalize_segments(raw_msg)

    plain_parts: List[str] = []
    mem_cue_parts: List[str] = []
    render_parts: List[str] = []
    image_urls: List[str] = []
    forward_ids: List[str] = []
    reply_to_id = ""
    mentioned_bot = False
    mentioned_other = False
    replied_to_bot = False
    has_image = False
    has_forward = False
    has_media = False
    has_face = False

    for seg in segs:
        st = str(seg.get("type") or "").strip().lower()
        dt = seg.get("data") if isinstance(seg.get("data"), dict) else {}
        if st == "text":
            t = str(dt.get("text") or "")
            plain_parts.append(t)
            render_parts.append(t)
        elif st == "at":
            qq = str(dt.get("qq") or "").strip()
            if qq == "all":
                render_parts.append("@全体成员")
            elif bot_qq and qq == bot_qq:
                mentioned_bot = True
                render_parts.append(f"@{mmap.get(qq, '机器人')}(你自己)")
            elif qq:
                mentioned_other = True
                nm = mmap.get(qq) or str(dt.get("name") or "").strip()
                render_parts.append(f"@{nm}({qq})" if nm else f"@{qq}")
        elif st == "reply":
            rid = str(dt.get("id") or "").strip()
            if rid:
                if not reply_to_id:
                    reply_to_id = rid
                if rid in bot_mids:
                    replied_to_bot = True
                render_parts.append(f"[回复消息#{rid}] ")
        elif st == "image":
            has_image = True
            has_media = True
            url = str(dt.get("url") or dt.get("file") or "").strip()
            if url.startswith(("http://", "https://")) and len(image_urls) < 6:
                image_urls.append(url)
            summary = str(dt.get("summary") or "").strip()
            render_parts.append(summary if summary else "[图片]")
        elif st == "face":
            has_face = True
            raw_face = dt.get("raw") if isinstance(dt.get("raw"), dict) else {}
            cue = format_face_cue(dt.get("id"), raw_face.get("faceText"))
            mem_cue_parts.append(cue)
            render_parts.append(cue)
        elif st == "mface":
            has_face = True
            summary = str(dt.get("summary") or "").strip()
            url = str(dt.get("url") or "").strip()
            if sticker_vision_on and url.startswith(("http://", "https://")):
                has_image = True
                has_media = True
                if len(image_urls) < 6:
                    image_urls.append(url)
            elif summary:
                plain_parts.append(summary)
            if summary:
                mem_cue_parts.append(summary)
            render_parts.append(summary if summary else "[动画表情]")
        elif st == "forward":
            fid = str(dt.get("id") or "").strip()
            if fid and len(forward_ids) < 4:
                forward_ids.append(fid)
            mem_cue_parts.append("[合并转发]")
            render_parts.append("[合并转发]")
            if forward_read_on:
                has_forward = True
        elif st == "json":
            render_parts.append("[卡片消息]")
        elif st == "record":
            has_media = True
            render_parts.append("[语音]")
        elif st == "video":
            has_media = True
            render_parts.append("[视频]")
        elif st == "file":
            has_media = True
            render_parts.append("[文件]")
        elif st:
            render_parts.append(f"[{st}]")

    plain = re.sub(r"\[CQ:[^\]]+\]", "", "".join(plain_parts)).strip()
    if plain and mem_cue_parts:
        memory_text = f"{plain} {' '.join(mem_cue_parts[:4])}".strip()
    else:
        memory_text = plain
    rendered = re.sub(r"[ \t]+", " ", "".join(render_parts)).strip()[:4000]
    is_bare_at = bool(mentioned_bot and not plain and not has_image and not has_forward and not has_media)
    is_meaningful = bool(plain or has_image or has_forward or has_media or mentioned_bot or reply_to_id)

    return {
        "plain_text": plain,
        "memory_text": memory_text,
        "rendered_text": rendered,
        "mentioned_bot": mentioned_bot,
        "mentioned_other": mentioned_other,
        "replied_to_bot": replied_to_bot,
        "reply_to_id": reply_to_id,
        "has_reply": bool(reply_to_id),
        "has_image": has_image,
        "image_urls": image_urls,
        "has_forward": has_forward,
        "forward_ids": forward_ids,
        "has_media": has_media,
        "has_face": has_face,
        "is_bare_at": is_bare_at,
        "is_meaningful": is_meaningful,
    }


def extract_sender_name(event: Dict[str, Any]) -> str:
    sender = event.get("sender") if isinstance(event.get("sender"), dict) else {}
    raw = str(sender.get("card") or sender.get("nickname") or event.get("user_id") or "").strip()
    return _san.sanitize_untrusted_text(raw, single_line=True, max_len=40) or str(event.get("user_id") or "群友")


def chat_key_from_event(event: Dict[str, Any]) -> Tuple[str, bool, str, str]:
    """Return ``(chat_key, is_group, group_id, user_id)`` from a OneBot v11 event."""
    mtype = str(event.get("message_type") or "").strip().lower()
    gid = str(event.get("group_id") or "").strip()
    uid = str(event.get("user_id") or "").strip()
    if mtype == "group" or (gid and mtype != "private"):
        return f"g:{gid}", True, gid, uid
    return f"dm:{uid}", False, "", uid


# ---------------------------------------------------------------------------
# NapCat Keep-Alive HTTP Client
# ---------------------------------------------------------------------------

class NapCatHTTPClient:
    """Thread-safe Keep-Alive HTTP client for NapCat OneBot v11 HTTP API."""

    def __init__(
        self,
        base_url: str = "",
        token: str = "",
        *,
        timeout: float = 6.0,
    ) -> None:
        self.base_url = (
            base_url
            or _env.get_str("NAPCAT_HTTP_URL", "")
            or _env.get_str("NAPCAT_API_URL", "http://127.0.0.1:3000")
        ).rstrip("/")
        self.token = token if token else _env.get_str("NAPCAT_TOKEN", "")
        self.timeout = max(1.0, float(timeout))
        self._pool = _http.KeepAliveHTTPPool(max_per_origin=4)

    def _headers(self) -> Dict[str, str]:
        hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.token:
            hdrs["Authorization"] = f"Bearer {self.token}"
        return hdrs

    def call_api(
        self,
        action: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        ep = str(action or "").strip().lstrip("/")
        if not ep:
            return {"status": "failed", "retcode": -1, "message": "empty_action"}
        url = f"{self.base_url}/{ep}"
        try:
            status, data = self._pool.post_json(
                url,
                params or {},
                headers=self._headers(),
                timeout=timeout or self.timeout,
            )
            if not data:
                return {"status": "ok" if status < 400 else "failed", "retcode": 0 if status < 400 else status}
            return data if isinstance(data, dict) else {"status": "ok", "data": data}
        except Exception as exc:
            return {
                "status": "failed",
                "retcode": -1,
                "message": _san.sanitize_error_text(str(exc) or type(exc).__name__, 120),
            }

    async def acall_api(
        self,
        action: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        return await asyncio.to_thread(self.call_api, action, params, timeout=timeout)

    def send_group_msg(self, group_id: str, message: Any) -> Dict[str, Any]:
        gid = int(group_id) if str(group_id).isdigit() else group_id
        return self.call_api("send_group_msg", {"group_id": gid, "message": message})

    def send_private_msg(self, user_id: str, message: Any) -> Dict[str, Any]:
        uid = int(user_id) if str(user_id).isdigit() else user_id
        return self.call_api("send_private_msg", {"user_id": uid, "message": message})

    def get_status(self) -> Dict[str, Any]:
        return self.call_api("get_status", {}, timeout=4.0)

    def get_login_info(self) -> Dict[str, Any]:
        return self.call_api("get_login_info", {}, timeout=4.0)

    def get_group_msg_history(self, group_id: str, count: int = 20, message_seq: int = 0) -> List[Dict[str, Any]]:
        payload: Dict[str, Any] = {
            "group_id": int(group_id) if str(group_id).isdigit() else group_id,
            "count": max(1, min(100, int(count))),
        }
        if message_seq:
            payload["message_seq"] = int(message_seq)
        res = self.call_api("get_group_msg_history", payload, timeout=6.0)
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        msgs = data.get("messages")
        return msgs if isinstance(msgs, list) else []

    def get_friend_msg_history(self, user_id: str, count: int = 15, message_seq: int = 0) -> List[Dict[str, Any]]:
        payload: Dict[str, Any] = {
            "user_id": int(user_id) if str(user_id).isdigit() else user_id,
            "count": max(1, min(100, int(count))),
        }
        if message_seq:
            payload["message_seq"] = int(message_seq)
        res = self.call_api("get_friend_msg_history", payload, timeout=6.0)
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        msgs = data.get("messages")
        return msgs if isinstance(msgs, list) else []

    def get_msg(self, message_id: str) -> Optional[Dict[str, Any]]:
        mid = int(message_id) if str(message_id).lstrip("-").isdigit() else message_id
        res = self.call_api("get_msg", {"message_id": mid}, timeout=4.0)
        data = res.get("data")
        return data if isinstance(data, dict) else None

    def get_forward_msg(self, forward_id: str) -> List[Dict[str, Any]]:
        res = self.call_api("get_forward_msg", {"id": str(forward_id)}, timeout=6.0)
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        msgs = data.get("messages") or data.get("message")
        return msgs if isinstance(msgs, list) else []

    def close(self) -> None:
        self._pool.close_all()


# ---------------------------------------------------------------------------
# Direct Stdlib Async RFC 6455 WebSocket Client (NapCat :3001)
# ---------------------------------------------------------------------------

def _encode_ws_frame(opcode: int, payload: bytes, *, mask: bool = True) -> bytes:
    header = bytearray()
    header.append(0x80 | (opcode & 0x0F))
    length = len(payload)
    mask_bit = 0x80 if mask else 0x00
    if length < 126:
        header.append(mask_bit | length)
    elif length < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", length))
    if not mask:
        return bytes(header) + payload
    mkey = os.urandom(4)
    header.extend(mkey)
    masked = bytes(b ^ mkey[i & 3] for i, b in enumerate(payload))
    return bytes(header) + masked


async def _read_ws_frame(reader: asyncio.StreamReader, timeout: float) -> Tuple[bool, int, bytes]:
    hdr = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
    b1, b2 = hdr[0], hdr[1]
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        ext = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = await asyncio.wait_for(reader.readexactly(8), timeout=timeout)
        length = struct.unpack("!Q", ext)[0]
    if length > _MAX_WS_FRAME_BYTES:
        raise ValueError(f"ws_frame_too_large:{length}")
    mkey = await asyncio.wait_for(reader.readexactly(4), timeout=timeout) if masked else b""
    data = await asyncio.wait_for(reader.readexactly(length), timeout=timeout) if length else b""
    if masked and data:
        data = bytes(b ^ mkey[i & 3] for i, b in enumerate(data))
    return fin, opcode, data


class NapCatWSClient:
    """Direct asyncio OneBot v11 WebSocket client with Ping/Pong keepalive & backoff reconnect."""

    def __init__(
        self,
        ws_url: str = "",
        token: str = "",
        *,
        on_event: Callable[[Dict[str, Any]], Awaitable[None]],
        on_connect: Optional[Callable[[], Awaitable[None]]] = None,
        on_disconnect: Optional[Callable[[str], Awaitable[None]]] = None,
        ping_interval: float = 20.0,
        read_timeout: float = 45.0,
    ) -> None:
        self.ws_url = (ws_url or _env.get_str("NAPCAT_WS_URL", "ws://127.0.0.1:3001")).strip()
        self.token = token if token else _env.get_str("NAPCAT_TOKEN", "")
        self.on_event = on_event
        self.on_connect = on_connect
        self.on_disconnect = on_disconnect
        self.ping_interval = max(5.0, float(ping_interval))
        self.read_timeout = max(10.0, float(read_timeout))

        self._stop_ev: Optional[asyncio.Event] = None
        self._stop_requested = False
        self._connected = False
        self._last_event_ts = 0.0
        self._reconnect_count = 0
        self._writer: Optional[asyncio.StreamWriter] = None
        self._write_lock: Optional[asyncio.Lock] = None

    def _get_stop_ev(self) -> asyncio.Event:
        if self._stop_ev is None:
            self._stop_ev = asyncio.Event()
            if self._stop_requested:
                self._stop_ev.set()
        return self._stop_ev

    def _get_write_lock(self) -> asyncio.Lock:
        if self._write_lock is None:
            self._write_lock = asyncio.Lock()
        return self._write_lock

    @property
    def connected(self) -> bool:
        return self._connected

    @property
    def last_event_ts(self) -> float:
        return self._last_event_ts

    @property
    def reconnect_count(self) -> int:
        return self._reconnect_count

    async def _send_frame(self, opcode: int, payload: bytes = b"") -> None:
        w = self._writer
        if w is None or w.is_closing():
            return
        async with self._get_write_lock():
            w.write(_encode_ws_frame(opcode, payload, mask=True))
            await w.drain()

    async def _connect_once(self) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        parsed = urllib.parse.urlparse(self.ws_url)
        scheme = (parsed.scheme or "ws").lower()
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        ssl_arg = True if scheme == "wss" else None

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_arg, limit=_MAX_WS_FRAME_BYTES),
            timeout=10.0,
        )
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_hdr = f"{host}:{port}" if port not in (80, 443) else host
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host_hdr}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
        ]
        if self.token:
            req_lines.append(f"Authorization: Bearer {self.token}")
        req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8")
        writer.write(req_bytes)
        await asyncio.wait_for(writer.drain(), timeout=5.0)

        resp_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        lines = resp_head.decode("latin-1", errors="replace").split("\r\n")
        if not lines or " 101 " not in lines[0]:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            raise ConnectionError(f"ws_handshake_failed:{lines[0] if lines else 'empty'}")

        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        hdrs: Dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        if hdrs.get("sec-websocket-accept") != expected_accept:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            raise ConnectionError("ws_accept_mismatch")
        return reader, writer

    async def run_forever(self) -> None:
        stop_ev = self._get_stop_ev()
        backoff = 1.0
        while not stop_ev.is_set():
            reader: Optional[asyncio.StreamReader] = None
            writer: Optional[asyncio.StreamWriter] = None
            ping_task: Optional[asyncio.Task] = None
            reason = "eof"
            try:
                reader, writer = await self._connect_once()
                self._writer = writer
                self._connected = True
                backoff = 1.0
                if self.on_connect is not None:
                    await self.on_connect()

                async def _ping_loop() -> None:
                    while not stop_ev.is_set():
                        await asyncio.sleep(self.ping_interval)
                        if not self._connected:
                            return
                        await self._send_frame(0x9, b"hb")

                ping_task = asyncio.create_task(_ping_loop())
                frag_chunks: List[bytes] = []
                frag_op = 0

                while not stop_ev.is_set():
                    fin, opcode, payload = await _read_ws_frame(reader, self.read_timeout)
                    if opcode == 0x8:  # CLOSE
                        reason = "server_close"
                        break
                    if opcode == 0x9:  # PING
                        await self._send_frame(0xA, payload[:125])
                        continue
                    if opcode == 0xA:  # PONG
                        continue
                    if opcode in (0x1, 0x2):
                        if fin:
                            full = payload
                            eff_op = opcode
                        else:
                            frag_chunks = [payload]
                            frag_op = opcode
                            continue
                    elif opcode == 0x0 and frag_chunks:
                        frag_chunks.append(payload)
                        if not fin:
                            continue
                        full = b"".join(frag_chunks)
                        eff_op = frag_op
                        frag_chunks = []
                        frag_op = 0
                    else:
                        continue

                    if eff_op == 0x1 and full:
                        self._last_event_ts = time.time()
                        try:
                            ev = json.loads(full.decode("utf-8", errors="replace"))
                        except Exception:
                            continue
                        if isinstance(ev, dict):
                            await self.on_event(ev)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                reason = _san.sanitize_error_text(str(exc) or type(exc).__name__, 100)
            finally:
                was_conn = self._connected
                self._connected = False
                self._writer = None
                if ping_task and not ping_task.done():
                    ping_task.cancel()
                    try:
                        await ping_task
                    except BaseException:
                        pass
                if writer is not None:
                    try:
                        writer.close()
                        await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
                    except Exception:
                        pass
                if was_conn and self.on_disconnect is not None:
                    try:
                        await self.on_disconnect(reason)
                    except Exception:
                        pass

            if stop_ev.is_set():
                break
            self._reconnect_count += 1
            try:
                await asyncio.wait_for(stop_ev.wait(), timeout=backoff)
                break
            except asyncio.TimeoutError:
                backoff = min(30.0, backoff * 2.0)

    async def stop(self) -> None:
        self._stop_requested = True
        if self._stop_ev is not None:
            self._stop_ev.set()
        try:
            await self._send_frame(0x8, b"")
        except Exception:
            pass
        w = self._writer
        if w is not None and not w.is_closing():
            try:
                w.close()
                await asyncio.wait_for(w.wait_closed(), timeout=2.0)
            except Exception:
                pass
