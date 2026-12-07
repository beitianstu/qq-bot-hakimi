#!/usr/bin/env python3
"""Shared OneBot v11, SSRF protection, DM ownership verification, and tag helpers.

Standard library only (Python 3.9+). Shared across:
- ``chat_history.py``
- ``qq_actions.py``
- ``agy-acp-wrapper.py``
- ``onebot-ws-guard.py``
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import struct
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from bot_core import safe_primitives as _safe_primitives
from bot_core import text_sanitize as _text_sanitize

# ---------------------------------------------------------------------------
# Environment & CQ / Directive Parsing Helpers
# ---------------------------------------------------------------------------

ARG_TOKEN_RE = re.compile(
    r'\b([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s\]]+))'
)

# Canonical system tag pattern injected by wrapper/history/memory/plugins.
# Shared single source of truth from bot_core.text_sanitize.
FAKE_TAG_RE = _text_sanitize.FAKE_TAG_RE

# Cues that a follow-up message refers to an immediately preceding unquoted
# image/sticker or merged-forward chat record (shared by ws-guard and wrapper).
IMAGE_CUE_RE = re.compile(
    r"(?:图|表情|截图|截屏|照片|相片|上面|楼上|这张|那张|这图|那图|看看|识图|认一下|翻译|什么梗|啥梗|啥意思|什么意思|评价|咋样|怎么样|画的|p的|谁啊|这是谁|这是什么|这啥|好看吗|像谁)",
    re.IGNORECASE,
)
FORWARD_CUE_RE = re.compile(
    r"(?:转发|聊天记录|对话记录|上面|楼上|总结|概括|归纳|整理|看看|看下|这段|那段|这条|那条|那个记录|合集|说了啥|说的啥|聊了啥|聊的啥|什么内容|啥内容|分析)",
    re.IGNORECASE,
)

_DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker for local/authenticated NapCat API calls."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.URLError("redirect blocked")


_NO_PROXY_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)

_BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.tencentyun.com",
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
})
_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".localdomain")
_ALLOWED_PUBLIC_PORTS = frozenset({80, 443})
_ASCII_PORT_RE = re.compile(r"^[0-9]+$")
_FULLWIDTH_HOST_DOTS = frozenset({"\u3002", "\uff0e", "\uff61", "\ufe52"})
_DISALLOWED_HOST_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs"})
_DEFAULT_NAPCAT_MAX_BYTES = 4 * 1024 * 1024

# Proxy clients running "fake-ip" DNS with a TUN device (Clash / mihomo / Surge /
# sing-box) answer every lookup with a placeholder address from 198.18.0.0/15 and
# route the connection by hostname. The strict public-IP check would then reject
# every QQ image download. Callers may opt in (allow_fake_ip_qq_media=True) to
# accept such placeholder answers, but ONLY for these Tencent image CDN hosts,
# never for any other name (e.g. localhost.qq.com really resolves to 127.0.0.1).
_FAKE_IP_NETWORK = ipaddress.ip_network("198.18.0.0/15")
QQ_MEDIA_FAKE_IP_HOSTS = frozenset({"multimedia.nt.qq.com.cn", "gxh.vip.qq.com"})
QQ_MEDIA_FAKE_IP_HOST_SUFFIXES = (".qpic.cn",)


def is_qq_media_host(host: str) -> bool:
    """True for the Tencent image/sticker CDN hostnames QQ puts in image segments."""
    h = str(host or "").strip().lower().rstrip(".")
    if not h:
        return False
    return h in QQ_MEDIA_FAKE_IP_HOSTS or any(h.endswith(suf) for suf in QQ_MEDIA_FAKE_IP_HOST_SUFFIXES)


def _is_fake_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(str(addr or "").strip().strip("[]"))
    except ValueError:
        return False
    return isinstance(ip, ipaddress.IPv4Address) and ip in _FAKE_IP_NETWORK


def env_bool(name: str, default: bool = False) -> bool:
    """Parse a boolean environment variable cleanly."""
    return _safe_primitives.env_bool(name, default=default)


def unescape_cq_value(text: str, unescape_comma: bool = True) -> str:
    """Unescape OneBot v11 CQ-code entity escapes (with `&amp;` always last)."""
    if not text:
        return ""
    s = str(text)
    if unescape_comma:
        s = s.replace("&#44;", ",")
    return s.replace("&#91;", "[").replace("&#93;", "]").replace("&amp;", "&")


def parse_cq_params(raw_params: str) -> dict[str, str]:
    """Parse `k1=v1,k2=v2` parameters from a CQ code body."""
    out: dict[str, str] = {}
    if not raw_params:
        return out
    for part in str(raw_params).split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        if k:
            out[k] = unescape_cq_value(v)
    return out


def parse_directive_args(raw_args: str) -> dict[str, str]:
    """Parse `key=value` / `key="quoted value"` tokens from `[[QQ:...]]` directives."""
    args: dict[str, str] = {}
    if not raw_args or "=" not in raw_args:
        return args
    for m in ARG_TOKEN_RE.finditer(raw_args):
        k = m.group(1).strip().lower()
        v = (
            m.group(2)
            if m.group(2) is not None
            else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))
        )
        args[k] = v.strip()
    return args


def neutralize_fake_tags(text: str) -> str:
    """Replace leading `[` of fake system tags with full-width `［`."""
    return _text_sanitize.neutralize_fake_tags(text)


# ---------------------------------------------------------------------------
# Shared UDP Done-Signal HMAC & Stdlib Image Header Sniffing
# ---------------------------------------------------------------------------

UDP_HMAC_DOMAIN = b"hajimi-udp-v1:"


def sign_udp_payload(payload: dict, secret: str) -> str:
    """Compute domain-separated HMAC-SHA256 hex digest for ws-guard/wrapper UDP packets."""
    body = {k: v for k, v in payload.items() if k != "sig"}
    canonical = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hmac.new(
        secret.encode("utf-8"), UDP_HMAC_DOMAIN + canonical, hashlib.sha256
    ).hexdigest()


def sniff_image_dims_stdlib(raw: bytes, ext: str | None = None) -> tuple[int, int] | None:
    """Parse declared image ``(width, height)`` from header bytes purely with stdlib.

    Supports PNG, GIF, BMP, WEBP (VP8X/VP8L/VP8), and JPEG. If ``ext`` is omitted,
    detects format from magic bytes automatically.
    """
    if not raw:
        return None
    n = len(raw)
    eff_ext = str(ext or "").strip().lower()
    if not eff_ext:
        if raw.startswith(b"\x89PNG\r\n\x1a\n"):
            eff_ext = "png"
        elif raw.startswith((b"GIF87a", b"GIF89a")):
            eff_ext = "gif"
        elif raw[:2] == b"BM":
            eff_ext = "bmp"
        elif raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
            eff_ext = "webp"
        elif raw.startswith(b"\xff\xd8\xff"):
            eff_ext = "jpg"
        else:
            return None
    try:
        if eff_ext == "png":
            if n >= 24 and raw[12:16] == b"IHDR":
                w, h = struct.unpack(">II", raw[16:24])
                return int(w), int(h)
            return None
        if eff_ext == "gif":
            if n >= 10:
                w, h = struct.unpack("<HH", raw[6:10])
                return int(w), int(h)
            return None
        if eff_ext == "bmp":
            if n >= 26:
                dib_sz = struct.unpack("<I", raw[14:18])[0]
                if dib_sz == 12:
                    w, h = struct.unpack("<HH", raw[18:22])
                    return int(w), int(h)
                if dib_sz >= 40:
                    w, h = struct.unpack("<ii", raw[18:26])
                    return int(w), abs(int(h))
            return None
        if eff_ext == "webp":
            if n >= 30 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
                chunk = raw[12:16]
                if chunk == b"VP8X":
                    w = 1 + int.from_bytes(raw[24:27], "little")
                    h = 1 + int.from_bytes(raw[27:30], "little")
                    return w, h
                if chunk == b"VP8L" and raw[20] == 0x2F:
                    bits = int.from_bytes(raw[21:25], "little")
                    return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
                if chunk == b"VP8 " and raw[23:26] == b"\x9d\x01\x2a":
                    w, h = struct.unpack("<HH", raw[26:30])
                    return int(w & 0x3FFF), int(h & 0x3FFF)
            return None
        if eff_ext in ("jpg", "jpeg"):
            pos = 2
            markers_seen = 0
            sof_markers = {
                0xC0, 0xC1, 0xC2, 0xC3,
                0xC5, 0xC6, 0xC7,
                0xC9, 0xCA, 0xCB,
                0xCD, 0xCE, 0xCF,
            }
            while pos + 1 < n and markers_seen < 512:
                if raw[pos] != 0xFF:
                    pos += 1
                    continue
                while pos < n and raw[pos] == 0xFF:
                    pos += 1
                if pos >= n:
                    break
                marker = raw[pos]
                pos += 1
                markers_seen += 1
                if marker in (0xD9, 0xDA):
                    break
                if marker == 0x01 or 0xD0 <= marker <= 0xD8:
                    continue
                if pos + 2 > n:
                    break
                seg_len = struct.unpack(">H", raw[pos : pos + 2])[0]
                if seg_len < 2 or pos + seg_len > n:
                    break
                if marker in sof_markers and seg_len >= 7:
                    h, w = struct.unpack(">HH", raw[pos + 3 : pos + 7])
                    return int(w), int(h)
                pos += seg_len
            return None
    except Exception:
        return None
    return None


def _parse_signed_marker_args(
    raw_args: str,
    max_age_secs: int = 600,
    now_ts: float | None = None,
) -> tuple[dict[str, str], str, int] | None:
    """Parse common `ts` & 16-hex `sig` fields from a verified wire marker body."""
    args = parse_directive_args(raw_args)
    sig = str(args.get("sig") or "").strip().lower()
    if len(sig) != 16:
        return None
    try:
        ts_i = int(args.get("ts") or "0")
    except ValueError:
        return None
    if ts_i <= 0:
        return None
    now = float(time.time() if now_ts is None else now_ts)
    if max_age_secs > 0 and abs(now - ts_i) > max_age_secs:
        return None
    return args, sig, ts_i


# ---------------------------------------------------------------------------
# Inbound OneBot v11 Poke (戳一戳 / 拍一拍) Parsing & Verified Wire Marker
# ---------------------------------------------------------------------------

_POKE_MARKER_RE = re.compile(r"^\s*\[QQ戳一戳通知\s+([^\]]+)\]\s*$")
_POKE_CONTROL_RE = re.compile(r"[\r\n\t\x00-\x1f\x7f]+")
_POKE_SELF_PRONOUN_PREFIXES = (
    "拍了拍我",
    "戳了戳我",
    "揉了揉我",
    "摸了摸我",
    "捏了捏我",
    "蹭了蹭我",
    "抱了抱我",
    "捅了捅我",
    "挠了挠我",
    "敲了敲我",
)


def _clean_poke_fragment(val: Any, max_len: int = 40) -> str:
    """Sanitize poke action/suffix text from NapCat raw_info before serialization."""
    s = _POKE_CONTROL_RE.sub(" ", str(val or ""))
    s = s.replace('"', "").replace("'", "").replace("\\", "")
    s = s.replace("[", "［").replace("]", "］")
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) > max_len:
        s = s[:max_len].rstrip()
    return s


def extract_poke_detail(obj: dict) -> tuple[str, str]:
    """Extract sanitized `(action, suffix)` from a NapCat / OneBot v11 poke notice."""
    if not isinstance(obj, dict):
        return "戳了戳", ""

    action = _clean_poke_fragment(obj.get("action"), max_len=24)
    suffix = _clean_poke_fragment(obj.get("suffix"), max_len=60)

    raw_info = obj.get("raw_info")
    if isinstance(raw_info, list) and (not action or not suffix):
        qq_seen = 0
        act_parts: list[str] = []
        suf_parts: list[str] = []
        for item in raw_info:
            if not isinstance(item, dict):
                continue
            itype = str(item.get("type") or "").strip().lower()
            if itype == "qq":
                qq_seen += 1
                continue
            if itype == "nor" or (not itype and item.get("txt")):
                txt = _clean_poke_fragment(item.get("txt"), max_len=60)
                if not txt:
                    continue
                if qq_seen <= 1 and not act_parts and not action:
                    act_parts.append(txt)
                elif qq_seen >= 2:
                    suf_parts.append(txt)
                elif act_parts or action:
                    suf_parts.append(txt)
        if not action and act_parts:
            action = _clean_poke_fragment("".join(act_parts), max_len=24)
        if not suffix and suf_parts:
            suffix = _clean_poke_fragment("".join(suf_parts), max_len=60)

    return (action or "戳了戳"), suffix


def format_poke_description(action: str = "", suffix: str = "") -> str:
    """Render `(action, suffix)` into natural second-person Chinese (e.g. '拍了拍你的脑袋')."""
    act = _clean_poke_fragment(action, max_len=24) or "戳了戳"
    suf = _clean_poke_fragment(suffix, max_len=60)

    # NapCat private poke raw_info often says '拍了拍我' where '我' refers to the bot
    if act.endswith("我"):
        act = act[:-1] + "你"
    elif act.startswith(_POKE_SELF_PRONOUN_PREFIXES):
        act = act.replace("我", "你", 1)

    base = act if "你" in act else f"{act}你"
    if not suf:
        return base
    if suf.startswith(("的", "，", ",", "。", "！", "!", "？", "?", "~", "～")):
        return f"{base}{suf}"
    return f"{base} {suf}"


def parse_onebot_poke_notice(obj: Any, bot_qq_id: str = "") -> dict | None:
    """Parse an inbound OneBot v11 / NapCat poke notice event.

    Returns a normalized dict if `obj` is a poke notice, else `None`.
    Handles both group pokes (`group_id > 0`) and friend/DM pokes (`group_id` absent or 0),
    as well as legacy `sender_id` / `user_id` variations.
    """
    if not isinstance(obj, dict):
        return None
    post_type = str(obj.get("post_type") or "").strip().lower()
    if post_type != "notice":
        return None
    notice_type = str(obj.get("notice_type") or "").strip().lower()
    sub_type = str(obj.get("sub_type") or "").strip().lower()
    if not ((notice_type == "notify" and sub_type == "poke") or notice_type == "poke"):
        return None

    bot_id = str(bot_qq_id or "").strip() or str(obj.get("self_id") or "").strip()
    target_id = str(obj.get("target_id") or "").strip()
    raw_uid = str(obj.get("user_id") or "").strip()
    raw_sid = str(obj.get("sender_id") or "").strip()

    actor_id = raw_uid or raw_sid
    # Compatibility with older OneBot friend-poke payloads where user_id=self_id, sender_id=friend
    if bot_id and actor_id == bot_id and raw_sid and raw_sid != bot_id and target_id == bot_id:
        actor_id = raw_sid

    raw_gid = str(obj.get("group_id") or "").strip()
    is_group = bool(raw_gid and raw_gid.isascii() and raw_gid.isdigit() and int(raw_gid) > 0)
    group_id = raw_gid if is_group else ""

    action, suffix = extract_poke_detail(obj)
    description = format_poke_description(action, suffix)

    now_ts = int(time.time())
    try:
        raw_t = obj.get("time")
        if raw_t is None or isinstance(raw_t, bool) or (isinstance(raw_t, float) and not math.isfinite(raw_t)):
            ev_ts = now_ts
        else:
            ev_ts = int(raw_t)
            if 100_000_000_000 <= ev_ts <= 100_000_000_000_000:
                ev_ts //= 1000
            if ev_ts <= 0 or ev_ts > now_ts + 86400:
                ev_ts = now_ts
    except (TypeError, ValueError, OverflowError):
        ev_ts = now_ts

    return {
        "is_group": is_group,
        "group_id": group_id,
        "actor_id": actor_id,
        "target_id": target_id,
        "bot_id": bot_id,
        "targets_bot": bool(bot_id and target_id == bot_id),
        "from_self": bool(bot_id and actor_id == bot_id),
        "action": action,
        "suffix": suffix,
        "description": description,
        "ts": ev_ts,
    }


def _poke_marker_sig(
    secret: str,
    chat_type: str,
    chat_id: str,
    sender_id: str,
    ts: int,
    action: str,
    suffix: str,
) -> str:
    payload = f"poke:v1|{chat_type}|{chat_id}|{sender_id}|{int(ts)}|{action}|{suffix}".encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), payload, hashlib.sha256).hexdigest()[:16]


def build_poke_marker(
    action: str,
    suffix: str,
    ts: int,
    chat_type: str,
    chat_id: str,
    sender_id: str,
    secret: str,
) -> str:
    """Build an HMAC-signed internal poke wire marker synthesized by ws-guard for wrapper."""
    act = _clean_poke_fragment(action, max_len=24) or "戳了戳"
    suf = _clean_poke_fragment(suffix, max_len=60)
    ctype = "group" if str(chat_type).strip().lower() == "group" else "private"
    cid = str(chat_id or "").strip()
    sid = str(sender_id or "").strip()
    ts_i = int(ts or time.time())
    sig = _poke_marker_sig(str(secret or ""), ctype, cid, sid, ts_i, act, suf)
    return f'[QQ戳一戳通知 action="{act}" suffix="{suf}" ts={ts_i} sig={sig}]'


def parse_verified_poke_marker(
    text: str,
    secret: str,
    chat_type: str,
    chat_id: str,
    sender_id: str,
    max_age_secs: int = 600,
    now_ts: float | None = None,
) -> dict | None:
    """Verify and parse an internal poke wire marker. Fail-closed on bad/missing secret or sig."""
    sec = str(secret or "")
    if not sec or not isinstance(text, str):
        return None
    m = _POKE_MARKER_RE.match(text)
    if not m:
        return None
    parsed = _parse_signed_marker_args(m.group(1), max_age_secs=max_age_secs, now_ts=now_ts)
    if parsed is None:
        return None
    args, sig, ts_i = parsed

    act = _clean_poke_fragment(args.get("action"), max_len=24) or "戳了戳"
    suf = _clean_poke_fragment(args.get("suffix"), max_len=60)
    ctype = "group" if str(chat_type).strip().lower() == "group" else "private"
    cid = str(chat_id or "").strip()
    sid = str(sender_id or "").strip()
    expected = _poke_marker_sig(sec, ctype, cid, sid, ts_i, act, suf)
    if not hmac.compare_digest(sig, expected):
        return None
    return {
        "action": act,
        "suffix": suf,
        "ts": ts_i,
        "description": format_poke_description(act, suf),
    }


# ---------------------------------------------------------------------------
# Inbound OneBot v11 Group Increase (新人进群) Parsing & Verified Wire Marker
# ---------------------------------------------------------------------------

_JOIN_MARKER_RE = re.compile(r"^\s*\[QQ进群通知\s+([^\]]+)\]\s*$")
_JOIN_MARKER_MAX_MEMBERS = 5


def _clean_join_uid(val: Any) -> str:
    """Validate and normalize a numeric QQ ID for group-join events and markers."""
    if isinstance(val, bool):
        return ""
    s = str(val if val is not None else "").strip()
    if not s or not s.isascii() or not s.isdigit() or len(s) > 20:
        return ""
    if int(s) <= 0:
        return ""
    return s


def _clean_join_name(val: Any, fallback: str = "", max_len: int = 32) -> str:
    """Sanitize a newcomer display name before serializing into a join wire marker."""
    s = _POKE_CONTROL_RE.sub(" ", str(val or ""))
    s = s.replace('"', "").replace("'", "").replace("\\", "")
    s = s.replace(",", " ")
    s = s.replace("[", "［").replace("]", "］")
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) > max_len:
        s = s[:max_len].rstrip()
    return s or str(fallback or "").strip()


def _normalize_join_members(
    user_ids: Any,
    names: Any,
    max_members: int = _JOIN_MARKER_MAX_MEMBERS,
) -> tuple[list[str], list[str]]:
    uid_list = list(user_ids) if isinstance(user_ids, (list, tuple)) else [user_ids]
    name_list = (
        list(names)
        if isinstance(names, (list, tuple))
        else ([names] if names is not None else [])
    )
    clean_uids: list[str] = []
    clean_names: list[str] = []
    seen: set[str] = set()
    cap = max(1, int(max_members))
    for idx, raw_uid in enumerate(uid_list):
        uid = _clean_join_uid(raw_uid)
        if not uid or uid in seen:
            continue
        seen.add(uid)
        raw_name = name_list[idx] if idx < len(name_list) else ""
        clean_uids.append(uid)
        clean_names.append(_clean_join_name(raw_name, fallback=uid))
        if len(clean_uids) >= cap:
            break
    return clean_uids, clean_names


def parse_onebot_group_increase_notice(obj: Any, bot_qq_id: str = "") -> dict | None:
    """Parse an inbound OneBot v11 / NapCat `group_increase` notice event.

    Returns a normalized dict (`group_id`, `user_id`, `operator_id`, `sub_type`,
    `bot_id`, `is_self`, `ts`) or `None` if `obj` is invalid / missing required fields.
    """
    if not isinstance(obj, dict):
        return None
    post_type = str(obj.get("post_type") or "").strip().lower()
    if post_type != "notice":
        return None
    notice_type = str(obj.get("notice_type") or "").strip().lower()
    if notice_type != "group_increase":
        return None

    gid = _clean_join_uid(obj.get("group_id"))
    uid = _clean_join_uid(obj.get("user_id"))
    if not gid or not uid:
        return None

    op = _clean_join_uid(obj.get("operator_id"))
    raw_sub = str(obj.get("sub_type") or "").strip().lower()
    if not raw_sub:
        sub_type = "approve"
    elif raw_sub in ("approve", "invite"):
        sub_type = raw_sub
    else:
        return None

    bot_id = str(bot_qq_id or "").strip() or str(obj.get("self_id") or "").strip()
    now_ts = int(time.time())
    try:
        raw_t = obj.get("time")
        if raw_t is None or isinstance(raw_t, bool) or (isinstance(raw_t, float) and not math.isfinite(raw_t)):
            ev_ts = now_ts
        else:
            ev_ts = int(raw_t)
            if 100_000_000_000 <= ev_ts <= 100_000_000_000_000:
                ev_ts //= 1000
            if ev_ts <= 0 or ev_ts > now_ts + 86400:
                ev_ts = now_ts
    except (TypeError, ValueError, OverflowError):
        ev_ts = now_ts

    return {
        "group_id": gid,
        "user_id": uid,
        "operator_id": op,
        "sub_type": sub_type,
        "bot_id": bot_id,
        "is_self": bool(bot_id and uid == bot_id),
        "ts": ev_ts,
    }


def _join_marker_sig(
    secret: str,
    chat_id: str,
    sender_id: str,
    uids_csv: str,
    names_csv: str,
    operator_id: str,
    sub_type: str,
    ts: int,
) -> str:
    payload = (
        f"join:v1|{chat_id}|{sender_id}|{uids_csv}|{names_csv}|"
        f"{operator_id}|{sub_type}|{int(ts)}"
    ).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), payload, hashlib.sha256).hexdigest()[:16]


def build_join_marker(
    user_ids: Any,
    names: Any,
    operator_id: Any,
    sub_type: str,
    ts: int,
    chat_id: str,
    secret: str,
) -> str:
    """Build an HMAC-signed internal group-join wire marker synthesized by ws-guard for wrapper."""
    clean_uids, clean_names = _normalize_join_members(
        user_ids, names, max_members=_JOIN_MARKER_MAX_MEMBERS
    )
    if not clean_uids:
        return ""
    op = _clean_join_uid(operator_id)
    sub = str(sub_type or "").strip().lower()
    if sub not in ("approve", "invite"):
        sub = "approve"
    cid = str(chat_id or "").strip()
    sid = clean_uids[-1]
    ts_i = int(ts or time.time())
    uids_csv = ",".join(clean_uids)
    names_csv = ",".join(clean_names)
    sig = _join_marker_sig(str(secret or ""), cid, sid, uids_csv, names_csv, op, sub, ts_i)
    return (
        f'[QQ进群通知 uids="{uids_csv}" names="{names_csv}" '
        f'op="{op}" sub="{sub}" ts={ts_i} sig={sig}]'
    )


def parse_verified_join_marker(
    text: str,
    secret: str,
    chat_id: str,
    sender_id: str,
    max_age_secs: int = 600,
    now_ts: float | None = None,
) -> dict | None:
    """Verify and parse an internal group-join wire marker. Fail-closed on bad/missing secret or sig."""
    sec = str(secret or "")
    if not sec or not isinstance(text, str):
        return None
    m = _JOIN_MARKER_RE.match(text)
    if not m:
        return None
    parsed = _parse_signed_marker_args(m.group(1), max_age_secs=max_age_secs, now_ts=now_ts)
    if parsed is None:
        return None
    args, sig, ts_i = parsed

    raw_uids_str = str(args.get("uids") or "").strip()
    raw_names_str = str(args.get("names") or "").strip()
    if not raw_uids_str or not raw_names_str:
        return None
    raw_uids = raw_uids_str.split(",")
    raw_names = raw_names_str.split(",")
    if (
        len(raw_uids) == 0
        or len(raw_uids) > _JOIN_MARKER_MAX_MEMBERS
        or len(raw_uids) != len(raw_names)
    ):
        return None

    clean_uids: list[str] = []
    clean_names: list[str] = []
    seen_uids: set[str] = set()
    for raw_u, raw_n in zip(raw_uids, raw_names):
        u = _clean_join_uid(raw_u)
        if not u or u != raw_u or u in seen_uids:
            return None
        n = _clean_join_name(raw_n, fallback=u)
        if not n or n != raw_n:
            return None
        seen_uids.add(u)
        clean_uids.append(u)
        clean_names.append(n)

    raw_op = str(args.get("op") or "").strip()
    op = ""
    if raw_op:
        op = _clean_join_uid(raw_op)
        if not op or op != raw_op:
            return None

    sub = str(args.get("sub") or "").strip().lower()
    if sub not in ("approve", "invite"):
        return None

    cid = str(chat_id or "").strip()
    sid = str(sender_id or "").strip()
    if not cid or not sid or sid != clean_uids[-1]:
        return None

    uids_csv = ",".join(clean_uids)
    names_csv = ",".join(clean_names)
    expected = _join_marker_sig(sec, cid, sid, uids_csv, names_csv, op, sub, ts_i)
    if not hmac.compare_digest(sig, expected):
        return None

    members = [{"user_id": u, "name": n} for u, n in zip(clean_uids, clean_names)]
    return {
        "user_ids": clean_uids,
        "names": clean_names,
        "members": members,
        "operator_id": op,
        "sub_type": sub,
        "ts": ts_i,
    }


# ---------------------------------------------------------------------------
# Inbound OneBot v11 Reply / Forward Context Extraction & Verified Wire Marker
# ---------------------------------------------------------------------------

_CQ_SEG_RE = re.compile(r"\[CQ:([a-zA-Z0-9_]+)(?:,([^\[\]]*))?\]")
_CTX_WIRE_RE = re.compile(r"\[QQ消息引用转发\s+([^\s\[\]][^\[\]]*)\]\s*$")
_CTX_WIRE_ANY_RE = re.compile(r"\[QQ消息引用转发\s+[^\s\[\]][^\[\]]*\]")
_SAFE_WIRE_ID_RE = re.compile(r"^[A-Za-z0-9_.:/+=-]{1,160}$")


def _clean_wire_id(val: Any) -> str:
    s = str(val or "").strip()
    if not s or not _SAFE_WIRE_ID_RE.match(s):
        return ""
    return s


def extract_reply_and_forward_ids(segments: Any, max_forwards: int = 3) -> tuple[str, list[str]]:
    """Extract `(reply_id, forward_ids)` from OneBot v11 segment list or CQ string."""
    reply_id = ""
    forward_ids: list[str] = []
    cap = max(1, int(max_forwards))

    if isinstance(segments, list):
        for seg in segments:
            if not isinstance(seg, dict):
                continue
            st = str(seg.get("type") or "").strip().lower()
            dt = seg.get("data") or {}
            if not isinstance(dt, dict):
                continue
            if st == "reply" and not reply_id:
                rid = _clean_wire_id(dt.get("id"))
                if rid:
                    reply_id = rid
            elif st == "forward" and len(forward_ids) < cap:
                fid = _clean_wire_id(
                    dt.get("id")
                    or dt.get("res_id")
                    or dt.get("resid")
                    or dt.get("message_id")
                )
                if fid and fid not in forward_ids:
                    forward_ids.append(fid)
    elif isinstance(segments, str):
        for m in _CQ_SEG_RE.finditer(segments):
            ctype = m.group(1).strip().lower()
            if ctype not in ("reply", "forward"):
                continue
            cdata = parse_cq_params(m.group(2) or "")
            if ctype == "reply" and not reply_id:
                rid = _clean_wire_id(cdata.get("id"))
                if rid:
                    reply_id = rid
            elif ctype == "forward" and len(forward_ids) < cap:
                fid = _clean_wire_id(
                    cdata.get("id")
                    or cdata.get("res_id")
                    or cdata.get("resid")
                    or cdata.get("message_id")
                )
                if fid and fid not in forward_ids:
                    forward_ids.append(fid)

    return reply_id, forward_ids


def _ctx_marker_sig(
    secret: str,
    chat_type: str,
    chat_id: str,
    sender_id: str,
    mid: str,
    reply_id: str,
    fwd_csv: str,
    ts: int,
) -> str:
    payload = (
        f"ctx:v1|{chat_type}|{chat_id}|{sender_id}|{mid}|{reply_id}|{fwd_csv}|{int(ts)}"
    ).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), payload, hashlib.sha256).hexdigest()[:16]


def build_context_wire_marker(
    mid: str,
    reply_id: str,
    forward_ids: list[str] | tuple[str, ...],
    ts: int,
    chat_type: str,
    chat_id: str,
    sender_id: str,
    secret: str,
) -> str:
    """Build an HMAC-signed internal reply/forward wire marker synthesized by ws-guard."""
    sec = str(secret or "")
    if not sec:
        return ""
    clean_mid = _clean_wire_id(mid)
    clean_reply = _clean_wire_id(reply_id)
    clean_fwds: list[str] = []
    for fid in forward_ids or ():
        cf = _clean_wire_id(fid)
        if cf and cf not in clean_fwds:
            clean_fwds.append(cf)
            if len(clean_fwds) >= 3:
                break
    if not clean_reply and not clean_fwds:
        return ""

    fwd_csv = ",".join(clean_fwds)
    ctype = "group" if str(chat_type).strip().lower() == "group" else "private"
    cid = str(chat_id or "").strip()
    sid = str(sender_id or "").strip()
    ts_i = int(ts or time.time())
    sig = _ctx_marker_sig(sec, ctype, cid, sid, clean_mid, clean_reply, fwd_csv, ts_i)

    parts = []
    if clean_mid:
        parts.append(f"mid={clean_mid}")
    if clean_reply:
        parts.append(f"reply={clean_reply}")
    if fwd_csv:
        parts.append(f"fwd={fwd_csv}")
    parts.append(f"ts={ts_i}")
    parts.append(f"sig={sig}")
    return f"[QQ消息引用转发 {' '.join(parts)}]"


def extract_verified_context_wire_marker(
    text: str,
    secret: str,
    chat_type: str,
    chat_id: str,
    sender_id: str,
    max_age_secs: int = 900,
    now_ts: float | None = None,
) -> tuple[str, dict | None]:
    """Verify and strip trailing `[QQ消息引用转发 ...]` wire marker from `text`.

    Fail-closed on missing/wrong secret, tampered signature, or expired timestamp:
    returns `(original_text, None)` so spoofed user text is never trusted.
    """
    if not isinstance(text, str) or not text or "[QQ消息引用转发" not in text:
        return ("" if text is None else str(text)), None
    sec = str(secret or "")
    if not sec:
        return text, None
    m = _CTX_WIRE_RE.search(text)
    if not m:
        return text, None

    args = parse_directive_args(m.group(1))
    sig = str(args.get("sig") or "").strip().lower()
    if len(sig) != 16:
        return text, None
    try:
        ts_i = int(args.get("ts") or "0")
    except ValueError:
        return text, None
    if ts_i <= 0:
        return text, None
    now = float(time.time() if now_ts is None else now_ts)
    if max_age_secs > 0 and abs(now - ts_i) > max_age_secs:
        return text, None

    clean_mid = _clean_wire_id(args.get("mid"))
    clean_reply = _clean_wire_id(args.get("reply"))
    raw_fwd = str(args.get("fwd") or "").strip()
    clean_fwds: list[str] = []
    if raw_fwd:
        for part in raw_fwd.split(","):
            cf = _clean_wire_id(part)
            if not cf:
                return text, None
            if cf not in clean_fwds:
                clean_fwds.append(cf)
    if not clean_reply and not clean_fwds:
        return text, None

    fwd_csv = ",".join(clean_fwds)
    ctype = "group" if str(chat_type).strip().lower() == "group" else "private"
    cid = str(chat_id or "").strip()
    sid = str(sender_id or "").strip()
    expected = _ctx_marker_sig(sec, ctype, cid, sid, clean_mid, clean_reply, fwd_csv, ts_i)
    if not hmac.compare_digest(sig, expected):
        return text, None

    cleaned = text[: m.start()].rstrip()
    return cleaned, {
        "mid": clean_mid,
        "reply_id": clean_reply,
        "forward_ids": clean_fwds,
        "ts": ts_i,
    }


_TURN_ENV_ANY_RE = re.compile(r"\[QQ回合工单\s+[^\s\[\]][^\[\]]*\]")


def strip_turn_envelope_markers(text: str) -> str:
    """Remove any internal `[QQ回合工单 ...]` markers."""
    if not text:
        return ""
    s = str(text)
    if "[QQ回合工单" not in s:
        return s.strip()
    return _TURN_ENV_ANY_RE.sub("", s).strip()


def strip_context_wire_markers(text: str) -> str:
    """Remove internal `[QQ消息引用转发 ...]` and `[QQ回合工单 ...]` markers (for archive cleanup)."""
    if not text:
        return ""
    s = str(text)
    if "[QQ消息引用转发" in s:
        s = _CTX_WIRE_ANY_RE.sub("", s)
    if "[QQ回合工单" in s:
        s = _TURN_ENV_ANY_RE.sub("", s)
    return s.strip()


# ---------------------------------------------------------------------------
# Bare @bot Mention Wire Marker (shared between ws-guard and wrapper)
# ---------------------------------------------------------------------------

BARE_MENTION_MARKER = "[只@了你]"
BARE_MENTION_PROMPT = "（对方只@了你一下，没有说别的，结合上文看看他是想叫你、催你还是有事找你）"
_SIGNED_BARE_MENTION_RE = re.compile(r"\[只@了你\s+([^\s\[\]][^\[\]]*)\]\s*$")
_ANY_BARE_MENTION_RE = re.compile(r"\[只@了你(?:\s+[^\s\[\]][^\[\]]*)?\]")


def _bare_mention_marker_sig(
    secret: str,
    chat_type: str,
    chat_id: str,
    sender_id: str,
    ts: int,
) -> str:
    payload = f"bare_mention:v1|{chat_type}|{chat_id}|{sender_id}|{int(ts)}".encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), payload, hashlib.sha256).hexdigest()[:16]


def make_bare_mention_marker(
    secret: str,
    chat_type: str,
    chat_id: str,
    sender_id: str,
    ts: int | None = None,
) -> str:
    """Build an HMAC-signed bare-@bot wire marker synthesized by ws-guard."""
    sec = str(secret or "")
    if not sec:
        return ""
    ctype = "group" if str(chat_type).strip().lower() == "group" else "private"
    cid = str(chat_id or "").strip()
    sid = str(sender_id or "").strip()
    ts_i = int(time.time() if ts is None else ts)
    if ts_i <= 0:
        ts_i = int(time.time())
    sig = _bare_mention_marker_sig(sec, ctype, cid, sid, ts_i)
    return f"[只@了你 ts={ts_i} sig={sig}]"


def extract_verified_bare_mention_marker(
    text: str,
    secret: str,
    chat_type: str,
    chat_id: str,
    sender_id: str,
    max_age_secs: int = 600,
    now_ts: float | None = None,
) -> tuple[str, bool]:
    """Verify and strip a trailing HMAC-signed `[只@了你 ts=... sig=...]` marker.

    Fail-closed on missing/wrong secret, unsigned literal `[只@了你]`, tampered
    signature, cross-chat/sender mismatch, or expired timestamp: returns
    `(original_text, False)`.
    """
    if not isinstance(text, str) or not text or "[只@了你" not in text:
        return ("" if text is None else str(text)), False
    sec = str(secret or "")
    if not sec:
        return text, False
    m = _SIGNED_BARE_MENTION_RE.search(text)
    if not m:
        return text, False
    parsed = _parse_signed_marker_args(m.group(1), max_age_secs=max_age_secs, now_ts=now_ts)
    if parsed is None:
        return text, False
    _args, sig, ts_i = parsed

    ctype = "group" if str(chat_type).strip().lower() == "group" else "private"
    cid = str(chat_id or "").strip()
    sid = str(sender_id or "").strip()
    expected = _bare_mention_marker_sig(sec, ctype, cid, sid, ts_i)
    if not hmac.compare_digest(sig, expected):
        return text, False
    cleaned = text[: m.start()].rstrip()
    return cleaned, True


def strip_bare_mention_markers(text: str) -> str:
    """Remove any signed or legacy `[只@了你...]` markers (for archive cleanup)."""
    if not text:
        return ""
    s = str(text)
    if "[只@了你" not in s:
        return s.strip()
    return _ANY_BARE_MENTION_RE.sub("", s).strip()


def strip_bare_mention_marker(text: str) -> tuple[str, bool]:
    """Strip ws-guard's `BARE_MENTION_MARKER` when `text` equals or ends with it.

    Returns `(cleaned_text, had_marker)`.
    """
    if not isinstance(text, str) or not text:
        return ("" if text is None else str(text)), False
    stripped = text.strip()
    if stripped == BARE_MENTION_MARKER:
        return "", True
    if stripped.endswith(BARE_MENTION_MARKER):
        cleaned = stripped[: -len(BARE_MENTION_MARKER)].rstrip()
        return cleaned, True
    return text, False


# ---------------------------------------------------------------------------
# NapCat HTTP API Helper (No-Proxy, No-Redirect, Bounded Read)
# ---------------------------------------------------------------------------

def napcat_api_post(
    http_url: str,
    token: str,
    endpoint: str,
    payload: dict,
    timeout: float = 2.5,
    max_bytes: int = _DEFAULT_NAPCAT_MAX_BYTES,
) -> tuple[bool, Any, str]:
    """POST a JSON request to NapCat HTTP API without proxy or redirects, with byte cap."""
    base_url = str(http_url or "").strip().rstrip("/")
    if not base_url:
        return False, None, "未配置 NAPCAT_HTTP_URL"
    try:
        parsed_base = urllib.parse.urlparse(base_url)
    except Exception:
        return False, None, "无效的 NAPCAT_HTTP_URL"
    if (parsed_base.scheme or "").lower() not in ("http", "https") or not parsed_base.hostname:
        return False, None, "无效的 NAPCAT_HTTP_URL 协议或主机"
    raw_base_host, _base_port = _parse_strict_authority(parsed_base.netloc)
    if not raw_base_host:
        return False, None, "无效的 NAPCAT_HTTP_URL 主机或端口"

    url = f"{base_url}/{str(endpoint or '').lstrip('/')}"
    data = json.dumps(payload if payload is not None else {}, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    limit = max(1024, int(max_bytes or _DEFAULT_NAPCAT_MAX_BYTES))
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read(limit + 1)
            if len(raw) > limit:
                return False, None, "NapCat 响应体积超过上限"
            obj = json.loads(raw.decode("utf-8", errors="replace"))
            if not isinstance(obj, dict):
                return False, None, "无效的 NapCat 响应格式"
            ok = (obj.get("status") == "ok" or obj.get("retcode") == 0) and str(
                obj.get("status", "")
            ).lower() != "failed"
            if ok:
                return True, obj.get("data"), ""
            err_msg = obj.get("wording") or obj.get("message") or f"retcode={obj.get('retcode')}"
            return False, obj.get("data"), str(err_msg)
    except Exception as exc:
        return False, None, str(exc)


# ---------------------------------------------------------------------------
# Strict DM Message Ownership Verification (P0 Security)
# ---------------------------------------------------------------------------

def verify_dm_msg_ownership(
    msg_obj: dict,
    dm_user_id: str,
    bot_qq_id: str = "",
) -> bool:
    """Strictly verify a NapCat `get_msg` object belongs to the DM with `dm_user_id`.

    Fail-closed rules:
    - Reject non-dicts, group messages (`message_type == "group"`), or any `group_id`.
    - Reject if `dm_user_id` is empty.
    - Accept ONLY when:
      1. The DM peer sent the message (`user_id == dm_user_id`) and `target_id`/`peer_id`
         is absent, `bot_qq_id` is absent, or `target_id == bot_qq_id`; OR
      2. The bot sent the message (`bot_qq_id` is known and `user_id == bot_qq_id`)
         AND `target_id`/`peer_id` explicitly equals `dm_user_id`.
    - NEVER accept `bot_qq_id` alone via OR (which would leak other users' DMs).
    """
    if not isinstance(msg_obj, dict):
        return False
    mtype = str(msg_obj.get("message_type") or "").strip().lower()
    if mtype == "group" or msg_obj.get("group_id"):
        return False

    dm_uid = str(dm_user_id or "").strip()
    if not dm_uid:
        return False
    bot_uid = str(bot_qq_id or "").strip()

    muid = str(msg_obj.get("user_id") or "").strip()
    target_id = str(msg_obj.get("target_id") or msg_obj.get("peer_id") or "").strip()

    if muid == dm_uid and (not target_id or not bot_uid or target_id == bot_uid):
        return True
    if bot_uid and muid == bot_uid and target_id == dm_uid:
        return True
    return False


# ---------------------------------------------------------------------------
# Strict Public IP / URL Validation & Safe Redirect Download (SSRF Protection)
# ---------------------------------------------------------------------------

_IPV6_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
_IPV6_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
_IPV6_V4_COMPAT_NET = ipaddress.ip_network("::/96")
_IPV6_V4_TRANSLATED_NET = ipaddress.ip_network("::ffff:0:0:0/96")


def _ip_obj_is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _ip_obj_is_public(ip.ipv4_mapped)
        if ip.sixtofour is not None and not _ip_obj_is_public(ip.sixtofour):
            return False
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            if not _ip_obj_is_public(server_ip) or not _ip_obj_is_public(client_ip):
                return False
        if ip in _IPV6_NAT64_LOCAL_NET:
            if not _ip_obj_is_public(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)):
                return False
            return False
        if ip in _IPV6_NAT64_NET or ip in _IPV6_V4_TRANSLATED_NET:
            if not _ip_obj_is_public(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)):
                return False
        if ip in _IPV6_V4_COMPAT_NET:
            if ip.is_loopback or ip.is_unspecified:
                return False
            if not _ip_obj_is_public(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)):
                return False
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    return True


def is_public_ip(ip_str: str) -> bool:
    """Return True iff `ip_str` parses as a strictly globally routable public IP."""
    if isinstance(ip_str, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return _ip_obj_is_public(ip_str)
    if not isinstance(ip_str, str):
        return False
    s = ip_str.strip().strip("[]")
    if not s or "%" in s:
        return False
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return _ip_obj_is_public(ip)


def _parse_strict_authority(netloc: str) -> tuple[str | None, int | None]:
    """Parse URL authority into `(raw_host, port_or_None)` rejecting non-ASCII/invalid ports."""
    nl = str(netloc or "").strip()
    if not nl or any(ch in nl for ch in ("@", " ", "\t", "\r", "\n", "\\", "/", "?", "#")):
        return None, None
    if nl.startswith("["):
        end = nl.find("]")
        if end == -1:
            return None, None
        host = nl[1:end].strip()
        rest = nl[end + 1:]
        if not host:
            return None, None
        if not rest:
            return host, None
        if not rest.startswith(":"):
            return None, None
        port_s = rest[1:]
        if not (port_s.isascii() and _ASCII_PORT_RE.match(port_s)):
            return None, None
        port = int(port_s)
        return (host, port) if 1 <= port <= 65535 else (None, None)
    if ":" in nl:
        host, port_s = nl.rsplit(":", 1)
        if not host or ":" in host or not (port_s.isascii() and _ASCII_PORT_RE.match(port_s)):
            return None, None
        port = int(port_s)
        return (host, port) if 1 <= port <= 65535 else (None, None)
    return nl, None


def _normalize_ascii_host(host: str) -> str | None:
    """Validate and IDNA-normalize a hostname to canonical lowercase ASCII.

    Rejects fullwidth/ideographic dots, non-ASCII digits, halfwidth/fullwidth ASCII forms,
    control/format/whitespace Unicode characters, and invalid IDNA labels.
    """
    h = str(host or "").strip().strip("[]").lower()
    if not h:
        return None
    if not h.isascii():
        for ch in h:
            if ch in _FULLWIDTH_HOST_DOTS:
                return None
            if not ch.isascii():
                if ch.isdigit() or ("\uff01" <= ch <= "\uff5e"):
                    return None
                if unicodedata.category(ch) in _DISALLOWED_HOST_UNICODE_CATS:
                    return None
        try:
            h = h.encode("idna").decode("ascii").lower()
        except (UnicodeError, ValueError):
            return None
    if ".." in h or h.startswith("."):
        return None
    h = h.rstrip(".")
    if not h or not h.isascii():
        return None
    if any(ord(c) <= 32 or ord(c) == 127 for c in h):
        return None
    return h


def _resolve_and_validate_public_url(
    url: str,
    resolve_dns: bool = True,
    allowed_ports: tuple[int, ...] | set[int] | frozenset[int] = _ALLOWED_PUBLIC_PORTS,
    allow_fake_ip_qq_media: bool = False,
) -> tuple[dict | None, str]:
    """Validate URL and perform single DNS resolution verifying ALL returned IPs are public.

    allow_fake_ip_qq_media: also accept a DNS answer made up entirely of proxy
    fake-ip placeholders (198.18.0.0/15), but only for QQ image CDN hostnames.
    """
    if not isinstance(url, str):
        return None, "无效的链接格式"
    if not url or len(url) > 2048:
        return None, "链接为空或长度超限"
    if any(ord(c) <= 0x20 or ord(c) == 0x7F or c.isspace() for c in url):
        return None, "链接包含非法控制字符或空白"
    if "\\" in url.split("?", 1)[0].split("#", 1)[0]:
        return None, "链接包含非法反斜杠"
    u = url
    try:
        parsed = urllib.parse.urlparse(u)
    except ValueError:
        return None, "无效的链接端口"
    except Exception:
        return None, "链接解析失败"

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None, "仅允许 HTTP/HTTPS 协议"

    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        return None, "禁止在公网链接中携带凭据"

    raw_host, port = _parse_strict_authority(parsed.netloc)
    if not raw_host:
        return None, "无效的链接主机名或端口"

    eff_port = port if port is not None else (443 if scheme == "https" else 80)
    if eff_port not in allowed_ports:
        return None, f"禁止访问非标准端口 ({eff_port})"

    if "%" in raw_host:
        return None, "链接主机名禁止包含 IPv6 区域标识或百分号字符"
    host = _normalize_ascii_host(raw_host)
    if not host:
        return None, "链接包含无效或非法的非 ASCII 主机名"
    if host in _BLOCKED_HOSTNAMES or any(host.endswith(suf) for suf in _BLOCKED_HOST_SUFFIXES):
        return None, "链接指向禁止访问的本机/内网域名"

    resolved_ips: list[str] = []
    is_ip_literal = False

    # 1. Standard IPv4 / IPv6 literal
    try:
        ip_obj = ipaddress.ip_address(host)
        is_ip_literal = True
        if not _ip_obj_is_public(ip_obj):
            return None, "链接指向非公网 IP 地址"
        resolved_ips.append(str(ip_obj))
    except ValueError:
        if ":" in host:
            return None, "链接包含无效的 IPv6 地址字面量"

    # 2. Non-standard IPv4 encodings (decimal 2130706433, hex 0x7f000001, octal 010.0.0.1, shorthand 127.1)
    if not is_ip_literal:
        try:
            packed = socket.inet_aton(host)
        except OSError:
            packed = None
        if packed is not None:
            dotted = socket.inet_ntoa(packed)
            if dotted != host:
                return None, "链接禁止使用非标准 IPv4 字面量"
            is_ip_literal = True
            if not is_public_ip(dotted):
                return None, "链接指向非公网 IP 地址"
            resolved_ips.append(dotted)

    # 3. Single DNS resolution: EVERY returned address MUST be strictly public unicast
    if not is_ip_literal and resolve_dns:
        try:
            infos = socket.getaddrinfo(host, eff_port, type=socket.SOCK_STREAM)
        except (socket.gaierror, OSError, ValueError):
            return None, "域名解析失败"
        if not infos:
            return None, "域名未解析到可用公网地址"
        addrs = [str(info[4][0]) for info in infos]
        fake_ip_ok = bool(
            allow_fake_ip_qq_media
            and is_qq_media_host(host)
            and addrs
            and all(_is_fake_ip(a) for a in addrs)
        )
        seen_ips: set[str] = set()
        for addr in addrs:
            if not fake_ip_ok and not is_public_ip(addr):
                return None, "域名解析结果包含非公网地址，已拦截"
            if addr not in seen_ips:
                seen_ips.add(addr)
                resolved_ips.append(addr)
        if not resolved_ips:
            return None, "域名未解析到有效公网 IP"

    path_part = parsed.path or "/"
    if not path_part.startswith("/"):
        path_part = "/" + path_part
    target = f"{path_part}?{parsed.query}" if parsed.query else path_part
    if any(ch in target for ch in ("\r", "\n", "\x00")):
        return None, "链接路径包含非法字符"

    host_header = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    if eff_port != default_port:
        host_header = f"{host_header}:{eff_port}"

    return {
        "url": u,
        "scheme": scheme,
        "host": host,
        "host_header": host_header,
        "port": eff_port,
        "target": target,
        "ips": resolved_ips,
    }, ""


def is_safe_public_url(
    url: str, resolve_dns: bool = True, allow_fake_ip_qq_media: bool = False
) -> bool:
    """Validate that `url` is an http/https URL pointing strictly to a public host/IP on port 80/443."""
    info, _ = _resolve_and_validate_public_url(
        url, resolve_dns=resolve_dns, allow_fake_ip_qq_media=allow_fake_ip_qq_media
    )
    return info is not None


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that connects directly to a pre-validated IP (anti-DNS-rebinding)."""

    def __init__(self, host: str, pinned_ip: str, port: int, timeout: float):
        super().__init__(host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a pre-validated IP while preserving TLS SNI & hostname check."""

    def __init__(
        self,
        host: str,
        pinned_ip: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
    ):
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise


def _content_type_matches(
    content_type: str,
    allowed_content_types: tuple[str, ...] | list[str] | set[str] | frozenset[str],
) -> bool:
    ct = str(content_type or "").split(";", 1)[0].strip().lower()
    for pat in allowed_content_types:
        p = str(pat or "").strip().lower()
        if not p:
            if not ct:
                return True
            continue
        if p.endswith("/"):
            if ct.startswith(p):
                return True
        elif ct == p:
            return True
    return False


def download_safe_public_bytes(
    url: str,
    max_bytes: int,
    timeout: float = 6.0,
    headers: dict | None = None,
    *,
    allowed_content_types: tuple[str, ...] | list[str] | set[str] | frozenset[str] | None = None,
    blocked_content_types: tuple[str, ...] | list[str] | set[str] | frozenset[str] | None = None,
    max_redirects: int = 5,
    allowed_ports: tuple[int, ...] | set[int] | frozenset[int] = _ALLOWED_PUBLIC_PORTS,
    allow_fake_ip_qq_media: bool = False,
) -> tuple[bytes | None, str]:
    """Download bytes from a verified public HTTP(S) URL with IP pinning, manual redirects,
    no proxy, Content-Type pre-check, and wall-clock total timeout (anti-SSRF / DNS rebinding / Slowloris).

    allow_fake_ip_qq_media is re-checked on every redirect hop, so a QQ CDN URL
    redirecting elsewhere still gets the strict public-IP check.
    """
    base_headers: dict[str, str] = {"User-Agent": _DEFAULT_USER_AGENT}
    if isinstance(headers, dict):
        for hk, hv in headers.items():
            sk = str(hk or "").strip()
            sv = str(hv or "").strip()
            if not sk or any(ch in sk or ch in sv for ch in ("\r", "\n", "\x00")):
                continue
            if sk.lower() == "host":
                continue
            base_headers[sk] = sv

    limit = max(1, int(max_bytes))
    total_timeout = max(0.5, float(timeout or 6.0))
    deadline = time.monotonic() + total_timeout
    max_hops = max(0, int(max_redirects))
    current_url = url if isinstance(url, str) else ""
    ssl_ctx: ssl.SSLContext | None = None
    initial_origin: tuple[str, str, int] | None = None

    for hop in range(max_hops + 1):
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None, "下载超时"

        info, err = _resolve_and_validate_public_url(
            current_url,
            resolve_dns=True,
            allowed_ports=allowed_ports,
            allow_fake_ip_qq_media=allow_fake_ip_qq_media,
        )
        if not info or not info["ips"]:
            if hop > 0:
                return None, "重定向目标为非公网地址，已拦截"
            return None, err or "链接不安全或指向内网/本机地址"

        origin = (info["scheme"], info["host"], info["port"])
        if initial_origin is None:
            initial_origin = origin

        req_headers = dict(base_headers)
        req_headers["Host"] = info["host_header"]
        req_headers["Connection"] = "close"
        if origin != initial_origin:
            for sensitive_h in list(req_headers.keys()):
                if sensitive_h.lower() in ("authorization", "cookie", "proxy-authorization"):
                    req_headers.pop(sensitive_h, None)

        conn: http.client.HTTPConnection | None = None
        last_conn_err: Exception | None = None
        resp: http.client.HTTPResponse | None = None
        try:
            for candidate_ip in info["ips"][:3]:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return None, "下载超时"
                if info["scheme"] == "https":
                    if ssl_ctx is None:
                        ssl_ctx = ssl.create_default_context()
                    c: http.client.HTTPConnection = _PinnedHTTPSConnection(
                        info["host"],
                        pinned_ip=candidate_ip,
                        port=info["port"],
                        timeout=rem,
                        context=ssl_ctx,
                    )
                else:
                    c = _PinnedHTTPConnection(
                        info["host"],
                        pinned_ip=candidate_ip,
                        port=info["port"],
                        timeout=rem,
                    )
                try:
                    c.connect()
                    conn = c
                    break
                except Exception as exc:
                    last_conn_err = exc
                    try:
                        c.close()
                    except Exception:
                        pass

            if conn is None:
                return None, str(last_conn_err or "连接目标主机失败")

            rem = deadline - time.monotonic()
            if rem <= 0:
                return None, "下载超时"
            if conn.sock is not None:
                conn.sock.settimeout(rem)

            conn.putrequest("GET", info["target"], skip_host=True, skip_accept_encoding=False)
            for hk, hv in req_headers.items():
                conn.putheader(hk, hv)
            conn.endheaders()

            rem = deadline - time.monotonic()
            if rem <= 0:
                return None, "下载超时"
            if conn.sock is not None:
                conn.sock.settimeout(rem)

            resp = conn.getresponse()

            if resp.status in (301, 302, 303, 307, 308):
                if hop >= max_hops:
                    return None, "重定向次数过多"
                loc = str(resp.getheader("Location") or "").strip()
                if not loc:
                    return None, "重定向缺少目标地址"
                current_url = urllib.parse.urljoin(info["url"], loc)
                continue

            if resp.status < 200 or resp.status >= 300:
                return None, f"HTTP {resp.status}"

            raw_cl = str(resp.getheader("Content-Length") or "").strip()
            if raw_cl and raw_cl.isascii() and raw_cl.isdigit() and int(raw_cl) > limit:
                return None, "下载内容体积超过上限"

            resp_ct = str(resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
            if blocked_content_types and resp_ct and _content_type_matches(resp_ct, blocked_content_types):
                return None, f"不支持的响应内容类型: {resp_ct}"
            if allowed_content_types is not None and not _content_type_matches(resp_ct, allowed_content_types):
                return None, f"不支持的响应内容类型: {resp_ct or '未知'}"

            buf = bytearray()
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return None, "下载超时"
                if conn.sock is not None:
                    conn.sock.settimeout(rem)
                remaining = limit + 1 - len(buf)
                chunk = resp.read(min(65536, max(1, remaining)))
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > limit:
                    return None, "下载内容体积超过上限"

            if not buf:
                return None, "下载内容为空"
            return bytes(buf), ""
        except socket.timeout:
            return None, "下载超时"
        except TimeoutError:
            return None, "下载超时"
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", None)
            return None, str(reason or exc)
        except Exception as exc:
            return None, str(exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    return None, "重定向次数过多"


download_safe_public_bytes._supports_content_type_check = True  # type: ignore[attr-defined]
