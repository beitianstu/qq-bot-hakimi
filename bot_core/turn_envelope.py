#!/usr/bin/env python3
"""HMAC-signed Turn Envelope carried atomically from ws-guard to agy-acp-wrapper.

Solves the lossy-tunnel problem across cc-connect without modifying cc-connect:
every non-command QQ event dispatched by `onebot-ws-guard.py` carries verified
causal metadata (turn id, message id, previous real group message anchor,
explicit addressing flag, coalesced message ids, reply/forward ids, timestamp).

Standard library only (Python 3.9+). Fail-closed on bad/missing secret,
tampered signature, cross-chat/sender replay, or stale timestamp.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from typing import Any

TURN_ENVELOPE_TAG = "QQ回合工单"

_TURN_ENV_TAIL_RE = re.compile(r"(?:\r?\n)?\[QQ回合工单\s+([^\]]+)\]\s*$")
_TURN_ENV_ANY_RE = re.compile(r"(?:\r?\n)?\[QQ回合工单\s+[^\]]+\]")
_ARG_TOKEN_RE = re.compile(
    r'([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s\]]+))'
)
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:/+=-]{1,160}$")

MAX_MERGED_MIDS = 8
MAX_FORWARD_IDS = 3


def _clean_id(val: Any) -> str:
    s = str(val or "").strip()
    if not s or not _SAFE_ID_RE.match(s):
        return ""
    return s


def _clean_id_list(vals: Any, cap: int) -> list[str]:
    out: list[str] = []
    if isinstance(vals, str):
        items = vals.split(",")
    elif isinstance(vals, (list, tuple, set)):
        items = list(vals)
    else:
        return out
    for v in items:
        cid = _clean_id(v)
        if cid and cid not in out:
            out.append(cid)
            if len(out) >= cap:
                break
    return out


def _clean_tid(val: Any) -> int:
    if isinstance(val, bool) or val is None or val == "":
        return 0
    try:
        n = int(val)
    except (TypeError, ValueError):
        return 0
    if n < 0 or n > 10**12:
        return 0
    return n


def _parse_args(raw_args: str) -> dict[str, str]:
    args: dict[str, str] = {}
    for m in _ARG_TOKEN_RE.finditer(raw_args or ""):
        k = m.group(1).strip().lower()
        v = (
            m.group(2)
            if m.group(2) is not None
            else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))
        )
        args[k] = v.strip()
    return args


def _turn_envelope_sig(
    secret: str,
    chat_type: str,
    chat_id: str,
    sender_id: str,
    tid: int,
    mid: str,
    ref_mid: str,
    addr: int,
    soft: int,
    mids_csv: str,
    reply_id: str,
    fwd_csv: str,
    ts: int,
) -> str:
    payload = (
        f"turn:v1|{chat_type}|{chat_id}|{sender_id}|{int(tid)}|{mid}|{ref_mid}|"
        f"{int(addr)}|{int(soft)}|{mids_csv}|{reply_id}|{fwd_csv}|{int(ts)}"
    ).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), payload, hashlib.sha256).hexdigest()[:16]


def build_turn_envelope(
    *,
    secret: str,
    chat_type: str,
    chat_id: str,
    sender_id: str,
    tid: int = 0,
    mid: str = "",
    ref_mid: str = "",
    addr: bool = False,
    soft: bool = False,
    mids: list[str] | tuple[str, ...] | None = None,
    reply_id: str = "",
    forward_ids: list[str] | tuple[str, ...] | None = None,
    ts: int | None = None,
) -> str:
    """Build an HMAC-signed `[QQ回合工单 ...]` wire marker.

    Returns `""` if `secret` is empty (fail-closed graceful degradation).
    """
    sec = str(secret or "")
    if not sec:
        return ""
    ctype = "group" if str(chat_type).strip().lower() == "group" else "private"
    cid = str(chat_id or "").strip()
    sid = str(sender_id or "").strip()
    if not cid or not sid:
        return ""

    tid_i = _clean_tid(tid)
    clean_mid = _clean_id(mid)
    clean_ref = _clean_id(ref_mid)
    addr_i = 1 if addr else 0
    soft_i = 1 if soft else 0
    clean_mids = _clean_id_list(mids or (), MAX_MERGED_MIDS)
    mids_csv = ",".join(clean_mids)
    clean_reply = _clean_id(reply_id)
    clean_fwds = _clean_id_list(forward_ids or (), MAX_FORWARD_IDS)
    fwd_csv = ",".join(clean_fwds)
    try:
        ts_i = int(time.time() if ts is None else ts)
    except (TypeError, ValueError):
        ts_i = int(time.time())
    if ts_i <= 0:
        ts_i = int(time.time())

    sig = _turn_envelope_sig(
        sec,
        ctype,
        cid,
        sid,
        tid_i,
        clean_mid,
        clean_ref,
        addr_i,
        soft_i,
        mids_csv,
        clean_reply,
        fwd_csv,
        ts_i,
    )

    parts: list[str] = []
    if tid_i > 0:
        parts.append(f"tid={tid_i}")
    if clean_mid:
        parts.append(f"mid={clean_mid}")
    if clean_ref:
        parts.append(f"ref={clean_ref}")
    parts.append(f"addr={addr_i}")
    if soft_i:
        parts.append("soft=1")
    if mids_csv:
        parts.append(f"mids={mids_csv}")
    if clean_reply:
        parts.append(f"reply={clean_reply}")
    if fwd_csv:
        parts.append(f"fwd={fwd_csv}")
    parts.append(f"ts={ts_i}")
    parts.append(f"sig={sig}")
    return f"[{TURN_ENVELOPE_TAG} {' '.join(parts)}]"


def extract_verified_turn_envelope(
    text: str,
    *,
    secret: str,
    chat_type: str,
    chat_id: str,
    sender_id: str,
    max_age_secs: int = 900,
    now_ts: float | None = None,
) -> tuple[str, dict[str, Any] | None]:
    """Verify and strip a trailing `[QQ回合工单 ...]` marker from `text`.

    Fail-closed: returns `(original_text, None)` on missing/wrong secret,
    bad/tampered signature, expired timestamp, or chat/sender mismatch.
    """
    if not isinstance(text, str) or not text:
        return ("" if text is None else str(text)), None
    sec = str(secret or "")
    if not sec:
        return text, None
    m = _TURN_ENV_TAIL_RE.search(text)
    if not m:
        return text, None

    args = _parse_args(m.group(1))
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

    raw_tid = args.get("tid", "")
    tid_i = 0
    if raw_tid:
        tid_i = _clean_tid(raw_tid)
        if tid_i <= 0 or str(tid_i) != raw_tid:
            return text, None

    raw_mid = args.get("mid", "")
    clean_mid = _clean_id(raw_mid) if raw_mid else ""
    if raw_mid and clean_mid != raw_mid:
        return text, None

    raw_ref = args.get("ref", "")
    clean_ref = _clean_id(raw_ref) if raw_ref else ""
    if raw_ref and clean_ref != raw_ref:
        return text, None

    raw_addr = args.get("addr", "")
    if raw_addr not in ("0", "1"):
        return text, None
    addr_i = 1 if raw_addr == "1" else 0

    raw_soft = args.get("soft", "0")
    if raw_soft not in ("0", "1"):
        return text, None
    soft_i = 1 if raw_soft == "1" else 0

    raw_mids = args.get("mids", "")
    clean_mids: list[str] = []
    if raw_mids:
        parts = raw_mids.split(",")
        if len(parts) > MAX_MERGED_MIDS:
            return text, None
        for p in parts:
            cp = _clean_id(p)
            if not cp or cp != p or cp in clean_mids:
                return text, None
            clean_mids.append(cp)

    raw_reply = args.get("reply", "")
    clean_reply = _clean_id(raw_reply) if raw_reply else ""
    if raw_reply and clean_reply != raw_reply:
        return text, None

    raw_fwd = args.get("fwd", "")
    clean_fwds: list[str] = []
    if raw_fwd:
        parts = raw_fwd.split(",")
        if len(parts) > MAX_FORWARD_IDS:
            return text, None
        for p in parts:
            cp = _clean_id(p)
            if not cp or cp != p or cp in clean_fwds:
                return text, None
            clean_fwds.append(cp)

    mids_csv = ",".join(clean_mids)
    fwd_csv = ",".join(clean_fwds)
    ctype = "group" if str(chat_type).strip().lower() == "group" else "private"
    cid = str(chat_id or "").strip()
    sid = str(sender_id or "").strip()
    expected = _turn_envelope_sig(
        sec,
        ctype,
        cid,
        sid,
        tid_i,
        clean_mid,
        clean_ref,
        addr_i,
        soft_i,
        mids_csv,
        clean_reply,
        fwd_csv,
        ts_i,
    )
    if not hmac.compare_digest(sig, expected):
        return text, None

    cleaned = text[: m.start()].rstrip()
    return cleaned, {
        "tid": tid_i,
        "mid": clean_mid,
        "ref_mid": clean_ref,
        "addr": bool(addr_i),
        "soft": bool(soft_i),
        "mids": clean_mids,
        "reply_id": clean_reply,
        "forward_ids": clean_fwds,
        "ts": ts_i,
    }


def strip_turn_envelope(text: str) -> str:
    """Remove any internal `[QQ回合工单 ...]` markers (for memory/archive cleanup)."""
    if not text:
        return ""
    return _TURN_ENV_ANY_RE.sub("", str(text)).strip()


def attach_turn_envelope_to_onebot_raw(
    raw: str,
    envelope: str,
    *,
    preserve_bare_mention_tail: bool = False,
) -> str:
    """Attach a signed turn envelope to a serialized OneBot v11 message event.

    Appends a dedicated text segment so earlier segments (e.g. poke/join wire
    markers, plain text at index 0, or reply/forward context markers) stay at
    their original positions. When `preserve_bare_mention_tail` is True and the
    final segment is a bare `@bot` marker (`[只@了你 ...]`), inserts the
    envelope right before that final segment so trailing bare-mention checks
    keep seeing `[只@了你 ...]` at `message[-1]`.
    """
    if not envelope or not raw:
        return raw
    try:
        obj = json.loads(raw)
    except Exception:
        return raw
    if not isinstance(obj, dict):
        return raw

    msg = obj.get("message")
    if isinstance(msg, list):
        new_segs = list(msg)
        if (
            preserve_bare_mention_tail
            and new_segs
            and isinstance(new_segs[-1], dict)
            and new_segs[-1].get("type") == "text"
            and str((new_segs[-1].get("data") or {}).get("text") or "").lstrip().startswith("[只@了你")
        ):
            new_segs.insert(-1, {"type": "text", "data": {"text": envelope + "\n"}})
        else:
            has_prior_text = any(
                isinstance(s, dict)
                and s.get("type") == "text"
                and str((s.get("data") or {}).get("text") or "").strip()
                for s in new_segs
            )
            new_segs.append(
                {"type": "text", "data": {"text": ("\n" if has_prior_text else "") + envelope}}
            )
        obj["message"] = new_segs
    elif isinstance(msg, str):
        if preserve_bare_mention_tail and "[只@了你" in msg:
            idx = msg.rfind("[只@了你")
            prefix = msg[:idx]
            tail = msg[idx:]
            sep = "\n" if prefix and not prefix.endswith("\n") else ""
            obj["message"] = f"{prefix}{sep}{envelope}\n{tail}"
        else:
            obj["message"] = (msg + "\n" + envelope) if msg else envelope
    else:
        obj["message"] = [{"type": "text", "data": {"text": envelope}}]
    return json.dumps(obj, ensure_ascii=False)
