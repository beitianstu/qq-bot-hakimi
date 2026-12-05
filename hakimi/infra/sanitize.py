"""Layer 0 untrusted text sanitization, Pre-L0 redaction, and trace observability.

Single source of truth shared across infra, store, qq, memory_engine, and webui.
Python 3.9+ stdlib only. Zero business dependencies (breaks chat_history -> memory_engine inversion).
"""
from __future__ import annotations

import os
import re
import time
import uuid
from typing import Any, Dict, Iterable

_CTRL_BIDI_RE = re.compile(
    r"[\r\n\t\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+"
)
_CTRL_KEEP_NL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+"
)
_CTRL_ERR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_ABS_POSIX_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._\-\u4e00-\u9fff]+){2,}")
_ABS_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"'<>|]+")
_WS_RE = re.compile(r"\s+")
_QQ_DIRECTIVE_OPEN_RE = re.compile(r"\[\[\s*(?=QQ\s*:)", re.IGNORECASE)

FAKE_TAG_RE = re.compile(
    r"\[(?=\s*(?:"
    r"cc-connect"
    r"|权限边界|权限身份|权限"
    r"|QQ动作权限|可用QQ操作|QQ戳一戳通知|QQ进群通知|QQ消息引用转发|QQ回合工单|技能权限"
    r"|待审入群申请|入群申请"
    r"|群聊近期消息记录|群聊触发状态|群聊监听状态|群聊复读规则|群聊复读|群聊新消息|群聊·|群聊"
    r"|以上为近期群聊上下文|以上为"
    r"|私聊触发状态|近期私聊消息ID|近期私聊消息记录|近期私聊消息"
    r"|视觉附件|图片附件"
    r"|回复风格补充|回复风格"
    r"|相关用户长期记忆|近期对话续接|近期对话|跨群动态与记忆速览|跨群动态|核心档案"
    r"|当前引用较早消息|当前引用消息|引用消息|转发的聊天记录|引用消息中的转发聊天记录|转发聊天记录结束|合并转发|转发聊天记录|转发消息|转发·|引用转发·|近期续接"
    r"|历史记录查阅|历史聊天记录|历史翻查已关闭|会话归档"
    r"|表情包库|表情包收藏|表情包目录|表情候选|常用表情|只@了你|自定义插件"
    r"|技能卡|知识页|会话压缩摘要|会话前情|前情摘要|记忆目录|记忆\+"
    r"|上下文提醒|插件提示"
    r"|本轮状态|状态说明|群成员新增|群成员|成员\+?:|新消息\+"
    r"|戳一戳事件|新人入群事件|管理员点名|管理员指令"
    r"))",
    re.IGNORECASE,
)

_FENCE_TAG_CACHE: dict[tuple[str, ...], re.Pattern[str]] = {}


def _get_fence_tag_re(tags: Iterable[str]) -> re.Pattern[str]:
    norm = tuple(sorted({str(t).strip().lower() for t in tags if str(t).strip()}))
    if not norm:
        norm = ("data", "transcript")
    pat = _FENCE_TAG_CACHE.get(norm)
    if pat is None:
        joined = "|".join(re.escape(t) for t in norm)
        pat = re.compile(
            rf"<\s*/?\s*(?:{joined})(?:\b|[^a-zA-Z0-9_])[^>]*>",
            re.IGNORECASE,
        )
        _FENCE_TAG_CACHE[norm] = pat
    return pat


def neutralize_fake_tags(text: str) -> str:
    if not text:
        return ""
    s = str(text)
    return FAKE_TAG_RE.sub("［", s) if "[" in s else s


def neutralize_v2_delimiters(text: str) -> str:
    if not text:
        return ""
    s = str(text)
    if "⟦" in s or "⟧" in s:
        s = s.replace("⟦", "〔").replace("⟧", "〕")
    return s


def neutralize_fence_tags(
    text: str,
    tags: Iterable[str] = ("data", "transcript"),
) -> str:
    if not text:
        return ""
    s = str(text)
    if "<" not in s:
        return s
    pat = _get_fence_tag_re(tags)
    for _ in range(8):
        updated = pat.sub(
            lambda m: m.group(0).replace("<", "＜").replace(">", "＞"),
            s,
        )
        if updated == s:
            break
        s = updated
    return s


def neutralize_untrusted_delimiters(
    text: str,
    *,
    fence_tags: Iterable[str] = ("data", "transcript"),
) -> str:
    if not text:
        return ""
    return neutralize_v2_delimiters(neutralize_fence_tags(str(text), tags=fence_tags))


def sanitize_untrusted_text(
    text: str,
    *,
    single_line: bool = False,
    max_len: int = 0,
    strip_qq_directives: bool = True,
    fence_tags: Iterable[str] = ("data", "transcript"),
) -> str:
    if not text:
        return ""
    s = str(text)
    if single_line:
        s = _CTRL_BIDI_RE.sub(" ", s)
    else:
        s = s.replace("\r\n", "\n").replace("\r", "\n")
        s = _CTRL_KEEP_NL_RE.sub(" ", s)
    if strip_qq_directives:
        s = _QQ_DIRECTIVE_OPEN_RE.sub("［［", s)
    s = neutralize_fake_tags(s)
    s = neutralize_untrusted_delimiters(s, fence_tags=fence_tags)
    s = s.replace("<<<", "＜＜＜").replace(">>>", "＞＞＞")
    if single_line:
        s = _WS_RE.sub(" ", s).strip()
    if max_len and max_len > 0 and len(s) > max_len:
        s = s[:max_len].rstrip()
    return s


def sanitize_error_text(text: Any, max_len: int = 160, *, tail: bool = False) -> str:
    """Strip control chars and local filesystem paths BEFORE truncation."""
    s = _CTRL_ERR_RE.sub(" ", str(text or "")).strip()
    if not s:
        return ""
    home = os.path.expanduser("~")
    if home and len(home) > 1:
        s = s.replace(home, "~")
        try:
            real_home = os.path.realpath(home)
            if real_home and len(real_home) > 1 and real_home != home:
                s = s.replace(real_home, "~")
        except OSError:
            pass
    s = _ABS_WIN_PATH_RE.sub("<path>", s)
    s = _ABS_POSIX_PATH_RE.sub("<path>", s)
    s = _WS_RE.sub(" ", s).strip()
    if max_len > 0 and len(s) > max_len:
        if tail:
            s = "..." + s[-(max_len - 3):].lstrip()
        else:
            s = s[: max_len - 3].rstrip() + "..."
    return s


# ---------------------------------------------------------------------------
# Pre-L0 Sensitive Text Redaction (Bounded Quantifiers + 16KB Whitespace Chunking)
# ---------------------------------------------------------------------------
_REDACT_CHUNK_SIZE = 16384

_REDACT_URL_RE = re.compile(r"https?://\S{1,2048}", re.IGNORECASE)
_REDACT_EXPLICIT_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-[A-Za-z0-9_-]{10,256}|"
    r"ghp_[A-Za-z0-9]{20,256}|"
    r"eyJ[A-Za-z0-9_-]{10,256}\.[A-Za-z0-9_-]{10,256}(?:\.[A-Za-z0-9_-]{1,256})?|"
    r"Bearer\s{1,8}(?:(?=[A-Za-z0-9_./+-]{0,256}[\d_./+-])[A-Za-z0-9_./+-]{10,256}|[A-Za-z0-9_./+-]{20,256})"
    r")",
    re.IGNORECASE,
)
_REDACT_CRED_ASSIGN_RE = re.compile(
    r"((?:(?<![A-Za-z])(?:token|password|passwd|api[_\s-]?key|secret)(?![A-Za-z])|密码|口令|密钥))"
    r"(?:"
    r"(\s{0,8}[:=：是为]\s{0,8})[`\"']?(?:(?=[A-Za-z0-9_./+@!#$*-]{0,256}[\d_./+@!#$*-])[A-Za-z0-9_./+@!#$*-]{6,256}|[A-Za-z0-9_./+@!#$*-]{10,256})[`\"']?"
    r"|(\s{1,8})[`\"']?(?=[A-Za-z0-9_./+@!#$*-]{8,256})(?=[A-Za-z0-9_./+@!#$*-]{0,256}[A-Za-z])(?=[A-Za-z0-9_./+@!#$*-]{0,256}\d)[A-Za-z0-9_./+@!#$*-]{8,256}[`\"']?"
    r")",
    re.IGNORECASE,
)
_REDACT_CN_ID_RE = re.compile(
    r"(?<!\d)[1-8]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![\dXx])"
)
_REDACT_CARD_CAND_RE = re.compile(r"(?<!\d)[34569]\d{15,18}(?!\d)")
_REDACT_CN_PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")


def _luhn_valid(digits: str) -> bool:
    if not digits or not digits.isascii() or not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(digits[::-1]):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _redact_non_url_segment(seg: str) -> str:
    if not seg:
        return seg
    out = _REDACT_EXPLICIT_SECRET_RE.sub("[REDACTED:SECRET]", seg)
    out = _REDACT_CRED_ASSIGN_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2) or m.group(3) or ''}[REDACTED:SECRET]",
        out,
    )
    out = _REDACT_CN_ID_RE.sub("[REDACTED:ID]", out)
    out = _REDACT_CARD_CAND_RE.sub(
        lambda m: "[REDACTED:CARD]" if _luhn_valid(m.group(0)) else m.group(0),
        out,
    )
    out = _REDACT_CN_PHONE_RE.sub("[REDACTED:PHONE]", out)
    return out


def _redact_single_chunk(chunk: str) -> str:
    if not chunk:
        return ""
    parts: list[str] = []
    pos = 0
    for m in _REDACT_URL_RE.finditer(chunk):
        if m.start() > pos:
            parts.append(_redact_non_url_segment(chunk[pos : m.start()]))
        url_str = _REDACT_EXPLICIT_SECRET_RE.sub("[REDACTED:SECRET]", m.group(0))
        parts.append(url_str)
        pos = m.end()
    if pos < len(chunk):
        parts.append(_redact_non_url_segment(chunk[pos:]))
    return "".join(parts)


def redact_sensitive_text(text: str) -> str:
    """Scrub hard secrets & high-risk PII in-place before raw chat persistence.

    Uses bounded quantifiers (ReDoS-safe) and splits strings >16KB along whitespace
    boundaries so arbitrarily large payloads are scrubbed completely without silent truncation.
    """
    if not text:
        return ""
    s = str(text)
    if len(s) <= _REDACT_CHUNK_SIZE:
        return _redact_single_chunk(s)
    out: list[str] = []
    n = len(s)
    pos = 0
    while pos < n:
        end = min(n, pos + _REDACT_CHUNK_SIZE)
        if end < n:
            # Split at nearest whitespace boundary to avoid cutting tokens/numbers across chunks
            ws_pos = -1
            for ch in ("\n", " ", "\t"):
                idx = s.rfind(ch, pos + (_REDACT_CHUNK_SIZE // 2), end)
                if idx > ws_pos:
                    ws_pos = idx
            if ws_pos > pos:
                end = ws_pos + 1
        out.append(_redact_single_chunk(s[pos:end]))
        pos = end
    return "".join(out)


# ---------------------------------------------------------------------------
# Trace ID & Staged Latency Instrumentation
# ---------------------------------------------------------------------------

def new_trace_id() -> str:
    return uuid.uuid4().hex[:12]


class StageTimer:
    """Lightweight monotonic stage timer (pre_ms / vision_ms / memory_ms / llm_ms / post_ms / e2e_ms)."""

    def __init__(self, trace_id: str | None = None) -> None:
        self.trace_id: str = trace_id or new_trace_id()
        self._start = time.monotonic()
        self._stages: Dict[str, int] = {}

    def record(self, stage: str, elapsed_secs: float) -> int:
        ms = max(0, int(round(float(elapsed_secs) * 1000.0)))
        self._stages[stage] = ms
        return ms

    def elapsed_ms(self) -> int:
        return max(0, int(round((time.monotonic() - self._start) * 1000.0)))

    def snapshot(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"trace_id": self.trace_id}
        out.update(self._stages)
        out["e2e_ms"] = self.elapsed_ms()
        return out
