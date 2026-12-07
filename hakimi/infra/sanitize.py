"""Layer 0 untrusted text sanitization, Pre-L0 redaction, trace observability,
and unified re-exports for ``reply_guard`` and ``outbound_protocol``.

Single source of truth shared across infra, store, qq, memory_engine, and webui.
Python 3.9+ stdlib + ``hakimi.infra.{reply_guard,outbound_protocol}`` ONLY.
Zero business dependencies (strict Architecture B Layer 0 DAG).
"""
from __future__ import annotations

import functools
import os
import re
import time
import unicodedata
import uuid
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from hakimi.infra import outbound_protocol as _op
from hakimi.infra import reply_guard as _rg

# Re-export ALL reply_guard public & compatibility symbols
from hakimi.infra.reply_guard import (  # noqa: F401
    QQ_DIRECTIVE_RE,
    _CQ_ANY_RE,
    _CQ_INLINE_META_RE,
    _GLUED_BLEED_FOLLOW_RE,
    _GLUED_BLEED_SILENT_RE,
    _INVISIBLE_PROBE_CHARS_RE,
    _QQ_CQ_PLACEHOLDER_RE,
    _fold_for_probe,
    _has_bare_cr_split_control,
    _normalize_bare_cr,
    _split_fenced_blocks,
    _strip_stray_nuls,
    _unwrap_whole_fence,
    has_embedded_control_token,
    has_glued_control_bleed,
    has_invisible_probe_chars,
    has_leading_silent_bleed,
    has_thought_leak,
    has_unicode_zs,
    is_blocked_outbound_control_message,
    is_control_token_text,
    is_follow_repeat_only,
    is_history_control_text,
    is_invisible_probe_char,
    is_quota_error_text,
    is_silent_marker_only,
    is_standalone_follow_repeat_message,
    is_unicode_zs_char,
    is_upstream_error_text,
    sanitize_outbound_prose,
    split_fenced_blocks,
    strip_directives_outside_fences,
    strip_follow_repeat_outside_fences,
    strip_invisible_probe_chars,
    strip_invisible_probe_chars_with_map,
    strip_thought_leaks,
    strip_trailing_silent_tokens,
)

# Re-export ALL outbound_protocol public symbols
from hakimi.infra.outbound_protocol import (  # noqa: F401
    LookupBundle,
    OutboundDecision,
    extract_reply_blocks_fenced_aware,
    extract_whitelisted_lookups,
    has_envelope_tag,
    parse_model_output,
    strip_envelope_tags_outside_fences,
    strip_lookup_blocks_outside_fences,
)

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
    r"|技能卡|知识页|会话压缩摘要|会话前情|前情摘要|前情胶囊|记忆目录|记忆\+|近况|私聊近况|公开近况|上次近况|关系"
    r"|上下文提醒|插件提示"
    r"|本轮状态|状态说明|群成员新增|群成员|成员\+?:|新消息\+"
    r"|戳一戳事件|新人入群事件|管理员点名|管理员指令"
    r"))",
    re.IGNORECASE,
)

_DEFAULT_FENCE_TAGS: Tuple[str, ...] = ("data", "transcript", "reply", "silent", "lookup")

# Canonical universal Cf/Cc/Zl/Zp + Mongolian FVS4 (\u180f) + filler/selector invisible regex
# shared 1:1 with reply_guard.py (single source of truth).
_FENCE_INVIS_RE = _rg._INVISIBLE_PROBE_CHARS_RE
_CHATML_DELIM_RE = re.compile(
    r"<\|(?P<pipe>im_start|im_end|start_of_turn|end_of_turn|thought|/thought|"
    r"thinking|/thinking|thought_start|thought_end|begin_of_thought|end_of_thought|"
    r"endoftext|eot_id|channel|message)\|>"
    r"|(?P<unused><unused\d+>)"
    r"|(?P<turn><(?:start_of_turn|end_of_turn)>)",
    re.IGNORECASE | re.ASCII,
)
_TRIPLE_ANGLE_RE = re.compile(r"<{3,}|>{3,}")

_FENCE_TAG_CACHE: Dict[Tuple[str, ...], re.Pattern[str]] = {}


def _get_fence_tag_re(tags: Iterable[str]) -> re.Pattern[str]:
    norm = tuple(sorted({str(t).strip().lower() for t in tags if str(t).strip()}))
    if not norm:
        norm = _DEFAULT_FENCE_TAGS
    pat = _FENCE_TAG_CACHE.get(norm)
    if pat is None:
        joined = "|".join(re.escape(t) for t in norm)
        # Single-pass O(N) tokenizer: matches either a fence tag opening (<data / </data)
        # or a closing angle bracket (>), avoiding O(N^2) fixed-point passes AND O(N^2) ReDoS!
        pat = re.compile(
            rf"(?P<open><\s*(?:/\s*)?(?:{joined})(?=\b|[^a-zA-Z0-9_]))|(?P<gt>>)",
            re.IGNORECASE,
        )
        _FENCE_TAG_CACHE[norm] = pat
    return pat


def _strip_fence_invis_with_map(s: str) -> Tuple[str, List[int]]:
    return _rg.strip_invisible_probe_chars_with_map(s, fold_zs=False)


def _neutralize_qq_directives(text: str) -> str:
    """Neutralize ``[[QQ:...]]`` openings (including universal invisible-char obfuscations) in O(N)."""
    if not text or "[" not in text:
        return text
    if not _rg.has_invisible_probe_chars(text):
        return _QQ_DIRECTIVE_OPEN_RE.sub("［［", text)
    probed, idx_map = _rg.strip_invisible_probe_chars_with_map(text, fold_zs=False)
    if "[[" not in probed:
        return text
    out: List[str] = []
    orig_pos = 0
    matched_any = False
    for m in _QQ_DIRECTIVE_OPEN_RE.finditer(probed):
        matched_any = True
        o_start = idx_map[m.start()]
        o_end = idx_map[m.end() - 1] + 1
        if o_start > orig_pos:
            out.append(text[orig_pos:o_start])
        out.append("［［")
        orig_pos = o_end
    if not matched_any:
        return text
    if orig_pos < len(text):
        out.append(text[orig_pos:])
    return "".join(out)


def neutralize_fake_tags(text: str) -> str:
    if not text:
        return ""
    s = str(text)
    if "[" not in s:
        return s
    if not _rg.has_invisible_probe_chars(s):
        return FAKE_TAG_RE.sub("［", s)
    probed, idx_map = _rg.strip_invisible_probe_chars_with_map(s, fold_zs=False)
    if "[" not in probed:
        return s
    out: List[str] = []
    orig_pos = 0
    matched_any = False
    for m in FAKE_TAG_RE.finditer(probed):
        matched_any = True
        o_start = idx_map[m.start()]
        o_end = idx_map[m.end() - 1] + 1
        if o_start > orig_pos:
            out.append(s[orig_pos:o_start])
        out.append("［")
        orig_pos = o_end
    if not matched_any:
        return s
    if orig_pos < len(s):
        out.append(s[orig_pos:])
    return "".join(out)


def neutralize_v2_delimiters(text: str) -> str:
    if not text:
        return ""
    s = str(text)
    if "⟦" in s or "⟧" in s:
        s = s.replace("⟦", "〔").replace("⟧", "〕")
    return s


def neutralize_fence_tags(
    text: str,
    tags: Iterable[str] = _DEFAULT_FENCE_TAGS,
) -> str:
    """Neutralize XML-like fence tags (default: data, transcript, reply, silent, lookup) in O(N).

    Strips ALL universal Unicode Cf/Cc/Zl/Zp & invisible filler/selector chars when probing tags
    so ``</\\u2060data>``, ``<\\u180freply>``, and ``<\\U0001bca0data>`` cannot bypass neutralization,
    while preserving legitimate emoji ZWJ outside tags.
    """
    if not text:
        return ""
    s = str(text)
    if "<" not in s:
        return s
    pat = _get_fence_tag_re(tags)

    if not _rg.has_invisible_probe_chars(s):
        pending_closes = 0

        def _repl(m: re.Match[str]) -> str:
            nonlocal pending_closes
            if m.lastgroup == "open":
                pending_closes += 1
                return "＜" + m.group(0)[1:]
            if pending_closes > 0:
                pending_closes -= 1
                return "＞"
            return ">"

        return pat.sub(_repl, s)

    # Invisible-char-aware O(N) index-mapped single pass
    probed, idx_map = _strip_fence_invis_with_map(s)
    if "<" not in probed:
        return s
    pending_closes = 0
    out: List[str] = []
    orig_pos = 0
    matched_any = False

    for m in pat.finditer(probed):
        if m.lastgroup == "open":
            pending_closes += 1
            matched_any = True
            o_start = idx_map[m.start()]
            o_end = idx_map[m.end() - 1] + 1
            if o_start > orig_pos:
                out.append(s[orig_pos:o_start])
            out.append("＜" + m.group(0)[1:])
            orig_pos = o_end
        elif pending_closes > 0:
            pending_closes -= 1
            o_gt = idx_map[m.start()]
            if o_gt > orig_pos:
                out.append(s[orig_pos:o_gt])
            out.append("＞")
            orig_pos = o_gt + 1

    if not matched_any:
        return s
    if orig_pos < len(s):
        out.append(s[orig_pos:])
    return "".join(out)


def _chatml_delim_repl(m: re.Match[str]) -> str:
    pipe = m.group("pipe")
    if pipe is not None:
        return f"＜｜{pipe}｜＞"
    return f"＜{m.group(0)[1:-1]}＞"


def _neutralize_chatml_delimiters(text: str) -> str:
    """Neutralize ChatML / Gemini / LLM template sentinels (including invisible-char obfuscations) in O(N)."""
    if not text or "<" not in text:
        return text
    if not _rg.has_invisible_probe_chars(text):
        return _CHATML_DELIM_RE.sub(_chatml_delim_repl, text)
    probed, idx_map = _strip_fence_invis_with_map(text)
    if "<" not in probed:
        return text
    out: List[str] = []
    orig_pos = 0
    matched_any = False
    for m in _CHATML_DELIM_RE.finditer(probed):
        matched_any = True
        o_start = idx_map[m.start()]
        o_end = idx_map[m.end() - 1] + 1
        if o_start > orig_pos:
            out.append(text[orig_pos:o_start])
        out.append(_chatml_delim_repl(m))
        orig_pos = o_end
    if not matched_any:
        return text
    if orig_pos < len(text):
        out.append(text[orig_pos:])
    return "".join(out)


def _triple_angle_repl(m: re.Match[str]) -> str:
    tok = m.group(0)
    return ("‹" if tok[0] == "<" else "›") * len(tok)


def _neutralize_triple_angles(text: str) -> str:
    """Neutralize ``<<<`` and ``>>>`` (including invisible-char obfuscations like ``<\\u200b<\\u200b<``) in O(N)."""
    if not text or ("<" not in text and ">" not in text):
        return text
    if not _rg.has_invisible_probe_chars(text):
        if "<<<" not in text and ">>>" not in text:
            return text
        return _TRIPLE_ANGLE_RE.sub(_triple_angle_repl, text)
    probed, idx_map = _strip_fence_invis_with_map(text)
    if "<<<" not in probed and ">>>" not in probed:
        return text
    out: List[str] = []
    orig_pos = 0
    matched_any = False
    for m in _TRIPLE_ANGLE_RE.finditer(probed):
        matched_any = True
        o_start = idx_map[m.start()]
        o_end = idx_map[m.end() - 1] + 1
        if o_start > orig_pos:
            out.append(text[orig_pos:o_start])
        out.append(_triple_angle_repl(m))
        orig_pos = o_end
    if not matched_any:
        return text
    if orig_pos < len(text):
        out.append(text[orig_pos:])
    return "".join(out)


def neutralize_untrusted_delimiters(
    text: str,
    *,
    fence_tags: Iterable[str] = _DEFAULT_FENCE_TAGS,
) -> str:
    """Neutralize untrusted prompt/envelope delimiters (``⟦``/``⟧``, fence tags, ``<system>``,
    ChatML/Gemini sentinels, ``<<<``/``>>>``) while preserving ``[表情:...]`` / ``[图片]`` / ``[引用]``."""
    if not text:
        return ""
    s = str(text)
    eff_tags = tuple(fence_tags) + ("system",)
    s = neutralize_fence_tags(s, tags=eff_tags)
    s = _neutralize_chatml_delimiters(s)
    s = neutralize_v2_delimiters(s)
    s = _neutralize_triple_angles(s)
    return s


def sanitize_untrusted_text(
    text: str,
    *,
    single_line: bool = False,
    max_len: int = 0,
    strip_qq_directives: bool = True,
    fence_tags: Iterable[str] = _DEFAULT_FENCE_TAGS,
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
        s = _neutralize_qq_directives(s)
    s = neutralize_fake_tags(s)
    s = neutralize_untrusted_delimiters(s, fence_tags=fence_tags)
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
# Pre-L0 Sensitive Text Redaction (MEM-H1 Single Source of Truth)
# Bounded linear regexes + O(N) universal invisible-char index mapping (zero ReDoS, zero chunk-boundary splits)
# ---------------------------------------------------------------------------
_REDACT_CHUNK_SIZE = 16384

_REDACT_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_REDACT_URL_BASIC_AUTH_RE = re.compile(
    r"(https?://)[^/\s@:]{1,64}:[^/\s@]{1,128}@",
    re.IGNORECASE,
)
_REDACT_URL_QUERY_SECRET_RE = re.compile(
    r"([?&#](?:token|password|passwd|pwd|api[_-]?key|secret|access[_-]?token|auth)=)[^&\s#]{4,4096}",
    re.IGNORECASE,
)
# Full parity with quality_gate.SENSITIVE_MEMORY_RE JWT pattern (2-part, unsigned trailing-dot,
# non-eyJ payload, short-sig, lowercase, and hyphen-prefixed like jwt-eyJ...); hot paths use
# strictly-O(N) _iter_jwt_spans/_sub_jwt (zero ReDoS even on 30KB "eyJ-" * 7500).
_REDACT_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?",
    re.IGNORECASE | re.ASCII,
)
_REDACT_B64URL_RUN_RE = re.compile(r"[A-Za-z0-9_-]+")
_REDACT_JWT_PREFIX_RE = re.compile(r"[Ee][Yy][Jj]")
# Case-sensitive hard key prefixes & PEM private key headers
_REDACT_CASE_SENSITIVE_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35}"
    r"|(?<![A-Z0-9_])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"
    r"|-----BEGIN[\s\u00a0][A-Z0-9\s\u00a0]{0,24}PRIVATE[\s\u00a0]KEY-----"
)
_REDACT_EXPLICIT_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-[A-Za-z0-9_-]{10,4096}|"
    r"ghp_[A-Za-z0-9]{20,4096}|"
    r"eyJ[A-Za-z0-9_-]{8,256}\.[A-Za-z0-9_-]{8,256}(?:\.[A-Za-z0-9_-]{0,256})?|"
    r"Bearer\s{1,8}(?:(?=[A-Za-z]{0,4095}[\d_./+-])[A-Za-z0-9_./+-]{10,4096}|[A-Za-z0-9_./+-]{20,4096})"
    r")",
    re.IGNORECASE,
)
_REDACT_EXPLICIT_NON_JWT_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-[A-Za-z0-9_-]{10,4096}|"
    r"ghp_[A-Za-z0-9]{20,4096}|"
    r"Bearer\s{1,8}(?:(?=[A-Za-z]{0,4095}[\d_./+-])[A-Za-z0-9_./+-]{10,4096}|[A-Za-z0-9_./+-]{20,4096})"
    r")",
    re.IGNORECASE,
)
_REDACT_CRED_ASSIGN_RE = re.compile(
    r"((?:(?<![A-Za-z])(?:token|password|passwd|api[_\s-]?key|secret)(?![A-Za-z])|密码|口令|密钥))"
    r"(?:"
    r"(\s{0,8}[:=：是为]\s{0,8})[`\"']?(?:(?=[A-Za-z]{0,4095}[\d_./+@!#$*-])[A-Za-z0-9_./+@!#$*-]{6,4096}|[A-Za-z0-9_./+@!#$*-]{10,4096})[`\"']?"
    r"|(\s{1,8})[`\"']?(?=[A-Za-z0-9_./+@!#$*-]{8,4096})(?=[0-9_./+@!#$*-]{0,4095}[A-Za-z])(?=[A-Za-z_./+@!#$*-]{0,4095}\d)[A-Za-z0-9_./+@!#$*-]{8,4096}[`\"']?"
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


def _iter_jwt_spans(
    s: str, seg_start: int = 0, seg_end: Optional[int] = None
) -> Iterator[Tuple[int, int]]:
    """Strictly O(N) exact equivalent of ``_REDACT_JWT_RE.finditer(s, seg_start, seg_end)``.

    Matches unbounded JWTs (2-part, unsigned trailing-dot, non-``eyJ`` payload, short-sig,
    case-insensitive, and hyphen-prefixed like ``jwt-eyJ...``) with zero quadratic backtracking
    even on adversarial 30KB+ ``"eyJ-" * 7500`` strings.
    """
    end = len(s) if seg_end is None else seg_end
    if end - seg_start < 20 or s.find(".", seg_start, end) == -1:
        return
    if _REDACT_JWT_PREFIX_RE.search(s, seg_start, end) is None:
        return
    pos = seg_start
    while pos < end:
        m1 = _REDACT_B64URL_RUN_RE.search(s, pos, end)
        if m1 is None:
            break
        r1_s, r1_e = m1.start(), m1.end()
        if r1_e - r1_s >= 11 and r1_e < end and s[r1_e] == ".":
            m2 = _REDACT_B64URL_RUN_RE.match(s, r1_e + 1, end)
            if m2 is not None and (m2.end() - m2.start()) >= 8:
                limit = r1_e - 8
                search_i = r1_s
                hit = -1
                while search_i < limit:
                    mp = _REDACT_JWT_PREFIX_RE.search(s, search_i, limit)
                    if mp is None:
                        break
                    abs_i = mp.start()
                    if (
                        abs_i == 0
                        or s[abs_i - 1] == "-"
                        or (
                            abs_i == r1_s
                            and not (
                                s[abs_i - 1].isascii()
                                and (s[abs_i - 1].isalnum() or s[abs_i - 1] == "_")
                            )
                        )
                    ):
                        hit = abs_i
                        break
                    search_i = abs_i + 1
                if hit != -1:
                    end_i = m2.end()
                    if end_i < end and s[end_i] == ".":
                        m3 = _REDACT_B64URL_RUN_RE.match(s, end_i + 1, end)
                        end_i = m3.end() if m3 is not None else (end_i + 1)
                    yield (hit, end_i)
                    pos = end_i
                    continue
        pos = r1_e


def _sub_jwt(text: str) -> str:
    if not text:
        return text
    out: List[str] = []
    pos = 0
    matched = False
    for st, en in _iter_jwt_spans(text):
        matched = True
        if st > pos:
            out.append(text[pos:st])
        out.append("[REDACTED:SECRET]")
        pos = en
    if not matched:
        return text
    if pos < len(text):
        out.append(text[pos:])
    return "".join(out)


def _redact_url_segment(url_str: str) -> str:
    if not url_str:
        return url_str
    out = _REDACT_URL_BASIC_AUTH_RE.sub(r"\1[REDACTED:SECRET]@", url_str)
    out = _sub_jwt(out)
    out = _REDACT_CASE_SENSITIVE_SECRET_RE.sub("[REDACTED:SECRET]", out)
    out = _REDACT_EXPLICIT_NON_JWT_SECRET_RE.sub("[REDACTED:SECRET]", out)
    out = _REDACT_URL_QUERY_SECRET_RE.sub(r"\1[REDACTED:SECRET]", out)
    return out


def _redact_non_url_segment(seg: str) -> str:
    if not seg:
        return seg
    out = _sub_jwt(seg)
    out = _REDACT_CASE_SENSITIVE_SECRET_RE.sub("[REDACTED:SECRET]", out)
    out = _REDACT_EXPLICIT_NON_JWT_SECRET_RE.sub("[REDACTED:SECRET]", out)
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
    parts: List[str] = []
    pos = 0
    for m in _REDACT_URL_RE.finditer(chunk):
        if m.start() > pos:
            parts.append(_redact_non_url_segment(chunk[pos : m.start()]))
        parts.append(_redact_url_segment(m.group(0)))
        pos = m.end()
    if pos < len(chunk):
        parts.append(_redact_non_url_segment(chunk[pos:]))
    return "".join(parts)


@functools.lru_cache(maxsize=4096)
def _nfkc_char_cached(ch: str) -> str:
    return unicodedata.normalize("NFKC", ch)


def _build_redaction_probe(
    s: str,
) -> Tuple[Optional[str], Set[str], Set[str], Optional[Dict[int, str]]]:
    """Build a C-speed mapped redaction probe when ``s`` contains invisible chars, Unicode
    combining/enclosing/spacing marks (``Mn``/``Mc``/``Me``), NFKC-foldable characters
    (fullwidth ASCII, Mathematical Alphanumeric, Small Form Variants, ligatures, etc.),
    or non-ASCII horizontal spaces (``\\u3000`` / Unicode ``Zs``).

    Returns ``(probe_or_None, drop_set, mark_set, expand_tbl_or_None)``. When ``probe_or_None``
    is ``None``, ``s`` needs no normalization and can go straight to ``_redact_single_chunk``.
    """
    uniq = set(s)
    drop_set: Set[str] = set()
    mark_set: Set[str] = set()
    tbl: Dict[int, str] = {}
    has_expansion = False
    for c in uniq:
        o = ord(c)
        if o < 0x80:
            if (o < 0x20 and c not in ("\t", "\n", "\r")) or o == 0x7F:
                drop_set.add(c)
                tbl[o] = ""
            continue
        if 0x4E00 <= o <= 0x9FFF:
            continue
        if o == 0x3000:
            tbl[o] = " "
            continue
        if _rg.is_invisible_probe_char(c):
            drop_set.add(c)
            tbl[o] = ""
            continue
        cat = unicodedata.category(c)
        if cat[0] == "M":
            drop_set.add(c)
            mark_set.add(c)
            tbl[o] = ""
            continue
        if cat == "Zs":
            tbl[o] = " "
            continue
        folded = _nfkc_char_cached(c)
        if folded != c:
            clean_parts: List[str] = []
            for fc in folded:
                fo = ord(fc)
                if fo < 0x80:
                    if not ((fo < 0x20 and fc not in ("\t", "\n", "\r")) or fo == 0x7F):
                        clean_parts.append(fc)
                elif _rg.is_invisible_probe_char(fc):
                    continue
                else:
                    fcat = unicodedata.category(fc)
                    if fcat[0] == "M":
                        continue
                    if fcat == "Zs":
                        clean_parts.append(" ")
                    else:
                        clean_parts.append(fc)
            clean_folded = "".join(clean_parts)
            if not clean_folded:
                drop_set.add(c)
                tbl[o] = ""
            elif clean_folded != c:
                tbl[o] = clean_folded
                if len(clean_folded) > 1:
                    has_expansion = True
    if not tbl:
        return None, drop_set, mark_set, None
    return s.translate(tbl), drop_set, mark_set, (tbl if has_expansion else None)


def _collect_url_redaction_spans(
    probe: str,
    seg_start: int,
    seg_end: int,
    spans: List[Tuple[int, int, int, str, int]],
) -> None:
    if seg_start >= seg_end:
        return
    for m in _REDACT_URL_BASIC_AUTH_RE.finditer(probe, seg_start, seg_end):
        if m.end(1) < m.end() - 1:
            spans.append((m.end(1), m.end() - 1, 0, "[REDACTED:SECRET]", 1))
    for m in _REDACT_URL_QUERY_SECRET_RE.finditer(probe, seg_start, seg_end):
        if m.end(1) < m.end():
            spans.append((m.end(1), m.end(), 0, "[REDACTED:SECRET]", 2))
    for st, en in _iter_jwt_spans(probe, seg_start, seg_end):
        spans.append((st, en, 0, "[REDACTED:SECRET]", 0))
    for pat in (_REDACT_CASE_SENSITIVE_SECRET_RE, _REDACT_EXPLICIT_NON_JWT_SECRET_RE):
        for m in pat.finditer(probe, seg_start, seg_end):
            spans.append((m.start(), m.end(), 0, "[REDACTED:SECRET]", 0))


def _collect_non_url_redaction_spans(
    probe: str,
    seg_start: int,
    seg_end: int,
    spans: List[Tuple[int, int, int, str, int]],
) -> None:
    if seg_start >= seg_end:
        return
    for st, en in _iter_jwt_spans(probe, seg_start, seg_end):
        spans.append((st, en, 0, "[REDACTED:SECRET]", 0))
    for pat in (_REDACT_CASE_SENSITIVE_SECRET_RE, _REDACT_EXPLICIT_NON_JWT_SECRET_RE):
        for m in pat.finditer(probe, seg_start, seg_end):
            spans.append((m.start(), m.end(), 0, "[REDACTED:SECRET]", 0))
    for m in _REDACT_CRED_ASSIGN_RE.finditer(probe, seg_start, seg_end):
        sep_end = m.end(2) if m.group(2) is not None else m.end(3)
        if sep_end < m.end():
            spans.append((sep_end, m.end(), 0, "[REDACTED:SECRET]", 2))
    for m in _REDACT_CN_ID_RE.finditer(probe, seg_start, seg_end):
        spans.append((m.start(), m.end(), 1, "[REDACTED:ID]", 0))
    for m in _REDACT_CARD_CAND_RE.finditer(probe, seg_start, seg_end):
        if _luhn_valid(m.group(0)):
            spans.append((m.start(), m.end(), 2, "[REDACTED:CARD]", 0))
    for m in _REDACT_CN_PHONE_RE.finditer(probe, seg_start, seg_end):
        spans.append((m.start(), m.end(), 3, "[REDACTED:PHONE]", 0))


def _redact_with_invisible_map(
    s: str,
    *,
    _precomputed: Optional[Tuple[str, Set[str], Set[str], Optional[Dict[int, str]]]] = None,
) -> str:
    if _precomputed is None:
        probe_opt, drop_set, mark_set, expand_tbl = _build_redaction_probe(s)
        if probe_opt is None:
            return _redact_single_chunk(s)
        probe = probe_opt
    else:
        probe, drop_set, mark_set, expand_tbl = _precomputed
    if not probe:
        return s
    probe_spans: List[Tuple[int, int, int, str, int]] = []
    pos = 0
    n_probe = len(probe)
    for m in _REDACT_URL_RE.finditer(probe):
        if m.start() > pos:
            _collect_non_url_redaction_spans(probe, pos, m.start(), probe_spans)
        _collect_url_redaction_spans(probe, m.start(), m.end(), probe_spans)
        pos = m.end()
    if pos < n_probe:
        _collect_non_url_redaction_spans(probe, pos, n_probe, probe_spans)
    if not probe_spans:
        return s

    idx_map: Optional[List[int]] = None
    if expand_tbl is not None:
        idx_map = []
        for i, ch in enumerate(s):
            if ch in drop_set:
                continue
            rep = expand_tbl.get(ord(ch))
            if rep is None or len(rep) == 1:
                idx_map.append(i)
            else:
                idx_map.extend([i] * len(rep))
    elif drop_set:
        idx_map = [i for i, ch in enumerate(s) if ch not in drop_set]
    n_s = len(s)
    spans: List[Tuple[int, int, int, str]] = []
    for p_s, p_e, prio, tag, mode in probe_spans:
        if idx_map is None:
            o_s, o_e = p_s, p_e
        elif mode == 1:
            o_s = idx_map[p_s - 1] + 1 if idx_map[p_s - 1] < idx_map[p_s] else idx_map[p_s]
            o_e = idx_map[p_e] if idx_map[p_e - 1] < idx_map[p_e] else idx_map[p_e] + 1
        elif mode == 2:
            o_s = idx_map[p_s - 1] + 1 if idx_map[p_s - 1] < idx_map[p_s] else idx_map[p_s]
            o_e = idx_map[p_e - 1] + 1
            if mark_set:
                while o_e < n_s and s[o_e] in mark_set:
                    o_e += 1
        else:
            o_s = idx_map[p_s]
            o_e = idx_map[p_e - 1] + 1
            if mark_set:
                while o_e < n_s and s[o_e] in mark_set:
                    o_e += 1
        if o_s < o_e:
            spans.append((o_s, o_e, prio, tag))
    if not spans:
        return s
    spans.sort(key=lambda item: (item[0], -item[1], item[2]))
    merged: List[Tuple[int, int, int, str]] = []
    for st, en, prio, tag in spans:
        if merged and st < merged[-1][1]:
            prev_st, prev_en, prev_prio, prev_tag = merged[-1]
            new_en = en if en > prev_en else prev_en
            if prio < prev_prio:
                merged[-1] = (prev_st, new_en, prio, tag)
            else:
                merged[-1] = (prev_st, new_en, prev_prio, prev_tag)
        else:
            merged.append((st, en, prio, tag))
    out: List[str] = []
    orig_pos = 0
    for st, en, _prio, tag in merged:
        if st > orig_pos:
            out.append(s[orig_pos:st])
        out.append(tag)
        orig_pos = en
    if orig_pos < n_s:
        out.append(s[orig_pos:])
    return "".join(out)


def redact_sensitive_text(text: str) -> str:
    """Scrub hard secrets & high-risk PII in-place before raw chat persistence.

    Covers API keys (sk-, ghp_, AIza, AKIA), Bearer tokens, unbounded JWTs, PEM private key
    headers, URL Basic Auth, URL query secrets, credential assignments, CN IDs, Luhn-valid cards,
    and CN phone numbers. Runs strictly linear O(N) patterns over the full string (zero chunk-
    boundary splits, zero ReDoS) with O(N) index mapping over invisible chars, Unicode marks
    (``Mn``/``Mc``/``Me``), NFKC-foldable forms (fullwidth, Mathematical Alphanumeric, Small Form
    Variants, etc.), and Unicode horizontal spaces so obfuscated secrets cannot escape redaction
    while preserving benign CJK/Latin/emoji text verbatim.
    """
    if not text:
        return ""
    s = str(text)
    probe_opt, drop_set, mark_set, expand_tbl = _build_redaction_probe(s)
    if probe_opt is None:
        return _redact_single_chunk(s)
    return _redact_with_invisible_map(
        s, _precomputed=(probe_opt, drop_set, mark_set, expand_tbl)
    )


# ---------------------------------------------------------------------------
# Trace ID & Staged Latency Instrumentation
# ---------------------------------------------------------------------------

def new_trace_id() -> str:
    return uuid.uuid4().hex[:12]


class StageTimer:
    """Lightweight monotonic stage timer (pre_ms / vision_ms / memory_ms / llm_ms / post_ms / e2e_ms)."""

    def __init__(self, trace_id: Optional[str] = None) -> None:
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


# ---------------------------------------------------------------------------
# Unified inspect_model_reply bridge (supports V4 envelopes + 100% legacy compat)
# ---------------------------------------------------------------------------

def inspect_model_reply(
    raw_reply: Any,
    *,
    privileged: bool = False,
    allow_follow_repeat: bool = False,
    envelope_expected: bool = False,
    allow_lookup: bool = False,
    is_ambient: bool = False,
    is_soft_call: bool = False,
) -> Dict[str, Any]:
    """Classify and pre-clean a raw model reply BEFORE executing ``[[QQ:...]]`` directives.

    Cleanly handles V4 ``<reply>`` / ``<silent/>`` / ``<lookup>`` envelopes via
    ``outbound_protocol.parse_model_output`` while keeping 100% backward compatibility
    with legacy non-envelope callers (``envelope_expected=False, allow_lookup=False``).
    """
    if (
        (not envelope_expected)
        and (not allow_lookup)
        and (not is_ambient)
        and (not is_soft_call)
        and (not _op.has_envelope_tag(raw_reply))
    ):
        return _rg.inspect_model_reply(
            raw_reply,
            privileged=privileged,
            allow_follow_repeat=allow_follow_repeat,
        )

    dec = _op.parse_model_output(
        raw_reply,
        privileged=privileged,
        is_ambient=is_ambient,
        is_soft_call=is_soft_call,
        envelope_expected=envelope_expected,
        allow_lookup=allow_lookup,
        allow_follow_repeat=allow_follow_repeat,
    )
    if dec.kind == "upstream_error":
        if dec.is_quota_error:
            return {
                "silent": True,
                "reason": dec.reason,
                "text": "",
                "is_quota_error": True,
                "is_upstream_error": True,
                "decision": dec,
            }
        return {
            "silent": False,
            "reason": dec.reason,
            "text": str(raw_reply or "").strip(),
            "is_quota_error": False,
            "is_upstream_error": True,
            "decision": dec,
        }
    if dec.kind == "silent":
        return {
            "silent": True,
            "reason": dec.reason,
            "text": "",
            "is_quota_error": dec.is_quota_error,
            "is_upstream_error": dec.is_quota_error,
            "decision": dec,
        }
    if dec.kind == "lookup":
        return {
            "silent": False,
            "reason": dec.reason,
            "text": "\n".join(dec.lookups.all_directives),
            "is_quota_error": False,
            "is_upstream_error": False,
            "lookups": dec.lookups,
            "decision": dec,
        }
    return {
        "silent": False,
        "reason": dec.reason,
        "text": dec.text,
        "is_quota_error": False,
        "is_upstream_error": False,
        "decision": dec,
    }
