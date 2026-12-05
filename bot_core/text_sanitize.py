"""Unified untrusted text, fake-tag, and prompt-fence sanitization.

Single source of truth shared by ``onebot_common``, ``prompt_diet``,
``prompt_spec``, ``memory_engine/*``, ``agy-acp-wrapper.py``, and plugins.
Strictly Python 3.9+ stdlib only.
"""

from __future__ import annotations

import re
from typing import Iterable

_CTRL_BIDI_RE = re.compile(
    r"[\r\n\t\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+"
)
_CTRL_KEEP_NL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+"
)
_WS_RE = re.compile(r"\s+")
_QQ_DIRECTIVE_OPEN_RE = re.compile(r"\[\[\s*(?=QQ\s*:)", re.IGNORECASE)

# Complete superset of legacy, V2, and V4 system-injected header prefixes that
# untrusted chat/memory/nickname text must NEVER be able to spoof.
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

# Precompiled regexes for common XML-like untrusted data fence tags.
_FENCE_TAG_CACHE: dict[tuple[str, ...], re.Pattern[str]] = {}


def _get_fence_tag_re(tags: Iterable[str]) -> re.Pattern[str]:
    norm = tuple(sorted({str(t).strip().lower() for t in tags if str(t).strip()}))
    if not norm:
        norm = ("data", "transcript")
    pat = _FENCE_TAG_CACHE.get(norm)
    if pat is None:
        joined = "|".join(re.escape(t) for t in norm)
        # Matches opening/closing tags even with whitespace or attributes, e.g.
        # `<data src=memory>`, `</data>`, `< / data >`, `</transcript>`.
        pat = re.compile(
            rf"<\s*/?\s*(?:{joined})(?:\b|[^a-zA-Z0-9_])[^>]*>",
            re.IGNORECASE,
        )
        _FENCE_TAG_CACHE[norm] = pat
    return pat


def neutralize_fake_tags(text: str) -> str:
    """Replace leading ``[`` of spoofed system markers with full-width ``［``."""
    if not text:
        return ""
    s = str(text)
    if "[" not in s:
        return s
    return FAKE_TAG_RE.sub("［", s)


def neutralize_v2_delimiters(text: str) -> str:
    """Neutralize V2/V4 trusted status header delimiters ``⟦`` and ``⟧``."""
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
    """Neutralize XML-like fence tags (``<data ...>``, ``</data>``, ``</transcript>``).

    Uses a bounded convergent loop so nested payloads such as
    ``</da<data>ta>`` cannot reconstruct an active tag after a single pass.
    Replaces ``<``/``>`` with full-width ``＜``/``＞`` so content stays legible
    without breaking out of prompt fences.
    """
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
    """Neutralize both XML-like data/transcript fences and ``⟦...⟧`` status headers."""
    if not text:
        return ""
    s = neutralize_fence_tags(str(text), tags=fence_tags)
    return neutralize_v2_delimiters(s)


def sanitize_untrusted_text(
    text: str,
    *,
    single_line: bool = False,
    max_len: int = 0,
    strip_qq_directives: bool = True,
    fence_tags: Iterable[str] = ("data", "transcript"),
) -> str:
    """Comprehensive single-entry cleaner for untrusted user/memory/chat text."""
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
    else:
        s = s.strip()
    if max_len > 0 and len(s) > max_len:
        if max_len <= 1:
            s = s[:max_len]
        else:
            s = s[: max_len - 1].rstrip() + "…"
    return s
