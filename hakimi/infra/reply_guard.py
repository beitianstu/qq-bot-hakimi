"""Unified Outbound Reply Guard (Silent Markers, CoT Bleed, FOLLOW_REPEAT, Quota/Upstream Errors).

Single source of truth shared across ``hakimi.infra.outbound_protocol``,
``hakimi.infra.sanitize``, ``hakimi.qq``, ``hakimi.daemons``, ``qq_actions``,
``repeat_chain``, ``memory_engine``, ``agy-acp-wrapper``, ``onebot-ws-guard``,
``chat_history``, and ``webui``.

STRICT CONTRACT:
- Python 3.9+ stdlib ONLY.
- Zero imports from any other project module (strict Architecture B Layer 0 leaf).
- Every regex & parser is strictly O(N) / O(N log N) worst-case (zero ReDoS).
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
import functools
import re
from types import SimpleNamespace
import unicodedata
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

# ---- Public / Externally-Imported Regexes (eagerly compiled, minimal cold-import cost) ----
_INVISIBLE_PROBE_CHARS_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u00ad\u034f\u0600-\u0605\u061c\u06dd\u070f\u0890\u0891\u08e2"
    r"\u115f\u1160\u17b4\u17b5\u180b-\u180f"
    r"\u200b-\u200f\u2028-\u202e\u2060-\u206f\u2800\u3164"
    r"\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
    r"\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
    r"\U000e0000-\U000e007f\U000e0100-\U000e01ef]+"
)
_UNICODE_ZS_RE = re.compile(r"[\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]")

# SINGLE SOURCE OF TRUTH for [[QQ:...]] directives (imported by qq_actions.DIRECTIVE_RE).
QQ_DIRECTIVE_RE = re.compile(
    r"\[\[[ \t\r\n]{0,16}QQ[ \t\r\n]{0,16}:[ \t\r\n]{0,16}([a-zA-Z_][a-zA-Z0-9_]*)(?:[ \t\r\n]([^\[\]]{0,2048}))?\]\]"
)
_QQ_CQ_PLACEHOLDER_RE = re.compile(r"\x00QQCQ(?:_[0-9a-fA-F]+_)?\d+\x00")
_CQ_ANY_RE = re.compile(r"\[CQ:([a-zA-Z0-9_]+)(?:,[^\[\]]*)?\]")
_CQ_INLINE_META_RE = re.compile(r"\[CQ:(?:at|reply)(?:,[^\[\]]*)?\]")
_UNCLOSED_ANGLE_ENVELOPE_TAG_RE = re.compile(
    r"<[ \t\r\n]*(?:/[ \t\r\n]*)?(?P<tag>reply|silent|lookup)(?:[ \t\r\n/][^<>]*)?(?=<|$)",
    re.IGNORECASE | re.ASCII,
)

# Token-boundary building blocks shared with glued bleed & lazy silent regex bundles
_SILENT_TAG_CORE = r"<[ \t\r\n]*(?:/[ \t\r\n]*)?SILENT(?:[ \t\r\n/][^<>]*)?>"
_SILENT_TAG_MIXED = r"<[ \t\r\n]*(?:/[ \t\r\n]*)?[Ss][Ii][Ll][Ee][Nn][Tt](?:[ \t\r\n/][^<>]*)?>"
_NO_REPLY_MIXED = r"[Nn][Oo][ \t]{0,2}\\?_[ \t]{0,2}[Rr][Ee][Pp][Ll][Yy]"
_FOLLOW_REPEAT_MIXED = r"[Ff][Oo][Ll][Ll][Oo][Ww][ \t]{0,2}\\?_[ \t]{0,2}[Rr][Ee][Pp][Ee][Aa][Tt]"
_RIGHT_SILENT_GLUED = (
    rf"(?:[a-z0-9]|[A-Z][a-z]|I(?![A-Z0-9_])|{_NO_REPLY_MIXED}|[A-Z]{{2,16}}(?=[^A-Za-z0-9_])|(?:OK|AI|QQ|HI|NO|YES)$)"
)
_RIGHT_SILENT_BLEED = rf"(?={_RIGHT_SILENT_GLUED}|[^A-Za-z0-9_@]|$)"
_RIGHT_FOLLOW_GLUED = (
    rf"(?:[a-z0-9]|[A-Z][a-z]|I(?![A-Z0-9_])|{_FOLLOW_REPEAT_MIXED}|[A-Z]{{2,16}}(?=[^A-Za-z0-9_])|(?:OK|AI|QQ|HI|NO|YES)$)"
)
_RIGHT_FOLLOW_BLEED = rf"(?={_RIGHT_FOLLOW_GLUED}|[^A-Za-z0-9_]|$)"
_SILENT_BRACK_MIXED = r"\[{1,2}[ \t]*(?:[Ss][Ii][Ll][Ee][Nn][Tt]|[Ss][Kk][Ii][Pp])[ \t]*\]{1,2}"

_GLUED_BLEED_SILENT_RE = re.compile(
    rf"(?:(?<![A-Z_]){_NO_REPLY_MIXED}{_RIGHT_SILENT_GLUED}"
    rf"|[a-z0-9]{_NO_REPLY_MIXED}{_RIGHT_SILENT_BLEED}"
    rf"|{_SILENT_BRACK_MIXED}[A-Za-z0-9]"
    rf"|{_SILENT_TAG_MIXED}[A-Za-z0-9]"
    rf"|[a-z0-9]{_SILENT_TAG_MIXED}"
    r"|\[{1,2}[ \t]*[Nn][Oo](?:[ \t]{0,2}\\?_[ \t]{0,2}|[- \t]+)[Rr][Ee][Pp][Ll][Yy][ \t]*\]{1,2}[A-Za-z0-9])"
)
_GLUED_BLEED_FOLLOW_RE = re.compile(
    rf"(?:(?<![A-Z_]){_FOLLOW_REPEAT_MIXED}{_RIGHT_FOLLOW_GLUED}"
    rf"|[a-z0-9]{_FOLLOW_REPEAT_MIXED}{_RIGHT_FOLLOW_BLEED}"
    r"|\[{1,2}[ \t]*FOLLOW(?:[ \t]{0,2}\\?_[ \t]{0,2}|[- \t]+)REPEAT[ \t]*\]{1,2}[A-Za-z0-9])"
)

# ---- Compact Static Tables ----
_FULLWIDTH_ANGLE_CHARS = frozenset({"\uff1c", "\uff1e", "\ufe64", "\ufe65"})
_EXTRA_INVIS_SINGLES = frozenset({
    "\u034f", "\u0890", "\u0891", "\u115f", "\u1160", "\u17b4", "\u17b5", "\u2800", "\u3164", "\uffa0",
})
_COMBINING_UNDERLINES = frozenset({"\u0331", "\u0332", "\u0333", "\u035f"})
_AFTER_CLEAN_STRIP_CHARS = frozenset(" \t`\"'.,!?;:。！？；：~～…)-")
_MID_SENTENCE_QUOTE_PAIRS = (("'", "'"), ('"', '"'), ("`", "`"), ("\u300c", "\u300d"), ("\u300e", "\u300f"))
_MID_SENTENCE_QUOTE_CLOSE_BY_OPEN: Dict[str, str] = dict(_MID_SENTENCE_QUOTE_PAIRS)
_CQ_STANDARD_MEDIA_TYPES = frozenset({
    "at", "image", "face", "mface", "record", "video",
    "forward", "json", "xml", "share", "music", "poke",
})
_SAFE_XML_EXAMPLE_LANGS = frozenset({
    "xml", "html", "htm", "xhtml", "svg", "jsx", "tsx",
    "python", "py", "js", "javascript", "ts", "typescript",
    "json", "yaml", "yml", "toml", "bash", "sh", "zsh", "shell",
    "c", "cpp", "c++", "java", "go", "rust", "rs", "rb", "ruby",
    "php", "sql", "css", "scss", "diff", "patch", "md", "markdown",
})
_PROBE_ENTITY_CHAR: Dict[str, str] = {
    "lt": "<", "gt": ">", "lb": "[", "rb": "]", "us": "_",
    "cm": ",", "am": "&", "vb": "|", "sl": "/",
}
_ANGLE_ENTITY_CHAR: Dict[str, str] = {"lt": "<", "gt": ">", "sl": "/"}
_TAIL_SCAN_CHARS = 240

_CONFUSABLE_LATIN_MAP: Dict[str, str] = {
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E",
    "\u041d": "H", "\u0406": "I", "\u0408": "J", "\u041a": "K",
    "\u041c": "M", "\u041e": "O", "\u0420": "P", "\u0405": "S",
    "\u0422": "T", "\u0423": "Y", "\u0425": "X", "\u04ae": "Y",
    "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u04bb": "h",
    "\u0456": "i", "\u0458": "j", "\u043a": "k", "\u043e": "o",
    "\u0440": "p", "\u0455": "s", "\u0443": "y", "\u04af": "y", "\u0445": "x",
    "\u04c0": "I", "\u04cf": "l",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
    "\u03a5": "Y", "\u03a7": "X",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
    "\u03c5": "u", "\u03c7": "x",
}
_INLINE_FOLD_BASE: Dict[str, str] = {
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-",
    "\u2014": "-", "\u2015": "-", "\u2212": "-",
    "\u201c": '"', "\u201d": '"', "\u2018": "'", "\u2019": "'",
    "\uff3b": "[", "\uff3d": "]",
    **_CONFUSABLE_LATIN_MAP,
}
_INLINE_FOLD_TRANS = str.maketrans(_INLINE_FOLD_BASE)
_CJK_BRACKET_FOLD_TRANS = str.maketrans({
    **_INLINE_FOLD_BASE,
    "\u300a": "[", "\u300b": "]", "\u3008": "[", "\u3009": "]",
    "\u300c": "[", "\u300d": "]", "\u300e": "[", "\u300f": "]",
    "\u3010": "[", "\u3011": "]",
})


# ---- Lazy-Compiled Internal Regex Bundles (cuts ~25ms off cold import) ----
_CORE_RE: Optional[SimpleNamespace] = None
_ERR_RE: Optional[SimpleNamespace] = None


def _core_re() -> SimpleNamespace:
    global _CORE_RE
    if _CORE_RE is not None:
        return _CORE_RE
    cjk_lb = r"[\[\u300a\u3008\u300c\u300e\u3010]"
    cjk_rb = r"[\]\u300b\u3009\u300d\u300f\u3011]"
    wrap_o = r'[`"\'\[\(\*<_~-]'
    wrap_c = r'[`"\'\]\)\*>_\.。!！~～…,:：;；\-]'
    silent_tag_sa = (
        rf"(?:<[ \t\r\n]*SILENT(?:[ \t\r\n/][^<>]*)?>[^<]{{0,2048}}<[ \t\r\n]*/[ \t\r\n]*SILENT(?:[ \t\r\n/][^<>]*)?>|{_SILENT_TAG_CORE})"
    )
    nr_sa = r"(?:(?:NO[ \t]{0,2}\\?_[ \t]{0,2}REPLY){1,4}|\[{1,2}[ \t]*NO(?:[ \t]{0,2}\\?_[ \t]{0,2}|[- \t]+)REPLY[ \t]*\]{1,2})"
    sa_ci = rf"(?:{nr_sa}|\[{{1,2}}[ \t]*(?:SILENT|SKIP)[ \t]*\]{{1,2}}|{silent_tag_sa})"
    sa_cs = r"(?:NO[ \t]{0,2}-[ \t]{0,2}REPLY(?!@)|NO[ \t]+REPLY)"
    inl_ci = (
        rf"(?:NO[ \t]{{0,2}}\\?_[ \t]{{0,2}}REPLY"
        rf"|{cjk_lb}{{1,2}}[ \t]*NO(?:[ \t]{{0,2}}\\?_[ \t]{{0,2}}|[- \t]+)REPLY[ \t]*{cjk_rb}{{1,2}}"
        rf"|\[{{1,2}}[ \t]*(?:SILENT|SKIP)[ \t]*\]{{1,2}}|{_SILENT_TAG_CORE})"
    )
    fr_sa = r"(?:\[{1,2}[ \t]*FOLLOW(?:[ \t]{0,2}\\?_[ \t]{0,2}|[- \t]+)REPEAT[ \t]*\]{1,2}|FOLLOW(?:[ \t]{0,2}\\?_[ \t]{0,2}|-)REPEAT)"

    _CORE_RE = SimpleNamespace(
        fence_open=re.compile(r"^[ \t]*(?:(`{3,})[^`\r\n]*|(~{3,})(?:[^~\r\n][^\r\n]*)?)$"),
        unclosed_lead_fence=re.compile(r"^[ \t]*(?:`{3,}[^`\r\n]*|~{3,}(?:[^~\r\n][^\r\n]*)?)\r?\n"),
        trailing_fenced_bt=re.compile(r"\r?\n[ \t]*(`{3,})[^`\r\n]*\r?\n([^\r\n`~]{0,160})\r?\n[ \t]*\1[ \t]*$"),
        trailing_fenced_tl=re.compile(r"\r?\n[ \t]*(~{3,})(?:[^~\r\n][^\r\n]*)?\r?\n([^\r\n`~]{0,160})\r?\n[ \t]*\1[ \t]*$"),
        cq_known=re.compile(r"\[CQ:(?:at|reply|image|face|mface)(?:,[^\[\]]*)?\]"),
        cq_reply=re.compile(r"\[CQ:reply(?:,[^\[\]]*)?\]"),
        hist_prefix=re.compile(r"^(?:\[回复消息#[^\]]*\][ \t]*|@[^\s@]{1,40}(?:\([0-9]+\))?[ \t]*)+"),
        lead_prefix=re.compile(
            r"^(?:(?:回复|输出|决定|决策|结果|结论|判断|答案|最终|最终回复|最终输出|最终决定|最终决策|最终结论|最终判断|决定回复|实际输出"
            r"|(?i:reply|output|decision|response|answer))[ \t]*[:：][ \t]*|(?:->|=>|→)[ \t]*|(?:[-*+>•]|#{1,6}|\d{1,2}[.)])[ \t]+)"
        ),
        silent_tag_any=re.compile(_SILENT_TAG_CORE, re.IGNORECASE | re.ASCII),
        strict_self_silent=re.compile(r"^<silent[ \t]{0,4}/[ \t]{0,4}>$", re.IGNORECASE | re.ASCII),
        any_env_start=re.compile(r"<[ \t\r\n]*(?:/[ \t\r\n]*)?(?:reply|silent|lookup)", re.IGNORECASE | re.ASCII),
        strict_reply_scan=re.compile(r"<(?P<close>/)?reply[ \t]{0,4}>", re.IGNORECASE | re.ASCII),
        bt_run=re.compile(r"`+"),
        blank_line=re.compile(r"\r?\n[ \t]*\r?\n|\r[ \t]*\r"),
        infix_lt_tag=re.compile(r"<[ \t]+(reply|silent|lookup)(?![A-Za-z0-9_])", re.IGNORECASE | re.ASCII),
        html_attr=re.compile(r"[ \t]+[A-Za-z_][A-Za-z0-9_-]*[ \t]*=(?!=)"),
        infix_gt_rhs=re.compile(r"[ \t]*(?:=|[A-Za-z0-9_(\[\u4e00-\u9fff\-])"),
        infix_conn=re.compile(r"(?:&&|\|\||(?:^|[ \t])(?:(?i:and|or)|且|或)(?:[ \t]|$)|[,;:])"),
        pascal_generic=re.compile(r"^<(?:Reply|Lookup|Silent)(?:>|[ \t]+(?:[|+&]|extends[ \t])[^<>=\r\n/]*>)$", re.ASCII),
        bare_silent_inner=re.compile(
            r"^(?:<[ \t\r\n]*(?:/[ \t\r\n]*)?silent(?:[ \t\r\n/][^<>]*)?>)+$|^<[ \t\r\n]*(?:/[ \t\r\n]*)?silent(?:[ \t\r\n/][^<>]*)?$",
            re.IGNORECASE | re.ASCII,
        ),
        silent_only_ci=re.compile(rf"^(?:{wrap_o}[ \t]{{0,2}}){{0,8}}{sa_ci}(?:[ \t]{{0,2}}{wrap_c}){{0,12}}$", re.IGNORECASE),
        nr_only_ci=re.compile(rf"^(?:{wrap_o}[ \t]{{0,2}}){{0,8}}{nr_sa}(?:[ \t]{{0,2}}{wrap_c}){{0,12}}$", re.IGNORECASE),
        silent_only_cs=re.compile(rf"^(?:{wrap_o}[ \t]{{0,2}}){{0,8}}{sa_cs}(?:[ \t]{{0,2}}{wrap_c}){{0,12}}$"),
        lead_silent_ci=re.compile(
            rf"^(?:{wrap_o}[ \t]{{0,2}}){{0,8}}(?:{cjk_lb}{{1,2}}[ \t]*NO(?:[ \t]{{0,2}}\\?_[ \t]{{0,2}}|[- \t]+)REPLY[ \t]*{cjk_rb}{{1,2}}"
            rf"|\[{{1,2}}[ \t]*(?:SILENT|SKIP)[ \t]*\]{{1,2}}|{_SILENT_TAG_CORE}|NO[ \t]{{0,2}}\\?_[ \t]{{0,2}}REPLY(?![A-Za-z0-9_@]))",
            re.IGNORECASE,
        ),
        lead_silent_cs=re.compile(
            rf"^(?:{wrap_o}[ \t]{{0,2}}){{0,8}}(?:{_NO_REPLY_MIXED}{_RIGHT_SILENT_BLEED}|NO[ \t]{{0,2}}-[ \t]{{0,2}}REPLY{_RIGHT_SILENT_BLEED}|NO[ \t]+REPLY{_RIGHT_SILENT_BLEED})"
        ),
        emb_silent_ci=re.compile(
            rf"(?:(?<![A-Za-z0-9_]){cjk_lb}{{1,2}}[ \t]*NO(?:[ \t]{{0,2}}\\?_[ \t]{{0,2}}|[- \t]+)REPLY[ \t]*{cjk_rb}{{1,2}}"
            rf"|(?<![A-Za-z0-9_])\[{{1,2}}[ \t]*(?:SILENT|SKIP)[ \t]*\]{{1,2}}|{_SILENT_TAG_CORE}|(?<![A-Za-z0-9_])NO[ \t]{{0,2}}\\?_[ \t]{{0,2}}REPLY(?![A-Za-z0-9_@]))",
            re.IGNORECASE,
        ),
        emb_silent_cs=re.compile(
            rf"(?:(?<![A-Z_]){_NO_REPLY_MIXED}{_RIGHT_SILENT_BLEED}|(?<![A-Za-z0-9_])NO[ \t]{{0,2}}-[ \t]{{0,2}}REPLY{_RIGHT_SILENT_BLEED}|(?<![A-Za-z0-9_])NO[ \t]+REPLY{_RIGHT_SILENT_BLEED})"
        ),
        trail_sp_ci=re.compile(rf"(?:\r?\n|(?<![ \t])[ \t]+){wrap_o}{{0,6}}{inl_ci}{wrap_c}{{0,10}}$", re.IGNORECASE),
        trail_sp_cs=re.compile(rf"(?:\r?\n|(?<![ \t])[ \t]+){wrap_o}{{0,6}}{sa_cs}{wrap_c}{{0,10}}$"),
        trail_gl_ci=re.compile(rf"(?<![A-Za-z0-9_]){inl_ci}{wrap_c}{{0,10}}$", re.IGNORECASE),
        trail_gl_cs=re.compile(rf"(?<![A-Za-z0-9_])NO-REPLY(?!@){wrap_c}{{0,10}}$"),
        fr_only=re.compile(rf"^(?:{wrap_o}[ \t]{{0,2}}){{0,8}}{fr_sa}(?:[ \t]{{0,2}}{wrap_c}){{0,12}}$", re.IGNORECASE),
        lead_fr_ci=re.compile(
            rf"^(?:{wrap_o}[ \t]{{0,2}}){{0,8}}(?:{cjk_lb}{{1,2}}[ \t]*FOLLOW(?:[ \t]{{0,2}}\\?_[ \t]{{0,2}}|[- \t]+)REPEAT[ \t]*{cjk_rb}{{1,2}}"
            r"|FOLLOW(?:[ \t]{0,2}\\?_[ \t]{0,2}|-)REPEAT(?![A-Za-z0-9_]))",
            re.IGNORECASE,
        ),
        lead_fr_cs=re.compile(rf"^(?:{wrap_o}[ \t]{{0,2}}){{0,8}}(?:{_FOLLOW_REPEAT_MIXED}{_RIGHT_FOLLOW_BLEED}|FOLLOW[ \t]+REPEAT{_RIGHT_FOLLOW_BLEED})"),
        fr_inl_ci=re.compile(
            rf"(?:(?<![A-Za-z0-9_]){cjk_lb}{{1,2}}[ \t]*FOLLOW(?:[ \t]{{0,2}}\\?_[ \t]{{0,2}}|[- \t]+)REPEAT[ \t]*{cjk_rb}{{1,2}}"
            r"|(?<![A-Za-z0-9_])FOLLOW(?:[ \t]{0,2}\\?_[ \t]{0,2}|-)REPEAT(?![A-Za-z0-9_]))",
            re.IGNORECASE,
        ),
        fr_inl_cs=re.compile(rf"(?:(?<![A-Z_]){_FOLLOW_REPEAT_MIXED}{_RIGHT_FOLLOW_BLEED}|(?<![A-Za-z0-9_])FOLLOW[ \t]+REPEAT{_RIGHT_FOLLOW_BLEED})"),
        inl_silent_ci=re.compile(
            rf"(?<![A-Za-z0-9_])[\"'`]{{0,2}}{inl_ci}[\"'`]{{0,2}}"
            r"(?:[ \t]*\([^\r\n\)]{0,24}(?:不回复|不用回|跳过|静默|潜水|skip|silent)[^\r\n\)]{0,12}\))?(?![A-Za-z0-9_@])",
            re.IGNORECASE,
        ),
        inl_silent_cs=re.compile(rf"(?<![A-Za-z0-9_])[\"'`]{{0,2}}{sa_cs}[\"'`]{{0,2}}(?![A-Za-z0-9_@])"),
        thought_hard=re.compile(
            r"(?P<open><\|(?:thought|thought_start|thinking|begin_of_thought|begin_of_thinking)\|>|<\|channel\|>thought\b|<unused\d+>thought\b)"
            r"|(?P<close><\|(?:/thought|/thinking|thought_end|end_of_thought|end_of_thinking|message)\|>)"
            r"|(?P<term><\|(?:endoftext|im_end|im_start|start_of_turn|eot_id)\|>)",
            re.IGNORECASE,
        ),
        thought_xml=re.compile(
            r"<[ \t\r\n]*(?:(/)[ \t\r\n]*)?(thought|think|thinking)(?:[ \t\r\n]+(?:[^ \t\r\n<>][^<>]*)?|/+[^ \t\r\n/>][^<>]*|/)?>",
            re.IGNORECASE,
        ),
        probe_ent=re.compile(
            r"&(?:(?P<lt>lt|#0*60|#x0*3c)|(?P<gt>gt|#0*62|#x0*3e)|(?P<lb>lsqb|#0*91|#x0*5b)|(?P<rb>rsqb|#0*93|#x0*5d)"
            r"|(?P<us>lowbar|#0*95|#x0*5f)|(?P<cm>#0*44|#x0*2c)|(?P<am>amp|#0*38|#x0*26)|(?P<vb>verbar|#0*124|#x0*7c)|(?P<sl>sol|#0*47|#x0*2f));",
            re.IGNORECASE,
        ),
        lt_ent=re.compile(r"&(?:lt|#0*60|#x0*3c);", re.IGNORECASE),
        angle_ent=re.compile(r"&(?:(?P<lt>lt|#0*60|#x0*3c)|(?P<gt>gt|#0*62|#x0*3e)|(?P<sl>sol|#0*47|#x0*2f));", re.IGNORECASE | re.ASCII),
        comb_ul_run=re.compile(r"[\u0331\u0332\u0333\u035f]+"),
        silent_paren_tail=re.compile(
            r"^[ \t]*[\(（][^\r\n\)）]{0,24}(?:不回复|不用回|跳过|静默|潜水|(?i:skip|silent))[^\r\n\)）]{0,12}[\)）][ \t\.\!！。~～…,:：;；]*$"
        ),
        single_brack_ss=re.compile(r"^\[[ \t]*(?:SILENT|SKIP)[ \t]*\]$", re.IGNORECASE),
        sent_final_punct=re.compile(r"^[ \t]*[\)）\]】」』]*[。\.!！\?？~～…]*[ \t]*$"),
        non_plain_safe=re.compile(
            r"[^\t\r\n \x21-\x25\x27-\x7e\u4e00-\u9fff\u3000-\u3029\u3030-\u303f"
            r"\uff01-\uff05\uff07-\uff0f\uff1a-\uff1b\uff1f\u2600-\u27bf\U0001f300-\U0001faff]"
        ),
        ctrl_kw=re.compile(r"reply|silent|skip|follow", re.IGNORECASE | re.ASCII),
        md_chrome_only=re.compile(r"^[ \t\r\n>*_`~]+$"),
        line_crlf=re.compile(r"[^\r\n]+(?:\r\n|\n|\r)?|\r\n|\n|\r"),
        multi_space=re.compile(r"[ \t]{2,}"),
        sanfence=re.compile(r"\x00SANFENCE_\d+\x00"),
        cjk_brack=re.compile(r"[《》〈〉「」『』【】]"),
    )
    return _CORE_RE


def _err_re() -> SimpleNamespace:
    global _ERR_RE
    if _ERR_RE is not None:
        return _ERR_RE
    lead = r"^[ \t\u26a0\ufe0f❌🚫❗⚠️]{0,8}"
    se = r"(?:[ \t]*(?:[:：\-(\[]|\r?\n|$))"
    cse = r"(?:[ \t]*(?:[:：,，\-(\[]|\r?\n|$))"
    q_phr = r"Too[ \t]+Many[ \t]+Requests|Rate[ \t]+Limit|RESOURCE_EXHAUSTED"
    u_phr = (
        rf"{q_phr}|Bad[ \t]+Gateway|Service[ \t]+(?:Temporarily[ \t]+)?Unavailable"
        r"|Gateway[ \t]+Time-?out|Internal[ \t]+Server[ \t]+Error"
    )
    u_full_lines = (
        r"500[ \t]+Internal[ \t]+Server[ \t]+Error|502[ \t]+Bad[ \t]+Gateway"
        r"|503[ \t]+Service[ \t]+(?:Temporarily[ \t]+)?Unavailable|504[ \t]+Gateway[ \t]+Time-?out|429[ \t]+Too[ \t]+Many[ \t]+Requests"
    )
    cjk_pref = (
        r"(?:请求失败|调用失败|调用模型失败|模型调用失败|服务受限|触发限流|服务异常|上游异常|"
        r"上游服务异常|模型服务异常|接口异常|(?i:API)[ \t]*请求超时|请求超时|代理网关错误|代理错误|"
        r"网关异常|网关错误|系统错误|内部错误|抱歉|错误|报错|提示|系统提示|"
        r"[\u4e00-\u9fffA-Za-z]{2,8}(?:服务|网关|接口|代理|模型|请求|上游|后端)(?:异常|错误|失败|超时))"
    )
    _ERR_RE = SimpleNamespace(
        struct_quota=re.compile(
            r'(?:^[ \t]*\{\s*"error"\s*:[\s\S]{0,400}?(?:429\b|RESOURCE_EXHAUSTED|quota|rate[\s_-]?limit)'
            r'|^[ \t]*\{\s*"type"\s*:\s*"error"\s*,\s*"error"\s*:[\s\S]{0,400}?(?:429\b|rate[\s_-]?limit|quota)'
            r'|^[ \t]*\{\s*"(?:code|status|statusCode|status_code)"\s*:\s*(?:429\b|"(?:RESOURCE_EXHAUSTED|RATE_LIMIT_EXCEEDED|TOO_MANY_REQUESTS)")'
            rf"|{lead}(?:API[ \t]+)?Error[ \t]{{0,4}}[:：]?[ \t]{{0,4}}429(?:[ \t]*[:：\-(\[]|[ \t]+(?:{q_phr}|Quota){se}|$)"
            rf"|{lead}(?:API[ \t]+)?Error[ \t]{{0,4}}[:：][ \t]{{0,4}}(?:RESOURCE_EXHAUSTED|quota[ \t]+(?:reached|exceeded|exhausted|limit)|rate[\s_-]?limit){se}"
            rf"|{lead}HTTP(?:/\d(?:\.\d)?)?[ \t]{{1,4}}429(?:[ \t]*[:：\-(\[]|[ \t]+(?:{q_phr}){se}|$)"
            rf"|{lead}RESOURCE_EXHAUSTED{se})",
            re.IGNORECASE,
        ),
        mixed_quota=re.compile(
            rf"{lead}(?:(?:You[ \t]+exceeded[ \t]+your[ \t]+current[ \t]+quota|Individual[ \t]+quota[ \t]+(?:reached|exceeded|exhausted)"
            rf"|Rate[ \t]+limit[ \t]+(?:reached|exceeded)|Too[ \t]+many[ \t]+requests){cse}"
            rf"|HTTP(?:/\d(?:\.\d)?)?[ \t]{{1,4}}429(?:[ \t]+(?:{q_phr}))?[ \t]*[,，]"
            rf"|(?:API[ \t]+)?Error[ \t]{{0,4}}[:：]?[ \t]{{0,4}}429(?:[ \t]+(?:{q_phr}))?[ \t]*[,，])",
            re.IGNORECASE,
        ),
        struct_up=re.compile(
            r'(?:^[ \t]*\{\s*"error"\s*:|^[ \t]*\{\s*"type"\s*:\s*"error"\s*,\s*"error"\s*:'
            r'|^[ \t]*\{\s*"(?:code|status|statusCode|status_code)"\s*:\s*(?:429|50[0234]|"(?:RESOURCE_EXHAUSTED|RATE_LIMIT_EXCEEDED|TOO_MANY_REQUESTS|INTERNAL|UNAVAILABLE|DEADLINE_EXCEEDED)")'
            rf"|{lead}(?:API[ \t]+)?Error[ \t]{{0,4}}[:：]?[ \t]{{0,4}}(?:429|50[0234])(?:[ \t]*[:：\-(\[]|[ \t]+(?:{u_phr}){se}|$)"
            rf"|{lead}(?:API[ \t]+)?Error[ \t]{{0,4}}[:：][ \t]{{0,4}}(?:RESOURCE_EXHAUSTED|quota[ \t]+(?:reached|exceeded|exhausted|limit)|rate[\s_-]?limit){se}"
            rf"|{lead}HTTP(?:/\d(?:\.\d)?)?[ \t]{{1,4}}(?:429|50[0234])(?:[ \t]*[:：\-(\[]|[ \t]+(?:{u_phr}){se}|$)"
            rf"|{lead}(?:{u_full_lines}){se}|{lead}RESOURCE_EXHAUSTED{se}"
            r"|^[ \t]*(?:<!doctype[ \t]+html[^>]{0,40}>[ \t\r\n]{0,16})?<html\b[^>]{0,80}>[\s\S]{0,600}<title>[^<\r\n]{0,60}\b(?:429|50[0234])\b"
            r"|^[ \t]*<title>[^<\r\n]{0,60}\b(?:429|50[0234])\b)",
            re.IGNORECASE,
        ),
        mixed_up=re.compile(
            rf"{lead}(?:The[ \t]+prompt[ \t]+could[ \t]+not[ \t]+be[ \t]+submitted[ \t]*[:：]"
            r"|The[ \t]+prompt[ \t]+contains[ \t]+sensitive[ \t]+words\b|Request[ \t]+failed[ \t]*[:：]"
            r"|Upstream[ \t]+(?:service[ \t]+)?(?:error|unavailable|timeout)[ \t]*[:：]"
            rf"|HTTP(?:/\d(?:\.\d)?)?[ \t]{{1,4}}(?:429|50[0234])(?:[ \t]+(?:{u_phr}))?[ \t]*[,，]"
            rf"|(?:{u_full_lines})[ \t]*[,，])",
            re.IGNORECASE,
        ),
        up_plain=re.compile(
            r"^[\s\W_]{0,16}(?:The prompt could not be submitted|The prompt contains sensitive words"
            r"|An? (?:internal|unexpected|unknown) error (?:has )?occurred"
            r"|Internal[ \t]+error[ \t]*:[ \t]*(?:stream[ \t]+disconnected|upstream|connection|timeout|eof)"
            r"|GenerateContentError[ \t]*:|The model is overloaded\b|stream[ \t]+disconnected[ \t]+before[ \t]+completion\b"
            r"|Something went wrong|Request failed|(?:API[ \t]+)?Error[ \t]{0,8}[:：]?[ \t]{0,8}(?:\d{3}\b|RESOURCE_EXHAUSTED|quota|rate[\s_-]?limit)"
            r"|HTTP(?:/\d(?:\.\d)?)?[ \t]{1,8}(?:429|50[0234])\b"
            r"|(?:500[ \t]+Internal[ \t]+Server[ \t]+Error|502[ \t]+Bad[ \t]+Gateway|503[ \t]+Service[ \t]+(?:Temporarily[ \t]+)?Unavailable|504[ \t]+Gateway[ \t]+Time-?out)"
            r'|\{[ \t\r\n]{0,8}"(?:error|type)"|RESOURCE_EXHAUSTED\b)',
            re.IGNORECASE,
        ),
        quota_plain=re.compile(
            r"quota[ \t]{1,8}(?:reached|exceeded|exhausted|limit)"
            r"|exceeded[ \t]{1,8}(?:your[ \t]{1,8}(?:current[ \t]{1,8})?)?quota"
            r"|upgrade[ \t]{1,8}your[ \t]{1,8}(?:subscription|plan)|exhausted[ \t]{1,8}your[ \t]{1,8}(?:capacity|quota)"
            r"|RESOURCE_EXHAUSTED|rate[\s_-]?limit(?:ed|[ \t]{1,8}(?:reached|exceeded|hit))|too[ \t]{1,8}many[ \t]{1,8}requests"
            r"|(?:http(?:[ \t]{1,8}status)?|status|error|code)[ \t]{0,8}[:=]?[ \t]{0,8}429\b"
            r"|\b429\b(?:[ \t]{0,4}[:\-][ \t]{0,4}|[ \t]{1,8})(?:too[ \t]{1,8}many|rate|quota|resource)"
            r"|usage[ \t]{1,8}limit(?:[ \t]{1,8}(?:reached|exceeded|hit|exhausted)|[ \t]*[:：])"
            r"|resets?[ \t]{1,8}in[ \t]{1,8}\d+[ \t]{0,4}[hms]\b",
            re.IGNORECASE,
        ),
        prose_cue=re.compile(
            r"(?:表示|是指|意思|通常|一般|就是|用来|含义|解释|"
            r"\b(?i:means|refers[ \t]+to|stands[ \t]+for|represents|is[ \t]+(?:a|an|the)[ \t]+(?:http|status|error|response))\b)"
        ),
        en_explain=re.compile(
            r"\b(?:means|refers[ \t]+to|stands[ \t]+for|represents|is[ \t]+(?:a|an|the)[ \t]+(?:http|status|error|response))\b",
            re.IGNORECASE,
        ),
        sa_quota=re.compile(
            rf"{lead}(?:HTTP(?:/\d(?:\.\d)?)?[ \t]{{1,4}}429(?:[ \t]+(?:{q_phr}))?[ \t]*$"
            rf"|429[ \t]+Too[ \t]+Many[ \t]+Requests[ \t]*$|(?:API[ \t]+)?Error[ \t]{{0,4}}[:：]?[ \t]{{0,4}}429(?:[ \t]+(?:{q_phr}))?[ \t]*$"
            r"|RESOURCE_EXHAUSTED[ \t]*$|Quota[ \t]{1,4}(?:exceeded|exhausted|reached|limit)[ \t\.\!]*$)",
            re.IGNORECASE,
        ),
        sa_up=re.compile(
            rf"{lead}(?:HTTP(?:/\d(?:\.\d)?)?[ \t]{{1,4}}(?:429|50[0234])(?:[ \t]+(?:{u_phr}))?[ \t]*$"
            rf"|(?:{u_full_lines})[ \t]*$|(?:API[ \t]+)?Error[ \t]{{0,4}}[:：]?[ \t]{{0,4}}(?:429|50[0234])(?:[ \t]+(?:{u_phr}))?[ \t]*$"
            r"|RESOURCE_EXHAUSTED[ \t]*$|Quota[ \t]{1,4}(?:exceeded|exhausted|reached|limit)[ \t\.\!]*$)",
            re.IGNORECASE,
        ),
        # No global re.IGNORECASE over \u4e00-\u9fff -> 5x faster sre_compile!
        cjk_quota=re.compile(
            rf"{lead}(?:(?:请求失败|调用失败|调用模型失败|模型调用失败|服务受限|触发限流|抱歉|错误|报错|提示|系统提示|模型|(?i:API)|当前|今日)"
            r"[^\r\n]{0,36}(?:配额|额度|调用次数|速率|调用上限)[^\r\n]{0,12}(?:已用完|已用尽|已耗尽|已达上限|不足|超限|受限)"
            rf"|{cjk_pref}[，,：:\s]{{1,4}}[^\r\n]{{0,48}}(?i:HTTP(?:/\d(?:\.\d)?)?[ \t]+429\b|RESOURCE_EXHAUSTED|Too[ \t]+Many[ \t]+Requests"
            r"|exceeded[ \t]+(?:your[ \t]+(?:current[ \t]+)?)?quota|quota[ \t]+(?:reached|exceeded|exhausted|limit)|rate[\s_-]?limit(?:ed|[ \t]+(?:reached|exceeded|hit))))"
        ),
        cjk_up=re.compile(
            rf"{lead}{cjk_pref}[，,：:\s]{{1,4}}[^\r\n]{{0,48}}"
            rf"(?i:HTTP(?:/\d(?:\.\d)?)?[ \t]{{1,4}}(?:429|50[0234])\b|(?:{u_full_lines})|RESOURCE_EXHAUSTED)"
        ),
        html_open=re.compile(r"^[ \t]*(?:<!doctype[ \t]+html\b|<html\b)", re.IGNORECASE),
        html_title=re.compile(
            r"<(?:title|h1)(?:\b[^<>]*)?>[^<]{0,120}(?:\b(?:429|50[0234])\b|Bad[ \t]+Gateway|Service[ \t]+(?:Temporarily[ \t]+)?Unavailable|Gateway[ \t]+Time-?out|Too[ \t]+Many[ \t]+Requests)",
            re.IGNORECASE,
        ),
        json_head=re.compile(
            r'^[ \t]*\{\s*(?:"error"\s*:|"type"\s*:\s*"error"|"(?:code|status|statusCode|status_code)"\s*:\s*(?:429|50[0234]|"(?:RESOURCE_EXHAUSTED|RATE_LIMIT_EXCEEDED|TOO_MANY_REQUESTS|INTERNAL|UNAVAILABLE|DEADLINE_EXCEEDED)"))',
            re.IGNORECASE,
        ),
        json_quota=re.compile(r"(?:429\b|RESOURCE_EXHAUSTED|quota|rate[\s_-]?limit)", re.IGNORECASE),
        err_lead=re.compile(
            rf"{lead}(?:(?:API[ \t]+)?Error\b|Request[ \t]+failed\b|Upstream[ \t]+error\b|Traceback\b|Exception\b"
            r"|HTTP(?:/\d(?:\.\d)?)?[ \t]+\d{3}\b|Individual[ \t]+quota\b|You[ \t]+exceeded\b)",
            re.IGNORECASE,
        ),
        tail_quota=re.compile(
            r"(?:HTTP(?:/\d(?:\.\d)?)?[ \t]{1,4}429\b|(?:API[ \t]+)?Error[ \t]{0,4}[:：]?[ \t]{0,4}429\b|RESOURCE_EXHAUSTED\b)",
            re.IGNORECASE,
        ),
        tail_quota_env=re.compile(
            r"(?:quota[ \t]{1,4}(?:exceeded|exhausted|reached|limit)|too[ \t]+many[ \t]+requests|rate[\s_-]?limit|RESOURCE_EXHAUSTED|\b429\b)",
            re.IGNORECASE,
        ),
        tail_up=re.compile(
            rf"(?:HTTP(?:/\d(?:\.\d)?)?[ \t]{{1,4}}(?:429|50[0234])\b|{u_full_lines.rsplit('|', 1)[0]}\b|RESOURCE_EXHAUSTED\b)[^\r\n]{{0,120}}$",
            re.IGNORECASE,
        ),
    )
    return _ERR_RE


# ---- Invisible Character & Unicode Zs Primitives (C-regex fast path) ----
@functools.lru_cache(maxsize=8192)
def is_invisible_probe_char(ch: str) -> bool:
    """Return True iff ``ch`` is any Unicode Cf/Cc(except \\t\\n\\r)/Zl/Zp or invisible filler/selector."""
    o = ord(ch)
    if o < 0x80:
        return (o < 0x20 and ch not in ("\t", "\n", "\r")) or o == 0x7F
    if 0x4E00 <= o <= 0x9FFF:
        return False
    if (
        ch in _EXTRA_INVIS_SINGLES
        or 0x180B <= o <= 0x180F
        or 0xFE00 <= o <= 0xFE0F
        or 0x13430 <= o <= 0x1343F
        or 0xE0000 <= o <= 0xE007F
        or 0xE0100 <= o <= 0xE01EF
    ):
        return True
    return unicodedata.category(ch) in ("Cf", "Cc", "Zl", "Zp")


@functools.lru_cache(maxsize=4096)
def is_unicode_zs_char(ch: str) -> bool:
    """Return True iff ``ch`` is a non-ASCII Unicode horizontal space separator (category Zs, e.g. U+00A0 NBSP)."""
    o = ord(ch)
    if o < 0x80 or (0x4E00 <= o <= 0x9FFF):
        return False
    return unicodedata.category(ch) == "Zs"


def has_invisible_probe_chars(s: str) -> bool:
    """Fast O(N) check whether ``s`` contains any universal invisible/format/control probe character."""
    if not s or not _INVISIBLE_PROBE_CHARS_RE.search(s):
        return False
    return ("\u2065" not in s) or any(is_invisible_probe_char(c) for c in set(s))


def has_unicode_zs(s: str) -> bool:
    """Fast O(N) check whether ``s`` contains any non-ASCII Unicode Zs space separator."""
    return bool(s and not s.isascii() and _UNICODE_ZS_RE.search(s))


def strip_invisible_probe_chars(s: str, *, fold_zs: bool = False) -> str:
    """Strip ALL universal Cf/Cc(except \\t\\n\\r)/Zl/Zp & invisible filler/selector chars (never NFKC)."""
    if not s:
        return ""
    if has_invisible_probe_chars(s):
        if "\u2065" not in s:
            s = _INVISIBLE_PROBE_CHARS_RE.sub("", s)
        else:
            tbl = {ord(c): "" for c in set(s) if is_invisible_probe_char(c)}
            if tbl:
                s = s.translate(tbl)
    if fold_zs and s and not s.isascii() and _UNICODE_ZS_RE.search(s):
        s = _UNICODE_ZS_RE.sub(" ", s)
    return s


def strip_invisible_probe_chars_with_map(
    s: str, *, fold_zs: bool = False, line_seps_as_nl: bool = False
) -> Tuple[str, List[int]]:
    """Strip universal invisible probe chars (optionally folding Zs->' ' and \\u2028/\\u2029->'\\n') with exact index map."""
    if not s:
        return "", []
    has_lsep = line_seps_as_nl and ("\u2028" in s or "\u2029" in s)
    has_invis = has_invisible_probe_chars(s)
    has_zs = fold_zs and has_unicode_zs(s)
    if not has_invis and not has_zs and not has_lsep:
        return s, list(range(len(s)))
    uniq = set(s)
    line_seps = {c for c in uniq if line_seps_as_nl and c in ("\u2028", "\u2029")}
    invis = {c for c in uniq if (c not in line_seps) and is_invisible_probe_char(c)}
    zs = {c for c in uniq if fold_zs and (c not in invis) and (c not in line_seps) and is_unicode_zs_char(c)}
    if not invis:
        tbl: Dict[int, str] = {ord(c): " " for c in zs}
        for c in line_seps:
            tbl[ord(c)] = "\n"
        return (s.translate(tbl) if tbl else s), list(range(len(s)))
    out_chars: List[str] = []
    idx_map: List[int] = []
    for idx, ch in enumerate(s):
        if ch in invis:
            continue
        if ch in line_seps:
            out_chars.append("\n")
        elif ch in zs:
            out_chars.append(" ")
        else:
            out_chars.append(ch)
        idx_map.append(idx)
    return "".join(out_chars), idx_map


# ---- Generic-Type, Infix '<', & Envelope-Safe Inline Code Span Masking ----
def _is_pascal_generic_type_token(text: str, ms: int, me: int) -> bool:
    """Return True iff ``text[ms:me]`` is a PascalCase generic type argument preceded by an identifier."""
    if ms <= 0 or me <= ms or me > len(text):
        return False
    prev = text[ms - 1]
    if not ((prev.isascii() and (prev.isalnum() or prev == "_")) or (ms >= 2 and text[ms - 2: ms] == "::")):
        return False
    if not _core_re().pascal_generic.match(text[ms:me]):
        return False
    return not (me < len(text) and text[me].isascii() and text[me].isalnum())


def _is_infix_lt_comparison(text: str, ms: int, me: int) -> bool:
    """Return True iff ``text[ms:me]`` is a mathematical/code infix ``<`` comparison (e.g. ``x < reply``)."""
    if ms <= 0 or me <= ms or me > len(text) or text[ms] != "<":
        return False
    i = ms - 1
    while i >= 0 and text[i] in " \t":
        i -= 1
    if i == ms - 1 or i < 0:
        return False
    lhs_ch = text[i]
    if not ((lhs_ch.isascii() and (lhs_ch.isalnum() or lhs_ch in "_)]")) or (0x4E00 <= ord(lhs_ch) <= 0x9FFF)):
        return False
    R = _core_re()
    m_head = R.infix_lt_tag.match(text, ms, me)
    if not m_head:
        return False
    tag_end = m_head.end()
    if text[me - 1] != ">":
        tail = text[tag_end:me]
        return (not tail.lstrip(" \t\r\n").startswith("/")) and (not R.html_attr.match(text, tag_end, me))
    inner = text[tag_end: me - 1]
    if not inner.strip() or inner.lstrip(" \t\r\n").startswith("/") or inner.rstrip(" \t\r\n").endswith("/"):
        return False
    if R.html_attr.match(text, tag_end, me - 1):
        return False
    if "\n" in inner or "\r" in inner:
        return True
    if me < len(text) and R.infix_gt_rhs.match(text, me):
        return inner[-1] in " \t" or bool(R.infix_conn.search(inner))
    return False


def _is_bare_silent_tag_text(inner: str) -> bool:
    s = inner.strip()
    if not s or not _has_ascii_lt_or_entity(s):
        return False
    if has_invisible_probe_chars(s) or has_unicode_zs(s) or ("&" in s):
        s = _unescape_angle_entities(strip_invisible_probe_chars(s, fold_zs=True)).strip()
    return bool(s and "silent" in s.lower() and _core_re().bare_silent_inner.fullmatch(s))


def _find_inline_code_spans_envelope_safe(
    chunk: str,
    *,
    keep_bare_silent_tags: bool = False,
    initial_in_reply: bool = False,
) -> List[Tuple[int, int, int]]:
    """O(N log N) CommonMark inline backtick span finder (exact offsets, no cross-blank-line spans)."""
    if not chunk or "`" not in chunk:
        return []
    R = _core_re()
    n_chunk = len(chunk)
    has_reply_kw = ("<" in chunk) and ("reply" in chunk.lower())
    last_close_reply_global = chunk.lower().rfind("</reply") if has_reply_kw else -1

    para_bounds: List[Tuple[int, int]] = []
    if "\n" in chunk or "\r" in chunk:
        p_start = 0
        for m_bl in R.blank_line.finditer(chunk):
            if m_bl.start() > p_start:
                para_bounds.append((p_start, m_bl.start()))
            p_start = m_bl.end()
        if p_start < n_chunk:
            para_bounds.append((p_start, n_chunk))
    else:
        para_bounds.append((0, n_chunk))

    spans: List[Tuple[int, int, int]] = []
    in_reply = bool(initial_in_reply)
    global_scan_pos = 0

    def _advance_reply_state(up_to: int) -> None:
        nonlocal in_reply, global_scan_pos
        if not has_reply_kw or up_to <= global_scan_pos:
            global_scan_pos = max(global_scan_pos, up_to)
            return
        seg = chunk[global_scan_pos:up_to]
        if "<" in seg and "reply" in seg.lower():
            for m_r in R.strict_reply_scan.finditer(seg):
                if not _is_pascal_generic_type_token(chunk, global_scan_pos + m_r.start(), global_scan_pos + m_r.end()):
                    in_reply = not bool(m_r.group("close"))
        global_scan_pos = up_to

    for pb_s, pb_e in para_bounds:
        para = chunk[pb_s:pb_e]
        if "`" not in para:
            continue
        runs: List[Tuple[int, int]] = []
        by_len: Dict[int, List[int]] = {}
        for m_bt in R.bt_run.finditer(para):
            k = m_bt.end() - m_bt.start()
            by_len.setdefault(k, []).append(len(runs))
            runs.append((pb_s + m_bt.start(), k))
        if len(runs) < 2:
            continue

        nl_positions = [pb_s + idx for idx, ch in enumerate(para) if ch in ("\n", "\r")] if ("\n" in para or "\r" in para) else []
        open_reply_pos: List[int] = []
        close_reply_pos: List[int] = []
        if has_reply_kw and "<" in para and "reply" in para.lower():
            for m_r in R.strict_reply_scan.finditer(para):
                abs_s = pb_s + m_r.start()
                if not _is_pascal_generic_type_token(chunk, abs_s, pb_s + m_r.end()):
                    (close_reply_pos if m_r.group("close") else open_reply_pos).append(abs_s)

        ptrs: Dict[int, int] = {k: 0 for k in by_len}
        r_i = 0
        n_runs = len(runs)
        while r_i < n_runs:
            r_start, k = runs[r_i]
            if has_reply_kw:
                _advance_reply_state(r_start)
            idx_list = by_len[k]
            p = ptrs[k]
            while p < len(idx_list) and idx_list[p] <= r_i:
                p += 1
            ptrs[k] = p
            if p >= len(idx_list):
                r_i += 1
                continue
            close_r_idx = idx_list[p]
            close_start, _ = runs[close_r_idx]
            inner_s, inner_e, span_end = r_start + k, close_start, close_start + k

            if not in_reply:
                if nl_positions:
                    ni = bisect_left(nl_positions, inner_s)
                    if ni < len(nl_positions) and nl_positions[ni] < inner_e:
                        r_i += 1
                        continue
                if open_reply_pos:
                    oi = bisect_left(open_reply_pos, inner_s)
                    if oi < len(open_reply_pos) and open_reply_pos[oi] < inner_e:
                        ci = bisect_left(close_reply_pos, inner_s)
                        has_close_in = ci < len(close_reply_pos) and close_reply_pos[ci] < inner_e
                        is_solely_open = (inner_e - inner_s <= 16) and (chunk[inner_s:inner_e].strip().lower() == "<reply>")
                        if (not has_close_in) and (not is_solely_open) and (last_close_reply_global >= span_end):
                            r_i += 1
                            continue

            if not (keep_bare_silent_tags and _is_bare_silent_tag_text(chunk[inner_s:inner_e])):
                spans.append((r_start, span_end, k))
            global_scan_pos = span_end
            r_i = close_r_idx + 1
    return spans


@functools.lru_cache(maxsize=256)
def _mask_inline_code_spans_cached(chunk: str, keep_bare_silent_tags: bool, initial_in_reply: bool) -> str:
    spans = _find_inline_code_spans_envelope_safe(
        chunk, keep_bare_silent_tags=keep_bare_silent_tags, initial_in_reply=initial_in_reply
    )
    if not spans:
        return chunk
    out: List[str] = []
    pos = 0
    for st, en, k in spans:
        if st > pos:
            out.append(chunk[pos:st])
        out.append(chunk[st: st + k])
        inner = chunk[st + k: en - k]
        out.append("".join(ch if ch in ("\n", "\r") else " " for ch in inner) if ("\n" in inner or "\r" in inner) else " " * len(inner))
        out.append(chunk[en - k: en])
        pos = en
    if pos < len(chunk):
        out.append(chunk[pos:])
    return "".join(out)


def _mask_inline_code_spans_envelope_safe(
    chunk: str,
    *,
    keep_bare_silent_tags: bool = False,
    initial_in_reply: bool = False,
) -> str:
    """Mask closed inline CommonMark backtick spans with identical-length spaces (preserving ``\\n``/``\\r``)."""
    if not chunk or "`" not in chunk:
        return chunk
    fn = _mask_inline_code_spans_cached if len(chunk) <= 65536 else _mask_inline_code_spans_cached.__wrapped__
    return fn(chunk, bool(keep_bare_silent_tags), bool(initial_in_reply))


def _pos_in_spans(pos: int, spans: List[Tuple[int, int, int]]) -> bool:
    lo, hi = 0, len(spans) - 1
    while lo <= hi:
        mid = (lo + hi) >> 1
        st, en, _k = spans[mid]
        if pos < st:
            hi = mid - 1
        elif pos >= en:
            lo = mid + 1
        else:
            return True
    return False


# ---- Entity / Angle Probe / NUL / CR / CQ Helpers ----
def _cq_unescape_basic(text: str) -> str:
    if not text or "&" not in text:
        return text
    return text.replace("&#91;", "[").replace("&#93;", "]").replace("&#44;", ",").replace("&amp;", "&")


def _has_lt(text: str, *, include_fullwidth: bool = False) -> bool:
    if not text:
        return False
    if "<" in text or (include_fullwidth and ("\uff1c" in text or "\ufe64" in text)):
        return True
    if "&" not in text:
        return False
    lt_re = _core_re().lt_ent
    if lt_re.search(text):
        return True
    return has_invisible_probe_chars(text) and bool(lt_re.search(strip_invisible_probe_chars(text)))


def _has_ascii_lt_or_entity(text: str) -> bool:
    """Fast O(N) check whether ``text`` has literal ASCII ``<`` or an HTML ``<`` entity (zero NFKC)."""
    return _has_lt(text, include_fullwidth=False)


def _unescape_angle_entities(text: str) -> str:
    """Decode ASCII ``<``/``>``/``/`` HTML entities in a non-NFKC probe string."""
    if not text or "&" not in text:
        return text
    return _core_re().angle_ent.sub(lambda m: _ANGLE_ENTITY_CHAR[m.lastgroup or "lt"], text)


def _unescape_probe_entities(text: str) -> str:
    if not text or "&" not in text:
        return text
    return _core_re().probe_ent.sub(lambda m: _PROBE_ENTITY_CHAR[m.lastgroup or "am"], text)


def _prepare_silent_tag_probe(
    chunk: str,
    *,
    line_seps_as_nl: bool = True,
    keywords: Tuple[str, ...] = ("silent", "reply", "lookup"),
    need_map: bool = True,
) -> Tuple[str, Optional[List[int]], Optional[List[int]]]:
    """Build a non-NFKC envelope/silent-tag probe (invisible-stripped, Zs-folded, angle-entities decoded)."""
    need_invis = has_invisible_probe_chars(chunk) or has_unicode_zs(chunk)
    if need_invis:
        if need_map:
            p1, map1 = strip_invisible_probe_chars_with_map(chunk, fold_zs=True, line_seps_as_nl=line_seps_as_nl)
        else:
            src_in = chunk.replace("\u2028", "\n").replace("\u2029", "\n") if line_seps_as_nl else chunk
            p1, map1 = strip_invisible_probe_chars(src_in, fold_zs=True), None
    else:
        p1, map1 = chunk, None

    if keywords:
        p1_low = p1.lower()
        if not any(kw in p1_low for kw in keywords):
            return "", None, None

    R = _core_re()
    if "&" not in p1 or not R.angle_ent.search(p1):
        if map1 is None or not need_map:
            return p1, None, None
        return p1, map1, [i + 1 for i in map1]

    p_fast = _unescape_angle_entities(p1)
    if not need_map:
        return p_fast, None, None
    if not R.any_env_start.search(p_fast):
        return "", None, None

    out_chars: List[str] = []
    start_map: List[int] = []
    end_map: List[int] = []

    def _emit_slice(lo: int, hi: int) -> None:
        if hi <= lo:
            return
        out_chars.append(p1[lo:hi])
        if map1 is None:
            start_map.extend(range(lo, hi))
            end_map.extend(range(lo + 1, hi + 1))
        else:
            for k in range(lo, hi):
                oi = map1[k]
                start_map.append(oi)
                end_map.append(oi + 1)

    pos = 0
    for m in R.angle_ent.finditer(p1):
        ms, me = m.start(), m.end()
        _emit_slice(pos, ms)
        out_chars.append(_ANGLE_ENTITY_CHAR[m.lastgroup or "lt"])
        start_map.append(ms if map1 is None else map1[ms])
        end_map.append(me if map1 is None else (map1[me - 1] + 1))
        pos = me
    _emit_slice(pos, len(p1))
    return "".join(out_chars), start_map, end_map


def _strip_stray_nuls(text: str) -> str:
    """Strip NUL bytes ``\\x00`` outside internal ``\\x00QQCQ_...\\x00`` placeholders (1:1 parity with qq_actions.py)."""
    if not text or "\x00" not in text:
        return text
    if "\x00QQCQ" not in text:
        return text.replace("\x00", "")
    out: List[str] = []
    pos = 0
    for m in _QQ_CQ_PLACEHOLDER_RE.finditer(text):
        if m.start() > pos:
            out.append(text[pos: m.start()].replace("\x00", ""))
        out.append(m.group(0))
        pos = m.end()
    if pos < len(text):
        out.append(text[pos:].replace("\x00", ""))
    return "".join(out)


def strip_directives_outside_fences(text: str) -> str:
    """Remove ``[[QQ:...]]`` directives outside CommonMark fenced code blocks (strips stray NULs first)."""
    s = _strip_stray_nuls(str(text or ""))
    if not s or "QQ" not in s:
        return s
    return "".join(chunk if is_f else QQ_DIRECTIVE_RE.sub("", chunk) for is_f, chunk in split_fenced_blocks(s, close_unclosed=True))


def _normalize_bare_cr(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n") if (text and "\r" in text) else text


def _strip_cr_with_boundary(s: str) -> Tuple[str, List[bool]]:
    out: List[str] = []
    had_cr: List[bool] = []
    prev_cr = False
    for ch in s:
        if ch == "\r":
            prev_cr = True
        else:
            out.append(ch)
            had_cr.append(prev_cr)
            prev_cr = False
    return "".join(out), had_cr


def _has_cr_split_embedded_in_folded(fln_raw: str) -> bool:
    if "\r" not in fln_raw:
        return False
    fln_s, had_cr = _strip_cr_with_boundary(fln_raw)
    if not fln_s:
        return False
    s_low = fln_s.lower()
    if not ("reply" in s_low or "silent" in s_low or "skip" in s_low or "follow" in s_low):
        return False
    R = _core_re()
    lb: Optional[Tuple[int, int]] = None
    for pat in (R.emb_silent_ci, R.emb_silent_cs, R.fr_inl_ci, R.fr_inl_cs):
        for m in pat.finditer(fln_s):
            if any(had_cr[m.start() + 1: m.end()]):
                if lb is None:
                    lb = _compute_line_prose_bounds(fln_s)
                if not _is_harmless_mid_sentence_match(fln_s, m.start(), m.end(), line_bounds=lb):
                    return True
    return False


def _has_cr_split_tag_in_line(ln: str, tag_re: re.Pattern[str]) -> bool:
    if "\r" not in ln or not _has_ascii_lt_or_entity(ln):
        return False
    probe, _, _ = _prepare_silent_tag_probe(ln, line_seps_as_nl=True, need_map=False)
    if not probe or "\r" not in probe:
        return False
    p_s, had_cr = _strip_cr_with_boundary(probe)
    return "<" in p_s and any(any(had_cr[m.start() + 1: m.end()]) for m in tag_re.finditer(p_s))


def _has_bare_cr_split_control(raw_text: str, *, privileged: bool = False) -> bool:
    """Detect control tokens, unclosed/silent envelope tags, or thought tags split by lone bare ``\\r``."""
    if not raw_text or "\r" not in raw_text:
        return False
    no_crlf = raw_text.replace("\r\n", "\n")
    if "\r" not in no_crlf:
        return False
    collapsed = no_crlf.replace("\r", "")
    folded_col = _fold_for_probe(collapsed, fold_cjk_brackets=False)
    if (
        _is_silent_marker_only_folded(folded_col, raw_orig=collapsed)
        or _is_follow_repeat_only_folded(folded_col)
        or _has_leading_silent_bleed_folded(folded_col, include_follow_repeat=True)
        or has_thought_leak(collapsed, privileged=privileged)
    ):
        return True
    col_emb = _has_embedded_control_token_folded(folded_col, include_follow_repeat=True)
    col_sil = _has_unquoted_silent_tag_outside_fences(collapsed)
    col_unc = _has_unclosed_envelope_tag_outside_fences(collapsed)
    if not (col_emb or col_sil or col_unc):
        return False

    norm_nl = no_crlf.replace("\r", "\n")
    if col_emb and not _has_embedded_control_token_folded(_fold_for_probe(norm_nl, fold_cjk_brackets=False), include_follow_repeat=True):
        return True
    if col_sil and not _has_unquoted_silent_tag_outside_fences(norm_nl):
        return True
    if col_unc and not _has_unclosed_envelope_tag_outside_fences(norm_nl):
        return True

    if col_emb:
        for fln_raw in _fold_for_probe(no_crlf, fold_cjk_brackets=False).split("\n"):
            if "\r" in fln_raw and _has_embedded_control_token_folded(fln_raw.replace("\r", ""), include_follow_repeat=True):
                if (not _has_embedded_control_token_folded(fln_raw.replace("\r", "\n"), include_follow_repeat=True)) or _has_cr_split_embedded_in_folded(fln_raw):
                    return True
        if "&" in no_crlf:
            for ln in no_crlf.split("\n"):
                if "\r" in ln and "&" in ln:
                    if _has_embedded_control_token_folded(_fold_for_probe(ln.replace("\r", ""), fold_cjk_brackets=False), include_follow_repeat=True) and not _has_embedded_control_token_folded(_fold_for_probe(ln.replace("\r", "\n"), fold_cjk_brackets=False), include_follow_repeat=True):
                        return True

    if col_sil or col_unc:
        sil_re = _core_re().silent_tag_any
        for is_f, chunk in split_fenced_blocks(no_crlf, close_unclosed=False):
            if is_f or "\r" not in chunk:
                continue
            for ln in chunk.split("\n"):
                if "\r" not in ln:
                    continue
                ln_col, ln_nl = ln.replace("\r", ""), ln.replace("\r", "\n")
                if col_sil and _has_unquoted_silent_tag_outside_fences(ln_col):
                    if (not _has_unquoted_silent_tag_outside_fences(ln_nl)) or _has_cr_split_tag_in_line(ln, sil_re):
                        return True
                if col_unc and _has_unclosed_envelope_tag_outside_fences(ln_col):
                    if (not _has_unclosed_envelope_tag_outside_fences(ln_nl)) or _has_cr_split_tag_in_line(ln, _UNCLOSED_ANGLE_ENVELOPE_TAG_RE):
                        return True
    return False


def _split_lines_lf(text: str) -> List[str]:
    """Split ``text`` ONLY on ``\\n`` (preserving ``\\r\\n`` and ``\\n`` verbatim; ignores ``\\u2028``/``\\r``)."""
    if not text:
        return []
    parts = text.split("\n")
    out = [p + "\n" for p in parts[:-1]]
    if parts[-1]:
        out.append(parts[-1])
    return out


def _strip_cq_fixed_point(text: str, pat: re.Pattern[str], max_rounds: int = 8) -> str:
    cur = text
    for _ in range(max_rounds):
        if "[CQ:" not in cur:
            break
        nxt = pat.sub("", cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


# ---- Probe Folding & Span Removal ----
@functools.lru_cache(maxsize=8192)
def _fold_single_char(ch: str, fold_cjk_brackets: bool, fold_fullwidth_angles: bool) -> str:
    o = ord(ch)
    if o < 0x80:
        return "" if ((o < 0x20 and ch not in ("\t", "\n", "\r")) or o == 0x7F) else ch
    if 0x4E00 <= o <= 0x9FFF or ((not fold_fullwidth_angles) and ch in _FULLWIDTH_ANGLE_CHARS):
        return ch
    if is_invisible_probe_char(ch):
        return ""
    cat = unicodedata.category(ch)
    if (cat in ("Cc", "Cf", "Zl", "Zp") and ch not in ("\t", "\n", "\r")) or cat == "Mn":
        return ""
    if cat == "Zs":
        return " "
    trans = _CJK_BRACKET_FOLD_TRANS if fold_cjk_brackets else _INLINE_FOLD_TRANS
    if o < 0x0530 or (0x1E00 <= o <= 0x1FFF):
        base = "".join(c for c in unicodedata.normalize("NFD", unicodedata.normalize("NFKC", ch)) if unicodedata.category(c) != "Mn")
        return (base or ch).translate(trans)
    norm_ch = unicodedata.normalize("NFKC", ch)
    if norm_ch.isascii():
        return norm_ch.translate(trans)
    pieces: List[str] = []
    for sub in norm_ch:
        so = ord(sub)
        if so < 0x80 or (0x4E00 <= so <= 0x9FFF):
            pieces.append(sub)
            continue
        sc = unicodedata.category(sub)
        if (sc in ("Cc", "Cf", "Zl", "Zp") and sub not in ("\t", "\n", "\r")) or sc == "Mn":
            continue
        if sc == "Zs":
            pieces.append(" ")
        elif so < 0x0530 or (0x1E00 <= so <= 0x1FFF):
            base_s = "".join(c for c in unicodedata.normalize("NFD", sub) if unicodedata.category(c) != "Mn")
            pieces.append(base_s or sub)
        else:
            pieces.append(sub)
    return "".join(pieces).translate(trans)


def _resolve_combining_underlines(cleaned: str) -> str:
    n = len(cleaned)
    if not n:
        return cleaned
    out: List[str] = []
    pos = 0
    last_base = ""
    for m in _core_re().comb_ul_run.finditer(cleaned):
        ms, me = m.start(), m.end()
        if ms < pos:
            continue
        if ms > pos:
            out.append(cleaned[pos:ms])
            p = ms - 1
            while p >= pos:
                c = cleaned[p]
                if not (is_invisible_probe_char(c) or (ord(c) >= 0x80 and unicodedata.category(c) == "Mn")):
                    last_base = c
                    break
                p -= 1
        j = me
        non_ul: List[str] = []
        while j < n:
            c = cleaned[j]
            if c in _COMBINING_UNDERLINES:
                j += 1
            elif is_invisible_probe_char(c) or (ord(c) >= 0x80 and unicodedata.category(c) == "Mn"):
                non_ul.append(c)
                j += 1
            else:
                break
        if last_base and j < n:
            if unicodedata.normalize("NFKC", last_base).translate(_INLINE_FOLD_TRANS).lower() in ("o", "w"):
                if unicodedata.normalize("NFKC", cleaned[j]).translate(_INLINE_FOLD_TRANS).lower() == "r":
                    out.append("_")
        if non_ul:
            out.extend(non_ul)
        pos = j
    if pos < n:
        out.append(cleaned[pos:])
    return "".join(out)


def _should_map_underline_to_underscore(prev_emitted: str, text: str, next_idx: int) -> bool:
    if not prev_emitted or prev_emitted.translate(_INLINE_FOLD_TRANS).lower() not in ("o", "w"):
        return False
    n = len(text)
    j = next_idx
    while j < n:
        c = text[j]
        if c in _COMBINING_UNDERLINES:
            return False
        if is_invisible_probe_char(c) or unicodedata.category(c) == "Mn":
            j += 1
            continue
        return unicodedata.normalize("NFKC", c).translate(_INLINE_FOLD_TRANS).lower() == "r"
    return False


def _match_probe_entity_skipping_invisible(text: str, start: int) -> Optional[Tuple[str, int]]:
    ent_re = _core_re().probe_ent
    m_ent = ent_re.match(text, start)
    if m_ent is not None:
        return _PROBE_ENTITY_CHAR[m_ent.lastgroup or "am"], m_ent.end()
    limit = min(len(text), start + 48)
    buf: List[str] = ["&"]
    j = start + 1
    while j < limit and len(buf) < 20:
        c = text[j]
        j += 1
        if is_invisible_probe_char(c):
            continue
        buf.append(c)
        if c == ";":
            m2 = ent_re.fullmatch("".join(buf))
            return (_PROBE_ENTITY_CHAR[m2.lastgroup or "am"], j) if m2 is not None else None
        if c in " \t\r\n<>&":
            return None
    return None


@functools.lru_cache(maxsize=64)
def _fold_with_index_map_cached(
    text: str,
    fold_cjk_brackets: bool,
    fold_fullwidth_angles: bool,
    line_seps_as_nl: bool,
) -> Tuple[str, Tuple[int, ...]]:
    if not text:
        return "", ()
    # Fast C-speed 1:1 path when no '&', no invisible probe chars, and no combining underlines
    if "&" not in text and not has_invisible_probe_chars(text):
        if text.isascii():
            return text, tuple(range(len(text)))
        uniq = set(text)
        if not any(u in uniq for u in _COMBINING_UNDERLINES):
            tbl: Dict[int, str] = {}
            all_one = True
            for ch in uniq:
                o = ord(ch)
                if o < 0x80 or (0x4E00 <= o <= 0x9FFF):
                    continue
                if line_seps_as_nl and ch in ("\u2028", "\u2029"):
                    tbl[o] = "\n"
                    continue
                fc = _fold_single_char(ch, fold_cjk_brackets, fold_fullwidth_angles)
                if len(fc) != 1:
                    all_one = False
                    break
                if fc != ch:
                    tbl[o] = fc
            if all_one:
                return (text.translate(tbl) if tbl else text), tuple(range(len(text)))

    out_chars: List[str] = []
    idx_map: List[int] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        o = ord(ch)
        if ch == "&":
            ent_hit = _match_probe_entity_skipping_invisible(text, i)
            if ent_hit is not None:
                out_chars.append(ent_hit[0])
                idx_map.append(i)
                i = ent_hit[1]
                continue
        if o < 0x80:
            if not ((o < 0x20 and ch not in ("\t", "\n", "\r")) or o == 0x7F):
                out_chars.append(ch)
                idx_map.append(i)
            i += 1
            continue
        if line_seps_as_nl and ch in ("\u2028", "\u2029"):
            out_chars.append("\n")
            idx_map.append(i)
            i += 1
            continue
        if 0x4E00 <= o <= 0x9FFF:
            out_chars.append(ch)
            idx_map.append(i)
            i += 1
            continue
        if ch in _COMBINING_UNDERLINES:
            j = i + 1
            while j < n and text[j] in _COMBINING_UNDERLINES:
                j += 1
            if _should_map_underline_to_underscore(out_chars[-1] if out_chars else "", text, j):
                out_chars.append("_")
                idx_map.append(i)
            i = j
            continue
        for sub in _fold_single_char(ch, fold_cjk_brackets, fold_fullwidth_angles):
            out_chars.append(sub)
            idx_map.append(i)
        i += 1
    return "".join(out_chars), tuple(idx_map)


def _fold_with_index_map(
    text: str,
    *,
    fold_cjk_brackets: bool = False,
    fold_fullwidth_angles: bool = False,
    line_seps_as_nl: bool = False,
) -> Tuple[str, Tuple[int, ...]]:
    """Fold ``text`` with an exact character-to-original-index map (cached C-speed fast path)."""
    if not text:
        return "", ()
    fn = _fold_with_index_map_cached if len(text) <= 8192 else _fold_with_index_map_cached.__wrapped__
    return fn(text, bool(fold_cjk_brackets), bool(fold_fullwidth_angles), bool(line_seps_as_nl))


def _compute_line_prose_bounds(ln: str) -> Tuple[int, int]:
    n = len(ln)
    lead_ws = 0
    while lead_ws < n and ln[lead_ws] in " \t":
        lead_ws += 1
    cur = ln[lead_ws: min(n, lead_ws + 160)]
    consumed = 0
    lead_re = _core_re().lead_prefix
    for _ in range(6):
        m_pref = lead_re.match(cur)
        if not m_pref:
            break
        step = m_pref.end()
        consumed += step
        cur = cur[step:]
        while cur and cur[0] in " \t":
            consumed += 1
            cur = cur[1:]
    after_prefix_idx = lead_ws + consumed
    while after_prefix_idx < n and ln[after_prefix_idx] in " \t":
        after_prefix_idx += 1
    last_prose_idx = n - 1
    while last_prose_idx >= 0 and ln[last_prose_idx] in _AFTER_CLEAN_STRIP_CHARS:
        last_prose_idx -= 1
    return after_prefix_idx, last_prose_idx


def _is_harmless_mid_sentence_match(
    folded_line: str,
    m_start: int,
    m_end: int,
    *,
    line_bounds: Optional[Tuple[int, int]] = None,
) -> bool:
    """O(1)-per-match check returning True if a folded inline control-token match is a benign prose reference."""
    R = _core_re()
    n = len(folded_line)
    matched = folded_line[m_start:m_end]
    after_prefix_idx, last_prose_idx = line_bounds if line_bounds is not None else _compute_line_prose_bounds(folded_line)

    if R.single_brack_ss.match(matched) and not matched.isupper():
        if (
            m_start > after_prefix_idx
            and last_prose_idx >= m_end
            and (m_start == 0 or not folded_line[m_start - 1].isalnum())
            and (m_end >= n or not folded_line[m_end].isalnum())
            and not (last_prose_idx - m_end <= 64 and R.silent_paren_tail.match(folded_line[m_end: min(n, last_prose_idx + 24)]))
        ):
            return True

    if matched.startswith("<") or (len(matched) >= 3 and matched[1] == "<"):
        core_tag = matched[1:-1] if (len(matched) >= 3 and matched[0] in ("'", '"', "`", "\u300c", "\u300e")) else matched
        if not R.strict_self_silent.match(core_tag):
            return False

    q_start, q_end, found_quotes = m_start, m_end, False
    if len(matched) >= 3 and _MID_SENTENCE_QUOTE_CLOSE_BY_OPEN.get(matched[0]) == matched[-1]:
        found_quotes = True
    if not found_quotes:
        b_s, b_e = m_start, m_end
        for _ in range(2):
            if b_s > 0 and b_e < n and folded_line[b_s - 1] == "[" and folded_line[b_e] == "]":
                b_s -= 1
                b_e += 1
            else:
                break
        if b_s > 0 and b_e < n and _MID_SENTENCE_QUOTE_CLOSE_BY_OPEN.get(folded_line[b_s - 1]) == folded_line[b_e]:
            q_start, q_end, found_quotes = b_s - 1, b_e + 1, True

    if found_quotes and q_start > after_prefix_idx:
        if last_prose_idx >= q_end:
            return not (last_prose_idx - q_end <= 64 and R.silent_paren_tail.match(folded_line[q_end: min(n, last_prose_idx + 24)]))
        j_prev = q_start - 1
        while j_prev >= after_prefix_idx and folded_line[j_prev] in " \t":
            j_prev -= 1
        if j_prev >= after_prefix_idx and folded_line[j_prev] not in "。.!！?？;；,，\n":
            before_ok = (q_start - after_prefix_idx >= 16) or len(folded_line[after_prefix_idx:q_start].rstrip(" \t:：")) >= 3
            if before_ok:
                after_tail = folded_line[q_end:]
                return (not after_tail.strip()) or bool(R.sent_final_punct.match(after_tail))
    return False


def _remove_folded_spans(
    text: str,
    patterns: Iterable[re.Pattern[str]],
    *,
    fold_cjk_brackets: bool = False,
    preserve_mid_sentence: bool = False,
) -> str:
    if not text:
        return ""
    R = _core_re()
    if not R.non_plain_safe.search(text) and R.ctrl_kw.search(text) is None:
        return text
    folded, idx_map = _fold_with_index_map(
        text, fold_cjk_brackets=fold_cjk_brackets, line_seps_as_nl=preserve_mid_sentence
    )
    if not folded:
        return ""
    ranges: List[Tuple[int, int]] = []
    n_orig = len(text)
    line_starts: Optional[List[int]] = None
    line_cache: Dict[int, Tuple[int, str, Tuple[int, int], Optional[List[Tuple[int, int, int]]]]] = {}
    if preserve_mid_sentence:
        line_starts = [0]
        pos_nl = folded.find("\n")
        while pos_nl != -1:
            line_starts.append(pos_nl + 1)
            pos_nl = folded.find("\n", pos_nl + 1)
    for pat in patterns:
        for m in pat.finditer(folded):
            if m.start() >= m.end():
                continue
            if preserve_mid_sentence and line_starts is not None:
                li = bisect_right(line_starts, m.start()) - 1
                cached = line_cache.get(li)
                if cached is None:
                    ls = line_starts[li]
                    le = (line_starts[li + 1] - 1) if (li + 1 < len(line_starts)) else len(folded)
                    ln_str = folded[ls:le].rstrip("\r")
                    ln_spans = _find_inline_code_spans_envelope_safe(ln_str, keep_bare_silent_tags=True) if "`" in ln_str else None
                    cached = (ls, ln_str, _compute_line_prose_bounds(ln_str), ln_spans)
                    line_cache[li] = cached
                ls, ln_str, lb, ln_spans = cached
                rel_s, rel_e = m.start() - ls, min(len(ln_str), m.end() - ls)
                if rel_s >= 0 and rel_e > rel_s:
                    if "<" in ln_str[rel_s:rel_e]:
                        lt_r = ln_str.find("<", rel_s, rel_e)
                        gt_r = ln_str.rfind(">", lt_r, rel_e) if lt_r != -1 else -1
                        if lt_r != -1 and gt_r != -1 and (
                            _is_infix_lt_comparison(ln_str, lt_r, gt_r + 1)
                            or _is_pascal_generic_type_token(ln_str, lt_r, gt_r + 1)
                            or (ln_spans is not None and _pos_in_spans(lt_r, ln_spans))
                        ):
                            continue
                    if _is_harmless_mid_sentence_match(ln_str, rel_s, rel_e, line_bounds=lb):
                        continue
            o_s = idx_map[m.start()]
            o_e = idx_map[m.end()] if m.end() < len(idx_map) else n_orig
            if o_e <= o_s:
                o_e = min(n_orig, idx_map[m.end() - 1] + 1)
            ranges.append((o_s, o_e))
    if not ranges:
        return text
    ranges.sort()
    pieces: List[str] = []
    pos = 0
    for a, b in ranges:
        if a > pos:
            pieces.append(text[pos:a])
        if b > pos:
            pos = b
    if pos < n_orig:
        pieces.append(text[pos:])
    return "".join(pieces)


@functools.lru_cache(maxsize=128)
def _fold_for_probe_cached(
    s: str, fold_cjk_brackets: bool, fold_fullwidth_angles: bool, line_seps_as_nl: bool = False
) -> str:
    if not s:
        return ""
    uniq = set(s)
    invis_tbl: Dict[int, str] = {}
    has_non_ascii = False
    for ch in uniq:
        o = ord(ch)
        if o >= 0x80:
            has_non_ascii = True
        if line_seps_as_nl and ch in ("\u2028", "\u2029"):
            invis_tbl[o] = "\n"
        elif is_invisible_probe_char(ch):
            invis_tbl[o] = ""
    cleaned = s.translate(invis_tbl) if invis_tbl else s
    if "&" in cleaned:
        cleaned = _unescape_probe_entities(cleaned)
    if not cleaned:
        return ""
    if not has_non_ascii or cleaned.isascii():
        return cleaned.strip()
    if any(u in uniq for u in _COMBINING_UNDERLINES):
        cleaned = _resolve_combining_underlines(cleaned)
        if not cleaned or cleaned.isascii():
            return cleaned.strip()
    tbl: Dict[int, str] = {}
    for ch in uniq:
        o = ord(ch)
        if o < 0x80 or (0x4E00 <= o <= 0x9FFF) or (o in invis_tbl) or (ch in _COMBINING_UNDERLINES):
            continue
        mapped = _fold_single_char(ch, fold_cjk_brackets, fold_fullwidth_angles)
        if mapped != ch:
            tbl[o] = mapped
    return (cleaned.translate(tbl) if tbl else cleaned).strip()


def _fold_for_probe(
    text: Any,
    *,
    fold_cjk_brackets: bool = False,
    fold_fullwidth_angles: bool = False,
    line_seps_as_nl: bool = False,
) -> str:
    """Fold CQ entities, invisible probe chars, NFKC fullwidth ASCII, Latin combining marks, confusables, smart quotes & dashes."""
    s = str(text or "")
    if not s:
        return ""
    fn = _fold_for_probe_cached if len(s) <= 65536 else _fold_for_probe_cached.__wrapped__
    return fn(s, bool(fold_cjk_brackets), bool(fold_fullwidth_angles), bool(line_seps_as_nl))


# ---- Glued Bleed & CommonMark Fenced Block Primitives ----
def has_glued_control_bleed(text: Any, *, include_follow_repeat: bool = True) -> bool:
    """Return True if folded ``text`` contains a glued control-token CoT bleed."""
    folded = _fold_for_probe(text, fold_cjk_brackets=False)
    if not folded:
        return False
    low = folded.lower()
    if not ("reply" in low or "silent" in low or "skip" in low or (include_follow_repeat and "follow" in low)):
        return False
    spans_cache: Optional[List[Tuple[int, int, int]]] = None
    for m in _GLUED_BLEED_SILENT_RE.finditer(folded):
        if "<" in m.group(0):
            lt_pos = folded.find("<", m.start(), m.end())
            gt_pos = folded.find(">", lt_pos, m.end()) if lt_pos != -1 else -1
            if lt_pos != -1 and gt_pos != -1:
                if _is_pascal_generic_type_token(folded, lt_pos, gt_pos + 1) or _is_infix_lt_comparison(folded, lt_pos, gt_pos + 1):
                    continue
                if "`" in folded:
                    if spans_cache is None:
                        spans_cache = _find_inline_code_spans_envelope_safe(folded, keep_bare_silent_tags=True)
                    if _pos_in_spans(lt_pos, spans_cache):
                        continue
        return True
    return bool(include_follow_repeat and "follow" in low and _GLUED_BLEED_FOLLOW_RE.search(folded))


def _build_close_fence_finder(lines: List[str]) -> Dict[str, Tuple[List[int], List[int], int, int]]:
    by_char: Dict[str, Tuple[List[int], List[int]]] = {"`": ([], []), "~": ([], [])}
    for i, ln in enumerate(lines):
        st = ln.rstrip("\r\n").strip(" \t")
        if len(st) >= 3 and st[0] in ("`", "~") and all(c == st[0] for c in st):
            pl, ll = by_char[st[0]]
            pl.append(i)
            ll.append(len(st))
    trees: Dict[str, Tuple[List[int], List[int], int, int]] = {}
    for ch, (pl, ll) in by_char.items():
        m = len(pl)
        if not m:
            continue
        sz = 1 << (m - 1).bit_length()
        tree = [0] * (2 * sz)
        tree[sz: sz + m] = ll
        for p in range(sz - 1, 0, -1):
            a, b = tree[p << 1], tree[(p << 1) | 1]
            tree[p] = a if a >= b else b
        trees[ch] = (pl, tree, sz, m)
    return trees


def _find_first_closing_fence(trees: Dict[str, Tuple[List[int], List[int], int, int]], ch: str, open_idx: int, open_len: int) -> int:
    entry = trees.get(ch)
    if entry is None:
        return -1
    pl, tree, sz, m = entry
    start_k = bisect_right(pl, open_idx)
    if start_k >= m or tree[1] < open_len:
        return -1
    idx = sz + start_k
    while True:
        if tree[idx] >= open_len:
            while idx < sz:
                left = idx << 1
                idx = left if tree[left] >= open_len else (left | 1)
            res_k = idx - sz
            return pl[res_k] if res_k < m else -1
        if (idx & (idx + 1)) == 0:
            return -1
        while idx & 1:
            idx >>= 1
        idx += 1


@functools.lru_cache(maxsize=128)
def _split_fenced_blocks_cached(text: str, close_unclosed: bool) -> Tuple[Tuple[bool, str], ...]:
    lines = _split_lines_lf(text)
    close_trees = _build_close_fence_finder(lines)
    fence_re = _core_re().fence_open
    out: List[Tuple[bool, str]] = []
    prose_buf: List[str] = []
    i, n = 0, len(lines)
    while i < n:
        ln = lines[i]
        m = fence_re.match(ln.rstrip("\r\n")) if ln.endswith("\n") else None
        if m:
            tok = m.group(1) or m.group(2)
            j = _find_first_closing_fence(close_trees, tok[0], i, len(tok))
            if j != -1:
                if prose_buf:
                    out.append((False, "".join(prose_buf)))
                    prose_buf = []
                out.append((True, "".join(lines[i: j + 1])))
                i = j + 1
                continue
            if close_unclosed:
                if prose_buf:
                    out.append((False, "".join(prose_buf)))
                    prose_buf = []
                out.append((True, "".join(lines[i:])))
                break
        prose_buf.append(ln)
        i += 1
    if prose_buf:
        out.append((False, "".join(prose_buf)))
    return tuple(out)


def split_fenced_blocks(text: str, *, close_unclosed: bool = False) -> List[Tuple[bool, str]]:
    """Strictly O(N log N) CommonMark line-anchored fence splitter shared across ``hakimi.infra`` and ``qq_actions``."""
    if not text or ("```" not in text and "~~~" not in text):
        return [(False, text)] if text else []
    fn = _split_fenced_blocks_cached if len(text) <= 65536 else _split_fenced_blocks_cached.__wrapped__
    return list(fn(text, bool(close_unclosed)))


_split_fenced_blocks = split_fenced_blocks


def _is_closing_fence_line(line: str, ch: str, open_len: int) -> bool:
    st = line.rstrip("\r\n").strip(" \t")
    return len(st) >= open_len and all(c == ch for c in st)


def _unwrap_whole_fence(text: str) -> Optional[Tuple[str, str]]:
    """O(N) check whether ``text`` is exactly one closed CommonMark fenced block -> ``(fence_tok, inner)``."""
    if not text or ("```" not in text and "~~~" not in text) or "\n" not in text:
        return None
    s = text.strip()
    if not (s.startswith("```") or s.startswith("~~~")):
        return None
    lines = _split_lines_lf(s)
    if len(lines) < 2:
        return None
    m_open = _core_re().fence_open.match(lines[0].rstrip("\r\n"))
    if not m_open:
        return None
    tok = m_open.group(1) or m_open.group(2)
    ch, open_len = tok[0], len(tok)
    if not _is_closing_fence_line(lines[-1], ch, open_len):
        return None
    if any(_is_closing_fence_line(mid_ln, ch, open_len) for mid_ln in lines[1:-1]):
        return None
    return tok, "".join(lines[1:-1])


def _mask_fences(text: str, *, close_unclosed: bool = True) -> Tuple[str, List[str]]:
    blocks: List[str] = []
    parts: List[str] = []
    for is_f, chunk in split_fenced_blocks(text, close_unclosed=close_unclosed):
        if is_f:
            parts.append(f"\x00SANFENCE_{len(blocks)}\x00")
            blocks.append(chunk)
        else:
            parts.append(chunk)
    return "".join(parts), blocks


# ---- Thought Leak Detection & Stripping ----
def _iter_thought_xml_matches(folded: str) -> Iterator[re.Match[str]]:
    if "<" not in folded:
        return
    f_low = folded.lower()
    if "think" not in f_low and "thought" not in f_low:
        return
    for m in _core_re().thought_xml.finditer(folded):
        if m.group(1) != "/":
            before_gt = m.group(0)[:-1].rstrip(" \t\r\n")
            if before_gt.endswith("/"):
                prefix = before_gt[:-1]
                if (
                    (prefix and prefix[-1] in " \t\r\n")
                    or prefix.lstrip("< \t\r\n").lower() in ("thought", "think", "thinking")
                    or (prefix and prefix[-1] in ('"', "'") and (prefix.count(prefix[-1]) % 2 == 0))
                ):
                    continue
        yield m


def _slice_from_kept_folded_spans(orig: str, idx_map: Tuple[int, ...], kept: List[Tuple[int, int]]) -> str:
    if not kept:
        return ""
    n_orig, n_map = len(orig), len(idx_map)
    pieces: List[str] = []
    for f_s, f_e in kept:
        if f_s < f_e:
            o_s = 0 if f_s == 0 else (idx_map[f_s] if f_s < n_map else n_orig)
            o_e = idx_map[f_e] if f_e < n_map else n_orig
            if o_e > o_s:
                pieces.append(orig[o_s:o_e])
    return "".join(pieces)


def _strip_hard_thought_sentinels_ex(text: str, *, in_thought: bool = False) -> Tuple[str, bool, bool]:
    if not text or (not in_thought and not _has_lt(text, include_fullwidth=True)):
        return ("" if in_thought else text), in_thought, False
    folded, idx_map = _fold_with_index_map(text, fold_cjk_brackets=False, fold_fullwidth_angles=True)
    hard_re = _core_re().thought_hard
    if not hard_re.search(folded):
        return ("" if in_thought else text), in_thought, False
    kept: List[Tuple[int, int]] = []
    cursor, had_orphan = 0, False
    for m in hard_re.finditer(folded):
        if m.group("open") is not None:
            if not in_thought:
                if m.start() > cursor:
                    kept.append((cursor, m.start()))
                in_thought = True
            cursor = m.end()
        elif m.group("close") is not None:
            if in_thought:
                in_thought = False
            else:
                kept.clear()
                had_orphan = True
            cursor = m.end()
        else:
            if not in_thought and m.start() > cursor:
                kept.append((cursor, m.start()))
            in_thought, cursor = True, len(folded)
            break
    if (not in_thought) and cursor < len(folded):
        kept.append((cursor, len(folded)))
    return _slice_from_kept_folded_spans(text, idx_map, kept), in_thought, had_orphan


def _strip_xml_thought_linear_ex(text: str, *, depth: int = 0) -> Tuple[str, int, bool]:
    if not text or (depth == 0 and not _has_lt(text, include_fullwidth=True)):
        return ("" if depth > 0 else text), depth, False
    folded, idx_map = _fold_with_index_map(text, fold_cjk_brackets=False, fold_fullwidth_angles=True)
    matches = list(_iter_thought_xml_matches(folded))
    if not matches:
        return ("" if depth > 0 else text), depth, False
    kept: List[Tuple[int, int]] = []
    cursor, had_orphan = 0, False
    for m in matches:
        if m.group(1) != "/":
            if depth == 0 and m.start() > cursor:
                kept.append((cursor, m.start()))
            depth += 1
        else:
            if depth > 0:
                depth -= 1
            else:
                kept.clear()
                had_orphan = True
        cursor = m.end()
    if depth == 0 and cursor < len(folded):
        kept.append((cursor, len(folded)))
    return _slice_from_kept_folded_spans(text, idx_map, kept), depth, had_orphan


def _xml_thought_is_balanced_code_example(chunk: str) -> bool:
    lines = _split_lines_lf(chunk)
    if len(lines) < 2:
        return False
    open_line = lines[0].rstrip("\r\n").strip(" \t")
    if not open_line or open_line[0] not in ("`", "~"):
        return False
    if open_line.lstrip(open_line[0]).strip().lower() not in _SAFE_XML_EXAMPLE_LANGS:
        return False
    folded = _fold_for_probe("".join(lines[1:-1]), fold_cjk_brackets=False, fold_fullwidth_angles=True)
    depth = 0
    for m in _iter_thought_xml_matches(folded):
        if m.group(1) == "/":
            if depth <= 0:
                return False
            depth -= 1
        else:
            depth += 1
    return depth == 0


def _drop_empty_or_dangling_fence(cleaned_c: str) -> str:
    if not cleaned_c or not cleaned_c.strip():
        return ""
    uf = _unwrap_whole_fence(cleaned_c)
    if uf is not None and not uf[1].strip():
        return ""
    fence_re = _core_re().fence_open
    lines_f = _split_lines_lf(cleaned_c.rstrip())
    non_empty = [ln for ln in lines_f if ln.strip()]
    if not non_empty or all(fence_re.match(ln.rstrip("\r\n")) for ln in non_empty):
        return ""
    while lines_f and fence_re.match(lines_f[-1].rstrip("\r\n")):
        lines_f.pop()
    res = "".join(lines_f)
    if not res.strip():
        return ""
    uf2 = _unwrap_whole_fence(res)
    return "" if (uf2 is not None and not uf2[1].strip()) else res


def has_thought_leak(text: Any, *, privileged: bool = False) -> bool:
    """Return True if ``text`` contains leaked internal thought / template markers."""
    raw = str(text or "")
    if not raw or not _has_lt(raw, include_fullwidth=True):
        return False
    hard_re = _core_re().thought_hard
    for is_f, chunk in split_fenced_blocks(raw, close_unclosed=False):
        if not _has_lt(chunk, include_fullwidth=True):
            continue
        folded_c = _fold_for_probe(chunk, fold_cjk_brackets=False, fold_fullwidth_angles=True)
        if not folded_c or "<" not in folded_c:
            continue
        if privileged:
            if (not is_f) and hard_re.search(folded_c):
                return True
            continue
        if hard_re.search(folded_c):
            return True
        if any(True for _ in _iter_thought_xml_matches(folded_c)):
            if is_f and _xml_thought_is_balanced_code_example(chunk):
                continue
            return True
    return False


def strip_thought_leaks(text: Any, *, privileged: bool = False) -> str:
    """Remove/truncate leaked internal thought / template boundaries from ``text`` in O(N)."""
    orig = _strip_stray_nuls(str(text or ""))
    if not orig or not _has_lt(orig, include_fullwidth=True):
        return orig.strip()
    R = _core_re()
    chunks = split_fenced_blocks(orig, close_unclosed=False)
    any_mod = False

    # Pass 1: Hard boundary sentinels across chunks
    hard_out: List[Tuple[bool, str]] = []
    in_hard = False
    for is_f, chunk in chunks:
        if privileged and is_f and not in_hard:
            hard_out.append((is_f, chunk))
            continue
        c_clean, in_hard, had_orph = _strip_hard_thought_sentinels_ex(chunk, in_thought=in_hard)
        if had_orph:
            hard_out.clear()
            any_mod = True
        if c_clean != chunk:
            any_mod = True
            c_clean = _drop_empty_or_dangling_fence(c_clean)
        if c_clean:
            hard_out.append((is_f, c_clean))
    if privileged:
        res_p = "".join(c for _, c in hard_out).strip()
        return "" if (any_mod and R.md_chrome_only.match(res_p)) else res_p

    # Pass 2 (non-privileged): XML <thought>/<think>/<thinking>
    xml_out: List[str] = []
    depth = 0
    for is_f, chunk in hard_out:
        if depth == 0 and is_f and _xml_thought_is_balanced_code_example(chunk):
            xml_out.append(chunk)
            continue
        c_clean, depth, had_orph = _strip_xml_thought_linear_ex(chunk, depth=depth)
        if had_orph:
            xml_out.clear()
            any_mod = True
        if c_clean != chunk:
            any_mod = True
            c_clean = _drop_empty_or_dangling_fence(c_clean)
        if c_clean:
            xml_out.append(c_clean)

    res = "".join(xml_out).strip()
    if not res:
        return ""
    if any_mod:
        res = _drop_empty_or_dangling_fence(res).strip()
        if not res or R.md_chrome_only.match(res):
            return ""
    if "```" in res or "~~~" in res:
        kept = []
        for is_f, chunk in split_fenced_blocks(res, close_unclosed=False):
            if is_f:
                uf = _unwrap_whole_fence(chunk)
                if uf is not None and not uf[1].strip():
                    continue
            kept.append(chunk)
        res = "".join(kept).strip()
    return res.strip()


# ---- Silent / FOLLOW_REPEAT Line & Bleed Classifiers ----
def _strip_silent_lead_prefixes(s: str) -> str:
    R = _core_re()
    cur = s.strip()
    for _ in range(6):
        prev = cur
        if cur and cur[0] in ("`", "~"):
            m_uf = R.unclosed_lead_fence.match(cur)
            if m_uf:
                cur = cur[m_uf.end():].strip()
        m_pr = R.lead_prefix.match(cur)
        if m_pr:
            cur = cur[m_pr.end():].strip()
        if cur == prev:
            break
    return cur


def _unwrap_fence_if_no_directive(s: str) -> str:
    if "```" not in s and "~~~" not in s:
        return s
    uf = _unwrap_whole_fence(s)
    if uf is not None:
        inner = uf[1].strip()
        if not QQ_DIRECTIVE_RE.search(inner):
            return inner
    return s


def _norm_reply_probe(text: Any, *, unwrap_fence: bool = True, fold_cjk_brackets: bool = False) -> str:
    s = _fold_for_probe(text, fold_cjk_brackets=fold_cjk_brackets)
    if not s:
        return ""
    return _unwrap_fence_if_no_directive(s) if unwrap_fence else s


def _is_single_silent_line_folded(folded_line: str, *, raw_line: Optional[str] = None) -> bool:
    if not folded_line:
        return True
    low = folded_line.lower()
    if "reply" not in low and "silent" not in low and "skip" not in low:
        if not folded_line.strip():
            return True
        if "```" in folded_line or "~~~" in folded_line:
            return not _unwrap_fence_if_no_directive(folded_line)
        return False
    probed = _unwrap_fence_if_no_directive(folded_line)
    if not probed:
        return True
    s_inl = _strip_silent_lead_prefixes(probed)
    if not s_inl:
        return False
    R = _core_re()
    if R.silent_only_cs.match(s_inl) or R.silent_only_ci.match(s_inl):
        return True
    if not s_inl.isascii() and R.cjk_brack.search(s_inl):
        if R.nr_only_ci.match(s_inl.translate(_CJK_BRACKET_FOLD_TRANS)):
            return True
    elif raw_line is not None and not raw_line.isascii() and R.cjk_brack.search(raw_line):
        s_cjk = _strip_silent_lead_prefixes(_norm_reply_probe(raw_line, fold_cjk_brackets=True))
        return bool(s_cjk and R.nr_only_ci.match(s_cjk))
    return False


def _is_single_silent_line(line: str) -> bool:
    return _is_single_silent_line_folded(_fold_for_probe(line, fold_cjk_brackets=False), raw_line=line)


def _is_silent_marker_only_folded(raw_folded: str, *, raw_orig: Optional[str] = None) -> bool:
    if not raw_folded:
        return True
    uf = _unwrap_whole_fence(raw_folded)
    if uf is not None:
        inner = uf[1].strip()
        if QQ_DIRECTIVE_RE.search(inner):
            return False
        s = inner
    else:
        s = raw_folded
    if not s or _is_single_silent_line_folded(s, raw_line=raw_orig):
        return True
    if "\n" not in s:
        return False
    lines = [ln.strip() for ln in s.split("\n") if ln.strip()]
    return bool(lines) and all(_is_single_silent_line_folded(ln) for ln in lines)


def is_silent_marker_only(text: Any) -> bool:
    """Return True if ``text`` is empty or consists solely of silent marker(s) like ``NO_REPLY`` or ``<silent/>``."""
    return _is_silent_marker_only_folded(_fold_for_probe(text, fold_cjk_brackets=False), raw_orig=str(text or ""))


def _is_follow_repeat_only_folded(folded_inline: str) -> bool:
    if not folded_inline or "follow" not in folded_inline.lower():
        return False
    s = _unwrap_fence_if_no_directive(folded_inline)
    R = _core_re()
    if not s.isascii() and R.cjk_brack.search(s):
        s = s.translate(_CJK_BRACKET_FOLD_TRANS)
    s = _strip_silent_lead_prefixes(s)
    return bool(s and R.fr_only.match(s))


def is_follow_repeat_only(text: Any) -> bool:
    """Return True if ``text`` consists solely of the ``FOLLOW_REPEAT`` control token."""
    return _is_follow_repeat_only_folded(_fold_for_probe(text, fold_cjk_brackets=False))


def _has_leading_silent_bleed_folded(raw_folded: str, *, include_follow_repeat: bool = False) -> bool:
    if not raw_folded:
        return False
    low = raw_folded.lower()
    if not ("reply" in low or "silent" in low or "skip" in low or (include_follow_repeat and "follow" in low)):
        return False
    s = _strip_silent_lead_prefixes(_unwrap_fence_if_no_directive(raw_folded))
    if not s:
        return False
    R = _core_re()
    if R.lead_silent_ci.match(s) or R.lead_silent_cs.match(s):
        return True
    return bool(include_follow_repeat and "follow" in low and (R.lead_fr_ci.match(s) or R.lead_fr_cs.match(s)))


def has_leading_silent_bleed(text: Any, *, include_follow_repeat: bool = False) -> bool:
    """Return True if ``text`` starts with a silent control token (including glued CoT bleed or ``<silent/>``)."""
    return _has_leading_silent_bleed_folded(_fold_for_probe(text, fold_cjk_brackets=False), include_follow_repeat=include_follow_repeat)


# ---- Envelope / Silent Tag Outside Fences ----
def _rfind_line_sep(
    s: str,
    start: int,
    end: int,
    *,
    has_nl: Optional[bool] = None,
    has_unicode_lsep: Optional[bool] = None,
    has_cr: Optional[bool] = None,
) -> int:
    """Find the rightmost line separator (``\\n``, ``\\u2028``, ``\\u2029``, or lone ``\\r``) in ``s[start:end]``."""
    idx = -1 if has_nl is False else s.rfind("\n", start, end)
    if has_unicode_lsep is not False:
        idx = max(idx, s.rfind("\u2028", start, end), s.rfind("\u2029", start, end))
    if has_cr is not False:
        lo = idx + 1 if idx >= start else start
        cr_end = (end - 1) if (end > lo and end < len(s) and s[end - 1] == "\r" and s[end] == "\n") else end
        if cr_end > lo:
            idx = max(idx, s.rfind("\r", lo, cr_end))
    return idx


def _is_adjacent_quoted_on_same_line(
    orig: str,
    probe: str,
    idx_map: Optional[List[int]],
    ms: int,
    me: int,
    *,
    quote_close_by_open: Dict[str, str] = _MID_SENTENCE_QUOTE_CLOSE_BY_OPEN,
    first_non_ws: Optional[int] = None,
) -> bool:
    if ms <= 0 or me >= len(probe):
        return False
    orig_s = ms if idx_map is None else idx_map[ms]
    orig_e = me if idx_map is None else (idx_map[me - 1] + 1)
    if orig_s <= 0 or orig_e >= len(orig):
        return False
    rq = quote_close_by_open.get(orig[orig_s - 1])
    if rq is None or orig[orig_e] != rq:
        return False
    if idx_map is not None and (idx_map[ms - 1] != orig_s - 1 or idx_map[me] != orig_e):
        return False
    if first_non_ws is not None:
        return first_non_ws < ms - 1
    fnw = _rfind_line_sep(probe, 0, ms) + 1
    while fnw < ms and probe[fnw] in " \t":
        fnw += 1
    return fnw < ms - 1


def _has_unquoted_silent_tag_outside_fences(text: str) -> bool:
    """Return True if ``text`` has any strict ASCII or HTML-entity silent tag outside closed fences."""
    s = str(text or "")
    if not s or not _has_ascii_lt_or_entity(s):
        return False
    R = _core_re()
    for is_f, chunk in split_fenced_blocks(s, close_unclosed=False):
        if is_f or not _has_ascii_lt_or_entity(chunk):
            continue
        masked = _mask_inline_code_spans_envelope_safe(chunk, keep_bare_silent_tags=True) if "`" in chunk else chunk
        probe, sm, em = _prepare_silent_tag_probe(masked, line_seps_as_nl=True, keywords=("silent",))
        if "<" in probe and "silent" in probe.lower():
            prev_pos, cur_ls, cur_fnw, n_p = 0, 0, -1, len(probe)
            has_nl, has_cr = "\n" in probe, "\r" in probe
            for m in R.silent_tag_any.finditer(probe):
                ms, me = m.start(), m.end()
                if _is_infix_lt_comparison(probe, ms, me) or _is_pascal_generic_type_token(probe, ms, me):
                    continue
                orig_tok = chunk[(ms if sm is None else sm[ms]): (me if em is None else em[me - 1])]
                if not R.strict_self_silent.fullmatch(orig_tok):
                    return True
                if has_nl or has_cr:
                    nl = _rfind_line_sep(probe, prev_pos, ms, has_nl=has_nl, has_unicode_lsep=False, has_cr=True) if has_cr else probe.rfind("\n", prev_pos, ms)
                    if nl != -1:
                        cur_ls, cur_fnw = nl + 1, -1
                    prev_pos = ms
                if cur_fnw == -1:
                    fnw = cur_ls
                    while fnw < n_p and probe[fnw] in " \t":
                        fnw += 1
                    cur_fnw = fnw
                if not _is_adjacent_quoted_on_same_line(chunk, probe, sm, ms, me, first_non_ws=cur_fnw):
                    return True
        if "\u2028" in masked or "\u2029" in masked:
            pf, smf, emf = _prepare_silent_tag_probe(masked, line_seps_as_nl=False, keywords=("silent",))
            if "<" in pf and "silent" in pf.lower():
                for m in R.silent_tag_any.finditer(pf):
                    if _is_infix_lt_comparison(pf, m.start(), m.end()) or _is_pascal_generic_type_token(pf, m.start(), m.end()):
                        continue
                    orig_tok = chunk[(m.start() if smf is None else smf[m.start()]): (m.end() if emf is None else emf[m.end() - 1])]
                    if "\u2028" in orig_tok or "\u2029" in orig_tok:
                        return True
    return False


def _has_unclosed_envelope_tag_outside_fences(text: str) -> bool:
    """Return True if ``text`` has an unclosed ``<reply`` / ``<silent`` / ``<lookup`` tag missing ``>`` outside fences."""
    s = str(text or "")
    if not s or not _has_ascii_lt_or_entity(s):
        return False
    for is_f, chunk in split_fenced_blocks(s, close_unclosed=False):
        if is_f or not _has_ascii_lt_or_entity(chunk):
            continue
        masked = _mask_inline_code_spans_envelope_safe(chunk, keep_bare_silent_tags=False) if "`" in chunk else chunk
        for as_nl in ((True, False) if ("\u2028" in masked or "\u2029" in masked) else (True,)):
            probe, _, _ = _prepare_silent_tag_probe(masked, line_seps_as_nl=as_nl, need_map=False)
            if "<" in probe:
                p_low = probe.lower()
                if "reply" in p_low or "silent" in p_low or "lookup" in p_low:
                    if any(not _is_infix_lt_comparison(probe, m.start(), m.end()) for m in _UNCLOSED_ANGLE_ENVELOPE_TAG_RE.finditer(probe)):
                        return True
    return False


# ---- Keyword Line Scanner & Embedded Control Token Detection ----
def _iter_kw_line_spans(s: str) -> Iterator[Tuple[int, int]]:
    """Yield non-overlapping ``(line_start, line_end_excl_nl)`` spans for lines containing a control keyword."""
    checked_until, n_s = 0, len(s)
    for m_kw in _core_re().ctrl_kw.finditer(s):
        if m_kw.start() < checked_until:
            continue
        ls_raw = s.rfind("\n", checked_until, m_kw.start())
        ls = (ls_raw + 1) if ls_raw != -1 else checked_until
        nl_after = s.find("\n", m_kw.end())
        le = nl_after if nl_after != -1 else n_s
        checked_until = (le + 1) if nl_after != -1 else n_s
        yield ls, le


def _has_embedded_control_token_folded(s: str, *, include_follow_repeat: bool = True) -> bool:
    if not s:
        return False
    s_low = s.lower()
    has_sil = ("reply" in s_low) or ("silent" in s_low) or ("skip" in s_low)
    has_fr = include_follow_repeat and ("follow" in s_low)
    if not has_sil and not has_fr:
        return False
    R = _core_re()
    if has_sil and "\n" in s and "<" in s:
        s_ml = _mask_inline_code_spans_envelope_safe(s, keep_bare_silent_tags=True) if "`" in s else s
        for m_ml in R.silent_tag_any.finditer(s_ml):
            if "\n" in m_ml.group(0) and not _is_infix_lt_comparison(s_ml, m_ml.start(), m_ml.end()):
                return True
    for ls, le in _iter_kw_line_spans(s):
        ln = s[ls:le].rstrip("\r")
        if not ln.strip():
            continue
        lb: Optional[Tuple[int, int]] = None
        ln_spans: Optional[List[Tuple[int, int, int]]] = None
        if has_sil:
            for pat in (R.emb_silent_ci, R.emb_silent_cs):
                for m in pat.finditer(ln):
                    if m.group(0).startswith("<"):
                        if _is_infix_lt_comparison(ln, m.start(), m.end()) or _is_pascal_generic_type_token(ln, m.start(), m.end()):
                            continue
                        if "`" in ln:
                            if ln_spans is None:
                                ln_spans = _find_inline_code_spans_envelope_safe(ln, keep_bare_silent_tags=True)
                            if _pos_in_spans(m.start(), ln_spans):
                                continue
                    if lb is None:
                        lb = _compute_line_prose_bounds(ln)
                    if not _is_harmless_mid_sentence_match(ln, m.start(), m.end(), line_bounds=lb):
                        return True
        if has_fr:
            for pat in (R.fr_inl_ci, R.fr_inl_cs):
                for m in pat.finditer(ln):
                    if lb is None:
                        lb = _compute_line_prose_bounds(ln)
                    if not _is_harmless_mid_sentence_match(ln, m.start(), m.end(), line_bounds=lb):
                        return True
    return False


def has_embedded_control_token(text: Any, *, include_follow_repeat: bool = True) -> bool:
    """Return True if folded ``text`` contains an embedded/glued ``NO_REPLY`` / ``[SILENT]`` / ``<silent/>`` / ``FOLLOW_REPEAT`` token."""
    raw_s = str(text or "")
    s = _fold_for_probe(raw_s, fold_cjk_brackets=False)
    if _has_embedded_control_token_folded(s, include_follow_repeat=include_follow_repeat):
        return True
    if "\u2028" in raw_s or "\u2029" in raw_s:
        s_nl = _fold_for_probe(raw_s, fold_cjk_brackets=False, line_seps_as_nl=True)
        return s_nl != s and _has_embedded_control_token_folded(s_nl, include_follow_repeat=include_follow_repeat)
    return False


# ---- Fenced / Trailing / FOLLOW_REPEAT Strippers ----
def _strip_leading_or_trailing_fenced_silent_blocks(
    text: str, *, allow_follow_repeat: bool = False
) -> Tuple[bool, str]:
    if not text or ("```" not in text and "~~~" not in text):
        return False, text
    chunks = split_fenced_blocks(text)
    nonempty = [i for i, (_, c) in enumerate(chunks) if c.strip()]
    if not nonempty:
        return False, ""

    def _is_sil_fence(c_str: str) -> bool:
        uf = _unwrap_whole_fence(_fold_for_probe(c_str, fold_cjk_brackets=False))
        if uf is None:
            return False
        inner = uf[1].strip()
        if QQ_DIRECTIVE_RE.search(inner):
            return False
        return (
            is_silent_marker_only(inner)
            or ((not allow_follow_repeat) and is_follow_repeat_only(inner))
            or has_leading_silent_bleed(inner, include_follow_repeat=not allow_follow_repeat)
        )

    if chunks[nonempty[0]][0] and _is_sil_fence(chunks[nonempty[0]][1]):
        return True, ""
    end_idx = len(chunks)
    while end_idx > 0:
        is_f, c = chunks[end_idx - 1]
        if not c.strip() or (is_f and _is_sil_fence(c)):
            end_idx -= 1
            continue
        break
    return False, "".join(c for _, c in chunks[:end_idx]).strip()


def strip_trailing_silent_tokens(text: Any, *, privileged: bool = False) -> str:
    """Strip trailing ``NO_REPLY`` / ``[NO_REPLY]`` / ``[SILENT]`` / ``<silent/>`` tokens in O(1) bounded tail time."""
    s = _strip_stray_nuls(str(text or "")).strip()
    if not s:
        return ""
    R = _core_re()
    if not privileged:
        s = _normalize_bare_cr(s)
    else:
        if s.endswith(("```", "~~~")):
            return s
        lines = R.line_crlf.findall(s) if "\r" in s else _split_lines_lf(s)
        while len(lines) > 1 and (not lines[-1].strip() or _is_single_silent_line(lines[-1])):
            lines.pop()
        return "".join(lines).strip()

    prev, cur = None, s
    for _ in range(6):
        if not cur or cur == prev:
            break
        prev = cur
        if _is_single_silent_line(cur):
            return ""
        split_at = max(0, len(cur) - _TAIL_SCAN_CHARS)
        head, tail = cur[:split_at], cur[split_at:]

        m_tf = R.trailing_fenced_bt.search(tail) if tail.endswith("```") else (R.trailing_fenced_tl.search(tail) if tail.endswith("~~~") else None)
        if m_tf and is_silent_marker_only(m_tf.group(2)):
            cur = (head + tail[: m_tf.start()]).rstrip()
            continue
        if tail.endswith(("```", "~~~")):
            break

        nl_idx = tail.rfind("\n")
        if nl_idx != -1:
            last_ln = tail[nl_idx + 1:]
            if last_ln.strip() and _is_single_silent_line(last_ln):
                cur = (head + tail[:nl_idx]).rstrip()
                continue

        # Sound O(1) fast-path: plain-safe tail without any silent keyword cannot match trailing silent patterns
        if not R.non_plain_safe.search(tail) and R.ctrl_kw.search(tail) is None:
            break

        folded_tail, idx_map = _fold_with_index_map(tail, fold_cjk_brackets=False)
        m_hit = (
            R.trail_sp_ci.search(folded_tail)
            or R.trail_sp_cs.search(folded_tail)
            or R.trail_gl_ci.search(folded_tail)
            or R.trail_gl_cs.search(folded_tail)
        )
        if m_hit and m_hit.start() < len(idx_map):
            ln_off = folded_tail.rfind("\n") + 1
            ln_f = folded_tail[ln_off:]
            rel_s, rel_e = max(0, m_hit.start() - ln_off), max(0, m_hit.end() - ln_off)
            tok_m = R.emb_silent_ci.search(ln_f, rel_s, rel_e) or R.emb_silent_cs.search(ln_f, rel_s, rel_e)
            if tok_m is not None and _is_harmless_mid_sentence_match(ln_f, tok_m.start(), tok_m.end()):
                break
            next_cur = (head + tail[: idx_map[m_hit.start()]]).rstrip()
            if next_cur:
                nl2 = next_cur.rfind("\n")
                rem_ln = next_cur[nl2 + 1:] if nl2 != -1 else next_cur
                if rem_ln.strip() and not _strip_silent_lead_prefixes(_fold_for_probe(rem_ln, fold_cjk_brackets=False)):
                    next_cur = next_cur[:nl2].rstrip() if nl2 != -1 else ""
            cur = next_cur
            continue
    return cur.strip()


def strip_follow_repeat_outside_fences(text: Any) -> str:
    """Remove stray ``FOLLOW_REPEAT`` tokens (including Unicode/bracket variants) outside code fences."""
    s = _strip_stray_nuls(str(text or ""))
    if not s or "follow" not in _fold_for_probe(s, fold_cjk_brackets=False).lower():
        return s.strip()
    R = _core_re()
    out: List[str] = []
    for is_f, chunk in split_fenced_blocks(s):
        if is_f:
            out.append(chunk)
        else:
            cleaned = _remove_folded_spans(chunk, (R.fr_inl_ci, R.fr_inl_cs), preserve_mid_sentence=True)
            out.append(R.multi_space.sub(" ", cleaned))
    return "".join(out).strip()


# ---- Quota & Upstream Error Detection (lazy regex bundle + single-pass classifier) ----
def _has_cjk_char(s: str) -> bool:
    return bool(s and not s.isascii() and any("\u4e00" <= c <= "\u9fff" for c in s))


def _classify_error_text(s: str, *, check_upstream: bool) -> str:
    """Return ``'quota'``, ``'upstream'``, or ``''`` in a single pass with lazy cue/explain checks."""
    if not s:
        return ""
    E = _err_re()
    head512, head4k = s[:512], s[:4096]
    tail2k = s[-2048:] if len(s) > 4096 else ""
    has_fence = ("```" in head4k) or ("~~~" in head4k) or ("```" in tail2k) or ("~~~" in tail2k)
    has_cjk = _has_cjk_char(head4k) or _has_cjk_char(tail2k)
    cue_head: Optional[bool] = None
    cue_any: Optional[bool] = None
    en_exp: Optional[bool] = None
    cand_lines: Optional[List[str]] = None

    def _has_cue_head() -> bool:
        nonlocal cue_head
        if cue_head is None:
            cue_head = bool(E.prose_cue.search(head4k))
        return cue_head

    def _has_cue_any() -> bool:
        nonlocal cue_any
        if cue_any is None:
            cue_any = _has_cue_head() or bool(tail2k and E.prose_cue.search(tail2k))
        return cue_any

    def _has_en_explain() -> bool:
        nonlocal en_exp
        if en_exp is None:
            en_exp = bool(E.en_explain.search(head4k) or (tail2k and E.en_explain.search(tail2k)))
        return en_exp

    def _has_sa_line(line_re: re.Pattern[str], keywords: Tuple[str, ...]) -> bool:
        nonlocal cand_lines
        if has_fence:
            return False
        h_low = head4k.lower()
        t_low = tail2k.lower() if tail2k else ""
        if not any(kw in h_low or (t_low and kw in t_low) for kw in keywords):
            return False
        if cand_lines is None:
            hl = head4k.splitlines()
            raw_lns = hl[:12] + (tail2k.splitlines()[-8:] if tail2k else (hl[-8:] if len(hl) > 12 else []))
            cand_lines = [st for ln in raw_lns for st in (ln.strip(),) if st]
        return any(line_re.match(st) for st in cand_lines) and (not _has_cue_any())

    if E.struct_quota.match(head512):
        return "quota"
    if head512.lstrip(" \t").startswith("{") and E.json_head.match(head512) and (
        E.json_quota.search(s[:131072]) or (len(s) > 131072 and E.json_quota.search(tail2k))
    ):
        return "quota"
    if _has_sa_line(E.sa_quota, ("429", "resource_exhausted", "quota")):
        return "quota"
    if not has_fence and (E.cjk_quota.match(head512) or E.mixed_quota.match(head512)) and not _has_cue_head():
        return "quota"
    if not has_cjk:
        q_hit = (
            bool(E.quota_plain.search(s))
            if len(s) <= 400
            else (
                bool(E.quota_plain.search(s[:200]))
                or (
                    (not has_fence)
                    and bool(E.tail_quota.search(s[-240:]) or (E.err_lead.match(head512) and E.tail_quota_env.search(s[-240:])))
                )
            )
        )
        if q_hit and not _has_en_explain():
            return "quota"

    if not check_upstream:
        return ""
    head1k = s[:1024]
    if E.struct_up.match(head1k):
        return "upstream"
    if "<" in head1k[:128] and E.html_open.match(head1k[:128]) and (
        E.html_title.search(s[:131072]) or (len(s) > 131072 and E.html_title.search(tail2k))
    ):
        return "upstream"
    if _has_sa_line(E.sa_up, ("429", "500", "502", "503", "504", "resource_exhausted", "quota")):
        return "upstream"
    if not has_fence and (E.cjk_up.match(head1k[:600]) or E.mixed_up.match(head1k[:600])) and not _has_cue_head():
        return "upstream"
    if has_cjk:
        return ""
    if E.up_plain.match(head1k):
        return "upstream"
    if (not has_fence) and E.tail_up.search(s[-240:]) and not _has_en_explain():
        return "upstream"
    return ""


def is_quota_error_text(text: Any) -> bool:
    """Return True for upstream quota / 429 notices (structured JSON/CJK envelopes & huge dumps)."""
    return _classify_error_text(str(text or "").strip(), check_upstream=False) == "quota"


def is_upstream_error_text(text: Any) -> bool:
    """Return True for raw upstream API / gateway (502/503/504/Cloudflare/Google HTML) / quota error messages."""
    return bool(_classify_error_text(str(text or "").strip(), check_upstream=True))


# ---- Control-Token & History Classifiers ----
def is_control_token_text(
    text: Any,
    *,
    strict_bleed: bool = True,
    check_embedded: bool = True,
    privileged: bool = False,
) -> bool:
    """Return True if ``text`` is an internal bot control token (for repeat-chain, history & memory guards)."""
    raw = "" if text is None else str(text).replace("\x00", "")
    if not raw.strip():
        return False
    if _has_bare_cr_split_control(raw, privileged=privileged):
        return True
    if not privileged:
        raw = _normalize_bare_cr(raw)
    s = _norm_reply_probe(raw, fold_cjk_brackets=False)
    if not s:
        return False
    if _is_silent_marker_only_folded(s, raw_orig=raw) or _is_follow_repeat_only_folded(s) or has_thought_leak(raw, privileged=privileged):
        return True
    if strict_bleed and not privileged:
        if (
            _has_unquoted_silent_tag_outside_fences(raw)
            or _has_unclosed_envelope_tag_outside_fences(raw)
            or _has_leading_silent_bleed_folded(s, include_follow_repeat=True)
        ):
            return True
        if check_embedded:
            if _has_embedded_control_token_folded(s, include_follow_repeat=True):
                return True
            if "\u2028" in raw or "\u2029" in raw:
                s_nl = _fold_for_probe(raw, fold_cjk_brackets=False, line_seps_as_nl=True)
                if s_nl != s and _has_embedded_control_token_folded(s_nl, include_follow_repeat=True):
                    return True
    return False


def _is_silent_fence_body(inner: str, *, include_follow_repeat: bool = True) -> bool:
    if is_silent_marker_only(inner) or is_follow_repeat_only(inner) or has_leading_silent_bleed(inner, include_follow_repeat=include_follow_repeat):
        return True
    for ln in _split_lines_lf(inner):
        st = ln.strip()
        if st and (is_silent_marker_only(st) or (include_follow_repeat and is_follow_repeat_only(st))):
            return True
    return False


def _fence_chunk_is_silent(chunk: str, *, include_follow_repeat: bool = True) -> bool:
    uf = _unwrap_whole_fence(_fold_for_probe(chunk, fold_cjk_brackets=False))
    return _is_silent_fence_body(uf[1] if uf is not None else chunk, include_follow_repeat=include_follow_repeat)


def is_history_control_text(text: Any, *, privileged: bool = False) -> bool:
    """Return True if a stored bot history line (possibly with ``[回复消息#...]`` / ``@`` / ``[CQ:...]``) is a control token or upstream error."""
    raw = str(text or "").strip()
    if not raw or _has_bare_cr_split_control(raw, privileged=privileged):
        return True
    R = _core_re()

    def _strip_hist_prefix(s_in: str) -> str:
        m_hp = R.hist_prefix.match(s_in)
        return s_in[m_hp.end():].strip() if m_hp else s_in

    stripped = _strip_hist_prefix(_strip_cq_fixed_point(raw, R.cq_known).strip())
    if (not privileged) and "[CQ:" in raw:
        stripped_any = _strip_hist_prefix(_strip_cq_fixed_point(raw, _CQ_ANY_RE).strip())
        if stripped_any and stripped_any != stripped:
            s_norm = _normalize_bare_cr(stripped_any)
            if is_control_token_text(s_norm, strict_bleed=True, check_embedded=True, privileged=False) or is_upstream_error_text(s_norm):
                return True
    if not stripped:
        return False
    if not privileged:
        stripped = _normalize_bare_cr(stripped)
        if is_upstream_error_text(stripped):
            return True
        chunks = split_fenced_blocks(stripped)
        if any(is_f for is_f, _ in chunks):
            if has_thought_leak(stripped, privileged=False):
                return True
            out_ne = [i for i, (is_f, c) in enumerate(chunks) if (not is_f) and c.strip()]
            first_out, last_out = (out_ne[0], out_ne[-1]) if out_ne else (len(chunks), -1)
            prose_parts: List[str] = []
            for idx_c, (is_f, c) in enumerate(chunks):
                if not is_f:
                    prose_parts.append(c)
                elif not (first_out < idx_c < last_out) and _fence_chunk_is_silent(c):
                    return True
            prose_outside = "\n".join(p.strip() for p in prose_parts if p.strip()).strip()
            return bool(prose_outside) and is_control_token_text(prose_outside, strict_bleed=True, check_embedded=True, privileged=False)
    return is_control_token_text(stripped, strict_bleed=not privileged, check_embedded=not privileged, privileged=privileged)


# ---- Main Entry Points: inspect_model_reply, sanitize_outbound_prose, is_blocked_outbound_control_message ----
def _inspect_result(silent: bool, reason: str = "", text: str = "", *, quota: bool = False, upstream: bool = False) -> Dict[str, Any]:
    return {"silent": silent, "reason": reason, "text": text, "is_quota_error": quota, "is_upstream_error": upstream}


def inspect_model_reply(
    raw_reply: Any,
    *,
    privileged: bool = False,
    allow_follow_repeat: bool = False,
) -> Dict[str, Any]:
    """Classify and pre-clean a raw model reply BEFORE executing ``[[QQ:...]]`` directives."""
    raw = str(raw_reply or "").replace("\x00", "").strip()
    if _has_bare_cr_split_control(raw, privileged=privileged):
        return _inspect_result(True, "bare_cr_split_control")
    if not privileged:
        raw = _normalize_bare_cr(raw)
    if not raw or not strip_invisible_probe_chars(raw, fold_zs=True).strip():
        return _inspect_result(True, "empty")

    had_thought = has_thought_leak(raw, privileged=privileged)
    cleaned = strip_thought_leaks(raw, privileged=privileged) if had_thought else raw
    if not cleaned or not strip_invisible_probe_chars(cleaned, fold_zs=True).strip():
        return _inspect_result(True, "thought_leak")

    if not privileged:
        err_kind = _classify_error_text(cleaned, check_upstream=True)
        if err_kind == "quota":
            return _inspect_result(True, "upstream_quota", quota=True, upstream=True)
        if err_kind == "upstream":
            return _inspect_result(False, "upstream_error", cleaned, upstream=True)

    if is_silent_marker_only(cleaned):
        return _inspect_result(True, "silent_marker")
    if _has_unquoted_silent_tag_outside_fences(cleaned):
        return _inspect_result(True, "explicit_silent")
    if _has_unclosed_envelope_tag_outside_fences(cleaned):
        return _inspect_result(True, "unclosed_envelope_tag")

    if is_follow_repeat_only(cleaned):
        return _inspect_result(False, "", cleaned) if allow_follow_repeat else _inspect_result(True, "stray_follow_repeat")

    if not privileged:
        is_lead_f, stripped_f = _strip_leading_or_trailing_fenced_silent_blocks(cleaned, allow_follow_repeat=False)
        if is_lead_f or not stripped_f:
            return _inspect_result(True, "fenced_control_token")
        cleaned = stripped_f

    masked, fences = _mask_fences(cleaned, close_unclosed=True)
    masked_no_cq = _strip_cq_fixed_point(masked, _CQ_ANY_RE)
    has_qq_dir = "QQ" in masked
    if has_qq_dir:
        raw_no_dirs = QQ_DIRECTIVE_RE.sub("", masked).strip()
        no_inline = QQ_DIRECTIVE_RE.sub(lambda m: "" if m.group(1).lower() in ("at", "reply", "split") else m.group(0), masked_no_cq).strip()
        no_all = QQ_DIRECTIVE_RE.sub("", masked_no_cq).strip()
        has_side = no_inline != no_all
        has_at = any(m.group(1).lower() == "at" for m in QQ_DIRECTIVE_RE.finditer(masked))
    else:
        raw_no_dirs, no_inline, no_all, has_side, has_at = masked.strip(), masked_no_cq.strip(), masked_no_cq.strip(), False, False

    if (
        (not privileged)
        and ("[CQ:" in raw_no_dirs)
        and (not is_silent_marker_only(raw_no_dirs))
        and (
            is_silent_marker_only(no_all)
            or has_leading_silent_bleed(no_all, include_follow_repeat=True)
            or has_thought_leak(no_all, privileged=False)
            or (not has_embedded_control_token(raw_no_dirs, include_follow_repeat=True) and has_embedded_control_token(no_all, include_follow_repeat=True))
        )
    ):
        return _inspect_result(True, "cq_smuggled_control_token")

    if (not had_thought) and has_thought_leak(no_all, privileged=privileged):
        had_thought = True
        if not privileged:
            return _inspect_result(True, "thought_leak_directive_only")
    if had_thought and ((not no_all) or (has_side and not privileged) or ((not privileged) and not strip_thought_leaks(no_all, privileged=False))):
        return _inspect_result(True, "thought_leak_directive_only")

    if not has_side:
        if no_inline and is_silent_marker_only(no_inline):
            return _inspect_result(True, "inline_directive_silent")
        if no_inline and is_follow_repeat_only(no_inline):
            return _inspect_result(True, "inline_directive_follow_repeat")
        if (not no_inline) and (not fences) and (not has_at):
            return _inspect_result(True, "bare_reply_directive")

    def _directive_only_result() -> Dict[str, Any]:
        live_dirs = "\n".join(
            m.group(0) for m in QQ_DIRECTIVE_RE.finditer(masked)
            if m.group(1).lower() not in ("at", "reply", "split", "history", "skill", "wiki")
        )
        return _inspect_result(False, "directive_only_silent_prose", live_dirs) if live_dirs else _inspect_result(True, "lookup_directive_silent")

    if not privileged:
        if fences and (not has_side):
            if has_leading_silent_bleed(cleaned, include_follow_repeat=True):
                return _inspect_result(True, "leading_silent_bleed")
            if not _core_re().sanfence.sub("", no_all).strip():
                if any(_fence_chunk_is_silent(fb) for fb in fences):
                    return _inspect_result(True, "fenced_control_token")

        if has_leading_silent_bleed(no_inline, include_follow_repeat=True):
            if has_side and (not had_thought) and (not fences) and is_silent_marker_only(no_all):
                return _directive_only_result()
            return _inspect_result(True, "leading_silent_bleed")

        if has_side and has_leading_silent_bleed(no_all, include_follow_repeat=True):
            if (not had_thought) and (not fences) and is_silent_marker_only(no_all):
                return _directive_only_result()
            return _inspect_result(True, "directive_silent_bleed")

        if has_side:
            if has_glued_control_bleed(no_all, include_follow_repeat=True):
                return _inspect_result(True, "directive_glued_bleed")
        elif not fences:
            prose_lines = [ln.strip() for ln in no_all.split("\n") if ln.strip()]
            if prose_lines and all(
                is_silent_marker_only(ln) or is_follow_repeat_only(ln)
                or has_leading_silent_bleed(ln, include_follow_repeat=True)
                or has_glued_control_bleed(ln, include_follow_repeat=True)
                for ln in prose_lines
            ):
                return _inspect_result(True, "glued_control_bleed")

    if has_side and (not fences) and no_all and is_silent_marker_only(no_all):
        return _directive_only_result()
    return _inspect_result(False, "thought_truncated" if had_thought else "", cleaned)


def sanitize_outbound_prose(
    prose: Any,
    *,
    privileged: bool = False,
    allow_follow_repeat: bool = False,
) -> str:
    """Post-process visible prose inside ``qq_actions.process_model_output`` BEFORE CQ restoration."""
    s = _strip_stray_nuls(str(prose or "")).strip()
    if _has_bare_cr_split_control(s, privileged=privileged):
        return ""
    if not privileged:
        s = _normalize_bare_cr(s)
    if not s or not strip_invisible_probe_chars(s, fold_zs=True).strip():
        return ""
    if has_thought_leak(s, privileged=privileged):
        s = strip_thought_leaks(s, privileged=privileged)
        if not s:
            return ""

    R = _core_re()
    visible_only = _strip_cq_fixed_point(_QQ_CQ_PLACEHOLDER_RE.sub("", s), R.cq_known).strip()
    if not visible_only:
        return s
    if is_silent_marker_only(visible_only):
        return ""
    if is_follow_repeat_only(visible_only):
        return s.strip() if allow_follow_repeat else ""
    if (not privileged) and has_leading_silent_bleed(visible_only, include_follow_repeat=True):
        return ""
    if _has_unquoted_silent_tag_outside_fences(s) or _has_unclosed_envelope_tag_outside_fences(s):
        return ""
    if privileged:
        return strip_trailing_silent_tokens(s, privileged=True)

    is_lead_f, s = _strip_leading_or_trailing_fenced_silent_blocks(s, allow_follow_repeat=False)
    if is_lead_f or not s:
        return ""

    inline_pats = (R.inl_silent_ci, R.inl_silent_cs, R.fr_inl_ci, R.fr_inl_cs)

    def _clean_line(raw_ln: str, *, has_ph: bool, has_cq: bool, assume_plain: bool = False) -> Optional[str]:
        if raw_ln.endswith("\r\n"):
            body, eol = raw_ln[:-2], "\r\n"
        elif raw_ln.endswith("\n"):
            body, eol = raw_ln[:-1], "\n"
        else:
            body, eol = raw_ln, ""
        if not assume_plain and (not has_ph or "\x00QQCQ" not in body) and (not has_cq or "[CQ:" not in body):
            if (not body or ("\r" not in body and not R.non_plain_safe.search(body))) and R.ctrl_kw.search(body) is None:
                return raw_ln
        body_no_ph = _QQ_CQ_PLACEHOLDER_RE.sub("", body) if (has_ph and "\x00QQCQ" in body) else body
        ln_vis = (_strip_cq_fixed_point(body_no_ph, R.cq_known) if (has_cq and "[CQ:" in body_no_ph) else body_no_ph).strip()
        if not ln_vis:
            return (body + eol) if body.strip() else raw_ln
        if (
            is_silent_marker_only(ln_vis)
            or is_follow_repeat_only(ln_vis)
            or has_leading_silent_bleed(ln_vis, include_follow_repeat=True)
            or has_glued_control_bleed(ln_vis, include_follow_repeat=True)
        ):
            return None
        if has_cq and "[CQ:" in body:
            ln_any = _strip_cq_fixed_point(body_no_ph, _CQ_ANY_RE).strip()
            if ln_any and ln_any != ln_vis and (
                is_silent_marker_only(ln_any) or is_follow_repeat_only(ln_any)
                or has_leading_silent_bleed(ln_any, include_follow_repeat=True)
                or has_embedded_control_token(ln_any, include_follow_repeat=True)
                or has_thought_leak(ln_any, privileged=False)
            ):
                return None
        ln_clean = _remove_folded_spans(body, inline_pats, preserve_mid_sentence=True)
        if ln_clean != body:
            ln_clean = R.multi_space.sub(" ", ln_clean).strip()
            if (not ln_clean or not _strip_silent_lead_prefixes(_fold_for_probe(_QQ_CQ_PLACEHOLDER_RE.sub("", ln_clean), fold_cjk_brackets=False))) and not _QQ_CQ_PLACEHOLDER_RE.search(ln_clean):
                return None
            return ln_clean + eol
        return raw_ln

    cleaned_chunks: List[str] = []
    for is_f, chunk in split_fenced_blocks(s):
        if is_f:
            cleaned_chunks.append(chunk)
            continue
        has_ph, has_cq = "\x00QQCQ" in chunk, "[CQ:" in chunk
        if (not has_cq) and (not has_ph) and not R.non_plain_safe.search(chunk):
            if R.ctrl_kw.search(chunk) is None:
                cleaned_chunks.append(chunk)
                continue
            kept_parts: List[str] = []
            cur_pos, n_c = 0, len(chunk)
            for ls, le in _iter_kw_line_spans(chunk):
                line_end = (le + 1) if le < n_c else n_c
                if ls > cur_pos:
                    kept_parts.append(chunk[cur_pos:ls])
                cleaned_ln = _clean_line(chunk[ls:line_end], has_ph=False, has_cq=False, assume_plain=True)
                if cleaned_ln is not None:
                    kept_parts.append(cleaned_ln)
                cur_pos = line_end
            if cur_pos < n_c:
                kept_parts.append(chunk[cur_pos:])
            cleaned_chunks.append("".join(kept_parts))
            continue
        cleaned_chunks.append("".join(cl for raw_ln in _split_lines_lf(chunk) for cl in (_clean_line(raw_ln, has_ph=has_ph, has_cq=has_cq),) if cl is not None))

    s = strip_trailing_silent_tokens("".join(cleaned_chunks).strip(), privileged=False)
    s_fr = strip_follow_repeat_outside_fences(s)
    if s_fr != s:
        s = strip_trailing_silent_tokens(s_fr, privileged=False)

    vis_after = _strip_cq_fixed_point(_QQ_CQ_PLACEHOLDER_RE.sub("", s), _CQ_ANY_RE).strip()
    if not vis_after or is_silent_marker_only(vis_after) or is_follow_repeat_only(vis_after) or has_leading_silent_bleed(vis_after, include_follow_repeat=True):
        return ""
    return s.strip()


def is_standalone_follow_repeat_message(message: Any) -> bool:
    """Return True if OneBot ``message`` (str, list, or dict) is a standalone FOLLOW_REPEAT token."""
    R = _core_re()
    if isinstance(message, str):
        if any(m.group(1).strip().lower() != "reply" for m in _CQ_ANY_RE.finditer(message)):
            return False
        probe = _cq_unescape_basic(R.cq_reply.sub("", message)).strip()
    elif isinstance(message, (list, dict)):
        segs = [message] if isinstance(message, dict) else message
        tparts: List[str] = []
        for seg in segs:
            if not isinstance(seg, dict):
                return False
            st = str(seg.get("type") or "").strip().lower()
            dt = seg.get("data") if isinstance(seg.get("data"), dict) else {}
            if st == "text":
                t_raw = str(dt.get("text") or "")
                if any(m.group(1).strip().lower() != "reply" for m in _CQ_ANY_RE.finditer(t_raw)):
                    return False
                tparts.append(_cq_unescape_basic(R.cq_reply.sub("", t_raw)))
            elif st not in ("reply", ""):
                return False
        probe = "".join(tparts).strip()
    else:
        return False
    return bool(probe and is_follow_repeat_only(probe))


def is_blocked_outbound_control_message(
    message: Any,
    *,
    privileged: bool = False,
    allow_follow_repeat: bool = False,
    _depth: int = 0,
) -> bool:
    """Final-say OneBot payload check: True if ``message`` (str, list, or dict) would leak control tokens."""
    if message is None or _depth > 4:
        return True
    R = _core_re()
    has_non_reply_seg = False
    visible_text = ""

    if isinstance(message, str):
        clean_msg = message.replace("\x00", "")
        if _has_bare_cr_split_control(clean_msg, privileged=privileged):
            return True
        if not privileged:
            clean_msg = _normalize_bare_cr(clean_msg)
        if "[CQ:" in clean_msg:
            has_non_reply_seg = any(m.group(1) in _CQ_STANDARD_MEDIA_TYPES for m in _CQ_ANY_RE.finditer(clean_msg))
        visible_text = _cq_unescape_basic(_strip_cq_fixed_point(clean_msg, R.cq_known))
        if (not privileged) and ("[CQ:" in clean_msg):
            stripped_any = _cq_unescape_basic(_strip_cq_fixed_point(clean_msg, _CQ_ANY_RE))
            if stripped_any.strip() and stripped_any != visible_text:
                probe_any = _norm_reply_probe(stripped_any, fold_cjk_brackets=False)
                if probe_any and (
                    is_silent_marker_only(probe_any) or is_follow_repeat_only(probe_any)
                    or has_leading_silent_bleed(probe_any, include_follow_repeat=True)
                    or has_embedded_control_token(stripped_any, include_follow_repeat=True)
                    or has_thought_leak(stripped_any, privileged=False)
                    or _has_unquoted_silent_tag_outside_fences(stripped_any)
                    or _has_unclosed_envelope_tag_outside_fences(stripped_any)
                ):
                    return True
    elif isinstance(message, (list, dict)):
        segs = [message] if isinstance(message, dict) else message
        text_parts: List[str] = []
        for seg in segs:
            if not isinstance(seg, dict):
                return True
            st = str(seg.get("type") or "").strip().lower()
            dt = seg.get("data") if isinstance(seg.get("data"), dict) else {}
            if st == "text":
                text_parts.append(_cq_unescape_basic(str(dt.get("text") or "").replace("\x00", "")))
            elif st == "node":
                saw_node = False
                for nk in ("content", "message"):
                    nested = dt.get(nk)
                    if nested is not None:
                        saw_node = True
                        if is_blocked_outbound_control_message(nested, privileged=privileged, allow_follow_repeat=False, _depth=_depth + 1):
                            return True
                        has_non_reply_seg = True
                if not saw_node and dt.get("id"):
                    has_non_reply_seg = True
            elif st not in ("reply", ""):
                has_non_reply_seg = True
        visible_text = "".join(text_parts)
        if _has_bare_cr_split_control(visible_text, privileged=privileged):
            return True
        if not privileged:
            visible_text = _normalize_bare_cr(visible_text)
    else:
        return True

    probe = _norm_reply_probe(visible_text, fold_cjk_brackets=False)
    if not probe:
        return not has_non_reply_seg
    probe_no_meta = _norm_reply_probe(_CQ_INLINE_META_RE.sub("", visible_text), fold_cjk_brackets=False) if "[CQ:" in visible_text else probe

    if is_silent_marker_only(probe) or (not probe_no_meta and not has_non_reply_seg) or (probe_no_meta != probe and probe_no_meta and is_silent_marker_only(probe_no_meta)):
        return True
    if _has_unquoted_silent_tag_outside_fences(visible_text) or _has_unclosed_envelope_tag_outside_fences(visible_text) or has_thought_leak(visible_text, privileged=privileged):
        return True
    if is_follow_repeat_only(probe) or (probe_no_meta != probe and probe_no_meta and is_follow_repeat_only(probe_no_meta)):
        return not (allow_follow_repeat and (not has_non_reply_seg))

    if not privileged:
        if has_leading_silent_bleed(probe, include_follow_repeat=True):
            return True
        if probe_no_meta != probe and probe_no_meta and has_leading_silent_bleed(probe_no_meta, include_follow_repeat=True):
            return True
        if is_upstream_error_text(probe):
            return True
        chunks = split_fenced_blocks(visible_text)
        nonempty = [i for i, (_, c) in enumerate(chunks) if c.strip()]
        has_prose_out = any((not is_f) and bool(c.strip()) for is_f, c in chunks)
        first_ne, last_ne = (nonempty[0], nonempty[-1]) if nonempty else (-1, -1)
        for idx_c, (is_f, chunk) in enumerate(chunks):
            if is_f:
                if ((not has_prose_out) or idx_c == first_ne or idx_c == last_ne) and _fence_chunk_is_silent(chunk):
                    return True
            else:
                if has_embedded_control_token(chunk, include_follow_repeat=True):
                    return True
                src_ln = chunk.replace("\u2028", "\n").replace("\u2029", "\n") if ("\u2028" in chunk or "\u2029" in chunk) else chunk
                if not R.non_plain_safe.search(src_ln):
                    for ls, le in _iter_kw_line_spans(src_ln):
                        ln = src_ln[ls:le].strip()
                        if ln and has_leading_silent_bleed(ln, include_follow_repeat=True):
                            return True
                else:
                    for ln in _split_lines_lf(src_ln):
                        body_ln = ln.rstrip("\r\n")
                        if not body_ln.strip():
                            continue
                        if "\r" not in body_ln and not R.non_plain_safe.search(body_ln) and R.ctrl_kw.search(body_ln) is None:
                            continue
                        if has_leading_silent_bleed(ln, include_follow_repeat=True):
                            return True
    return False
