"""Hybrid Structured Outbound Protocol for V4/Native QQ Bot replies.

Parses model outputs using strict ASCII XML-like envelopes:
- ``<reply>...</reply>``: explicit user-visible reply (fenced-code-aware)
- ``<silent/>`` / ``<silent />``: explicit silence
- ``<lookup>[[QQ:wiki|history|skill ...]]</lookup>``: whitelisted read-only lookup

STRICT CONTRACT:
- Python 3.9+ stdlib + ``hakimi.infra.reply_guard`` ONLY (strict Architecture B Layer 0).
- NEVER applies NFKC before matching ASCII envelope tags (prevents neutralized
  ``＜reply＞`` / ``＜silent/＞`` / ``＜lookup＞`` in untrusted input from resurrecting).
- Strictly O(N) / O(N log N) worst-case (zero ReDoS).
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, List, Optional, Tuple

from hakimi.infra import reply_guard as _rg

_WHITELISTED_LOOKUP_NAMES = frozenset({"wiki", "history", "skill"})

# STRICT ASCII envelope tags ONLY (re.ASCII prevents Unicode confusable/NFKC matches;
# bounded [ \t]{0,4} guarantees O(N) with zero ReDoS).
_REPLY_TAG_RE = re.compile(r"<(?P<close>/)?reply[ \t]{0,4}>", re.IGNORECASE | re.ASCII)
_LOOKUP_TAG_RE = re.compile(r"<(?P<close>/)?lookup[ \t]{0,4}>", re.IGNORECASE | re.ASCII)
# Loose ASCII-only detectors for malformed / whitespace-variant / HTML5 slash-attr / unbounded-attr
# <reply>, <lookup>, & <silent> tags (single [ \t\r\n/] anchor + [^<>]* -> strictly O(N), zero ReDoS, zero NFKC!).
_LOOSE_REPLY_TAG_RE = re.compile(
    r"<[ \t\r\n]*(?:/[ \t\r\n]*)?reply(?:[ \t\r\n/][^<>]*)?>",
    re.IGNORECASE | re.ASCII,
)
_LOOSE_LOOKUP_TAG_RE = re.compile(
    r"<[ \t\r\n]*(?:/[ \t\r\n]*)?lookup(?:[ \t\r\n/][^<>]*)?>",
    re.IGNORECASE | re.ASCII,
)
_UNCLOSED_ANGLE_ENVELOPE_TAG_RE = _rg._UNCLOSED_ANGLE_ENVELOPE_TAG_RE
_SILENT_ENVELOPE_TAG_RE = re.compile(
    r"(?P<strict><silent[ \t]{0,4}/[ \t]{0,4}>)"
    r"|<[ \t\r\n]*(?:/[ \t\r\n]*)?silent(?:[ \t\r\n/][^<>]*)?>",
    re.IGNORECASE | re.ASCII,
)
_STRICT_SELF_CLOSING_SILENT_RE = re.compile(
    r"^<silent[ \t]{0,4}/[ \t]{0,4}>$",
    re.IGNORECASE | re.ASCII,
)
_PURE_SILENT_TAGS_RE = re.compile(
    r"^(?:[ \t\r\n]*<[ \t\r\n]*(?:/[ \t\r\n]*)?silent(?:[ \t\r\n/][^<>]*)?>)+[ \t\r\n]*$",
    re.IGNORECASE | re.ASCII,
)
_STRAY_ENVELOPE_TAG_RE = re.compile(
    r"<[ \t\r\n]*(?:/[ \t\r\n]*)?(?:reply|lookup|silent)(?:[ \t\r\n/][^<>]*)?>",
    re.IGNORECASE | re.ASCII,
)
_STRAY_NON_SILENT_ENVELOPE_TAG_RE = re.compile(
    r"</?(?:reply|lookup)[ \t]{0,4}>",
    re.IGNORECASE | re.ASCII,
)
_QUOTE_PAIRS = (
    ("'", "'"),
    ('"', '"'),
    ("`", "`"),
    ("\u300c", "\u300d"),
    ("\u300e", "\u300f"),
)
_QUOTE_CLOSE_BY_OPEN = dict(_QUOTE_PAIRS)


@dataclass(frozen=True)
class LookupBundle:
    """Whitelisted read-only lookup directives extracted from a model turn."""

    wiki: Tuple[str, ...] = ()
    history: Tuple[str, ...] = ()
    skill: Tuple[str, ...] = ()

    @property
    def has_any(self) -> bool:
        return bool(self.wiki or self.history or self.skill)

    @property
    def all_directives(self) -> Tuple[str, ...]:
        return self.wiki + self.history + self.skill


@dataclass(frozen=True)
class OutboundDecision:
    """Normalized routing decision for a single model output turn."""

    kind: str  # "reply", "silent", "lookup", "follow_repeat", "upstream_error"
    text: str
    lookups: LookupBundle
    envelope_used: bool
    reason: str
    is_quota_error: bool = False
    multi_reply_count: int = 0


def _has_any_envelope_kw(s: str) -> bool:
    low = s.lower()
    return ("reply" in low) or ("silent" in low) or ("lookup" in low)


def has_envelope_tag(text: Any) -> bool:
    """Fast O(N) check whether ``text`` contains any strict, obfuscated, HTML-entity, or unclosed
    ASCII envelope tag (universal invisible & Zs aware, zero NFKC)."""
    s = str(text or "")
    if not s or not _rg._has_ascii_lt_or_entity(s):
        return False
    if "<" in s and _has_any_envelope_kw(s) and (
        _STRAY_ENVELOPE_TAG_RE.search(s) or _UNCLOSED_ANGLE_ENVELOPE_TAG_RE.search(s)
    ):
        return True
    if _rg.has_invisible_probe_chars(s) or _rg.has_unicode_zs(s) or ("&" in s):
        cleaned = _rg._unescape_angle_entities(_rg.strip_invisible_probe_chars(s, fold_zs=True))
        if "<" in cleaned and _has_any_envelope_kw(cleaned) and (
            _STRAY_ENVELOPE_TAG_RE.search(cleaned) or _UNCLOSED_ANGLE_ENVELOPE_TAG_RE.search(cleaned)
        ):
            return True
        if "\u2028" in s or "\u2029" in s:
            probe_nl, _sm, _em = _rg._prepare_silent_tag_probe(s, line_seps_as_nl=True)
            if "<" in probe_nl and _has_any_envelope_kw(probe_nl) and (
                _STRAY_ENVELOPE_TAG_RE.search(probe_nl)
                or _UNCLOSED_ANGLE_ENVELOPE_TAG_RE.search(probe_nl)
            ):
                return True
    return False


def extract_whitelisted_lookups(text: str) -> LookupBundle:
    """Extract ONLY ``[[QQ:wiki ...]]``, ``[[QQ:history ...]]``, ``[[QQ:skill ...]]`` outside fenced code blocks.

    NEVER extracts side-effect directives (``ban`` / ``kick`` / ``poke`` / ``recall`` / ``meme`` / etc.).
    """
    s = _rg._strip_stray_nuls(str(text or ""))
    if not s or "QQ" not in s:
        return LookupBundle()
    wiki: List[str] = []
    history: List[str] = []
    skill: List[str] = []
    for is_fence, chunk in _rg.split_fenced_blocks(s, close_unclosed=True):
        if is_fence or "QQ" not in chunk:
            continue
        for m in _rg.QQ_DIRECTIVE_RE.finditer(chunk):
            cmd = m.group(1).lower()
            if cmd == "wiki":
                wiki.append(m.group(0))
            elif cmd == "history":
                history.append(m.group(0))
            elif cmd == "skill":
                skill.append(m.group(0))
    return LookupBundle(wiki=tuple(wiki), history=tuple(history), skill=tuple(skill))


def _strip_whitelisted_lookup_directives_chunk(chunk: str) -> str:
    if not chunk or "QQ" not in chunk:
        return chunk
    return _rg.QQ_DIRECTIVE_RE.sub(
        lambda m: "" if m.group(1).lower() in _WHITELISTED_LOOKUP_NAMES else m.group(0),
        chunk,
    )


def _strip_pattern_invis_aware(chunk: str, pat: re.Pattern[str]) -> str:
    if "<" not in chunk:
        return chunk
    masked = (
        _rg._mask_inline_code_spans_envelope_safe(chunk, keep_bare_silent_tags=True)
        if "`" in chunk
        else chunk
    )
    if not (_rg.has_invisible_probe_chars(masked) or _rg.has_unicode_zs(masked)):
        if not _has_any_envelope_kw(masked):
            return chunk
        out: List[str] = []
        pos = 0
        matched = False
        for m in pat.finditer(masked):
            ms, me = m.start(), m.end()
            if _rg._is_pascal_generic_type_token(chunk, ms, me) or _rg._is_infix_lt_comparison(masked, ms, me):
                continue
            matched = True
            if ms > pos:
                out.append(chunk[pos:ms])
            pos = me
        if not matched:
            return chunk
        if pos < len(chunk):
            out.append(chunk[pos:])
        return "".join(out)
    probe, idx_map = _rg.strip_invisible_probe_chars_with_map(masked, fold_zs=True)
    if "<" not in probe or not _has_any_envelope_kw(probe):
        return chunk
    out_i: List[str] = []
    pos = 0
    matched = False
    for m in pat.finditer(probe):
        ms, me = m.start(), m.end()
        if _rg._is_pascal_generic_type_token(probe, ms, me) or _rg._is_infix_lt_comparison(probe, ms, me):
            continue
        matched = True
        o_start = idx_map[ms]
        o_end = idx_map[me - 1] + 1
        if o_start > pos:
            out_i.append(chunk[pos:o_start])
        pos = o_end
    if not matched:
        return chunk
    if pos < len(chunk):
        out_i.append(chunk[pos:])
    return "".join(out_i)


def strip_envelope_tags_outside_fences(text: str) -> str:
    """Strip stray strict/obfuscated ASCII ``<reply>``, ``</reply>``, ``<silent/>``, ``<lookup>``, ``</lookup>``
    outside closed Markdown fenced code blocks (zero NFKC)."""
    s = str(text or "")
    if not s or "<" not in s:
        return s
    out: List[str] = []
    for is_fence, chunk in _rg.split_fenced_blocks(s, close_unclosed=False):
        if is_fence or "<" not in chunk:
            out.append(chunk)
        else:
            out.append(_strip_pattern_invis_aware(chunk, _STRAY_ENVELOPE_TAG_RE))
    return "".join(out)


_rfind_line_sep = _rg._rfind_line_sep


def _find_line_first_non_ws(s: str, line_start: int, limit: int) -> int:
    """Scan forward from ``line_start`` up to ``limit`` skipping ASCII horizontal whitespace,
    non-line-separator probe-invisible chars (e.g. ``\\u200b``), and non-ASCII Unicode Zs spaces."""
    fnw = line_start
    while fnw < limit:
        ch = s[fnw]
        if ch in ("\n", "\r", "\u2028", "\u2029"):
            break
        if ch in " \t" or _rg.is_invisible_probe_char(ch) or _rg.is_unicode_zs_char(ch):
            fnw += 1
        else:
            break
    return fnw


def _strip_non_silent_envelope_tags_outside_fences(
    text: str,
    *,
    preserve_quoted: bool = False,
) -> str:
    """Strip stray ``<reply>``, ``</reply>``, ``<lookup>``, ``</lookup>`` outside closed fences (preserving ``<silent/>`` for bleed checks).

    When ``preserve_quoted=True`` (``rich_md=True`` Admin DM), preserves inline same-line
    matching-quoted ``'<reply>'``, ``'</reply>'``, and ``'</lookup>'`` literals verbatim.
    """
    s = str(text or "")
    if not s or "<" not in s:
        return s
    s_low = s.lower()
    if "reply" not in s_low and "lookup" not in s_low:
        return s
    out: List[str] = []
    for is_fence, chunk in _rg.split_fenced_blocks(s, close_unclosed=False):
        if is_fence or "<" not in chunk:
            out.append(chunk)
            continue
        masked = (
            _rg._mask_inline_code_spans_envelope_safe(chunk, keep_bare_silent_tags=False)
            if "`" in chunk
            else chunk
        )
        if not preserve_quoted:
            pos = 0
            parts_u: List[str] = []
            for m in _STRAY_NON_SILENT_ENVELOPE_TAG_RE.finditer(masked):
                ms, me = m.start(), m.end()
                if _rg._is_pascal_generic_type_token(chunk, ms, me):
                    continue
                if ms > pos:
                    parts_u.append(chunk[pos:ms])
                pos = me
            if pos < len(chunk):
                parts_u.append(chunk[pos:])
            out.append("".join(parts_u))
        else:
            pos = 0
            prev_pos = 0
            cur_line_start = 0
            cur_line_fnw = -1
            n_chunk = len(chunk)
            has_nl = "\n" in chunk
            has_cr = "\r" in chunk
            has_unicode_lsep = ("\u2028" in chunk) or ("\u2029" in chunk)
            has_any_lsep = has_nl or has_cr or has_unicode_lsep
            quote_map = _QUOTE_CLOSE_BY_OPEN
            parts: List[str] = []
            for m in _STRAY_NON_SILENT_ENVELOPE_TAG_RE.finditer(masked):
                ms, me = m.start(), m.end()
                if _rg._is_pascal_generic_type_token(chunk, ms, me):
                    continue
                if ms > pos:
                    parts.append(chunk[pos:ms])
                tok = chunk[ms:me]
                if not tok.lower().startswith("<lookup"):
                    if ms > 0 and me < n_chunk:
                        rq = quote_map.get(chunk[ms - 1])
                        if rq is not None and chunk[me] == rq:
                            if has_any_lsep:
                                nl = (
                                    _rfind_line_sep(
                                        chunk,
                                        prev_pos,
                                        ms,
                                        has_nl=has_nl,
                                        has_unicode_lsep=has_unicode_lsep,
                                        has_cr=has_cr,
                                    )
                                    if (has_unicode_lsep or has_cr)
                                    else chunk.rfind("\n", prev_pos, ms)
                                )
                                if nl != -1:
                                    cur_line_start = nl + 1
                                    cur_line_fnw = -1
                                prev_pos = ms
                            if cur_line_fnw == -1:
                                cur_line_fnw = _find_line_first_non_ws(chunk, cur_line_start, n_chunk)
                            if cur_line_fnw < ms - 1:
                                parts.append(tok)
                pos = me
            if pos < n_chunk:
                parts.append(chunk[pos:])
            out.append("".join(parts))
    return "".join(out)


def _has_lookup_tag_outside_fences(text: str) -> bool:
    if not text or "<" not in text or "lookup" not in text.lower():
        return False
    for is_fence, chunk in _rg.split_fenced_blocks(text, close_unclosed=False):
        if is_fence or "<" not in chunk or "lookup" not in chunk.lower():
            continue
        masked = (
            _rg._mask_inline_code_spans_envelope_safe(chunk, keep_bare_silent_tags=False)
            if "`" in chunk
            else chunk
        )
        for m in _LOOKUP_TAG_RE.finditer(masked):
            if not _rg._is_pascal_generic_type_token(chunk, m.start(), m.end()):
                return True
    return False


def _strip_lookup_blocks_only_outside_fences_ex(
    text: str,
    *,
    excuse_quoted_orphan: bool = False,
) -> Tuple[str, bool]:
    """Remove ``<lookup>...</lookup>`` blocks and fail-closed discard unclosed/malformed ``<lookup>`` segments.

    Returns ``(cleaned_text, malformed_lookup)``. An unclosed ``<lookup>`` (hitting EOF or another
    ``<lookup>`` before ``</lookup>``) or an orphan ``</lookup>`` (excusing inline same-line quoted
    references ONLY when ``excuse_quoted_orphan=True``) sets ``malformed_lookup=True``.
    """
    s = str(text or "")
    if not s or "<" not in s or "lookup" not in s.lower():
        return s, False
    chunks = _rg.split_fenced_blocks(s, close_unclosed=False)
    out: List[str] = []
    in_lookup = False
    malformed = False

    for is_fence, chunk in chunks:
        if is_fence:
            if not in_lookup:
                out.append(chunk)
            continue
        if "<" not in chunk:
            if not in_lookup:
                out.append(chunk)
            continue
        pos = 0
        prev_pos = 0
        cur_line_start = 0
        cur_line_fnw = -1
        n_chunk = len(chunk)
        has_nl = "\n" in chunk
        has_cr = "\r" in chunk
        has_unicode_lsep = ("\u2028" in chunk) or ("\u2029" in chunk)
        has_any_lsep = has_nl or has_cr or has_unicode_lsep
        masked_lk = (
            _rg._mask_inline_code_spans_envelope_safe(chunk, keep_bare_silent_tags=False)
            if "`" in chunk
            else chunk
        )
        for m in _LOOKUP_TAG_RE.finditer(masked_lk):
            ms, me = m.start(), m.end()
            if _rg._is_pascal_generic_type_token(chunk, ms, me):
                continue
            seg = chunk[pos:ms]
            is_close = bool(m.group("close"))
            if not is_close:
                if in_lookup:
                    # Earlier <lookup> was unclosed before hitting another <lookup>: discard segment!
                    malformed = True
                else:
                    if seg:
                        out.append(seg)
                    in_lookup = True
            else:
                if in_lookup:
                    # Matched <lookup>...</lookup>: discard entire inner block!
                    in_lookup = False
                else:
                    # Orphan </lookup>: preserve inline same-line quoted literal ONLY when
                    # excuse_quoted_orphan=True (rich_md=True); otherwise discard & flag malformed!
                    if seg:
                        out.append(seg)
                    if excuse_quoted_orphan:
                        if has_any_lsep:
                            nl = (
                                _rfind_line_sep(
                                    chunk,
                                    prev_pos,
                                    ms,
                                    has_nl=has_nl,
                                    has_unicode_lsep=has_unicode_lsep,
                                    has_cr=has_cr,
                                )
                                if (has_unicode_lsep or has_cr)
                                else chunk.rfind("\n", prev_pos, ms)
                            )
                            if nl != -1:
                                cur_line_start = nl + 1
                                cur_line_fnw = -1
                            prev_pos = ms
                        if cur_line_fnw == -1:
                            cur_line_fnw = _find_line_first_non_ws(chunk, cur_line_start, n_chunk)
                        if _is_quoted_tag_in_prose(
                            chunk, ms, me, first_non_ws=cur_line_fnw
                        ):
                            out.append(m.group(0))
                        else:
                            malformed = True
                    else:
                        malformed = True
            pos = me
        rem = chunk[pos:]
        if rem and not in_lookup:
            out.append(rem)

    if in_lookup:
        # Unclosed <lookup> at EOF: fail-closed discard (NEVER flush inner prose/directives!)
        malformed = True
    return "".join(out), malformed


def _strip_lookup_blocks_only_outside_fences(text: str) -> str:
    """Remove matched ``<lookup>...</lookup>`` blocks and discard unclosed ``<lookup>`` segments outside closed fences."""
    cleaned, _malformed = _strip_lookup_blocks_only_outside_fences_ex(text)
    return cleaned


def strip_lookup_blocks_outside_fences(
    text: str,
    *,
    preserve_quoted_orphan: bool = False,
) -> str:
    """Strip entire ``<lookup>...</lookup>`` blocks (including inner text) + unfenced ``[[QQ:wiki|history|skill ...]]``
    outside closed Markdown fenced code blocks."""
    s = _rg._strip_stray_nuls(str(text or ""))
    if not s:
        return ""
    if "<" in s:
        s, _malformed = _strip_lookup_blocks_only_outside_fences_ex(
            s, excuse_quoted_orphan=preserve_quoted_orphan
        )
    if "QQ" not in s:
        return s
    out: List[str] = []
    for is_fence, chunk in _rg.split_fenced_blocks(s, close_unclosed=True):
        if is_fence or "QQ" not in chunk:
            out.append(chunk)
        else:
            out.append(_strip_whitelisted_lookup_directives_chunk(chunk))
    return "".join(out)


def _extract_reply_blocks_with_outside_ex(
    text: str,
    *,
    preserve_quoted: bool = False,
) -> Tuple[List[str], str, bool, bool]:
    """Single-pass fenced-code-aware extraction of strict ASCII ``<reply>...</reply>`` blocks.

    - Ignores ``<reply>`` / ``</reply>`` inside closed Markdown fenced code blocks (both outside
      and inside a ``<reply>`` body, so code examples containing ``</reply>`` never truncate the reply).
    - When ``preserve_quoted=True`` (``rich_md=True`` Admin DM), inline same-line matching-quoted
      ``'<reply>'`` / ``'</reply>'`` literals are preserved verbatim as prose and NEVER paired as envelopes.
    - Non-greedy per block; an unclosed ``<reply>`` followed by a new ``<reply>`` flushes the earlier
      unclosed fragment into ``outside`` so CoT drafts never merge with the real reply.
    - Returns ``(blocks, outside_text, unclosed_reply, unclosed_reply_quoted)``.
    """
    s = str(text or "")
    if not s or "<" not in s:
        return [], s, False, False

    chunks = _rg.split_fenced_blocks(s, close_unclosed=False)
    blocks: List[str] = []
    outside_parts: List[str] = []
    in_reply = False
    open_tag_raw = ""
    open_tag_quoted = False
    had_unquoted_unclosed = False
    orphan_close = False
    orphan_close_all_quoted = True
    cur_parts: List[str] = []

    for is_fence, chunk in chunks:
        if is_fence:
            if in_reply:
                cur_parts.append(chunk)
            else:
                outside_parts.append(chunk)
            continue
        if "<" not in chunk or "reply" not in chunk.lower():
            if in_reply:
                cur_parts.append(chunk)
            else:
                outside_parts.append(chunk)
            continue

        pos = 0
        prev_pos = 0
        cur_line_start = 0
        cur_line_fnw = -1
        n_chunk = len(chunk)
        has_nl = "\n" in chunk
        has_cr = "\r" in chunk
        has_unicode_lsep = ("\u2028" in chunk) or ("\u2029" in chunk)
        has_any_lsep = has_nl or has_cr or has_unicode_lsep
        quote_map = _QUOTE_CLOSE_BY_OPEN
        masked_rp = (
            _rg._mask_inline_code_spans_envelope_safe(
                chunk, keep_bare_silent_tags=False, initial_in_reply=in_reply
            )
            if "`" in chunk
            else chunk
        )
        for m in _REPLY_TAG_RE.finditer(masked_rp):
            ms, me = m.start(), m.end()
            if _rg._is_pascal_generic_type_token(chunk, ms, me):
                continue
            seg = chunk[pos:ms]
            is_close = bool(m.group("close"))
            is_quoted = False
            if ms > 0 and me < n_chunk:
                rq = quote_map.get(chunk[ms - 1])
                if rq is not None and chunk[me] == rq:
                    if has_any_lsep:
                        nl = (
                            _rfind_line_sep(
                                chunk,
                                prev_pos,
                                ms,
                                has_nl=has_nl,
                                has_unicode_lsep=has_unicode_lsep,
                                has_cr=has_cr,
                            )
                            if (has_unicode_lsep or has_cr)
                            else chunk.rfind("\n", prev_pos, ms)
                        )
                        if nl != -1:
                            cur_line_start = nl + 1
                            cur_line_fnw = -1
                        prev_pos = ms
                    if cur_line_fnw == -1:
                        cur_line_fnw = _find_line_first_non_ws(chunk, cur_line_start, n_chunk)
                    is_quoted = cur_line_fnw < ms - 1
            if preserve_quoted and is_quoted:
                if in_reply:
                    if seg:
                        cur_parts.append(seg)
                    cur_parts.append(m.group(0))
                else:
                    if seg:
                        outside_parts.append(seg)
                    outside_parts.append(m.group(0))
                pos = me
                continue
            if not is_close:
                if in_reply:
                    # Flush unclosed earlier <reply>... to outside so it cannot merge with this block
                    if not open_tag_quoted:
                        had_unquoted_unclosed = True
                    outside_parts.append(open_tag_raw)
                    outside_parts.extend(cur_parts)
                    if seg:
                        outside_parts.append(seg)
                    cur_parts = []
                    open_tag_raw = m.group(0)
                    open_tag_quoted = is_quoted
                else:
                    if seg:
                        outside_parts.append(seg)
                    in_reply = True
                    open_tag_raw = m.group(0)
                    open_tag_quoted = is_quoted
                    cur_parts = []
            else:
                if in_reply:
                    if seg:
                        cur_parts.append(seg)
                    blocks.append("".join(cur_parts).strip())
                    in_reply = False
                    open_tag_raw = ""
                    open_tag_quoted = False
                    cur_parts = []
                else:
                    if seg:
                        outside_parts.append(seg)
                    outside_parts.append(m.group(0))
                    orphan_close = True
                    if orphan_close_all_quoted and not is_quoted:
                        orphan_close_all_quoted = False
            pos = me

        rem = chunk[pos:]
        if rem:
            if in_reply:
                cur_parts.append(rem)
            else:
                outside_parts.append(rem)

    unclosed_reply = bool(in_reply or orphan_close)
    unclosed_reply_quoted = bool(
        unclosed_reply
        and (not had_unquoted_unclosed)
        and ((not in_reply) or open_tag_quoted)
        and ((not orphan_close) or orphan_close_all_quoted)
    )
    if in_reply:
        outside_parts.append(open_tag_raw)
        outside_parts.extend(cur_parts)

    return blocks, "".join(outside_parts), unclosed_reply, unclosed_reply_quoted


def _extract_reply_blocks_with_outside(
    text: str,
    *,
    preserve_quoted: bool = False,
) -> Tuple[List[str], str]:
    blocks, outside, _unclosed, _unclosed_quoted = _extract_reply_blocks_with_outside_ex(
        text, preserve_quoted=preserve_quoted
    )
    return blocks, outside


def extract_reply_blocks_fenced_aware(text: str) -> Tuple[List[str], bool]:
    """Match STRICT ASCII ``<reply>...</reply>`` blocks outside fenced code blocks (NEVER applies NFKC).

    Returns ``(blocks, has_non_ws_outside)`` where ``has_non_ws_outside`` is True iff non-whitespace
    text exists outside the matched ``<reply>...</reply>`` blocks.
    """
    blocks, outside = _extract_reply_blocks_with_outside(text)
    return blocks, bool(outside.strip())


def _is_quoted_tag_in_prose(
    chunk: str,
    start: int,
    end: int,
    *,
    first_non_ws: Optional[int] = None,
) -> bool:
    """O(1) check returning True iff ``chunk[start:end]`` is wrapped in matching quote chars with real prose before it on the SAME line."""
    if start <= 0 or end >= len(chunk):
        return False
    rq = _QUOTE_CLOSE_BY_OPEN.get(chunk[start - 1])
    if rq is None or chunk[end] != rq:
        return False
    if first_non_ws is not None:
        return first_non_ws < start - 1
    line_start = _rfind_line_sep(chunk, 0, start) + 1
    fnw = _find_line_first_non_ws(chunk, line_start, start)
    return fnw < start - 1


def _strip_invisible_with_map(chunk: str) -> Tuple[str, List[int]]:
    """Strip universal probe-invisible chars & fold Zs spaces (WITHOUT NFKC) in O(N), returning ``(probed, idx_map)``."""
    return _rg.strip_invisible_probe_chars_with_map(chunk, fold_zs=True)


def _detect_malformed_envelope_tags_outside_fences(text: str) -> Tuple[bool, bool, bool]:
    """Detect invisible-char-obfuscated, HTML-entity, whitespace-variant, attribute-bearing,
    or unclosed ``<reply>`` / ``<lookup>`` / ``<silent>`` tags outside closed fenced code blocks
    WITHOUT NFKC (preserving fullwidth ``＜reply＞`` / ``＜lookup＞`` / ``＜silent/＞`` non-resurrection).

    Returns ``(has_malformed_reply, has_malformed_lookup, has_unclosed_silent)``.
    """
    s = str(text or "")
    if not s or not _rg._has_ascii_lt_or_entity(s):
        return False, False, False
    has_bad_reply = False
    has_bad_lookup = False
    has_bad_silent = False

    def _scan_probe(chunk: str, probe: str, start_map: Optional[List[int]], end_map: Optional[List[int]]) -> None:
        nonlocal has_bad_reply, has_bad_lookup, has_bad_silent
        if "<" not in probe:
            return
        p_low = probe.lower()
        has_lk = "lookup" in p_low
        has_rp = "reply" in p_low
        has_sl = "silent" in p_low
        if not (has_lk or has_rp or has_sl):
            return
        if (not has_bad_lookup) and has_lk:
            for m in _LOOSE_LOOKUP_TAG_RE.finditer(probe):
                if _rg._is_infix_lt_comparison(probe, m.start(), m.end()) or _rg._is_pascal_generic_type_token(
                    probe, m.start(), m.end()
                ):
                    continue
                if start_map is None:
                    orig_tok = m.group(0)
                    if orig_tok in ("<lookup>", "</lookup>"):
                        continue
                else:
                    orig_tok = chunk[start_map[m.start()] : end_map[m.end() - 1]]
                if not _LOOKUP_TAG_RE.fullmatch(orig_tok):
                    has_bad_lookup = True
                    break
        if (not has_bad_reply) and has_rp:
            for m in _LOOSE_REPLY_TAG_RE.finditer(probe):
                if _rg._is_infix_lt_comparison(probe, m.start(), m.end()) or _rg._is_pascal_generic_type_token(
                    probe, m.start(), m.end()
                ):
                    continue
                if start_map is None:
                    orig_tok = m.group(0)
                    if orig_tok in ("<reply>", "</reply>"):
                        continue
                else:
                    orig_tok = chunk[start_map[m.start()] : end_map[m.end() - 1]]
                if not _REPLY_TAG_RE.fullmatch(orig_tok):
                    has_bad_reply = True
                    break
        if not (has_bad_reply and has_bad_lookup and has_bad_silent):
            for m in _UNCLOSED_ANGLE_ENVELOPE_TAG_RE.finditer(probe):
                if _rg._is_infix_lt_comparison(probe, m.start(), m.end()):
                    continue
                tag = (m.group("tag") or "").lower()
                if tag == "lookup":
                    has_bad_lookup = True
                elif tag == "reply":
                    has_bad_reply = True
                elif tag == "silent":
                    has_bad_silent = True
                if has_bad_reply and has_bad_lookup and has_bad_silent:
                    break

    in_reply_hint = False
    for is_fence, chunk in _rg.split_fenced_blocks(s, close_unclosed=False):
        if is_fence or not _rg._has_ascii_lt_or_entity(chunk):
            continue
        masked_chunk = (
            _rg._mask_inline_code_spans_envelope_safe(
                chunk, keep_bare_silent_tags=False, initial_in_reply=in_reply_hint
            )
            if "`" in chunk
            else chunk
        )
        if "<" in masked_chunk and "reply" in masked_chunk.lower():
            for m_r in _REPLY_TAG_RE.finditer(masked_chunk):
                if not _rg._is_pascal_generic_type_token(chunk, m_r.start(), m_r.end()):
                    in_reply_hint = not bool(m_r.group("close"))
        probe, start_map, end_map = _rg._prepare_silent_tag_probe(masked_chunk, line_seps_as_nl=True)
        _scan_probe(chunk, probe, start_map, end_map)
        if (not (has_bad_reply and has_bad_lookup and has_bad_silent)) and ("\u2028" in masked_chunk or "\u2029" in masked_chunk):
            probe_flat, sm_flat, em_flat = _rg._prepare_silent_tag_probe(masked_chunk, line_seps_as_nl=False)
            _scan_probe(chunk, probe_flat, sm_flat, em_flat)
        if has_bad_reply and has_bad_lookup and has_bad_silent:
            break
    return has_bad_reply, has_bad_lookup, has_bad_silent


def _has_explicit_silent_tag_outside_fences(text: str, *, rich_md: bool = False) -> bool:
    """Return True if ``text`` contains an explicit strict ASCII, HTML-entity, or unclosed silent tag
    outside fences (universal invisible-char & Unicode Zs-space aware, zero NFKC so fullwidth
    ``＜silent/＞`` never resurrects).

    Matches self-closing ``<silent/>``, ``&lt;silent/&gt;``, ``&#60;silent/&#62;``, ``&#x3c;silent/&#x3e;``,
    multiline ``<silent\\n/>``, spaced ``< silent/>``, NBSP ``<silent\\u00a0/>``, opening ``<silent>``,
    closing ``</silent>``, ``<silent>...</silent>``, and unclosed ``<silent/`` / ``<silent`` / ``</silent``.
    Treats ``\\u2028``/``\\u2029`` as line breaks so line 2 cannot merge onto line 1.
    In ``rich_md`` mode, triggers when the entire invisible-stripped & Zs-folded text is pure silent tag(s).
    In standard chat mode, excuses ONLY literal self-closing ASCII ``<silent/>`` / ``<silent />``
    directly wrapped in matching quotes (zero intervening invisible chars) with real prose before it on the SAME line.
    """
    s = str(text or "")
    if not s or not _rg._has_ascii_lt_or_entity(s):
        return False
    if rich_md:
        s_probe = _rg._unescape_angle_entities(_rg.strip_invisible_probe_chars(s, fold_zs=True))
        return bool(_PURE_SILENT_TAGS_RE.fullmatch(s_probe.strip()))
    for is_fence, chunk in _rg.split_fenced_blocks(s, close_unclosed=False):
        if is_fence or not _rg._has_ascii_lt_or_entity(chunk):
            continue
        masked_chunk = (
            _rg._mask_inline_code_spans_envelope_safe(chunk, keep_bare_silent_tags=True)
            if "`" in chunk
            else chunk
        )
        probe_chunk, start_map, end_map = _rg._prepare_silent_tag_probe(
            masked_chunk, line_seps_as_nl=True, keywords=("silent",)
        )
        if "<" in probe_chunk and "silent" in probe_chunk.lower():
            for m_un in _UNCLOSED_ANGLE_ENVELOPE_TAG_RE.finditer(probe_chunk):
                if (m_un.group("tag") or "").lower() == "silent":
                    if _rg._is_infix_lt_comparison(probe_chunk, m_un.start(), m_un.end()):
                        continue
                    return True
            prev_pos = 0
            cur_line_start = 0
            cur_line_fnw = -1
            n_probe = len(probe_chunk)
            has_nl = "\n" in probe_chunk
            has_cr = "\r" in probe_chunk
            has_any_lsep = has_nl or has_cr
            for m in _SILENT_ENVELOPE_TAG_RE.finditer(probe_chunk):
                ms, me = m.start(), m.end()
                if _rg._is_infix_lt_comparison(probe_chunk, ms, me) or _rg._is_pascal_generic_type_token(
                    probe_chunk, ms, me
                ):
                    continue
                orig_start = ms if start_map is None else start_map[ms]
                orig_end = me if end_map is None else end_map[me - 1]
                orig_tok = chunk[orig_start:orig_end]
                if m.lastgroup != "strict" or not _STRICT_SELF_CLOSING_SILENT_RE.fullmatch(orig_tok):
                    return True
                if has_any_lsep:
                    nl = (
                        _rfind_line_sep(
                            probe_chunk,
                            prev_pos,
                            ms,
                            has_nl=has_nl,
                            has_unicode_lsep=False,
                            has_cr=True,
                        )
                        if has_cr
                        else probe_chunk.rfind("\n", prev_pos, ms)
                    )
                    if nl != -1:
                        cur_line_start = nl + 1
                        cur_line_fnw = -1
                    prev_pos = ms
                if cur_line_fnw == -1:
                    cur_line_fnw = _find_line_first_non_ws(probe_chunk, cur_line_start, n_probe)
                if not _rg._is_adjacent_quoted_on_same_line(
                    chunk,
                    probe_chunk,
                    start_map,
                    ms,
                    me,
                    quote_close_by_open=_QUOTE_CLOSE_BY_OPEN,
                    first_non_ws=cur_line_fnw,
                ):
                    return True
        if "\u2028" in masked_chunk or "\u2029" in masked_chunk:
            probe_flat, sm_flat, em_flat = _rg._prepare_silent_tag_probe(
                masked_chunk, line_seps_as_nl=False, keywords=("silent",)
            )
            if "<" in probe_flat and "silent" in probe_flat.lower():
                for m_un in _UNCLOSED_ANGLE_ENVELOPE_TAG_RE.finditer(probe_flat):
                    if (m_un.group("tag") or "").lower() == "silent":
                        if _rg._is_infix_lt_comparison(probe_flat, m_un.start(), m_un.end()):
                            continue
                        return True
                for m in _SILENT_ENVELOPE_TAG_RE.finditer(probe_flat):
                    if _rg._is_infix_lt_comparison(probe_flat, m.start(), m.end()) or _rg._is_pascal_generic_type_token(
                        probe_flat, m.start(), m.end()
                    ):
                        continue
                    orig_start = m.start() if sm_flat is None else sm_flat[m.start()]
                    orig_end = m.end() if em_flat is None else em_flat[m.end() - 1]
                    orig_tok = chunk[orig_start:orig_end]
                    if "\u2028" in orig_tok or "\u2029" in orig_tok:
                        return True
    return False


def _has_silent_bleed_remainder(text: str) -> bool:
    return bool(
        text
        and (
            _rg.is_silent_marker_only(text)
            or _rg.has_leading_silent_bleed(text, include_follow_repeat=True)
            or _rg.has_glued_control_bleed(text, include_follow_repeat=True)
            or _rg.is_blocked_outbound_control_message(text, privileged=False)
        )
    )


def parse_model_output(
    raw_text: Any,
    *,
    privileged: bool = False,
    allow_rich_markdown: Optional[bool] = None,
    is_ambient: bool = False,
    is_soft_call: bool = False,
    envelope_expected: bool = False,
    allow_lookup: bool = True,
    allow_follow_repeat: bool = False,
) -> OutboundDecision:
    """Single-pass structured outbound parser unifying V4 envelopes, lookups, and legacy reply_guard."""
    rich_md = bool(privileged if allow_rich_markdown is None else allow_rich_markdown)

    # Stage 0: NUL strip, bare-\r check/normalization, and thought leak stripping BEFORE envelope parsing
    raw = _rg._strip_stray_nuls(str(raw_text or "")).strip()
    if not raw or not _rg.strip_invisible_probe_chars(raw, fold_zs=True).strip():
        return OutboundDecision("silent", "", LookupBundle(), False, "empty")

    if _rg._has_bare_cr_split_control(raw, privileged=rich_md):
        return OutboundDecision("silent", "", LookupBundle(), False, "bare_cr_split_control")
    cur = _rg._normalize_bare_cr(raw) if not rich_md else raw

    # Inspect ALL <reply>...</reply> blocks BEFORE Stage 0 strips <thought>...</thought> so a thought/CoT
    # leak inside ANY <reply> block ALWAYS fails closed across ALL modes instead of executing directives!
    cached_reply_src = cur
    cached_reply_ex = _extract_reply_blocks_with_outside_ex(cur, preserve_quoted=rich_md)
    raw_reply_blocks = cached_reply_ex[0]
    if raw_reply_blocks:
        raw_multi_n = len(raw_reply_blocks) if len(raw_reply_blocks) > 1 else 0
        for rb in raw_reply_blocks:
            if _rg.has_thought_leak(rb, privileged=rich_md):
                return OutboundDecision(
                    "silent",
                    "",
                    LookupBundle(),
                    True,
                    "bleed_inside_reply",
                    is_quota_error=_rg.is_quota_error_text(rb),
                    multi_reply_count=raw_multi_n,
                )

    if _rg.has_thought_leak(cur, privileged=rich_md):
        cur = _rg.strip_thought_leaks(cur, privileged=rich_md)
        if not cur or not _rg.strip_invisible_probe_chars(cur, fold_zs=True).strip():
            return OutboundDecision("silent", "", LookupBundle(), False, "thought_leak")

    # Stage 0b: Fail-closed on ANY malformed / invisible-obfuscated / HTML-entity / unclosed
    # <lookup>, <reply>, or <silent> tag outside fences -> ZERO CoT leak, ZERO smuggled [[QQ:...]]
    # execution, ZERO NFKC resurrection of fullwidth ＜reply＞ / ＜lookup＞ / ＜silent/＞!
    has_malformed_reply, has_malformed_lookup, has_unclosed_silent = _detect_malformed_envelope_tags_outside_fences(cur)
    if has_malformed_lookup:
        return OutboundDecision("silent", "", LookupBundle(), True, "malformed_lookup_envelope")
    if has_unclosed_silent:
        return OutboundDecision("silent", "", LookupBundle(), True, "unclosed_silent_envelope")
    if has_malformed_reply:
        return OutboundDecision("silent", "", LookupBundle(), True, "unclosed_reply_envelope")

    # Stage 1: Upstream quota / error detection when no valid <reply> block is present
    if not rich_md:
        if cur is cached_reply_src:
            peek_blocks = cached_reply_ex[0]
        else:
            cached_reply_src = cur
            cached_reply_ex = _extract_reply_blocks_with_outside_ex(cur, preserve_quoted=False)
            peek_blocks = cached_reply_ex[0]
        if not peek_blocks:
            is_q = _rg.is_quota_error_text(cur)
            if is_q or _rg.is_upstream_error_text(cur):
                return OutboundDecision(
                    "upstream_error",
                    "",
                    LookupBundle(),
                    False,
                    "upstream_quota" if is_q else "upstream_error",
                    is_quota_error=is_q,
                )

    # Stage 2: <lookup>...</lookup> and unfenced whitelisted [[QQ:wiki|history|skill ...]] directives
    had_lookup_tag = _has_lookup_tag_outside_fences(cur)
    malformed_lookup = False
    if had_lookup_tag:
        stripped_lookup_cur, malformed_lookup = _strip_lookup_blocks_only_outside_fences_ex(
            cur, excuse_quoted_orphan=rich_md
        )
    else:
        stripped_lookup_cur = cur

    if malformed_lookup:
        return OutboundDecision("silent", "", LookupBundle(), True, "malformed_lookup_envelope")

    had_any_lookup_directive = had_lookup_tag or extract_whitelisted_lookups(cur).has_any

    if allow_lookup:
        bundle = extract_whitelisted_lookups(cur)
        if bundle.has_any:
            # Fail closed if an explicit <silent...> tag coexists anywhere outside fences
            # (e.g. "<silent/><lookup>[[QQ:wiki ...]]</lookup>" or "<lookup>...</lookup><silent/>")
            if _has_explicit_silent_tag_outside_fences(cur, rich_md=False):
                return OutboundDecision("silent", "", LookupBundle(), True, "bleed_silent_mixed")
            # Fail closed if non-lookup remainder contains silent marker / bleed / blocked control text
            # (e.g. "NO_REPLY [[QQ:wiki q=a]]" or "NO_REPLY The user doesn't need reply <lookup>[[QQ:wiki q=a]]</lookup>")
            rem_after_lookup = strip_lookup_blocks_outside_fences(cur).strip()
            if _has_silent_bleed_remainder(rem_after_lookup):
                return OutboundDecision("silent", "", LookupBundle(), had_lookup_tag, "bleed_silent_mixed")
            return OutboundDecision(
                "lookup",
                "",
                bundle,
                envelope_used=had_lookup_tag,
                reason="lookup",
            )
        if had_lookup_tag:
            # Discard non-whitelisted content inside <lookup>...</lookup>
            cur = stripped_lookup_cur.strip()
            if not cur:
                return OutboundDecision(
                    "silent",
                    "",
                    LookupBundle(),
                    True,
                    "empty_lookup",
                )
            if _has_silent_bleed_remainder(cur):
                return OutboundDecision("silent", "", LookupBundle(), True, "bleed_silent_mixed")
    else:
        cur = strip_lookup_blocks_outside_fences(
            stripped_lookup_cur, preserve_quoted_orphan=rich_md
        ).strip()
        if not cur:
            return OutboundDecision(
                "silent",
                "",
                LookupBundle(),
                had_lookup_tag,
                "lookup_stripped_empty",
            )
        if had_any_lookup_directive and _has_silent_bleed_remainder(cur):
            return OutboundDecision("silent", "", LookupBundle(), had_lookup_tag, "bleed_silent_mixed")

    # Stage 3: Strict ASCII <reply>...</reply> fenced-code-aware extraction
    if cur is cached_reply_src:
        blocks, outside_text, unclosed_reply, unclosed_reply_quoted = cached_reply_ex
    else:
        blocks, outside_text, unclosed_reply, unclosed_reply_quoted = _extract_reply_blocks_with_outside_ex(
            cur, preserve_quoted=rich_md
        )
    has_non_ws_outside = bool(outside_text.strip())

    if blocks:
        multi_reply_n = len(blocks) if len(blocks) > 1 else 0
        # Contradictory <silent...> outside <reply>...</reply> fails closed across ALL modes
        # (ambient, soft-call, direct, AND Admin DM rich_md=True)!
        if has_non_ws_outside and _has_explicit_silent_tag_outside_fences(outside_text, rich_md=False):
            reason = "ambiguous_envelope_ambient" if ((is_ambient or is_soft_call) and (not rich_md)) else "bleed_silent_mixed"
            return OutboundDecision("silent", "", LookupBundle(), True, reason, multi_reply_count=multi_reply_n)

        # In ambient/soft-call mode, multiple <reply> blocks or any non-whitespace outside text fails closed!
        if (is_ambient or is_soft_call) and (not rich_md) and (len(blocks) > 1 or has_non_ws_outside):
            return OutboundDecision(
                "silent",
                "",
                LookupBundle(),
                True,
                "ambiguous_envelope_ambient",
                multi_reply_count=multi_reply_n,
            )

        # Across ALL modes, if ANY <reply> block contains a silent tag or thought bleed, fail closed!
        cleaned_blocks: List[str] = []
        for rb in blocks:
            rb_inner = _strip_non_silent_envelope_tags_outside_fences(rb, preserve_quoted=rich_md)
            rb_inner = strip_lookup_blocks_outside_fences(rb_inner, preserve_quoted_orphan=rich_md).strip()
            if _has_explicit_silent_tag_outside_fences(rb_inner, rich_md=False) or _rg._has_unclosed_envelope_tag_outside_fences(rb_inner):
                return OutboundDecision(
                    "silent",
                    "",
                    LookupBundle(),
                    True,
                    "bleed_inside_reply",
                    multi_reply_count=multi_reply_n,
                )
            if _rg.has_thought_leak(rb_inner, privileged=rich_md):
                return OutboundDecision(
                    "silent",
                    "",
                    LookupBundle(),
                    True,
                    "bleed_inside_reply",
                    is_quota_error=_rg.is_quota_error_text(rb_inner),
                    multi_reply_count=multi_reply_n,
                )
            cleaned_blocks.append(rb_inner)

        inner = cleaned_blocks[-1] if (len(cleaned_blocks) > 1 or has_non_ws_outside) else cleaned_blocks[0]

        if (
            not inner
            or not _rg.strip_invisible_probe_chars(inner, fold_zs=True).strip()
            or _rg.is_silent_marker_only(inner)
        ):
            return OutboundDecision(
                "silent", "", LookupBundle(), True, "silent_inside_reply", multi_reply_count=multi_reply_n
            )

        if _rg.is_follow_repeat_only(inner):
            if allow_follow_repeat:
                return OutboundDecision(
                    "follow_repeat", inner, LookupBundle(), True, "envelope_follow_repeat", multi_reply_count=multi_reply_n
                )
            return OutboundDecision(
                "silent", "", LookupBundle(), True, "follow_repeat_inside_reply", multi_reply_count=multi_reply_n
            )

        if not rich_md:
            if (
                _has_explicit_silent_tag_outside_fences(inner, rich_md=False)
                or _rg.has_leading_silent_bleed(inner, include_follow_repeat=True)
                or _rg.has_glued_control_bleed(inner, include_follow_repeat=True)
                or _rg.has_thought_leak(inner, privileged=False)
                or _rg.is_upstream_error_text(inner)
            ):
                return OutboundDecision(
                    "silent",
                    "",
                    LookupBundle(),
                    True,
                    "bleed_inside_reply",
                    is_quota_error=_rg.is_quota_error_text(inner),
                    multi_reply_count=multi_reply_n,
                )
            insp_inner = _rg.inspect_model_reply(inner, privileged=False, allow_follow_repeat=allow_follow_repeat)
            if insp_inner.get("silent"):
                return OutboundDecision(
                    "silent",
                    "",
                    LookupBundle(),
                    True,
                    "bleed_inside_reply",
                    is_quota_error=bool(insp_inner.get("is_quota_error")),
                    multi_reply_count=multi_reply_n,
                )
            inner_clean = _rg.sanitize_outbound_prose(
                insp_inner.get("text") or inner,
                privileged=False,
                allow_follow_repeat=allow_follow_repeat,
            )
            inner_clean = _strip_non_silent_envelope_tags_outside_fences(inner_clean).strip()
            if not inner_clean or _rg.is_silent_marker_only(inner_clean):
                return OutboundDecision(
                    "silent", "", LookupBundle(), True, "silent_inside_reply", multi_reply_count=multi_reply_n
                )
            return OutboundDecision(
                "reply", inner_clean, LookupBundle(), True, "envelope_reply", multi_reply_count=multi_reply_n
            )

        # rich_md=True inside <reply>: unquoted silent tags already failed closed above
        inner_clean = _strip_non_silent_envelope_tags_outside_fences(inner, preserve_quoted=True).strip()
        inner_clean = _rg.strip_trailing_silent_tokens(inner_clean, privileged=True)
        if not inner_clean or _rg.is_silent_marker_only(inner_clean):
            return OutboundDecision(
                "silent", "", LookupBundle(), True, "silent_inside_reply", multi_reply_count=multi_reply_n
            )
        return OutboundDecision(
            "reply", inner_clean, LookupBundle(), True, "envelope_reply", multi_reply_count=multi_reply_n
        )

    # Stage 4: No valid <reply>...</reply> block present
    if malformed_lookup:
        return OutboundDecision("silent", "", LookupBundle(), True, "malformed_lookup_envelope")

    if _has_explicit_silent_tag_outside_fences(cur, rich_md=rich_md):
        return OutboundDecision("silent", "", LookupBundle(), True, "explicit_silent")

    if rich_md and _has_explicit_silent_tag_outside_fences(cur, rich_md=False):
        return OutboundDecision("silent", "", LookupBundle(), True, "bleed_silent_mixed")

    if unclosed_reply and not (rich_md and unclosed_reply_quoted):
        return OutboundDecision("silent", "", LookupBundle(), True, "unclosed_reply_envelope")

    if rich_md:
        cur = _strip_non_silent_envelope_tags_outside_fences(cur, preserve_quoted=True).strip()
    else:
        cur = strip_envelope_tags_outside_fences(cur).strip()

    if envelope_expected and (is_ambient or is_soft_call) and (not rich_md):
        return OutboundDecision("silent", "", LookupBundle(), False, "missing_envelope_ambient")

    if rich_md:
        if (
            not cur
            or not _rg.strip_invisible_probe_chars(cur, fold_zs=True).strip()
            or _rg.is_silent_marker_only(cur)
        ):
            return OutboundDecision("silent", "", LookupBundle(), False, "silent_marker" if cur else "empty")
        return OutboundDecision("reply", cur, LookupBundle(), False, "privileged_passthrough")

    # Legacy non-privileged fallback via reply_guard
    insp = _rg.inspect_model_reply(cur, privileged=False, allow_follow_repeat=allow_follow_repeat)
    if insp.get("is_upstream_error"):
        is_q = bool(insp.get("is_quota_error"))
        return OutboundDecision(
            "upstream_error",
            "",
            LookupBundle(),
            False,
            insp.get("reason") or ("upstream_quota" if is_q else "upstream_error"),
            is_quota_error=is_q,
        )
    if insp.get("silent"):
        return OutboundDecision("silent", "", LookupBundle(), False, insp.get("reason") or "silent_marker")

    out_text = str(insp.get("text") or "").strip()
    if allow_follow_repeat and _rg.is_follow_repeat_only(out_text):
        return OutboundDecision("follow_repeat", out_text, LookupBundle(), False, "follow_repeat")
    return OutboundDecision("reply", out_text, LookupBundle(), False, insp.get("reason") or "legacy_reply")
