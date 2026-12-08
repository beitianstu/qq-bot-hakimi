"""Pure extraction of private model reply trailers."""

from __future__ import annotations

import re

MOOD_DIRECTIVE_RE = re.compile(r"\[\[\s*MOOD\s*:\s*([^\]]*)\]\]", re.IGNORECASE)
IMG_MEM_DIRECTIVE_RE = re.compile(r"\[\[\s*IMG_MEM\s*:\s*([^\]]*)\]\]", re.IGNORECASE)
HIDDEN_META_TAG_RE = re.compile(r"\[\[\s*(?:MOOD|IMG_MEM)\s*:[^\]]*\]\]", re.IGNORECASE)


def strip_hidden_meta_tags(text: str) -> str:
    """Remove all [[MOOD:...]] / [[IMG_MEM:...]] tags from outbound text."""
    if not text:
        return ""
    cleaned = HIDDEN_META_TAG_RE.sub("", str(text))
    cleaned = re.sub(r"[ \t]+\n", "\n", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def split_hidden_meta(text: str) -> tuple[str, list[str], list[str], bool]:
    """Remove hidden tags and a repeated reply after its first mood trailer."""
    deduped = False
    mood_iters = list(MOOD_DIRECTIVE_RE.finditer(text))
    if len(mood_iters) >= 2:
        prefix = text[: mood_iters[0].start()]
        between = text[mood_iters[0].end() : mood_iters[1].start()]
        if prefix.strip() and "\n" in between and not between.lstrip().startswith("||"):
            text = text[: mood_iters[0].end()]
            mood_matches = [mood_iters[0].group(1)]
            deduped = True
        else:
            mood_matches = [m.group(1) for m in mood_iters]
    else:
        mood_matches = [m.group(1) for m in mood_iters]
    img_matches = IMG_MEM_DIRECTIVE_RE.findall(text)
    cleaned = strip_hidden_meta_tags(text)

    return cleaned, mood_matches, img_matches, deduped


