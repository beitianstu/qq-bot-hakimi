"""Canonical multi-provider token usage normalization.

Single source of truth shared by ``token_usage.py``, ``agy_oneshot.py``,
and ``sticker_library.py``. Handles ACP/Gemini/Anthropic AND OpenAI
(``prompt_tokens`` / ``completion_tokens``) payloads consistently.
"""

from __future__ import annotations

import math
from typing import Any, Dict, Optional, Tuple


def normalize_usage(raw: Any) -> Optional[Dict[str, int]]:
    """Normalize raw usage dict into canonical snake_case non-negative ints.

    Returns ``None`` if ``raw`` is not a dict or contains none of the known
    token usage keys.
    """
    if not isinstance(raw, dict) or not raw:
        return None

    def _pick(*keys: str) -> Tuple[int, bool]:
        for k in keys:
            if k in raw and raw[k] is not None and not isinstance(raw[k], bool):
                try:
                    fval = float(raw[k])
                    if not math.isfinite(fval):
                        continue
                    n = int(fval)
                    return (n if n >= 0 else 0), True
                except (TypeError, ValueError, OverflowError):
                    continue
        return 0, False

    inp, has_inp = _pick(
        "inputTokens",
        "input_tokens",
        "promptTokenCount",
        "prompt_tokens",
    )
    cached_read, has_cr = _pick(
        "cachedReadTokens",
        "cache_read_tokens",
        "cached_read_tokens",
        "cachedContentTokenCount",
    )
    cached_write, has_cw = _pick(
        "cachedWriteTokens",
        "cache_write_tokens",
        "cached_write_tokens",
    )
    out, has_out = _pick(
        "outputTokens",
        "output_tokens",
        "candidatesTokenCount",
        "completion_tokens",
    )
    thought, has_th = _pick(
        "thoughtTokens",
        "thinking_tokens",
        "thought_tokens",
        "thoughtsTokenCount",
    )
    total, has_tot = _pick("totalTokens", "total_tokens", "totalTokenCount")

    if not any((has_inp, has_cr, has_cw, has_out, has_th, has_tot)):
        return None

    summed = inp + cached_read + cached_write + out + thought
    if total <= 0:
        total = summed
    return {
        "input_tokens": inp,
        "cached_read_tokens": cached_read,
        "cached_write_tokens": cached_write,
        "output_tokens": out,
        "thought_tokens": thought,
        "total_tokens": total,
    }
