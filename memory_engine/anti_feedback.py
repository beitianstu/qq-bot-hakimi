#!/usr/bin/env python3
"""Deterministic anti-feedback firewall, causal taint tracking, and tombstone checks.

Pure Python 3.9+ standard library only. Keeps `consolidate.py` concise by isolating:
  1. Pragmatic-mode gating & QQ sarcasm/joke cue detection
  2. Normalized multi-span `evidence_spans` verification (supports multi-bubble QQ splits)
  3. Proposition-level causal taint + information-gain gate (blocks play-along & group-member
     echo laundering while preserving genuine answers to open bot questions)
  4. Deterministic provenance-capped confidence calculation (independent sessions only)
  5. Epoch-scoped false-claim tombstones (blocks historical replay/resurrection while
     allowing later spontaneous real-life changes)
  6. Consecutive repeat-chain folding for bursty QQ group windows
"""

from __future__ import annotations

import re
import sqlite3
import unicodedata
from typing import Any

from . import db, tokenizer

# ---------------------------------------------------------------------------
# Constants & Canonical Vocabularies
# ---------------------------------------------------------------------------

PRAGMATIC_MODES: frozenset[str] = frozenset(
    {
        "literal_assertion",
        "explicit_correction",
        "joke_sarcasm",
        "hypothetical",
        "roleplay",
        "quote_of_other",
        "emotional_vent",
        "polite_ack",
    }
)

BLOCKED_STABLE_PRAGMATICS: frozenset[str] = frozenset(
    {
        "joke_sarcasm",
        "hypothetical",
        "roleplay",
        "quote_of_other",
        "emotional_vent",
        "polite_ack",
    }
)

VALID_POLARITIES: frozenset[str] = frozenset(
    {"affirmative", "negative", "avoid", "allergy"}
)

VALID_DISCLOSURE_POLICIES: frozenset[str] = frozenset(
    {"normal", "implicit_only", "on_request_only"}
)

TIER_CAPS: dict[str, float] = {
    "model_inferred": 0.50,
    "reactive_to_bot": 0.50,
    "group_observed": 0.65,
    "bot_commitment": 0.80,
    "shared_lore": 0.80,
    "bot_open_qa": 0.88,
    "user_spontaneous": 0.92,
    "legacy_v3": 0.90,
    "human_curator": 1.00,
}

TIER_BASES: dict[str, float] = {
    "model_inferred": 0.45,
    "reactive_to_bot": 0.40,
    "group_observed": 0.58,
    "bot_commitment": 0.72,
    "shared_lore": 0.72,
    "bot_open_qa": 0.76,
    "user_spontaneous": 0.78,
    "legacy_v3": 0.80,
    "human_curator": 1.00,
}

# Pragmatic / sarcasm cues in Chinese QQ chat (conservative to avoid false positives)
_SARCASM_CUE_RE = re.compile(
    r"(?:\[(?:表情|face)[:：]\s*(?:狗头|斜眼笑|滑稽|偷笑|捂脸|doge)\]"
    r"|(?<!别人)(?<!人家)开个?玩笑|逗你玩|愚人节|骗你的|瞎说的|反话|玩梗|(?<![A-Za-z])/s(?![A-Za-z]))",
    re.IGNORECASE,
)

_POLITE_ACK_RE = re.compile(
    r"^(?:嗯+|哦+|好[的呀啊吧哦]?|对+[啊呀的]?|是的[呀啊吧]?|没错|差不多[吧呀]?|"
    r"确实[啊呀吧]?|哈哈+[对是]?|笑死|确实如此|可以[的呀吧]?|行[啊吧]?|"
    r"ok|okay|yes|yeah|yep|haha+)[!！。.~～?？\s]*$",
    re.IGNORECASE,
)

_OPEN_QUESTION_RE = re.compile(
    r"(?:[?？]$|(?:吗|呢|什么|哪里|哪儿|怎么|有没有|喜不喜欢|爱不爱|要不要|是不是|多久|几岁|做什么|养.*吗|吃.*吗)[?？]?)"
)

_SPAN_STRIP_RE = re.compile(r"[\s\W_]+", re.UNICODE)


# ---------------------------------------------------------------------------
# 1. Pragmatic Gate & Text Normalization
# ---------------------------------------------------------------------------

def normalize_pragmatic_mode(val: Any) -> str:
    s = str(val or "").strip().lower()
    return s if s in PRAGMATIC_MODES else ""


def normalize_polarity(val: Any, text: str = "") -> str:
    s = str(val or "").strip().lower()
    if s in VALID_POLARITIES:
        return s
    t = str(text or "")
    if "过敏" in t:
        return "allergy"
    if re.search(r"(?:不吃|不喝|不喜欢|讨厌|忌口|戒了|戒掉|绝不|从不|拒绝)", t):
        return "avoid"
    if re.search(r"(?:不是|没有|不再|没养|不住)", t):
        return "negative"
    return "affirmative"


def normalize_disclosure_policy(val: Any, text: str = "", polarity: str = "") -> str:
    s = str(val or "").strip().lower()
    if s in VALID_DISCLOSURE_POLICIES:
        return s
    if polarity == "allergy" or "过敏" in str(text or ""):
        return "implicit_only"
    return "normal"


def detect_sarcasm_cue(text: str) -> bool:
    if not text:
        return False
    return bool(_SARCASM_CUE_RE.search(str(text)))


def is_polite_ack(text: str) -> bool:
    s = str(text or "").strip()
    if not s:
        return True
    return len(s) <= 18 and bool(_POLITE_ACK_RE.match(s))


def normalize_for_span(text: str) -> str:
    if not text:
        return ""
    norm = unicodedata.normalize("NFKC", str(text)).lower()
    return _SPAN_STRIP_RE.sub("", norm)


def is_pragmatic_blocked(pragmatic_mode: str, kind: str) -> bool:
    """Block non-literal pragmatic modes from creating/reinforcing factual memories.

    Shared `joke` memories are explicitly allowed for `joke_sarcasm` / `roleplay` so
    co-created inside jokes survive without polluting `stable` facts.
    """
    pm = normalize_pragmatic_mode(pragmatic_mode)
    if not pm:
        return False
    k = str(kind or "stable").strip().lower()
    if k == "joke" and pm in ("joke_sarcasm", "roleplay"):
        return False
    return pm in BLOCKED_STABLE_PRAGMATICS


# ---------------------------------------------------------------------------
# 2. Multi-Span Verbatim Evidence Verification
# ---------------------------------------------------------------------------

def verify_evidence_spans(
    spans: Any,
    messages_by_id: dict[int, dict[str, Any]],
    owner_uid: str,
    *,
    bot_qq: str = "",
) -> dict[str, Any]:
    """Verify 1-3 LLM-cited `{msg_id, quote}` spans against raw messages.

    - If `spans` is empty/absent -> `provided=False, verified=True` (backwards-compatible
      fallback to window-level user messages).
    - If `spans` IS provided -> at least one span must verify as a normalized substring of
      a real non-bot user message in `messages_by_id`; otherwise `verified=False`.
    """
    if not isinstance(spans, list) or not spans:
        return {
            "provided": False,
            "verified": True,
            "event_ids": [],
            "cited_msgs": [],
            "is_self_disclosure": False,
            "has_sarcasm_cue": False,
            "max_ts": 0,
        }

    verified_msgs: list[dict[str, Any]] = []
    seen_ids: set[int] = set()
    event_ids: list[str] = []
    norm_owner = db.sanitize_uid(owner_uid)

    for entry in spans[:5]:
        if not isinstance(entry, dict):
            continue
        raw_mid = entry.get("msg_id")
        if isinstance(raw_mid, str):
            raw_mid = raw_mid.strip().lstrip("#")
        try:
            mid = int(raw_mid)
        except (TypeError, ValueError):
            continue
        msg = messages_by_id.get(mid)
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "user").strip().lower()
        sender_uid = db.sanitize_uid(msg.get("sender_uid"))
        if role != "user" or sender_uid.lower() == "bot" or (bot_qq and sender_uid == bot_qq):
            continue
        quote = str(entry.get("quote") or "").strip()
        msg_text = str(msg.get("text") or "")
        if quote:
            q_norm = normalize_for_span(quote)
            m_norm = normalize_for_span(msg_text)
            if len(q_norm) < 2 or q_norm not in m_norm:
                continue
        if mid not in seen_ids:
            seen_ids.add(mid)
            verified_msgs.append(msg)
            ev = str(msg.get("event_uid") or "").strip() or f"raw:{mid}"
            if ev not in event_ids:
                event_ids.append(ev)

    if not verified_msgs:
        return {
            "provided": True,
            "verified": False,
            "event_ids": [],
            "cited_msgs": [],
            "is_self_disclosure": False,
            "has_sarcasm_cue": False,
            "max_ts": 0,
        }

    is_self = bool(
        norm_owner and any(db.sanitize_uid(m.get("sender_uid")) == norm_owner for m in verified_msgs)
    )
    has_sarc = any(detect_sarcasm_cue(str(m.get("text") or "")) for m in verified_msgs)
    max_ts = max((db.parse_ts(m.get("ts"), 0) for m in verified_msgs), default=0)
    return {
        "provided": True,
        "verified": True,
        "event_ids": sorted(event_ids),
        "cited_msgs": verified_msgs,
        "is_self_disclosure": is_self,
        "has_sarcasm_cue": has_sarc,
        "max_ts": max_ts,
    }


# ---------------------------------------------------------------------------
# 3. Proposition-Level Causal Taint & Information-Gain Gate
# ---------------------------------------------------------------------------

def _content_terms(text: str) -> set[str]:
    info = tokenizer.extract_content_terms(str(text or ""))
    out = set(info.get("ascii_terms") or ())
    out.update(info.get("proper_terms") or ())
    out.update(info.get("cjk_bigrams") or ())
    return {t.lower() for t in out if t and len(t.strip()) >= 2}


_FILLER_STRIP_RE = re.compile(
    r"(?:哈哈+|嘻嘻+|嘿嘿+|对啊|对呀|对对对|是的|确实如此|确实|真的|差不多|嗯+|哦+|"
    r"好吧|好的|笑死|没毛病|妥妥的|太对了|说得对|也是|就是|那可不|可不是|啊|呀|吧|呢|嘛|啦|咯)"
)
_ASCII_WORD_RE = re.compile(r"[a-z0-9_+#.-]{2,}", re.IGNORECASE)
_CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff]")


def _candidate_grounded_novel_units(
    owner_text: str,
    candidate_text: str,
    prior_claim_text: str,
) -> int:
    """Count genuine new factual units (ASCII tokens + CJK chars) that appear in BOTH
    the filler-stripped user utterance AND the candidate fact, yet were ABSENT from
    the prior external claim.

    Immune to CJK boundary-bigram noise (e.g. '对啊十只猫' / '啊十') and irrelevant
    play-along banter ('工资都不够买猫粮') when the candidate fact itself only echoes
    the prior external claim ('养十只猫').
    """
    owner_clean = _FILLER_STRIP_RE.sub("", str(owner_text or "")).lower()
    cand_clean = _FILLER_STRIP_RE.sub("", str(candidate_text or "")).lower()
    prior_clean = str(prior_claim_text or "").lower()

    prior_cjk = set(_CJK_CHAR_RE.findall(prior_clean))
    prior_ascii = set(_ASCII_WORD_RE.findall(prior_clean))

    owner_cjk = set(_CJK_CHAR_RE.findall(owner_clean))
    cand_cjk = set(_CJK_CHAR_RE.findall(cand_clean))
    novel_cjk = (owner_cjk & cand_cjk) - prior_cjk

    owner_ascii = set(_ASCII_WORD_RE.findall(owner_clean))
    cand_ascii = set(_ASCII_WORD_RE.findall(cand_clean))
    novel_ascii = (owner_ascii & cand_ascii) - prior_ascii

    return len(novel_cjk) + len(novel_ascii) * 2


def is_bot_open_question(bot_text: str, candidate_terms: set[str]) -> bool:
    """Return True if `bot_text` asks an open question without asserting candidate values."""
    bt = str(bot_text or "").strip()
    if not bt or not _OPEN_QUESTION_RE.search(bt):
        return False
    bot_terms = _content_terms(bt)
    if not candidate_terms:
        return True
    overlap = len(bot_terms & candidate_terms) / max(1, len(candidate_terms))
    # Open question shares topic terms at most loosely (<0.55); high overlap means leading claim
    return overlap < 0.55


def classify_causal_origin(
    *,
    candidate_text: str,
    owner_uid: str,
    pragmatic_mode: str,
    cited_msgs: list[dict[str, Any]],
    window_messages: list[dict[str, Any]],
    recent_recalled_texts: list[str],
    recent_external_msgs: list[dict[str, Any]],
    kind: str = "stable",
) -> dict[str, Any]:
    """Classify causal origin and block play-along / transitive echo laundering.

    Returns `{origin, tainted_echo, independent_for_boost, reason}`.
    """
    norm_owner = db.sanitize_uid(owner_uid)
    cand_terms = _content_terms(candidate_text)
    pm = normalize_pragmatic_mode(pragmatic_mode)

    # Identify owner messages that support this op (explicit spans first, else owner msgs in window)
    owner_msgs = [
        m for m in (cited_msgs or [])
        if str(m.get("role") or "user").lower() == "user"
        and norm_owner
        and db.sanitize_uid(m.get("sender_uid")) == norm_owner
    ]
    if not owner_msgs and not cited_msgs:
        owner_msgs = [
            m for m in (window_messages or [])
            if str(m.get("role") or "user").lower() == "user"
            and norm_owner
            and db.sanitize_uid(m.get("sender_uid")) == norm_owner
        ]

    # Third-party observation (group member A talks about owner B)
    if cited_msgs and norm_owner and not owner_msgs:
        return {
            "origin": "group_observed",
            "tainted_echo": False,
            "independent_for_boost": False,
            "reason": "third_party_speaker",
        }

    if not owner_msgs:
        return {
            "origin": "group_observed" if not norm_owner else "model_inferred",
            "tainted_echo": False,
            "independent_for_boost": False,
            "reason": "no_owner_utterance",
        }

    first_owner_ts = min((db.parse_ts(m.get("ts"), 0) for m in owner_msgs), default=0)
    first_owner_id = min((int(m.get("id") or 0) for m in owner_msgs), default=0)
    owner_combined_text = " ".join(str(m.get("text") or "") for m in owner_msgs).strip()
    owner_terms = _content_terms(owner_combined_text)

    # Check if this proposition was already injected into the session via recall_traces / wiki
    hit_recalled = False
    for rtxt in recent_recalled_texts or ():
        r_terms = _content_terms(rtxt)
        if cand_terms and r_terms:
            ov = len(cand_terms & r_terms) / max(1, min(len(cand_terms), len(r_terms)))
            if ov >= 0.55 or tokenizer.text_similarity(candidate_text, rtxt) >= 0.65:
                hit_recalled = True
                break

    # Check prior assistant or other-member messages BEFORE the owner's utterance
    prior_claim_texts: list[str] = []
    hit_external_claim = False
    hit_open_question = False
    for ext in recent_external_msgs or ():
        ext_role = str(ext.get("role") or "user").strip().lower()
        ext_uid = db.sanitize_uid(ext.get("sender_uid"))
        if ext_role == "user" and norm_owner and ext_uid == norm_owner:
            continue
        ext_ts = db.parse_ts(ext.get("ts"), 0)
        ext_id = int(ext.get("id") or 0)
        is_prior = (ext_id > 0 and first_owner_id > 0 and ext_id < first_owner_id) or (
            ext_ts > 0 and first_owner_ts > 0 and ext_ts < first_owner_ts
        )
        if not is_prior:
            continue
        ext_text = str(ext.get("text") or "")
        if not ext_text:
            continue
        if ext_role == "assistant" and is_bot_open_question(ext_text, cand_terms):
            hit_open_question = True
            continue
        ext_terms = _content_terms(ext_text)
        if not cand_terms or not ext_terms:
            continue
        denom = max(1, min(len(cand_terms), len(ext_terms)) if len(ext_terms) >= 3 else len(cand_terms))
        ov = len(cand_terms & ext_terms) / denom
        if ov >= 0.50 or tokenizer.text_similarity(candidate_text, ext_text) >= 0.60:
            hit_external_claim = True
            prior_claim_texts.append(ext_text)

    if hit_external_claim:
        # Information-gain gate: require genuine new factual units grounded in BOTH
        # the stripped user utterance AND the candidate fact (absent from prior claim).
        novel_units = _candidate_grounded_novel_units(
            owner_combined_text,
            candidate_text,
            " ".join(prior_claim_texts),
        )
        if pm == "explicit_correction":
            return {
                "origin": "user_spontaneous",
                "tainted_echo": False,
                "independent_for_boost": False,
                "reason": "explicit_correction_override",
            }
        if is_polite_ack(owner_combined_text) or novel_units < 2:
            return {
                "origin": "reactive_to_bot",
                "tainted_echo": True,
                "independent_for_boost": False,
                "reason": "low_info_echo_of_external_claim",
            }
        # User supplied substantial new concrete facts beyond the prior claim
        return {
            "origin": "bot_open_qa",
            "tainted_echo": False,
            "independent_for_boost": False,
            "reason": "reactive_with_info_gain",
        }

    if hit_recalled:
        # Already surfaced in this chat's recent recall/wiki -> do not double-boost confidence
        if is_polite_ack(owner_combined_text):
            return {
                "origin": "reactive_to_bot",
                "tainted_echo": True,
                "independent_for_boost": False,
                "reason": "ack_of_injected_memory",
            }
        return {
            "origin": "bot_open_qa" if hit_open_question else "user_spontaneous",
            "tainted_echo": False,
            "independent_for_boost": False,
            "reason": "already_injected_in_session",
        }

    if hit_open_question:
        return {
            "origin": "bot_open_qa",
            "tainted_echo": False,
            "independent_for_boost": True,
            "reason": "answered_open_question",
        }

    origin = "shared_lore" if str(kind or "").lower() == "joke" else "user_spontaneous"
    return {
        "origin": origin,
        "tainted_echo": False,
        "independent_for_boost": True,
        "reason": "spontaneous_user",
    }


# ---------------------------------------------------------------------------
# 4. Deterministic Provenance-Capped Confidence
# ---------------------------------------------------------------------------

def compute_capped_confidence(
    evidence_origin: str,
    provenance: str,
    distinct_sessions: list[str] | None,
) -> float:
    """Deterministic provenance-capped confidence: single-session repeats never inflate."""
    origin = str(evidence_origin or "user_spontaneous").strip().lower()
    prov = str(provenance or "user_stated").strip().lower()
    if prov == "model_inferred":
        origin = "model_inferred"
    cap = TIER_CAPS.get(origin, 0.85)
    base = TIER_BASES.get(origin, 0.78)
    n_sessions = max(1, len({str(s).strip() for s in (distinct_sessions or []) if str(s).strip()}))
    return round(min(cap, base + 0.06 * (n_sessions - 1)), 4)


# ---------------------------------------------------------------------------
# 5. Epoch-Scoped False-Claim Tombstones
# ---------------------------------------------------------------------------

def record_false_claim_tombstone(
    conn: sqlite3.Connection,
    *,
    scope: str,
    owner_uid: str,
    group_id: str,
    fact_key: str,
    text: str,
    retracted_at_ts: int,
    cause_event_uid: str = "",
    reason: str = "user_denied_false_claim",
    now: int | None = None,
) -> int:
    norm_txt = normalize_for_span(text)
    if not norm_txt and not fact_key:
        return 0
    cur_ts = db.now_ts() if now is None else int(now)
    cur = conn.execute(
        "INSERT INTO memory_tombstones("
        "scope, owner_uid, group_id, fact_key, normalized_text, retracted_at_ts, "
        "cause_event_uid, reason, created_at"
        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            str(scope or ""),
            db.sanitize_uid(owner_uid),
            db.sanitize_uid(group_id),
            str(fact_key or "").strip(),
            norm_txt[:240],
            int(retracted_at_ts or cur_ts),
            str(cause_event_uid or "")[:64],
            str(reason or "")[:80],
            cur_ts,
        ),
    )
    return int(cur.lastrowid or 0)


def check_tombstone_block(
    conn: sqlite3.Connection,
    *,
    scope: str,
    owner_uid: str,
    group_id: str,
    fact_key: str,
    text: str,
    event_ts: int,
    evidence_origin: str,
    pragmatic_mode: str = "",
) -> dict[str, Any] | None:
    """Return block info dict if a matching epoch-scoped tombstone blocks this write, else None.

    - For `event_ts <= retracted_at_ts`: ALWAYS blocks (kills replay/overlap resurrection 100%).
    - For `event_ts > retracted_at_ts`: blocks low-trust origins (`model_inferred`,
      `reactive_to_bot`, `group_observed`), while allowing fresh explicit `user_spontaneous`
      self-disclosures so real-life changes later on are never permanently locked out.
    """
    rows = conn.execute(
        "SELECT id, fact_key, normalized_text, retracted_at_ts, reason "
        "FROM memory_tombstones "
        "WHERE scope = ? AND owner_uid = ? AND group_id = ? "
        "ORDER BY retracted_at_ts DESC LIMIT 50",
        (str(scope or ""), db.sanitize_uid(owner_uid), db.sanitize_uid(group_id)),
    ).fetchall()
    if not rows:
        return None

    cand_norm = normalize_for_span(text)
    cand_fk = str(fact_key or "").strip()
    origin = str(evidence_origin or "").strip().lower()
    pm = normalize_pragmatic_mode(pragmatic_mode)

    for row in rows:
        t_fk = str(row["fact_key"] or "").strip()
        t_norm = str(row["normalized_text"] or "").strip()
        t_ts = int(row["retracted_at_ts"] or 0)
        matched = False
        if cand_fk and t_fk and cand_fk == t_fk and (
            not t_norm or tokenizer.text_similarity(cand_norm, t_norm) >= 0.55
        ):
            matched = True
        elif cand_norm and t_norm and (
            cand_norm == t_norm or tokenizer.text_similarity(cand_norm, t_norm) >= 0.72
        ):
            matched = True
        if not matched:
            continue

        if int(event_ts or 0) <= t_ts:
            return {
                "tombstone_id": int(row["id"]),
                "retracted_at_ts": t_ts,
                "reason": "tombstone_historical_block",
            }
        # Newer than retraction: block low-trust echoes, allow explicit fresh user self-disclosure
        if origin in ("model_inferred", "reactive_to_bot", "group_observed"):
            return {
                "tombstone_id": int(row["id"]),
                "retracted_at_ts": t_ts,
                "reason": "tombstone_low_trust_block",
            }
        if pm and pm not in ("literal_assertion", "explicit_correction"):
            return {
                "tombstone_id": int(row["id"]),
                "retracted_at_ts": t_ts,
                "reason": "tombstone_non_literal_block",
            }
    return None


# ---------------------------------------------------------------------------
# 6. Group Repeat-Chain Pre-Folding (Anti-Spam Flood)
# ---------------------------------------------------------------------------

def collapse_repeat_chain_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse runs of >=3 consecutive identical normalized user messages in a prompt batch.

    Preserves the first occurrence (with a compact repeat count hint) and never mutates
    the underlying `raw_messages` records.
    """
    if not messages or len(messages) < 3:
        return list(messages or ())
    out: list[dict[str, Any]] = []
    idx = 0
    n = len(messages)
    while idx < n:
        cur = messages[idx]
        if not isinstance(cur, dict) or str(cur.get("role") or "user").lower() != "user":
            out.append(cur)
            idx += 1
            continue
        cur_norm = normalize_for_span(str(cur.get("text") or ""))
        if not cur_norm or len(cur_norm) > 60:
            out.append(cur)
            idx += 1
            continue
        run_end = idx + 1
        while run_end < n:
            nxt = messages[run_end]
            if not isinstance(nxt, dict) or str(nxt.get("role") or "user").lower() != "user":
                break
            if normalize_for_span(str(nxt.get("text") or "")) != cur_norm:
                break
            run_end += 1
        run_len = run_end - idx
        if run_len >= 3:
            folded = dict(cur)
            folded["text"] = f"{str(cur.get('text') or '').strip()}（群内连续复读×{run_len}）"
            out.append(folded)
        else:
            out.extend(messages[idx:run_end])
        idx = run_end
    return out


__all__ = [
    "BLOCKED_STABLE_PRAGMATICS",
    "PRAGMATIC_MODES",
    "TIER_BASES",
    "TIER_CAPS",
    "VALID_DISCLOSURE_POLICIES",
    "VALID_POLARITIES",
    "check_tombstone_block",
    "classify_causal_origin",
    "collapse_repeat_chain_messages",
    "compute_capped_confidence",
    "detect_sarcasm_cue",
    "is_bot_open_question",
    "is_polite_ack",
    "is_pragmatic_blocked",
    "normalize_disclosure_policy",
    "normalize_for_span",
    "normalize_polarity",
    "normalize_pragmatic_mode",
    "record_false_claim_tombstone",
    "verify_evidence_spans",
]
