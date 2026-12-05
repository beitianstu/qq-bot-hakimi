#!/usr/bin/env python3
"""Deterministic anti-feedback firewall, causal taint tracking, and tombstone checks.

Pure Python 3.9+ standard library only. Keeps `consolidate.py` lean by isolating:
  1. Pragmatic-mode gating & QQ sarcasm/face cue detection
  2. Normalized multi-span `evidence_spans` verification (handles QQ multi-bubble & repeat-folded lines)
  3. Proposition-level causal taint + candidate-grounded information-gain gate
  4. Deterministic provenance-capped confidence calculation (independent sessions only)
  5. Epoch-scoped false-claim tombstones (blocks historical replay, allows fresh real-life changes)
  6. Consecutive repeat-chain pre-folding for bursty QQ group windows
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

VALID_DISCLOSURE_POLICIES: frozenset[str] = frozenset(
    {"normal", "implicit_only", "on_request_only"}
)

TIER_CAPS: dict[str, float] = {
    "model_inferred": 0.50,
    "reactive_to_bot": 0.50,
    "group_observed": 0.65,
    "shared_lore": 0.80,
    "bot_open_qa": 0.88,
    "user_spontaneous": 0.92,
    "legacy_v3": 0.90,
}

TIER_BASES: dict[str, float] = {
    "model_inferred": 0.45,
    "reactive_to_bot": 0.40,
    "group_observed": 0.58,
    "shared_lore": 0.72,
    "bot_open_qa": 0.76,
    "user_spontaneous": 0.78,
    "legacy_v3": 0.80,
}

# Tight window (seconds) for third-party group-member echo checks (prevents blocking "Me too!" hours later)
GROUP_PEER_TAINT_WINDOW_SECS = 180

_SARCASM_CUE_RE = re.compile(
    r"(?:\[(?:表情|face)[:：]\s*/?(?:狗头|汪汪|斜眼笑|滑稽|偷笑|捂脸|doge)\]"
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

_FIRST_PERSON_SELF_RE = re.compile(r"(?:我|俺|本人|自己)")
_REPEAT_FOLD_SUFFIX_RE = re.compile(r"（群内连续复读×\d+）")
_SPAN_STRIP_RE = re.compile(r"[\s\W_]+", re.UNICODE)

_FILLER_STRIP_RE = re.compile(
    r"(?:哈哈+|嘻嘻+|嘿嘿+|对啊|对呀|对对对|是的|确实如此|确实|真的|差不多|嗯+|哦+|"
    r"好吧|好的|笑死|没毛病|妥妥的|太对了|说得对|也是|就是|那可不|可不是|啊|呀|吧|呢|嘛|啦|咯)"
)
_ASCII_WORD_RE = re.compile(r"[a-z0-9_+#.-]{2,}", re.IGNORECASE)
_CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff]")


# ---------------------------------------------------------------------------
# 1. Pragmatic Gate & Text Normalization
# ---------------------------------------------------------------------------

def normalize_pragmatic_mode(val: Any) -> str:
    s = str(val or "").strip().lower()
    return s if s in PRAGMATIC_MODES else ""


def normalize_disclosure_policy(val: Any, text: str = "") -> str:
    s = str(val or "").strip().lower()
    if s in VALID_DISCLOSURE_POLICIES:
        return s
    if "过敏" in str(text or ""):
        return "implicit_only"
    return "normal"


def detect_sarcasm_cue(text: str) -> bool:
    return bool(text and _SARCASM_CUE_RE.search(str(text)))


def is_polite_ack(text: str) -> bool:
    s = str(text or "").strip()
    return (not s) or (len(s) <= 18 and bool(_POLITE_ACK_RE.match(s)))


def normalize_for_span(text: str) -> str:
    if not text:
        return ""
    stripped = _REPEAT_FOLD_SUFFIX_RE.sub("", str(text))
    norm = unicodedata.normalize("NFKC", stripped).lower()
    return _SPAN_STRIP_RE.sub("", norm)


def is_pragmatic_blocked(pragmatic_mode: str, kind: str) -> bool:
    """Block non-literal pragmatic modes from creating/reinforcing factual memories."""
    pm = normalize_pragmatic_mode(pragmatic_mode)
    if not pm:
        return False
    if str(kind or "stable").strip().lower() == "joke" and pm in ("joke_sarcasm", "roleplay"):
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
    """Verify 1-5 LLM-cited `{msg_id, quote}` spans against raw messages."""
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
        if quote:
            q_norm = normalize_for_span(quote)
            m_norm = normalize_for_span(str(msg.get("text") or ""))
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
# 3. Proposition-Level Causal Taint & Candidate-Grounded Information-Gain Gate
# ---------------------------------------------------------------------------

def _content_terms(text: str) -> set[str]:
    info = tokenizer.extract_content_terms(str(text or ""))
    out = set(info.get("ascii_terms") or ())
    out.update(info.get("proper_terms") or ())
    out.update(info.get("cjk_bigrams") or ())
    return {t.lower() for t in out if t and len(t.strip()) >= 2}


def _candidate_grounded_novel_units(
    owner_text: str,
    candidate_text: str,
    prior_claim_text: str,
) -> int:
    """Count genuine new factual units appearing in BOTH stripped user text and candidate
    fact while absent from the prior external claim (immune to CJK boundary-bigram noise).
    """
    owner_clean = _FILLER_STRIP_RE.sub("", str(owner_text or "")).lower()
    cand_clean = _FILLER_STRIP_RE.sub("", str(candidate_text or "")).lower()
    prior_clean = str(prior_claim_text or "").lower()

    novel_cjk = (set(_CJK_CHAR_RE.findall(owner_clean)) & set(_CJK_CHAR_RE.findall(cand_clean))) - set(
        _CJK_CHAR_RE.findall(prior_clean)
    )
    novel_ascii = (
        set(_ASCII_WORD_RE.findall(owner_clean)) & set(_ASCII_WORD_RE.findall(cand_clean))
    ) - set(_ASCII_WORD_RE.findall(prior_clean))
    return len(novel_cjk) + len(novel_ascii) * 2


def is_bot_open_question(bot_text: str, candidate_terms: set[str]) -> bool:
    """Return True if `bot_text` asks an open question without asserting candidate values."""
    bt = str(bot_text or "").strip()
    if not bt or not _OPEN_QUESTION_RE.search(bt):
        return False
    if not candidate_terms:
        return True
    bot_terms = _content_terms(bt)
    overlap = len(bot_terms & candidate_terms) / max(1, len(candidate_terms))
    return overlap < 0.55


def classify_causal_origin(
    *,
    candidate_text: str,
    owner_uid: str,
    pragmatic_mode: str,
    cited_msgs: list[dict[str, Any]],
    window_messages: list[dict[str, Any]],
    recent_recalled: list[tuple[int, str]] | list[str],
    recent_external_msgs: list[dict[str, Any]],
    kind: str = "stable",
    bot_qq: str = "",
) -> dict[str, Any]:
    """Classify causal origin and block play-along / transitive echo laundering.

    Handles both per-user facts (`owner_uid != ""`) and `group_event` (`owner_uid == ""`).
    """
    norm_owner = db.sanitize_uid(owner_uid)
    cand_terms = _content_terms(candidate_text)
    pm = normalize_pragmatic_mode(pragmatic_mode)

    def _is_non_bot_user(m: dict[str, Any]) -> bool:
        if str(m.get("role") or "user").strip().lower() != "user":
            return False
        suid = db.sanitize_uid(m.get("sender_uid"))
        return suid.lower() != "bot" and (not bot_qq or suid != bot_qq)

    if norm_owner:
        owner_msgs = [
            m for m in (cited_msgs or ())
            if _is_non_bot_user(m) and db.sanitize_uid(m.get("sender_uid")) == norm_owner
        ]
        if not owner_msgs and not cited_msgs:
            owner_msgs = [
                m for m in (window_messages or ())
                if _is_non_bot_user(m) and db.sanitize_uid(m.get("sender_uid")) == norm_owner
            ]
        # Third-party observation (group member A talks about owner B)
        if cited_msgs and not owner_msgs:
            return {
                "origin": "group_observed",
                "tainted_echo": False,
                "independent_for_boost": False,
                "reason": "third_party_speaker",
            }
        if not owner_msgs:
            return {
                "origin": "model_inferred",
                "tainted_echo": False,
                "independent_for_boost": False,
                "reason": "no_owner_utterance",
            }
    else:
        # Shared group_event: evaluate supporting non-bot user messages against prior bot claims
        owner_msgs = [m for m in (cited_msgs or window_messages or ()) if _is_non_bot_user(m)]
        if not owner_msgs:
            return {
                "origin": "model_inferred",
                "tainted_echo": False,
                "independent_for_boost": False,
                "reason": "no_group_user_utterance",
            }

    first_owner_ts = min((db.parse_ts(m.get("ts"), 0) for m in owner_msgs), default=0)
    first_owner_id = min((int(m.get("id") or 0) for m in owner_msgs if int(m.get("id") or 0) > 0), default=0)
    owner_combined_text = " ".join(str(m.get("text") or "") for m in owner_msgs).strip()

    # Check strictly PRIOR recall_traces (trace_ts < first_owner_ts - 2 prevents causal inversion
    # when a spontaneous user re-mention itself triggered recall on the same turn!)
    hit_recalled = False
    for entry in recent_recalled or ():
        if isinstance(entry, tuple) and len(entry) >= 2:
            tr_ts, rtxt = int(entry[0] or 0), str(entry[1] or "")
            if first_owner_ts > 0 and tr_ts > 0 and tr_ts >= (first_owner_ts - 2):
                continue
        else:
            rtxt = str(entry or "")
        if not rtxt:
            continue
        r_terms = _content_terms(rtxt)
        if cand_terms and r_terms:
            ov = len(cand_terms & r_terms) / max(1, min(len(cand_terms), len(r_terms)))
            if ov >= 0.55 or tokenizer.text_similarity(candidate_text, rtxt) >= 0.65:
                hit_recalled = True
                break

    # Check strictly PRIOR assistant or group-member utterances
    prior_bot_claims: list[str] = []
    prior_peer_claims: list[str] = []
    hit_open_question = False
    for ext in recent_external_msgs or ():
        ext_role = str(ext.get("role") or "user").strip().lower()
        ext_uid = db.sanitize_uid(ext.get("sender_uid"))
        if ext_role == "user":
            if not norm_owner:
                # For group_event, peer users are contributors rather than tainting external claims
                continue
            if ext_uid == norm_owner:
                continue
        ext_ts = db.parse_ts(ext.get("ts"), 0)
        ext_id = int(ext.get("id") or 0)
        # Strict ID ordering when both IDs exist (immune to 1-2s NapCat/local clock skew)
        if ext_id > 0 and first_owner_id > 0:
            is_prior = ext_id < first_owner_id
        else:
            is_prior = bool(ext_ts > 0 and first_owner_ts > 0 and ext_ts < first_owner_ts)
        if not is_prior:
            continue
        ext_text = str(ext.get("text") or "")
        if not ext_text:
            continue
        if ext_role == "assistant" and is_bot_open_question(ext_text, cand_terms):
            hit_open_question = True
            continue
        # For another group member, only inspect immediately preceding turns (<=180s)
        # so Alice saying "我爱玩原神" hours ago never blocks Bob saying "我也爱玩原神".
        if ext_role == "user" and first_owner_ts > 0 and ext_ts > 0:
            if (first_owner_ts - ext_ts) > GROUP_PEER_TAINT_WINDOW_SECS:
                continue
        ext_terms = _content_terms(ext_text)
        if not cand_terms or not ext_terms:
            continue
        denom = max(1, min(len(cand_terms), len(ext_terms)) if len(ext_terms) >= 3 else len(cand_terms))
        ov = len(cand_terms & ext_terms) / denom
        if ov >= 0.50 or tokenizer.text_similarity(candidate_text, ext_text) >= 0.60:
            if ext_role == "assistant":
                prior_bot_claims.append(ext_text)
            else:
                prior_peer_claims.append(ext_text)

    if prior_bot_claims:
        if pm == "explicit_correction":
            return {
                "origin": "user_spontaneous",
                "tainted_echo": False,
                "independent_for_boost": False,
                "reason": "explicit_correction_override",
            }
        novel_units = _candidate_grounded_novel_units(
            owner_combined_text, candidate_text, " ".join(prior_bot_claims)
        )
        if is_polite_ack(owner_combined_text) or novel_units < 2:
            return {
                "origin": "reactive_to_bot",
                "tainted_echo": True,
                "independent_for_boost": False,
                "reason": "low_info_echo_of_bot_claim",
            }
        return {
            "origin": "bot_open_qa",
            "tainted_echo": False,
            "independent_for_boost": False,
            "reason": "reactive_with_info_gain",
        }

    if prior_peer_claims:
        # Block transitive group laundering ("A养了十只猫" -> A replies "对对对") while
        # preserving genuine first-person self-disclosures ("我也喜欢玩原神").
        if pm != "explicit_correction":
            novel_units = _candidate_grounded_novel_units(
                owner_combined_text, candidate_text, " ".join(prior_peer_claims)
            )
            has_first_person = bool(_FIRST_PERSON_SELF_RE.search(owner_combined_text))
            if is_polite_ack(owner_combined_text) or (not has_first_person and novel_units < 2):
                return {
                    "origin": "reactive_to_bot",
                    "tainted_echo": True,
                    "independent_for_boost": False,
                    "reason": "low_info_echo_of_peer_claim",
                }

    if hit_recalled:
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
    if str(provenance or "user_stated").strip().lower() == "model_inferred":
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
    sc = str(scope or "")
    eff_gid = "" if sc == "user_public" else db.sanitize_uid(group_id)
    cur = conn.execute(
        "INSERT INTO memory_tombstones("
        "scope, owner_uid, group_id, fact_key, normalized_text, retracted_at_ts, "
        "cause_event_uid, reason, created_at"
        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            sc,
            db.sanitize_uid(owner_uid),
            eff_gid,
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
    """Return block info if an epoch-scoped tombstone blocks this write, else None."""
    sc = str(scope or "")
    ouid = db.sanitize_uid(owner_uid)
    if sc == "user_public":
        rows = conn.execute(
            "SELECT id, fact_key, normalized_text, retracted_at_ts, reason "
            "FROM memory_tombstones "
            "WHERE scope = ? AND owner_uid = ? "
            "ORDER BY retracted_at_ts DESC LIMIT 50",
            (sc, ouid),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, fact_key, normalized_text, retracted_at_ts, reason "
            "FROM memory_tombstones "
            "WHERE scope = ? AND owner_uid = ? AND group_id = ? "
            "ORDER BY retracted_at_ts DESC LIMIT 50",
            (sc, ouid, db.sanitize_uid(group_id)),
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
    """Collapse runs of >=3 consecutive identical normalized user messages in a prompt batch."""
    if not messages or len(messages) < 3:
        return list(messages or ())
    out: list[dict[str, Any]] = []
    idx, n = 0, len(messages)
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
    "GROUP_PEER_TAINT_WINDOW_SECS",
    "PRAGMATIC_MODES",
    "TIER_BASES",
    "TIER_CAPS",
    "VALID_DISCLOSURE_POLICIES",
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
    "normalize_pragmatic_mode",
    "record_false_claim_tombstone",
    "verify_evidence_spans",
]
