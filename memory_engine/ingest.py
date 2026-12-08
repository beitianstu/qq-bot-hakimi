#!/usr/bin/env python3
"""Real-time raw message ingestion, dedup, profile touch, and window trigger evaluation.

Designed for sub-millisecond (<1ms) execution on every inbound/outbound chat message
using ONLY the Python 3 standard library and the SQLite WAL layer in ``db.py``.
"""

from __future__ import annotations

import hashlib
import itertools
import os
import re
import sqlite3

from . import db, firewall, ledger, normalize, quality_gate, tokenizer

# ---------------------------------------------------------------------------
# Constants & High-Signal Personal/Life Trigger Cues
# ---------------------------------------------------------------------------

MAX_STORED_MESSAGE_CHARS = 2000
MAX_RAW_INGEST_INPUT_CHARS = 16000
MAX_RAW_INGEST_HARD_CAP_CHARS = 256 * 1024  # 256 KiB pre-strip ReDoS guard (MEM-H1)
MAX_SENDER_NAME_CHARS = 80
HIGH_SIGNAL_COOLDOWN_SECS = 45.0
HIGH_SIGNAL_DELAY_SECS = 3.0
WINDOW_FULL_COOLDOWN_SECS = 45.0
WINDOW_FULL_DELAY_SECS = 1.0

MEMORY_TRIGGER_CUES: tuple[str, ...] = (
    "记住",
    "别忘了",
    "记一下",
    "我叫",
    "叫我",
    "我喜欢",
    "我爱吃",
    "我不吃",
    "我不喜欢",
    "我讨厌",
    "我养了",
    "我家猫",
    "我家狗",
    "我住在",
    "我要去",
    "我生日",
    "我专业",
    "我工作",
    "我上班",
    "我辞职",
    "我入职",
    "我毕业",
    "我考研",
    "我玩",
    "我推",
    "本命",
    "最喜欢",
    "过敏",
    "老家",
    "昵称",
    "外号",
    "flag",
    "立个flag",
    "女朋友",
    "男朋友",
    "对象",
    "结婚",
    "搬家",
    "买了个",
)


def _compile_trigger_cue_regex(cues: tuple[str, ...]) -> re.Pattern[str]:
    parts: list[str] = []
    for cue in cues:
        if cue.isascii() and cue.isalpha():
            parts.append(rf"(?<![a-z]){re.escape(cue)}(?![a-z])")
        else:
            parts.append(re.escape(cue))
    return re.compile("|".join(parts), re.IGNORECASE)


_TRIGGER_CUE_RE = _compile_trigger_cue_regex(MEMORY_TRIGGER_CUES)
_EXPLICIT_CHAT_KEY_PREFIXES = ("g:", "group:", "dm:", "private:")


# ---------------------------------------------------------------------------
# Pure Helpers
# ---------------------------------------------------------------------------

def has_trigger_cue(text: str) -> bool:
    """Return True if text contains any high-signal personal/life memory trigger cue."""
    if not text:
        return False
    return bool(_TRIGGER_CUE_RE.search(str(text)))


_FALLBACK_CONTROL_REPLY_RE = re.compile(
    r'^[\s`"\'\[\(\*（【]*(?:NO_REPLY|FOLLOW_REPEAT)[\s`"\'\]\)\*）】\.。!！~～]*$',
    re.IGNORECASE,
)
_FALLBACK_UPSTREAM_ERROR_RE = re.compile(
    r"(?:这个我接不住|RESOURCE_EXHAUSTED|"
    r"quota\s+(?:reached|exceeded)|upgrade\s+your\s+subscription|exhausted\s+your\s+capacity|"
    r"HTTP\s*(?:429|500|502|503|504)\b|"
    r"500\s+Internal\s+Server\s+Error|502\s+Bad\s+Gateway|"
    r"503\s+Service\s+Unavailable|504\s+Gateway\s+Timeout|"
    r"Traceback\s*\(most\s+recent\s+call\s+last\))",
    re.IGNORECASE,
)
_FALLBACK_QQ_DIRECTIVE_RE = re.compile(r"\[\[QQ:[^\]]+\]\]")
_HARD_SECRET_FALLBACK_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_])sk-[A-Za-z0-9_-]{10,}|"
    r"(?<![A-Za-z0-9_])ghp_[A-Za-z0-9]{20,}|"
    r"(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35}|"
    r"(?<![A-Za-z0-9_])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])|"
    r"-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----|"
    r"(?<![A-Za-z0-9_])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?|"
    r"(?<![A-Za-z0-9_])Bearer\s+(?:(?=[A-Za-z0-9_./+-]*[\d_./+-])[A-Za-z0-9_./+-]{10,}|[A-Za-z0-9_./+-]{20,})|"
    r"(?<!\d)1[3-9]\d{9}(?!\d)|"
    r"(?<!\d)\d{17}[\dXx](?![\dXx])|"
    r"(?<!\d)\d{16,19}(?!\d)|"
    r"(?:(?<![A-Za-z])(?:token|password|passwd|api[_\s-]?key|secret)(?![A-Za-z])|密码|口令|密钥)"
    r"(?:\s*[:=：是为]\s*[`\"']?[A-Za-z0-9_./+@!#$*-]{6,}"
    r"|\s+[`\"']?(?=[A-Za-z0-9_./+-]{8,})(?=[A-Za-z0-9_./+-]*[A-Za-z])(?=[A-Za-z0-9_./+-]*\d)[A-Za-z0-9_./+-]{8,})"
    r")",
    re.IGNORECASE,
)


def _redact_text_for_storage(text: str) -> str:
    """Redact secrets/PII with invisible-char & NFKC belt-and-suspenders (B-R6 P1-4)."""
    if not text:
        return ""
    out = normalize.redact_sensitive_text(text)
    norm_out = normalize.strip_invisible_and_nfkc(out)
    if norm_out and norm_out != out:
        red_norm = normalize.redact_sensitive_text(norm_out)
        if red_norm != norm_out:
            out = red_norm
            norm_out = normalize.strip_invisible_and_nfkc(out)
    if norm_out and quality_gate.is_sensitive(norm_out) and _HARD_SECRET_FALLBACK_RE.search(norm_out):
        out = _HARD_SECRET_FALLBACK_RE.sub("[REDACTED:SECRET]", norm_out)
    return out


def _sanitize_storage_label(raw_val: object, *, max_len: int = MAX_SENDER_NAME_CHARS) -> tuple[str, bool]:
    """Sanitize sender/group display names, blocking secrets/PII from raw_messages & nicknames_json (B-R6 P1-4)."""
    raw = str(raw_val or "").strip()
    if not raw:
        return "", False
    norm = normalize.strip_invisible_and_nfkc(raw)
    red_raw = normalize.redact_sensitive_text(raw)
    red_norm = normalize.redact_sensitive_text(norm) if norm else ""
    if (
        quality_gate.is_sensitive(raw)
        or (bool(norm) and quality_gate.is_sensitive(norm))
        or ("[REDACTED:" in raw)
        or ("[REDACTED:" in red_raw)
        or ("[REDACTED:" in red_norm)
        or (red_raw != raw)
        or (bool(norm) and red_norm != norm)
    ):
        return "", False
    clean = normalize.sanitize_prompt_singleline(raw, max_len=max_len)
    if not clean or "[REDACTED:" in clean or quality_gate.is_sensitive(clean):
        return "", False
    return clean, True


def clean_message_for_storage(text: str, role: str = "user", *, privileged: bool = False) -> str:
    """Strip synthetic blocks BEFORE 16KB truncation (256KB hard cap), neutralize tags/fences, redact secrets, and cap stored length."""
    if not text:
        return ""
    norm_role = str(role or "user").strip().lower() or "user"
    raw_text = str(text)
    if len(raw_text) > MAX_RAW_INGEST_HARD_CAP_CHARS:
        raw_text = raw_text[:MAX_RAW_INGEST_HARD_CAP_CHARS]
    # Check bare-CR split control tokens BEFORE strip_synthetic_blocks normalizes '\r' -> '\n'!
    if norm_role == "assistant" and not privileged:
        is_ctrl_storage_fn_pre = getattr(quality_gate, "is_control_storage_text", None)
        if "\r" in raw_text and callable(is_ctrl_storage_fn_pre) and is_ctrl_storage_fn_pre(
            raw_text, role=norm_role, privileged=False
        ):
            return ""
    # MEM-H1: Strip synthetic prompt blocks BEFORE applying MAX_RAW_INGEST_INPUT_CHARS truncation
    # so large injected wrapper blocks are removed cleanly without breaking closing boundaries.
    cleaned = quality_gate.strip_synthetic_blocks(raw_text).strip()
    if not cleaned:
        return ""
    if len(cleaned) > MAX_RAW_INGEST_INPUT_CHARS:
        cleaned = cleaned[:MAX_RAW_INGEST_INPUT_CHARS]
    ctrl_re = getattr(quality_gate, "_CONTROL_REPLY_RE", _FALLBACK_CONTROL_REPLY_RE)
    is_ctrl_storage_fn = getattr(quality_gate, "is_control_storage_text", None)
    is_err_storage_fn = getattr(quality_gate, "is_upstream_storage_error", None)
    err_re = getattr(quality_gate, "_UPSTREAM_ERROR_RE", _FALLBACK_UPSTREAM_ERROR_RE)
    is_err = is_err_storage_fn(cleaned, role=norm_role) if callable(is_err_storage_fn) else bool(err_re.search(cleaned))
    if (
        ctrl_re.match(cleaned)
        or (callable(is_ctrl_storage_fn) and is_ctrl_storage_fn(cleaned, role=norm_role, privileged=privileged))
        or is_err
    ):
        return ""
    if norm_role == "assistant":
        dir_re = getattr(quality_gate, "_QQ_DIRECTIVE_RE", _FALLBACK_QQ_DIRECTIVE_RE)
        if not dir_re.sub("", cleaned).strip():
            return ""
    cleaned = normalize.neutralize_prompt_text(cleaned).strip()
    cleaned = _redact_text_for_storage(cleaned).strip()
    if not cleaned:
        return ""
    if len(cleaned) > MAX_STORED_MESSAGE_CHARS:
        cleaned = cleaned[:MAX_STORED_MESSAGE_CHARS].rstrip()
    return cleaned


def compute_dedup_hash(role: str, sender_uid: str, clean_text: str) -> str:
    """Compute a compact 24-hex SHA-1 deduplication fingerprint over the full clean_text."""
    payload = f"{role}|{sender_uid}|{str(clean_text or '')}"
    return hashlib.sha1(payload.encode("utf-8")).hexdigest()[:24]


def _resolve_chat_context(
    chat_key: str,
    is_group: bool,
    group_id: str,
    sender_uid: str,
    role: str,
) -> tuple[str, str, bool, str, str]:
    """Normalize (chat_key, scope, eff_is_group, gid, uid) with case-insensitive parse_chat_key & strict scope consistency."""
    raw_ck = str(chat_key or "").strip()
    gid = normalize.sanitize_uid(group_id)
    uid = normalize.sanitize_uid(sender_uid)
    eff_is_group = bool(is_group)

    if raw_ck and raw_ck.lower().startswith(_EXPLICIT_CHAT_KEY_PREFIXES):
        ck_is_group, ck_gid, ck_uid = normalize.parse_chat_key(raw_ck)
        eff_is_group = ck_is_group
        if ck_is_group:
            if gid and ck_gid and gid != ck_gid:
                return "", "", True, "", uid
            gid = gid or ck_gid
            eff_chat_key = db.make_chat_key(True, gid, "")
            scope = db.chat_scope_for(True, gid, "")
        else:
            if gid:
                return "", "", False, "", uid
            peer_uid = ck_uid or uid
            if role == "user" and not str(sender_uid or "").strip():
                uid = peer_uid
            eff_chat_key = db.make_chat_key(False, "", peer_uid)
            scope = db.chat_scope_for(False, "", peer_uid)
        return eff_chat_key, scope, eff_is_group, gid, uid

    if eff_is_group:
        eff_chat_key = raw_ck or db.make_chat_key(True, gid, "")
        scope = db.chat_scope_for(True, gid, "")
    else:
        gid = ""
        eff_chat_key = raw_ck or db.make_chat_key(False, "", uid)
        scope = db.chat_scope_for(False, "", uid)
    return eff_chat_key, scope, eff_is_group, gid, uid


def _parse_float_meta(conn: sqlite3.Connection, key: str, default: float = 0.0) -> float:
    raw = db.get_meta(conn, key, "")
    if not raw:
        return default
    try:
        return float(raw)
    except (ValueError, TypeError):
        return default


def _effective_high_signal_cooldown_secs() -> float:
    return max(0.0, db.get_env_float("MEMORY_HIGH_SIGNAL_COOLDOWN_SECS", HIGH_SIGNAL_COOLDOWN_SECS))


def _evaluate_trigger(
    conn: sqlite3.Connection,
    chat_key: str,
    scope: str,
    is_group: bool,
    role: str,
    clean_text: str,
    ts: int,
    is_trivial: bool | None = None,
    *,
    skip_high_signal: bool = False,
) -> tuple[bool, float, str]:
    """Evaluate whether a newly recorded message should trigger consolidation."""
    if role != "user":
        return False, 0.0, ""

    last_cons_ts = _parse_float_meta(conn, f"last_consolidated:{chat_key}", 0.0)
    elapsed = float(ts) - last_cons_ts
    msg_trivial = tokenizer.is_trivial_message(clean_text) if is_trivial is None else bool(is_trivial)

    # High-signal fast path with per-chat cooldown (MEM-H7)
    if (not skip_high_signal) and (not msg_trivial) and has_trigger_cue(clean_text):
        hs_cooldown = _effective_high_signal_cooldown_secs()
        last_hs_ts = _parse_float_meta(conn, f"last_high_signal:{chat_key}", 0.0)
        hs_elapsed = float(ts) - last_hs_ts
        if elapsed >= hs_cooldown and (last_hs_ts <= 0.0 or hs_elapsed >= hs_cooldown):
            return True, HIGH_SIGNAL_DELAY_SECS, "high_signal"

    # Full-window threshold path (strictly isolated by chat_key AND scope)
    if elapsed < WINDOW_FULL_COOLDOWN_SECS:
        return False, 0.0, ""

    threshold = (
        max(1, db.get_env_int("MEMORY_GROUP_WINDOW_SIZE", 12))
        if is_group
        else max(1, db.get_env_int("MEMORY_DM_WINDOW_SIZE", 6))
    )
    scan_limit = max(40, threshold * 4)

    rows = conn.execute(
        "SELECT text FROM raw_messages "
        "WHERE chat_key = ? AND scope = ? AND distilled = 0 AND role = 'user' "
        "ORDER BY id DESC LIMIT ?",
        (chat_key, scope, scan_limit),
    ).fetchall()

    effective_count = 0
    for row in rows:
        if not tokenizer.is_trivial_message(row[0]):
            effective_count += 1
            if effective_count >= threshold:
                return True, WINDOW_FULL_DELAY_SECS, "window_full"

    return False, 0.0, ""


# ---------------------------------------------------------------------------
# Public Ingestion & Idle-Window APIs
# ---------------------------------------------------------------------------

def _is_profile_nickname_blocked(
    conn: sqlite3.Connection,
    nickname: str,
    *,
    scope: str,
    owner_uid: str = "",
    group_id: str = "",
    sender_uid: str = "",
) -> bool:
    """Return True if ``nickname`` carries high-risk secrets/PII, explicit ``'never'`` policy,
    active ``'never'`` specs, or active tombstones (individually or combined with existing stored
    nicknames/profile fields across ALL owner scopes) and therefore MUST NOT be stored in
    ``profiles.nicknames_json`` or ``raw_messages.sender_name`` (R17 P1-2/P1-4, R18 P1-2/P2-2,
    Carbon P1-1c).

    Benign standalone funny nicknames containing health/allergy words (e.g. ``"芒果过敏患者"``,
    ``"酒精过敏星人"``, ``"对上班过敏"``) are preserved unless they match an active ``'never'``
    spec, an active tombstone, or high-risk PII/secrets.
    """
    nk = str(nickname or "").strip()
    if not nk:
        return False
    norm_nk = normalize.strip_invisible_and_nfkc(nk)
    red_nk = normalize.redact_sensitive_text(nk)
    red_norm_nk = normalize.redact_sensitive_text(norm_nk) if norm_nk else ""
    if (
        quality_gate.is_sensitive(nk)
        or (bool(norm_nk) and quality_gate.is_sensitive(norm_nk))
        or ("[REDACTED:" in nk)
        or ("[REDACTED:" in red_nk)
        or ("[REDACTED:" in red_norm_nk)
        or (red_nk != nk)
        or (bool(norm_nk) and red_norm_nk != norm_nk)
    ):
        return True
    # Only block standalone nicknames if disclosure policy is explicitly 'never' — NEVER
    # wipe funny QQ group cards solely because normalize_disclosure_policy marks "过敏" as implicit_only.
    if (
        firewall.normalize_disclosure_policy("normal", text=nk, allow_never=True) == "never"
        or firewall.normalize_disclosure_policy("normal", text=firewall.normalize_for_span(nk), allow_never=True) == "never"
    ):
        return True

    # R18 P2-2 & R19 P2-2: Load existing stored nicknames, relationship, and summary by PK
    # to detect both multi-message split nicknames AND nickname + summary/relationship splits.
    pkeys: list[str] = []
    if owner_uid:
        pkeys.append(f"user_public:{owner_uid}")
        pkeys.append(f"dm:{owner_uid}")
    elif group_id:
        pkeys.append(f"group:{group_id}")
    existing_nicks: list[str] = []
    existing_rels: list[str] = []
    existing_sums: list[str] = []
    if pkeys:
        try:
            ph = ",".join("?" for _ in pkeys)
            for pr in conn.execute(
                f"SELECT nicknames_json, COALESCE(relationship, '') AS relationship, "
                f"COALESCE(summary, '') AS summary FROM profiles WHERE profile_key IN ({ph})",
                tuple(pkeys),
            ).fetchall():
                parsed = db.json_loads_safe(pr[0], [])
                if isinstance(parsed, list):
                    for item in parsed:
                        s_item = str(item or "").strip()
                        if s_item and s_item != nk and s_item not in existing_nicks:
                            existing_nicks.append(s_item)
                r_item = str(pr[1] or "").strip()
                if r_item and r_item not in existing_rels:
                    existing_rels.append(r_item)
                s_item2 = str(pr[2] or "").strip()
                if s_item2 and s_item2 not in existing_sums:
                    existing_sums.append(s_item2)
        except sqlite3.Error:
            pass
    existing_rel = " ".join(existing_rels)
    existing_sum = " ".join(existing_sums)

    combined_nicks = existing_nicks + [nk]

    # Cross-field split smuggling check ONLY when nk itself is "normal" (so standalone funny
    # "过敏" nicknames like "芒果过敏患者" are never falsely killed by unrelated existing fields).
    nk_self_normal = (
        firewall.normalize_disclosure_policy("normal", text=nk) == "normal"
        and firewall.normalize_disclosure_policy("normal", text=firewall.normalize_for_span(nk)) == "normal"
    )
    if nk_self_normal and ledger._nick_can_participate_in_restricted_disclosure(nk):
        for ex_fld in (existing_rel, existing_sum):
            if ex_fld:
                ra, rb = ledger.scrub_two_fields_for_restricted_disclosure(ex_fld, nk)
                if (not ra) and (not rb):
                    return True
        if existing_rel and existing_sum:
            rs_normal = all(
                firewall.normalize_disclosure_policy("normal", text=v) == "normal"
                for v in (existing_rel, existing_sum, f"{existing_rel}{existing_sum}", f"{existing_sum}{existing_rel}")
            )
            if rs_normal and any(
                firewall.normalize_disclosure_policy("normal", text="".join(perm)) != "normal"
                for perm in itertools.permutations((existing_rel, existing_sum, nk))
            ):
                return True
        if existing_nicks:
            rel_ex = [
                ex
                for ex in existing_nicks
                if firewall.normalize_disclosure_policy("normal", text=ex) == "normal"
                and ledger._nick_can_participate_in_restricted_disclosure(ex)
            ]
            for ex in rel_ex:
                ra, rb = ledger.scrub_two_fields_for_restricted_disclosure(ex, nk)
                if (not ra) and (not rb):
                    return True
            if 2 <= len(rel_ex) <= 16:
                for ex_a, ex_b in itertools.combinations(rel_ex, 2):
                    if all(
                        firewall.normalize_disclosure_policy("normal", text=v) == "normal"
                        for v in (ex_a, ex_b, f"{ex_a}{ex_b}", f"{ex_b}{ex_a}")
                    ):
                        if any(
                            firewall.normalize_disclosure_policy("normal", text="".join(perm)) != "normal"
                            for perm in itertools.permutations((ex_a, ex_b, nk))
                        ):
                            return True
            if len(combined_nicks) >= 3:
                ex_only_normal = all(
                    firewall.normalize_disclosure_policy("normal", text=v) == "normal"
                    for v in ("".join(existing_nicks), "".join(reversed(existing_nicks)))
                )
                if ex_only_normal and any(
                    firewall.normalize_disclosure_policy("normal", text=v) != "normal"
                    for v in ("".join(combined_nicks), "".join(reversed(combined_nicks)))
                ):
                    return True

    # Active 'never' check (single-nick + multi-nick + existing relationship/summary, concrete match only — Carbon P1-1b)
    never_specs = ledger.load_active_never_match_specs(conn)
    if never_specs:
        nk_span = firewall.normalize_for_span(nk)
        norm_ouid = db.sanitize_uid(owner_uid) if owner_uid else ""
        rel_never_specs: list[dict] = []
        for sp in never_specs:
            sp_ouid = str(sp.get("owner_uid") or "")
            sp_span = str(sp.get("span") or "")
            sp_mask = int(sp.get("bucket_mask") or 0)
            # Skip benign leading owner prefix for own spec (can never be tainted by own spec)
            if (
                norm_ouid
                and sp_ouid
                and norm_ouid == sp_ouid
                and nk_span
                and sp_span
                and sp_span.startswith(nk_span)
                and (len(nk_span) * 2 < len(sp_span))
                and ((len(sp_span) - len(nk_span)) >= 3)
            ):
                continue
            if ledger._filter_relevant_nick_idxs(
                (nk,),
                (0,),
                (sp_span, str(sp.get("stripped") or "")),
                target_en_words=sp.get("en_words") or (),
                bucket_mask=sp_mask,
                allow_bucket=False,
            ):
                rel_never_specs.append(sp)
        if rel_never_specs:
            if any(
                ledger._single_nick_violates_never_spec(
                    nk, sp, owner_uid=owner_uid or None, allow_bucket_only=False
                )
                for sp in rel_never_specs
            ) or ledger.text_matches_active_never_specs(
                nk, rel_never_specs, owner_uid=owner_uid or None, allow_bucket_only=False
            ):
                return True
            if existing_nicks or existing_rel or existing_sum:
                kept_nv, _, _, chg_nn, _, _ = ledger.scrub_profile_row_for_never_specs(
                    combined_nicks,
                    existing_rel,
                    existing_sum,
                    rel_never_specs,
                    owner_uid=owner_uid or None,
                    allow_bucket_only=False,
                )
                if chg_nn and nk not in kept_nv:
                    return True

    # Active tombstone check across ALL owner scopes (R18 P1-2, R19 P1-4/P2-2)
    tomb_scopes: list[str] = []
    if owner_uid:
        tomb_scopes.extend(["user_public", f"dm:{owner_uid}"])
        if group_id:
            tomb_scopes.append(f"group:{group_id}")
    elif group_id:
        tomb_scopes.extend([f"group:{group_id}", "user_public"])
        if sender_uid:
            tomb_scopes.append(f"dm:{sender_uid}")
    else:
        tomb_scopes.append("user_public")

    tomb_list = ledger.load_active_tombstones_for_handoff(
        conn,
        tomb_scopes,
        owner_uid=owner_uid if owner_uid else "",
        include_owner_all_scopes=True,
    )
    if not tomb_list:
        return False
    nk_span_t = firewall.normalize_for_span(nk)
    elig_tombs: list[dict] = []
    for t in tomb_list:
        t_ouid = str(t.get("owner_uid") or "").strip()
        t_sc = str(t.get("scope") or "").strip()
        if owner_uid:
            if t_ouid and t_ouid != owner_uid:
                continue
            if (not t_ouid) and t_sc != "user_public" and (not group_id or t_sc != f"group:{group_id}"):
                continue
        else:
            if t_sc != f"group:{group_id}" and t_sc != "user_public":
                if not t_ouid and not t_sc.startswith("dm:"):
                    continue
        t_norm_v = str(t.get("normalized_text") or "")
        if t_norm_v:
            # Skip benign leading owner prefix for own tombstone or zero-char-overlap tombstones
            if (
                owner_uid
                and t_ouid
                and owner_uid == t_ouid
                and nk_span_t
                and t_norm_v.startswith(nk_span_t)
                and (len(nk_span_t) * 2 < len(t_norm_v))
                and ((len(t_norm_v) - len(nk_span_t)) >= 3)
            ):
                t_onames_chk = t.get("owner_names")
                if t_onames_chk and ledger._owner_names_without(t_onames_chk, nk) != set(t_onames_chk):
                    continue
            if not ledger._filter_relevant_nick_idxs((nk,), (0,), (t_norm_v,)):
                continue
        elig_tombs.append(t)

    for t in elig_tombs:
        kept_tb, _, _, chg_tn, _, _ = ledger.scrub_profile_row_for_tombstone(
            combined_nicks,
            existing_rel,
            existing_sum,
            t_fk=str(t.get("fact_key") or ""),
            t_norm=str(t.get("normalized_text") or ""),
            owner_names=t.get("owner_names"),
        )
        if chg_tn and nk not in kept_tb:
            return True
    return False


def record_message(
    chat_key: str = "",
    role: str = "user",
    text: str = "",
    sender_uid: str = "",
    sender_name: str = "",
    is_group: bool = True,
    group_id: str = "",
    ts: int | None = None,
    db_path: str | None = None,
    dedup_window_secs: int = 15,
    group_name: str = "",
    event_uid: str = "",
    corrects_event_uid: str = "",
    privileged: bool | None = None,
) -> dict:
    """Persist one raw chat message with dedup, profile touch, and post-commit trigger evaluation."""
    norm_role = str(role or "user").strip().lower() or "user"
    eff_chat_key, scope, eff_is_group, gid, uid = _resolve_chat_context(
        chat_key=chat_key,
        is_group=is_group,
        group_id=group_id,
        sender_uid=sender_uid,
        role=norm_role,
    )

    if privileged is None:
        _admin_ids = {s.strip() for s in db.get_env_str("ADMIN_QQ_IDS", "").split(",") if s.strip()}
        eff_privileged = bool((not eff_is_group) and eff_chat_key.startswith("dm:") and (eff_chat_key[3:] in _admin_ids))
    else:
        eff_privileged = bool(privileged)

    clean_text = clean_message_for_storage(text, role=norm_role, privileged=eff_privileged)
    if not clean_text:
        return {
            "recorded": False,
            "reason": "empty_or_filtered",
            "should_consolidate": False,
            "delay": 0.0,
            "trigger_reason": "",
            "chat_key": eff_chat_key,
            "scope": scope,
        }

    if not eff_chat_key or eff_chat_key in ("g:", "dm:") or scope in ("group:", "dm:"):
        return {
            "recorded": False,
            "reason": "invalid_chat_key",
            "should_consolidate": False,
            "delay": 0.0,
            "trigger_reason": "",
            "chat_key": eff_chat_key,
            "scope": scope,
        }

    # MEM-M1: Strict DM sender check — a user message in dm:<peer> cannot spoof another sender_uid.
    raw_sender_str = str(sender_uid or "").strip()
    if (
        norm_role == "user"
        and (not eff_is_group)
        and eff_chat_key.startswith("dm:")
        and raw_sender_str
        and normalize.sanitize_uid(raw_sender_str) != eff_chat_key[3:]
    ):
        return {
            "recorded": False,
            "reason": "dm_sender_mismatch",
            "should_consolidate": False,
            "delay": 0.0,
            "trigger_reason": "",
            "chat_key": eff_chat_key,
            "scope": scope,
        }

    # MEM-M5 / B-P1-1: Clamp future timestamps strictly to wall_now so forged future ts can
    # never poison last_inbound_ts or bypass deleted_user_ts watermarks.
    wall_now = db.now_ts()
    if ts is None:
        now = wall_now
    else:
        parsed_ts = db.parse_ts(ts, wall_now) or wall_now
        now = min(parsed_ts, wall_now)

    clean_sender_name, allow_sender_nick = _sanitize_storage_label(
        sender_name, max_len=MAX_SENDER_NAME_CHARS
    )
    clean_group_name, allow_group_nick = _sanitize_storage_label(
        group_name, max_len=MAX_SENDER_NAME_CHARS
    )
    dedup_hash = compute_dedup_hash(norm_role, uid, clean_text)
    ev_uid = str(event_uid or "").strip() or db.new_event_uid()
    corr_uid = str(corrects_event_uid or "").strip()[:64]
    content_sha256 = hashlib.sha256(clean_text.encode("utf-8")).hexdigest()
    dedup_secs = max(0, int(dedup_window_secs or 0))
    msg_is_trivial = tokenizer.is_trivial_message(clean_text)
    high_signal_triggered = False

    # Carbon P1-1e: Run heavy read-only 'never'/tombstone nickname checks STRICTLY OUTSIDE write_tx
    # so the BEGIN IMMEDIATE WAL write lock is held ONLY for fast PK/indexed INSERT/UPDATE statements (<1ms).
    eff_raw_sender_name = clean_sender_name
    eff_sender_nick = clean_sender_name if allow_sender_nick else ""
    eff_group_nick = clean_group_name if allow_group_nick else ""
    need_sender_nick_check = bool(norm_role == "user" and clean_sender_name)
    need_group_nick_check = bool(
        norm_role == "user"
        and uid
        and eff_is_group
        and gid
        and db.is_group_memory_enabled()
        and eff_group_nick
    )
    if need_sender_nick_check or need_group_nick_check:
        with db.read_conn(db_path) as rconn:
            if need_sender_nick_check:
                check_scope = "user_public" if eff_is_group else (f"dm:{uid}" if uid else scope)
                check_gid = gid if eff_is_group else ""
                if _is_profile_nickname_blocked(
                    rconn,
                    clean_sender_name,
                    scope=check_scope,
                    owner_uid=uid,
                    group_id=check_gid,
                ):
                    eff_raw_sender_name = ""
                    eff_sender_nick = ""
            if need_group_nick_check:
                if _is_profile_nickname_blocked(
                    rconn,
                    eff_group_nick,
                    scope=f"group:{gid}",
                    owner_uid="",
                    group_id=gid,
                    sender_uid=uid,
                ):
                    eff_group_nick = ""

    with db.write_tx(db_path) as conn:
        # B-R2 P1-2: Check persisted deleted_user_ts watermark BEFORE writing raw_messages,
        # profiles, or group_members so pre-deletion delayed/replayed events NEVER resurrect!
        check_del_uid = (
            uid
            if (norm_role == "user" and uid)
            else (
                normalize.sanitize_uid(eff_chat_key[3:])
                if ((not eff_is_group) and eff_chat_key.startswith("dm:"))
                else ""
            )
        )
        if check_del_uid:
            del_key = f"{db.USER_DELETED_WATERMARK_PREFIX}{check_del_uid}"
            del_ts = db.parse_ts(db.get_meta(conn, del_key, "0"), 0)
            if del_ts > 0 and now <= del_ts:
                return {
                    "recorded": False,
                    "reason": "deleted_user_watermark",
                    "should_consolidate": False,
                    "delay": 0.0,
                    "trigger_reason": "",
                    "chat_key": eff_chat_key,
                    "scope": scope,
                }

        if dedup_secs > 0 and not corr_uid:
            dup_row = conn.execute(
                "SELECT id FROM raw_messages "
                "WHERE chat_key = ? AND scope = ? AND sender_uid = ? "
                "AND dedup_hash = ? AND ts >= ? LIMIT 1",
                (eff_chat_key, scope, uid, dedup_hash, now - dedup_secs),
            ).fetchone()
            if dup_row is not None:
                return {
                    "recorded": False,
                    "reason": "duplicate",
                    "msg_id": int(dup_row[0]),
                    "chat_key": eff_chat_key,
                    "scope": scope,
                    "should_consolidate": False,
                    "delay": 0.0,
                    "trigger_reason": "",
                }

        cur = conn.execute(
            "INSERT INTO raw_messages("
            "chat_key, scope, group_id, sender_uid, sender_name, role, text, "
            "dedup_hash, ts, distilled, window_id, event_uid, content_sha256, corrects_event_uid"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?, ?, ?)",
            (
                eff_chat_key,
                scope,
                gid if eff_is_group else "",
                uid,
                eff_raw_sender_name,
                norm_role,
                clean_text,
                dedup_hash,
                now,
                ev_uid,
                content_sha256,
                corr_uid,
            ),
        )
        msg_id = int(cur.lastrowid or 0)

        if norm_role == "user" and uid:
            # C-R2 P3-3 & Carbon P1-1f: Keep both global and per-chat last_inbound_ts strictly monotonic
            # so delayed older messages never roll back watermarks and sleep_cycle can check per-chat idle state.
            prev_inb = db.parse_ts(db.get_meta(conn, "last_inbound_ts", "0"), 0)
            eff_inb = max(prev_inb, int(now))
            db.set_meta(conn, "last_inbound_ts", str(eff_inb), updated_at=eff_inb)
            chat_inb_key = f"last_inbound_ts:{eff_chat_key}"
            prev_chat_inb = db.parse_ts(db.get_meta(conn, chat_inb_key, "0"), 0)
            eff_chat_inb = max(prev_chat_inb, int(now))
            db.set_meta(conn, chat_inb_key, str(eff_chat_inb), updated_at=eff_chat_inb)
            if eff_is_group:
                db.upsert_profile_touch(
                    conn,
                    profile_key=f"user_public:{uid}",
                    scope="user_public",
                    entity_id=uid,
                    nickname=eff_sender_nick,
                    group_id=gid,
                    ts=now,
                    inc_msg=1,
                )
                if gid and db.is_group_memory_enabled():
                    should_touch_group = True
                    if msg_is_trivial:
                        grp_row = conn.execute(
                            "SELECT nicknames_json FROM profiles WHERE profile_key = ?",
                            (f"group:{gid}",),
                        ).fetchone()
                        if grp_row is not None:
                            if not eff_group_nick:
                                should_touch_group = False
                            else:
                                existing_nicks = [
                                    str(x).strip()
                                    for x in db.json_loads_safe(grp_row[0], [])
                                    if str(x).strip()
                                ]
                                if existing_nicks and existing_nicks[-1] == eff_group_nick:
                                    should_touch_group = False
                    if should_touch_group:
                        db.upsert_profile_touch(
                            conn,
                            profile_key=f"group:{gid}",
                            scope=f"group:{gid}",
                            entity_id=gid,
                            nickname=eff_group_nick,
                            group_id=gid,
                            ts=now,
                            inc_msg=1,
                        )
            else:
                # Keep DM activity isolated in dm:<uid>; never fabricate user_public data from DM.
                db.upsert_profile_touch(
                    conn,
                    profile_key=f"dm:{uid}",
                    scope=f"dm:{uid}",
                    entity_id=uid,
                    nickname=eff_sender_nick,
                    group_id="",
                    ts=now,
                    inc_msg=1,
                )

        # MEM-H7: Atomically evaluate & stamp per-chat high-signal cooldown inside write_tx
        # (2 primary-key meta_kv lookups <0.1ms; prevents concurrent or every-turn trigger spam).
        if norm_role == "user" and (not msg_is_trivial) and has_trigger_cue(clean_text):
            hs_cooldown = _effective_high_signal_cooldown_secs()
            last_cons_ts = _parse_float_meta(conn, f"last_consolidated:{eff_chat_key}", 0.0)
            last_hs_ts = _parse_float_meta(conn, f"last_high_signal:{eff_chat_key}", 0.0)
            elapsed = float(now) - last_cons_ts
            hs_elapsed = float(now) - last_hs_ts
            if elapsed >= hs_cooldown and (last_hs_ts <= 0.0 or hs_elapsed >= hs_cooldown):
                db.set_meta(conn, f"last_high_signal:{eff_chat_key}", str(now), updated_at=now)
                high_signal_triggered = True

    # Evaluate window_full trigger OUTSIDE write_tx so we never hold the SQLite write lock while scanning.
    if high_signal_triggered:
        should_consolidate, delay, trigger_reason = True, HIGH_SIGNAL_DELAY_SECS, "high_signal"
    elif norm_role == "user":
        with db.read_conn(db_path) as rconn:
            should_consolidate, delay, trigger_reason = _evaluate_trigger(
                conn=rconn,
                chat_key=eff_chat_key,
                scope=scope,
                is_group=eff_is_group,
                role=norm_role,
                clean_text=clean_text,
                ts=now,
                is_trivial=msg_is_trivial,
                skip_high_signal=True,
            )
    else:
        should_consolidate, delay, trigger_reason = False, 0.0, ""

    return {
        "recorded": True,
        "msg_id": msg_id,
        "event_uid": ev_uid,
        "content_sha256": content_sha256,
        "corrects_event_uid": corr_uid,
        "chat_key": eff_chat_key,
        "scope": scope,
        "should_consolidate": should_consolidate,
        "delay": delay,
        "trigger_reason": trigger_reason,
    }


def _window_has_substantive_content(
    conn: sqlite3.Connection,
    chat_key: str,
    scope: str,
    min_chars: int,
) -> bool:
    user_rows = conn.execute(
        "SELECT text FROM raw_messages "
        "WHERE chat_key = ? AND scope = ? AND distilled = 0 AND role = 'user'",
        (chat_key, scope),
    ).fetchall()
    non_trivial_count = 0
    total_chars = 0
    for row in user_rows:
        msg = str(row[0] or "").strip()
        if not msg or tokenizer.is_trivial_message(msg):
            continue
        non_trivial_count += 1
        total_chars += len(msg)
    return non_trivial_count >= 1 and total_chars >= min_chars


def find_idle_windows(
    db_path: str | None = None,
    idle_mins: float | None = None,
    now_ts: int | None = None,
    min_chars: int = 12,
    max_pending_msgs: int | None = None,
    max_window_age_mins: float | None = None,
) -> list[str]:
    """Return sorted chat_keys ready to flush via triple-bound trigger.

    A chat flushes when ANY of the three bounds is met (and substantive content exists):
      1. Idle for >= `idle_mins` (default 10m)
      2. Pending undistilled count >= `max_pending_msgs` (default 20, prevents active-group starvation)
      3. Oldest pending message age >= `max_window_age_mins` (default 20m)
    """
    eff_idle_mins = (
        db.get_env_float("MEMORY_IDLE_FLUSH_MINS", 10.0)
        if idle_mins is None
        else float(idle_mins)
    )
    eff_idle_mins = max(0.0, eff_idle_mins)
    eff_max_msgs = (
        db.get_env_int("MEMORY_FLUSH_MAX_MSGS", 20)
        if max_pending_msgs is None
        else int(max_pending_msgs)
    )
    eff_max_age_mins = (
        db.get_env_float("MEMORY_FLUSH_MAX_AGE_MINS", 20.0)
        if max_window_age_mins is None
        else float(max_window_age_mins)
    )
    now = (
        db.now_ts()
        if now_ts is None
        else (db.parse_ts(now_ts, db.now_ts()) or db.now_ts())
    )
    cutoff_ts = now - int(eff_idle_mins * 60)
    age_cutoff_ts = now - int(max(0.0, eff_max_age_mins) * 60) if eff_max_age_mins > 0 else -1
    min_char_threshold = max(0, int(min_chars or 0))

    ready: set[str] = set()
    with db.read_conn(db_path) as conn:
        candidates = conn.execute(
            "SELECT chat_key, scope, MAX(ts) AS max_ts, MIN(ts) AS min_ts, COUNT(*) AS cnt "
            "FROM raw_messages "
            "WHERE distilled = 0 "
            "GROUP BY chat_key, scope "
            "HAVING MAX(ts) <= ? "
            "   OR (? > 0 AND COUNT(*) >= ?) "
            "   OR (? >= 0 AND MIN(ts) <= ?) "
            "ORDER BY chat_key ASC",
            (cutoff_ts, eff_max_msgs, eff_max_msgs, age_cutoff_ts, age_cutoff_ts),
        ).fetchall()

        for cand in candidates:
            ck = str(cand[0] or "").strip()
            sc = str(cand[1] or "").strip()
            if not ck or not sc:
                continue
            if _window_has_substantive_content(conn, ck, sc, min_char_threshold):
                ready.add(ck)

    return sorted(ready)


__all__ = [
    "MEMORY_TRIGGER_CUES",
    "clean_message_for_storage",
    "compute_dedup_hash",
    "find_idle_windows",
    "has_trigger_cue",
    "record_message",
]
