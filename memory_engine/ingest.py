#!/usr/bin/env python3
"""Real-time raw message ingestion, dedup, profile touch, and window trigger evaluation.

Designed for sub-millisecond (<1ms) execution on every inbound/outbound chat message
using ONLY the Python 3 standard library and the SQLite WAL layer in ``db.py``.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3

from . import db, quality_gate, tokenizer

# ---------------------------------------------------------------------------
# Constants & High-Signal Personal/Life Trigger Cues
# ---------------------------------------------------------------------------

MAX_STORED_MESSAGE_CHARS = 2000
MAX_RAW_INGEST_INPUT_CHARS = 16000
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


def clean_message_for_storage(text: str, role: str = "user") -> str:
    """Truncate huge inbound payloads before stripping synthetic blocks, neutralize forged tags/fences, reject unworthy text, and cap at 1000 chars."""
    if not text:
        return ""
    norm_role = str(role or "user").strip().lower() or "user"
    raw_text = str(text)
    if len(raw_text) > MAX_RAW_INGEST_INPUT_CHARS:
        raw_text = raw_text[:MAX_RAW_INGEST_INPUT_CHARS]
    cleaned = quality_gate.strip_synthetic_blocks(raw_text).strip()
    if not cleaned:
        return ""
    ctrl_re = getattr(quality_gate, "_CONTROL_REPLY_RE", _FALLBACK_CONTROL_REPLY_RE)
    err_re = getattr(quality_gate, "_UPSTREAM_ERROR_RE", _FALLBACK_UPSTREAM_ERROR_RE)
    if ctrl_re.match(cleaned) or err_re.search(cleaned):
        return ""
    if norm_role == "assistant":
        dir_re = getattr(quality_gate, "_QQ_DIRECTIVE_RE", _FALLBACK_QQ_DIRECTIVE_RE)
        if not dir_re.sub("", cleaned).strip():
            return ""
    cleaned = quality_gate.neutralize_prompt_text(cleaned).strip()
    cleaned = quality_gate.redact_sensitive_text(cleaned).strip()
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
    """Normalize (chat_key, scope, eff_is_group, gid, uid) with strict scope consistency."""
    raw_ck = str(chat_key or "").strip()
    gid = db.sanitize_uid(group_id)
    uid = db.sanitize_uid(sender_uid)
    eff_is_group = bool(is_group)

    if raw_ck and raw_ck.startswith(_EXPLICIT_CHAT_KEY_PREFIXES):
        ck_is_group, ck_gid, ck_uid = db.parse_chat_key(raw_ck)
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
            if role == "user" and not uid:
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


def _evaluate_trigger(
    conn: sqlite3.Connection,
    chat_key: str,
    scope: str,
    is_group: bool,
    role: str,
    clean_text: str,
    ts: int,
    is_trivial: bool | None = None,
) -> tuple[bool, float, str]:
    """Evaluate whether a newly recorded message should trigger consolidation."""
    if role != "user":
        return False, 0.0, ""

    last_cons_ts = _parse_float_meta(conn, f"last_consolidated:{chat_key}", 0.0)
    elapsed = float(ts) - last_cons_ts
    msg_trivial = tokenizer.is_trivial_message(clean_text) if is_trivial is None else bool(is_trivial)

    # High-signal fast path
    if (
        not msg_trivial
        and has_trigger_cue(clean_text)
        and elapsed >= HIGH_SIGNAL_COOLDOWN_SECS
    ):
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

    clean_text = clean_message_for_storage(text, role=norm_role)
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

    now = db.now_ts() if ts is None else (db.parse_ts(ts, db.now_ts()) or db.now_ts())
    clean_sender_name = quality_gate.sanitize_prompt_singleline(
        str(sender_name or ""), max_len=MAX_SENDER_NAME_CHARS
    )
    clean_group_name = quality_gate.sanitize_prompt_singleline(
        str(group_name or ""), max_len=MAX_SENDER_NAME_CHARS
    )
    dedup_hash = compute_dedup_hash(norm_role, uid, clean_text)
    ev_uid = str(event_uid or "").strip() or db.new_event_uid()
    corr_uid = str(corrects_event_uid or "").strip()[:64]
    content_sha256 = hashlib.sha256(clean_text.encode("utf-8")).hexdigest()
    dedup_secs = max(0, int(dedup_window_secs or 0))
    msg_is_trivial = tokenizer.is_trivial_message(clean_text)

    with db.write_tx(db_path) as conn:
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
                clean_sender_name,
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
            db.set_meta(conn, "last_inbound_ts", str(now), updated_at=now)
            if eff_is_group:
                db.upsert_profile_touch(
                    conn,
                    profile_key=f"user_public:{uid}",
                    scope="user_public",
                    entity_id=uid,
                    nickname=clean_sender_name,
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
                            if not clean_group_name:
                                should_touch_group = False
                            else:
                                existing_nicks = [
                                    str(x).strip()
                                    for x in db.json_loads_safe(grp_row[0], [])
                                    if str(x).strip()
                                ]
                                if existing_nicks and existing_nicks[-1] == clean_group_name:
                                    should_touch_group = False
                    if should_touch_group:
                        db.upsert_profile_touch(
                            conn,
                            profile_key=f"group:{gid}",
                            scope=f"group:{gid}",
                            entity_id=gid,
                            nickname=clean_group_name,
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
                    nickname=clean_sender_name,
                    group_id="",
                    ts=now,
                    inc_msg=1,
                )

    # Evaluate trigger OUTSIDE write_tx so we never hold the SQLite write lock while scanning.
    if norm_role == "user":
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
