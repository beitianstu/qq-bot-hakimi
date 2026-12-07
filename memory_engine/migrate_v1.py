#!/usr/bin/env python3
"""Lossless, 100% idempotent v1 JSON -> SQLite v2 migration tool.

Reads v1 per-user memory JSON files from `data/user_memories/*.json` in strict
read-only mode (NEVER modifies or deletes any files in `v1_dir`) and populates
the SQLite v2 Memory Engine database (`profiles`, `memories`, `memories_fts`,
`raw_messages`, `meta_kv`, `audit_logs`).

Re-running on the same database produces zero duplicates and preserves existing
v2 state cleanly. Python 3 standard library ONLY.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
from typing import Any, Sequence

if __package__:
    from . import db, firewall, ledger, normalize, quality_gate, tokenizer
else:
    _ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _ROOT not in sys.path:
        sys.path.insert(0, _ROOT)
    from memory_engine import db, firewall, ledger, normalize, quality_gate, tokenizer

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)
from hakimi.infra import sqlite as _infra_sqlite  # noqa: E402

# MEM-L1: Refuse oversized v1 JSON files (> 5 MiB) before reading into memory
MAX_V1_FILE_BYTES = 5 * 1024 * 1024


# ---------------------------------------------------------------------------
# Path & Deterministic ID Helpers
# ---------------------------------------------------------------------------

def default_v1_dir() -> str:
    """Return the v1 JSON user memory directory (respecting USER_MEMORY_DIR)."""
    raw = os.environ.get("USER_MEMORY_DIR", "").strip()
    if raw:
        return os.path.expanduser(raw)
    return os.path.join(db.PROJECT_DIR, "data", "user_memories")


def _v1_mem_id(uid: str, scope: str, kind: str, text: str) -> str:
    """Deterministic memory id so repeated migrations are 100% idempotent."""
    digest = hashlib.sha1(f"{uid}|{scope}|{kind}|{text}".encode("utf-8")).hexdigest()[:16]
    return f"v1_{digest}"


def _v1_raw_dedup(uid: str, scope: str, role: str, entry_id: str, text: str) -> str:
    """Deterministic dedup hash for migrated pending raw messages."""
    digest = hashlib.sha1(
        f"{uid}|{scope}|{role}|{entry_id}|{text[:120]}".encode("utf-8")
    ).hexdigest()[:20]
    return f"v1p_{digest}"


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------

def _dedup_ordered(items: list[Any], transform=None, limit: int = 0) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in items:
        val = transform(raw) if callable(transform) else str(raw or "").strip()
        if not val or val in seen:
            continue
        seen.add(val)
        out.append(val)
    if limit > 0 and len(out) > limit:
        out = out[-limit:]
    return out


def _upsert_profile_idempotent(
    conn: sqlite3.Connection,
    profile_key: str,
    scope: str,
    entity_id: str,
    nicknames: list[str],
    seen_groups: list[str],
    relationship: str,
    summary: str,
    msg_count: int,
    first_seen_ts: int,
    last_seen_ts: int,
    updated_at: int,
) -> None:
    """Insert or idempotently merge a v1 profile without doubling counts or lists."""
    row = conn.execute(
        "SELECT nicknames_json, seen_groups_json, relationship, summary, "
        "msg_count, first_seen_ts, last_seen_ts, updated_at, profile_updated_at "
        "FROM profiles WHERE profile_key = ?",
        (profile_key,),
    ).fetchone()

    clean_nicks = _dedup_ordered(nicknames, limit=8)
    clean_groups = _dedup_ordered(seen_groups, transform=db.sanitize_uid, limit=30)
    clean_rel = str(relationship or "").strip()
    clean_summary = str(summary or "").strip()
    clean_cnt = max(0, int(msg_count or 0))
    clean_first = max(0, int(first_seen_ts or 0))
    clean_last = max(0, int(last_seen_ts or 0))
    clean_upd = max(0, int(updated_at or 0))
    clean_prof_upd = clean_upd if (clean_rel or clean_summary) else 0

    if row is None:
        conn.execute(
            "INSERT INTO profiles("
            "profile_key, scope, entity_id, nicknames_json, seen_groups_json, "
            "relationship, summary, msg_count, first_seen_ts, last_seen_ts, updated_at, profile_updated_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                profile_key,
                scope,
                entity_id,
                db.json_dumps_compact(clean_nicks),
                db.json_dumps_compact(clean_groups),
                clean_rel,
                clean_summary,
                clean_cnt,
                clean_first,
                clean_last,
                clean_upd,
                clean_prof_upd,
            ),
        )
        return

    ex_nicks = _dedup_ordered(db.json_loads_safe(row["nicknames_json"], []), limit=8)
    ex_groups = _dedup_ordered(
        db.json_loads_safe(row["seen_groups_json"], []),
        transform=db.sanitize_uid,
        limit=30,
    )
    merged_nicks = _dedup_ordered(ex_nicks + clean_nicks, limit=8)
    merged_groups = _dedup_ordered(
        ex_groups + clean_groups,
        transform=db.sanitize_uid,
        limit=30,
    )

    ex_rel = str(row["relationship"] or "").strip()
    ex_sum = str(row["summary"] or "").strip()
    merged_rel = ex_rel if ex_rel else clean_rel
    merged_sum = ex_sum if ex_sum else clean_summary

    ex_cnt = max(0, int(row["msg_count"] or 0))
    merged_cnt = max(ex_cnt, clean_cnt)

    ex_first = int(row["first_seen_ts"] or 0)
    if ex_first > 0 and clean_first > 0:
        merged_first = min(ex_first, clean_first)
    else:
        merged_first = ex_first or clean_first

    ex_last = int(row["last_seen_ts"] or 0)
    merged_last = max(ex_last, clean_last)

    ex_upd = int(row["updated_at"] or 0)
    merged_upd = max(ex_upd, clean_upd)

    ex_prof_upd = int(row["profile_updated_at"] or 0)
    merged_prof_upd = max(ex_prof_upd, clean_prof_upd) if (merged_rel or merged_sum) else ex_prof_upd

    # Skip redundant write when nothing actually changed (strict idempotency)
    if (
        merged_nicks == ex_nicks
        and merged_groups == ex_groups
        and merged_rel == ex_rel
        and merged_sum == ex_sum
        and merged_cnt == ex_cnt
        and merged_first == ex_first
        and merged_last == ex_last
        and merged_prof_upd == ex_prof_upd
    ):
        return

    conn.execute(
        "UPDATE profiles SET "
        "nicknames_json = ?, seen_groups_json = ?, relationship = ?, summary = ?, "
        "msg_count = ?, first_seen_ts = ?, last_seen_ts = ?, updated_at = ?, profile_updated_at = ? "
        "WHERE profile_key = ?",
        (
            db.json_dumps_compact(merged_nicks),
            db.json_dumps_compact(merged_groups),
            merged_rel,
            merged_sum,
            merged_cnt,
            merged_first,
            merged_last,
            merged_upd,
            merged_prof_upd,
            profile_key,
        ),
    )


def _sqlite_ro_uri(resolved_db: str) -> str:
    """Build a percent-encoded SQLite read-only URI safe for paths with `#`, `?`, or `%`."""
    return _infra_sqlite.sqlite_ro_uri(resolved_db)


def _is_bot_uid(uid: str, bot_qq: str = "") -> bool:
    clean = normalize.sanitize_uid(uid)
    if not clean:
        return True
    if clean.lower() == "bot":
        return True
    return bool(bot_qq and clean == bot_qq)


_MIG_HARD_SECRET_FALLBACK_RE = re.compile(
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


def _redact_migrated_text(text: str) -> str:
    """Redact secrets/PII in migrated text with invisible-char/NFKC belt-and-suspenders (B-R6 P1-4)."""
    if not text:
        return ""
    out = normalize.redact_sensitive_text(text)
    norm_out = normalize.strip_invisible_and_nfkc(out)
    if norm_out and norm_out != out:
        red_norm = normalize.redact_sensitive_text(norm_out)
        if red_norm != norm_out:
            out = red_norm
            norm_out = normalize.strip_invisible_and_nfkc(out)
    if norm_out and quality_gate.is_sensitive(norm_out) and _MIG_HARD_SECRET_FALLBACK_RE.search(norm_out):
        out = _MIG_HARD_SECRET_FALLBACK_RE.sub("[REDACTED:SECRET]", norm_out)
    return out


def _clean_migrated_nickname(raw_val: Any, *, max_len: int = 64) -> str:
    """Sanitize a migrated nickname / sender_name, skipping secrets/PII and [REDACTED:*] placeholders (B-R6 P1-4)."""
    raw = str(raw_val or "").strip()
    if not raw:
        return ""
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
        or quality_gate.is_polluted_memory_field(raw)
    ):
        return ""
    clean = normalize.sanitize_prompt_singleline(raw, max_len=max_len)
    if not clean or "[REDACTED:" in clean or quality_gate.is_sensitive(clean):
        return ""
    return clean


def _build_owner_names_for_tombstone(
    nicknames: Sequence[str] | None = None,
    *,
    conn: sqlite3.Connection | None = None,
    owner_uid: str = "",
) -> set[str]:
    """Collect normalized owner display names / nicknames for tombstone matching (B-R7 P2-3)."""
    names: set[str] = set()
    for nk in nicknames or ():
        s = normalize.strip_invisible_and_nfkc(nk).strip()
        if len(s) >= 2:
            names.add(s)
    if conn is not None and owner_uid:
        names.update(firewall._collect_owner_names(owner_uid, conn=conn))
    return names


def _is_profile_piece_blocked(
    piece: str,
    *,
    conn: sqlite3.Connection | None = None,
    scope: str = "",
    owner_uid: str = "",
    group_id: str = "",
    nicknames: Sequence[str] | None = None,
    owner_names: set[str] | None = None,
) -> bool:
    """Return True if a profile summary/relationship piece is redacted/sensitive, restricted-disclosure, or tombstoned (B-R6 P2-3, B-R7 P2-3)."""
    p = str(piece or "").strip()
    if not p:
        return True
    if "[REDACTED:" in p or "[redacted:" in p.lower():
        return True
    red_p = _redact_migrated_text(p).strip()
    if (not red_p) or ("[REDACTED:" in red_p) or ("[redacted:" in red_p.lower()) or (red_p != p):
        return True
    if quality_gate.is_sensitive(p):
        return True
    if firewall.normalize_disclosure_policy("normal", text=p) != "normal":
        return True
    if conn is not None and owner_uid and scope:
        eff_owner_names = (
            set(owner_names)
            if owner_names is not None
            else _build_owner_names_for_tombstone(nicknames, conn=conn, owner_uid=owner_uid)
        )
        tomb = firewall.check_tombstone_block(
            conn,
            scope=scope,
            owner_uid=owner_uid,
            group_id=group_id,
            fact_key="",
            text=p,
            event_ts=0,
            evidence_origin="legacy_v3",
            pragmatic_mode="literal_assertion",
            owner_names=eff_owner_names or None,
        )
        if tomb is None and scope != "user_public":
            tomb = firewall.check_tombstone_block(
                conn,
                scope="user_public",
                owner_uid=owner_uid,
                group_id="",
                fact_key="",
                text=p,
                event_ts=0,
                evidence_origin="legacy_v3",
                pragmatic_mode="literal_assertion",
                owner_names=eff_owner_names or None,
            )
        if tomb is not None:
            return True
    if conn is not None:
        never_owner = owner_uid if (scope == "user_public" or scope.startswith("dm:") or owner_uid) else ""
        if ledger._conflicts_with_active_never(
            conn,
            scope=scope,
            owner_uid=never_owner,
            group_id=group_id,
            fact_key="",
            text=p,
        ):
            return True
    return False


def _sanitize_profile_field(
    text: str,
    max_len: int,
    *,
    conn: sqlite3.Connection | None = None,
    scope: str = "",
    owner_uid: str = "",
    group_id: str = "",
    nicknames: Sequence[str] | None = None,
) -> str:
    """Filter sensitive/redacted/meta/restricted-disclosure/tombstoned content from profile summary/relationship (MEM-H10, B-R6 P2-3, B-R7 P2-3)."""
    raw = str(text or "").strip()
    if not raw:
        return ""
    raw_norm = normalize.strip_invisible_and_nfkc(raw)
    if (
        quality_gate.is_sensitive(raw)
        or "[REDACTED:" in raw
        or "[redacted:" in raw.lower()
        or quality_gate.META_MEMORY_RE.search(raw_norm)
        or quality_gate._SYNTHETIC_BLOCK_DETECT_RE.search(raw_norm)
        or quality_gate.is_polluted_memory_field(raw)
    ):
        return ""
    cleaned = quality_gate.strip_synthetic_blocks(raw).strip()
    cleaned_norm = normalize.strip_invisible_and_nfkc(cleaned)
    if (
        not cleaned
        or "[REDACTED:" in cleaned
        or "[redacted:" in cleaned.lower()
        or quality_gate.is_sensitive(cleaned)
        or quality_gate.META_MEMORY_RE.search(cleaned_norm)
        or quality_gate.is_polluted_memory_field(cleaned)
    ):
        return ""

    # B-R6 P2-3 & B-R7 P2-3: Evaluate clauses BEFORE redacting/truncating so [REDACTED:*] colons
    # never fracture and owner-name-stripped tombstones block bare clauses (e.g. "住在上海").
    eff_owner_names = _build_owner_names_for_tombstone(
        nicknames, conn=conn, owner_uid=owner_uid
    )
    clauses = [
        cl.strip()
        for cl in firewall._TOMBSTONE_CLAUSE_SPLIT_RE.split(cleaned)
        if cl.strip()
    ]
    whole_blocked = _is_profile_piece_blocked(
        cleaned,
        conn=conn,
        scope=scope,
        owner_uid=owner_uid,
        group_id=group_id,
        owner_names=eff_owner_names,
    )
    clause_blocked = any(
        _is_profile_piece_blocked(
            cl,
            conn=conn,
            scope=scope,
            owner_uid=owner_uid,
            group_id=group_id,
            owner_names=eff_owner_names,
        )
        for cl in clauses
    )
    if whole_blocked or clause_blocked:
        kept = [
            cl
            for cl in clauses
            if not _is_profile_piece_blocked(
                cl,
                conn=conn,
                scope=scope,
                owner_uid=owner_uid,
                group_id=group_id,
                owner_names=eff_owner_names,
            )
        ]
        if not kept:
            return ""
        candidate = "，".join(kept)
        if _is_profile_piece_blocked(
            candidate,
            conn=conn,
            scope=scope,
            owner_uid=owner_uid,
            group_id=group_id,
            owner_names=eff_owner_names,
        ):
            return ""
    else:
        candidate = cleaned

    final_val = normalize.neutralize_prompt_text(candidate).strip()
    final_val = normalize.sanitize_prompt_singleline(final_val, max_len=max_len)
    if not final_val:
        return ""
    final_red = _redact_migrated_text(final_val).strip()
    if (
        not final_red
        or "[REDACTED:" in final_red
        or "[redacted:" in final_red.lower()
        or final_red != final_val
    ):
        return ""
    return final_val


def _sanitize_category(raw_cat: Any) -> str:
    """Redact, sanitize, and length-cap a migrated fact category (B-P2-1)."""
    raw = str(raw_cat or "").strip()
    if not raw:
        return "其他"
    red = normalize.redact_sensitive_text(raw).strip()
    norm_red = normalize.strip_invisible_and_nfkc(red)
    if (
        not red
        or red != raw
        or quality_gate.is_sensitive(raw)
        or quality_gate.is_polluted_memory_field(red)
        or quality_gate.META_MEMORY_RE.search(norm_red)
        or quality_gate._SYNTHETIC_BLOCK_DETECT_RE.search(norm_red)
    ):
        return "其他"
    clean = normalize.sanitize_prompt_singleline(red, max_len=16)
    return clean or "其他"


def _filter_migrated_memory_text(text: str, scope: str) -> str:
    """Validate, redact, and neutralize a v1 memory entry through `quality_gate` & `normalize` (MEM-H10, B-R8 P1-3).

    Rejects any memory text containing literal ``[REDACTED:`` or altered by secret redaction
    so redacted secret placeholders never persist into active ``memories``.
    """
    raw = str(text or "").strip()
    if not raw or "[REDACTED:" in raw or "[redacted:" in raw.lower():
        return ""
    cleaned = quality_gate.strip_synthetic_blocks(raw).strip()
    if not cleaned or "[REDACTED:" in cleaned or "[redacted:" in cleaned.lower():
        return ""
    gate = quality_gate.check_write_candidate(text=cleaned, scope=scope)
    if not gate.get("allowed"):
        return ""
    red = _redact_migrated_text(cleaned).strip()
    if (
        not red
        or red != cleaned
        or "[REDACTED:" in red
        or "[redacted:" in red.lower()
    ):
        return ""
    norm_cleaned = normalize.strip_invisible_and_nfkc(cleaned).strip()
    if norm_cleaned and normalize.redact_sensitive_text(norm_cleaned).strip() != norm_cleaned:
        return ""
    neutralized = normalize.neutralize_prompt_text(red).strip()
    if not neutralized or "[REDACTED:" in neutralized or "[redacted:" in neutralized.lower():
        return ""
    final_val = normalize.sanitize_prompt_singleline(neutralized, max_len=180)
    if not final_val or "[REDACTED:" in final_val or "[redacted:" in final_val.lower():
        return ""
    return final_val


def _filter_migrated_raw_text(text: str, role: str) -> str:
    """Filter, redact, and neutralize migrated pending raw messages (MEM-H10, B-R6 P1-4)."""
    raw = str(text or "").strip()
    if not raw or quality_gate.is_unworthy_storage_text(raw, role=role):
        return ""
    cleaned = quality_gate.strip_synthetic_blocks(raw).strip()
    if not cleaned:
        return ""
    cleaned = normalize.neutralize_prompt_text(cleaned).strip()
    cleaned = _redact_migrated_text(cleaned).strip()
    if not cleaned:
        return ""
    if len(cleaned) > 1000:
        cleaned = cleaned[:1000].rstrip()
    return cleaned


def _load_existing_ids_readonly(resolved_db: str) -> tuple[set[str], set[tuple[str, str]], dict[str, int]]:
    """Inspect existing memory IDs, raw (chat_key, dedup_hash) pairs, and deleted_user watermarks without modifying DB."""
    if not resolved_db or resolved_db == ":memory:" or (not resolved_db.startswith("file:") and not os.path.exists(resolved_db)):
        return set(), set(), {}

    mem_ids: set[str] = set()
    raw_keys: set[tuple[str, str]] = set()
    deleted_wm: dict[str, int] = {}
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(_sqlite_ro_uri(resolved_db), uri=True, timeout=5.0)
        tables = {
            str(r[0])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if "memories" in tables:
            mem_ids = {
                str(r[0])
                for r in conn.execute("SELECT id FROM memories").fetchall()
                if r[0]
            }
        if "raw_messages" in tables:
            raw_keys = {
                (str(r[0] or ""), str(r[1]))
                for r in conn.execute(
                    "SELECT chat_key, dedup_hash FROM raw_messages WHERE dedup_hash != ''"
                ).fetchall()
                if r[1]
            }
        if "meta_kv" in tables:
            deleted_wm = db.get_user_deleted_watermarks(conn)
    except sqlite3.Error:
        return set(), set(), {}
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
    return mem_ids, raw_keys, deleted_wm


def _parse_fact_item(item: Any) -> tuple[str, str, str]:
    """Normalize a v1 fact dict/string into (text, category, occurred_at)."""
    if isinstance(item, dict):
        text = str(item.get("text") or "").strip()
        cat = _sanitize_category(item.get("category"))
        upd = str(item.get("updated_at") or "").strip()[:10]
        return text, cat, upd
    if isinstance(item, str):
        return item.strip(), "其他", ""
    return "", "其他", ""


def _parse_joke_item(item: Any) -> tuple[str, str]:
    """Normalize a v1 inside_joke dict/string into (text, occurred_at)."""
    if isinstance(item, dict):
        text = str(item.get("text") or "").strip()
        upd = str(item.get("updated_at") or "").strip()[:10]
        return text, upd
    if isinstance(item, str):
        return item.strip(), ""
    return "", ""


# ---------------------------------------------------------------------------
# Main Migration Entry Point
# ---------------------------------------------------------------------------

def migrate_v1_directory(
    v1_dir: str | None = None,
    db_path: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Migrate all v1 JSON user memory files into SQLite v2 without modifying v1_dir.

    Args:
        v1_dir: Directory containing v1 `<uid>.json` files (defaults to `default_v1_dir()`).
        db_path: Target SQLite database path (defaults to `db.default_db_path()`).
        dry_run: If True, perform zero database writes and return exact projected counts.

    Returns:
        Detailed migration statistics dict.
    """
    src_dir = os.path.abspath(os.path.expanduser(v1_dir)) if v1_dir else default_v1_dir()
    resolved_db = (
        db.default_db_path()
        if db_path is None or not str(db_path).strip()
        else (
            str(db_path).strip()
            if str(db_path).strip() == ":memory:" or str(db_path).strip().startswith("file:")
            else os.path.abspath(os.path.expanduser(str(db_path).strip()))
        )
    )

    stats: dict[str, Any] = {
        "v1_dir": src_dir,
        "db_path": resolved_db,
        "dry_run": bool(dry_run),
        "files_scanned": 0,
        "files_skipped_symlink": 0,
        "files_skipped_oversize": 0,
        "users_skipped_bot": 0,
        "users_skipped_deleted": 0,
        "users_migrated": 0,
        "public_profiles": 0,
        "dm_profiles": 0,
        "group_profiles": 0,
        "public_facts": 0,
        "public_jokes": 0,
        "dm_facts": 0,
        "dm_jokes": 0,
        "memories_inserted": 0,
        "memories_skipped_existing": 0,
        "memories_rejected_quality_gate": 0,
        "memories_rejected_tombstone": 0,
        "memories_rejected_never_policy": 0,
        "pending_public_msgs": 0,
        "pending_dm_msgs": 0,
        "raw_inserted": 0,
        "raw_skipped_existing": 0,
        "raw_rejected_quality_gate": 0,
        "raw_rejected_tombstone": 0,
        "raw_skipped_unknown_group": 0,
        "group_members_upserted": 0,
        "errors": [],
    }

    if not os.path.isdir(src_dir):
        stats["errors"].append(f"v1_dir_not_found:{src_dir}")
        return stats

    try:
        filenames = sorted(
            fname
            for fname in os.listdir(src_dir)
            if not fname.startswith(".") and fname.endswith(".json")
        )
    except OSError as exc:
        stats["errors"].append(f"v1_dir_list_error:{exc}")
        return stats

    # Phase A: Read & validate all v1 JSON files strictly read-only (MEM-L1: no symlinks, <= 5 MiB)
    parsed_records: list[tuple[str, str, dict[str, Any]]] = []
    for fname in filenames:
        full_path = os.path.join(src_dir, fname)
        if os.path.islink(full_path):
            stats["files_skipped_symlink"] += 1
            continue
        try:
            st = os.lstat(full_path)
        except OSError as exc:
            stats["errors"].append(f"stat_error:{fname}:{exc}")
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if st.st_size > MAX_V1_FILE_BYTES:
            stats["files_skipped_oversize"] += 1
            continue
        stats["files_scanned"] += 1
        try:
            open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(full_path, open_flags)
            try:
                fh = os.fdopen(fd, "r", encoding="utf-8")
            except Exception:
                os.close(fd)
                raise
            with fh:
                fst = os.fstat(fh.fileno())
                if not stat.S_ISREG(fst.st_mode) or fst.st_size > MAX_V1_FILE_BYTES:
                    stats["files_skipped_oversize"] += 1
                    continue
                obj = json.load(fh)
        except Exception as exc:
            stats["errors"].append(f"json_read_error:{fname}:{exc}")
            continue
        if not isinstance(obj, dict):
            stats["errors"].append(f"invalid_json_root:{fname}")
            continue
        uid = normalize.sanitize_uid(obj.get("user_id") or fname[:-5])
        if not uid:
            stats["errors"].append(f"empty_uid:{fname}")
            continue
        parsed_records.append((fname, uid, obj))

    now = db.now_ts()
    seen_group_profiles: set[str] = set()
    bot_qq = normalize.sanitize_uid(os.environ.get("BOT_QQ_ID", ""))

    # Dry-run path: zero DB writes, side-effect-free projection
    if dry_run:
        seen_mem_ids, seen_raw_hashes, deleted_watermarks = _load_existing_ids_readonly(resolved_db)

        for _, uid, obj in parsed_records:
            if _is_bot_uid(uid, bot_qq):
                stats["users_skipped_bot"] += 1
                continue
            if deleted_watermarks.get(uid, 0) > 0:
                stats["users_skipped_deleted"] += 1
                continue
            stats["users_migrated"] += 1
            stats["public_profiles"] += 1

            seen_groups = [
                g
                for g in _dedup_ordered(
                    obj.get("seen_groups") if isinstance(obj.get("seen_groups"), list) else [],
                    transform=normalize.sanitize_uid,
                    limit=30,
                )
                if g.lower() != "unknown"
            ]
            for gid in seen_groups:
                seen_group_profiles.add(gid)

            pub = obj.get("public_profile") if isinstance(obj.get("public_profile"), dict) else {}
            dm = obj.get("dm_profile") if isinstance(obj.get("dm_profile"), dict) else {}
            pending_pub = (
                obj.get("pending_public_msgs")
                if isinstance(obj.get("pending_public_msgs"), list)
                else []
            )
            pending_dm = (
                obj.get("pending_dm_msgs")
                if isinstance(obj.get("pending_dm_msgs"), list)
                else []
            )

            dm_summary = str(dm.get("summary") or "").strip()
            dm_rel = str(dm.get("relationship") or "").strip()
            dm_facts = dm.get("facts") if isinstance(dm.get("facts"), list) else []
            dm_jokes = dm.get("inside_jokes") if isinstance(dm.get("inside_jokes"), list) else []
            if dm_summary or dm_rel or dm_facts or dm_jokes or pending_dm:
                stats["dm_profiles"] += 1

            def _sim_mem(scope: str, kind: str, text: str) -> None:
                clean_text = _filter_migrated_memory_text(text, scope)
                if not clean_text:
                    stats["memories_rejected_quality_gate"] += 1
                    return
                mid = _v1_mem_id(uid, scope, kind, clean_text)
                if mid in seen_mem_ids:
                    stats["memories_skipped_existing"] += 1
                else:
                    seen_mem_ids.add(mid)
                    stats["memories_inserted"] += 1

            for item in (pub.get("facts") if isinstance(pub.get("facts"), list) else []):
                text, cat, _ = _parse_fact_item(item)
                if not text:
                    continue
                stats["public_facts"] += 1
                kind = "episodic" if cat == "事件" else "stable"
                _sim_mem("user_public", kind, text)

            for item in (
                pub.get("inside_jokes") if isinstance(pub.get("inside_jokes"), list) else []
            ):
                text, _ = _parse_joke_item(item)
                if not text:
                    continue
                stats["public_jokes"] += 1
                _sim_mem("user_public", "joke", text)

            dm_scope = f"dm:{uid}"
            for item in dm_facts:
                text, cat, _ = _parse_fact_item(item)
                if not text:
                    continue
                stats["dm_facts"] += 1
                kind = "episodic" if cat == "事件" else "stable"
                _sim_mem(dm_scope, kind, text)

            for item in dm_jokes:
                text, _ = _parse_joke_item(item)
                if not text:
                    continue
                stats["dm_jokes"] += 1
                _sim_mem(dm_scope, "joke", text)

            def _sim_raw(chat_key: str, scope: str, role: str, entry_id: str, text: str) -> None:
                clean_text = _filter_migrated_raw_text(text, role)
                if not clean_text:
                    stats["raw_rejected_quality_gate"] += 1
                    return
                dh = _v1_raw_dedup(uid, scope, role, entry_id, clean_text)
                rk = (chat_key, dh)
                if rk in seen_raw_hashes:
                    stats["raw_skipped_existing"] += 1
                else:
                    seen_raw_hashes.add(rk)
                    stats["raw_inserted"] += 1

            for idx, m in enumerate(pending_pub):
                if not isinstance(m, dict):
                    continue
                text = str(m.get("text") or "").strip()
                if not text:
                    continue
                stats["pending_public_msgs"] += 1
                raw_gid = m.get("group") or (seen_groups[-1] if seen_groups else "")
                gid = normalize.sanitize_uid(raw_gid)
                if not gid or gid.lower() == "unknown":
                    stats["raw_skipped_unknown_group"] += 1
                    continue
                seen_group_profiles.add(gid)
                chat_key = f"g:{gid}"
                scope = f"group:{gid}"
                entry_id = str(m.get("id") or f"idx{idx}")
                _sim_raw(chat_key, scope, "user", entry_id, text)
                bot_reply = str(m.get("bot_reply") or "").strip()
                if bot_reply and bot_reply.upper() != "NO_REPLY":
                    _sim_raw(chat_key, scope, "assistant", entry_id, bot_reply)

            for idx, m in enumerate(pending_dm):
                if not isinstance(m, dict):
                    continue
                text = str(m.get("text") or "").strip()
                if not text:
                    continue
                stats["pending_dm_msgs"] += 1
                entry_id = str(m.get("id") or f"idx{idx}")
                _sim_raw(dm_scope, dm_scope, "user", entry_id, text)
                bot_reply = str(m.get("bot_reply") or "").strip()
                if bot_reply and bot_reply.upper() != "NO_REPLY":
                    _sim_raw(dm_scope, dm_scope, "assistant", entry_id, bot_reply)

        stats["group_profiles"] = len(seen_group_profiles)
        return stats

    # Phase B: Write to SQLite inside a single atomic BEGIN IMMEDIATE transaction
    with db.write_tx(resolved_db) as conn:
        deleted_watermarks = db.get_user_deleted_watermarks(conn)
        pending_raw_rows: list[dict[str, Any]] = []

        def _upsert_group_member(gid_val: str, uid_val: str, ts_val: int) -> None:
            clean_g = normalize.sanitize_uid(gid_val)
            clean_u = normalize.sanitize_uid(uid_val)
            if not clean_g or clean_g.lower() == "unknown" or _is_bot_uid(clean_u, bot_qq):
                return
            conn.execute(
                "INSERT INTO group_members(group_id, user_id, last_seen_ts) VALUES (?, ?, ?) "
                "ON CONFLICT(group_id, user_id) DO UPDATE SET last_seen_ts = MAX(last_seen_ts, excluded.last_seen_ts)",
                (clean_g, clean_u, int(ts_val or 0)),
            )
            stats["group_members_upserted"] += 1

        # Helper to insert one pending raw message idempotently by (chat_key, dedup_hash)
        def _insert_raw(
            chat_key: str,
            scope: str,
            group_id: str,
            sender_uid: str,
            sender_name: str,
            role: str,
            text: str,
            dedup_hash: str,
            ts: int,
            event_uid: str,
            content_sha256: str,
        ) -> None:
            exists = conn.execute(
                "SELECT 1 FROM raw_messages WHERE chat_key = ? AND dedup_hash = ? LIMIT 1",
                (chat_key, dedup_hash),
            ).fetchone()
            if exists is not None:
                stats["raw_skipped_existing"] += 1
                return
            conn.execute(
                "INSERT INTO raw_messages("
                "chat_key, scope, group_id, sender_uid, sender_name, role, text, "
                "dedup_hash, ts, distilled, window_id, event_uid, content_sha256, corrects_event_uid"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?, ?, '')",
                (
                    chat_key,
                    scope,
                    group_id,
                    sender_uid,
                    sender_name,
                    role,
                    text,
                    dedup_hash,
                    ts,
                    event_uid,
                    content_sha256,
                ),
            )
            if role == "user" and group_id:
                _upsert_group_member(group_id, sender_uid, ts)
            stats["raw_inserted"] += 1

        for _, uid, obj in parsed_records:
            if _is_bot_uid(uid, bot_qq):
                stats["users_skipped_bot"] += 1
                continue
            if deleted_watermarks.get(uid, 0) > 0:
                stats["users_skipped_deleted"] += 1
                continue
            raw_first_seen = db.parse_ts(obj.get("first_seen"), 0)
            raw_last_seen = db.parse_ts(obj.get("last_seen"), 0)
            first_seen_ts = min(raw_first_seen, now) if raw_first_seen > 0 else now
            last_seen_ts = min(raw_last_seen, now) if raw_last_seen > 0 else first_seen_ts
            if first_seen_ts > last_seen_ts:
                first_seen_ts = last_seen_ts
            msg_count = max(0, int(obj.get("msg_count") or 0))

            # B-R5 P1-4: NEVER inherit user-global last_seen as a pending message timestamp!
            # Missing (<= 0) or future (>= now) timestamps ALWAYS fall back to historical ts = 1.
            def _resolve_pending_msg_ts(raw_val: Any) -> int:
                raw_ts = db.parse_ts(raw_val, 0)
                if 0 < raw_ts < now:
                    return raw_ts
                return 1

            nicknames = _dedup_ordered(
                obj.get("nicknames") if isinstance(obj.get("nicknames"), list) else [],
                transform=lambda x: _clean_migrated_nickname(x, max_len=64),
                limit=8,
            )
            owner_names = _build_owner_names_for_tombstone(
                nicknames, conn=conn, owner_uid=uid
            )

            def _is_pending_msg_tombstoned(
                scope_val: str,
                group_id_val: str,
                owner_uid_val: str,
                msg_text: str,
                *,
                extra_name: str = "",
            ) -> bool:
                if not msg_text:
                    return False
                eff_names = set(owner_names)
                if extra_name:
                    en = normalize.strip_invisible_and_nfkc(extra_name).strip()
                    if len(en) >= 2:
                        eff_names.add(en)
                tomb = firewall.check_tombstone_block(
                    conn,
                    scope=scope_val,
                    owner_uid=owner_uid_val,
                    group_id=group_id_val,
                    fact_key="",
                    text=msg_text,
                    event_ts=0,
                    evidence_origin="legacy_v3",
                    pragmatic_mode="literal_assertion",
                    owner_names=eff_names or None,
                )
                if tomb is None and scope_val != "user_public" and owner_uid_val:
                    tomb = firewall.check_tombstone_block(
                        conn,
                        scope="user_public",
                        owner_uid=owner_uid_val,
                        group_id="",
                        fact_key="",
                        text=msg_text,
                        event_ts=0,
                        evidence_origin="legacy_v3",
                        pragmatic_mode="literal_assertion",
                        owner_names=eff_names or None,
                    )
                return tomb is not None
            seen_groups = [
                g
                for g in _dedup_ordered(
                    obj.get("seen_groups") if isinstance(obj.get("seen_groups"), list) else [],
                    transform=normalize.sanitize_uid,
                    limit=30,
                )
                if g.lower() != "unknown"
            ]

            pub = obj.get("public_profile") if isinstance(obj.get("public_profile"), dict) else {}
            dm = obj.get("dm_profile") if isinstance(obj.get("dm_profile"), dict) else {}
            pending_pub = (
                obj.get("pending_public_msgs")
                if isinstance(obj.get("pending_public_msgs"), list)
                else []
            )
            pending_dm = (
                obj.get("pending_dm_msgs")
                if isinstance(obj.get("pending_dm_msgs"), list)
                else []
            )

            # 1. Upsert user_public profile
            _upsert_profile_idempotent(
                conn=conn,
                profile_key=f"user_public:{uid}",
                scope="user_public",
                entity_id=uid,
                nicknames=nicknames,
                seen_groups=seen_groups,
                relationship=_sanitize_profile_field(
                    str(pub.get("relationship") or ""),
                    max_len=40,
                    conn=conn,
                    scope="user_public",
                    owner_uid=uid,
                    nicknames=nicknames,
                ),
                summary=_sanitize_profile_field(
                    str(pub.get("summary") or ""),
                    max_len=160,
                    conn=conn,
                    scope="user_public",
                    owner_uid=uid,
                    nicknames=nicknames,
                ),
                msg_count=msg_count,
                first_seen_ts=first_seen_ts,
                last_seen_ts=last_seen_ts,
                updated_at=last_seen_ts,
            )
            stats["users_migrated"] += 1
            stats["public_profiles"] += 1

            # 2. Upsert DM profile if any DM data exists (strict DM isolation)
            dm_scope = f"dm:{uid}"
            dm_summary = _sanitize_profile_field(
                str(dm.get("summary") or ""),
                max_len=160,
                conn=conn,
                scope=dm_scope,
                owner_uid=uid,
                nicknames=nicknames,
            )
            dm_rel = _sanitize_profile_field(
                str(dm.get("relationship") or ""),
                max_len=40,
                conn=conn,
                scope=dm_scope,
                owner_uid=uid,
                nicknames=nicknames,
            )
            dm_facts = dm.get("facts") if isinstance(dm.get("facts"), list) else []
            dm_jokes = dm.get("inside_jokes") if isinstance(dm.get("inside_jokes"), list) else []
            if (
                str(dm.get("summary") or "").strip()
                or str(dm.get("relationship") or "").strip()
                or dm_facts
                or dm_jokes
                or pending_dm
            ):
                _upsert_profile_idempotent(
                    conn=conn,
                    profile_key=f"dm:{uid}",
                    scope=dm_scope,
                    entity_id=uid,
                    nicknames=nicknames,
                    seen_groups=[],
                    relationship=dm_rel,
                    summary=dm_summary,
                    msg_count=len(pending_dm),
                    first_seen_ts=first_seen_ts,
                    last_seen_ts=last_seen_ts,
                    updated_at=last_seen_ts,
                )
                stats["dm_profiles"] += 1

            # 3. Ensure group:<gid> profile rows and group_members entries exist for seen_groups
            for gid in seen_groups:
                seen_group_profiles.add(gid)
                conn.execute(
                    "INSERT OR IGNORE INTO profiles("
                    "profile_key, scope, entity_id, nicknames_json, seen_groups_json, "
                    "relationship, summary, msg_count, first_seen_ts, last_seen_ts, updated_at"
                    ") VALUES (?, ?, ?, '[]', '[]', '', '', 0, ?, ?, ?)",
                    (f"group:{gid}", f"group:{gid}", gid, first_seen_ts, last_seen_ts, last_seen_ts),
                )
                _upsert_group_member(gid, uid, last_seen_ts)

            # Helper to insert one v1 memory idempotently + sync FTS5 (filtered via quality_gate, tombstones & normalize)
            def _insert_mem(
                scope: str,
                kind: str,
                category: str,
                text: str,
                occurred_at: str,
            ) -> None:
                clean_text = _filter_migrated_memory_text(text, scope)
                if not clean_text:
                    stats["memories_rejected_quality_gate"] += 1
                    return
                clean_cat = _sanitize_category(category)
                eff_occ = normalize.clamp_occurred_at(occurred_at) if occurred_at else ""
                mem_id = _v1_mem_id(uid, scope, kind, clean_text)
                keywords = tokenizer.auto_keywords(clean_text)
                keywords_json = db.json_dumps_compact(keywords)
                # B-R2 P1-6 & B-R3 P1-3: Clamp item_ts strictly <= now and pass event_ts=0
                # to tombstone check so historical V1 JSON files can NEVER resurrect tombstones.
                raw_item_ts = db.parse_ts(eff_occ, 0) or last_seen_ts or now
                item_ts = min(raw_item_ts, now)
                scope_gid = normalize.sanitize_uid(scope[6:]) if scope.startswith("group:") else ""
                tomb = firewall.check_tombstone_block(
                    conn,
                    scope=scope,
                    owner_uid=uid,
                    group_id=scope_gid,
                    fact_key="",
                    text=clean_text,
                    event_ts=0,
                    evidence_origin="legacy_v3",
                    pragmatic_mode="literal_assertion",
                    owner_names=owner_names or None,
                )
                if tomb is None and scope.startswith("group:") and uid:
                    tomb = firewall.check_tombstone_block(
                        conn,
                        scope="user_public",
                        owner_uid=uid,
                        group_id="",
                        fact_key="",
                        text=clean_text,
                        event_ts=0,
                        evidence_origin="legacy_v3",
                        pragmatic_mode="literal_assertion",
                        owner_names=owner_names or None,
                    )
                if tomb is not None:
                    stats["memories_rejected_tombstone"] += 1
                    return
                hist_json = db.json_dumps_compact([{"action": "migrated_v1", "ts": item_ts}])
                disc_policy = firewall.normalize_disclosure_policy(
                    "", text=clean_text, allow_never=False
                )
                # B-R9 P1-1: Never migrate a non-'never' memory conflicting with an already-active 'never' row
                if disc_policy != "never" and ledger._conflicts_with_active_never(
                    conn,
                    scope=scope,
                    owner_uid=uid,
                    group_id=scope_gid,
                    fact_key="",
                    text=clean_text,
                ):
                    stats["memories_rejected_never_policy"] += 1
                    return

                cur = conn.execute(
                    "INSERT OR IGNORE INTO memories("
                    "id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                    "keywords_json, importance, proof_count, occurred_at, "
                    "last_mentioned_ts, last_recalled_ts, status, superseded_by, "
                    "history_json, source_window_id, embedding, created_at, updated_at, disclosure_policy"
                    ") VALUES (?, ?, ?, '', ?, ?, '', ?, ?, 3, 1, ?, ?, 0, 'active', '', ?, 'v1_migrate', NULL, ?, ?, ?)",
                    (
                        mem_id,
                        scope,
                        uid,
                        kind,
                        clean_cat,
                        clean_text,
                        keywords_json,
                        eff_occ,
                        item_ts,
                        hist_json,
                        item_ts,
                        item_ts,
                        disc_policy,
                    ),
                )
                if cur.rowcount and cur.rowcount > 0:
                    db.sync_memory_fts(
                        conn,
                        mem_id=mem_id,
                        scope=scope,
                        owner_uid=uid,
                        group_id="",
                        text=clean_text,
                        keywords=keywords,
                        status="active",
                        disclosure_policy=disc_policy,
                    )
                    stats["memories_inserted"] += 1
                else:
                    stats["memories_skipped_existing"] += 1

            # 4. Migrate public_profile.facts & inside_jokes
            pub_facts = pub.get("facts") if isinstance(pub.get("facts"), list) else []
            for item in pub_facts:
                text, cat, occ = _parse_fact_item(item)
                if not text:
                    continue
                stats["public_facts"] += 1
                kind = "episodic" if cat == "事件" else "stable"
                _insert_mem("user_public", kind, cat, text, occ)

            pub_jokes = pub.get("inside_jokes") if isinstance(pub.get("inside_jokes"), list) else []
            for item in pub_jokes:
                text, occ = _parse_joke_item(item)
                if not text:
                    continue
                stats["public_jokes"] += 1
                _insert_mem("user_public", "joke", "内部梗", text, occ)

            # 5. Migrate dm_profile.facts & inside_jokes (isolated under dm:<uid>)
            for item in dm_facts:
                text, cat, occ = _parse_fact_item(item)
                if not text:
                    continue
                stats["dm_facts"] += 1
                kind = "episodic" if cat == "事件" else "stable"
                _insert_mem(dm_scope, kind, cat, text, occ)

            for item in dm_jokes:
                text, occ = _parse_joke_item(item)
                if not text:
                    continue
                stats["dm_jokes"] += 1
                _insert_mem(dm_scope, "joke", "内部梗", text, occ)

            default_nick = nicknames[-1] if nicknames else ""

            # 6. Collect pending_public_msgs for chronologically sorted insertion (MEM-H10: reject g:unknown)
            for idx, m in enumerate(pending_pub):
                if not isinstance(m, dict):
                    continue
                text = str(m.get("text") or "").strip()
                if not text:
                    continue
                stats["pending_public_msgs"] += 1
                raw_gid = m.get("group") or (seen_groups[-1] if seen_groups else "")
                gid = normalize.sanitize_uid(raw_gid)
                if not gid or gid.lower() == "unknown":
                    stats["raw_skipped_unknown_group"] += 1
                    continue
                if gid not in seen_group_profiles:
                    seen_group_profiles.add(gid)
                    conn.execute(
                        "INSERT OR IGNORE INTO profiles("
                        "profile_key, scope, entity_id, nicknames_json, seen_groups_json, "
                        "relationship, summary, msg_count, first_seen_ts, last_seen_ts, updated_at"
                        ") VALUES (?, ?, ?, '[]', '[]', '', '', 0, ?, ?, ?)",
                        (
                            f"group:{gid}",
                            f"group:{gid}",
                            gid,
                            first_seen_ts,
                            last_seen_ts,
                            last_seen_ts,
                        ),
                    )
                chat_key = f"g:{gid}"
                scope = f"group:{gid}"
                raw_pub_sname = str(m.get("name") or "").strip()
                sender_name = (
                    _clean_migrated_nickname(raw_pub_sname, max_len=80)
                    if raw_pub_sname
                    else _clean_migrated_nickname(default_nick, max_len=80)
                )
                entry_id = str(m.get("id") or f"idx{idx}")
                msg_ts = _resolve_pending_msg_ts(m.get("ts"))
                clean_user_text = _filter_migrated_raw_text(text, "user")
                if clean_user_text:
                    # B-R5 P1-4: Drop tombstoned historical pending messages before inserting into raw_messages
                    if _is_pending_msg_tombstoned(scope, gid, uid, clean_user_text, extra_name=sender_name) or (
                        text != clean_user_text and _is_pending_msg_tombstoned(scope, gid, uid, text, extra_name=sender_name)
                    ):
                        stats["raw_rejected_tombstone"] += 1
                        continue
                    user_dedup = _v1_raw_dedup(uid, scope, "user", entry_id, clean_user_text)
                    pending_raw_rows.append(
                        {
                            "chat_key": chat_key,
                            "scope": scope,
                            "group_id": gid,
                            "sender_uid": uid,
                            "sender_name": sender_name,
                            "role": "user",
                            "text": clean_user_text,
                            "dedup_hash": user_dedup,
                            "ts": msg_ts,
                        }
                    )
                else:
                    stats["raw_rejected_quality_gate"] += 1
                bot_reply = str(m.get("bot_reply") or "").strip()
                if bot_reply and bot_reply.upper() != "NO_REPLY":
                    clean_bot_reply = _filter_migrated_raw_text(bot_reply, "assistant")
                    if clean_bot_reply:
                        if _is_pending_msg_tombstoned(scope, gid, uid, clean_bot_reply, extra_name=sender_name):
                            stats["raw_rejected_tombstone"] += 1
                        else:
                            bot_dedup = _v1_raw_dedup(uid, scope, "assistant", entry_id, clean_bot_reply)
                            pending_raw_rows.append(
                                {
                                    "chat_key": chat_key,
                                    "scope": scope,
                                    "group_id": gid,
                                    "sender_uid": "bot",
                                    "sender_name": "bot",
                                    "role": "assistant",
                                    "text": clean_bot_reply,
                                    "dedup_hash": bot_dedup,
                                    "ts": min(msg_ts + 1, now),
                                }
                            )
                    else:
                        stats["raw_rejected_quality_gate"] += 1

            # 7. Collect pending_dm_msgs for chronologically sorted insertion
            for idx, m in enumerate(pending_dm):
                if not isinstance(m, dict):
                    continue
                text = str(m.get("text") or "").strip()
                if not text:
                    continue
                stats["pending_dm_msgs"] += 1
                chat_key = f"dm:{uid}"
                raw_dm_sname = str(m.get("name") or "").strip()
                sender_name = (
                    _clean_migrated_nickname(raw_dm_sname, max_len=80)
                    if raw_dm_sname
                    else _clean_migrated_nickname(default_nick, max_len=80)
                )
                entry_id = str(m.get("id") or f"idx{idx}")
                msg_ts = _resolve_pending_msg_ts(m.get("ts"))
                clean_dm_text = _filter_migrated_raw_text(text, "user")
                if clean_dm_text:
                    # B-R5 P1-4: Drop tombstoned historical pending DM messages before inserting into raw_messages
                    if _is_pending_msg_tombstoned(dm_scope, "", uid, clean_dm_text, extra_name=sender_name) or (
                        text != clean_dm_text and _is_pending_msg_tombstoned(dm_scope, "", uid, text, extra_name=sender_name)
                    ):
                        stats["raw_rejected_tombstone"] += 1
                        continue
                    user_dedup = _v1_raw_dedup(uid, dm_scope, "user", entry_id, clean_dm_text)
                    pending_raw_rows.append(
                        {
                            "chat_key": chat_key,
                            "scope": dm_scope,
                            "group_id": "",
                            "sender_uid": uid,
                            "sender_name": sender_name,
                            "role": "user",
                            "text": clean_dm_text,
                            "dedup_hash": user_dedup,
                            "ts": msg_ts,
                        }
                    )
                else:
                    stats["raw_rejected_quality_gate"] += 1
                bot_reply = str(m.get("bot_reply") or "").strip()
                if bot_reply and bot_reply.upper() != "NO_REPLY":
                    clean_dm_reply = _filter_migrated_raw_text(bot_reply, "assistant")
                    if clean_dm_reply:
                        if _is_pending_msg_tombstoned(dm_scope, "", uid, clean_dm_reply, extra_name=sender_name):
                            stats["raw_rejected_tombstone"] += 1
                        else:
                            bot_dedup = _v1_raw_dedup(uid, dm_scope, "assistant", entry_id, clean_dm_reply)
                            pending_raw_rows.append(
                                {
                                    "chat_key": chat_key,
                                    "scope": dm_scope,
                                    "group_id": "",
                                    "sender_uid": "bot",
                                    "sender_name": "bot",
                                    "role": "assistant",
                                    "text": clean_dm_reply,
                                    "dedup_hash": bot_dedup,
                                    "ts": min(msg_ts + 1, now),
                                }
                            )
                    else:
                        stats["raw_rejected_quality_gate"] += 1

            # 8. Transfer non-zero consolidation timestamp metadata (clamped <= now)
            pub_cons = min(db.parse_ts(obj.get("last_consolidated_public_at"), 0), now)
            if pub_cons > 0:
                conn.execute(
                    "INSERT OR IGNORE INTO meta_kv(key, value, updated_at) VALUES (?, ?, ?)",
                    (f"v1_last_consolidated_public:{uid}", str(pub_cons), pub_cons),
                )
            dm_cons = min(db.parse_ts(obj.get("last_consolidated_dm_at"), 0), now)
            if dm_cons > 0:
                conn.execute(
                    "INSERT OR IGNORE INTO meta_kv(key, value, updated_at) VALUES (?, ?, ?)",
                    (f"v1_last_consolidated_dm:{uid}", str(dm_cons), dm_cons),
                )
                conn.execute(
                    "INSERT OR IGNORE INTO meta_kv(key, value, updated_at) VALUES (?, ?, ?)",
                    (f"last_consolidated:dm:{uid}", str(dm_cons), dm_cons),
                )

        # Insert all collected pending raw messages in deterministic chronological order across all users
        pending_raw_rows.sort(
            key=lambda item: (
                int(item["ts"]),
                str(item["chat_key"]),
                str(item["sender_uid"]),
                str(item["role"]),
                str(item["dedup_hash"]),
            )
        )
        per_chat_idx: dict[str, int] = {}
        for row in pending_raw_rows:
            ck = str(row["chat_key"])
            row_idx = per_chat_idx.get(ck, 0)
            per_chat_idx[ck] = row_idx + 1
            row_text = str(row["text"])
            ev_uid = f"v1_mig:{ck}:{row_idx}"
            sha256 = hashlib.sha256(row_text.encode("utf-8")).hexdigest()
            _insert_raw(
                chat_key=ck,
                scope=str(row["scope"]),
                group_id=str(row["group_id"]),
                sender_uid=str(row["sender_uid"]),
                sender_name=str(row["sender_name"]),
                role=str(row["role"]),
                text=row_text,
                dedup_hash=str(row["dedup_hash"]),
                ts=int(row["ts"]),
                event_uid=ev_uid,
                content_sha256=sha256,
            )

        stats["group_profiles"] = len(seen_group_profiles)

        db.log_audit(
            conn,
            run_type="migrate",
            chat_key="",
            action="migrate_v1",
            target_id="",
            detail=stats,
            created_at=now,
        )

    return stats


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------

def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Lossless, idempotent migration from v1 user_memories JSON to SQLite v2."
    )
    parser.add_argument(
        "--v1-dir",
        default=None,
        help="Path to v1 user_memories directory (defaults to USER_MEMORY_DIR or data/user_memories).",
    )
    parser.add_argument(
        "--db-path",
        default=None,
        help="Target SQLite v2 database path (defaults to MEMORY_DB_PATH or data/memory.db).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect v1 JSON files and report projected migration stats without modifying the DB.",
    )
    args = parser.parse_args(argv)
    report = migrate_v1_directory(
        v1_dir=args.v1_dir,
        db_path=args.db_path,
        dry_run=args.dry_run,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if not report.get("errors") else 1


if __name__ == "__main__":
    raise SystemExit(_main())


__all__ = [
    "MAX_V1_FILE_BYTES",
    "default_v1_dir",
    "migrate_v1_directory",
]
