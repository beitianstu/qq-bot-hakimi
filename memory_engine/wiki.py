"""Wiki candidate staging, validation, zero-TOCTOU atomic promotion, and rollback.

Python 3.9+ stdlib + sibling ``memory_engine.{db,firewall,ledger,normalize,quality_gate,tokenizer}`` ONLY.
Strict Architecture B DAG compliant.

V3 Guarantees (MEM-H3 + Round-1 P1-4 + Round-2 P0-6):
  - ``stage_wiki_candidate`` records ``staged_at`` and preserves all Schema v4/v5 columns.
  - ``validate_wiki_candidate`` validates quality, pollution, sensitivity, META_MEMORY_RE,
    strict scope/owner/group/BOT_QQ_ID consistency, disclosure_policy, and tombstones
    in ``read_conn`` outside ``write_tx``.
  - ``promote_wiki_candidate`` pre-validates, pre-tokenizes, and digests candidates outside
    ``write_tx``; inside ONE ``<5ms`` ``write_tx``, re-verifies candidate IDs & content-hash
    digest (zero TOCTOU), checks tombstones under lock, protects concurrent consolidations
    via ``created_at <= staged_at``, restricts ``scope_filter=None`` to candidate scopes only,
    carries over verbatim embeddings, chunks all ``IN (...)`` clauses at 500, and performs
    incremental FTS5 updates (NEVER full-table ``rebuild_fts_index`` inside ``write_tx``).
  - ``rollback_wiki_version`` partitions clean vs polluted/sensitive rows per scope, supports
    fail-closed ``allow_partial=False`` and safe partial rollback ``allow_partial=True``,
    chunks all ``IN (...)`` clauses at 500, and updates FTS5 incrementally.
"""
from __future__ import annotations

import hashlib
import re
import sqlite3
from typing import Any, Iterable, Sequence, TypeVar

from . import db, firewall, ledger, normalize, quality_gate, tokenizer

VALID_PROVENANCES = db.VALID_PROVENANCES
VALID_DISCLOSURE_POLICIES = db.VALID_DISCLOSURE_POLICIES
_SQL_IN_CHUNK = 500

_T = TypeVar("_T")


def _chunks(seq: Sequence[_T], size: int = _SQL_IN_CHUNK) -> Iterable[Sequence[_T]]:
    step = max(1, int(size))
    for i in range(0, len(seq), step):
        yield seq[i : i + step]


def _parse_keywords_list(raw_kw: Any) -> list[str]:
    parsed = db.json_loads_safe(raw_kw, [])
    if not isinstance(parsed, list):
        return []
    return [str(k).strip() for k in parsed if str(k).strip()]


def _candidate_fingerprint_tuple(row: sqlite3.Row | dict[str, Any]) -> tuple[Any, ...]:
    return (
        str(row["id"] or ""),
        str(row["scope"] or ""),
        str(row["owner_uid"] or ""),
        str(row["group_id"] or ""),
        str(row["category"] or ""),
        str(row["fact_key"] or ""),
        str(row["text"] or ""),
        str(row["keywords_json"] or "[]"),
        str(row["provenance"] or ""),
        str(row["disclosure_policy"] or ""),
        str(row["evidence_origin"] or ""),
        int(row["retracted_at"] or 0),
        int(row["updated_at"] or 0),
    )


def _compute_candidates_digest(rows: Sequence[Any]) -> tuple[list[str], str]:
    ordered = sorted(rows, key=lambda r: str(r["id"] or ""))
    ids = [str(r["id"] or "") for r in ordered]
    h = hashlib.sha256()
    for r in ordered:
        h.update(db.json_dumps_compact(_candidate_fingerprint_tuple(r)).encode("utf-8"))
        h.update(b"\n")
    return ids, h.hexdigest()


def _row_effective_origin(row: Any, *, default_origin: str = "legacy_v3") -> str:
    prov = str(row["provenance"] or "user_stated").strip().lower()
    if prov == "model_inferred":
        return "model_inferred"
    raw = str(row["evidence_origin"] or "").strip().lower()
    return raw or default_origin


def _tombstone_watermark(conn: sqlite3.Connection) -> tuple[int, int]:
    """O(1) tombstone table watermark for zero-TOCTOU promotion/rollback without scanning under lock."""
    row = conn.execute(
        "SELECT COUNT(*) AS cnt, COALESCE(MAX(id), 0) AS max_id FROM memory_tombstones"
    ).fetchone()
    if row is None:
        return (0, 0)
    return (int(row["cnt"] or 0), int(row["max_id"] or 0))


def _compute_rollback_digest(rows: Sequence[Any]) -> tuple[list[str], str]:
    ordered = sorted(rows, key=lambda r: str(r["id"] or ""))
    ids = [str(r["id"] or "") for r in ordered]
    h = hashlib.sha256()
    for r in ordered:
        tup = (
            str(r["id"] or ""),
            str(r["scope"] or ""),
            str(r["owner_uid"] or ""),
            str(r["group_id"] or ""),
            str(r["category"] or ""),
            str(r["fact_key"] or ""),
            str(r["text"] or ""),
            str(r["keywords_json"] or "[]"),
            str(r["disclosure_policy"] or ""),
            str(r["status"] or ""),
            int(r["retracted_at"] or 0),
            int(r["updated_at"] or 0),
        )
        h.update(db.json_dumps_compact(tup).encode("utf-8"))
        h.update(b"\n")
    return ids, h.hexdigest()


def _precompute_fts_maps(
    rows: Sequence[Any],
) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Pre-parse keywords and pre-tokenize FTS strings OUTSIDE ``write_tx``."""
    kw_map: dict[str, list[str]] = {}
    tok_map: dict[str, str] = {}
    for r in rows:
        mid = str(r["id"] or "").strip()
        if not mid:
            continue
        kw_list = _parse_keywords_list(r["keywords_json"])
        kw_map[mid] = kw_list
        dp = str(r["disclosure_policy"] or "normal").strip().lower() or "normal"
        if dp == "never":
            tok_map[mid] = ""
        else:
            raw_text = str(r["text"] or "")
            tok_map[mid] = tokenizer.tokenize_for_fts(raw_text, extra_keywords=kw_list or None)
    return kw_map, tok_map


def _check_tombstone_with_public(
    conn: sqlite3.Connection,
    *,
    scope: str,
    owner_uid: str,
    group_id: str,
    fact_key: str,
    text: str,
    event_ts: int,
    evidence_origin: str,
    pragmatic_mode: str = "literal_assertion",
) -> dict[str, Any] | None:
    """Check tombstones under the unified owner-global scope invariant (R19 P1-2)."""
    return firewall.check_tombstone_block(
        conn,
        scope=scope,
        owner_uid=owner_uid,
        group_id=group_id,
        fact_key=fact_key,
        text=text,
        event_ts=event_ts,
        evidence_origin=evidence_origin,
        pragmatic_mode=pragmatic_mode,
        include_all_owner_scopes=True,
    )


# Single-source-of-truth policy topic & matching helpers shared with ledger.py (zero circular imports)
_SENSITIVE_POLICY_TOPIC_BUCKETS = ledger._SENSITIVE_POLICY_TOPIC_BUCKETS
_shares_sensitive_policy_topic = ledger._shares_sensitive_policy_topic
_entity_rows_match_for_policy = ledger._entity_rows_match_for_policy


def _preload_owner_names_map(
    conn: sqlite3.Connection,
    uids: Iterable[str],
) -> dict[str, frozenset[str]]:
    """Batch-load known nicknames per owner_uid in ``read_conn`` outside ``write_tx`` (B-R11 P1-4)."""
    clean_uids = sorted({normalize.sanitize_uid(u) for u in uids if normalize.sanitize_uid(u)})
    if not clean_uids:
        return {}
    pkeys: list[str] = []
    key_to_uid: dict[str, str] = {}
    for uid in clean_uids:
        for pk in (f"user_public:{uid}", f"dm:{uid}"):
            pkeys.append(pk)
            key_to_uid[pk] = uid
    acc: dict[str, set[str]] = {uid: set() for uid in clean_uids}
    try:
        for batch in _chunks(pkeys, _SQL_IN_CHUNK):
            ph = ",".join("?" for _ in batch)
            for pr in conn.execute(
                f"SELECT profile_key, nicknames_json FROM profiles WHERE profile_key IN ({ph})",
                tuple(batch),
            ).fetchall():
                u = key_to_uid.get(str(pr[0] or ""), "")
                if not u:
                    continue
                nicks = db.json_loads_safe(pr[1], [])
                if isinstance(nicks, list):
                    for nk in nicks:
                        sn = normalize.strip_spoofed_role_tags(str(nk or "")).strip()
                        if len(sn) >= 2:
                            acc[u].add(sn)
    except sqlite3.Error:
        pass
    return {uid: frozenset(nset) for uid, nset in acc.items() if nset}


def _precompute_cand_policy_inputs(
    conn: sqlite3.Connection,
    rows: Sequence[Any],
) -> tuple[dict[str, list[str]], dict[str, list[str]], dict[str, list[str]]]:
    """Pre-split compound clauses and raw cleaned keyword pieces OUTSIDE ``write_tx``.

    Keep raw cleaned keyword pieces in both ``kw_pieces_by_id`` and ``kw_raw_by_id``
    (matching ``ledger._conflicts_with_active_never``) so unfiltered/poisoned owner
    nicknames are NEVER stripped from keywords before ``_entity_rows_match_for_policy``
    applies safe per-'never'-row owner-name filtering (B-R13 P1-6, R18 P1-1).
    """
    _ = conn
    clauses_by_id: dict[str, list[str]] = {}
    kw_pieces_by_id: dict[str, list[str]] = {}
    kw_raw_by_id: dict[str, list[str]] = {}
    for r in rows:
        mid = str(r["id"] or "").strip()
        if not mid:
            continue
        clauses_by_id[mid] = ledger._split_policy_clauses(str(r["text"] or ""))
        raw_kws = _parse_keywords_list(r["keywords_json"])
        if not raw_kws:
            continue
        raw_pieces = ledger._extract_keyword_pieces(raw_kws)
        if not raw_pieces:
            continue
        kw_raw_by_id[mid] = raw_pieces
        kw_pieces_by_id[mid] = raw_pieces
    return clauses_by_id, kw_pieces_by_id, kw_raw_by_id


def _validate_candidate_rows(
    conn: sqlite3.Connection,
    rows: Sequence[Any],
    *,
    allow_empty: bool = False,
    bot_qq_id: str = "",
    now_ts: int = 0,
    check_tombstones: bool = True,
) -> list[str]:
    """Run all V3 candidate validation rules on fetched ``wiki_candidate`` rows."""
    errors: list[str] = []
    if not rows and not allow_empty:
        errors.append("empty_candidate_set")
        return errors

    def _check_meta_field(val: str, field_label: str, mid_val: str) -> None:
        if not val:
            return
        norm_val = normalize.strip_invisible_and_nfkc(val)
        if (
            quality_gate.is_sensitive(val)
            or normalize.redact_sensitive_text(val) != val
            or (norm_val and normalize.redact_sensitive_text(norm_val) != norm_val)
        ):
            errors.append(f"sensitive_{field_label}:{mid_val}")
        elif quality_gate.is_polluted_memory_field(val):
            errors.append(f"polluted_{field_label}:{mid_val}")
        elif quality_gate.META_MEMORY_RE.search(norm_val):
            errors.append(f"meta_memory_pollution_{field_label}:{mid_val}")

    for r in rows:
        mid = str(r["id"] or "")
        sc = str(r["scope"] or "").strip()
        ouid = str(r["owner_uid"] or "").strip()
        gid = str(r["group_id"] or "").strip()
        raw_fk = str(r["fact_key"] or "").strip()
        fk = quality_gate.normalize_fact_key(raw_fk) if raw_fk else ""
        txt = str(r["text"] or "").strip()
        prov = str(r["provenance"] or "").strip()
        dp = str(r["disclosure_policy"] or "normal").strip().lower()
        ev_origin = _row_effective_origin(r, default_origin="model_inferred")
        retracted_at = int(r["retracted_at"] or 0)
        try:
            cat = str(r["category"] or "").strip()
        except (KeyError, IndexError):
            cat = ""
        try:
            raw_kws = r["keywords_json"]
        except (KeyError, IndexError):
            raw_kws = "[]"

        ok_sc, sc_reason = ledger.validate_scope_consistency(
            sc, ouid, gid, bot_qq_id=bot_qq_id
        )
        if not ok_sc:
            errors.append(f"{sc_reason}:{mid}")

        if not txt:
            errors.append(f"empty_text:{mid}")
        else:
            norm_txt = normalize.strip_invisible_and_nfkc(txt)
            if (
                quality_gate.is_sensitive(txt)
                or normalize.redact_sensitive_text(txt) != txt
                or (norm_txt and normalize.redact_sensitive_text(norm_txt) != norm_txt)
            ):
                errors.append(f"sensitive_content:{mid}")
            elif quality_gate.is_polluted_memory_field(txt):
                errors.append(f"polluted_control_or_error:{mid}")
            elif quality_gate.META_MEMORY_RE.search(norm_txt):
                errors.append(f"meta_memory_pollution:{mid}")
            else:
                q_score, q_flags = quality_gate.score_memory_quality(txt)
                if q_score < quality_gate.QUALITY_REJECT_THRESHOLD:
                    flag_tag = ",".join(q_flags) if q_flags else "score"
                    errors.append(f"low_quality({flag_tag}):{mid}")

        # B-R3 P1-2: Validate category, fact_key, and keywords_json (matching ledger.resolve_conflict)
        _check_meta_field(cat, "category", mid)
        _check_meta_field(raw_fk, "fact_key", mid)
        if isinstance(raw_kws, str) and raw_kws.strip():
            decoded_kws = db.json_loads_safe(raw_kws, None)
            if isinstance(decoded_kws, list):
                for kw in decoded_kws:
                    kw_s = str(kw or "").strip()
                    if kw_s:
                        _check_meta_field(kw_s, "keywords", mid)
            else:
                _check_meta_field(raw_kws.strip(), "keywords", mid)
        elif isinstance(raw_kws, list):
            for kw in raw_kws:
                kw_s = str(kw or "").strip()
                if kw_s:
                    _check_meta_field(kw_s, "keywords", mid)

        if prov not in VALID_PROVENANCES:
            errors.append(f"invalid_provenance:{mid}")

        if dp not in VALID_DISCLOSURE_POLICIES:
            errors.append(f"invalid_disclosure_policy:{mid}")

        if retracted_at > 0:
            errors.append(f"retracted_candidate:{mid}")

        # B-R3 P1-2: Wiki synthesis is offline consolidation of historical memories, NEVER a fresh
        # post-tombstone user reassertion — pass event_ts=0 so omitted/future last_mentioned_ts
        # can NEVER resurrect a tombstoned false claim.
        if check_tombstones and ok_sc and txt:
            tomb = _check_tombstone_with_public(
                conn,
                scope=sc,
                owner_uid=ouid,
                group_id=gid,
                fact_key=fk,
                text=txt,
                event_ts=0,
                evidence_origin=ev_origin,
                pragmatic_mode="literal_assertion",
            )
            if tomb is not None:
                errors.append(f"{tomb['reason']}:{mid}")

    return errors


def stage_wiki_candidate(
    candidate_items: list[dict[str, Any]],
    *,
    db_path: str | None = None,
    model: str = "",
    parent_version: int = 0,
    now_ts_val: int | None = None,
) -> dict[str, Any]:
    """Stage isolated ``status='wiki_candidate'`` rows preserving all Schema v4/v5 columns and ``staged_at``."""
    db.init_db(db_path)
    now = db.now_ts() if now_ts_val is None else db.parse_ts(now_ts_val, db.now_ts())

    # C-R2 P2-1: Pre-normalize items and pre-fetch historical last_mentioned_ts strictly
    # OUTSIDE write_tx in read_conn so staging never holds the WAL write lock while scanning.
    prepared_items: list[dict[str, Any]] = []
    need_lmt_lookup: list[int] = []
    for item in candidate_items or []:
        if not isinstance(item, dict):
            continue
        mid = str(item.get("id") or "").strip() or db.new_memory_id()
        scope = str(item.get("scope") or "").strip()
        owner_uid = normalize.sanitize_uid(item.get("owner_uid"))
        group_id = normalize.sanitize_uid(item.get("group_id"))
        kind = str(item.get("kind") or "stable").strip() or "stable"
        category = str(item.get("category") or "其他").strip() or "其他"
        raw_fk = str(item.get("fact_key") or "").strip()
        if raw_fk and ledger._field_violation(raw_fk):
            # Preserve malicious raw_fk so _validate_candidate_rows rejects it instead of silently erasing
            fact_key = raw_fk
        else:
            fact_key = quality_gate.normalize_fact_key(raw_fk) if raw_fk else ""
        text = str(item.get("text") or "").strip()
        kws = item.get("keywords")
        kw_json = (
            db.json_dumps_compact(kws)
            if isinstance(kws, list)
            else str(item.get("keywords_json") or "[]")
        )
        importance = max(1, min(5, int(item.get("importance") or 3)))
        proof_count = max(1, int(item.get("proof_count") or 1))
        raw_occ = str(item.get("occurred_at") or "").strip()
        occurred_at = normalize.clamp_occurred_at(raw_occ) if raw_occ else ""
        raw_lin = str(item.get("root_lineage_id") or "").strip()
        root_lin = raw_lin or mid
        raw_lmt = item.get("last_mentioned_ts")
        parsed_lmt = (
            db.parse_ts(raw_lmt, 0)
            if raw_lmt is not None and str(raw_lmt).strip() != ""
            else 0
        )
        # B-R3 P1-2: Clamp last_mentioned_ts <= now so future timestamps can never be staged
        if parsed_lmt > now:
            parsed_lmt = now
        src_evts = item.get("source_event_ids")
        src_json = (
            db.json_dumps_compact(src_evts)
            if isinstance(src_evts, list)
            else str(item.get("source_event_ids_json") or "[]")
        )
        prov = str(item.get("provenance") or "user_stated").strip()
        conf = round(normalize.clamp_confidence(item.get("confidence"), default=0.8), 4)
        conflict_gid = str(item.get("conflict_group_id") or "").strip()
        # B-R2 P3-2, B-R12 P1-6 & R15 P2-4: Normalize disclosure_policy (auto-upgrades allergy facts across text/category/keywords to implicit_only)
        raw_dp = item.get("disclosure_policy")
        disc_policy = firewall.normalize_memory_disclosure_policy(
            raw_dp, text=text, category=category, keywords=kw_json, allow_never=True
        )
        # B-P1-2, B-R3 P1-2, B-R4 P2-3 & B-R5 P2-3: Default missing or unknown evidence_origin
        # (not in firewall.TIER_CAPS) to 'model_inferred' (cap 0.50); when provenance == 'model_inferred',
        # force evidence_origin='model_inferred'; and ALWAYS cap confidence by firewall.TIER_CAPS.
        raw_origin = str(item.get("evidence_origin") or "model_inferred").strip().lower() or "model_inferred"
        if raw_origin not in firewall.TIER_CAPS:
            raw_origin = "model_inferred"
        if prov.lower() == "model_inferred":
            prov = "model_inferred"
            ev_origin = "model_inferred"
        else:
            ev_origin = raw_origin
        eff_origin = "model_inferred" if prov.lower() == "model_inferred" else ev_origin
        conf = round(min(conf, firewall.TIER_CAPS.get(eff_origin, 0.50)), 4)
        raw_ds = item.get("distinct_sessions")
        ds_json = (
            db.json_dumps_compact(raw_ds[:20])
            if isinstance(raw_ds, list)
            else str(item.get("distinct_sessions_json") or "[]")
        )
        retracted_at = db.parse_ts(item.get("retracted_at"), 0)
        raw_emb = item.get("embedding")
        emb_blob = (
            None
            if disc_policy == "never"
            else (bytes(raw_emb) if isinstance(raw_emb, (bytes, bytearray)) else None)
        )
        idx = len(prepared_items)
        prepared_items.append(
            {
                "mid": mid,
                "scope": scope,
                "owner_uid": owner_uid,
                "group_id": group_id,
                "kind": kind,
                "category": category,
                "fact_key": fact_key,
                "text": text,
                "kw_json": kw_json,
                "importance": importance,
                "proof_count": proof_count,
                "occurred_at": occurred_at,
                "raw_lin": raw_lin,
                "root_lin": root_lin,
                "last_mentioned_ts": parsed_lmt if parsed_lmt > 0 else now,
                "src_json": src_json,
                "prov": prov,
                "conf": conf,
                "conflict_gid": conflict_gid,
                "disc_policy": disc_policy,
                "ev_origin": ev_origin,
                "ds_json": ds_json,
                "retracted_at": retracted_at,
                "emb_blob": emb_blob,
                "source_window_id": str(item.get("source_window_id") or ""),
            }
        )
        if parsed_lmt <= 0:
            need_lmt_lookup.append(idx)

    if need_lmt_lookup:
        with db.read_conn(db_path) as rconn:
            for idx in need_lmt_lookup:
                p = prepared_items[idx]
                scope = p["scope"]
                owner_uid = p["owner_uid"]
                group_id = p["group_id"]
                raw_lin = p["raw_lin"]
                fact_key = p["fact_key"]
                text = p["text"]
                hist_lmt = 0
                if raw_lin:
                    r_src = rconn.execute(
                        "SELECT MAX(last_mentioned_ts) FROM memories "
                        "WHERE scope = ? AND owner_uid = ? AND group_id = ? AND root_lineage_id = ? "
                        "  AND status != 'wiki_candidate'",
                        (scope, owner_uid, group_id, raw_lin),
                    ).fetchone()
                    if r_src and r_src[0]:
                        hist_lmt = int(r_src[0] or 0)
                if hist_lmt <= 0 and fact_key:
                    r_src = rconn.execute(
                        "SELECT MAX(last_mentioned_ts) FROM memories "
                        "WHERE scope = ? AND owner_uid = ? AND group_id = ? AND fact_key = ? "
                        "  AND status != 'wiki_candidate'",
                        (scope, owner_uid, group_id, fact_key),
                    ).fetchone()
                    if r_src and r_src[0]:
                        hist_lmt = int(r_src[0] or 0)
                if hist_lmt <= 0 and text:
                    r_src = rconn.execute(
                        "SELECT MAX(last_mentioned_ts) FROM memories "
                        "WHERE scope = ? AND owner_uid = ? AND group_id = ? AND text = ? "
                        "  AND status != 'wiki_candidate'",
                        (scope, owner_uid, group_id, text),
                    ).fetchone()
                    if r_src and r_src[0]:
                        hist_lmt = int(r_src[0] or 0)
                if hist_lmt <= 0 and scope:
                    r_src = rconn.execute(
                        "SELECT MAX(last_mentioned_ts) FROM memories "
                        "WHERE scope = ? AND owner_uid = ? AND group_id = ? AND status = 'active'",
                        (scope, owner_uid, group_id),
                    ).fetchone()
                    if r_src and r_src[0]:
                        hist_lmt = int(r_src[0] or 0)
                p["last_mentioned_ts"] = min(hist_lmt, now) if hist_lmt > 0 else now

    staged_ids: list[str] = []
    with db.write_tx(db_path) as conn:
        if parent_version <= 0:
            row = conn.execute(
                "SELECT version FROM wiki_versions WHERE status = 'active' ORDER BY version DESC LIMIT 1"
            ).fetchone()
            parent_v = int(row["version"]) if row else 1
        else:
            parent_v = int(parent_version)
        cur = conn.execute(
            "INSERT INTO wiki_versions("
            "status, model, parent_version, validation_report_json, created_at, activated_at, staged_at"
            ") VALUES ('candidate', ?, ?, '{}', ?, 0, ?)",
            (str(model or "")[:120], parent_v, now, now),
        )
        ver = int(cur.lastrowid or 0)
        for p in prepared_items:
            conn.execute(
                "INSERT INTO memories("
                "id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "keywords_json, importance, proof_count, occurred_at, ended_at, "
                "last_mentioned_ts, last_recalled_ts, status, superseded_by, history_json, "
                "source_window_id, embedding, created_at, updated_at, "
                "source_event_ids_json, provenance, root_lineage_id, wiki_version, conflict_group_id, confidence, "
                "disclosure_policy, evidence_origin, distinct_sessions_json, retracted_at"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, 'wiki_candidate', '', '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    p["mid"], p["scope"], p["owner_uid"], p["group_id"], p["kind"], p["category"],
                    p["fact_key"], p["text"], p["kw_json"], p["importance"], p["proof_count"],
                    p["occurred_at"], p["last_mentioned_ts"],
                    p["source_window_id"] or f"wiki_v{ver}",
                    p["emb_blob"], now, now, p["src_json"], p["prov"], p["root_lin"], ver,
                    p["conflict_gid"], p["conf"], p["disc_policy"], p["ev_origin"], p["ds_json"],
                    p["retracted_at"],
                ),
            )
            staged_ids.append(p["mid"])
    return {
        "ok": True,
        "version": ver,
        "staged_count": len(staged_ids),
        "ids": staged_ids,
        "staged_at": now,
    }


def validate_wiki_candidate(
    version: int,
    *,
    db_path: str | None = None,
    allow_empty: bool = False,
    bot_qq_id: str = "",
) -> dict[str, Any]:
    """Validate a staged ``wiki_candidate`` version in ``read_conn`` and persist the report."""
    db.init_db(db_path)
    ver = int(version)
    now = db.now_ts()

    with db.read_conn(db_path) as rconn:
        vrow = rconn.execute(
            "SELECT version, status FROM wiki_versions WHERE version = ?",
            (ver,),
        ).fetchone()
        if vrow is None:
            return {"ok": False, "version": ver, "checked": 0, "errors": ["version_not_found"]}
        rows = rconn.execute(
            "SELECT id, scope, owner_uid, group_id, category, fact_key, text, keywords_json, "
            "provenance, disclosure_policy, evidence_origin, retracted_at, last_mentioned_ts, created_at "
            "FROM memories WHERE status = 'wiki_candidate' AND wiki_version = ? "
            "ORDER BY id ASC",
            (ver,),
        ).fetchall()
        checked = len(rows)
        errors = _validate_candidate_rows(
            rconn,
            rows,
            allow_empty=allow_empty,
            bot_qq_id=bot_qq_id,
            now_ts=now,
            check_tombstones=True,
        )

    report = {"ok": len(errors) == 0, "checked": checked, "errors": errors[:20]}
    with db.write_tx(db_path) as wconn:
        wconn.execute(
            "UPDATE wiki_versions SET validation_report_json = ? WHERE version = ?",
            (db.json_dumps_compact(report), ver),
        )
    return {"ok": len(errors) == 0, "version": ver, "checked": checked, "errors": errors}


def get_active_wiki_version(conn: sqlite3.Connection) -> int:
    try:
        row = conn.execute(
            "SELECT version FROM wiki_versions WHERE status = 'active' ORDER BY version DESC LIMIT 1"
        ).fetchone()
        if row is not None:
            return max(1, int(row["version"] or 1))
    except sqlite3.Error:
        pass
    return 1


def promote_wiki_candidate(
    version: int,
    *,
    db_path: str | None = None,
    scope_filter: list[str] | tuple[str, ...] | set[str] | None = None,
    allow_empty: bool = False,
    now_ts_val: int | None = None,
    bot_qq_id: str = "",
) -> dict[str, Any]:
    """Atomically promote a staged wiki candidate with zero TOCTOU and incremental FTS (<5ms lock)."""
    ver = int(version)
    scopes: list[str] | None = None
    if scope_filter is not None:
        scopes = sorted({str(s).strip() for s in scope_filter if str(s).strip()})
        if not scopes:
            return {
                "ok": False,
                "version": ver,
                "error": "empty_scope_filter",
                "errors": ["empty_scope_filter"],
                "activated": 0,
                "archived_old": 0,
            }

    db.init_db(db_path)
    now = db.now_ts() if now_ts_val is None else db.parse_ts(now_ts_val, db.now_ts())

    # 1. Read, validate, digest, and pre-tokenize strictly OUTSIDE write_tx (WAL <5ms budget)
    with db.read_conn(db_path) as rconn:
        vrow = rconn.execute(
            "SELECT version, status, staged_at FROM wiki_versions WHERE version = ?",
            (ver,),
        ).fetchone()
        if vrow is None:
            return {
                "ok": False,
                "version": ver,
                "error": "version_not_found",
                "errors": ["version_not_found"],
                "activated": 0,
                "archived_old": 0,
            }
        if str(vrow["status"] or "") != "candidate":
            return {
                "ok": False,
                "version": ver,
                "error": "version_not_candidate",
                "errors": ["version_not_candidate"],
                "activated": 0,
                "archived_old": 0,
            }
        snap_tomb_watermark = _tombstone_watermark(rconn)
        all_cands = rconn.execute(
            "SELECT id, scope, owner_uid, group_id, category, fact_key, text, keywords_json, "
            "provenance, disclosure_policy, evidence_origin, retracted_at, root_lineage_id, "
            "last_mentioned_ts, created_at, updated_at, embedding "
            "FROM memories WHERE status = 'wiki_candidate' AND wiki_version = ? "
            "ORDER BY id ASC",
            (ver,),
        ).fetchall()
        val_errors = _validate_candidate_rows(
            rconn,
            all_cands,
            allow_empty=allow_empty,
            bot_qq_id=bot_qq_id,
            now_ts=now,
            check_tombstones=True,
        )

        # C-R3 P2-3, B-R7 P0-1/P0-2 & B-R8 P0-1: Pre-resolve target candidates/scopes and pre-compute
        # restricted disclosure_policy text-similarity matches (including ALL cross-scope active 'never'
        # rows per owner_uid, ALL group-shared owner_uid='' active 'never' rows, ALL active 'never' rows
        # globally whenever any candidate has owner_uid='', AND intra-batch 'never' pairs) strictly OUTSIDE write_tx!
        pre_restricted_sig: dict[str, tuple[str, str, str, str, int]] = {}
        pre_policy_match: dict[tuple[str, str], bool] = {}
        pre_intra_never_match: dict[tuple[str, str], bool] = {}
        pre_cand_clauses: dict[str, list[str]] = {}
        pre_cand_kw_pieces: dict[str, list[str]] = {}
        pre_cand_kw_raw: dict[str, list[str]] = {}
        pre_owner_names: dict[str, frozenset[str]] = {}
        if not val_errors:
            if scopes is not None:
                _snap_scope_set = set(scopes)
                _snap_target_cands = [
                    r for r in all_cands if str(r["scope"] or "").strip() in _snap_scope_set
                ]
                _snap_target_scopes = scopes
            else:
                _snap_target_cands = list(all_cands)
                _snap_target_scopes = sorted(
                    {
                        str(r["scope"] or "").strip()
                        for r in _snap_target_cands
                        if str(r["scope"] or "").strip()
                    }
                )
            _snap_entities: set[tuple[str, str, str]] = {
                (
                    str(r["scope"] or "").strip(),
                    str(r["owner_uid"] or "").strip(),
                    str(r["group_id"] or "").strip(),
                )
                for r in _snap_target_cands
            }
            _snap_owner_uids: list[str] = sorted(
                {
                    str(r["owner_uid"] or "").strip()
                    for r in _snap_target_cands
                    if str(r["owner_uid"] or "").strip()
                }
            )
            _snap_has_group_shared = any(
                not str(r["owner_uid"] or "").strip() for r in _snap_target_cands
            )
            if _snap_target_scopes and _snap_entities:
                _pre_restricted_by_ent: dict[
                    tuple[str, str, str], list[tuple[str, str, str, str, str, str, int]]
                ] = {}
                _pre_never_by_owner: dict[str, list[tuple[str, str, str, str, str, str, int]]] = {}
                _pre_never_group_shared: list[tuple[str, str, str, str, str, str, int]] = []
                _pre_never_all: list[tuple[str, str, str, str, str, str, int]] = []
                _pre_never_seen_owner: dict[str, set[str]] = {}
                _pre_never_seen_shared: set[str] = set()
                _pre_never_seen_all: set[str] = set()
                _pre_uids_for_names: set[str] = set(_snap_owner_uids)

                def _index_pre_never(ar_row: Any) -> None:
                    aid_v = str(ar_row["id"] or "")
                    if not aid_v:
                        return
                    ar_ouid_v = str(ar_row["owner_uid"] or "").strip()
                    if ar_ouid_v:
                        _pre_uids_for_names.add(ar_ouid_v)
                    ar_nfk_v = quality_gate.normalize_fact_key(str(ar_row["fact_key"] or "").strip())
                    ar_txt_v = str(ar_row["text"] or "")
                    ar_dp_v = str(ar_row["disclosure_policy"] or "normal").strip().lower() or "normal"
                    ar_rlid_v = str(ar_row["root_lineage_id"] or "").strip()
                    ar_upd_v = int(ar_row["updated_at"] or 0)
                    tup_v = (aid_v, ar_ouid_v, ar_nfk_v, ar_txt_v, ar_dp_v, ar_rlid_v, ar_upd_v)
                    pre_restricted_sig[aid_v] = (ar_nfk_v, ar_txt_v, ar_dp_v, ar_rlid_v, ar_upd_v)
                    if not ar_ouid_v:
                        if aid_v not in _pre_never_seen_shared:
                            _pre_never_seen_shared.add(aid_v)
                            _pre_never_group_shared.append(tup_v)
                    else:
                        seen_s = _pre_never_seen_owner.setdefault(ar_ouid_v, set())
                        if aid_v not in seen_s:
                            seen_s.add(aid_v)
                            _pre_never_by_owner.setdefault(ar_ouid_v, []).append(tup_v)
                    if aid_v not in _pre_never_seen_all:
                        _pre_never_seen_all.add(aid_v)
                        _pre_never_all.append(tup_v)

                for sc_batch in _chunks(_snap_target_scopes, _SQL_IN_CHUNK):
                    ph = ",".join("?" for _ in sc_batch)
                    for ar in rconn.execute(
                        f"SELECT id, scope, owner_uid, group_id, fact_key, text, disclosure_policy, "
                        f"root_lineage_id, updated_at "
                        f"FROM memories "
                        f"WHERE status = 'active' AND scope IN ({ph}) "
                        f"  AND COALESCE(disclosure_policy, 'normal') != 'normal'",
                        tuple(sc_batch),
                    ).fetchall():
                        aid = str(ar["id"] or "")
                        if not aid:
                            continue
                        ar_sc = str(ar["scope"] or "").strip()
                        ar_ouid = str(ar["owner_uid"] or "").strip()
                        ar_gid = str(ar["group_id"] or "").strip()
                        ar_nfk = quality_gate.normalize_fact_key(str(ar["fact_key"] or "").strip())
                        ar_txt = str(ar["text"] or "")
                        ar_dp = str(ar["disclosure_policy"] or "normal").strip().lower() or "normal"
                        ar_rlid = str(ar["root_lineage_id"] or "").strip()
                        ar_upd = int(ar["updated_at"] or 0)
                        ent_k = (ar_sc, ar_ouid, ar_gid)
                        if ent_k in _snap_entities:
                            if ar_ouid:
                                _pre_uids_for_names.add(ar_ouid)
                            pre_restricted_sig[aid] = (ar_nfk, ar_txt, ar_dp, ar_rlid, ar_upd)
                            _pre_restricted_by_ent.setdefault(ent_k, []).append(
                                (aid, ar_ouid, ar_nfk, ar_txt, ar_dp, ar_rlid, ar_upd)
                            )
                        if ar_dp == "never":
                            _index_pre_never(ar)

                # B-R12 P1-7: Always preload ALL active 'never' rows across all owners OUTSIDE write_tx
                # so cross-owner attribution leaks are blocked in O(1) lookup under lock.
                for ar in rconn.execute(
                    "SELECT id, scope, owner_uid, group_id, fact_key, text, disclosure_policy, "
                    "root_lineage_id, updated_at "
                    "FROM memories "
                    "WHERE status = 'active' AND COALESCE(disclosure_policy, 'normal') = 'never'"
                ).fetchall():
                    _index_pre_never(ar)

                pre_owner_names = _preload_owner_names_map(rconn, _pre_uids_for_names)
                pre_cand_clauses, pre_cand_kw_pieces, pre_cand_kw_raw = _precompute_cand_policy_inputs(
                    rconn, _snap_target_cands
                )
                pre_other_bigrams: dict[str, frozenset[str]] = {}
                pre_other_en_words: dict[str, frozenset[str]] = {}

                def _get_other_tokens(oid: str, otext: str, onames: frozenset[str] | None) -> tuple[frozenset[str], frozenset[str]]:
                    if oid not in pre_other_en_words:
                        o_span = firewall.normalize_for_span(otext)
                        safe_onames = (
                            ledger._filter_safe_owner_names(
                                otext,
                                o_span,
                                onames,
                                bucket_mask=ledger._sensitive_bucket_mask(otext),
                            )
                            if (onames and o_span)
                            else set()
                        )
                        o_stripped = (
                            firewall.normalize_for_span(firewall._strip_owner_names_only(otext, safe_onames))
                            if safe_onames
                            else o_span
                        )
                        if o_span and safe_onames and len(o_stripped) < 3 and len(o_span) >= 3:
                            safe_onames = set()
                            o_stripped = o_span
                        pre_other_bigrams[oid] = frozenset(ledger._non_stopword_cjk_bigrams(o_stripped))
                        pre_other_en_words[oid] = frozenset(
                            ledger._extract_english_content_words(otext, safe_onames or None)
                        )
                    return pre_other_bigrams[oid], pre_other_en_words[oid]

                _pre_cand_meta: list[tuple[str, str, str, str, str, str, str]] = []
                _pre_cand_is_never: set[str] = set()
                for cr in _snap_target_cands:
                    cmid = str(cr["id"] or "")
                    if not cmid:
                        continue
                    c_sc = str(cr["scope"] or "").strip()
                    c_ouid = str(cr["owner_uid"] or "").strip()
                    c_gid = str(cr["group_id"] or "").strip()
                    ent_k = (c_sc, c_ouid, c_gid)
                    c_nfk = quality_gate.normalize_fact_key(str(cr["fact_key"] or "").strip())
                    c_txt = str(cr["text"] or "")
                    c_cat = str(cr["category"] or "").strip()
                    c_rlid = str(cr["root_lineage_id"] or "").strip()
                    c_raw_dp = str(cr["disclosure_policy"] or "normal").strip().lower() or "normal"
                    c_eff_dp = firewall.normalize_memory_disclosure_policy(
                        c_raw_dp,
                        text=c_txt,
                        category=c_cat,
                        keywords=cr["keywords_json"],
                        allow_never=True,
                    )
                    _pre_cand_meta.append((cmid, c_ouid, c_nfk, c_txt, c_cat, c_rlid, c_eff_dp))
                    if c_eff_dp == "never":
                        _pre_cand_is_never.add(cmid)
                    if (
                        _pre_restricted_by_ent
                        or _pre_never_by_owner
                        or _pre_never_group_shared
                        or _pre_never_all
                    ):
                        seen_aids: set[str] = set()
                        pools = (
                            _pre_never_all,
                            _pre_restricted_by_ent.get(ent_k, ()),
                        )
                        for pool in pools:
                            for aid, ar_ouid, ar_nfk, ar_txt, _ar_dp, ar_rlid, _ar_upd in pool:
                                if aid in seen_aids:
                                    continue
                                seen_aids.add(aid)
                                same_or_shared = (not c_ouid) or (not ar_ouid) or (c_ouid == ar_ouid)
                                is_same_named_owner = bool(c_ouid and ar_ouid and c_ouid == ar_ouid)
                                ar_onames = pre_owner_names.get(ar_ouid)
                                obgs, oen = (
                                    _get_other_tokens(aid, ar_txt, ar_onames)
                                    if _ar_dp == "never"
                                    else (None, None)
                                )
                                matched_m = _entity_rows_match_for_policy(
                                    c_nfk,
                                    c_txt,
                                    ar_nfk,
                                    ar_txt,
                                    cand_norm_fk=c_nfk,
                                    other_norm_fk=ar_nfk,
                                    cand_lineage=c_rlid,
                                    other_lineage=ar_rlid,
                                    other_is_never=(_ar_dp == "never"),
                                    cand_clauses=pre_cand_clauses.get(cmid),
                                    cand_kw_pieces=(
                                        pre_cand_kw_pieces.get(cmid)
                                        if is_same_named_owner
                                        else pre_cand_kw_raw.get(cmid)
                                    ),
                                    other_owner_names=ar_onames,
                                    cand_category=c_cat,
                                    allow_bucket_only=False,
                                    allow_fact_key_only=same_or_shared,
                                    other_bigrams=obgs,
                                    other_en_words=oen,
                                )
                                pre_policy_match[(cmid, aid)] = matched_m
                                if matched_m and _ar_dp == "never":
                                    _pre_cand_is_never.add(cmid)

                if _pre_cand_is_never and len(_pre_cand_meta) > 1:
                    _intra_changed = True
                    while _intra_changed:
                        _intra_changed = False
                        _never_meta = [m for m in _pre_cand_meta if m[0] in _pre_cand_is_never]
                        for cmid, c_ouid, c_nfk, c_txt, c_cat, c_rlid, _ in _pre_cand_meta:
                            if cmid in _pre_cand_is_never:
                                continue
                            for nmid, n_ouid, n_nfk, n_txt, _n_cat, n_rlid, _ in _never_meta:
                                if nmid == cmid:
                                    continue
                                pair_k = (cmid, nmid)
                                if pair_k in pre_intra_never_match:
                                    matched_intra = pre_intra_never_match[pair_k]
                                else:
                                    same_or_shared = (not c_ouid) or (not n_ouid) or (c_ouid == n_ouid)
                                    is_same_named_owner = bool(c_ouid and n_ouid and c_ouid == n_ouid)
                                    n_onames = pre_owner_names.get(n_ouid)
                                    nbgs, nen = _get_other_tokens(nmid, n_txt, n_onames)
                                    matched_intra = _entity_rows_match_for_policy(
                                        c_nfk,
                                        c_txt,
                                        n_nfk,
                                        n_txt,
                                        cand_norm_fk=c_nfk,
                                        other_norm_fk=n_nfk,
                                        cand_lineage=c_rlid,
                                        other_lineage=n_rlid,
                                        other_is_never=True,
                                        cand_clauses=pre_cand_clauses.get(cmid),
                                        cand_kw_pieces=(
                                            pre_cand_kw_pieces.get(cmid)
                                            if is_same_named_owner
                                            else pre_cand_kw_raw.get(cmid)
                                        ),
                                        other_owner_names=n_onames,
                                        cand_category=c_cat,
                                        allow_bucket_only=False,
                                        allow_fact_key_only=same_or_shared,
                                        other_bigrams=nbgs,
                                        other_en_words=nen,
                                    )
                                    pre_intra_never_match[pair_k] = matched_intra
                                if matched_intra:
                                    _pre_cand_is_never.add(cmid)
                                    _intra_changed = True
                                    break

    if val_errors:
        report = {"ok": False, "checked": len(all_cands), "errors": val_errors[:20]}
        with db.write_tx(db_path) as conn:
            conn.execute(
                "UPDATE wiki_versions SET status = 'rejected', validation_report_json = ? "
                "WHERE version = ? AND status = 'candidate'",
                (db.json_dumps_compact(report), ver),
            )
        return {
            "ok": False,
            "version": ver,
            "error": val_errors[0],
            "errors": val_errors,
            "activated": 0,
            "archived_old": 0,
        }

    # Resolve target candidates & target scopes
    if scopes is not None:
        scope_set = set(scopes)
        target_cands_snap = [
            r for r in all_cands if str(r["scope"] or "").strip() in scope_set
        ]
        if not target_cands_snap and not allow_empty:
            return {
                "ok": False,
                "version": ver,
                "error": "no_matching_candidates_for_scope_filter",
                "errors": ["no_matching_candidates_for_scope_filter"],
                "activated": 0,
                "archived_old": 0,
            }
        target_scopes = scopes
    else:
        # Never wipe untouched scopes in DB when scope_filter is None
        target_cands_snap = list(all_cands)
        target_scopes = sorted(
            {
                str(r["scope"] or "").strip()
                for r in target_cands_snap
                if str(r["scope"] or "").strip()
            }
        )

    snap_ids, snap_digest = _compute_candidates_digest(all_cands)
    pre_kws, pre_tokens = _precompute_fts_maps(target_cands_snap)

    # 2. Atomic CAS + tombstone re-check + embedding carry-over + incremental FTS inside ONE write_tx
    with db.write_tx(db_path) as conn:
        vrow_live = conn.execute(
            "SELECT status, staged_at FROM wiki_versions WHERE version = ?",
            (ver,),
        ).fetchone()
        if vrow_live is None or str(vrow_live["status"] or "") != "candidate":
            return {
                "ok": False,
                "version": ver,
                "error": "version_not_candidate",
                "errors": ["version_not_candidate"],
                "activated": 0,
                "archived_old": 0,
            }
        live_staged_at = int(vrow_live["staged_at"] or 0)

        live_cands = conn.execute(
            "SELECT id, scope, owner_uid, group_id, category, fact_key, text, keywords_json, "
            "provenance, disclosure_policy, evidence_origin, retracted_at, root_lineage_id, "
            "last_mentioned_ts, created_at, updated_at, embedding "
            "FROM memories WHERE status = 'wiki_candidate' AND wiki_version = ? "
            "ORDER BY id ASC",
            (ver,),
        ).fetchall()
        live_ids, live_digest = _compute_candidates_digest(live_cands)
        if live_ids != snap_ids or live_digest != snap_digest:
            return {
                "ok": False,
                "version": ver,
                "error": "candidate_changed_toctou",
                "errors": ["candidate_changed_toctou"],
                "activated": 0,
                "archived_old": 0,
            }

        if scopes is not None:
            scope_set = set(scopes)
            live_target_cands = [
                r for r in live_cands if str(r["scope"] or "").strip() in scope_set
            ]
        else:
            live_target_cands = list(live_cands)

        # C-P1-2: Zero tombstone table scans inside write_tx! Verify O(1) tombstone table watermark
        # against the snapshot validated in read_conn (zero TOCTOU while preserving <5ms WAL lock).
        if _tombstone_watermark(conn) != snap_tomb_watermark:
            return {
                "ok": False,
                "version": ver,
                "error": "tombstone_changed_toctou",
                "errors": ["tombstone_changed_toctou"],
                "activated": 0,
                "archived_old": 0,
            }

        # B-R2 P0-3 & B-R3 P1-2: Strict entity-scoped and per-(scope, owner_uid, group_id, norm_fk)
        # trust-tier supremacy! NEVER wipe entities without staged candidates and NEVER
        # allow co-entity piggyback across distinct fact_key slots (including fact_key='').
        target_entities: set[tuple[str, str, str]] = set()
        target_owner_uids: set[str] = set()
        cand_max_origin_by_slot: dict[tuple[str, str, str, str], str] = {}
        cand_norm_fk_by_id: dict[str, str] = {}
        for r in live_target_cands:
            mid = str(r["id"] or "")
            c_sc = str(r["scope"] or "").strip()
            c_ouid = str(r["owner_uid"] or "").strip()
            c_gid = str(r["group_id"] or "").strip()
            c_fk = quality_gate.normalize_fact_key(str(r["fact_key"] or "").strip())
            if mid:
                cand_norm_fk_by_id[mid] = c_fk
            if c_ouid:
                target_owner_uids.add(c_ouid)
            c_orig = _row_effective_origin(r, default_origin="model_inferred")
            ent_k_c = (c_sc, c_ouid, c_gid)
            target_entities.add(ent_k_c)
            slot_k = (c_sc, c_ouid, c_gid, c_fk)
            prev_slot = cand_max_origin_by_slot.get(slot_k)
            cand_max_origin_by_slot[slot_k] = (
                c_orig if prev_slot is None else ledger.highest_trust_origin(prev_slot, c_orig)
            )

        # Check ALL currently active rows in target_scopes (including updated_at >= live_staged_at)
        # for same-fact_key trust-tier downgrade attempts and disclosure_policy propagation.
        trust_errors: list[str] = []
        active_rows_in_scopes: list[sqlite3.Row] = []
        for sc_batch in _chunks(target_scopes, _SQL_IN_CHUNK):
            ph = ",".join("?" for _ in sc_batch)
            active_rows_in_scopes.extend(
                conn.execute(
                    f"SELECT id, scope, owner_uid, group_id, fact_key, text, embedding, "
                    f"provenance, evidence_origin, disclosure_policy, root_lineage_id, updated_at "
                    f"FROM memories "
                    f"WHERE status = 'active' AND scope IN ({ph})",
                    tuple(sc_batch),
                ).fetchall()
            )

        # B-R3 P0-1, B-R7 P0-2 & B-R8 P0-1: Collect ALL currently active rows for every target entity into
        # all_active_by_entity, ALL active 'never' rows across ALL scopes for every target owner_uid into
        # active_never_by_owner, ALL group-shared owner_uid='' active 'never' rows into
        # active_never_group_shared, AND (when any candidate has owner_uid=='') ALL active 'never' rows
        # globally into active_never_all BEFORE archival!
        has_group_shared_cand = any(
            not str(r["owner_uid"] or "").strip() for r in live_target_cands
        )
        all_active_by_entity: dict[tuple[str, str, str], list[tuple[sqlite3.Row, str]]] = {}
        active_never_by_owner: dict[str, list[tuple[sqlite3.Row, str]]] = {}
        active_never_group_shared: list[tuple[sqlite3.Row, str]] = []
        active_never_all: list[tuple[sqlite3.Row, str]] = []
        seen_never_ids_by_owner: dict[str, set[str]] = {}
        seen_never_ids_shared: set[str] = set()
        seen_never_ids_all: set[str] = set()
        active_fk_origin: dict[tuple[str, str, str, str], tuple[str, str]] = {}

        def _index_live_never(nr_row: sqlite3.Row, n_fk_val: str) -> None:
            nid_v = str(nr_row["id"] or "")
            if not nid_v:
                return
            n_ouid_v = str(nr_row["owner_uid"] or "").strip()
            if not n_ouid_v:
                if nid_v not in seen_never_ids_shared:
                    seen_never_ids_shared.add(nid_v)
                    active_never_group_shared.append((nr_row, n_fk_val))
            elif n_ouid_v in target_owner_uids:
                seen_s = seen_never_ids_by_owner.setdefault(n_ouid_v, set())
                if nid_v not in seen_s:
                    seen_s.add(nid_v)
                    active_never_by_owner.setdefault(n_ouid_v, []).append((nr_row, n_fk_val))
            if nid_v not in seen_never_ids_all:
                seen_never_ids_all.add(nid_v)
                active_never_all.append((nr_row, n_fk_val))

        for ar in active_rows_in_scopes:
            aid = str(ar["id"] or "")
            ar_sc = str(ar["scope"] or "").strip()
            ar_ouid = str(ar["owner_uid"] or "").strip()
            ar_gid = str(ar["group_id"] or "").strip()
            ar_dp = str(ar["disclosure_policy"] or "normal").strip().lower() or "normal"
            ent_k = (ar_sc, ar_ouid, ar_gid)
            in_target = ent_k in target_entities
            if not in_target and ar_dp != "never":
                continue
            ar_fk = quality_gate.normalize_fact_key(str(ar["fact_key"] or "").strip())
            if in_target:
                all_active_by_entity.setdefault(ent_k, []).append((ar, ar_fk))
            if aid and ar_dp == "never":
                _index_live_never(ar, ar_fk)
            if not in_target or not ar_fk:
                continue
            fk_k = (ar_sc, ar_ouid, ar_gid, ar_fk)
            ar_orig = _row_effective_origin(ar, default_origin="legacy_v3")
            prev = active_fk_origin.get(fk_k)
            if prev is None or ledger.trust_rank(ar_orig) > ledger.trust_rank(prev[0]):
                active_fk_origin[fk_k] = (ar_orig, aid)

        for nr in conn.execute(
            "SELECT id, scope, owner_uid, group_id, fact_key, text, embedding, "
            "provenance, evidence_origin, disclosure_policy, root_lineage_id, updated_at "
            "FROM memories "
            "WHERE status = 'active' AND COALESCE(disclosure_policy, 'normal') = 'never'"
        ).fetchall():
            n_fk = quality_gate.normalize_fact_key(str(nr["fact_key"] or "").strip())
            _index_live_never(nr, n_fk)

        for r in live_target_cands:
            c_fk = cand_norm_fk_by_id.get(str(r["id"] or ""), "")
            if not c_fk:
                continue
            fk_k = (
                str(r["scope"] or "").strip(),
                str(r["owner_uid"] or "").strip(),
                str(r["group_id"] or "").strip(),
                c_fk,
            )
            ex_info = active_fk_origin.get(fk_k)
            if ex_info is not None:
                ex_orig, ex_id = ex_info
                c_orig = _row_effective_origin(r, default_origin="model_inferred")
                if not ledger.can_overwrite_trust(c_orig, ex_orig):
                    trust_errors.append(
                        f"trust_tier_supremacy_blocked:{r['id']}:active={ex_id}({ex_orig})"
                    )
        if trust_errors:
            report = {"ok": False, "checked": len(live_cands), "errors": trust_errors[:20]}
            conn.execute(
                "UPDATE wiki_versions SET status = 'rejected', validation_report_json = ? "
                "WHERE version = ? AND status = 'candidate'",
                (db.json_dumps_compact(report), ver),
            )
            return {
                "ok": False,
                "version": ver,
                "error": trust_errors[0],
                "errors": trust_errors,
                "activated": 0,
                "archived_old": 0,
            }

        # C-P2-4, B-R2 P0-3 & B-R7 P1-1: Archive ONLY active rows belonging to entities with staged
        # candidates, updated_at < live_staged_at, strictly obeying can_overwrite_trust per
        # (scope, owner_uid, group_id, norm_fact_key) slot, AND NEVER archiving ANY active row with
        # disclosure_policy == 'never' (prevents 2-step fact_key laundering chains).
        archived_embeddings: dict[tuple[str, str, str, str], bytes] = {}
        archived_ids: list[str] = []
        protected_high_trust_count = 0
        for ent_k, ent_rows in all_active_by_entity.items():
            ar_sc, ar_ouid, ar_gid = ent_k
            for ar, ar_fk in ent_rows:
                aid = str(ar["id"] or "")
                if not aid:
                    continue
                ar_dp = str(ar["disclosure_policy"] or "normal").strip().lower() or "normal"
                if ar_dp == "never":
                    continue
                ar_upd = int(ar["updated_at"] or 0)
                if live_staged_at > 0 and not (ar_upd < live_staged_at):
                    continue
                ar_orig = _row_effective_origin(ar, default_origin="legacy_v3")
                best_cand_orig = cand_max_origin_by_slot.get((ar_sc, ar_ouid, ar_gid, ar_fk))
                if best_cand_orig is None or not ledger.can_overwrite_trust(best_cand_orig, ar_orig):
                    protected_high_trust_count += 1
                    continue

                archived_ids.append(aid)
                emb = ar["embedding"]
                if emb is not None:
                    emb_key = (ar_sc, ar_ouid, ar_gid, str(ar["text"] or ""))
                    if emb_key not in archived_embeddings:
                        archived_embeddings[emb_key] = bytes(emb)

        archived_old = 0
        for id_batch in _chunks(archived_ids, _SQL_IN_CHUNK):
            ph = ",".join("?" for _ in id_batch)
            cur_arch = conn.execute(
                f"UPDATE memories SET status = 'wiki_archived', updated_at = ? "
                f"WHERE id IN ({ph}) AND status = 'active' AND COALESCE(disclosure_policy, 'normal') != 'never'",
                (now, *id_batch),
            )
            archived_old += max(0, int(cur_arch.rowcount or 0))
        for aid in archived_ids:
            db.delete_memory_fts(conn, aid)

        # Activate promoted candidates in 500-row chunks
        target_cand_ids = [str(r["id"] or "") for r in live_target_cands if r["id"]]
        activated = 0
        for id_batch in _chunks(target_cand_ids, _SQL_IN_CHUNK):
            ph = ",".join("?" for _ in id_batch)
            cur_act = conn.execute(
                f"UPDATE memories SET status = 'active', updated_at = ? "
                f"WHERE id IN ({ph}) AND status = 'wiki_candidate' AND wiki_version = ?",
                (now, *id_batch, ver),
            )
            activated += max(0, int(cur_act.rowcount or 0))

        # B-R3 P0-1, C-R3 P2-3, B-R7 P0-1/P0-2 & B-R8 P0-1: Propagate strictest_disclosure_policy from
        # same-entity active rows, all cross-scope active 'never' rows of owner_uid, all group-shared
        # owner_uid='' active 'never' rows, all active 'never' rows globally when c_ouid=='', AND
        # intra-batch 'never' candidates in live_target_cands!
        eff_dp_by_id: dict[str, str] = {}
        dp_strict = ledger.DISCLOSURE_STRICTNESS
        for r in live_target_cands:
            mid = str(r["id"] or "")
            if not mid:
                continue
            c_sc = str(r["scope"] or "").strip()
            c_ouid = str(r["owner_uid"] or "").strip()
            c_gid = str(r["group_id"] or "").strip()
            c_fk = cand_norm_fk_by_id.get(mid, "")
            c_lin = str(r["root_lineage_id"] or "").strip()
            c_text = str(r["text"] or "")
            c_cat = str(r["category"] or "").strip()
            raw_dp = str(r["disclosure_policy"] or "normal").strip().lower() or "normal"
            eff_dp = firewall.normalize_memory_disclosure_policy(
                raw_dp,
                text=c_text,
                category=c_cat,
                keywords=r["keywords_json"],
                allow_never=True,
            )
            eff_rank = dp_strict.get(eff_dp, 0)
            if eff_dp != "never":
                seen_cmp_aids: set[str] = set()
                cmp_pools = (
                    active_never_all,
                    all_active_by_entity.get((c_sc, c_ouid, c_gid), ()),
                )
                for cmp_pool in cmp_pools:
                    for ar, ar_fk in cmp_pool:
                        aid = str(ar["id"] or "")
                        if not aid or aid in seen_cmp_aids:
                            continue
                        seen_cmp_aids.add(aid)
                        ar_dp = str(ar["disclosure_policy"] or "normal").strip().lower() or "normal"
                        ar_rank = dp_strict.get(ar_dp, 0)
                        if ar_rank <= eff_rank:
                            continue
                        ar_lin = str(ar["root_lineage_id"] or "").strip()
                        ar_text = str(ar["text"] or "")
                        ar_upd = int(ar["updated_at"] or 0)
                        if c_lin and ar_lin and c_lin == ar_lin:
                            matched_pol = True
                        else:
                            cached_sig = pre_restricted_sig.get(aid)
                            if (
                                cached_sig is not None
                                and cached_sig == (ar_fk, ar_text, ar_dp, ar_lin, ar_upd)
                                and (mid, aid) in pre_policy_match
                            ):
                                matched_pol = pre_policy_match[(mid, aid)]
                            else:
                                ar_ouid_m = str(ar["owner_uid"] or "").strip()
                                same_or_shared = (not c_ouid) or (not ar_ouid_m) or (c_ouid == ar_ouid_m)
                                is_same_named_owner = bool(c_ouid and ar_ouid_m and c_ouid == ar_ouid_m)
                                ar_onames = pre_owner_names.get(ar_ouid_m) if ar_ouid_m else None
                                if ar_ouid_m and ar_ouid_m not in pre_owner_names:
                                    ar_onames = frozenset(firewall._collect_owner_names(ar_ouid_m, conn=conn)) or None
                                matched_pol = _entity_rows_match_for_policy(
                                    c_fk,
                                    c_text,
                                    ar_fk,
                                    ar_text,
                                    cand_norm_fk=c_fk,
                                    other_norm_fk=ar_fk,
                                    cand_lineage=c_lin,
                                    other_lineage=ar_lin,
                                    other_is_never=(ar_dp == "never"),
                                    cand_clauses=pre_cand_clauses.get(mid),
                                    cand_kw_pieces=(
                                        pre_cand_kw_pieces.get(mid)
                                        if is_same_named_owner
                                        else pre_cand_kw_raw.get(mid)
                                    ),
                                    other_owner_names=ar_onames,
                                    cand_category=c_cat,
                                    allow_bucket_only=False,
                                    allow_fact_key_only=same_or_shared,
                                )
                        if matched_pol:
                            eff_dp = ledger.strictest_disclosure_policy(eff_dp, ar_dp)
                            eff_rank = dp_strict.get(eff_dp, 0)
                            if eff_dp == "never":
                                break
                    if eff_dp == "never":
                        break
            eff_dp_by_id[mid] = eff_dp

        # B-R8 P0-1 & B-R12 P1-7: Intra-batch 'never' protection across live_target_cands (fixed-point)
        if len(live_target_cands) > 1 and any(dp == "never" for dp in eff_dp_by_id.values()):
            intra_changed = True
            while intra_changed:
                intra_changed = False
                never_batch_rows = [
                    nr
                    for nr in live_target_cands
                    if eff_dp_by_id.get(str(nr["id"] or ""), "normal") == "never"
                ]
                for r in live_target_cands:
                    mid = str(r["id"] or "")
                    if not mid or eff_dp_by_id.get(mid, "normal") == "never":
                        continue
                    c_ouid = str(r["owner_uid"] or "").strip()
                    c_fk = cand_norm_fk_by_id.get(mid, "")
                    c_lin = str(r["root_lineage_id"] or "").strip()
                    c_text = str(r["text"] or "")
                    for nr in never_batch_rows:
                        nmid = str(nr["id"] or "")
                        if not nmid or nmid == mid:
                            continue
                        n_ouid = str(nr["owner_uid"] or "").strip()
                        if (mid, nmid) in pre_intra_never_match:
                            matched_intra = pre_intra_never_match[(mid, nmid)]
                        else:
                            n_fk = cand_norm_fk_by_id.get(nmid, "")
                            n_lin = str(nr["root_lineage_id"] or "").strip()
                            n_text = str(nr["text"] or "")
                            same_or_shared = (not c_ouid) or (not n_ouid) or (c_ouid == n_ouid)
                            is_same_named_owner = bool(c_ouid and n_ouid and c_ouid == n_ouid)
                            n_onames = pre_owner_names.get(n_ouid) if n_ouid else None
                            if n_ouid and n_ouid not in pre_owner_names:
                                n_onames = frozenset(firewall._collect_owner_names(n_ouid, conn=conn)) or None
                            matched_intra = _entity_rows_match_for_policy(
                                c_fk,
                                c_text,
                                n_fk,
                                n_text,
                                cand_norm_fk=c_fk,
                                other_norm_fk=n_fk,
                                cand_lineage=c_lin,
                                other_lineage=n_lin,
                                other_is_never=True,
                                cand_clauses=pre_cand_clauses.get(mid),
                                cand_kw_pieces=(
                                    pre_cand_kw_pieces.get(mid)
                                    if is_same_named_owner
                                    else pre_cand_kw_raw.get(mid)
                                ),
                                other_owner_names=n_onames,
                                cand_category=str(r["category"] or "").strip(),
                                allow_bucket_only=False,
                                allow_fact_key_only=same_or_shared,
                            )
                        if matched_intra:
                            eff_dp_by_id[mid] = "never"
                            intra_changed = True
                            break

        for r in live_target_cands:
            mid = str(r["id"] or "")
            if not mid:
                continue
            raw_c_fk = str(r["fact_key"] or "").strip()
            c_fk = cand_norm_fk_by_id.get(mid, "")
            raw_dp = str(r["disclosure_policy"] or "normal").strip().lower() or "normal"
            eff_dp = eff_dp_by_id.get(mid, raw_dp)
            if eff_dp == "never":
                conn.execute(
                    "UPDATE memories SET disclosure_policy = 'never', embedding = NULL, fact_key = ? WHERE id = ?",
                    (c_fk, mid),
                )
            elif eff_dp != raw_dp or c_fk != raw_c_fk:
                conn.execute(
                    "UPDATE memories SET disclosure_policy = ?, fact_key = ? WHERE id = ?",
                    (eff_dp, c_fk, mid),
                )

        # Carry over existing embedding BLOB whenever (scope, owner_uid, group_id, text) matches verbatim,
        # STRICTLY SKIPPING any candidate whose effective disclosure_policy == 'never' (B-R2 P0-3).
        carried_embeddings = 0
        for r in live_target_cands:
            mid = str(r["id"] or "")
            if not mid or r["embedding"] is not None:
                continue
            if eff_dp_by_id.get(mid, "normal") == "never":
                continue
            emb_key = (
                str(r["scope"] or ""),
                str(r["owner_uid"] or ""),
                str(r["group_id"] or ""),
                str(r["text"] or ""),
            )
            carried = archived_embeddings.get(emb_key)
            if carried is not None:
                conn.execute(
                    "UPDATE memories SET embedding = ? WHERE id = ? AND embedding IS NULL",
                    (carried, mid),
                )
                carried_embeddings += 1

        # Incremental FTS sync using pre-computed tokens (automatically skips/purges disclosure_policy='never')
        fts_synced = 0
        promoted_never_items: list[tuple[str, str, str, str, str, str, str]] = []
        for r in live_target_cands:
            mid = str(r["id"] or "")
            if not mid:
                continue
            dp = eff_dp_by_id.get(mid, "normal")
            db.sync_memory_fts(
                conn,
                mem_id=mid,
                scope=str(r["scope"] or ""),
                owner_uid=str(r["owner_uid"] or ""),
                group_id=str(r["group_id"] or ""),
                text=str(r["text"] or ""),
                keywords=pre_kws.get(mid, []),
                tokens_str="" if dp == "never" else pre_tokens.get(mid, ""),
                status="active",
                disclosure_policy=dp,
            )
            if dp == "never":
                promoted_never_items.append(
                    (
                        mid,
                        str(r["owner_uid"] or "").strip(),
                        str(r["scope"] or "").strip(),
                        str(r["text"] or ""),
                        cand_norm_fk_by_id.get(mid, ""),
                        str(r["category"] or "").strip(),
                        str(r["root_lineage_id"] or "").strip(),
                    )
                )
            else:
                fts_synced += 1

        report = {"ok": True, "checked": len(live_cands), "errors": []}
        conn.execute(
            "UPDATE wiki_versions SET status = 'archived' WHERE status = 'active' AND version != ?",
            (ver,),
        )
        conn.execute(
            "UPDATE wiki_versions SET status = 'active', activated_at = ?, validation_report_json = ? "
            "WHERE version = ?",
            (now, db.json_dumps_compact(report), ver),
        )

    # B-R14 P2-1 & R15 P1-4: Read-Plan-Apply retroactive 'never' cascade/scrub strictly OUTSIDE write_tx
    # for all matching scans, then commit indexed primary-key updates/deletes in small <=20-op WAL batches (<5ms each).
    if promoted_never_items:
        with db.read_conn(db_path) as scrub_rconn:
            scrub_plan = ledger.plan_never_scrub_actions(scrub_rconn, promoted_never_items)
        ledger.apply_never_scrub_actions(db_path, scrub_plan, now_ts=now, batch_size=20)

    return {
        "ok": True,
        "version": ver,
        "activated": activated,
        "archived_old": archived_old,
        "carried_embeddings": carried_embeddings,
        "target_scopes": target_scopes,
        "fts_synced": fts_synced,
        "fts_rebuilt": fts_synced,
    }


def rollback_wiki_version(
    target_version: int | None = None,
    *,
    db_path: str | None = None,
    now_ts_val: int | None = None,
    allow_partial: bool = True,
    bot_qq_id: str = "",
) -> dict[str, Any]:
    """Rollback to an archived wiki version using incremental FTS and full safety/tombstone guards.

    Partitions target version rows per scope into clean vs blocked (polluted, sensitive,
    meta-rule, retracted, invalid scope, or tombstone-blocked):
      - If zero clean rows exist across all scopes: abort (``error='target_version_only_polluted'``).
      - If any target scope has ONLY blocked rows (``polluted_only_scopes``):
          - When ``allow_partial=False``: fail-closed abort
            (``error='target_version_has_polluted_only_scopes'``).
          - When ``allow_partial=True`` (default): roll back ONLY ``clean_scopes``, set skipped
            blocked rows to ``status='deleted'`` (NEVER ``'archived'``!), and leave active clean
            memories in ``polluted_only_scopes`` untouched.
    """
    db.init_db(db_path)
    now = db.now_ts() if now_ts_val is None else db.parse_ts(now_ts_val, db.now_ts())

    # 1. Read, partition, check tombstones, digest, and pre-tokenize strictly OUTSIDE write_tx
    with db.read_conn(db_path) as rconn:
        if target_version is None:
            row = rconn.execute(
                "SELECT version FROM wiki_versions WHERE status = 'archived' ORDER BY version DESC LIMIT 1"
            ).fetchone()
            if row is None:
                return {"ok": False, "error": "no_archived_version", "restored_count": 0}
            tver = int(row["version"])
        else:
            tver = int(target_version)
            row = rconn.execute(
                "SELECT version, status FROM wiki_versions WHERE version = ?",
                (tver,),
            ).fetchone()
            if row is None:
                return {"ok": False, "error": "target_version_not_found", "restored_count": 0}

        snap_tomb_watermark = _tombstone_watermark(rconn)
        cand_rows = rconn.execute(
            "SELECT id, scope, owner_uid, group_id, category, fact_key, text, keywords_json, "
            "provenance, disclosure_policy, evidence_origin, retracted_at, root_lineage_id, "
            "last_mentioned_ts, created_at, status, updated_at "
            "FROM memories WHERE status = 'wiki_archived' AND wiki_version = ? "
            "ORDER BY id ASC",
            (tver,),
        ).fetchall()

        if not cand_rows:
            return {"ok": False, "error": "no_archived_rows_for_version", "restored_count": 0}

        clean_rows: list[sqlite3.Row] = []
        clean_ids: list[str] = []
        polluted_ids: list[str] = []
        scope_has_clean: set[str] = set()
        scope_has_polluted: set[str] = set()

        for cr in cand_rows:
            cid = str(cr["id"] or "")
            cscope = str(cr["scope"] or "").strip()
            c_ouid = str(cr["owner_uid"] or "").strip()
            c_gid = str(cr["group_id"] or "").strip()
            c_fk = quality_gate.normalize_fact_key(str(cr["fact_key"] or "").strip())
            ctext = str(cr["text"] or "")
            if not cid:
                continue
            ok_scope, _ = ledger.validate_scope_consistency(
                cscope, c_ouid, c_gid, bot_qq_id=bot_qq_id
            )
            ok_meta, _meta_err, _meta_detail = ledger.validate_memory_row_metadata(cr)
            is_retracted = int(cr["retracted_at"] or 0) > 0
            is_blocked = is_retracted or (not ok_scope) or (not ok_meta)
            if not is_blocked:
                c_orig = _row_effective_origin(cr, default_origin="legacy_v3")
                tomb = _check_tombstone_with_public(
                    rconn,
                    scope=cscope,
                    owner_uid=c_ouid,
                    group_id=c_gid,
                    fact_key=c_fk,
                    text=ctext,
                    event_ts=0,
                    evidence_origin=c_orig,
                    pragmatic_mode="literal_assertion",
                )
                if tomb is not None:
                    is_blocked = True

            if is_blocked:
                polluted_ids.append(cid)
                if cscope:
                    scope_has_polluted.add(cscope)
            else:
                clean_rows.append(cr)
                clean_ids.append(cid)
                if cscope:
                    scope_has_clean.add(cscope)

        # B-R7 P1-2 & B-R8 P0-1: Pre-compute restricted, cross-scope, group-shared (owner_uid=''),
        # global (when any clean row has owner_uid=''), and intra-batch active 'never' matches OUTSIDE write_tx
        pre_rb_restricted_sig: dict[str, tuple[str, str, str, str, int]] = {}
        pre_rb_policy_match: dict[tuple[str, str], bool] = {}
        pre_rb_intra_never_match: dict[tuple[str, str], bool] = {}
        pre_rb_cand_clauses: dict[str, list[str]] = {}
        pre_rb_cand_kw_pieces: dict[str, list[str]] = {}
        pre_rb_cand_kw_raw: dict[str, list[str]] = {}
        pre_rb_owner_names: dict[str, frozenset[str]] = {}
        _rb_snap_scopes = sorted(scope_has_clean)
        _rb_snap_entities: set[tuple[str, str, str]] = {
            (
                str(cr["scope"] or "").strip(),
                str(cr["owner_uid"] or "").strip(),
                str(cr["group_id"] or "").strip(),
            )
            for cr in clean_rows
        }
        _rb_snap_owner_uids: list[str] = sorted(
            {
                str(cr["owner_uid"] or "").strip()
                for cr in clean_rows
                if str(cr["owner_uid"] or "").strip()
            }
        )
        _rb_snap_has_group_shared = any(
            not str(cr["owner_uid"] or "").strip() for cr in clean_rows
        )
        if clean_rows and _rb_snap_scopes:
            _rb_pre_by_ent: dict[
                tuple[str, str, str], list[tuple[str, str, str, str, str, str, int]]
            ] = {}
            _rb_pre_never_by_owner: dict[str, list[tuple[str, str, str, str, str, str, int]]] = {}
            _rb_pre_never_group_shared: list[tuple[str, str, str, str, str, str, int]] = []
            _rb_pre_never_all: list[tuple[str, str, str, str, str, str, int]] = []
            _rb_pre_never_seen_owner: dict[str, set[str]] = {}
            _rb_pre_never_seen_shared: set[str] = set()
            _rb_pre_never_seen_all: set[str] = set()
            _rb_uids_for_names: set[str] = set(_rb_snap_owner_uids)

            def _index_rb_pre_never(ar_row: Any) -> None:
                aid_v = str(ar_row["id"] or "")
                if not aid_v:
                    return
                ar_ouid_v = str(ar_row["owner_uid"] or "").strip()
                if ar_ouid_v:
                    _rb_uids_for_names.add(ar_ouid_v)
                ar_nfk_v = quality_gate.normalize_fact_key(str(ar_row["fact_key"] or "").strip())
                ar_txt_v = str(ar_row["text"] or "")
                ar_dp_v = str(ar_row["disclosure_policy"] or "normal").strip().lower() or "normal"
                ar_rlid_v = str(ar_row["root_lineage_id"] or "").strip()
                ar_upd_v = int(ar_row["updated_at"] or 0)
                tup_v = (aid_v, ar_ouid_v, ar_nfk_v, ar_txt_v, ar_dp_v, ar_rlid_v, ar_upd_v)
                pre_rb_restricted_sig[aid_v] = (ar_nfk_v, ar_txt_v, ar_dp_v, ar_rlid_v, ar_upd_v)
                if not ar_ouid_v:
                    if aid_v not in _rb_pre_never_seen_shared:
                        _rb_pre_never_seen_shared.add(aid_v)
                        _rb_pre_never_group_shared.append(tup_v)
                else:
                    seen_s = _rb_pre_never_seen_owner.setdefault(ar_ouid_v, set())
                    if aid_v not in seen_s:
                        seen_s.add(aid_v)
                        _rb_pre_never_by_owner.setdefault(ar_ouid_v, []).append(tup_v)
                if aid_v not in _rb_pre_never_seen_all:
                    _rb_pre_never_seen_all.add(aid_v)
                    _rb_pre_never_all.append(tup_v)

            for sc_batch in _chunks(_rb_snap_scopes, _SQL_IN_CHUNK):
                ph = ",".join("?" for _ in sc_batch)
                for ar in rconn.execute(
                    f"SELECT id, scope, owner_uid, group_id, fact_key, text, disclosure_policy, "
                    f"root_lineage_id, updated_at "
                    f"FROM memories "
                    f"WHERE status = 'active' AND scope IN ({ph}) "
                    f"  AND COALESCE(disclosure_policy, 'normal') != 'normal'",
                    tuple(sc_batch),
                ).fetchall():
                    aid = str(ar["id"] or "")
                    if not aid:
                        continue
                    ar_sc = str(ar["scope"] or "").strip()
                    ar_ouid = str(ar["owner_uid"] or "").strip()
                    ar_gid = str(ar["group_id"] or "").strip()
                    ar_nfk = quality_gate.normalize_fact_key(str(ar["fact_key"] or "").strip())
                    ar_txt = str(ar["text"] or "")
                    ar_dp = str(ar["disclosure_policy"] or "normal").strip().lower() or "normal"
                    ar_rlid = str(ar["root_lineage_id"] or "").strip()
                    ar_upd = int(ar["updated_at"] or 0)
                    ent_k = (ar_sc, ar_ouid, ar_gid)
                    if ent_k in _rb_snap_entities:
                        if ar_ouid:
                            _rb_uids_for_names.add(ar_ouid)
                        pre_rb_restricted_sig[aid] = (ar_nfk, ar_txt, ar_dp, ar_rlid, ar_upd)
                        _rb_pre_by_ent.setdefault(ent_k, []).append(
                            (aid, ar_ouid, ar_nfk, ar_txt, ar_dp, ar_rlid, ar_upd)
                        )
                    if ar_dp == "never":
                        _index_rb_pre_never(ar)

            for ar in rconn.execute(
                "SELECT id, scope, owner_uid, group_id, fact_key, text, disclosure_policy, "
                "root_lineage_id, updated_at "
                "FROM memories "
                "WHERE status = 'active' AND COALESCE(disclosure_policy, 'normal') = 'never'"
            ).fetchall():
                _index_rb_pre_never(ar)

            pre_rb_owner_names = _preload_owner_names_map(rconn, _rb_uids_for_names)
            pre_rb_cand_clauses, pre_rb_cand_kw_pieces, pre_rb_cand_kw_raw = _precompute_cand_policy_inputs(
                rconn, clean_rows
            )
            pre_rb_other_bigrams: dict[str, frozenset[str]] = {}
            pre_rb_other_en_words: dict[str, frozenset[str]] = {}

            def _get_rb_other_tokens(
                oid: str, otext: str, onames: frozenset[str] | None
            ) -> tuple[frozenset[str], frozenset[str]]:
                if oid not in pre_rb_other_en_words:
                    o_span = firewall.normalize_for_span(otext)
                    safe_onames = (
                        ledger._filter_safe_owner_names(
                            otext,
                            o_span,
                            onames,
                            bucket_mask=ledger._sensitive_bucket_mask(otext),
                        )
                        if (onames and o_span)
                        else set()
                    )
                    o_stripped = (
                        firewall.normalize_for_span(firewall._strip_owner_names_only(otext, safe_onames))
                        if safe_onames
                        else o_span
                    )
                    if o_span and safe_onames and len(o_stripped) < 3 and len(o_span) >= 3:
                        safe_onames = set()
                        o_stripped = o_span
                    pre_rb_other_bigrams[oid] = frozenset(ledger._non_stopword_cjk_bigrams(o_stripped))
                    pre_rb_other_en_words[oid] = frozenset(
                        ledger._extract_english_content_words(otext, safe_onames or None)
                    )
                return pre_rb_other_bigrams[oid], pre_rb_other_en_words[oid]

            _rb_pre_meta: list[tuple[str, str, str, str, str, str, str]] = []
            _rb_pre_cand_never: set[str] = set()
            for cr in clean_rows:
                cid = str(cr["id"] or "")
                if not cid:
                    continue
                c_sc = str(cr["scope"] or "").strip()
                c_ouid = str(cr["owner_uid"] or "").strip()
                c_gid = str(cr["group_id"] or "").strip()
                ent_k = (c_sc, c_ouid, c_gid)
                c_nfk = quality_gate.normalize_fact_key(str(cr["fact_key"] or "").strip())
                c_txt = str(cr["text"] or "")
                c_cat = str(cr["category"] or "").strip()
                c_rlid = str(cr["root_lineage_id"] or "").strip()
                c_raw_dp = str(cr["disclosure_policy"] or "normal").strip().lower() or "normal"
                c_eff_dp = firewall.normalize_memory_disclosure_policy(
                    c_raw_dp,
                    text=c_txt,
                    category=c_cat,
                    keywords=cr["keywords_json"],
                    allow_never=True,
                )
                _rb_pre_meta.append((cid, c_ouid, c_nfk, c_txt, c_cat, c_rlid, c_eff_dp))
                if c_eff_dp == "never":
                    _rb_pre_cand_never.add(cid)
                if (
                    _rb_pre_by_ent
                    or _rb_pre_never_by_owner
                    or _rb_pre_never_group_shared
                    or _rb_pre_never_all
                ):
                    seen_aids: set[str] = set()
                    pools = (
                        _rb_pre_never_all,
                        _rb_pre_by_ent.get(ent_k, ()),
                    )
                    for pool in pools:
                        for aid, ar_ouid, ar_nfk, ar_txt, _ar_dp, ar_rlid, _ar_upd in pool:
                            if aid in seen_aids:
                                continue
                            seen_aids.add(aid)
                            same_or_shared = (not c_ouid) or (not ar_ouid) or (c_ouid == ar_ouid)
                            is_same_named_owner = bool(c_ouid and ar_ouid and c_ouid == ar_ouid)
                            ar_onames = pre_rb_owner_names.get(ar_ouid)
                            obgs, oen = (
                                _get_rb_other_tokens(aid, ar_txt, ar_onames)
                                if _ar_dp == "never"
                                else (None, None)
                            )
                            pre_rb_policy_match[(cid, aid)] = _entity_rows_match_for_policy(
                                c_nfk,
                                c_txt,
                                ar_nfk,
                                ar_txt,
                                cand_norm_fk=c_nfk,
                                other_norm_fk=ar_nfk,
                                cand_lineage=c_rlid,
                                other_lineage=ar_rlid,
                                other_is_never=(_ar_dp == "never"),
                                cand_clauses=pre_rb_cand_clauses.get(cid),
                                cand_kw_pieces=(
                                    pre_rb_cand_kw_pieces.get(cid)
                                    if is_same_named_owner
                                    else pre_rb_cand_kw_raw.get(cid)
                                ),
                                other_owner_names=ar_onames,
                                cand_category=c_cat,
                                allow_bucket_only=False,
                                allow_fact_key_only=same_or_shared,
                                other_bigrams=obgs,
                                other_en_words=oen,
                            )

            if _rb_pre_cand_never and len(_rb_pre_meta) > 1:
                _rb_intra_changed = True
                while _rb_intra_changed:
                    _rb_intra_changed = False
                    _never_m = [m for m in _rb_pre_meta if m[0] in _rb_pre_cand_never]
                    for cid, c_ouid, c_nfk, c_txt, c_cat, c_rlid, _ in _rb_pre_meta:
                        if cid in _rb_pre_cand_never:
                            continue
                        for nmid, n_ouid, n_nfk, n_txt, _n_cat, n_rlid, _ in _never_m:
                            if nmid == cid:
                                continue
                            pk = (cid, nmid)
                            if pk in pre_rb_intra_never_match:
                                m_i = pre_rb_intra_never_match[pk]
                            else:
                                same_or_shared = (not c_ouid) or (not n_ouid) or (c_ouid == n_ouid)
                                is_same_named_owner = bool(c_ouid and n_ouid and c_ouid == n_ouid)
                                n_onames = pre_rb_owner_names.get(n_ouid)
                                nbgs, nen = _get_rb_other_tokens(nmid, n_txt, n_onames)
                                m_i = _entity_rows_match_for_policy(
                                    c_nfk,
                                    c_txt,
                                    n_nfk,
                                    n_txt,
                                    cand_norm_fk=c_nfk,
                                    other_norm_fk=n_nfk,
                                    cand_lineage=c_rlid,
                                    other_lineage=n_rlid,
                                    other_is_never=True,
                                    cand_clauses=pre_rb_cand_clauses.get(cid),
                                    cand_kw_pieces=(
                                        pre_rb_cand_kw_pieces.get(cid)
                                        if is_same_named_owner
                                        else pre_rb_cand_kw_raw.get(cid)
                                    ),
                                    other_owner_names=n_onames,
                                    cand_category=c_cat,
                                    allow_bucket_only=False,
                                    allow_fact_key_only=same_or_shared,
                                    other_bigrams=nbgs,
                                    other_en_words=nen,
                                )
                                pre_rb_intra_never_match[pk] = m_i
                            if m_i:
                                _rb_pre_cand_never.add(cid)
                                _rb_intra_changed = True
                                break

    restored_scopes = sorted(scope_has_clean)
    polluted_only_scopes = sorted(scope_has_polluted - scope_has_clean)

    # NEVER wipe active clean memories globally OR in any scope that only has polluted rows!
    if not clean_ids or not restored_scopes:
        return {
            "ok": False,
            "error": "target_version_only_polluted",
            "restored_version": tver,
            "restored_count": 0,
            "skipped_polluted": len(polluted_ids),
            "polluted_only_scopes": polluted_only_scopes,
        }

    if polluted_only_scopes and not allow_partial:
        return {
            "ok": False,
            "error": "target_version_has_polluted_only_scopes",
            "restored_version": tver,
            "restored_count": 0,
            "skipped_polluted": len(polluted_ids),
            "polluted_only_scopes": polluted_only_scopes,
        }

    snap_ids, snap_digest = _compute_rollback_digest(cand_rows)
    pre_kws, pre_tokens = _precompute_fts_maps(clean_rows)

    # 2. Atomic CAS + chunked updates + incremental FTS inside ONE write_tx (no full rebuild)
    with db.write_tx(db_path) as conn:
        vcheck = conn.execute(
            "SELECT version FROM wiki_versions WHERE version = ?",
            (tver,),
        ).fetchone()
        if vcheck is None:
            return {"ok": False, "error": "target_version_not_found", "restored_count": 0}

        if _tombstone_watermark(conn) != snap_tomb_watermark:
            return {
                "ok": False,
                "error": "rollback_tombstone_changed_toctou",
                "restored_version": tver,
                "restored_count": 0,
            }

        live_rows = conn.execute(
            "SELECT id, scope, owner_uid, group_id, category, fact_key, text, keywords_json, "
            "provenance, disclosure_policy, evidence_origin, retracted_at, root_lineage_id, "
            "last_mentioned_ts, created_at, status, updated_at "
            "FROM memories WHERE status = 'wiki_archived' AND wiki_version = ? "
            "ORDER BY id ASC",
            (tver,),
        ).fetchall()
        live_ids, live_digest = _compute_rollback_digest(live_rows)
        if live_ids != snap_ids or live_digest != snap_digest:
            return {
                "ok": False,
                "error": "rollback_target_changed_toctou",
                "restored_version": tver,
                "restored_count": 0,
            }

        # B-R2 P0-3, B-R3 P1-2, B-R7 P1-2, B-R8 P0-1 & B-R8 P3-1:
        #   - Scope archival STRICTLY to (scope, owner_uid, group_id) entities AND fact_key slots
        #     belonging to EFFECTIVE restored rows (computed AFTER blocked_by_active_never filtering!),
        #   - Enforce trust-tier supremacy with normalized fact_keys, NEVER archive active 'never' rows,
        #   - Check ALL cross-scope active 'never' rows for every owner_uid, ALL group-shared
        #     owner_uid='' active 'never' rows, AND ALL active 'never' rows globally when any
        #     restored row has owner_uid==''!
        restored_entities: set[tuple[str, str, str]] = set()
        restored_owner_uids: set[str] = set()
        rb_has_group_shared = False
        for cr in clean_rows:
            c_sc = str(cr["scope"] or "").strip()
            c_ouid = str(cr["owner_uid"] or "").strip()
            c_gid = str(cr["group_id"] or "").strip()
            restored_entities.add((c_sc, c_ouid, c_gid))
            if c_ouid:
                restored_owner_uids.add(c_ouid)
            else:
                rb_has_group_shared = True

        active_in_restored_scopes: list[sqlite3.Row] = []
        for sc_batch in _chunks(restored_scopes, _SQL_IN_CHUNK):
            ph = ",".join("?" for _ in sc_batch)
            active_in_restored_scopes.extend(
                conn.execute(
                    f"SELECT id, scope, owner_uid, group_id, fact_key, text, "
                    f"provenance, evidence_origin, disclosure_policy, root_lineage_id, updated_at "
                    f"FROM memories WHERE status = 'active' AND scope IN ({ph})",
                    tuple(sc_batch),
                ).fetchall()
            )

        active_by_entity: dict[tuple[str, str, str], list[tuple[sqlite3.Row, str]]] = {}
        active_never_by_owner: dict[str, list[tuple[sqlite3.Row, str]]] = {}
        active_never_group_shared: list[tuple[sqlite3.Row, str]] = []
        active_never_all: list[tuple[sqlite3.Row, str]] = []
        seen_rb_never_ids: dict[str, set[str]] = {}
        seen_rb_never_shared: set[str] = set()
        seen_rb_never_all: set[str] = set()
        active_max_origin_by_slot: dict[tuple[str, str, str, str], str] = {}

        def _index_rb_live_never(nr_row: sqlite3.Row, n_fk_val: str) -> None:
            nid_v = str(nr_row["id"] or "")
            if not nid_v:
                return
            n_ouid_v = str(nr_row["owner_uid"] or "").strip()
            if not n_ouid_v:
                if nid_v not in seen_rb_never_shared:
                    seen_rb_never_shared.add(nid_v)
                    active_never_group_shared.append((nr_row, n_fk_val))
            elif n_ouid_v in restored_owner_uids:
                seen_s = seen_rb_never_ids.setdefault(n_ouid_v, set())
                if nid_v not in seen_s:
                    seen_s.add(nid_v)
                    active_never_by_owner.setdefault(n_ouid_v, []).append((nr_row, n_fk_val))
            if nid_v not in seen_rb_never_all:
                seen_rb_never_all.add(nid_v)
                active_never_all.append((nr_row, n_fk_val))

        for ar in active_in_restored_scopes:
            aid = str(ar["id"] or "")
            if not aid:
                continue
            ar_sc = str(ar["scope"] or "").strip()
            ar_ouid = str(ar["owner_uid"] or "").strip()
            ar_gid = str(ar["group_id"] or "").strip()
            ar_dp = str(ar["disclosure_policy"] or "normal").strip().lower() or "normal"
            ent_k = (ar_sc, ar_ouid, ar_gid)
            in_target = ent_k in restored_entities
            if not in_target and ar_dp != "never":
                continue
            ar_fk = quality_gate.normalize_fact_key(str(ar["fact_key"] or "").strip())
            if ar_dp == "never":
                _index_rb_live_never(ar, ar_fk)
            if not in_target:
                continue
            active_by_entity.setdefault(ent_k, []).append((ar, ar_fk))
            if ar_dp != "never" and ar_fk:
                ar_orig = _row_effective_origin(ar, default_origin="legacy_v3")
                fk_k = (ar_sc, ar_ouid, ar_gid, ar_fk)
                prev_o = active_max_origin_by_slot.get(fk_k)
                active_max_origin_by_slot[fk_k] = (
                    ar_orig if prev_o is None else ledger.highest_trust_origin(prev_o, ar_orig)
                )

        # B-R7 P1-2, B-R8 P0-1 & B-R12 P1-7: Always load ALL active 'never' rows across all owners
        for nr in conn.execute(
            "SELECT id, scope, owner_uid, group_id, fact_key, text, "
            "provenance, evidence_origin, disclosure_policy, root_lineage_id, updated_at "
            "FROM memories "
            "WHERE status = 'active' AND COALESCE(disclosure_policy, 'normal') = 'never'"
        ).fetchall():
            n_fk = quality_gate.normalize_fact_key(str(nr["fact_key"] or "").strip())
            _index_rb_live_never(nr, n_fk)

        # Filter out clean_rows that conflict with a higher-trust active fact_key OR ANY active
        # 'never' row (same-owner, cross-scope, group-shared, or cross-owner),
        # and propagate strictest_disclosure_policy.
        effective_clean_rows: list[sqlite3.Row] = []
        effective_clean_ids: list[str] = []
        effective_restored_entities: set[tuple[str, str, str]] = set()
        restored_dp_by_id: dict[str, str] = {}
        restored_norm_fk_by_id: dict[str, str] = {}
        dp_strict = ledger.DISCLOSURE_STRICTNESS
        for cr in clean_rows:
            cid = str(cr["id"] or "")
            if not cid:
                continue
            c_sc = str(cr["scope"] or "").strip()
            c_ouid = str(cr["owner_uid"] or "").strip()
            c_gid = str(cr["group_id"] or "").strip()
            c_fk = quality_gate.normalize_fact_key(str(cr["fact_key"] or "").strip())
            c_lin = str(cr["root_lineage_id"] or "").strip()
            c_text = str(cr["text"] or "")
            c_cat = str(cr["category"] or "").strip()
            c_orig = _row_effective_origin(cr, default_origin="legacy_v3")
            if c_fk:
                act_orig = active_max_origin_by_slot.get((c_sc, c_ouid, c_gid, c_fk))
                if act_orig and not ledger.can_overwrite_trust(c_orig, act_orig):
                    continue
            raw_dp = str(cr["disclosure_policy"] or "normal").strip().lower() or "normal"
            eff_dp = firewall.normalize_memory_disclosure_policy(
                raw_dp,
                text=c_text,
                category=c_cat,
                keywords=cr["keywords_json"],
                allow_never=True,
            )
            eff_rank = dp_strict.get(eff_dp, 0)
            blocked_by_active_never = False

            seen_cmp_ids: set[str] = set()
            cmp_pools = (
                active_never_all,
                active_by_entity.get((c_sc, c_ouid, c_gid), ()),
            )
            for cmp_pool in cmp_pools:
                for ar, ar_fk in cmp_pool:
                    aid = str(ar["id"] or "")
                    if not aid or aid in seen_cmp_ids:
                        continue
                    seen_cmp_ids.add(aid)
                    ar_dp = str(ar["disclosure_policy"] or "normal").strip().lower() or "normal"
                    ar_rank = dp_strict.get(ar_dp, 0)
                    if ar_dp != "never" and ar_rank <= eff_rank:
                        continue
                    ar_lin = str(ar["root_lineage_id"] or "").strip()
                    ar_text = str(ar["text"] or "")
                    ar_upd = int(ar["updated_at"] or 0)
                    if c_lin and ar_lin and c_lin == ar_lin:
                        matched_pol = True
                    else:
                        cached_sig = pre_rb_restricted_sig.get(aid)
                        if (
                            cached_sig is not None
                            and cached_sig == (ar_fk, ar_text, ar_dp, ar_lin, ar_upd)
                            and (cid, aid) in pre_rb_policy_match
                        ):
                            matched_pol = pre_rb_policy_match[(cid, aid)]
                        else:
                            ar_ouid_m = str(ar["owner_uid"] or "").strip()
                            same_or_shared = (not c_ouid) or (not ar_ouid_m) or (c_ouid == ar_ouid_m)
                            is_same_named_owner = bool(c_ouid and ar_ouid_m and c_ouid == ar_ouid_m)
                            ar_onames = pre_rb_owner_names.get(ar_ouid_m) if ar_ouid_m else None
                            if ar_ouid_m and ar_ouid_m not in pre_rb_owner_names:
                                ar_onames = frozenset(firewall._collect_owner_names(ar_ouid_m, conn=conn)) or None
                            matched_pol = _entity_rows_match_for_policy(
                                c_fk,
                                c_text,
                                ar_fk,
                                ar_text,
                                cand_norm_fk=c_fk,
                                other_norm_fk=ar_fk,
                                cand_lineage=c_lin,
                                other_lineage=ar_lin,
                                other_is_never=(ar_dp == "never"),
                                cand_clauses=pre_rb_cand_clauses.get(cid),
                                cand_kw_pieces=(
                                    pre_rb_cand_kw_pieces.get(cid)
                                    if is_same_named_owner
                                    else pre_rb_cand_kw_raw.get(cid)
                                ),
                                other_owner_names=ar_onames,
                                cand_category=c_cat,
                                allow_bucket_only=False,
                                allow_fact_key_only=same_or_shared,
                            )
                    if matched_pol:
                        if ar_dp == "never":
                            # B-R6 P1-5, B-R7 P1-2, B-R8 P0-1 & B-R12 P1-7: Active 'never' row protects this
                            # lineage/fact — NEVER restore an older archived version into active or FTS!
                            blocked_by_active_never = True
                            break
                        eff_dp = ledger.strictest_disclosure_policy(eff_dp, ar_dp)
                        eff_rank = dp_strict.get(eff_dp, 0)
                if blocked_by_active_never:
                    break
            if blocked_by_active_never:
                db.delete_memory_fts(conn, cid)
                continue
            effective_clean_rows.append(cr)
            effective_clean_ids.append(cid)
            effective_restored_entities.add((c_sc, c_ouid, c_gid))
            restored_dp_by_id[cid] = eff_dp
            restored_norm_fk_by_id[cid] = c_fk

        # Intra-batch 'never' propagation across effective_clean_rows
        if len(effective_clean_rows) > 1 and any(dp == "never" for dp in restored_dp_by_id.values()):
            rb_intra_changed = True
            while rb_intra_changed:
                rb_intra_changed = False
                never_rb_rows = [
                    nr
                    for nr in effective_clean_rows
                    if restored_dp_by_id.get(str(nr["id"] or ""), "normal") == "never"
                ]
                for cr in effective_clean_rows:
                    cid = str(cr["id"] or "")
                    if not cid or restored_dp_by_id.get(cid, "normal") == "never":
                        continue
                    c_ouid = str(cr["owner_uid"] or "").strip()
                    c_fk = restored_norm_fk_by_id.get(cid, "")
                    c_lin = str(cr["root_lineage_id"] or "").strip()
                    c_text = str(cr["text"] or "")
                    for nr in never_rb_rows:
                        nmid = str(nr["id"] or "")
                        if not nmid or nmid == cid:
                            continue
                        n_ouid = str(nr["owner_uid"] or "").strip()
                        if (cid, nmid) in pre_rb_intra_never_match:
                            m_i = pre_rb_intra_never_match[(cid, nmid)]
                        else:
                            n_fk = restored_norm_fk_by_id.get(nmid, "")
                            n_lin = str(nr["root_lineage_id"] or "").strip()
                            n_text = str(nr["text"] or "")
                            same_or_shared = (not c_ouid) or (not n_ouid) or (c_ouid == n_ouid)
                            is_same_named_owner = bool(c_ouid and n_ouid and c_ouid == n_ouid)
                            n_onames = pre_rb_owner_names.get(n_ouid) if n_ouid else None
                            if n_ouid and n_ouid not in pre_rb_owner_names:
                                n_onames = frozenset(firewall._collect_owner_names(n_ouid, conn=conn)) or None
                            m_i = _entity_rows_match_for_policy(
                                c_fk,
                                c_text,
                                n_fk,
                                n_text,
                                cand_norm_fk=c_fk,
                                other_norm_fk=n_fk,
                                cand_lineage=c_lin,
                                other_lineage=n_lin,
                                other_is_never=True,
                                cand_clauses=pre_rb_cand_clauses.get(cid),
                                cand_kw_pieces=(
                                    pre_rb_cand_kw_pieces.get(cid)
                                    if is_same_named_owner
                                    else pre_rb_cand_kw_raw.get(cid)
                                ),
                                other_owner_names=n_onames,
                                cand_category=str(cr["category"] or "").strip(),
                                allow_bucket_only=False,
                                allow_fact_key_only=same_or_shared,
                            )
                        if m_i:
                            restored_dp_by_id[cid] = "never"
                            rb_intra_changed = True
                            break

        # B-R8 P3-1 item 2: Compute active_to_archive_by_entity STRICTLY from effective_clean_rows
        # (AFTER removing rows skipped by blocked_by_active_never), so a blocked rollback row NEVER
        # archives an unrelated active clean row sharing its fact_key!
        eff_restored_max_origin_by_slot: dict[tuple[str, str, str, str], str] = {}
        for cr in effective_clean_rows:
            c_sc = str(cr["scope"] or "").strip()
            c_ouid = str(cr["owner_uid"] or "").strip()
            c_gid = str(cr["group_id"] or "").strip()
            c_fk = restored_norm_fk_by_id.get(str(cr["id"] or ""), "")
            c_orig = _row_effective_origin(cr, default_origin="legacy_v3")
            slot_k = (c_sc, c_ouid, c_gid, c_fk)
            prev_slot = eff_restored_max_origin_by_slot.get(slot_k)
            eff_restored_max_origin_by_slot[slot_k] = (
                c_orig if prev_slot is None else ledger.highest_trust_origin(prev_slot, c_orig)
            )

        active_to_archive_by_entity: dict[tuple[str, str, str], list[str]] = {}
        for ent_k in effective_restored_entities:
            ar_sc, ar_ouid, ar_gid = ent_k
            for ar, ar_fk in active_by_entity.get(ent_k, ()):
                aid = str(ar["id"] or "")
                if not aid:
                    continue
                ar_dp = str(ar["disclosure_policy"] or "normal").strip().lower() or "normal"
                if ar_dp == "never":
                    continue
                ar_orig = _row_effective_origin(ar, default_origin="legacy_v3")
                best_res_orig = eff_restored_max_origin_by_slot.get((ar_sc, ar_ouid, ar_gid, ar_fk))
                if best_res_orig is None or not ledger.can_overwrite_trust(best_res_orig, ar_orig):
                    continue
                active_to_archive_by_entity.setdefault(ent_k, []).append(aid)

        active_to_archive_ids: list[str] = []
        for ent_k in effective_restored_entities:
            active_to_archive_ids.extend(active_to_archive_by_entity.get(ent_k, ()))

        for id_batch in _chunks(active_to_archive_ids, _SQL_IN_CHUNK):
            ph = ",".join("?" for _ in id_batch)
            conn.execute(
                f"UPDATE memories SET status = 'wiki_archived', updated_at = ? "
                f"WHERE id IN ({ph}) AND status = 'active' AND COALESCE(disclosure_policy, 'normal') != 'never'",
                (now, *id_batch),
            )
        for aid in active_to_archive_ids:
            db.delete_memory_fts(conn, aid)

        restored = 0
        for id_batch in _chunks(effective_clean_ids, _SQL_IN_CHUNK):
            cph = ",".join("?" for _ in id_batch)
            cur_res = conn.execute(
                f"UPDATE memories SET status = 'active', updated_at = ? "
                f"WHERE id IN ({cph}) AND status = 'wiki_archived'",
                (now, *id_batch),
            )
            restored += max(0, int(cur_res.rowcount or 0))

        fts_synced = 0
        restored_never_items: list[tuple[str, str, str, str, str, str, str]] = []
        for cr in effective_clean_rows:
            cid = str(cr["id"] or "")
            if not cid:
                continue
            raw_dp = str(cr["disclosure_policy"] or "normal").strip().lower() or "normal"
            dp = restored_dp_by_id.get(cid, raw_dp)
            if dp == "never":
                conn.execute(
                    "UPDATE memories SET disclosure_policy = 'never', embedding = NULL WHERE id = ?",
                    (cid,),
                )
                restored_never_items.append(
                    (
                        cid,
                        str(cr["owner_uid"] or "").strip(),
                        str(cr["scope"] or "").strip(),
                        str(cr["text"] or ""),
                        restored_norm_fk_by_id.get(cid, ""),
                        str(cr["category"] or "").strip(),
                        str(cr["root_lineage_id"] or "").strip(),
                    )
                )
            elif dp != raw_dp:
                conn.execute(
                    "UPDATE memories SET disclosure_policy = ? WHERE id = ?",
                    (dp, cid),
                )
            db.sync_memory_fts(
                conn,
                mem_id=cid,
                scope=str(cr["scope"] or ""),
                owner_uid=str(cr["owner_uid"] or ""),
                group_id=str(cr["group_id"] or ""),
                text=str(cr["text"] or ""),
                keywords=pre_kws.get(cid, []),
                tokens_str="" if dp == "never" else pre_tokens.get(cid, ""),
                status="active",
                disclosure_policy=dp,
            )
            if dp != "never":
                fts_synced += 1

        # C-P0-2: Skipped polluted/tombstoned rows MUST be marked status='deleted' (NEVER 'archived'!)
        for id_batch in _chunks(polluted_ids, _SQL_IN_CHUNK):
            pph = ",".join("?" for _ in id_batch)
            conn.execute(
                f"UPDATE memories SET status = 'deleted', updated_at = ? "
                f"WHERE id IN ({pph})",
                (now, *id_batch),
            )
        for pid in polluted_ids:
            db.delete_memory_fts(conn, pid)

        # B-R3 P3-2: When restored_count == 0 (e.g. all candidates blocked by higher-trust active rows),
        # DO NOT flip wiki_versions.status to 'active' for tver!
        if restored > 0:
            conn.execute(
                "UPDATE wiki_versions SET status = 'archived' WHERE status = 'active' AND version != ?",
                (tver,),
            )
            conn.execute(
                "UPDATE wiki_versions SET status = 'active', activated_at = ? WHERE version = ?",
                (now, tver),
            )

    # R15 P1-4: Read-Plan-Apply retroactive 'never' cascade/scrub strictly <5ms per WAL write_tx
    if restored > 0 and restored_never_items:
        with db.read_conn(db_path) as scrub_rconn:
            scrub_plan = ledger.plan_never_scrub_actions(scrub_rconn, restored_never_items)
        ledger.apply_never_scrub_actions(db_path, scrub_plan, now_ts=now, batch_size=20)

    if restored == 0:
        return {
            "ok": False,
            "error": "no_rows_restored",
            "restored_version": tver,
            "restored_count": 0,
            "skipped_polluted": len(polluted_ids),
            "restored_scopes": restored_scopes,
            "polluted_only_scopes": polluted_only_scopes,
            "fts_synced": 0,
            "fts_rebuilt": 0,
        }

    return {
        "ok": True,
        "restored_version": tver,
        "restored_count": restored,
        "skipped_polluted": len(polluted_ids),
        "restored_scopes": restored_scopes,
        "polluted_only_scopes": polluted_only_scopes,
        "fts_synced": fts_synced,
        "fts_rebuilt": fts_synced,
    }


__all__ = [
    "VALID_DISCLOSURE_POLICIES",
    "VALID_PROVENANCES",
    "get_active_wiki_version",
    "promote_wiki_candidate",
    "rollback_wiki_version",
    "stage_wiki_candidate",
    "validate_wiki_candidate",
]
