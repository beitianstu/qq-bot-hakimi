"""Wiki candidate staging, validation, atomic promotion, and rollback.

Extracted from ``memory_engine/db.py`` to eliminate the ``db -> quality_gate`` cycle.
Preserves all Schema v4 columns (``disclosure_policy``, ``evidence_origin``,
``distinct_sessions_json``) during candidate staging.
"""
from __future__ import annotations

import sqlite3
from typing import Any

from . import db, quality_gate

VALID_PROVENANCES = db.VALID_PROVENANCES


def stage_wiki_candidate(
    candidate_items: list[dict[str, Any]],
    *,
    db_path: str | None = None,
    model: str = "",
    parent_version: int = 0,
    now_ts_val: int | None = None,
) -> dict[str, Any]:
    """Stage isolated ``status='wiki_candidate'`` rows preserving all Schema v4 columns."""
    db.init_db(db_path)
    now = db.now_ts() if now_ts_val is None else db.parse_ts(now_ts_val, db.now_ts())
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
            "INSERT INTO wiki_versions(status, model, parent_version, validation_report_json, created_at, activated_at) "
            "VALUES ('candidate', ?, ?, '{}', ?, 0)",
            (str(model or "")[:120], parent_v, now),
        )
        ver = int(cur.lastrowid or 0)
        for item in candidate_items or []:
            if not isinstance(item, dict):
                continue
            mid = str(item.get("id") or "").strip() or db.new_memory_id()
            scope = str(item.get("scope") or "").strip()
            owner_uid = db.sanitize_uid(item.get("owner_uid"))
            group_id = db.sanitize_uid(item.get("group_id"))
            kind = str(item.get("kind") or "stable").strip() or "stable"
            category = str(item.get("category") or "其他").strip() or "其他"
            fact_key = str(item.get("fact_key") or "").strip()
            text = str(item.get("text") or "").strip()
            kws = item.get("keywords")
            kw_json = (
                db.json_dumps_compact(kws)
                if isinstance(kws, list)
                else str(item.get("keywords_json") or "[]")
            )
            importance = max(1, min(5, int(item.get("importance") or 3)))
            proof_count = max(1, int(item.get("proof_count") or 1))
            occurred_at = str(item.get("occurred_at") or "").strip()
            last_mentioned_ts = db.parse_ts(item.get("last_mentioned_ts"), now)
            src_evts = item.get("source_event_ids")
            src_json = (
                db.json_dumps_compact(src_evts)
                if isinstance(src_evts, list)
                else str(item.get("source_event_ids_json") or "[]")
            )
            prov = str(item.get("provenance") or "user_stated").strip()
            root_lin = str(item.get("root_lineage_id") or "").strip() or mid
            conf = float(item.get("confidence") if item.get("confidence") is not None else 0.8)
            conf = max(0.0, min(1.0, conf))
            conflict_gid = str(item.get("conflict_group_id") or "").strip()
            disc_policy = str(item.get("disclosure_policy") or "normal").strip().lower()
            if disc_policy not in ("normal", "implicit_only", "on_request_only"):
                disc_policy = "normal"
            ev_origin = str(item.get("evidence_origin") or "legacy_v3").strip().lower() or "legacy_v3"
            raw_ds = item.get("distinct_sessions")
            ds_json = (
                db.json_dumps_compact(raw_ds[:20])
                if isinstance(raw_ds, list)
                else str(item.get("distinct_sessions_json") or "[]")
            )
            conn.execute(
                "INSERT INTO memories("
                "id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "keywords_json, importance, proof_count, occurred_at, ended_at, "
                "last_mentioned_ts, last_recalled_ts, status, superseded_by, history_json, "
                "source_window_id, embedding, created_at, updated_at, "
                "source_event_ids_json, provenance, root_lineage_id, wiki_version, conflict_group_id, confidence, "
                "disclosure_policy, evidence_origin, distinct_sessions_json"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, 'wiki_candidate', '', '[]', ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    mid, scope, owner_uid, group_id, kind, category, fact_key, text,
                    kw_json, importance, proof_count, occurred_at, last_mentioned_ts,
                    str(item.get("source_window_id") or f"wiki_v{ver}"),
                    now, now, src_json, prov, root_lin, ver, conflict_gid, conf,
                    disc_policy, ev_origin, ds_json,
                ),
            )
            staged_ids.append(mid)
    return {"ok": True, "version": ver, "staged_count": len(staged_ids), "ids": staged_ids}


def validate_wiki_candidate(
    version: int,
    *,
    db_path: str | None = None,
    allow_empty: bool = False,
) -> dict[str, Any]:
    """Validate a staged ``wiki_candidate`` version before atomic promotion."""
    db.init_db(db_path)
    ver = int(version)
    errors: list[str] = []
    checked = 0
    with db.write_tx(db_path) as conn:
        vrow = conn.execute(
            "SELECT version, status FROM wiki_versions WHERE version = ?", (ver,)
        ).fetchone()
        if vrow is None:
            return {"ok": False, "version": ver, "checked": 0, "errors": ["version_not_found"]}
        rows = conn.execute(
            "SELECT id, scope, owner_uid, text, provenance FROM memories "
            "WHERE status = 'wiki_candidate' AND wiki_version = ?",
            (ver,),
        ).fetchall()
        checked = len(rows)
        if checked == 0 and not allow_empty:
            errors.append("empty_candidate_set")
        for r in rows:
            mid = str(r["id"] or "")
            sc = str(r["scope"] or "").strip()
            ouid = str(r["owner_uid"] or "").strip().lower()
            txt = str(r["text"] or "").strip()
            prov = str(r["provenance"] or "").strip()
            if not sc or not (
                sc == "user_public"
                or (sc.startswith("group:") and len(sc) > 6)
                or (sc.startswith("dm:") and len(sc) > 3)
            ):
                errors.append(f"invalid_scope:{mid}")
            if not txt:
                errors.append(f"empty_text:{mid}")
            elif quality_gate.is_sensitive(txt):
                errors.append(f"sensitive_content:{mid}")
            if ouid == "bot":
                errors.append(f"bot_owner:{mid}")
            if prov not in VALID_PROVENANCES:
                errors.append(f"invalid_provenance:{mid}")
        report = {"ok": len(errors) == 0, "checked": checked, "errors": errors[:20]}
        conn.execute(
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
    scope_filter: list[str] | tuple[str, ...] | None = None,
    allow_empty: bool = False,
    now_ts_val: int | None = None,
) -> dict[str, Any]:
    ver = int(version)
    scopes: list[str] | None = None
    if scope_filter is not None:
        scopes = [str(s).strip() for s in scope_filter if str(s).strip()]
        if not scopes:
            return {"ok": False, "version": ver, "errors": ["empty_scope_filter"], "activated": 0, "archived_old": 0}

    val_rep = validate_wiki_candidate(ver, db_path=db_path, allow_empty=allow_empty)
    now = db.now_ts() if now_ts_val is None else db.parse_ts(now_ts_val, db.now_ts())
    if not val_rep.get("ok"):
        with db.write_tx(db_path) as conn:
            conn.execute(
                "UPDATE wiki_versions SET status = 'rejected' WHERE version = ? AND status = 'candidate'",
                (ver,),
            )
        return {
            "ok": False, "version": ver,
            "errors": val_rep.get("errors") or ["validation_failed"],
            "activated": 0, "archived_old": 0,
        }

    with db.write_tx(db_path) as conn:
        vrow = conn.execute("SELECT status FROM wiki_versions WHERE version = ?", (ver,)).fetchone()
        if vrow is None or str(vrow["status"]) != "candidate":
            return {"ok": False, "version": ver, "errors": ["version_not_candidate"], "activated": 0, "archived_old": 0}
        if scopes is not None:
            ph = ",".join("?" for _ in scopes)
            if not allow_empty:
                cand_match = conn.execute(
                    f"SELECT COUNT(*) FROM memories WHERE status = 'wiki_candidate' AND wiki_version = ? AND scope IN ({ph})",
                    (ver, *scopes),
                ).fetchone()
                if not cand_match or int(cand_match[0] or 0) <= 0:
                    return {"ok": False, "version": ver, "errors": ["no_matching_candidates_for_scope_filter"], "activated": 0, "archived_old": 0}
            cur_arch = conn.execute(
                f"UPDATE memories SET status = 'wiki_archived', updated_at = ? WHERE status = 'active' AND scope IN ({ph})",
                (now, *scopes),
            )
            cur_act = conn.execute(
                f"UPDATE memories SET status = 'active', updated_at = ? WHERE status = 'wiki_candidate' AND wiki_version = ? AND scope IN ({ph})",
                (now, ver, *scopes),
            )
        else:
            cur_arch = conn.execute("UPDATE memories SET status = 'wiki_archived', updated_at = ? WHERE status = 'active'", (now,))
            cur_act = conn.execute("UPDATE memories SET status = 'active', updated_at = ? WHERE status = 'wiki_candidate' AND wiki_version = ?", (now, ver))
        archived_old = max(0, int(cur_arch.rowcount or 0))
        activated = max(0, int(cur_act.rowcount or 0))
        conn.execute("UPDATE wiki_versions SET status = 'archived' WHERE status = 'active' AND version != ?", (ver,))
        conn.execute("UPDATE wiki_versions SET status = 'active', activated_at = ? WHERE version = ?", (now, ver))
        fts_count = db.rebuild_fts_index(conn)
    return {"ok": True, "version": ver, "activated": activated, "archived_old": archived_old, "fts_rebuilt": fts_count}


def rollback_wiki_version(
    target_version: int | None = None,
    *,
    db_path: str | None = None,
    now_ts_val: int | None = None,
) -> dict[str, Any]:
    db.init_db(db_path)
    now = db.now_ts() if now_ts_val is None else db.parse_ts(now_ts_val, db.now_ts())
    with db.write_tx(db_path) as conn:
        if target_version is None:
            row = conn.execute("SELECT version FROM wiki_versions WHERE status = 'archived' ORDER BY version DESC LIMIT 1").fetchone()
            if row is None:
                return {"ok": False, "error": "no_archived_version", "restored_count": 0}
            tver = int(row["version"])
        else:
            tver = int(target_version)
            row = conn.execute("SELECT version, status FROM wiki_versions WHERE version = ?", (tver,)).fetchone()
            if row is None:
                return {"ok": False, "error": "target_version_not_found", "restored_count": 0}
        scope_rows = conn.execute(
            "SELECT DISTINCT scope FROM memories WHERE status = 'wiki_archived' AND wiki_version = ?", (tver,)
        ).fetchall()
        restored_scopes = [str(r[0]) for r in scope_rows if str(r[0] or "").strip()]
        if not restored_scopes:
            return {"ok": False, "error": "no_archived_rows_for_version", "restored_count": 0}
        ph = ",".join("?" for _ in restored_scopes)
        conn.execute(
            f"UPDATE memories SET status = 'wiki_archived', updated_at = ? WHERE status = 'active' AND scope IN ({ph})",
            (now, *restored_scopes),
        )
        cur_res = conn.execute(
            "UPDATE memories SET status = 'active', updated_at = ? WHERE status = 'wiki_archived' AND wiki_version = ?",
            (now, tver),
        )
        restored = max(0, int(cur_res.rowcount or 0))
        conn.execute("UPDATE wiki_versions SET status = 'archived' WHERE status = 'active' AND version != ?", (tver,))
        conn.execute("UPDATE wiki_versions SET status = 'active', activated_at = ? WHERE version = ?", (now, tver))
        fts_count = db.rebuild_fts_index(conn)
    return {"ok": True, "restored_version": tver, "restored_count": restored, "fts_rebuilt": fts_count}
