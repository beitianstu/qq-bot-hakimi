#!/usr/bin/env python3
"""Read-only Markdown Wiki exporter with per-file atomic writes and dirty-file protection.

Exports active `memories` from `memory.db` into human-browsable Markdown files (Obsidian
compatible) under a target directory WITHOUT ever allowing Markdown to overwrite L1 truth:
  - Writes each file to `<path>.tmp` then atomically swaps via `os.replace()` (safe on
    Windows and while Obsidian holds directory handles).
  - Embeds `generated_sha256` in YAML frontmatter. If a human edited a generated file
    directly on disk, the exporter skips overwriting it and reports it in `skipped_dirty`.
  - Uses stable `ledger://evt_<event_uid>` anchors when available.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections import defaultdict
from typing import Any

from . import db

_SAFE_FILENAME_RE = re.compile(r"[^0-9A-Za-z_\-\u4e00-\u9fff]+")
_FRONTMATTER_SHA_RE = re.compile(r"^generated_sha256:\s*([0-9a-f]{64})\s*$", re.MULTILINE)


def _safe_slug(name: str, fallback: str = "misc") -> str:
    cleaned = _SAFE_FILENAME_RE.sub("_", str(name or "").strip()).strip("_")
    return cleaned[:48] or fallback


def _body_sha256(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _split_frontmatter_and_body(content: str) -> tuple[str, str]:
    if not content.startswith("---\n"):
        return "", content
    end = content.find("\n---\n", 4)
    if end == -1:
        return "", content
    return content[4:end], content[end + 5 :]


def _is_existing_file_dirty(path: str) -> bool:
    if not os.path.isfile(path):
        return False
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = fh.read()
    except OSError:
        return True
    fm, body = _split_frontmatter_and_body(raw)
    m = _FRONTMATTER_SHA_RE.search(fm)
    if not m:
        return True
    return m.group(1).lower() != _body_sha256(body)


def _atomic_write_text(path: str, content: str) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{path}.{os.getpid()}.tmp"
    try:
        with open(tmp_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def export_readonly_wiki(
    output_dir: str,
    db_path: str | None = None,
    *,
    scopes: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Export active memories grouped by scope/entity into read-only Markdown pages."""
    out_root = os.path.abspath(output_dir)
    os.makedirs(out_root, exist_ok=True)
    scope_filter = [str(s).strip() for s in (scopes or ()) if str(s).strip()]

    with db.read_conn(db_path) as conn:
        if scope_filter:
            ph = ",".join("?" for _ in scope_filter)
            rows = conn.execute(
                "SELECT id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "importance, proof_count, occurred_at, confidence, polarity, disclosure_policy, "
                "evidence_origin, source_event_ids_json, updated_at "
                f"FROM memories WHERE status = 'active' AND scope IN ({ph}) "
                "ORDER BY scope, owner_uid, category, importance DESC, updated_at DESC",
                tuple(scope_filter),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, scope, owner_uid, group_id, kind, category, fact_key, text, "
                "importance, proof_count, occurred_at, confidence, polarity, disclosure_policy, "
                "evidence_origin, source_event_ids_json, updated_at "
                "FROM memories WHERE status = 'active' "
                "ORDER BY scope, owner_uid, category, importance DESC, updated_at DESC"
            ).fetchall()

        nick_rows = conn.execute(
            "SELECT entity_id, nicknames_json FROM profiles WHERE nicknames_json != '[]'"
        ).fetchall()
        nicks: dict[str, str] = {}
        for nr in nick_rows:
            eid = str(nr["entity_id"] or "")
            arr = db.json_loads_safe(nr["nicknames_json"], [])
            if eid and isinstance(arr, list) and arr:
                nicks[eid] = str(arr[-1] or "").strip()

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        grouped[(str(r["scope"] or ""), str(r["owner_uid"] or ""))].append(dict(r))

    written: list[str] = []
    skipped_dirty: list[str] = []
    unchanged: list[str] = []

    for (scope, owner_uid), items in sorted(grouped.items()):
        sub_dir = "groups" if scope.startswith("group:") else ("dm" if scope.startswith("dm:") else "users")
        label = nicks.get(owner_uid) or owner_uid or scope
        fname = f"{_safe_slug(scope)}_{_safe_slug(owner_uid or 'shared')}.md"
        fpath = os.path.join(out_root, sub_dir, fname)

        lines = [f"# {label} ({scope})", "", "> 本文件由 memory_engine 自动导出（只读视图）。请勿直接手改，纠错请通过 WebUI 或 `/mem` 操作。", ""]
        by_cat: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for it in items:
            by_cat[str(it.get("category") or "其他")].append(it)
        for cat, cat_items in sorted(by_cat.items()):
            lines.append(f"## {cat}")
            for it in cat_items:
                evts = db.json_loads_safe(it.get("source_event_ids_json"), [])
                anchor = f" [ledger://{evts[0]}]" if (isinstance(evts, list) and evts) else ""
                pol = str(it.get("polarity") or "affirmative")
                pol_tag = f"[{pol}] " if pol != "affirmative" else ""
                disc = str(it.get("disclosure_policy") or "normal")
                disc_tag = f" ({disc})" if disc != "normal" else ""
                date_str = str(it.get("occurred_at") or "")
                date_tag = f"[{date_str}] " if date_str else ""
                conf = float(it.get("confidence") if it.get("confidence") is not None else 0.8)
                lines.append(
                    f"- {date_tag}{pol_tag}{it['text']}{disc_tag} "
                    f"(conf={conf:.2f}, proof={int(it.get('proof_count') or 1)}){anchor}"
                )
            lines.append("")

        body = "\n".join(lines).rstrip() + "\n"
        body_hash = _body_sha256(body)
        full_doc = (
            "---\n"
            f"scope: {scope}\n"
            f"owner_uid: {owner_uid}\n"
            "readonly: true\n"
            f"generated_sha256: {body_hash}\n"
            "---\n"
            + body
        )

        if os.path.isfile(fpath):
            if _is_existing_file_dirty(fpath):
                skipped_dirty.append(fpath)
                continue
            try:
                with open(fpath, "r", encoding="utf-8") as fh:
                    if fh.read() == full_doc:
                        unchanged.append(fpath)
                        continue
            except OSError:
                pass

        _atomic_write_text(fpath, full_doc)
        written.append(fpath)

    return {
        "ok": True,
        "output_dir": out_root,
        "written": written,
        "unchanged": unchanged,
        "skipped_dirty": skipped_dirty,
    }


__all__ = ["export_readonly_wiki"]
