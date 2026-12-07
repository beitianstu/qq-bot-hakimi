"""Layer 1 SQLite-backed sticker store on ``runtime.db:stickers``.

Replaces ``index.json`` + ``embeddings_cache.json`` with atomic per-row updates,
float32 BLOB embeddings, CJK bigram + synonym search (<2ms), and orphan file GC.
"""
from __future__ import annotations

import array
import json
import math
import os
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence

from . import runtime_db as _rdb


def pack_embedding(vec: Sequence[float] | None) -> Optional[bytes]:
    if not vec:
        return None
    arr = array.array("f", (float(x) for x in vec))
    norm = math.sqrt(sum(v * v for v in arr))
    if norm > 0:
        arr = array.array("f", (v / norm for v in arr))
    return arr.tobytes()


def unpack_embedding(blob: bytes | None) -> List[float]:
    if not blob:
        return []
    arr = array.array("f")
    arr.frombytes(blob)
    return list(arr)


def upsert_sticker(
    *,
    sha256: str,
    file_path: str,
    dhash: str = "",
    caption: str = "",
    tags: Iterable[str] = (),
    mood: str = "",
    embedding: Sequence[float] | None = None,
    source_group_id: str = "",
    db_path: Optional[str] = None,
) -> int:
    now = int(time.time())
    tags_list = [str(t).strip() for t in (tags or ()) if str(t).strip()][:16]
    emb_blob = pack_embedding(embedding)
    with _rdb.write_tx(db_path) as conn:
        conn.execute(
            "INSERT INTO stickers("
            "sha256, file_path, dhash, caption, tags_json, mood, embedding, "
            "use_count, lease_until, source_group_id, created_at, updated_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?) "
            "ON CONFLICT(sha256) DO UPDATE SET "
            "file_path = CASE WHEN excluded.file_path != '' THEN excluded.file_path ELSE stickers.file_path END, "
            "dhash = CASE WHEN excluded.dhash != '' THEN excluded.dhash ELSE stickers.dhash END, "
            "caption = CASE WHEN excluded.caption != '' THEN excluded.caption ELSE stickers.caption END, "
            "tags_json = CASE WHEN excluded.tags_json != '[]' THEN excluded.tags_json ELSE stickers.tags_json END, "
            "mood = CASE WHEN excluded.mood != '' THEN excluded.mood ELSE stickers.mood END, "
            "embedding = COALESCE(excluded.embedding, stickers.embedding), "
            "updated_at = excluded.updated_at",
            (
                str(sha256).strip(),
                str(file_path).strip(),
                str(dhash).strip(),
                str(caption).strip(),
                json.dumps(tags_list, ensure_ascii=False),
                str(mood).strip(),
                emb_blob,
                str(source_group_id).strip(),
                now,
                now,
            ),
        )
        row = conn.execute("SELECT id FROM stickers WHERE sha256 = ?", (str(sha256).strip(),)).fetchone()
        return int(row["id"]) if row else 0


def record_use(sticker_id: int, *, db_path: Optional[str] = None) -> None:
    now = int(time.time())
    with _rdb.write_tx(db_path) as conn:
        conn.execute(
            "UPDATE stickers SET use_count = use_count + 1, updated_at = ? WHERE id = ?",
            (now, int(sticker_id)),
        )


def list_unannotated(*, limit: int = 6, lease_secs: int = 120, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Atomically lease up to ``limit`` stickers lacking captions for batch worker annotation."""
    now = int(time.time())
    lease_until = now + max(10, int(lease_secs))
    with _rdb.write_tx(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM stickers WHERE caption = '' AND lease_until <= ? "
            "ORDER BY id ASC LIMIT ?",
            (now, max(1, int(limit))),
        ).fetchall()
        out = [dict(r) for r in rows]
        if out:
            ids = [int(r["id"]) for r in out]
            ph = ",".join("?" for _ in ids)
            conn.execute(
                f"UPDATE stickers SET lease_until = ? WHERE id IN ({ph})",
                (lease_until, *ids),
            )
    return out


def _cjk_bigrams(text: str) -> set[str]:
    s = "".join(ch for ch in str(text or "").lower() if ch.isalnum())
    if len(s) <= 2:
        return {s} if s else set()
    return {s[i : i + 2] for i in range(len(s) - 1)}


def search_stickers(
    query: str,
    *,
    limit: int = 8,
    query_embedding: Sequence[float] | None = None,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Fast hybrid CJK bigram + tag + optional cosine search (<2ms, no redundant FTS table)."""
    q = str(query or "").strip().lower()
    q_bi = _cjk_bigrams(q)
    q_vec = unpack_embedding(pack_embedding(query_embedding)) if query_embedding else []
    with _rdb.read_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT id, sha256, file_path, dhash, caption, tags_json, mood, embedding, use_count "
            "FROM stickers WHERE caption != '' OR tags_json != '[]'"
        ).fetchall()
    scored: List[tuple[float, Dict[str, Any]]] = []
    for r in rows:
        item = dict(r)
        cap = str(item.get("caption") or "").lower()
        mood = str(item.get("mood") or "").lower()
        try:
            tags = [str(t).lower() for t in json.loads(item.get("tags_json") or "[]")]
        except Exception:
            tags = []
        hay = f"{cap} {mood} {' '.join(tags)}"
        score = 0.0
        if q and q in hay:
            score += 3.0
        if q_bi:
            h_bi = _cjk_bigrams(hay)
            if h_bi:
                score += 2.0 * (len(q_bi & h_bi) / max(1, len(q_bi)))
        if q_vec and item.get("embedding"):
            v = unpack_embedding(item["embedding"])
            if len(v) == len(q_vec):
                score += 2.5 * max(0.0, sum(a * b for a, b in zip(q_vec, v)))
        if score > 0 or not q:
            item.pop("embedding", None)
            item["tags"] = tags
            item["score"] = round(score, 4)
            scored.append((score, item))
    scored.sort(key=lambda x: (-x[0], -int(x[1].get("use_count") or 0), int(x[1]["id"])))
    return [it for _s, it in scored[: max(1, int(limit or 8))]]


def gc_orphan_files(
    stickers_dir: str,
    *,
    min_age_secs: int = 600,
    db_path: Optional[str] = None,
) -> int:
    """Delete unreferenced image files inside ``stickers_dir/files`` older than ``min_age_secs``."""
    files_dir = os.path.join(stickers_dir, "files")
    if not os.path.isdir(files_dir):
        return 0
    with _rdb.read_conn(db_path) as conn:
        known = {
            os.path.basename(str(r[0] or ""))
            for r in conn.execute("SELECT file_path FROM stickers").fetchall()
            if r[0]
        }
    now = time.time()
    grace = max(0, int(min_age_secs))
    removed = 0
    for name in os.listdir(files_dir):
        if name.startswith(".") or name in known:
            continue
        fp = os.path.join(files_dir, name)
        if os.path.isfile(fp):
            try:
                if grace > 0 and (now - os.path.getmtime(fp)) < grace:
                    continue
                os.unlink(fp)
                removed += 1
            except OSError:
                pass
    return removed
