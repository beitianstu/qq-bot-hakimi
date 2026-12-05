"""Layer 1 persistent background job queue on ``runtime.db:worker_jobs``.

Designed specifically for singleton ``hakimi-worker`` + ``PRAGMA secure_delete=ON``:
- Atomic deduplicated enqueue via partial unique index ``idx_wj_active_dedup``
- Atomic claim with heartbeat lease + dead-PID reclamation
- In-place ``status='done'`` on hot paths (zero hot-path deletes)
- Chunked ``<=200`` row purge of old completed jobs
- Native ``reschedule(run_after, increment_attempts=False)`` so ``memory_consolidate``
  preserves ``consolidate.py``'s dedicated DLQ/backoff state machine with zero double-counting.
"""
from __future__ import annotations

import json
import sqlite3
import time
from typing import Any, Dict, Iterable, List, Optional

from hakimi.infra import locks as _locks
from . import runtime_db as _rdb

VALID_STATUSES = frozenset({"pending", "running", "done", "failed"})


def _row_to_job(row: Any) -> Dict[str, Any]:
    d = dict(row)
    try:
        d["payload"] = json.loads(d.get("payload_json") or "{}")
    except Exception:
        d["payload"] = {}
    try:
        d["result"] = json.loads(d.get("result_json") or "{}")
    except Exception:
        d["result"] = {}
    return d


def enqueue(
    job_type: str,
    payload: Optional[Dict[str, Any]] = None,
    *,
    dedup_key: str = "",
    run_after: int = 0,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Enqueue a background job; deduplicates active (pending/running) ``dedup_key``."""
    jtype = str(job_type or "").strip()
    if not jtype:
        raise ValueError("job_type required")
    dkey = str(dedup_key or "").strip()
    now = int(time.time())
    eff_run = max(0, int(run_after or 0))
    p_json = json.dumps(payload or {}, ensure_ascii=False, separators=(",", ":"))

    with _rdb.write_tx(db_path) as conn:
        if dkey:
            existing = conn.execute(
                "SELECT id, status, run_after FROM worker_jobs "
                "WHERE dedup_key = ? AND status IN ('pending', 'running') LIMIT 1",
                (dkey,),
            ).fetchone()
            if existing is not None:
                # If an earlier pending job was delayed further out and caller wants sooner, pull it forward
                if existing["status"] == "pending" and eff_run < int(existing["run_after"] or 0):
                    conn.execute(
                        "UPDATE worker_jobs SET run_after = ?, payload_json = ? WHERE id = ?",
                        (eff_run, p_json, int(existing["id"])),
                    )
                return {"id": int(existing["id"]), "deduplicated": True, "status": str(existing["status"])}
        try:
            cur = conn.execute(
                "INSERT INTO worker_jobs("
                "job_type, dedup_key, payload_json, status, worker_pid, lease_until, "
                "run_after, attempts, created_at, started_at, finished_at, result_json"
                ") VALUES (?, ?, ?, 'pending', 0, 0, ?, 0, ?, 0, 0, '{}')",
                (jtype, dkey, p_json, eff_run, now),
            )
            return {"id": int(cur.lastrowid or 0), "deduplicated": False, "status": "pending"}
        except sqlite3.IntegrityError:
            row = conn.execute(
                "SELECT id, status FROM worker_jobs WHERE dedup_key = ? AND status IN ('pending', 'running') LIMIT 1",
                (dkey,),
            ).fetchone()
            return {
                "id": int(row["id"]) if row else 0,
                "deduplicated": True,
                "status": str(row["status"]) if row else "pending",
            }


def reclaim_stale_running(
    *,
    now_ts: Optional[int] = None,
    db_path: Optional[str] = None,
) -> int:
    """Return expired or dead-PID ``running`` jobs back to ``pending``."""
    now = int(time.time() if now_ts is None else now_ts)
    reclaimed = 0
    with _rdb.read_conn(db_path) as rconn:
        running = rconn.execute(
            "SELECT id, worker_pid, lease_until FROM worker_jobs WHERE status = 'running'"
        ).fetchall()
    stale_ids: List[int] = []
    for r in running:
        jid = int(r["id"])
        wpid = int(r["worker_pid"] or 0)
        lease_u = int(r["lease_until"] or 0)
        if lease_u <= now or (wpid > 0 and not _locks.is_pid_alive(wpid)):
            stale_ids.append(jid)
    if stale_ids:
        with _rdb.write_tx(db_path) as conn:
            ph = ",".join("?" for _ in stale_ids)
            cur = conn.execute(
                f"UPDATE worker_jobs SET status = 'pending', worker_pid = 0, lease_until = 0 "
                f"WHERE id IN ({ph}) AND status = 'running'",
                stale_ids,
            )
            reclaimed = max(0, int(cur.rowcount or 0))
    return reclaimed


def claim_next(
    worker_pid: int,
    *,
    lease_secs: int = 120,
    job_types: Optional[Iterable[str]] = None,
    now_ts: Optional[int] = None,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Atomically claim the next ready ``pending`` job."""
    now = int(time.time() if now_ts is None else now_ts)
    lease_until = now + max(15, int(lease_secs))
    types_list = [str(t).strip() for t in (job_types or ()) if str(t).strip()]
    with _rdb.write_tx(db_path) as conn:
        if types_list:
            ph = ",".join("?" for _ in types_list)
            row = conn.execute(
                f"SELECT * FROM worker_jobs WHERE status = 'pending' AND run_after <= ? "
                f"AND job_type IN ({ph}) ORDER BY run_after ASC, id ASC LIMIT 1",
                (now, *types_list),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM worker_jobs WHERE status = 'pending' AND run_after <= ? "
                "ORDER BY run_after ASC, id ASC LIMIT 1",
                (now,),
            ).fetchone()
        if row is None:
            return None
        jid = int(row["id"])
        cur = conn.execute(
            "UPDATE worker_jobs SET status = 'running', worker_pid = ?, lease_until = ?, started_at = ? "
            "WHERE id = ? AND status = 'pending'",
            (int(worker_pid), lease_until, now, jid),
        )
        if cur.rowcount != 1:
            return None
        claimed = conn.execute("SELECT * FROM worker_jobs WHERE id = ?", (jid,)).fetchone()
        return _row_to_job(claimed) if claimed is not None else None


def renew_lease(
    job_id: int,
    worker_pid: int,
    *,
    lease_secs: int = 120,
    db_path: Optional[str] = None,
) -> bool:
    now = int(time.time())
    with _rdb.write_tx(db_path) as conn:
        cur = conn.execute(
            "UPDATE worker_jobs SET lease_until = ? WHERE id = ? AND status = 'running' AND worker_pid = ?",
            (now + max(15, int(lease_secs)), int(job_id), int(worker_pid)),
        )
        return cur.rowcount == 1


def mark_done(
    job_id: int,
    result: Optional[Dict[str, Any]] = None,
    *,
    db_path: Optional[str] = None,
) -> bool:
    """In-place completion update (avoids DELETE write amplification under secure_delete=ON)."""
    now = int(time.time())
    r_json = json.dumps(result or {}, ensure_ascii=False, separators=(",", ":"))
    with _rdb.write_tx(db_path) as conn:
        cur = conn.execute(
            "UPDATE worker_jobs SET status = 'done', lease_until = 0, finished_at = ?, result_json = ? "
            "WHERE id = ?",
            (now, r_json, int(job_id)),
        )
        return cur.rowcount == 1


def reschedule(
    job_id: int,
    run_after: int,
    *,
    increment_attempts: bool = False,
    result: Optional[Dict[str, Any]] = None,
    db_path: Optional[str] = None,
) -> bool:
    """Return a running job to ``pending`` at ``run_after`` (optionally without counting failure)."""
    r_json = json.dumps(result or {}, ensure_ascii=False, separators=(",", ":"))
    inc = 1 if increment_attempts else 0
    with _rdb.write_tx(db_path) as conn:
        cur = conn.execute(
            "UPDATE worker_jobs SET status = 'pending', worker_pid = 0, lease_until = 0, "
            "run_after = ?, attempts = attempts + ?, result_json = ? WHERE id = ?",
            (int(run_after), inc, r_json, int(job_id)),
        )
        return cur.rowcount == 1


def mark_failed(
    job_id: int,
    error: str,
    *,
    max_attempts: int = 3,
    retry_delay_secs: int = 30,
    db_path: Optional[str] = None,
) -> str:
    """Increment attempts; reschedule if under ``max_attempts``, else mark ``failed``."""
    now = int(time.time())
    r_json = json.dumps({"error": str(error or "unknown")[:300]}, ensure_ascii=False)
    with _rdb.write_tx(db_path) as conn:
        row = conn.execute("SELECT attempts FROM worker_jobs WHERE id = ?", (int(job_id),)).fetchone()
        if row is None:
            return "missing"
        next_attempts = int(row["attempts"] or 0) + 1
        if next_attempts < max(1, int(max_attempts)):
            delay = int(retry_delay_secs) * (2 ** (next_attempts - 1))
            conn.execute(
                "UPDATE worker_jobs SET status = 'pending', worker_pid = 0, lease_until = 0, "
                "attempts = ?, run_after = ?, result_json = ? WHERE id = ?",
                (next_attempts, now + delay, r_json, int(job_id)),
            )
            return "pending"
        conn.execute(
            "UPDATE worker_jobs SET status = 'failed', worker_pid = 0, lease_until = 0, "
            "attempts = ?, finished_at = ?, result_json = ? WHERE id = ?",
            (next_attempts, now, r_json, int(job_id)),
        )
        return "failed"


def purge_old_done(
    *,
    older_than_secs: int = 86400,
    chunk_size: int = 200,
    db_path: Optional[str] = None,
) -> int:
    """Purge finished ``done`` / ``failed`` jobs in ``<=200``-row chunks (secure_delete-friendly)."""
    cutoff = int(time.time()) - max(60, int(older_than_secs))
    step = max(1, min(200, int(chunk_size)))
    total = 0
    while True:
        with _rdb.write_tx(db_path) as conn:
            cur = conn.execute(
                "DELETE FROM worker_jobs WHERE id IN ("
                "SELECT id FROM worker_jobs WHERE status IN ('done', 'failed') "
                "AND finished_at > 0 AND finished_at < ? LIMIT ?)",
                (cutoff, step),
            )
            n = max(0, int(cur.rowcount or 0))
            total += n
            if n < step:
                break
    return total


def list_jobs(
    *,
    status: str = "",
    job_type: str = "",
    limit: int = 100,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    clauses: List[str] = []
    params: List[Any] = []
    if status and status in VALID_STATUSES:
        clauses.append("status = ?")
        params.append(status)
    if job_type:
        clauses.append("job_type = ?")
        params.append(str(job_type).strip())
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(max(1, min(500, int(limit or 100))))
    with _rdb.read_conn(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM worker_jobs {where} ORDER BY id DESC LIMIT ?",
            params,
        ).fetchall()
        return [_row_to_job(r) for r in rows]


def queue_stats(*, db_path: Optional[str] = None) -> Dict[str, int]:
    out = {"pending": 0, "running": 0, "done": 0, "failed": 0}
    with _rdb.read_conn(db_path) as conn:
        for r in conn.execute("SELECT status, COUNT(*) FROM worker_jobs GROUP BY status").fetchall():
            st = str(r[0] or "")
            if st in out:
                out[st] = int(r[1] or 0)
    return out
