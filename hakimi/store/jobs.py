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
from typing import Any, Dict, Iterable, List, Optional, Sequence

from hakimi.infra import locks as _locks
from . import runtime_db as _rdb

VALID_STATUSES = frozenset({"pending", "running", "done", "failed"})
DEFAULT_PRIORITY = 5
DEFAULT_MAX_ATTEMPTS = 3
SLEEP_DEDUP_KEY = "memory_sleep:singleton"
JOB_PRIORITIES: Dict[str, int] = {
    "rollover_summary": 1,
    "memory_consolidate": 3,
    "sticker_annotate": 5,
    "memory_sleep": 9,
}
FAST_LANE_JOB_TYPES = ("rollover_summary", "memory_consolidate")


def resolve_priority(job_type: str, priority: Optional[int] = None) -> int:
    """Resolve effective job priority (lower runs first; default 5)."""
    if priority is not None:
        try:
            return max(0, min(100, int(priority)))
        except (TypeError, ValueError):
            pass
    return int(JOB_PRIORITIES.get(str(job_type or "").strip(), DEFAULT_PRIORITY))


def resolve_max_attempts(
    job: Optional[Dict[str, Any]] = None,
    *,
    fallback: int = DEFAULT_MAX_ATTEMPTS,
) -> int:
    """Resolve unified max_attempts for a job (default ``DEFAULT_MAX_ATTEMPTS = 3``)."""
    if isinstance(job, dict):
        raw = job.get("max_attempts")
        if raw is None and isinstance(job.get("payload"), dict):
            raw = job["payload"].get("max_attempts")
        if raw is not None:
            try:
                val = int(raw)
                if val >= 1:
                    return val
            except (TypeError, ValueError):
                pass
    return max(1, int(fallback or DEFAULT_MAX_ATTEMPTS))


def _parse_worker_pid(worker_pid: Any) -> int:
    """Extract numeric OS PID from an int PID or lane-suffixed worker_id (e.g. ``'1234:fast'``)."""
    if isinstance(worker_pid, bool):
        return 0
    if isinstance(worker_pid, int):
        return worker_pid
    s = str(worker_pid or "").strip()
    if not s:
        return 0
    head = s.split(":", 1)[0].strip()
    return int(head)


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
    if "priority" not in d or d["priority"] is None:
        d["priority"] = resolve_priority(str(d.get("job_type") or ""))
    else:
        d["priority"] = int(d["priority"])
    d["max_attempts"] = resolve_max_attempts(d)
    return d


def enqueue(
    job_type: str,
    payload: Optional[Dict[str, Any]] = None,
    *,
    dedup_key: str = "",
    run_after: int = 0,
    pull_forward: bool = False,
    priority: Optional[int] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Enqueue a background job; deduplicates active (pending/running) ``dedup_key``.

    On pending dedup conflict:
    - ``run_after`` is pulled earlier ONLY when ``pull_forward=True`` (prevents routine scans
      from clobbering backoff timers).
    - Sticky ``force=True`` in existing ``payload_json`` is preserved even if caller passes ``force=False``.
    - Higher priority (lower integer) upgrades the pending job's priority.
    """
    jtype = str(job_type or "").strip()
    if not jtype:
        raise ValueError("job_type required")
    dkey = str(dedup_key or "").strip()
    now = int(time.time())
    eff_run = max(0, int(run_after or 0))
    eff_prio = resolve_priority(jtype, priority)
    new_payload = dict(payload or {})
    p_json = json.dumps(new_payload, ensure_ascii=False, separators=(",", ":"))

    with _rdb.write_tx(db_path) as conn:
        if dkey:
            existing = conn.execute(
                "SELECT id, status, priority, run_after, payload_json FROM worker_jobs "
                "WHERE dedup_key = ? AND status IN ('pending', 'running') LIMIT 1",
                (dkey,),
            ).fetchone()
            if existing is not None:
                ex_prio = int(existing["priority"] if existing["priority"] is not None else eff_prio)
                if existing["status"] == "pending":
                    try:
                        ex_payload = json.loads(existing["payload_json"] or "{}")
                        if not isinstance(ex_payload, dict):
                            ex_payload = {}
                    except Exception:
                        ex_payload = {}
                    ex_force = bool(ex_payload.get("force", False))
                    new_force = bool(new_payload.get("force", False))
                    merged_payload = dict(ex_payload)
                    merged_payload.update(new_payload)
                    if ex_force or new_force:
                        merged_payload["force"] = True
                    merged_json = json.dumps(merged_payload, ensure_ascii=False, separators=(",", ":"))
                    should_pull = bool(pull_forward) and eff_run < int(existing["run_after"] or 0)
                    should_upgrade_force = new_force and not ex_force
                    should_upgrade_prio = eff_prio < ex_prio
                    if should_pull or should_upgrade_force or should_upgrade_prio:
                        new_run = eff_run if should_pull else int(existing["run_after"] or 0)
                        new_prio = min(ex_prio, eff_prio)
                        conn.execute(
                            "UPDATE worker_jobs SET priority = ?, run_after = ?, payload_json = ? WHERE id = ?",
                            (new_prio, new_run, merged_json, int(existing["id"])),
                        )
                        ex_prio = new_prio
                return {
                    "id": int(existing["id"]),
                    "deduplicated": True,
                    "status": str(existing["status"]),
                    "priority": ex_prio,
                }
        try:
            cur = conn.execute(
                "INSERT INTO worker_jobs("
                "job_type, priority, dedup_key, payload_json, status, worker_pid, lease_until, "
                "run_after, attempts, created_at, started_at, finished_at, result_json"
                ") VALUES (?, ?, ?, ?, 'pending', 0, 0, ?, 0, ?, 0, 0, '{}')",
                (jtype, eff_prio, dkey, p_json, eff_run, now),
            )
            return {
                "id": int(cur.lastrowid or 0),
                "deduplicated": False,
                "status": "pending",
                "priority": eff_prio,
            }
        except sqlite3.IntegrityError:
            row = conn.execute(
                "SELECT id, status, priority FROM worker_jobs WHERE dedup_key = ? AND status IN ('pending', 'running') LIMIT 1",
                (dkey,),
            ).fetchone()
            return {
                "id": int(row["id"]) if row else 0,
                "deduplicated": True,
                "status": str(row["status"]) if row else "pending",
                "priority": int(row["priority"]) if (row and row["priority"] is not None) else eff_prio,
            }


def reclaim_stale_running(
    now_ts: Optional[int] = None,
    max_attempts: Optional[int] = None,
    db_path: Optional[str] = None,
    failed_jobs_out: Optional[List[Dict[str, Any]]] = None,
) -> int:
    """Read-Probe-CAS reclamation of expired or dead-PID ``running`` jobs.

    Strictly probes ``locks.is_pid_alive()`` OUTSIDE any write transaction so WAL write
    locks stay <0.3ms, then applies per-row CAS against ``(id, status, worker_pid, lease_until)``.
    Jobs reaching ``attempts + 1 >= max_attempts`` transition to ``failed`` (and are appended to
    ``failed_jobs_out`` when provided); otherwise they return to ``pending`` with
    ``run_after = now + 15``.
    """
    now = int(time.time() if now_ts is None else now_ts)
    explicit_cap = max(1, int(max_attempts)) if max_attempts is not None else None

    # Step 1 (Read + Probe OUTSIDE write_tx)
    with _rdb.read_conn(db_path) as rconn:
        running = rconn.execute(
            "SELECT id, job_type, dedup_key, payload_json, worker_pid, lease_until, attempts "
            "FROM worker_jobs WHERE status = 'running'"
        ).fetchall()

    stale_rows: List[tuple[int, str, str, str, int, int, int]] = []
    for r in running:
        jid = int(r["id"])
        jtype = str(r["job_type"] or "")
        dkey = str(r["dedup_key"] or "")
        p_json = str(r["payload_json"] or "{}")
        wpid = _parse_worker_pid(r["worker_pid"])
        lease_u = int(r["lease_until"] or 0)
        attempts = int(r["attempts"] or 0)
        if lease_u <= now or (wpid > 0 and not _locks.is_pid_alive(wpid)):
            stale_rows.append((jid, jtype, dkey, p_json, wpid, lease_u, attempts))

    # Step 2 (CAS inside short write_tx, zero subprocess/PID probing)
    reclaimed = 0
    if stale_rows:
        with _rdb.write_tx(db_path) as conn:
            for jid, jtype, dkey, p_json, wpid, lease_u, attempts in stale_rows:
                try:
                    payload_obj = json.loads(p_json)
                    if not isinstance(payload_obj, dict):
                        payload_obj = {}
                except Exception:
                    payload_obj = {}
                cap = (
                    explicit_cap
                    if explicit_cap is not None
                    else resolve_max_attempts({"payload": payload_obj}, fallback=DEFAULT_MAX_ATTEMPTS)
                )
                is_terminal = (attempts + 1) >= cap
                if is_terminal:
                    cur = conn.execute(
                        "UPDATE worker_jobs "
                        "SET status = 'failed', finished_at = ?, attempts = attempts + 1, "
                        "worker_pid = 0, lease_until = 0, result_json = ? "
                        "WHERE id = ? AND status = 'running' AND worker_pid = ? AND lease_until = ?",
                        (now, '{"error":"reclaimed_max_attempts"}', jid, wpid, lease_u),
                    )
                else:
                    cur = conn.execute(
                        "UPDATE worker_jobs "
                        "SET status = 'pending', attempts = attempts + 1, "
                        "worker_pid = 0, lease_until = 0, run_after = ? "
                        "WHERE id = ? AND status = 'running' AND worker_pid = ? AND lease_until = ?",
                        (now + 15, jid, wpid, lease_u),
                    )
                if cur.rowcount == 1:
                    reclaimed += 1
                    if is_terminal and failed_jobs_out is not None:
                        failed_jobs_out.append(
                            {
                                "id": jid,
                                "job_type": jtype,
                                "dedup_key": dkey,
                                "payload": payload_obj,
                                "attempts": attempts + 1,
                                "max_attempts": cap,
                                "error": "reclaimed_max_attempts",
                            }
                        )
    return reclaimed


def claim_next(
    worker_pid: Any,
    *,
    lease_secs: int = 120,
    job_types: Optional[Sequence[str]] = None,
    exclude_job_types: Optional[Iterable[str]] = None,
    now_ts: Optional[int] = None,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Atomically claim the next ready ``pending`` job ordered by ``priority ASC, run_after ASC, id ASC``."""
    now = int(time.time() if now_ts is None else now_ts)
    lease_until = now + max(15, int(lease_secs))
    os_pid = _parse_worker_pid(worker_pid)
    types_list = [str(t).strip() for t in (job_types or ()) if str(t).strip()]
    excl_list = [str(t).strip() for t in (exclude_job_types or ()) if str(t).strip()]

    clauses = ["status = 'pending'", "run_after <= ?"]
    params: List[Any] = [now]
    if types_list:
        ph = ",".join("?" for _ in types_list)
        clauses.append(f"job_type IN ({ph})")
        params.extend(types_list)
    if excl_list:
        eph = ",".join("?" for _ in excl_list)
        clauses.append(f"job_type NOT IN ({eph})")
        params.extend(excl_list)

    where_sql = " AND ".join(clauses)
    with _rdb.write_tx(db_path) as conn:
        row = conn.execute(
            f"SELECT * FROM worker_jobs WHERE {where_sql} "
            "ORDER BY priority ASC, run_after ASC, id ASC LIMIT 1",
            tuple(params),
        ).fetchone()
        if row is None:
            return None
        jid = int(row["id"])
        cur = conn.execute(
            "UPDATE worker_jobs SET status = 'running', worker_pid = ?, lease_until = ?, started_at = ? "
            "WHERE id = ? AND status = 'pending'",
            (os_pid, lease_until, now, jid),
        )
        if cur.rowcount != 1:
            return None
        claimed = conn.execute("SELECT * FROM worker_jobs WHERE id = ?", (jid,)).fetchone()
        return _row_to_job(claimed) if claimed is not None else None


def renew_lease(
    job_id: int,
    worker_pid: Any,
    *,
    lease_secs: int = 120,
    db_path: Optional[str] = None,
) -> bool:
    now = int(time.time())
    os_pid = _parse_worker_pid(worker_pid)
    with _rdb.write_tx(db_path) as conn:
        cur = conn.execute(
            "UPDATE worker_jobs SET lease_until = ? WHERE id = ? AND status = 'running' AND worker_pid = ?",
            (now + max(15, int(lease_secs)), int(job_id), os_pid),
        )
        return cur.rowcount == 1


def mark_done(
    job_id: int,
    result: Optional[Dict[str, Any]] = None,
    *,
    worker_pid: Optional[Any] = None,
    db_path: Optional[str] = None,
) -> bool:
    """In-place completion update (avoids DELETE write amplification under secure_delete=ON)."""
    now = int(time.time())
    r_json = json.dumps(result or {}, ensure_ascii=False, separators=(",", ":"))
    with _rdb.write_tx(db_path) as conn:
        if worker_pid is not None:
            os_pid = _parse_worker_pid(worker_pid)
            cur = conn.execute(
                "UPDATE worker_jobs SET status = 'done', lease_until = 0, finished_at = ?, result_json = ? "
                "WHERE id = ? AND status = 'running' AND worker_pid = ?",
                (now, r_json, int(job_id), os_pid),
            )
        else:
            cur = conn.execute(
                "UPDATE worker_jobs SET status = 'done', lease_until = 0, finished_at = ?, result_json = ? "
                "WHERE id = ?",
                (now, r_json, int(job_id)),
            )
        return bool(cur.rowcount == 1)


def reschedule(
    job_id: int,
    run_after: int,
    *,
    increment_attempts: bool = False,
    result: Optional[Dict[str, Any]] = None,
    worker_pid: Optional[Any] = None,
    db_path: Optional[str] = None,
) -> bool:
    """Return a running job to ``pending`` at ``run_after`` (optionally without counting failure)."""
    r_json = json.dumps(result or {}, ensure_ascii=False, separators=(",", ":"))
    inc = 1 if increment_attempts else 0
    with _rdb.write_tx(db_path) as conn:
        if worker_pid is not None:
            os_pid = _parse_worker_pid(worker_pid)
            cur = conn.execute(
                "UPDATE worker_jobs SET status = 'pending', worker_pid = 0, lease_until = 0, "
                "run_after = ?, attempts = attempts + ?, result_json = ? "
                "WHERE id = ? AND status = 'running' AND worker_pid = ?",
                (int(run_after), inc, r_json, int(job_id), os_pid),
            )
        else:
            cur = conn.execute(
                "UPDATE worker_jobs SET status = 'pending', worker_pid = 0, lease_until = 0, "
                "run_after = ?, attempts = attempts + ?, result_json = ? WHERE id = ?",
                (int(run_after), inc, r_json, int(job_id)),
            )
        return bool(cur.rowcount == 1)


def mark_failed(
    job_id: int,
    error: str,
    *,
    max_attempts: Optional[int] = None,
    retry_delay_secs: int = 30,
    worker_pid: Optional[Any] = None,
    db_path: Optional[str] = None,
) -> Any:
    """Increment attempts; reschedule if under ``max_attempts``, else mark ``failed``.

    Uses unified ``DEFAULT_MAX_ATTEMPTS = 3`` (or job payload ``max_attempts``) when ``max_attempts``
    is omitted, matching ``reclaim_stale_running``.
    When ``worker_pid`` is provided, enforces CAS fencing (``status = 'running' AND worker_pid = ?``)
    and returns ``bool(cur.rowcount == 1)``. When ``worker_pid is None``, preserves legacy string
    return values (``'missing'`` | ``'pending'`` | ``'failed'``).
    """
    now = int(time.time())
    r_json = json.dumps({"error": str(error or "unknown")[:300]}, ensure_ascii=False)
    explicit_cap = max(1, int(max_attempts)) if max_attempts is not None else None
    with _rdb.write_tx(db_path) as conn:
        if worker_pid is not None:
            os_pid = _parse_worker_pid(worker_pid)
            row = conn.execute(
                "SELECT attempts, payload_json FROM worker_jobs WHERE id = ? AND status = 'running' AND worker_pid = ?",
                (int(job_id), os_pid),
            ).fetchone()
            if row is None:
                return False
            try:
                p_obj = json.loads(row["payload_json"] or "{}")
            except Exception:
                p_obj = {}
            cap = (
                explicit_cap
                if explicit_cap is not None
                else resolve_max_attempts({"payload": p_obj}, fallback=DEFAULT_MAX_ATTEMPTS)
            )
            next_attempts = int(row["attempts"] or 0) + 1
            if next_attempts < cap:
                delay = int(retry_delay_secs) * (2 ** (next_attempts - 1))
                cur = conn.execute(
                    "UPDATE worker_jobs SET status = 'pending', worker_pid = 0, lease_until = 0, "
                    "attempts = ?, run_after = ?, result_json = ? "
                    "WHERE id = ? AND status = 'running' AND worker_pid = ?",
                    (next_attempts, now + delay, r_json, int(job_id), os_pid),
                )
            else:
                cur = conn.execute(
                    "UPDATE worker_jobs SET status = 'failed', worker_pid = 0, lease_until = 0, "
                    "attempts = ?, finished_at = ?, result_json = ? "
                    "WHERE id = ? AND status = 'running' AND worker_pid = ?",
                    (next_attempts, now, r_json, int(job_id), os_pid),
                )
            return bool(cur.rowcount == 1)

        row = conn.execute("SELECT attempts, payload_json FROM worker_jobs WHERE id = ?", (int(job_id),)).fetchone()
        if row is None:
            return "missing"
        try:
            p_obj = json.loads(row["payload_json"] or "{}")
        except Exception:
            p_obj = {}
        cap = (
            explicit_cap
            if explicit_cap is not None
            else resolve_max_attempts({"payload": p_obj}, fallback=DEFAULT_MAX_ATTEMPTS)
        )
        next_attempts = int(row["attempts"] or 0) + 1
        if next_attempts < cap:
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


def get_job(job_id: int, *, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    with _rdb.read_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM worker_jobs WHERE id = ?", (int(job_id),)).fetchone()
        return _row_to_job(row) if row is not None else None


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


# Canonical aliases matching cross-module naming
enqueue_job = enqueue
claim_next_job = claim_next
fail_job = mark_failed
