"""Layer 1 group join requests persistence on ``runtime.db:group_requests``."""
from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

from . import runtime_db as _rdb


def list_requests(
    *,
    status: str = "",
    group_id: str = "",
    limit: int = 100,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    clauses: List[str] = []
    params: List[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(str(status).strip())
    if group_id:
        clauses.append("group_id = ?")
        params.append(str(group_id).strip())
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(max(1, min(500, int(limit or 100))))
    with _rdb.read_conn(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM group_requests {where} ORDER BY created_at DESC, id DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(r) for r in rows]


def record_event(
    event_type: str,
    *,
    request_id: Optional[int] = None,
    flag: str = "",
    group_id: str = "",
    payload: Optional[Dict[str, Any]] = None,
    db_path: Optional[str] = None,
) -> None:
    now = int(time.time())
    with _rdb.write_tx(db_path) as conn:
        conn.execute(
            "INSERT INTO request_events(event_type, request_id, flag, group_id, payload_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                str(event_type),
                request_id,
                str(flag or ""),
                str(group_id or ""),
                json.dumps(payload or {}, ensure_ascii=False),
                now,
            ),
        )
