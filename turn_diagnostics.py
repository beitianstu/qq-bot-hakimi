#!/usr/bin/env python3
"""Per-turn diagnostic snapshot ledger and OneBot forward-card formatter for `/information`.

Stores the latest bounded turns per chat_key in SQLite WAL (`data/turn_diagnostics.db`)
so admins can inspect wakeup reason, sender/actor role, mood/affinity transitions,
model/token usage, actions, raw vs final output, and the exact prompt text without
wasting any extra LLM tokens.

Python 3.9+ standard library only (+ sibling `bot_env`).
"""

from __future__ import annotations

import datetime
import json
import os
import re
import sqlite3
import time
from typing import Any

from hakimi.infra.reply_metadata import HIDDEN_META_TAG_RE
from hakimi.infra.sanitize import redact_sensitive_text

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DIAG_DB_PATH = os.path.join(_SCRIPT_DIR, "data", "turn_diagnostics.db")
MAX_ROWS_PER_CHAT = 20
MAX_OFFSET = 10
TZ_CN = datetime.timezone(datetime.timedelta(hours=8))

INFORMATION_COMMAND = re.compile(r"^/information(?:@[^\s]+)?(?:\s+(.+))?$", re.IGNORECASE | re.DOTALL)
_LOCAL_PATH_RE = re.compile(r'''(?:[A-Za-z]:[\\/]|/(?:Users|home|tmp|var)/)[^\s"'<>\])]*''', re.IGNORECASE)
_PRIVATE_PROMPT_BLOCK = re.compile(r"<data src=(?:memory|continuity|handoff)>.*?</data>", re.DOTALL)
_GROUP_ARG_RE = re.compile(r"^(?:g:|group:)?(\d{5,15})$", re.IGNORECASE)
_DM_ARG_RE = re.compile(r"^(?:dm:|u:|user:)(\d{5,15})$", re.IGNORECASE)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS turn_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_key TEXT NOT NULL,
    is_group INTEGER NOT NULL DEFAULT 0,
    group_id TEXT NOT NULL DEFAULT '',
    sender_id TEXT NOT NULL DEFAULT '',
    sender_name TEXT NOT NULL DEFAULT '',
    actor_role TEXT NOT NULL DEFAULT '',
    wakeup_reason TEXT NOT NULL DEFAULT '',
    scene_label TEXT NOT NULL DEFAULT '',
    user_text TEXT NOT NULL DEFAULT '',
    image_count INTEGER NOT NULL DEFAULT 0,
    backend TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    thought_level TEXT NOT NULL DEFAULT '',
    mood_before TEXT NOT NULL DEFAULT '',
    mood_after TEXT NOT NULL DEFAULT '',
    affinity_info TEXT NOT NULL DEFAULT '',
    prompt_text TEXT NOT NULL DEFAULT '',
    raw_output TEXT NOT NULL DEFAULT '',
    final_output TEXT NOT NULL DEFAULT '',
    actions_json TEXT NOT NULL DEFAULT '{}',
    usage_json TEXT NOT NULL DEFAULT '{}',
    is_silent INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_turn_logs_chat_id ON turn_logs(chat_key, id DESC);
"""


def resolve_db_path(db_path: str | None = None) -> str:
    raw = str(db_path or "").strip()
    if raw:
        return raw
    env_p = os.environ.get("TURN_DIAG_DB_PATH", "").strip()
    return env_p or DEFAULT_DIAG_DB_PATH


def _open_conn(db_path: str | None = None) -> sqlite3.Connection:
    resolved = resolve_db_path(db_path)
    if resolved != ":memory:" and not resolved.startswith("file:"):
        parent = os.path.dirname(os.path.abspath(resolved))
        if parent:
            os.makedirs(parent, exist_ok=True)
        resolved = os.path.abspath(resolved)
    conn = sqlite3.connect(resolved, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=3000;")
    try:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE name='turn_logs' AND type='table'").fetchone():
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.executescript(_SCHEMA_SQL)
    except sqlite3.Error:
        conn.close()
        raise
    return conn


def sanitize_diag_text(text: Any) -> str:
    """Redact local paths and credentials before storage and delivery."""
    value = str(text or "")
    token = os.environ.get("NAPCAT_TOKEN", "").strip()
    if len(token) >= 6:
        value = value.replace(token, "<NAPCAT_TOKEN>")
    return redact_sensitive_text(_LOCAL_PATH_RE.sub("<LOCAL_PATH>", value))


def record_turn_diagnostic(record: dict[str, Any], db_path: str | None = None) -> int:
    """Insert one turn diagnostic snapshot and prune old entries past MAX_ROWS_PER_CHAT."""
    if not isinstance(record, dict):
        return 0
    chat_key = str(record.get("chat_key") or "").strip()
    if not chat_key:
        return 0

    now = int(record.get("created_at") or time.time())
    actions_raw = record.get("actions_json")
    if isinstance(actions_raw, dict):
        actions_str = json.dumps(actions_raw, ensure_ascii=False)
    else:
        actions_str = str(actions_raw or "{}")

    usage_raw = record.get("usage_json")
    if isinstance(usage_raw, dict):
        usage_str = json.dumps(usage_raw, ensure_ascii=False)
    else:
        usage_str = str(usage_raw or "{}")

    prompt = str(record.get("prompt_text") or "")
    if record.get("is_group"):
        prompt = _PRIVATE_PROMPT_BLOCK.sub("<data>已隐藏记忆上下文</data>", prompt)

    conn = _open_conn(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute(
            "INSERT INTO turn_logs("
            "chat_key, is_group, group_id, sender_id, sender_name, actor_role, "
            "wakeup_reason, scene_label, user_text, image_count, backend, model, "
            "thought_level, mood_before, mood_after, affinity_info, prompt_text, "
            "raw_output, final_output, actions_json, usage_json, is_silent, duration_ms, created_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                chat_key,
                1 if record.get("is_group") else 0,
                str(record.get("group_id") or "").strip(),
                str(record.get("sender_id") or "").strip(),
                sanitize_diag_text(record.get("sender_name"))[:80],
                str(record.get("actor_role") or "").strip()[:32],
                str(record.get("wakeup_reason") or "").strip()[:160],
                str(record.get("scene_label") or "").strip()[:64],
                sanitize_diag_text(str(record.get("user_text") or "")[:1000]),
                max(0, int(record.get("image_count") or 0)),
                str(record.get("backend") or "").strip()[:32],
                str(record.get("model") or "").strip()[:80],
                str(record.get("thought_level") or "").strip()[:32],
                sanitize_diag_text(record.get("mood_before"))[:120],
                sanitize_diag_text(record.get("mood_after"))[:120],
                str(record.get("affinity_info") or "").strip()[:120],
                sanitize_diag_text(prompt[:16000]),
                sanitize_diag_text(HIDDEN_META_TAG_RE.sub("[隐藏元数据]", str(record.get("raw_output") or ""))[:4000]),
                sanitize_diag_text(str(record.get("final_output") or "")[:4000]),
                sanitize_diag_text(actions_str),
                usage_str,
                1 if record.get("is_silent") else 0,
                max(0, int(record.get("duration_ms") or 0)),
                now,
            ),
        )
        row_id = int(cur.lastrowid or 0)
        conn.execute(
            "DELETE FROM turn_logs WHERE chat_key = ? AND id NOT IN ("
            "  SELECT id FROM turn_logs WHERE chat_key = ? ORDER BY id DESC LIMIT ?"
            ")",
            (chat_key, chat_key, MAX_ROWS_PER_CHAT),
        )
        conn.execute("COMMIT")
        return row_id
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        return 0
    finally:
        conn.close()


def parse_information_args(
    arg_str: str,
    *,
    is_group: bool,
    current_chat_key: str,
    is_admin_dm: bool,
) -> dict[str, Any]:
    """Parse `/information [all|silent] [N] [group_id]` strictly honoring scope isolation."""
    include_silent = False
    offset = 0
    target_chat_key = current_chat_key

    tokens = [t.strip() for t in str(arg_str or "").split() if t.strip()]
    for tok in tokens:
        low = tok.lower()
        if low in ("all", "silent", "lurk", "潜水", "全部"):
            include_silent = True
            continue
        if tok.isdigit() and 1 <= int(tok) <= MAX_OFFSET:
            offset = int(tok) - 1
            continue
        m_dm = _DM_ARG_RE.match(tok)
        m_grp = _GROUP_ARG_RE.match(tok)
        if m_dm:
            req_key = f"dm:{m_dm.group(1)}"
            if req_key != current_chat_key:
                return {
                    "error": (
                        "出于隐私隔离限制，不允许通过 /information 跨会话查询他人私聊记录。"
                    )
                }
            target_chat_key = req_key
            continue
        if m_grp:
            req_gid = m_grp.group(1)
            req_key = f"g:{req_gid}"
            if is_group and req_key != current_chat_key:
                return {
                    "error": (
                        "群聊内仅支持查看本群记录；跨群查询请私聊机器人发送 /information <群号>"
                    )
                }
            if is_group or is_admin_dm:
                target_chat_key = req_key
            else:
                return {"error": "仅管理员可在私聊中跨群查看指定群聊的记录。"}
            continue

    return {
        "target_chat_key": target_chat_key,
        "include_silent": include_silent,
        "offset": offset,
        "error": "",
    }


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {k: row[k] for k in row.keys()}


def query_turn_diagnostic(
    chat_key: str,
    *,
    include_silent: bool = False,
    offset: int = 0,
    db_path: str | None = None,
) -> tuple[dict[str, Any] | None, int]:
    """Return `(record_dict_or_None, silent_turns_since)` for `chat_key`."""
    ck = str(chat_key or "").strip()
    if not ck:
        return None, 0
    off = max(0, min(MAX_OFFSET - 1, int(offset or 0)))

    conn = _open_conn(db_path)
    try:
        if include_silent:
            row = conn.execute(
                "SELECT * FROM turn_logs WHERE chat_key = ? ORDER BY id DESC LIMIT 1 OFFSET ?",
                (ck, off),
            ).fetchone()
            return _row_to_dict(row), 0

        row = conn.execute(
            "SELECT * FROM turn_logs WHERE chat_key = ? AND is_silent = 0 "
            "ORDER BY id DESC LIMIT 1 OFFSET ?",
            (ck, off),
        ).fetchone()
        if row is not None:
            rid = int(row["id"])
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM turn_logs WHERE chat_key = ? AND is_silent = 1 AND id > ?",
                (ck, rid),
            ).fetchone()
            silent_since = int(cnt_row["cnt"] or 0) if cnt_row is not None else 0
            return _row_to_dict(row), silent_since

        # When offset == 0 and no non-silent turn exists yet, fall back to latest silent turn
        if off == 0:
            row = conn.execute(
                "SELECT * FROM turn_logs WHERE chat_key = ? ORDER BY id DESC LIMIT 1",
                (ck,),
            ).fetchone()
            return _row_to_dict(row), 0
        return None, 0
    finally:
        conn.close()


def _chunk_text_by_lines(text: str, max_chars: int = 1500) -> list[str]:
    s = str(text or "").strip()
    if not s:
        return ["（空）"]
    limit = max(200, int(max_chars or 1500))
    chunks: list[str] = []
    buf: list[str] = []
    cur_len = 0

    for line in s.splitlines():
        while len(line) > limit:
            if buf:
                chunks.append("\n".join(buf))
                buf = []
                cur_len = 0
            chunks.append(line[:limit])
            line = line[limit:]
        add_len = len(line) + (1 if buf else 0)
        if cur_len + add_len > limit and buf:
            chunks.append("\n".join(buf))
            buf = [line]
            cur_len = len(line)
        else:
            buf.append(line)
            cur_len += add_len

    if buf:
        chunks.append("\n".join(buf))
    return chunks or ["（空）"]


def _format_role(role: str) -> str:
    return {
        "admin": "管理员",
        "member": "普通成员",
        "autonomous": "潜水自主",
    }.get(str(role or "").strip(), str(role or "未知"))


def _format_usage_line(usage_json_str: str) -> str:
    try:
        u = json.loads(usage_json_str or "{}")
    except Exception:
        u = {}
    if not isinstance(u, dict) or not u:
        return "无精确 Token 数据"
    parts = []
    in_t = int(u.get("inputTokens") or u.get("input_tokens") or 0)
    cr_t = int(u.get("cachedReadTokens") or u.get("cached_read_tokens") or 0)
    th_t = int(u.get("thoughtTokens") or u.get("thought_tokens") or 0)
    out_t = int(u.get("outputTokens") or u.get("output_tokens") or 0)
    tot_t = int(u.get("totalTokens") or u.get("total_tokens") or 0)
    if in_t or out_t or tot_t:
        parts.append(f"输入 {in_t:,} / 缓存 {cr_t:,} / 思考 {th_t:,} / 输出 {out_t:,} / 总 {tot_t:,}")
    ctx_used = int(u.get("contextUsed") or 0)
    ctx_size = int(u.get("contextSize") or 0)
    if ctx_used > 0 and ctx_size > 0:
        pct = ctx_used * 100.0 / ctx_size
        parts.append(f"上下文 {ctx_used:,}/{ctx_size:,} ({pct:.1f}%)")
    elif ctx_used > 0:
        parts.append(f"上下文 {ctx_used:,}")
    return " | ".join(parts) if parts else "无精确 Token 数据"


def _format_actions_line(actions_json_str: str) -> str:
    try:
        a = json.loads(actions_json_str or "{}")
    except Exception:
        a = {}
    if not isinstance(a, dict) or not a:
        return "无"
    parts = []
    ex = a.get("executed") or []
    bl = a.get("blocked") or []
    fl = a.get("failed") or []
    hr = int(a.get("history_rounds") or 0)
    if ex:
        parts.append("执行: " + ", ".join(str(x.get("action") or "?") for x in ex if isinstance(x, dict)))
    if bl:
        parts.append("拦截: " + ", ".join(str(x.get("action") or "?") for x in bl if isinstance(x, dict)))
    if fl:
        parts.append("失败: " + ", ".join(str(x.get("action") or "?") for x in fl if isinstance(x, dict)))
    if hr > 0:
        parts.append(f"历史翻查 {hr} 轮")
    return " | ".join(parts) if parts else "无"


def format_diagnostic_nodes(
    rec: dict[str, Any],
    *,
    silent_since: int = 0,
    node_max_chars: int = 1500,
) -> list[str]:
    """Render turn diagnostics into readable OneBot merged-forward bubble strings."""
    ts = int(rec.get("created_at") or 0)
    time_str = (
        datetime.datetime.fromtimestamp(ts, tz=TZ_CN).strftime("%Y-%m-%d %H:%M:%S")
        if ts > 0
        else "未知时间"
    )
    dur_ms = int(rec.get("duration_ms") or 0)
    dur_str = f"{dur_ms / 1000.0:.2f}s" if dur_ms > 0 else "<0.1s"
    status_str = "静默 NO_REPLY" if rec.get("is_silent") else "已回复"
    chat_key = str(rec.get("chat_key") or "")
    sender_name = str(rec.get("sender_name") or "").strip()
    sender_id = str(rec.get("sender_id") or "").strip()
    who = f"{sender_name} ({sender_id})" if (sender_name and sender_name != sender_id) else (sender_id or "未知")

    overview_lines = [
        "【1. 回合概览 · 唤醒与情绪】",
        f"时间：{time_str}（耗时 {dur_str}）",
        f"会话：{chat_key} | 状态：{status_str}",
        f"唤醒人：{who} · {_format_role(str(rec.get('actor_role') or ''))}",
        f"触发原因：{rec.get('wakeup_reason') or '未知'}（场景：{rec.get('scene_label') or '-'}）",
        f"触发输入：{(rec.get('user_text') or '<空>')[:240]}"
        + (f"（含 {int(rec.get('image_count') or 0)} 张图）" if int(rec.get("image_count") or 0) > 0 else ""),
        f"心境变化：{rec.get('mood_before') or '未知'}  →  {rec.get('mood_after') or '未知'}",
        f"熟悉度：{rec.get('affinity_info') or '未启用'}",
        f"模型：{rec.get('backend') or '-'} / {rec.get('model') or '-'}（思考：{rec.get('thought_level') or '-'}）",
        f"Token：{_format_usage_line(str(rec.get('usage_json') or '{}'))}",
        f"动作：{_format_actions_line(str(rec.get('actions_json') or '{}'))}",
    ]
    if silent_since > 0:
        overview_lines.append(
            f"提示：此条之后还有 {silent_since} 次群内静默潜水（NO_REPLY），发送 `/information all` 可查看最新静默轮次。"
        )
    node1 = "\n".join(overview_lines)

    raw_out = str(rec.get("raw_output") or "").strip() or "<空>"
    final_out = str(rec.get("final_output") or "").strip() or "<静默 NO_REPLY>"
    if len(raw_out) > 1200:
        raw_out = raw_out[:1200] + "\n…（已截断）"
    if len(final_out) > 1200:
        final_out = final_out[:1200] + "\n…（已截断）"
    node2 = (
        "【2. 模型输出对比】\n"
        f"[原始输出（已脱敏）]\n{raw_out}\n\n"
        f"[最终发出内容]\n{final_out}"
    )

    prompt_chunks = _chunk_text_by_lines(str(rec.get("prompt_text") or ""), max_chars=node_max_chars)
    total_p = len(prompt_chunks)
    nodes = [node1, node2]
    for idx, p_chunk in enumerate(prompt_chunks, start=1):
        hdr = (
            f"【3. 完整 Prompt 原文 ({idx}/{total_p})】"
            if total_p > 1
            else "【3. 完整 Prompt 原文】"
        )
        nodes.append(f"{hdr}\n{p_chunk}")
    return nodes


def format_diagnostic_plain_fallback(
    rec: dict[str, Any],
    *,
    silent_since: int = 0,
    max_chars: int = 1200,
) -> str:
    """Compact single-message fallback when NapCat merged-forward fails."""
    nodes = format_diagnostic_nodes(rec, silent_since=silent_since, node_max_chars=450)
    combined = nodes[0] + "\n\n" + nodes[1]
    prompt_snip = str(rec.get("prompt_text") or "").strip()
    if prompt_snip and len(combined) + 40 < max_chars:
        remain = max_chars - len(combined) - 30
        if remain > 60:
            if len(prompt_snip) > remain:
                prompt_snip = prompt_snip[:remain] + "…(已截断)"
            combined += f"\n\n[Prompt 片段]\n{prompt_snip}"
    if len(combined) > max_chars:
        combined = combined[: max_chars - 8] + "\n…(已截断)"
    return combined
