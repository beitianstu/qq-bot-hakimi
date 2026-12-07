#!/usr/bin/env python3
"""Audit what the bot actually sends to the model (prompt diet V2, phase P0).

agy (Antigravity CLI) stores every conversation as an SQLite file under
~/.gemini/antigravity-cli/conversations/<id>.db:

- gen_metadata.data holds the full generation request (protobuf): the system
  prompt (<identity> ... <user_rules> = our GEMINI.md ...), the conversation and
  the tool declarations (name, description, JSON schema);
- steps rows with step_type 14 are user turns, i.e. exactly what
  agy-acp-wrapper.py injected ([本轮状态] ... + the message).

This script reads those files read-only and reports how the request is made up,
so prompt changes can be measured on real traffic instead of estimated.

    python3 tools/prompt_audit.py                  # latest QQ conversation
    python3 tools/prompt_audit.py --conv <id|path> # one conversation
    python3 tools/prompt_audit.py --list 15        # recent conversations
    python3 tools/prompt_audit.py --turns 40 --days 1 --last 50  # injected sections, recent behaviour
    python3 tools/prompt_audit.py --json > a.json  # machine-readable (any mode)
    python3 tools/prompt_audit.py --compare a.json # diff the latest request against a saved one

Stdlib only. Never writes to the conversation files.
"""

import argparse
import collections
import glob
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import urllib.parse

DEFAULT_DIR = os.path.join(os.path.expanduser("~"), ".gemini", "antigravity-cli", "conversations")
USER_STEP_TYPE = 14

_CJK_RE = re.compile(r"[　-〿㐀-䶿一-鿿＀-￯]")
_RUN_RE = re.compile(r"[^\x00-\x08\x0b-\x1f\x7f]{3,}")
_TOP_TAG_RE = re.compile(r"^<([a-z_]+)>", re.M)
_CUSTOM_TAG_RE = re.compile(r"<([^<>/\n]{1,80})>\n")
_CUSTOM_BLOCK_RE = re.compile(r"(?s)<([^<>/\n]{1,80})>\n.*?\n</\1>")
_SECTION_TAG_RE = re.compile(r"^\[([^\]:：—\s|]{1,16})")
_DATA_OPEN_RE = re.compile(r'^<data\s+src=["\']?([A-Za-z0-9_\-]+)["\']?(?:\s+[^>\n]*)?>$')
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]{1,63}$")
_RULE_PATH_RE = re.compile(r"<RULE\[([^\]]+)\]>")
_CC_HEADER_RE = re.compile(r'\[cc-connect sender_id=(\S*) sender_name="[^"]*" platform=(\S+) chat_id=(\S+)\]')


def estimate_tokens(text):
    """Same formula as bot_plugins.estimate_tokens (kept in sync by a test)."""
    if not text:
        return 0
    cjk = len(_CJK_RE.findall(text))
    non_cjk = max(0, len(text) - cjk)
    return int(round(cjk * 0.8 + non_cjk * 0.32))


def conversations_dir():
    override = os.environ.get("AGY_CONVERSATIONS_DIR", "").strip()
    if override:
        return override
    raw_home = os.environ.get("BOT_AGY_HOME", "").strip()
    try:
        proj_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if proj_dir not in sys.path:
            sys.path.insert(0, proj_dir)
        import bot_env
        if not raw_home:
            raw_home = (bot_env.parse_file() or {}).get("BOT_AGY_HOME", "").strip()
        if raw_home:
            validated_home, reason = bot_env.validate_bot_agy_home(raw_home)
            if validated_home and not reason:
                return os.path.join(validated_home, "antigravity-cli", "conversations")
    except Exception:
        pass
    return DEFAULT_DIR


def _query_on_temp_copy(path, sql, params=()):
    with tempfile.TemporaryDirectory(prefix="prompt_audit_") as tmp:
        copy_db = os.path.join(tmp, "conv.db")
        shutil.copyfile(path, copy_db)
        for sfx in ("-wal", "-shm"):
            if os.path.exists(path + sfx):
                try:
                    shutil.copyfile(path + sfx, copy_db + sfx)
                except OSError:
                    pass
        con = sqlite3.connect(copy_db, timeout=5)
        try:
            return con.execute(sql, params).fetchall()
        finally:
            con.close()


def _query(path, sql, params=()):
    """Read-only query against a live agy database.

    When live -wal/-shm sidecars exist on disk, copy .db + sidecars to a private
    temp dir first so immutable=1 never misses uncheckpointed WAL frames.
    """
    if os.path.exists(path + "-wal") or os.path.exists(path + "-shm"):
        return _query_on_temp_copy(path, sql, params)
    proj_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if proj_dir not in sys.path:
        sys.path.insert(0, proj_dir)
    try:
        from bot_core import sqlite_util as _sqlite_util
        uri = _sqlite_util.sqlite_ro_uri(path) + "&immutable=1"
    except Exception:
        abs_p = os.path.abspath(path).replace("\\", "/")
        if not abs_p.startswith("/"):
            abs_p = "/" + abs_p
        uri = "file:{}?mode=ro&immutable=1".format(urllib.parse.quote(abs_p, safe="/:"))
    try:
        con = sqlite3.connect(uri, uri=True, timeout=5)
        try:
            return con.execute(sql, params).fetchall()
        finally:
            con.close()
    except sqlite3.DatabaseError:
        return _query_on_temp_copy(path, sql, params)


def printable_runs(blob, min_len=3):
    text = (blob or b"").decode("utf-8", "ignore")
    return [m.group(0) for m in _RUN_RE.finditer(text) if len(m.group(0)) >= min_len]


def _strip_len_prefix(run):
    """Drop a printable protobuf length byte glued to the front of a string."""
    if len(run) >= 2 and ord(run[0]) == len(run) - 1:
        return run[1:]
    return run.lstrip("\n\t\r ")


def _is_schema(run):
    head = run.lstrip()[:40]
    return head.startswith('{"$schema"') or (head.startswith("{") and '"type": "object"' in run[:80])


def parse_request(blob):
    """Break one gen_metadata blob into system prompt sections and tool declarations."""
    runs = printable_runs(blob)
    system_prompt = ""
    for r in runs:
        if "<identity>" in r and len(r) > len(system_prompt):
            system_prompt = r
    if system_prompt:
        system_prompt = system_prompt[system_prompt.find("<identity>"):]
        tag_re = _TOP_TAG_RE
    else:
        # Custom agent (excludeDefaultComponents): the system prompt is just the
        # agent file's H1 sections, each wrapped as <标题>…</标题>, before the
        # first user request.
        text = (blob or b"").decode("utf-8", "ignore")
        head = text[: text.find("<USER_REQUEST>")] if "<USER_REQUEST>" in text else text
        blocks = [m.group(0) for m in _CUSTOM_BLOCK_RE.finditer(head)]
        system_prompt = "\n".join(blocks)
        tag_re = _CUSTOM_TAG_RE

    sections = []
    covered = 0
    for m in tag_re.finditer(system_prompt):
        tag = m.group(1)
        end = system_prompt.find("</{}>".format(tag), m.end())
        if end < 0:
            continue
        body = system_prompt[m.start(): end + len(tag) + 3]
        covered += len(body)
        sections.append({"tag": tag, "chars": len(body), "tokens": estimate_tokens(body)})
    other = max(0, len(system_prompt) - covered)

    tools = []
    for i, r in enumerate(runs):
        if not _is_schema(r) or i < 2:
            continue
        desc = _strip_len_prefix(runs[i - 1])
        name_m = _NAME_RE.search(runs[i - 2].strip())
        name = name_m.group(0) if name_m else "?"
        tools.append({
            "name": name,
            "desc_chars": len(desc),
            "schema_chars": len(r),
            "tokens": estimate_tokens(desc) + estimate_tokens(r),
        })

    rules = _RULE_PATH_RE.findall(system_prompt)
    mcp = ""
    for s in sections:
        if s["tag"] == "mcp_servers":
            i = system_prompt.find("<mcp_servers>")
            mcp = system_prompt[i: i + s["chars"]]
    return {
        "blob_bytes": len(blob or b""),
        "system_prompt_chars": len(system_prompt),
        "system_prompt_tokens": estimate_tokens(system_prompt),
        "sections": sections,
        "untagged_chars": other,
        "tools": tools,
        "tool_tokens": sum(t["tokens"] for t in tools),
        "rule_files": rules,
        "mcp_servers_text": mcp,
        "user_requests": sum(1 for r in runs if "<USER_REQUEST>" in r),
    }


def latest_request(db_path):
    rows = _query(db_path, "SELECT data FROM gen_metadata ORDER BY idx DESC LIMIT 1")
    return rows[0][0] if rows else None


def user_turns(db_path):
    """Texts of the user turns (what the wrapper sent), oldest first."""
    rows = _query(
        db_path, "SELECT step_payload FROM steps WHERE step_type=? ORDER BY idx", (USER_STEP_TYPE,)
    )
    out = []
    for (payload,) in rows:
        runs = [
            r for r in printable_runs(payload, 20)
            if "[cc-connect" in r or "⟦群·" in r or "⟦私·" in r
        ]
        if runs:
            t = max(runs, key=len)
            if "[cc-connect" in t:
                out.append(t[t.find("[cc-connect"):])
            else:
                idxs = [i for i in (t.find("⟦群·"), t.find("⟦私·")) if i >= 0]
                if idxs:
                    out.append(t[min(idxs):])
    return out


def _safe_mtime(path):
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0.0


def recent_dbs(limit=None, directory=None):
    files = glob.glob(os.path.join(directory or conversations_dir(), "*.db"))
    stamped = []
    for p in files:
        try:
            stamped.append((os.path.getmtime(p), p))
        except OSError:
            continue
    stamped.sort(key=lambda item: item[0], reverse=True)
    ordered = [p for _, p in stamped]
    return ordered[:limit] if limit else ordered


def describe_conversation(db_path):
    turns = user_turns(db_path)
    info = {"id": os.path.basename(db_path)[:-3], "path": db_path, "user_turns": len(turns),
            "mtime": _safe_mtime(db_path), "chat": "", "qq": bool(turns)}
    if turns:
        first = turns[0]
        m = _CC_HEADER_RE.search(first)
        if m:
            info["chat"] = "{}:{}".format(m.group(2), m.group(3))
        elif first.startswith("⟦群·") or "⟦群·" in first:
            info["chat"] = "group:v4"
            info["qq"] = True
        elif first.startswith("⟦私·") or "⟦私·" in first:
            info["chat"] = "dm:v4"
            info["qq"] = True
    return info


def resolve_conv(arg):
    if not arg or arg == "latest":
        for p in recent_dbs():
            if describe_conversation(p)["qq"]:
                return p
        raise SystemExit("没找到带 [cc-connect 或 V4 头的 QQ 会话")
    if os.path.isfile(arg):
        return arg
    p = os.path.join(conversations_dir(), arg if arg.endswith(".db") else arg + ".db")
    if os.path.isfile(p):
        return p
    raise SystemExit("找不到会话: {}".format(arg))


def section_shares(turn_texts):
    chars = collections.Counter()
    hits = collections.Counter()
    total = sum(len(t) for t in turn_texts)
    for t in turn_texts:
        cur = "(正文)"
        in_data = False
        lines = t.split("\n")
        for n, line in enumerate(lines):
            line_len = len(line) + (1 if n < len(lines) - 1 else 0)
            if in_data:
                chars[cur] += line_len
                if line.strip() == "</data>":
                    cur = "(正文)"
                    in_data = False
                continue
            if line.startswith("⟦群·") or line.startswith("⟦私·"):
                cur = "本轮状态"
                hits[cur] += 1
            else:
                dm = _DATA_OPEN_RE.match(line)
                if dm:
                    cur = f"data:{dm.group(1)}"
                    hits[cur] += 1
                    in_data = True
                else:
                    m = _SECTION_TAG_RE.match(line)
                    if m:
                        cur = m.group(1)
                        hits[cur] += 1
            chars[cur] += line_len
    return {
        "turns": len(turn_texts),
        "total_chars": total,
        "avg_chars": (total // len(turn_texts)) if turn_texts else 0,
        "sections": [
            {"tag": k, "chars": v, "share": round(100.0 * v / total, 1) if total else 0.0, "hits": hits[k]}
            for k, v in chars.most_common()
        ],
    }


def audit_conversation(db_path):
    blob = latest_request(db_path)
    req = parse_request(blob) if blob else None
    turns = user_turns(db_path)
    return {
        "conversation": describe_conversation(db_path),
        "request": req,
        "first_turn_chars": len(turns[0]) if turns else 0,
        "first_turn_tokens": estimate_tokens(turns[0]) if turns else 0,
        "turns": section_shares(turns),
    }


def _fixed_prefix_tokens(req):
    return req["system_prompt_tokens"] + req["tool_tokens"]


# ---------------------------------------------------------------------------
# Text reports
# ---------------------------------------------------------------------------

def print_request(audit):
    conv = audit["conversation"]
    req = audit["request"]
    print("会话 {}  {}  用户轮 {}".format(conv["id"], conv["chat"] or "(非 QQ)", conv["user_turns"]))
    if not req:
        print("  (没有 gen_metadata)")
        return
    fixed = _fixed_prefix_tokens(req)
    print("\n固定前缀 ≈ {:,} tok（系统提示 {:,} 字 ≈ {:,} tok + 工具 {} 个 ≈ {:,} tok）".format(
        fixed, req["system_prompt_chars"], req["system_prompt_tokens"], len(req["tools"]), req["tool_tokens"]))
    print("\n系统提示分段：")
    for s in sorted(req["sections"], key=lambda x: -x["chars"]):
        print("  {:<26} {:>6,} 字  ≈{:>5,} tok  {:>5.1f}%".format(
            s["tag"], s["chars"], s["tokens"], 100.0 * s["tokens"] / max(1, fixed)))
    if req["untagged_chars"]:
        print("  {:<26} {:>6,} 字".format("(标签之间的零散文字)", req["untagged_chars"]))
    print("\n工具声明：")
    for t in sorted(req["tools"], key=lambda x: -x["tokens"]):
        print("  {:<26} ≈{:>5,} tok  {:>5.1f}%".format(t["name"], t["tokens"], 100.0 * t["tokens"] / max(1, fixed)))
    if req["rule_files"]:
        print("\n规则文件：" + "，".join(req["rule_files"]))
    if req["mcp_servers_text"]:
        names = [ln.strip() for ln in req["mcp_servers_text"].split("\n")
                 if ln.strip() and _NAME_RE.fullmatch(ln.strip())]
        print("MCP 段里列出的工具：" + ("，".join(names) if names else "(见 mcp_servers 段)"))
    print("\n首轮注入 {:,} 字 ≈ {:,} tok".format(audit["first_turn_chars"], audit["first_turn_tokens"]))


def print_turns(shares, top=20):
    print("用户轮 {} 个，平均 {:,} 字/轮".format(shares["turns"], shares["avg_chars"]))
    for s in shares["sections"][:top]:
        print("  {:<18} {:>8,} 字  {:>5.1f}%  出现 {} 次".format(s["tag"], s["chars"], s["share"], s["hits"]))


def compare(old, new):
    o = (old or {}).get("request")
    n = (new or {}).get("request")
    if not isinstance(o, dict) or not isinstance(n, dict):
        print("无法对比：旧或新审计结果缺少 gen_metadata request 数据")
        return
    print("固定前缀：{:,} → {:,} tok（{:+,}）".format(
        _fixed_prefix_tokens(o), _fixed_prefix_tokens(n), _fixed_prefix_tokens(n) - _fixed_prefix_tokens(o)))
    print("  系统提示：{:,} → {:,} tok".format(o["system_prompt_tokens"], n["system_prompt_tokens"]))
    print("  工具：{} 个 {:,} tok → {} 个 {:,} tok".format(
        len(o["tools"]), o["tool_tokens"], len(n["tools"]), n["tool_tokens"]))
    os_ = {s["tag"]: s["tokens"] for s in o["sections"]}
    ns_ = {s["tag"]: s["tokens"] for s in n["sections"]}
    for tag in sorted(set(os_) | set(ns_), key=lambda k: -(os_.get(k, 0))):
        if os_.get(tag, 0) != ns_.get(tag, 0):
            print("  段 {:<24} {:>5,} → {:>5,}".format(tag, os_.get(tag, 0), ns_.get(tag, 0)))
    gone = sorted({t["name"] for t in o["tools"]} - {t["name"] for t in n["tools"]})
    added = sorted({t["name"] for t in n["tools"]} - {t["name"] for t in o["tools"]})
    if gone:
        print("  去掉的工具：" + "，".join(gone))
    if added:
        print("  新增的工具：" + "，".join(added))


def main(argv=None):
    ap = argparse.ArgumentParser(description="审计发给模型的真实请求构成（只读）")
    ap.add_argument("--conv", help="会话 id、.db 路径或 latest（默认最新的 QQ 会话）")
    ap.add_argument("--list", type=int, metavar="N", help="列出最近 N 个会话")
    ap.add_argument("--turns", type=int, metavar="N", help="统计最近 N 个 QQ 会话里每轮注入段的占比")
    ap.add_argument("--days", type=float, default=0, help="配合 --turns：只看最近 D 天内有活动的会话")
    ap.add_argument("--last", type=int, default=0, help="配合 --turns：每个会话只取最后 K 轮（看当前行为）")
    ap.add_argument("--compare", metavar="JSON", help="与之前 --json 保存的单会话审计结果对比")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    args = ap.parse_args(argv)

    if args.list:
        rows = [describe_conversation(p) for p in recent_dbs(args.list)]
        if args.json:
            print(json.dumps(rows, ensure_ascii=False, indent=1))
            return 0
        for r in rows:
            print("{}  {:<22} 用户轮 {:>3}".format(r["id"], r["chat"] or "(非 QQ)", r["user_turns"]))
        return 0

    if args.turns:
        texts = []
        cutoff = time.time() - args.days * 86400 if args.days else 0
        for p in recent_dbs():
            if _safe_mtime(p) < cutoff:
                break
            turns = user_turns(p)
            if turns:
                texts.extend(turns[-args.last:] if args.last else turns)
                args.turns -= 1
                if args.turns <= 0:
                    break
        shares = section_shares(texts)
        if args.json:
            print(json.dumps(shares, ensure_ascii=False, indent=1))
        else:
            print_turns(shares)
        return 0

    audit = audit_conversation(resolve_conv(args.conv))
    if args.compare:
        with open(args.compare, encoding="utf-8") as f:
            old = json.load(f)
        compare(old, audit)
        return 0
    if args.json:
        print(json.dumps(audit, ensure_ascii=False, indent=1))
    else:
        print_request(audit)
    return 0


if __name__ == "__main__":
    sys.exit(main())
