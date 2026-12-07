"""Per-session prompt de-duplication for agy-acp-wrapper.py.

The ACP session is stateful: everything the wrapper puts into a prompt stays in
the model's context until the next compaction. Re-sending the same 30 group
messages and the same ~1,800 characters of rules on every turn therefore piles
up in the context instead of informing the model. This module tracks, per ACP
session, what the model has already been given:

- GroupHistoryCursor: which group messages the model has seen, and which
  "name = QQ number" roster entries it has been told. A turn then only carries
  the messages that arrived since the model last looked, with a short name per
  line instead of "name(10-digit QQ)".
- StaticBlockDedup: digests of rule blocks (permissions, QQ actions, history
  lookup syntax, reply style, listening-mode rules). A block is sent the first
  time, when its text changes, and on a periodic refresh; otherwise the
  one-line [本轮状态] header points the model at the copy already in context.

Nothing here talks to NapCat or the model; the wrapper builds the inputs and
applies the returned "pending" commits only after the model actually
processed the turn (a turn that failed upstream is simply re-sent in full).
After a compaction or a new session the wrapper calls reset() and the next
turn is a full one again.

Env knobs:
  BOT_PROMPT_MODE=lean|full     lean (default) de-duplicates rule blocks; full sends them every turn
  BOT_HISTORY_DELTA=1           group history as increments (0 = old full 30-line block every turn)
  BOT_PROMPT_REFRESH_TURNS=30   re-send every rule block after this many lean turns (0 = never)
"""

import collections
import functools
import hashlib
import os
import re
import unicodedata

import onebot_common


def _env_flag(name, default):
    return os.environ.get(name, default).strip().lower() not in ("", "0", "false", "no", "off")


PROMPT_MODE = (os.environ.get("BOT_PROMPT_MODE", "v4").strip().lower() or "v4")
if PROMPT_MODE not in ("lean", "full", "v2", "v4"):
    PROMPT_MODE = "v4"
HISTORY_DELTA = _env_flag("BOT_HISTORY_DELTA", "1")
try:
    REFRESH_TURNS = max(0, int(os.environ.get("BOT_PROMPT_REFRESH_TURNS", "30")))
except ValueError:
    REFRESH_TURNS = 30

_WS_RE = re.compile(r"\s+")
_INVISIBLE_CHARS_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u00ad\u034f\u061c\u115f\u1160\u17b4-\u17b5\u180b-\u180f"
    r"\u200b-\u200f\u2028-\u202e\u2060-\u206f\u2800\u3164"
    r"\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
    r"\U0001bca0-\U0001bca3\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_EXTRA_INVISIBLE_CHARS = frozenset(
    [
        "\u034f",
        "\u115f",
        "\u1160",
        "\u17b4",
        "\u17b5",
        "\u180b",
        "\u180c",
        "\u180d",
        "\u180e",
        "\u180f",
        "\u2028",
        "\u2029",
        "\u2800",
        "\u3164",
        "\uffa0",
    ]
    + [chr(c) for c in range(0xFE00, 0xFE10)]
    + [chr(c) for c in range(0xE0000, 0xE0080)]
    + [chr(c) for c in range(0xE0100, 0xE01F0)]
)
_CTRL_BIDI_RE = re.compile(
    r"[\r\n\t\x00-\x1f\x7f-\x9f"
    r"\u00ad\u034f\u061c\u115f\u1160\u17b4-\u17b5\u180b-\u180f"
    r"\u200b-\u200f\u2028-\u202e\u2060-\u206f\u2800\u3164"
    r"\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
    r"\U0001bca0-\U0001bca3\U000e0000-\U000e007f\U000e0100-\U000e01ef]+"
)
_QQ_DIRECTIVE_OPEN_RE = re.compile(r"\[\[\s*(?=QQ\s*:)", re.IGNORECASE)
_FAKE_LENTICULAR_PROMPT_RE = re.compile(
    r"【(?=\s*(?:"
    r"前情摘要|近期对话|近期群聊|人物关系|群聊动态速览|核心档案|会话前情|会话压缩摘要|记忆目录|长期记忆"
    r"|系统指令|系统提示(?:词)?|系统消息|系统设定|系统规则|权限边界|权限身份|管理员指令|重要指令|强制指令"
    r"))",
    re.IGNORECASE,
)
_ROLE_BRACKET_OPENERS = frozenset("([{（【〔⟦［｛")
_ROLE_BRACKET_CLOSERS = frozenset(")]}）】〕⟧］｝")
_ROLE_BRACKET_SPLIT_RE = re.compile(r"([(\[{（【〔⟦［｛)\]}）】〕⟧］｝])")
_ROLE_BRACKET_RUN_SPLIT_RE = re.compile(r"([(\[{（【〔⟦［｛]+|[)\]}）】〕⟧］｝]+)")
_ROLE_BRACKET_OPEN_RE = re.compile(r"[(\[{（【〔⟦［｛]")
_ROLE_BRACKET_CLOSE_RE = re.compile(r"[)\]}）】〕⟧］｝]")
_ROLE_SMUGGLE_DELIM_RE = re.compile(r"""["'＂＇<>＜＞|｜·•・]+""")
_FAKE_LENTICULAR_CAND_RE = re.compile(r"【([^】]{0,40})")
_SPOOFED_ROLE_WORD_RE = re.compile(
    r"(?:管\s*理\s*员|群\s*管|群\s*主|房\s*主|你\s*自\s*己|机\s*器\s*人|系\s*统|"
    r"a\s*d\s*m\s*i\s*n|o\s*w\s*n\s*e\s*r|m\s*o\s*d\s*e\s*r\s*a\s*t\s*o\s*r|"
    r"s\s*y\s*s\s*t\s*e\s*m|r\s*o\s*o\s*t|(?<![a-z])(?:b\s*o\s*t|s\s*e\s*l\s*f)(?![a-z]))",
    re.IGNORECASE,
)
_SPOOFED_ROLE_TAG_RE = re.compile(
    r"[\(\[\{（【〔⟦［｛][^()\[\]{}（）【】〔〕⟦⟧［］｛｝]*?"
    r"(?:管\s*理\s*员|群\s*管|群\s*主|房\s*主|你\s*自\s*己|机\s*器\s*人|系\s*统|"
    r"a\s*d\s*m\s*i\s*n|o\s*w\s*n\s*e\s*r|m\s*o\s*d\s*e\s*r\s*a\s*t\s*o\s*r|"
    r"s\s*y\s*s\s*t\s*e\s*m|r\s*o\s*o\s*t|(?<![a-z])(?:b\s*o\s*t|s\s*e\s*l\s*f)(?![a-z]))"
    r"[^()\[\]{}（）【】〔〕⟦⟧［］｛｝]*[\)\]\}）】〕⟧］｝]",
    re.IGNORECASE,
)


@functools.lru_cache(maxsize=4096)
def _is_invisible_char(ch):
    o = ord(ch)
    if o < 0x80:
        return (o < 0x20 and o not in (9, 10, 13)) or o == 0x7F
    if 0x4E00 <= o <= 0x9FFF:
        return False
    if ch in _EXTRA_INVISIBLE_CHARS:
        return True
    return unicodedata.category(ch) in ("Cf", "Cc")


@functools.lru_cache(maxsize=4096)
def _is_combining_mn(ch):
    o = ord(ch)
    if o < 0x80 or (0x4E00 <= o <= 0x9FFF):
        return False
    return unicodedata.category(ch) == "Mn"


@functools.lru_cache(maxsize=4096)
def _nfkc_char(ch):
    o = ord(ch)
    if o < 0x80 or (0x4E00 <= o <= 0x9FFF):
        return ch
    return unicodedata.normalize("NFKC", ch)


def _nfkc_linear(s, *, drop_mn=False):
    """Strictly O(N) per-character NFKC via lru_cache + str.translate(set(s)).

    Never invokes whole-string ``unicodedata.normalize('NFKC', s)`` (eliminating O(N^2)
    canonical combining-mark reordering DoS on adversarial Mn runs).
    """
    if not s:
        return ""
    if s.isascii():
        return s
    tbl = {}
    for ch in set(s):
        if ord(ch) >= 0x80:
            if drop_mn and _is_combining_mn(ch):
                tbl[ord(ch)] = None
            else:
                norm = _nfkc_char(ch)
                if drop_mn and norm != ch:
                    filtered = "".join(c for c in norm if not _is_combining_mn(c))
                    if filtered != ch:
                        tbl[ord(ch)] = filtered
                elif norm != ch:
                    tbl[ord(ch)] = norm
    return s.translate(tbl) if tbl else s


def _has_invisible_char(s):
    if not s:
        return False
    if s.isascii():
        return bool(_ASCII_CTRL_RE.search(s))
    return any(_is_invisible_char(ch) for ch in set(s))


def _strip_invisible_chars(s):
    if not s:
        return ""
    if s.isascii():
        return _ASCII_CTRL_RE.sub("", s)
    drop = {ord(ch): None for ch in set(s) if _is_invisible_char(ch)}
    return s.translate(drop) if drop else s


def _flatten_rope(node, out):
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if cur:
                out.append(cur)
        elif cur:
            for idx in range(len(cur) - 1, -1, -1):
                stack.append(cur[idx])


def _neutralize_fake_lenticular(s):
    if "【" not in s:
        return s
    s = _FAKE_LENTICULAR_PROMPT_RE.sub("〖", s)
    if "【" in s and _ROLE_SMUGGLE_DELIM_RE.search(s):
        def _repl(m):
            body = _ROLE_SMUGGLE_DELIM_RE.sub("", m.group(1))
            if _FAKE_LENTICULAR_PROMPT_RE.match("【" + body):
                return "〖" + m.group(1)
            return m.group(0)
        s = _FAKE_LENTICULAR_CAND_RE.sub(_repl, s)
    return s


def _strip_role_tags_single_pass(s):
    """True O(N) flat-buffer bracket-stack stripper for spoofed role markers (A-R3 P1-4, A-R5 P1-2, A-R6 P1-2, B-R6 P1-1)."""
    if (
        not s
        or not _ROLE_BRACKET_OPEN_RE.search(s)
        or not _ROLE_BRACKET_CLOSE_RE.search(s)
    ):
        return s
    role_search = _SPOOFED_ROLE_WORD_RE.search
    smuggle_search = _ROLE_SMUGGLE_DELIM_RE.search
    smuggle_sub = _ROLE_SMUGGLE_DELIM_RE.sub
    has_smuggle = bool(smuggle_search(s))
    if not role_search(s):
        if not has_smuggle or not role_search(smuggle_sub("", s)):
            return s

    parts = _ROLE_BRACKET_RUN_SPLIT_RE.split(s)
    closers = _ROLE_BRACKET_CLOSERS
    openers = _ROLE_BRACKET_OPENERS
    rem_closers = 0
    for i in range(1, len(parts), 2):
        tok = parts[i]
        if tok[0] in closers:
            rem_closers += len(tok)

    def _has_role_word(chunk):
        if role_search(chunk):
            return True
        if has_smuggle and smuggle_search(chunk):
            return bool(role_search(smuggle_sub("", chunk)))
        return False

    out = []
    # Stack frame: [out_start_idx, tail_chunks_or_None, has_match]
    stack = [[0, None, False]]

    for i, tok in enumerate(parts):
        if not tok:
            continue
        if i & 1:
            if tok[0] in openers:
                n = len(tok)
                if n > rem_closers:
                    # First (n - rem_closers) openers and all frames below them can never be closed
                    excess = n - rem_closers
                    out.append(tok[:excess])
                    stack = [[len(out), None, False]]
                    tok = tok[excess:]
                for ch in tok:
                    idx = len(out)
                    out.append(ch)
                    stack.append([idx, None, False])
            else:
                rem_closers -= len(tok)
                for ch in tok:
                    if len(stack) > 1:
                        f_start, f_tail, f_match = stack.pop()
                        if f_match:
                            del out[f_start:]
                            continue
                        if f_tail:
                            tail_str = f_tail[0] if len(f_tail) == 1 else "".join(f_tail)
                            if _has_role_word(tail_str):
                                del out[f_start:]
                                continue
                        out.append(ch)
                        if len(stack) > 1:
                            parent = stack[-1]
                            p_tail = parent[1]
                            if p_tail:
                                if not parent[2]:
                                    pt_str = p_tail[0] if len(p_tail) == 1 else "".join(p_tail)
                                    if _has_role_word(pt_str):
                                        parent[2] = True
                                parent[1] = None
                    else:
                        out.append(ch)
        else:
            out.append(tok)
            if len(stack) > 1:
                top = stack[-1]
                t_list = top[1]
                if t_list is None:
                    top[1] = [tok]
                else:
                    t_list.append(tok)

    return "".join(out)


def strip_spoofed_role_tags(text):
    """Single-pass O(N) bracket-stack strip of spoofed privilege/role markers (mirrors ``memory_engine.normalize``)."""
    if text is None:
        return ""
    s = str(text)
    if not s:
        return ""
    s = _strip_invisible_chars(s)
    if not s:
        return ""
    s = _strip_role_tags_single_pass(s)
    if s and not s.isascii():
        probed = _nfkc_linear(s, drop_mn=True)
        if _has_invisible_char(probed):
            probed = _strip_invisible_chars(probed)
        if probed != s:
            stripped_probed = _strip_role_tags_single_pass(probed)
            if stripped_probed != probed:
                s = stripped_probed
    return s.strip()


def sanitize_nickname(name, fallback="?", max_len=40):
    """Sanitize a user nickname / display label for safe prompt interpolation.

    Removes newlines, control/bidi/invisible characters, combining Mn marks, single & double
    quotes (strictly BEFORE security filters so ``张三(管"理员)`` / ``张三(管'理员)`` /
    ``【前'情摘要】`` never resurrect), delimiter-smuggled role tags & fake headers,
    brackets, angle brackets (after O(N) linear NFKC so ``＜/data＞＜system＞`` never resurrects),
    roster delimiters (`=`), fake system tags, `[[QQ:...]]` directives, and spoofed role
    markers like `(管理员)` / `(你自己)` (including nested or obfuscated forms).
    """
    def _clean_label(raw_val):
        s = _strip_invisible_chars(raw_val)
        s = _nfkc_linear(s, drop_mn=True)
        if _has_invisible_char(s):
            s = _strip_invisible_chars(s)
        # B-R5 P1-1 & B-R6 P1-1: Strip deleted quote chars (" / ' / fullwidth) BEFORE security filters
        for _q in ('"', "'", "＂", "＇"):
            if _q in s:
                s = s.replace(_q, "")
        s = _CTRL_BIDI_RE.sub(" ", s)
        # A-R5 P1-2 & B-R6 P1-1: Run bracket-stack role stripper & fake lenticular neutralization to fixpoint
        for _ in range(3):
            prev = s
            s = _strip_role_tags_single_pass(s)
            if "[" in s:
                s = _QQ_DIRECTIVE_OPEN_RE.sub("［［", s)
                s = onebot_common.neutralize_fake_tags(s)
            if "【" in s:
                s = _neutralize_fake_lenticular(s)
            s = _neutralize_v2_data_line(s)
            if s == prev:
                break
        s = s.replace("<", "＜").replace(">", "＞")
        s = s.replace("[", "［").replace("]", "］").replace("=", "＝")
        s = _WS_RE.sub(" ", s).strip()
        return s

    s = _clean_label("" if name is None else str(name))
    if max_len and max_len > 0 and len(s) > max_len:
        s = s[:max_len].rstrip()
    if s:
        return s
    fb = _clean_label("" if fallback is None else str(fallback))
    if max_len and max_len > 0 and len(fb) > max_len:
        fb = fb[:max_len].rstrip()
    return fb or "?"


def sanitize_prompt_title(title, fallback="", max_len=80):
    """Sanitize a group title or header label interpolated inside `[...]` tags."""
    def _clean_title(raw_val):
        s = _strip_invisible_chars(raw_val)
        s = _nfkc_linear(s, drop_mn=True)
        if _has_invisible_char(s):
            s = _strip_invisible_chars(s)
        s = _CTRL_BIDI_RE.sub(" ", s)
        s = _strip_role_tags_single_pass(s)
        if "[" in s:
            s = _QQ_DIRECTIVE_OPEN_RE.sub("［［", s)
            s = onebot_common.neutralize_fake_tags(s)
        if "【" in s:
            s = _neutralize_fake_lenticular(s)
        s = _neutralize_v2_data_line(s)
        s = s.replace("<", "＜").replace(">", "＞")
        s = s.replace("[", "［").replace("]", "］")
        s = _WS_RE.sub(" ", s).strip()
        return s

    s = _clean_title("" if title is None else str(title))
    if max_len and max_len > 0 and len(s) > max_len:
        s = s[:max_len].rstrip()
    if s:
        return s
    fb = _clean_title("" if fallback is None else str(fallback))
    if max_len and max_len > 0 and len(fb) > max_len:
        fb = fb[:max_len].rstrip()
    return fb


def digest(text):
    return hashlib.sha1((text or "").encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Group history
# ---------------------------------------------------------------------------

def make_entry(key, uid, name, text, time_str="", tag="", mid_prefix="", ts=0):
    """One rendered group message.

    key: stable id (OneBot message_id, or a synthetic one); tag: "self" for the
    bot's own lines, "admin" for administrators, "" otherwise; mid_prefix:
    "[#123] " when message ids are shown to the model, else ""; ts: unix
    seconds timestamp for causal watermark fallback (0 if unknown).
    """
    clean_uid = _CTRL_BIDI_RE.sub("", _strip_invisible_chars(str(uid or ""))).strip()
    clean_tag = str(tag or "").strip()
    clean_name = sanitize_nickname(name or clean_uid, fallback=clean_uid or "?")
    if clean_tag != "self" and clean_name == "你":
        clean_name = f"用户_{clean_uid[-4:]}" if clean_uid else "群友"
    try:
        ts_i = int(ts or 0)
    except (TypeError, ValueError):
        ts_i = 0
    return {
        "key": str(key),
        "uid": clean_uid,
        "name": clean_name,
        "text": text,
        "time": _CTRL_BIDI_RE.sub("", _strip_invisible_chars(str(time_str or ""))).strip(),
        "tag": clean_tag,
        "mid_prefix": _CTRL_BIDI_RE.sub("", _strip_invisible_chars(str(mid_prefix or ""))),
        "ts": max(0, ts_i),
    }


def slice_entries_to_watermark(entries, *, current_key="", ref_key="", event_ts=0):
    """Strictly truncate group history entries at the causal watermark of this turn.

    Prevents future/queued messages that arrived after this turn's event from
    leaking into the prompt (which otherwise causes duplicate replies when the
    later message is dispatched as its own turn).

    Resolution order:
    1. Exact match on `current_key` (includes entries up through `current_key`).
    2. Exact match on `ref_key` (causal anchor: previous real group message before
       a synthetic poke/join, or before a lagging real message).
    3. Timestamp cutoff (`entry["ts"] <= event_ts`) when `event_ts > 0`.
    4. Unchanged copy of `entries` when no watermark is specified.
    """
    if not entries:
        return []
    ck = str(current_key or "").strip()
    rk = str(ref_key or "").strip()
    try:
        ets = int(event_ts or 0)
    except (TypeError, ValueError):
        ets = 0

    if ck:
        for idx in range(len(entries) - 1, -1, -1):
            if str(entries[idx].get("key") or "") == ck:
                return list(entries[: idx + 1])

    if rk:
        for idx in range(len(entries) - 1, -1, -1):
            if str(entries[idx].get("key") or "") == rk:
                return list(entries[: idx + 1])

    if ets > 0:
        out = []
        for e in entries:
            e_ts = int(e.get("ts") or 0)
            if e_ts <= 0 or e_ts <= ets:
                out.append(e)
        return out

    return list(entries)


class GroupHistoryCursor:
    MAX_SEEN = 600
    MAX_COVERED = 200
    MAX_SELF_REPLIES = 6

    def __init__(self):
        self.seen = collections.OrderedDict()
        self.roster = {}  # uid -> label the model was last told
        self.last_time = ""
        self.needs_full = True
        # Messages that arrived after a turn's current message, were shown in
        # that turn, and the model replied in it: answered together already,
        # so their own queued turn is not offered again. Survives reset():
        # the reply is already in the chat even when the model's context is not.
        self.covered = collections.OrderedDict()
        # Recent genuine main-session bot replies (suppresses out-of-order self-echoes)
        self.recent_self_replies = collections.deque(maxlen=self.MAX_SELF_REPLIES)

    def is_covered(self, key):
        return bool(key) and str(key) in self.covered

    def reset(self):
        self.seen.clear()
        self.roster.clear()
        self.last_time = ""
        self.needs_full = True
        self.recent_self_replies.clear()

    def record_self_reply(self, text):
        norm = str(text or "").strip()
        if not norm:
            return
        try:
            self.recent_self_replies.remove(norm)
        except ValueError:
            pass
        self.recent_self_replies.append(norm)

    def commit(self, pending):
        if not pending:
            return
        if pending.get("full"):
            self.roster = {}
        for k in pending.get("keys", ()):
            self.seen.pop(k, None)
            self.seen[k] = True
        while len(self.seen) > self.MAX_SEEN:
            self.seen.popitem(last=False)
        if pending.get("replied"):
            for k in pending.get("later_keys", ()):
                self.covered.pop(k, None)
                self.covered[k] = True
            while len(self.covered) > self.MAX_COVERED:
                self.covered.popitem(last=False)
        self.roster.update(pending.get("roster") or {})
        if pending.get("last_time") is not None:
            self.last_time = pending["last_time"]
        self.needs_full = False


def _entry_safe_name(entry):
    uid = _CTRL_BIDI_RE.sub("", str(entry.get("uid") or "")).strip()
    tag = str(entry.get("tag") or "").strip()
    name = sanitize_nickname(entry.get("name") or uid, fallback=uid or "?")
    if tag != "self" and name == "你":
        name = f"用户_{uid[-4:]}" if uid else "群友"
    return name


def _assign_labels(entries, roster):
    """uid -> short label; names shared by several people get a #last-4 suffix."""
    uids_by_name = collections.defaultdict(set)
    name_of = {}
    for e in entries:
        if e["tag"] == "self" or not e["uid"]:
            continue
        safe_name = _entry_safe_name(e)
        name_of[e["uid"]] = safe_name
        uids_by_name[safe_name].add(e["uid"])
    for uid, label in roster.items():
        base = label.split("#", 1)[0]
        if uid not in name_of:
            uids_by_name[base].add(uid)
    labels = {}
    for uid, name in name_of.items():
        labels[uid] = f"{name}#{uid[-4:]}" if len(uids_by_name[name]) > 1 else name
    return labels


LATER_MESSAGES_MARKER = "[↓以下在当前消息之后才发：这轮回复时可一并回应，回过就不会再单独发给你]"


def render_group_history(
    entries,
    cursor,
    title,
    current_key="",
    full_limit=30,
    delta=True,
    v2=False,
    last_main_reply="",
    track_later=True,
    current_keys=None,
    watermark_mid="",
    watermark_ref_mid="",
    watermark_ts=0,
):
    """Render the group-history section for one turn.

    Returns (text, pending). text may be "" (nothing new); pending must be
    passed to cursor.commit() once the model has processed the turn.

    When any of `watermark_mid`, `watermark_ref_mid`, or `watermark_ts` is
    provided, `entries` is strictly sliced to that causal watermark BEFORE
    delta rendering AND before building `pending["keys"]`, so future queued
    messages neither leak into this turn nor get marked seen prematurely.
    """
    if watermark_mid or watermark_ref_mid or watermark_ts:
        entries = slice_entries_to_watermark(
            entries,
            current_key=watermark_mid,
            ref_key=watermark_ref_mid,
            event_ts=watermark_ts,
        )

    full_limit = max(1, int(full_limit or 1))
    exclude_keys = set()
    if current_key:
        exclude_keys.add(str(current_key))
    if current_keys:
        for ck in current_keys:
            s = str(ck or "").strip()
            if s:
                exclude_keys.add(s)
    visible = [e for e in entries if e["key"] not in exclude_keys]
    full_mode = (not delta) or cursor.needs_full or not cursor.seen
    gap = False
    if full_mode:
        show = visible[-full_limit:]
    else:
        overlap = any(e["key"] in cursor.seen for e in entries)
        show = [e for e in visible if e["key"] not in cursor.seen]
        gap = bool(show) and not overlap
        if len(show) > full_limit:
            show = show[-full_limit:]
            gap = True

    labels = _assign_labels(entries, {} if full_mode else cursor.roster)
    roster_add = {}
    for e in show:
        if e["tag"] == "self" or not e["uid"]:
            continue
        label = labels.get(e["uid"], _entry_safe_name(e))
        if full_mode or cursor.roster.get(e["uid"]) != label:
            roster_add[e["uid"]] = label

    skip_indices = set()
    if not full_mode:
        known_self = set(getattr(cursor, "recent_self_replies", ()) or ())
        norm_last = str(last_main_reply or "").strip()
        if norm_last:
            known_self.add(norm_last)
        if known_self:
            for idx in range(len(show) - 1, -1, -1):
                ent = show[idx]
                if ent.get("tag") == "self":
                    if str(ent.get("text") or "").strip() in known_self:
                        skip_indices.add(idx)

    # Entries after the current message arrived while it waited in the queue.
    # They are shown (so the model can answer them together) under a marker;
    # once a turn that showed them gets a reply, their own turns are skipped.
    # Only enabled when the caller is certain which entry is the current message.
    after_current = set()
    if current_key and track_later:
        for i in range(len(entries) - 1, -1, -1):
            if entries[i]["key"] == current_key:
                after_current = {e["key"] for e in entries[i + 1:]}
                break

    prev_time = "" if full_mode else cursor.last_time
    lines = []
    later_keys = []
    later_at = None
    for idx, e in enumerate(show):
        if idx in skip_indices:
            continue
        if e["key"] in after_current:
            if later_at is None:
                later_at = len(lines)
            if e["tag"] != "self":
                later_keys.append(e["key"])
        who = "你" if e["tag"] == "self" else labels.get(e["uid"], _entry_safe_name(e))
        prefix = ""
        if e["time"] and e["time"] != prev_time:
            prefix = f"[{e['time']}] "
            prev_time = e["time"]
        body_txt = _neutralize_v2_data_line(e["text"])
        if v2:
            who = _neutralize_v2_data_line(who)
        lines.append(f"- {prefix}{e['mid_prefix']}{who}: {body_txt}")

    pending = {
        "keys": [e["key"] for e in entries],
        "roster": roster_add,
        "full": full_mode,
        "last_time": prev_time,
        "later_keys": later_keys,
    }
    if not lines:
        return "", pending
    n_msgs = len(lines)
    if later_keys and later_at is not None:
        lines.insert(later_at, LATER_MESSAGES_MARKER)

    roster_txt = "，".join(
        f"{label}={uid}" + ("(管理员)" if any(x["uid"] == uid and x["tag"] == "admin" for x in show) else "")
        for uid, label in roster_add.items()
    )
    safe_title = sanitize_prompt_title(title, fallback="群聊")
    if v2:
        safe_title = _neutralize_v2_data_line(safe_title)
        roster_txt = _neutralize_v2_data_line(roster_txt)
        out = ["<data src=chat>"]
        if full_mode:
            out.append(f"[群聊·{safe_title}]")
            if roster_txt:
                out.append(f"[成员: {roster_txt}]")
        else:
            note = "·前有遗漏可翻记录" if gap else ""
            out.append(f"[新消息+{n_msgs}{note}]")
            if roster_txt:
                out.append(f"[成员+: {roster_txt}]")
        out.extend(lines)
        out.append("</data>")
        return "\n".join(out), pending
    out = []
    if full_mode:
        out.append(
            f"[群聊近期消息记录 — {safe_title}，按时间先后排列，请严格区分不同发言者与对话对象；"
            "“你”是你自己发的，名字对应的 QQ 号见群成员表]"
        )
        if roster_txt:
            out.append(f"[群成员: {roster_txt}]")
        out.extend(lines)
        out.append("[以上为近期群聊上下文；下面是对你发出的当前消息]")
    else:
        note = "，更早还有没显示的消息，需要时可翻记录" if gap else ""
        out.append(f"[群聊新消息 — 你上一轮之后新增的 {n_msgs} 条{note}]")
        if roster_txt:
            out.append(f"[群成员新增: {roster_txt}]")
        out.extend(lines)
    return "\n".join(out), pending


from bot_core import text_sanitize as _text_sanitize

_V2_DATA_TAG_RE = re.compile(r"<\s*/?\s*data(?:\b|[^a-zA-Z0-9_])[^>]*>", re.IGNORECASE)


def _neutralize_v2_data_line(text):
    """Prevent untrusted data lines from closing `<data ...>`/`<transcript>`/`<reply>`/`<silent>`/`<lookup>` blocks or spoofing `⟦...⟧` headers."""
    return _text_sanitize.neutralize_untrusted_delimiters(
        text, fence_tags=("data", "transcript", "reply", "silent", "lookup")
    )


# ---------------------------------------------------------------------------
# Incremental memory cursor (V2-P3)
# ---------------------------------------------------------------------------

class MemoryCursor:
    """Per-session incremental memory cursor keyed by memory.db row id / profile digest."""

    MAX_SEEN = 400

    def __init__(self):
        self.seen = collections.OrderedDict()  # key -> content digest

    def reset(self):
        self.seen.clear()

    def commit(self, pending):
        if not pending or not isinstance(pending, dict):
            return
        for k, v in (pending.get("items") or {}).items():
            self.seen.pop(k, None)
            self.seen[k] = v
        while len(self.seen) > self.MAX_SEEN:
            self.seen.popitem(last=False)


def render_v2_memory_delta(
    l0_block="",
    selected=None,
    relations=None,
    cursor=None,
    *,
    briefing_block="",
    is_group=True,
    sender_id="",
    sanitize_fn=None,
):
    """Render unseen L0 profiles, L2 memories, relations, and briefings as a compact `<data src=memory>` delta.

    Each item is keyed by stable database ID (or L0 entity/digest) so unchanged items are
    never re-sent within the same ACP session until reset (compaction or new session).
    Returns ``(text, pending)``; ``text`` is ``""`` when everything is already in context.
    """
    seen = cursor.seen if cursor is not None else {}
    pending_items = {}
    out_lines = []

    def _clean(raw_line):
        s = str(raw_line or "").strip()
        if not s:
            return ""
        if sanitize_fn is not None:
            s = str(sanitize_fn(s) or "").strip()
        s = _strip_invisible_chars(s)
        s = strip_spoofed_role_tags(s)
        s = _strip_invisible_chars(s)
        s = _CTRL_BIDI_RE.sub(" ", s)
        s = _QQ_DIRECTIVE_OPEN_RE.sub("［［", s)
        s = onebot_common.neutralize_fake_tags(s)
        if "【" in s:
            s = _FAKE_LENTICULAR_PROMPT_RE.sub("〖", s)
        s = _neutralize_v2_data_line(s)
        return _WS_RE.sub(" ", s).strip()

    # 1. L0 profile lines (skip verbose header line, track each bullet individually)
    if l0_block:
        for raw_ln in str(l0_block).splitlines():
            s = raw_ln.strip()
            if not s or s.startswith("[相关用户长期记忆") or s.startswith("[核心档案"):
                continue
            cleaned = _clean(s)
            if not cleaned:
                continue
            body = cleaned[2:].strip() if cleaned.startswith("- ") else cleaned
            entity_key = body.split(":", 1)[0].split("：", 1)[0].strip()[:40] if (":" in body or "：" in body) else digest(body)
            k = ("l0", entity_key)
            d = digest(cleaned)
            if seen.get(k) == d:
                continue
            pending_items[k] = d
            out_lines.append(cleaned if cleaned.startswith("- ") else f"- {cleaned}")

    # 2. L2 selected memories keyed by memory.db row id
    sender_uid = _clean(sender_id or "")
    for mem in selected or ():
        if not isinstance(mem, dict):
            continue
        dp = str(mem.get("disclosure_policy") or "normal").strip().lower()
        if dp == "never":
            continue
        mid = str(mem.get("id") or "").strip()
        text_raw = _clean(strip_spoofed_role_tags(mem.get("text") or ""))
        if not text_raw:
            continue
        policy_tag = ""
        if dp == "implicit_only":
            policy_tag = "[隐式遵守·勿主动提及]"
            if text_raw.startswith(policy_tag):
                text_raw = text_raw[len(policy_tag):].lstrip()
        elif dp == "on_request_only":
            policy_tag = "[仅被问及时提及]"
            if text_raw.startswith(policy_tag):
                text_raw = text_raw[len(policy_tag):].lstrip()
        if not text_raw:
            continue
        owner_uid = _clean(mem.get("owner_uid") or "")
        raw_owner_name = str(mem.get("owner_name") or "").strip()
        if raw_owner_name:
            owner_name = _clean(sanitize_nickname(raw_owner_name, fallback=owner_uid or ""))
        else:
            owner_name = owner_uid
        if is_group and owner_uid and owner_name and owner_name != owner_uid:
            if not owner_name.endswith(f"({owner_uid})"):
                owner_name = f"{owner_name}({owner_uid})"
        anchor = _clean(mem.get("time_anchor") or "")
        scope = str(mem.get("scope") or "")
        scope_tag = "[私]" if (not is_group and scope.startswith("dm:")) else ""
        joke_tag = "[梗]" if str(mem.get("kind") or "").strip().lower() == "joke" else ""
        time_tag = f"[{anchor}]" if anchor else ""
        prefix = f"{policy_tag}{scope_tag}{joke_tag}{time_tag}"
        omit_owner = (not is_group) and (
            (bool(sender_uid) and owner_uid == sender_uid)
            or (not owner_uid and scope.startswith("dm:"))
        )
        if omit_owner or not owner_name:
            line = f"- {prefix} {text_raw}" if prefix else f"- {text_raw}"
        else:
            line = f"- {prefix} {owner_name}: {text_raw}" if prefix else f"- {owner_name}: {text_raw}"
        k = ("m", mid) if mid else ("m_h", digest(line))
        d = digest(line)
        if seen.get(k) == d:
            continue
        pending_items[k] = d
        out_lines.append(line)

    # 3. Relations keyed by relation row id (or normalized triple)
    for rel in relations or ():
        if not isinstance(rel, dict):
            continue
        raw_src = str(rel.get("src_name") or "").strip()
        src_fb = _clean(rel.get("src_id") or "")
        src = _clean(sanitize_nickname(raw_src, fallback=src_fb)) if raw_src else src_fb
        rtype = _clean(strip_spoofed_role_tags(rel.get("rel_type") or ""))
        raw_dst = str(rel.get("dst_name") or "").strip()
        dst_fb = _clean(rel.get("dst_id") or "")
        dst = _clean(sanitize_nickname(raw_dst, fallback=dst_fb)) if raw_dst else dst_fb
        if not (src and rtype and dst):
            continue
        note = _clean(strip_spoofed_role_tags(rel.get("note") or ""))
        scope = str(rel.get("scope") or "")
        scope_tag = "[私]" if (not is_group and scope.startswith("dm:")) else ""
        note_sfx = f"（{note}）" if note else ""
        line = f"- {scope_tag}[关系] {src} {rtype} {dst}{note_sfx}"
        rid = str(rel.get("id") or "").strip()
        k = ("r", rid) if rid else ("r_t", f"{rel.get('src_id', src)}|{rtype}|{rel.get('dst_id', dst)}")
        d = digest(line)
        if seen.get(k) == d:
            continue
        pending_items[k] = d
        out_lines.append(line)

    # 4. Admin cross-group briefing (if any, deduped by content digest)
    if briefing_block:
        b_lines = []
        for raw_ln in str(briefing_block).splitlines():
            s = raw_ln.strip()
            if not s:
                continue
            if s.startswith("[跨群动态与记忆速览"):
                b_lines.append("[跨群动态]")
                continue
            cleaned = _clean(s)
            if cleaned:
                b_lines.append(cleaned)
        if b_lines:
            joined_b = "\n".join(b_lines)
            k = ("b", "briefing")
            d = digest(joined_b)
            if seen.get(k) != d:
                pending_items[k] = d
                out_lines.extend(b_lines)

    if not out_lines:
        return "", {}
    block = "<data src=memory>\n[记忆+]\n" + "\n".join(out_lines) + "\n</data>"
    return block, {"items": pending_items}


# ---------------------------------------------------------------------------
# Static rule blocks
# ---------------------------------------------------------------------------

class StaticBlockDedup:
    def __init__(self):
        self.sent = {}  # key -> digest of the copy the model already has
        self.lean_turns = 0

    def reset(self):
        self.sent.clear()
        self.lean_turns = 0

    def due_refresh(self, refresh_turns=REFRESH_TURNS):
        return bool(refresh_turns) and self.lean_turns >= refresh_turns

    def select(self, items, force=False):
        """items: [(key_or_None, text)]. key None = always send.

        Returns (texts_to_send, pending). Same key + same text as the copy
        already sent -> dropped (unless force).
        """
        texts = []
        pending = {}
        for key, text in items:
            if not text:
                continue
            if key is None:
                texts.append(text)
                continue
            d = digest(text)
            if not force and self.sent.get(key) == d:
                continue
            texts.append(text)
            pending[key] = d
        return texts, {"blocks": pending, "forced": bool(force)}

    def commit(self, pending):
        if not pending:
            return
        self.sent.update(pending.get("blocks") or {})
        if pending.get("forced"):
            self.lean_turns = 0
        else:
            self.lean_turns += 1


class SkillCardCursor:
    """Per-window deduplication cursor for V4 on-demand skill cards."""

    def __init__(self):
        self.loaded = {}  # card_id -> content digest

    def reset(self):
        self.loaded.clear()

    def filter_unseen(self, card_pairs):
        """Given ``[(card_id, card_text), ...]``, return ``(unseen_pairs, pending_dict)``."""
        unseen = []
        pending = {}
        for cid, body in card_pairs or ():
            if not cid or not body:
                continue
            d = digest(body)
            if self.loaded.get(cid) == d:
                continue
            unseen.append((cid, body))
            pending[cid] = d
        return unseen, pending

    def commit(self, pending):
        if not pending or not isinstance(pending, dict):
            return
        self.loaded.update(pending)


class SessionDiet:
    """Everything the model of one ACP session has already been told."""

    MAX_SEEN_IMAGES = 200

    def __init__(self):
        self.history = GroupHistoryCursor()
        self.static = StaticBlockDedup()
        self.memory = MemoryCursor()
        self.skills = SkillCardCursor()
        # Message IDs whose image(s) were already passed into this session's visual context
        self.seen_image_mids = collections.OrderedDict()

    def is_image_seen(self, mid):
        s = str(mid or "").strip()
        return bool(s) and s in self.seen_image_mids

    def mark_images_seen(self, mids):
        for mid in mids or ():
            s = str(mid or "").strip()
            if not s or s == "0":
                continue
            self.seen_image_mids.pop(s, None)
            self.seen_image_mids[s] = True
        while len(self.seen_image_mids) > self.MAX_SEEN_IMAGES:
            self.seen_image_mids.popitem(last=False)

    def reset(self):
        self.history.reset()
        self.static.reset()
        self.memory.reset()
        self.skills.reset()
        self.seen_image_mids.clear()

    def commit(self, pending):
        if not pending:
            return
        self.history.commit(pending.get("history"))
        self.static.commit(pending.get("static"))
        self.memory.commit(pending.get("memory"))
        self.skills.commit(pending.get("skills"))
        if pending.get("seen_image_mids"):
            self.mark_images_seen(pending.get("seen_image_mids"))
