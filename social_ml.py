"""Local, scope-isolated style retrieval and online social classifiers."""
from __future__ import annotations

from collections import Counter
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path
import re
import sqlite3
import time
import unicodedata

from memory_engine import quality_gate

_DATA_DIR = Path(__file__).resolve().parent / "data"
_CN_TZ = timezone(timedelta(hours=8))
_SCOPE_RE = re.compile(r"(?:g|dm):[0-9]+")
_MARKUP_RE = re.compile(r"https?://[^\s<>\[\]「」]+|\[CQ:[^\]]*\]|\[\[[^\n]*?\]\]", re.I)
_WORD_RUN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]+|[a-z0-9]+")
_CONTROL_REPLY_RE = re.compile(r"\b(?:NO_REPLY|FOLLOW_REPEAT)\b", re.I)
_NEGATIVE_FEEDBACK_RE = re.compile(r"闭嘴|好尬|太\s*AI|人工智障|答非所问|别插嘴|吵死了|说啥呢", re.I)
_QUESTION_RE = re.compile(r"[?？]|怎么|咋|如何|为什么|为啥|哪[个里]|谁知道|能不能|可不可以|有没有|求助|请问")
_MEME_RE = re.compile(r"哈哈|草|离谱|抽象|绷不住|笑死|逆天|量大管饱|什么鬼|懂的都懂|\b(?:flag|ai|gpt|codex|deepseek|gemini|claude|qwen)\b", re.I)
PENDING_FEEDBACK_SECS = 90

_SCHEMA = """
CREATE TABLE IF NOT EXISTS style_exemplars (
    id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL,
    user_text TEXT NOT NULL, bot_reply TEXT NOT NULL, tokens_json TEXT NOT NULL,
    reward REAL NOT NULL DEFAULT 1.0, use_count INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
    UNIQUE(scope, user_text, bot_reply)
);
CREATE INDEX IF NOT EXISTS idx_social_style_reward ON style_exemplars(scope, reward, updated_at);
CREATE TABLE IF NOT EXISTS room_model_weights (
    scope TEXT NOT NULL, feature TEXT NOT NULL, weight REAL NOT NULL,
    samples INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL,
    PRIMARY KEY(scope, feature)
);
CREATE TABLE IF NOT EXISTS emotion_nb_counts (
    label TEXT NOT NULL, token TEXT NOT NULL, count REAL NOT NULL,
    PRIMARY KEY(label, token)
);
CREATE TABLE IF NOT EXISTS ml_meta (
    key TEXT PRIMARY KEY, val TEXT NOT NULL, updated_at INTEGER NOT NULL
);
PRAGMA user_version = 1;
"""


def _ts(now_ts):
    return int(time.time()) if now_ts is None else int(now_ts)


def _chat_scope(scope):
    return isinstance(scope, str) and _SCOPE_RE.fullmatch(scope) is not None


@contextmanager
def _connection(db_path):
    path = Path(db_path) if db_path is not None else _DATA_DIR / "social_ml.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(path), timeout=2.0)) as conn:
        conn.row_factory = sqlite3.Row
        if conn.execute("PRAGMA user_version").fetchone()[0] == 0:
            for attempt in range(3):
                try:
                    conn.execute("PRAGMA journal_mode=WAL").fetchone()
                    conn.executescript(_SCHEMA)
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc).lower() or attempt == 2:
                        raise
                    time.sleep(0.02 * (attempt + 1))
        yield conn


@contextmanager
def _write(db_path):
    with _connection(db_path) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        yield conn


def _clean(text):
    return _MARKUP_RE.sub(" ", unicodedata.normalize("NFKC", str(text or "")))


def _word_runs(text):
    return _WORD_RUN_RE.findall(_clean(text).lower())


def _chinese(run):
    return ord(run[0]) >= 0x3400


def extract_ml_tokens(text: str, *, db_path: str | Path | None = None, now_ts: int | None = None) -> list[str]:
    """Return up to 64 word and Chinese character n-gram features."""
    runs = _word_runs(text)
    short = sum(len(run) for run in runs) <= 28
    tokens = []
    for run in runs:
        if _chinese(run):
            tokens.extend(run[i:i + 2] for i in range(len(run) - 1))
            if short or len(run) == 1:
                tokens.extend(run)
        else:
            tokens.append(run)
        if len(tokens) >= 64:
            break
    return tokens[:64]


def _style_text(text, max_len):
    raw = str(text or "").strip()
    if (not raw or len(raw) > max_len or "\x60" * 3 in raw or "~~~" in raw
            or _CONTROL_REPLY_RE.search(raw) or quality_gate.is_sensitive(raw)
            or quality_gate.is_sensitive(unicodedata.normalize("NFKC", raw))):
        return ""
    cleaned = quality_gate.sanitize_prompt_singleline(_clean(raw))
    return cleaned if cleaned and not _CONTROL_REPLY_RE.search(cleaned) else ""


def _style_pair(user_text, bot_reply):
    return _style_text(user_text, 90), _style_text(bot_reply, 75)


def _record_style(conn, scope, user_text, bot_reply, reward, now):
    tokens = extract_ml_tokens(user_text)
    if not tokens or not bot_reply:
        return False
    reward = max(0.0, min(5.0, float(reward)))
    conn.execute(
        """INSERT INTO style_exemplars(scope,user_text,bot_reply,tokens_json,reward,created_at,updated_at)
           VALUES(?,?,?,?,?,?,?)
           ON CONFLICT(scope,user_text,bot_reply) DO UPDATE SET
           reward = min(5.0, style_exemplars.reward + excluded.reward * 0.25),
           tokens_json = excluded.tokens_json, updated_at = excluded.updated_at""",
        (scope, user_text, bot_reply, json.dumps(tokens, ensure_ascii=False), reward, now, now),
    )
    conn.execute(
        """DELETE FROM style_exemplars WHERE scope = ? AND id IN (
           SELECT id FROM style_exemplars WHERE scope = ?
           ORDER BY reward DESC, updated_at DESC, id DESC LIMIT -1 OFFSET 200)""",
        (scope, scope),
    )
    return True


def record_style_exemplar(scope, user_text, bot_reply, *, reward=1.2, db_path: str | Path | None = None, now_ts: int | None = None):
    user_text, bot_reply = _style_pair(user_text, bot_reply)
    if not _chat_scope(scope) or not user_text or not bot_reply:
        return False
    with _write(db_path) as conn:
        return _record_style(conn, scope, user_text, bot_reply, reward, _ts(now_ts))


def _tfidf(tokens, idf):
    return {token: (1.0 + math.log(count)) * idf[token]
            for token, count in Counter(tokens).items() if token in idf}


def _cosine(vector, query, query_norm):
    norm = math.sqrt(sum(value * value for value in vector.values()))
    return (sum(value * query.get(token, 0.0) for token, value in vector.items())
            / (norm * query_norm)) if norm and query_norm else 0.0


def retrieve_style_exemplars(scope, query, *, limit=2, min_sim=0.08, db_path: str | Path | None = None, now_ts: int | None = None):
    tokens = extract_ml_tokens(query)
    if not _chat_scope(scope) or not tokens or limit <= 0:
        return []
    with _connection(db_path) as conn:
        rows = conn.execute(
            """SELECT id,user_text,bot_reply,tokens_json,reward,updated_at
               FROM style_exemplars WHERE scope = ? AND reward >= 0.4""", (scope,),
        ).fetchall()
        examples = [(dict(row), json.loads(row["tokens_json"])) for row in rows]
        df = Counter(token for _, words in examples for token in set(words))
        idf = {token: 1.0 + math.log((len(examples) + 1) / (df[token] + 1))
               for token in df.keys() | set(tokens)}
        query_vec = _tfidf(tokens, idf)
        query_norm = math.sqrt(sum(v * v for v in query_vec.values()))
        ranked = []
        for row, words in examples:
            sim = _cosine(_tfidf(words, idf), query_vec, query_norm)
            if sim >= min_sim:
                row.pop("tokens_json")
                row.update(sim=sim, score=0.72 * sim + 0.28 * min(1.0, row["reward"] / 3.0))
                ranked.append(row)
        ranked.sort(key=lambda row: (-row["score"], -row["updated_at"], -row["id"]))
        selected = ranked[:limit]
        if selected:
            with conn:
                conn.executemany(
                    "UPDATE style_exemplars SET use_count = use_count + 1 WHERE scope = ? AND id = ?",
                    [(scope, row["id"]) for row in selected],
                )
        return selected


def build_style_fewshot_block(scope, query, *, limit=2, min_sim=0.08, db_path: str | Path | None = None, now_ts: int | None = None):
    samples = retrieve_style_exemplars(scope, query, limit=min(3, limit), min_sim=min_sim,
                                       db_path=db_path, now_ts=now_ts)
    if not samples:
        return ""
    label = "本群高光语感参考" if scope.startswith("g:") else "本私聊高光语感参考"
    prefix = f"[{label}（仅参考短句节奏与口吻，勿照抄原句）: "
    template = "群友「{}」→「{}」" if scope.startswith("g:") else "对方「{}」→「{}」"
    per_field = (240 - len(prefix) - len(samples) * (len(template.format("", "")) + 1)) // (2 * len(samples))
    escape = str.maketrans("「」[]；", "『』［］，")
    lines = [template.format(row["user_text"].translate(escape)[:per_field],
                             row["bot_reply"].translate(escape)[:per_field]) for row in samples]
    return prefix + "；".join(lines) + "]"


_ROOM_PRIOR_WEIGHTS = {
    "bias": -0.15, "has_question": 0.85, "has_meme": 0.90, "has_image": 0.65,
    "len_short": 0.35, "len_long": -0.45, "fresh_after_bot": 0.40, "long_quiet": 0.10,
    "sender_familiar": 0.30, "recent_velocity": 0.20, "late_night": -0.35,
}
_BUCKET_FEATURES = {f"bg:{i}" for i in range(64)}


def extract_room_features(user_text, *, is_image=False, recent_msg_count=0,
                          secs_since_bot_spoke=300.0, sender_affinity=0, hour_cn=14,
                          db_path: str | Path | None = None, now_ts: int | None = None) -> dict[str, float]:
    clean = _clean(user_text).strip()
    features = {
        "bias": 1.0,
        "len_short": float(4 <= len(clean) <= 28),
        "len_long": float(len(clean) > 60),
        "has_question": float(bool(_QUESTION_RE.search(clean))),
        "has_meme": float(bool(_MEME_RE.search(clean))),
        "has_image": float(bool(is_image)),
        "recent_velocity": min(1.0, max(0.0, recent_msg_count / 10.0)),
        "fresh_after_bot": float(secs_since_bot_spoke <= 120.0),
        "long_quiet": float(secs_since_bot_spoke >= 600.0),
        "sender_familiar": max(0.0, min(1.0, sender_affinity / 40.0)),
        "late_night": float(1 <= hour_cn <= 5),
    }
    buckets = set()
    for run in _word_runs(clean):
        if not _chinese(run):
            continue
        for i in range(len(run) - 1):
            bg = run[i:i + 2]
            bucket = int.from_bytes(hashlib.sha1(bg.encode("utf-8")).digest(), "big") % 64
            buckets.add(bucket)
            if len(buckets) == 8:
                break
        if len(buckets) == 8:
            break
    features.update((f"bg:{bucket}", 0.25) for bucket in sorted(buckets))
    return features


def _valid_features(features):
    clean = {key: max(0.0, min(1.0, float(value))) for key, value in (features or {}).items()
             if (key in _ROOM_PRIOR_WEIGHTS or key in _BUCKET_FEATURES) and math.isfinite(float(value))}
    clean["bias"] = 1.0
    return clean


def _room_weights(conn, scope):
    rows = conn.execute("SELECT feature,weight,samples FROM room_model_weights WHERE scope = ?", (scope,))
    weights = {row["feature"]: (row["weight"], row["samples"]) for row in rows}
    return weights, weights.get("bias", (0.0, 0))[1]


def _sigmoid(value):
    return 1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, value))))


def _logit(features, weights):
    return sum(val * (_ROOM_PRIOR_WEIGHTS.get(key, 0.0) + weights.get(key, 0.0))
               for key, val in features.items())


def predict_speak_willingness(scope, features, *, db_path: str | Path | None = None, now_ts: int | None = None):
    feats = _valid_features(features)
    weights = {}
    samples = 0
    if scope == "global" or _chat_scope(scope):
        with _connection(db_path) as conn, conn:
            conn.execute("BEGIN")
            local, samples = _room_weights(conn, scope)
            if scope.startswith("dm:") or scope == "global":
                weights = {key: val[0] for key, val in local.items()}
            else:
                shared, _ = _room_weights(conn, "global")
                weights = {key: shared.get(key, (0.0, 0))[0] for key in _ROOM_PRIOR_WEIGHTS}
                if samples >= 8:
                    weights = {key: 0.65 * local.get(key, (0.0, 0))[0] + 0.35 * weights.get(key, 0.0)
                               for key in _ROOM_PRIOR_WEIGHTS.keys() | local.keys()}
    z = _logit(feats, weights)
    return {"prob": _sigmoid(z), "logit": z, "scope_samples": samples}


def _update_weights(conn, scope, features, label, lr, l2, sample_weight, now):
    old, _ = _room_weights(conn, scope)
    raw = {key: data[0] for key, data in old.items()}
    error = label - _sigmoid(_logit(features, raw))
    updates = []
    for key in raw.keys() | {key for key, val in features.items() if val}:
        value = features.get(key, 0.0)
        weight, samples = old.get(key, (0.0, 0))
        step = sample_weight * error * value - l2 * weight
        updates.append((scope, key, max(-3.5, min(3.5, weight + lr * step)),
                        samples + int(value != 0.0), now))
    conn.executemany(
        """INSERT INTO room_model_weights(scope,feature,weight,samples,updated_at) VALUES(?,?,?,?,?)
           ON CONFLICT(scope,feature) DO UPDATE SET weight=excluded.weight,
           samples=excluded.samples, updated_at=excluded.updated_at""", updates,
    )


def _update_room(conn, scope, features, label, lr, l2, sample_weight, now):
    shared = {key: value for key, value in features.items() if key in _ROOM_PRIOR_WEIGHTS}
    if scope != "global":
        _update_weights(conn, scope, features, label, lr, l2, sample_weight, now)
    # Cross-room learning shares only coarse indicators. DMs never train the shared model.
    if scope == "global" or scope.startswith("g:"):
        _update_weights(conn, "global", shared, label, lr if scope == "global" else lr * 0.5,
                        l2, sample_weight, now)


def update_room_classifier(scope, features, label, *, lr=0.08, l2=0.005, sample_weight=1.0,
                           db_path: str | Path | None = None, now_ts: int | None = None):
    if not (_chat_scope(scope) or scope == "global"):
        return False
    if not 0 <= float(label) <= 1:
        raise ValueError("label must be between 0 and 1")
    with _write(db_path) as conn:
        _update_room(conn, scope, _valid_features(features), float(label), lr, l2, sample_weight, _ts(now_ts))
    return True


def _put_meta(conn, key, value, now):
    conn.execute(
        """INSERT INTO ml_meta(key,val,updated_at) VALUES(?,?,?)
           ON CONFLICT(key) DO UPDATE SET val=excluded.val, updated_at=excluded.updated_at""",
        (key, value, now),
    )


def _take_feedback(conn, scope, feedback, now, *, learn_style, learn_room):
    key = f"pending:{scope}"
    row = conn.execute("SELECT val,updated_at FROM ml_meta WHERE key = ?", (key,)).fetchone()
    if not row or now < row["updated_at"]:
        return False
    expired = now - row["updated_at"] > PENDING_FEEDBACK_SECS
    if feedback is None and not expired:
        return False
    pending = json.loads(row["val"])
    conn.execute("DELETE FROM ml_meta WHERE key = ?", (key,))
    if not expired and learn_style and pending["learn_style"] and pending["user_text"] and pending["bot_reply"]:
        user, reply = pending["user_text"], pending["bot_reply"]
        if feedback:
            _record_style(conn, scope, user, reply, 1.5, now)
        else:
            conn.execute(
                """UPDATE style_exemplars SET reward=max(0.0,reward-1.0), updated_at=?
                   WHERE scope=? AND user_text=? AND bot_reply=?""",
                (now, scope, user, reply),
            )
    if pending["is_ambient"] and learn_room and pending["learn_room"]:
        _update_room(conn, scope, pending["features"], float(not expired and feedback),
                     0.08, 0.005, 0.7 if expired else 1.0, now)
    return True


def register_pending_bot_turn(scope, user_text, bot_reply, features=None, *, is_ambient=False,
                              affinity_delta=0, learn_style=True, learn_room=True,
                              db_path: str | Path | None = None, now_ts: int | None = None):
    if not _chat_scope(scope) or not str(bot_reply or "").strip():
        return False
    if _CONTROL_REPLY_RE.search(str(bot_reply)):
        return False
    user, reply = _style_pair(user_text, bot_reply) if learn_style else ("", "")
    if not (user and reply) and not (is_ambient and learn_room):
        return False
    now = _ts(now_ts)
    pending = {"user_text": user, "bot_reply": reply, "features": _valid_features(features),
               "is_ambient": bool(is_ambient), "learn_style": learn_style, "learn_room": learn_room}
    with _write(db_path) as conn:
        _take_feedback(conn, scope, None, now, learn_style=learn_style, learn_room=learn_room)
        current = conn.execute("SELECT updated_at FROM ml_meta WHERE key=?", (f"pending:{scope}",)).fetchone()
        if current and current["updated_at"] > now:
            return False
        if learn_style and affinity_delta > 0 and user and reply:
            _record_style(conn, scope, user, reply, 1.6, now)
        _put_meta(conn, f"pending:{scope}", json.dumps(pending, ensure_ascii=False), now)
    return True


def observe_inbound_interaction(scope, user_text="", *, is_followup=True, replied_to_bot=False,
                                mentioned_bot=False, learn_style=True, learn_room=True,
                                db_path: str | Path | None = None, now_ts: int | None = None):
    if not _chat_scope(scope) or not (learn_style or learn_room):
        return False
    text = _clean(user_text).strip()
    feedback = False if _NEGATIVE_FEEDBACK_RE.search(text) else None
    if feedback is None and (replied_to_bot or mentioned_bot or (is_followup and text)):
        feedback = True
    with _write(db_path) as conn:
        return _take_feedback(conn, scope, feedback, _ts(now_ts), learn_style=learn_style, learn_room=learn_room)


def _read_bootstrap_rows(path, query, params=()):
    source = Path(path).resolve()
    if not source.is_file():
        return []
    try:
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=2.0)) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(row) for row in conn.execute(query, params)]
    except sqlite3.Error:
        # A missing table, an older schema or an unavailable database is a valid cold start.
        return []


def _runtime_training_rows(path):
    # Token records know the actual chat, sender and dispatch type. Do not infer a match
    # across groups, or guess who triggered an outbound message from mere adjacency.
    return _read_bootstrap_rows(path, """
        SELECT 'g:' || t.group_id AS chat_key, t.ts AS created_at, t.is_ambient, t.is_silent,
               inbound.text AS user_text, inbound.has_image AS image_count,
               outbound.text AS final_output, outbound.id AS output_id
          FROM (SELECT * FROM token_events
                 WHERE source = 'chat' AND chat_type = 'group' AND group_id <> ''
                 ORDER BY id DESC LIMIT 300) AS t
          JOIN messages AS inbound ON inbound.id = (
                SELECT id FROM messages WHERE chat_key = 'g:' || t.group_id
                 AND is_bot = 0 AND user_id = t.sender_id AND ts BETWEEN t.ts - 180 AND t.ts
                 ORDER BY ts DESC, id DESC LIMIT 1)
          LEFT JOIN messages AS outbound ON outbound.id = (
                SELECT id FROM messages WHERE chat_key = 'g:' || t.group_id
                 AND is_bot = 1 AND ts BETWEEN inbound.ts AND CAST(t.ts AS INTEGER)
                 ORDER BY ts DESC, id DESC LIMIT 1)
         ORDER BY t.id DESC
    """)


def bootstrap_from_diagnostics(diag_db_path=None, *, runtime_db_path=None,
                               db_path: str | Path | None = None, now_ts: int | None = None):
    """Seed a new ML store once per available source, without mutating runtime or diagnostic DBs."""
    from turn_diagnostics import resolve_db_path

    diag_marker, runtime_marker = "bootstrapped_diag_v1", "bootstrapped_runtime_v2"
    with _connection(db_path) as conn:
        completed = {row[0] for row in conn.execute(
            "SELECT key FROM ml_meta WHERE key IN (?, ?)", (diag_marker, runtime_marker)
        )}
    diag_path = resolve_db_path(diag_db_path)
    diagnostic_rows = (
        _read_bootstrap_rows(diag_path, "SELECT * FROM turn_logs ORDER BY id DESC LIMIT 300")
        if diag_marker not in completed else []
    )
    runtime_rows = _runtime_training_rows(runtime_db_path) if runtime_db_path and runtime_marker not in completed else []
    if not diagnostic_rows and not runtime_rows:
        return 0
    diag_boundary = {}
    if runtime_rows:
        for row in _read_bootstrap_rows(diag_path, "SELECT chat_key, MIN(created_at) AS ts FROM turn_logs GROUP BY chat_key"):
            diag_boundary[row["chat_key"]] = row["ts"]

    def train(conn, rows, now):
        count, seen_outputs = 0, set()
        for row in reversed(rows):
            scope = row.get("chat_key")
            wake = str(row.get("wakeup_reason") or "")
            if not _chat_scope(scope) or "任务" in wake:
                continue
            user, reply = _style_pair(row.get("user_text"), row.get("final_output"))
            silent = bool(row.get("is_silent"))
            output_id = row.get("output_id")
            if output_id is not None:
                if output_id in seen_outputs:
                    continue
                seen_outputs.add(output_id)
            if not silent and user and reply:
                count += _record_style(conn, scope, user, reply, 1.2, now)
            ambient = bool(row.get("is_ambient")) or wake in ("群聊潜水监听", "ambient", "ambient_pass")
            if not wake and row.get("actor_role") == "autonomous":
                ambient = True
            if scope.startswith("g:") and ambient and (silent or reply):
                hour = datetime.fromtimestamp(int(row.get("created_at") or now), _CN_TZ).hour
                features = extract_room_features(row.get("user_text"), is_image=bool(row.get("image_count")), hour_cn=hour)
                _update_room(conn, scope, features, float(not silent), 0.08, 0.005, 1.0, now)
        return count

    now = _ts(now_ts)
    count = 0
    with _write(db_path) as conn:
        for marker, rows in (
            (diag_marker, diagnostic_rows),
            (runtime_marker, [r for r in runtime_rows if r["created_at"] < diag_boundary.get(r["chat_key"], float("inf"))]),
        ):
            if rows and not conn.execute("SELECT 1 FROM ml_meta WHERE key = ?", (marker,)).fetchone():
                trained = train(conn, rows, now)
                count += trained
                _put_meta(conn, marker, str(trained), now)
    return count


_EMOTION_SEED_CORPUS = {
    "distress": (
        "算了无所谓吧", "没事啦习惯了", "一个人待着挺好", "不想说话", "最近什么都不顺",
        "反正也没人想听", "算了不提了", "不用管我过会儿就好了", "也没关系我都习惯了",
        "没什么想说的就这样吧", "忽然觉得挺没意思的", "今天只想一个人待一会",
        "说了也没什么用", "最近做什么都提不起劲", "累得什么也不想做",
        "算了我没什么可期待的", "心里空落落的", "最近总觉得自己什么都做不好",
        "反正没人会在乎", "有点想哭但也不知道为什么",
    ),
    "sarcasm": (
        "你可真聪明啊", "谢谢您勒", "那你很棒棒哦", "行吧你说的都对", "真是大聪明", "就这啊",
        "您可真会说话", "那还真得谢谢您勒", "好好好都是我的错", "你可真有本事",
        "您真是个天才呢", "可把你能坏了", "好一个绝妙主意啊", "可真要谢谢您勒",
        "真厉害这都能弄反", "懂了您说啥就是啥", "就这还有脸吹", "您真会安排人",
        "真不愧是你这都行", "那可太谢谢你了哈",
    ),
    "praise": (
        "你也太可爱了吧", "好想摸摸你的头", "来贴贴抱抱", "今天也最喜欢你啦", "你真靠谱",
        "做得太好了给你鼓掌", "你这句话说得好温柔", "反应好快你好厉害", "这张图画得真漂亮",
        "夸夸这么认真的你", "好乖好乖给你摸头", "宝贝让我贴一下", "我真的很喜欢你这样",
        "你这个解释太清楚了", "你真聪明", "你真聪明一下就解出来了", "好可爱忍不住想夸",
        "过来抱一抱你", "你回答得又快又准", "喜欢你认真解释的样子",
    ),
    "coax": (
        "我刚才说重了你别往心里去", "对不起我不该那样说", "刚刚逗你呢抱歉",
        "给你带了小鱼干消消气", "摸摸不气了好不好", "是我不好给你顺毛",
        "刚说错话了原谅我吧", "来给你开个罐头", "给你投喂一点零食",
        "我把好吃的留给你别难过", "别生我气好不好", "刚才我太冲了我道歉",
        "猫条给你我们和好吧", "刚才开玩笑过火了", "给你递杯热水慢慢缓缓",
        "回来吧我来哄哄你", "我真的知道错啦", "你不舒服的话我陪着你",
        "刚刚没顾及你的感受", "我认错别委屈了",
    ),
    "tease": (
        "笨猫你又犯傻啦", "臭猫偷吃被抓到了吧", "大肥龙又在打滚", "你这个小笨蛋",
        "就你这点出息", "坏猫又来捣乱", "傻猫看你还嘚瑟", "你这小坏蛋",
        "小狗脑袋瓜转得真慢", "臭家伙被我发现了", "你个笨蛋居然信了",
        "你就是一只呆头龙", "别嘚瑟傻乎乎的", "笨猫再戳你一下",
        "小傻子还挺得意", "肥龙的短腿跑不快吧", "你怎么又迷路了笨猫",
        "真笨还说自己不会迷路", "这只猫也太呆了", "臭屁小龙又开始吹了",
    ),
    "excitement": (
        "太好了我终于通过啦", "好消息我今天中奖啦", "考试过了我超开心", "啊啊啊终于抢到了",
        "我被录取啦我要出去庆祝", "刚刚拿下了第一名", "太兴奋了等不及告诉你",
        "我终于收到好消息了", "成功了成功了", "好耶我们总算赢了",
        "期待这么久的东西终于到了", "高兴到想跳起来", "我终于写完啦耶",
        "今天运气真好抽中了", "快来听我报喜", "啊啊啊我真的做到了",
        "刚刚通过面试太开心了", "激动到手还在抖", "终于上岸了想庆祝一下",
        "这可真是个大惊喜",
    ),
    "neutral": (
        "Python怎么装到电脑上", "怎么安装Python环境", "下午记得去取快递", "我下午去拿一下快递",
        "刚才看了眼窗外", "我晚点再回来", "你吃饭了吗", "今天打算几点出门",
        "现在外面下雨吗", "谢谢你", "谢谢你帮我", "明天有时间吗",
        "这份文件放在哪个目录", "Java运行时找不到类怎么办", "这个函数怎么写返回值",
        "Windows怎么更新驱动程序", "为什么运行脚本提示找不到模块", "帮我看一下这一段代码",
        "终端怎么安装依赖", "这是什么报错怎么解决", "这个版本支持什么功能", "知道了谢谢",
        "稍等一下我查一下", "谢谢您", "你说的是哪个文件", "谢谢您帮忙",
        "谢谢您解释", "非常谢谢您", "好的谢谢您", "我回来了",
    ),
}
_EMOTION_LABELS = tuple(_EMOTION_SEED_CORPUS)
_MOOD_LABELS = {
    "心疼共情": "distress", "委屈": "sarcasm", "害羞": "praise", "得意": "praise",
    "炸毛": "tease", "开心": "excitement", "平静": "neutral", "困倦": "neutral", "好奇": "neutral", "顺毛": "coax",
}


def _emotion_tokens(text):
    tokens = []
    for run in _word_runs(text):
        if _chinese(run):
            for n in (3, 2, 1):
                tokens.extend(run[i:i + n] for i in range(len(run) - n + 1))
        else:
            tokens.append(run)
        if len(tokens) >= 192:
            break
    return tokens[:192]


@lru_cache(maxsize=1)
def _emotion_seeds():
    return {label: Counter(token for line in examples for token in _emotion_tokens(line))
            for label, examples in _EMOTION_SEED_CORPUS.items()}


def _emotion_db_labels(scope):
    # No live chat consults another chat's online counts or the standalone model.
    return {label: f"{scope}/{label}" if scope else label for label in _EMOTION_LABELS}


def _neutral_result():
    probs = {label: float(label == "neutral") for label in _EMOTION_LABELS}
    return {"label": "neutral", "confidence": 1.0, "margin": 1.0, "probs": probs}


def classify_emotion_ml(text, *, scope=None, db_path: str | Path | None = None, now_ts: int | None = None):
    tokens = Counter(_emotion_tokens(text))
    if not tokens or (scope is not None and not _chat_scope(scope)):
        return _neutral_result()
    seeds = _emotion_seeds()
    learned = {label: Counter() for label in _EMOTION_LABELS}
    storage_labels = {value: label for label, value in _emotion_db_labels(scope).items()}
    placeholders = ",".join("?" for _ in storage_labels)
    with _connection(db_path) as conn:
        rows = conn.execute(
            f"SELECT label,token,count FROM emotion_nb_counts WHERE label IN ({placeholders})",
            tuple(storage_labels),
        )
        for row in rows:
            learned[storage_labels[row["label"]]][row["token"]] = row["count"]
    vocab = set().union(*(seeds[label].keys() | learned[label].keys() for label in _EMOTION_LABELS))
    known = [(token, count) for token, count in tokens.items() if token in vocab]
    if not known:
        return _neutral_result()
    logits = {}
    for label in _EMOTION_LABELS:
        prior = len(_EMOTION_SEED_CORPUS[label]) * (2.0 if label == "neutral" else 1.0)
        total = sum(seeds[label].values()) + sum(learned[label].values()) + len(vocab)
        logits[label] = math.log(prior) + sum(
            count * math.log((1.0 + seeds[label][token] + learned[label][token]) / total)
            for token, count in known
        )
    baseline = max(logits.values())
    weights = {label: math.exp((score - baseline) / 1.35) for label, score in logits.items()}
    total = sum(weights.values())
    probs = {label: weight / total for label, weight in weights.items()}
    best, second = sorted(probs, key=probs.get, reverse=True)[:2]
    return {"label": best, "confidence": probs[best], "margin": probs[best] - probs[second], "probs": probs}


def learn_emotion_from_llm(user_text, llm_mood, *, affinity_delta=0, scope=None, db_path: str | Path | None = None, now_ts: int | None = None):
    raw = str(user_text or "").strip()
    mood = str(llm_mood or "").strip().lower()
    label = mood if mood in _EMOTION_LABELS else _MOOD_LABELS.get(mood)
    if (not label or not raw or len(raw) > 90 or "\x60" * 3 in raw or _CONTROL_REPLY_RE.search(raw)
            or quality_gate.is_sensitive(raw) or quality_gate.is_sensitive(unicodedata.normalize("NFKC", raw))
            or (scope is not None and not _chat_scope(scope))):
        return False
    tokens = set(_emotion_tokens(raw))
    if not tokens:
        return False
    increment = 1.0 + 0.25 * max(0, min(2, int(affinity_delta)))
    stored_label = _emotion_db_labels(scope)[label]
    with _write(db_path) as conn:
        conn.executemany(
            """INSERT INTO emotion_nb_counts(label,token,count) VALUES(?,?,?)
               ON CONFLICT(label,token) DO UPDATE SET count=min(30.0,emotion_nb_counts.count+excluded.count)""",
            [(stored_label, token, increment) for token in sorted(tokens)],
        )
    return True

