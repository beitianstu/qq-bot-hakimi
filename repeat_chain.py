"""Repeat chains (复读) shared by onebot-ws-guard.py and agy-acp-wrapper.py.

When enough group members post the same message back to back, ws-guard hands
that message to the model (skipping the usual lurking pace), the wrapper tells
the model the group is repeating, and the model decides: reply with exactly
FOLLOW_TOKEN to join in, or NO_REPLY. ws-guard then swaps the token for an
exact copy of the repeated message (text, QQ face or sticker), so the model
never has to retype it and can't alter it.
"""

import os
import re

import bot_env  # noqa: F401  (loads bot.env before any setting is read)
from bot_core import safe_primitives as _safe_primitives
from bot_core import text_sanitize as _text_sanitize

try:
    from hakimi.infra import env as _hakimi_env
except Exception:
    _hakimi_env = None


def _flag(name, default):
    live = _hakimi_env.snapshot_env() if _hakimi_env is not None else bot_env._live_env()
    raw = live.get(name)
    if raw is None:
        raw = str(default)
    return str(raw).strip().lower() not in ("", "0", "false", "no", "off")


def _words(name, default=""):
    live = _hakimi_env.snapshot_env() if _hakimi_env is not None else bot_env._live_env()
    raw = live.get(name)
    if raw is None:
        raw = default
    return [x.strip().lower() for x in str(raw).split(",") if x.strip()]


ENABLED = _flag("REPEAT_CHAIN_ENABLED", "1" if _flag("REPEAT_ENABLED", "1") else "0")
# Offer the chain to the model once this many identical messages are in a row
MIN_COUNT = _safe_primitives.env_int(
    "REPEAT_CHAIN_MIN_COUNT",
    _safe_primitives.env_int("REPEAT_MIN_COUNT", 2, min_val=2),
    min_val=2,
)
# Two identical messages further apart than this don't continue a chain
WINDOW_SECS = _safe_primitives.env_float(
    "REPEAT_CHAIN_WINDOW_SECS",
    _safe_primitives.env_float("REPEAT_WINDOW_SECS", 180.0, min_val=1.0),
    min_val=1.0,
)
# At most one offer per group in this many seconds
COOLDOWN_SECS = max(0.0, bot_env.float_env("REPEAT_COOLDOWN_SECS", 60.0))
# Only text up to this many characters
MAX_CHARS = max(1, bot_env.int_env("REPEAT_MAX_CHARS", 60))
# Ordinary photos (not stickers) can be repeated too
PHOTOS = _flag("REPEAT_PHOTOS", "1")
# Never offer text containing any of these words
BLOCK_WORDS = _words("REPEAT_BLOCK_WORDS")

_INIT_ENABLED = ENABLED
_INIT_MIN_COUNT = MIN_COUNT
_INIT_WINDOW_SECS = WINDOW_SECS
_INIT_COOLDOWN_SECS = COOLDOWN_SECS
_INIT_MAX_CHARS = MAX_CHARS
_INIT_PHOTOS = PHOTOS
_INIT_BLOCK_WORDS = list(BLOCK_WORDS)
_STARTUP_ENV = {
    k: os.environ.get(k)
    for k in (
        "REPEAT_CHAIN_ENABLED",
        "REPEAT_ENABLED",
        "REPEAT_CHAIN_MIN_COUNT",
        "REPEAT_MIN_COUNT",
        "REPEAT_CHAIN_WINDOW_SECS",
        "REPEAT_WINDOW_SECS",
        "REPEAT_COOLDOWN_SECS",
        "REPEAT_MAX_CHARS",
        "REPEAT_PHOTOS",
        "REPEAT_BLOCK_WORDS",
        "BOT_CALL_NAMES",
        "BOT_SOFT_CALL_CUES",
    )
}


def _hot_env_raw(*keys):
    """Hot-read setting from live snapshot_env() (bot.env + external env overrides) or modified os.environ."""
    for k in keys:
        v = os.environ.get(k)
        if v is not None and v != _STARTUP_ENV.get(k):
            return v
    try:
        if _hakimi_env is not None:
            env_path = os.environ.get("BOT_ENV_FILE", "").strip() or getattr(bot_env, "ENV_FILE", None)
            fresh = _hakimi_env.snapshot_env(env_path)
        else:
            fresh = bot_env._live_env()
    except Exception:
        try:
            fresh = bot_env._live_env()
        except Exception:
            fresh = {}
    for k in keys:
        v = fresh.get(k)
        if v is not None and str(v).strip() != "":
            return str(v)
    return None


def _get_enabled():
    if ENABLED != _INIT_ENABLED:
        return bool(ENABLED)
    raw = _hot_env_raw("REPEAT_CHAIN_ENABLED", "REPEAT_ENABLED")
    if raw is None:
        return True
    return str(raw).strip().lower() not in ("", "0", "false", "no", "off")


def _get_min_count():
    if MIN_COUNT != _INIT_MIN_COUNT:
        return max(2, int(MIN_COUNT))
    raw = _hot_env_raw("REPEAT_CHAIN_MIN_COUNT", "REPEAT_MIN_COUNT")
    if raw is None:
        return 2
    return _safe_primitives.safe_int(raw, 2, min_val=2)


def _get_window_secs():
    if WINDOW_SECS != _INIT_WINDOW_SECS:
        return max(1.0, float(WINDOW_SECS))
    raw = _hot_env_raw("REPEAT_CHAIN_WINDOW_SECS", "REPEAT_WINDOW_SECS")
    if raw is None:
        return 180.0
    return _safe_primitives.safe_float(raw, 180.0, min_val=1.0)


def _get_max_chars():
    if MAX_CHARS != _INIT_MAX_CHARS:
        return max(1, int(MAX_CHARS))
    raw = _hot_env_raw("REPEAT_MAX_CHARS")
    if raw is None:
        return 60
    return _safe_primitives.safe_int(raw, 60, min_val=1)


def _get_photos():
    if PHOTOS != _INIT_PHOTOS:
        return bool(PHOTOS)
    raw = _hot_env_raw("REPEAT_PHOTOS")
    if raw is None:
        return True
    return str(raw).strip().lower() not in ("", "0", "false", "no", "off")


def _get_block_words():
    if list(BLOCK_WORDS) != _INIT_BLOCK_WORDS:
        return [str(x).strip().lower() for x in BLOCK_WORDS if str(x).strip()]
    raw = _hot_env_raw("REPEAT_BLOCK_WORDS")
    if raw is None:
        return []
    return [x.strip().lower() for x in str(raw).split(",") if x.strip()]


# The model's whole reply when it decides to join the chain
FOLLOW_TOKEN = "FOLLOW_REPEAT"

_DEFAULT_CALL_NAMES = "哈基米,及其猫,机器猫,本猫,紫毛猫,紫发猫"
_DEFAULT_SOFT_CUES = "猫猫,小猫,小紫,紫毛,紫发,那只猫,某猫,咪咪,哈基,及其,猫娘"
_CALL_WORDS = _words("BOT_CALL_NAMES", _DEFAULT_CALL_NAMES) + _words(
    "BOT_SOFT_CALL_CUES", _DEFAULT_SOFT_CUES
)
_INIT_CALL_WORDS = list(_CALL_WORDS)


def _get_call_words():
    if list(_CALL_WORDS) != _INIT_CALL_WORDS:
        return [str(x).strip().lower() for x in _CALL_WORDS if str(x).strip()]
    raw_names = _hot_env_raw("BOT_CALL_NAMES")
    raw_cues = _hot_env_raw("BOT_SOFT_CALL_CUES")
    names = raw_names if raw_names is not None else _DEFAULT_CALL_NAMES
    cues = raw_cues if raw_cues is not None else _DEFAULT_SOFT_CUES
    return [
        x.strip().lower()
        for x in (str(names).split(",") + str(cues).split(","))
        if x.strip()
    ]


_LOW_SIGNAL_RE = re.compile(r"^[\s\.,。，!！~～\-_+=()（）\[\]【】]*$")
_UNSAFE_RE = re.compile(r"https?://|www\.|[@＠]", re.IGNORECASE)
# Long digit runs look like QQ / phone numbers; "666666" style runs are fine
_DIGIT_RUN_RE = re.compile(r"\d{6,}")


def _cq_unescape(text):
    return text.replace("&#91;", "[").replace("&#93;", "]").replace("&#44;", ",").replace("&amp;", "&")


def _text_ok(text):
    if not text or len(text) > _get_max_chars() or text.startswith("/"):
        return False
    if _LOW_SIGNAL_RE.match(text) or _UNSAFE_RE.search(text):
        return False
    if any(len(set(run)) > 1 for run in _DIGIT_RUN_RE.findall(text)):
        return False
    # Never join a repeat chain of internal bot control / silent / thought-leak / directive / upstream-error tokens
    if (
        _text_sanitize.is_control_token_text(text, strict_bleed=True)
        or _text_sanitize.is_upstream_error_text(text)
        or bool(_text_sanitize.QQ_DIRECTIVE_RE.search(text))
    ):
        return False
    low = text.lower()
    # Calling the bot is a normal turn, not a repeat chain
    if any(w in low for w in _get_call_words()):
        return False
    return not any(w in low for w in _get_block_words())


def signature(message):
    """(key, segments_to_send) for a message that can be repeated, else None.

    key compares two messages for "the same content"; segments are an exact copy
    to send. Only text, QQ faces, stickers and photos qualify: anything with an
    @, a reply, a file, voice, card or forward is never repeated.
    """
    if not _get_enabled():
        return None
    if isinstance(message, str):
        if "[CQ:" in message:
            return None
        message = [{"type": "text", "data": {"text": _cq_unescape(message)}}]
    if not isinstance(message, list) or not message:
        return None

    items = []  # [key_part, segment_to_send]
    for seg in message:
        if not isinstance(seg, dict):
            return None
        st = seg.get("type", "")
        dt = seg.get("data") if isinstance(seg.get("data"), dict) else {}
        if st == "text":
            t = str(dt.get("text", ""))
            if items and items[-1][0][0] == "t":
                items[-1][1]["data"]["text"] += t
            else:
                items.append([("t",), {"type": "text", "data": {"text": t}}])
        elif st == "face":
            fid = str(dt.get("id", "")).strip()
            if not fid:
                return None
            items.append([("f", fid), {"type": "face", "data": {"id": fid}}])
        elif st == "mface":
            eid = str(dt.get("emoji_id", "")).strip()
            if not eid or not dt.get("key"):
                return None
            data = {k: dt[k] for k in ("emoji_id", "emoji_package_id", "key", "summary") if k in dt}
            items.append([("m", eid), {"type": "mface", "data": data}])
        elif st == "image":
            summary = str(dt.get("summary") or "").strip()
            is_sticker = str(dt.get("sub_type", "")) == "1" or "表情" in summary
            fname = str(dt.get("file") or "").strip().lower()
            url = str(dt.get("url") or "").strip()
            if not (is_sticker or _get_photos()) or not fname or not url.startswith("http"):
                return None
            data = {"file": url, "sub_type": 1 if is_sticker else 0}
            if summary:
                data["summary"] = summary
            items.append([("s" if is_sticker else "p", fname), {"type": "image", "data": data}])
        else:
            return None

    # Trim outer whitespace so "666 " and "666" count as the same message
    if items and items[0][0][0] == "t":
        items[0][1]["data"]["text"] = items[0][1]["data"]["text"].lstrip()
    if items and items[-1][0][0] == "t":
        items[-1][1]["data"]["text"] = items[-1][1]["data"]["text"].rstrip()
    items = [it for it in items if it[0][0] != "t" or it[1]["data"]["text"]]
    if not items:
        return None

    text = "".join(seg["data"]["text"] for kp, seg in items if kp[0] == "t").strip()
    if text and not _text_ok(text):
        return None
    key = tuple(("t", seg["data"]["text"]) if kp[0] == "t" else kp for kp, seg in items)
    return key, [seg for _, seg in items]


_KIND_LABEL = {"f": "[QQ表情]", "m": "[表情包]", "s": "[表情包]", "p": "[图片]"}


def describe(key):
    """Human-readable form of a chain key, for the model's hint and logs."""
    return "".join(k[1] if k[0] == "t" else _KIND_LABEL.get(k[0], "[表情]") for k in key)


def run_in_history(messages, sender_id, bot_id=""):
    """The repeat run that sender_id's latest message belongs to, from group history.

    messages: NapCat get_group_msg_history list, oldest first. Returns
    {"key", "text", "count", "users", "bot_in_run"} or None. count/users only
    cover people; bot_in_run is True if the bot itself already joined the run.
    """
    if not messages or not sender_id:
        return None
    target = None
    for idx in range(len(messages) - 1, max(-1, len(messages) - 9), -1):
        if str(messages[idx].get("user_id", "")) == str(sender_id):
            target = idx
            break
    if target is None:
        return None
    sig = signature(messages[target].get("message"))
    if not sig:
        return None
    key = sig[0]

    def _norm_ts(raw_t):
        if raw_t is None or isinstance(raw_t, bool):
            return None
        if isinstance(raw_t, str):
            raw_t = raw_t.strip()
            if not raw_t:
                return None
        elif not isinstance(raw_t, (int, float)):
            return None
        try:
            f_t = float(raw_t)
        except (TypeError, ValueError, OverflowError):
            return None
        if f_t != f_t or f_t in (float("inf"), float("-inf")):
            return None
        if 100_000_000_000 <= f_t <= 100_000_000_000_000:
            f_t /= 1000.0
        if f_t <= 0 or f_t > 4_102_444_800:  # > 2100-01-01
            return None
        return f_t

    win_secs = _get_window_secs()

    def same(a, b):
        # b continues a's run: same content, and not too long after it
        sb = signature(messages[b].get("message"))
        if not sb or sb[0] != key:
            return False
        ta, tb = _norm_ts(messages[a].get("time")), _norm_ts(messages[b].get("time"))
        if ta is not None and tb is not None:
            return abs(tb - ta) <= win_secs
        return True

    lo = target
    while lo > 0 and same(lo, lo - 1):
        lo -= 1
    hi = target
    while hi + 1 < len(messages) and same(hi, hi + 1):
        hi += 1

    users, count, bot_in_run = set(), 0, False
    for m in messages[lo:hi + 1]:
        uid = str(m.get("user_id", ""))
        if bot_id and uid == str(bot_id):
            bot_in_run = True
            continue
        count += 1
        users.add(uid)
    return {"key": key, "text": describe(key), "count": count, "users": len(users), "bot_in_run": bot_in_run}


def is_offer(run):
    """True if this run is long enough to ask the model whether to join in."""
    return bool(
        _get_enabled() and run and run["count"] >= _get_min_count() and run["users"] >= 2 and not run["bot_in_run"]
    )
