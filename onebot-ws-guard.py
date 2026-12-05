#!/usr/bin/env python3
"""Local OneBot v11 WebSocket Guard Proxy between cc-connect and NapCat.

Solves cc-connect v1.5.3 busy-queue deadlock & group spam when `require_mention = false`:
1. Per-group in-flight gate: ensures at most 1 message per group is active in
   cc-connect at a time, completely preventing `message queued for busy session`
   and the resulting 15s `send_group_msg` readLoop deadlock!
2. Outbound spam blocker: strips/acks cc-connect's hardcoded busy notice
   ("📬 消息已收到，将在当前任务完成后处理。") so it NEVER leaks into QQ groups.
3. Smart pre-filtering before waking cc-connect:
   - Drops messages from self (`BOT_QQ_ID`) and official/ignored bots (`Q群管家`, etc.).
   - Drops ambient group messages that explicitly `@` someone else without `@`ing us
     (while still letting NapCat keep full group history & recording user memory).
   - While a group is busy: preserves priority queue for direct @/reply/name-calls
     and coalesces rapid-fire ambient chatter to the latest single message.
4. Receives instant turn-completion UDP notifications from `agy-acp-wrapper.py`
   (plus safety TTL fallback) to immediately release per-group busy gates.
5. Long outbound replies are rewritten into a merged-forward "chat record" card
   (send_group_forward_msg / send_private_forward_msg) so they don't flood the
   chat. The echo is kept, so cc-connect sees a normal reply; if NapCat rejects
   the forward card, the original plain message is sent instead.
6. Repeat chains (复读, see repeat_chain.py): once at least two people have
   posted the same message REPEAT_MIN_COUNT times in a row, that message goes to
   the model even while lurking is paced, and the model decides whether to join.
   Its answer FOLLOW_REPEAT is swapped here for an exact copy of the message.
   Other messages in the chain aren't dispatched at all.
"""

import asyncio
import base64
import collections
import concurrent.futures
import copy
import hashlib
import hmac
import ipaddress
import json
import math
import os
import queue
import re
import ssl
import struct
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import bot_env  # noqa: E402,F401  (loads bot.env before any setting is read)
import bot_permissions  # noqa: E402
from bot_core import chat_scheduler, turn_envelope  # noqa: E402
import chat_history  # noqa: E402
import onebot_common  # noqa: E402
import prompt_diet  # noqa: E402
import qq_actions  # noqa: E402
import user_memory  # noqa: E402
import repeat_chain  # noqa: E402
import signal_filter  # noqa: E402

try:
    import bot_plugins  # noqa: E402
except Exception:
    bot_plugins = None

try:
    import group_requests  # noqa: E402
except Exception:
    group_requests = None


def _plugin_enabled(pid: str, default: bool = True) -> bool:
    """Fail-open hot-reloaded plugin toggle query."""
    if bot_plugins is None:
        return default
    try:
        return bool(bot_plugins.is_enabled(pid))
    except Exception:
        return default


def _plugin_setting(pid: str, key: str, default=None):
    """Fail-open hot-reloaded plugin setting query."""
    if bot_plugins is None:
        return default
    try:
        return bot_plugins.get_setting(pid, key, default)
    except Exception:
        return default


def _ambient_listen_enabled() -> bool:
    return bool(AMBIENT_LISTEN_ENABLED) and _plugin_enabled("ambient_listen")


def _poke_listen_enabled(is_group: bool = True) -> bool:
    if not POKE_LISTEN_ENABLED or not _plugin_enabled("poke_wakeup"):
        return False
    setting_key = "allow_group" if is_group else "allow_dm"
    return bool(_plugin_setting("poke_wakeup", setting_key, True))


def _join_listen_enabled() -> bool:
    return bool(JOIN_LISTEN_ENABLED) and _plugin_enabled("group_join_welcome")


def _join_greet_enabled() -> bool:
    return bool(_plugin_setting("group_join_welcome", "greet", True))


def _is_group_enabled(gid: str) -> bool:
    return bot_permissions.is_group_enabled(gid)


def _is_effective_admin(uid: str, gid: str = "", is_group: bool = False) -> bool:
    u = str(uid or "").strip()
    if u and u in ADMIN_QQ_IDS:
        return True
    if is_group and gid and u:
        return u in bot_permissions.get_group_admins(gid)
    return False


def _group_listen_ov(gid: str) -> dict:
    return bot_permissions.get_group_listening_overrides(gid) if gid else {}


def _is_ascii_digits(val) -> bool:
    return bot_env.is_ascii_digits(val, strip=True)


_SENDER_FIELD_BAD_RE = re.compile(
    r'["\r\n\[\]\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+'
)


def _sanitize_sender_field(val) -> str:
    """Strip quotes, brackets, newlines, and control chars from sender card/nickname."""
    if val is None:
        return ""
    s = _SENDER_FIELD_BAD_RE.sub(" ", str(val))
    return re.sub(r"\s+", " ", s).strip()


def _sanitize_inbound_sender_fields(obj: dict, raw: str) -> tuple:
    """Sanitize sender.card and sender.nickname before forwarding any event to cc-connect."""
    if not isinstance(obj, dict):
        return obj, raw
    sender = obj.get("sender")
    if not isinstance(sender, dict):
        return obj, raw
    changed = False
    new_sender = dict(sender)
    for k in ("card", "nickname"):
        if k in new_sender and new_sender[k] is not None:
            orig_v = str(new_sender[k])
            clean_v = _sanitize_sender_field(orig_v)
            if clean_v != orig_v:
                new_sender[k] = clean_v
                changed = True
    if not changed:
        return obj, raw
    patched = dict(obj)
    patched["sender"] = new_sender
    return patched, json.dumps(patched, ensure_ascii=False)


def _group_ambient_listen_enabled(gid: str) -> bool:
    if not _plugin_enabled("ambient_listen"):
        return False
    ov = _group_listen_ov(gid)
    if "ambient_listen" in ov:
        return bool(ov["ambient_listen"])
    return bool(AMBIENT_LISTEN_ENABLED)


def _group_soft_call_enabled(gid: str) -> bool:
    if not _plugin_enabled("soft_call_wakeup"):
        return False
    ov = _group_listen_ov(gid)
    if "soft_call_wakeup" in ov:
        return bool(ov["soft_call_wakeup"])
    return True


def _group_trailing_enabled(gid: str) -> bool:
    ov = _group_listen_ov(gid)
    if "guard_ambient_trailing" in ov:
        return bool(ov["guard_ambient_trailing"])
    return bool(AMBIENT_TRAILING_ENABLED)


def _group_poke_listen_cfg(is_group: bool, gid: str) -> tuple:
    if not _plugin_enabled("poke_wakeup"):
        return False, float(POKE_COOLDOWN_SECS)
    if is_group:
        ov = _group_listen_ov(gid)
        enabled = (
            bool(ov["poke_listen"])
            if "poke_listen" in ov
            else _poke_listen_enabled(is_group=True)
        )
        cd = (
            max(0.0, float(ov["poke_wakeup_cooldown_secs"]))
            if "poke_wakeup_cooldown_secs" in ov
            else float(POKE_COOLDOWN_SECS)
        )
        return enabled, cd
    return _poke_listen_enabled(is_group=False), float(POKE_COOLDOWN_SECS)


def _group_join_cfg(gid: str) -> tuple:
    if not _plugin_enabled("group_join_welcome"):
        return False, False, float(JOIN_COOLDOWN_SECS)
    ov = _group_listen_ov(gid)
    if "join_welcome" in ov:
        w = bool(ov["join_welcome"])
        listen_on = w
        greet_on = w
    else:
        listen_on = _join_listen_enabled()
        greet_on = _join_greet_enabled()
    cd = (
        max(0.0, float(ov["join_cooldown_secs"]))
        if "join_cooldown_secs" in ov
        else float(JOIN_COOLDOWN_SECS)
    )
    return listen_on, greet_on, cd


def _sticker_vision_enabled() -> bool:
    return _plugin_enabled("multimodal_vision") and bool(
        _plugin_setting("multimodal_vision", "sticker_vision", True)
    )


def _forward_read_enabled(is_group: bool = True) -> bool:
    if not FORWARD_MSG_READ_ENABLED or not _plugin_enabled("forward_msg_read"):
        return False
    setting_key = "allow_group" if is_group else "allow_dm"
    return bool(_plugin_setting("forward_msg_read", setting_key, True))


def _history_archive_enabled() -> bool:
    return _plugin_enabled("chat_history_lookup") or bool(
        _plugin_setting("chat_history_lookup", "passive_archive", True)
    )


def _has_active_ws_hook(hook_name: str) -> bool:
    if bot_plugins is None:
        return False
    try:
        base_fn = getattr(bot_plugins.BotPlugin, hook_name, None)
        for inst in bot_plugins.list_plugins():
            if getattr(type(inst), hook_name, None) is not base_fn and bot_plugins.is_enabled(inst.id):
                return True
    except Exception:
        return True
    return False


def _apply_ws_inbound_hooks(obj: dict, raw: str, ctx: dict):
    """Run custom plugin WS inbound hooks (error-isolated). Returns (obj, raw, should_drop)."""
    if bot_plugins is None:
        return obj, raw, False
    snapshot = copy.deepcopy(obj) if _has_active_ws_hook("on_ws_inbound") else None
    try:
        new_obj, should_drop = bot_plugins.run_ws_inbound_hooks(obj, ctx)
    except Exception as exc:
        log(f"Plugin inbound hook error: {exc}")
        return obj, raw, False
    if should_drop:
        return obj, raw, True
    if not isinstance(new_obj, dict):
        new_obj = obj
    if new_obj is not obj or (snapshot is not None and new_obj != snapshot):
        return new_obj, json.dumps(new_obj, ensure_ascii=False), False
    return obj, raw, False


def _apply_ws_outbound_hooks(obj: dict, raw: str, ctx: dict):
    """Run custom plugin WS outbound hooks (error-isolated). Returns (obj, raw, should_drop)."""
    if bot_plugins is None:
        return obj, raw, False
    snapshot = copy.deepcopy(obj) if _has_active_ws_hook("on_ws_outbound") else None
    try:
        new_obj, should_drop = bot_plugins.run_ws_outbound_hooks(obj, ctx)
    except Exception as exc:
        log(f"Plugin outbound hook error: {exc}")
        return obj, raw, False
    if should_drop:
        return obj, raw, True
    if not isinstance(new_obj, dict):
        new_obj = obj
    if new_obj is not obj or (snapshot is not None and new_obj != snapshot):
        return new_obj, json.dumps(new_obj, ensure_ascii=False), False
    return obj, raw, False

# All identity/token settings come from bot.env (no hard-coded fallbacks)
LISTEN_HOST = os.environ.get("GUARD_LISTEN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("GUARD_LISTEN_PORT", "3002"))
UDP_NOTIFY_PORT = int(os.environ.get("GUARD_UDP_PORT", "3003"))
UPSTREAM_WS_URL = os.environ.get("NAPCAT_WS_URL", "ws://127.0.0.1:3001")
NAPCAT_HTTP_URL = os.environ.get("NAPCAT_HTTP_URL", "http://127.0.0.1:3000").rstrip("/")
NAPCAT_TOKEN = os.environ.get("NAPCAT_TOKEN", "")
GUARD_WS_TOKEN = os.environ.get("GUARD_WS_TOKEN", "").strip()

_UDP_MAX_SKEW_SECS = 5.0
_UDP_MAX_DATAGRAM_BYTES = 8192


def _internal_ipc_secret() -> str:
    """Secret for internal HMAC channels (prefers INTERNAL_IPC_SECRET over NAPCAT_TOKEN)."""
    sec = str(os.environ.get("INTERNAL_IPC_SECRET") or "").strip()
    if sec:
        return sec
    return str(GUARD_WS_TOKEN or NAPCAT_TOKEN or "").strip()


def _expected_ws_auth_token() -> str:
    return str(GUARD_WS_TOKEN or NAPCAT_TOKEN or "").strip()


def _udp_hmac_secret() -> str:
    return _internal_ipc_secret()


_GROUP_REQ_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=4, thread_name_prefix="group-req"
)
_KNOWN_GO_INTERNAL_COMMANDS = frozenset({
    "/status", "/help", "/new", "/reset", "/list", "/switch",
    "/model", "/stop", "/cron", "/timer", "/clear", "/mode", "!shell",
})


async def _apply_ws_inbound_hooks_async(obj: dict, raw: str, ctx: dict):
    if bot_plugins is None or not _has_active_ws_hook("on_ws_inbound"):
        return obj, raw, False
    return await asyncio.to_thread(_apply_ws_inbound_hooks, obj, raw, ctx)


async def _apply_ws_outbound_hooks_async(obj: dict, raw: str, ctx: dict):
    if bot_plugins is None or not _has_active_ws_hook("on_ws_outbound"):
        return obj, raw, False
    return await asyncio.to_thread(_apply_ws_outbound_hooks, obj, raw, ctx)


_sign_udp_payload = onebot_common.sign_udp_payload


def _verify_udp_payload(obj: dict, secret: str, now_ts: float = None) -> bool:
    if not secret:
        return True
    if not isinstance(obj, dict):
        return False
    sig = obj.get("sig")
    if not isinstance(sig, str) or not sig:
        return False
    raw_ts = obj.get("ts")
    if isinstance(raw_ts, bool) or not isinstance(raw_ts, (int, float)):
        return False
    ts_val = float(raw_ts)
    if not math.isfinite(ts_val):
        return False
    now = time.time() if now_ts is None else float(now_ts)
    if abs(now - ts_val) > _UDP_MAX_SKEW_SECS:
        return False
    expected = _sign_udp_payload(obj, secret)
    return hmac.compare_digest(sig.lower(), expected.lower())


def _is_loopback_host(host: str) -> bool:
    h = str(host or "").strip().strip("[]").lower()
    if h in ("localhost", "127.0.0.1", "::1", "::ffff:127.0.0.1"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped.is_loopback
        return ip.is_loopback
    except ValueError:
        return False


def _napcat_http_post(endpoint: str, payload: dict, timeout: float = 4.0):
    return onebot_common.napcat_api_post(
        NAPCAT_HTTP_URL, NAPCAT_TOKEN, endpoint, payload, timeout=timeout
    )

BOT_QQ_ID = os.environ.get("BOT_QQ_ID", "").strip()
ADMIN_QQ_IDS = {
    x.strip() for x in os.environ.get("ADMIN_QQ_IDS", "").split(",") if x.strip()
}
IGNORED_BOT_QQ_IDS = {
    x.strip()
    for x in os.environ.get("IGNORED_BOT_QQ_IDS", "2854196310").split(",")
    if x.strip()
}
IGNORED_BOT_NAMES = {
    x.strip().lower()
    for x in os.environ.get("IGNORED_BOT_NAMES", "q群管家").split(",")
    if x.strip()
}

DIRECT_CALL_NAMES = [
    x.strip().lower()
    for x in os.environ.get(
        "BOT_CALL_NAMES", "哈基米,及其猫,机器猫,本猫,紫毛猫,紫发猫"
    ).split(",")
    if x.strip()
]
SOFT_CALL_CUES = [
    x.strip().lower()
    for x in os.environ.get(
        "BOT_SOFT_CALL_CUES",
        "猫猫,小猫,小紫,紫毛,紫发,那只猫,某猫,咪咪,哈基,及其,猫娘",
    ).split(",")
    if x.strip()
]

# Safety TTL in case a turn hangs without sending UDP done signal.
# DMs get a longer one: the admin's DM is where long tasks run.
BUSY_TTL_SECS = float(os.environ.get("GUARD_BUSY_TTL_SECS", "120"))
DM_BUSY_TTL_SECS = float(os.environ.get("GUARD_DM_BUSY_TTL_SECS", "900"))
# Brief pause after silent NO_REPLY turn before draining next message
SILENT_DONE_DELAY_SECS = float(os.environ.get("GUARD_SILENT_DONE_DELAY_SECS", "0.25"))
# Settle pause after NapCat confirms outbound send_group_msg echo (catches multi-chunk + unlock)
POST_SEND_SETTLE_SECS = float(os.environ.get("GUARD_POST_SEND_SETTLE_SECS", "0.35"))
# Max time to wait for outbound send echo after agent turn completes
SEND_ECHO_WAIT_CAP_SECS = float(os.environ.get("GUARD_SEND_ECHO_WAIT_CAP_SECS", "6.0"))


def _env_flag(name, default):
    default_bool = str(default).strip().lower() not in ("", "0", "false", "no", "off")
    return onebot_common.env_bool(name, default=default_bool)


# Whether to dispatch unmentioned ambient group chatter (0 = only @bot/reply/name-calls/soft-cues/repeat)
AMBIENT_LISTEN_ENABLED = _env_flag("GUARD_AMBIENT_LISTEN", "1")
# Group chat whitelist: when enabled (1), only group_ids in GROUP_WHITELIST_IDS are forwarded
GROUP_WHITELIST_ENABLED = _env_flag("GROUP_WHITELIST_ENABLED", "0")
GROUP_WHITELIST_IDS = {
    x.strip()
    for x in os.environ.get("GROUP_WHITELIST_IDS", "").split(",")
    if x.strip()
}
# Minimum gap between dispatching unmentioned ambient turns per group
AMBIENT_DISPATCH_MIN_GAP_SECS = float(os.environ.get("GUARD_AMBIENT_GAP_SECS", "20.0"))
# Lurking back-off: every consecutive ambient turn the model answers with NO_REPLY
# doubles the gap above (20 -> 40 -> 80 -> 160 -> cap); the bot speaking, or
# anyone @/replying/calling it, resets it. 0 keeps the fixed gap.
AMBIENT_BACKOFF_ENABLED = _env_flag("GUARD_AMBIENT_BACKOFF", "1")
AMBIENT_MAX_GAP_SECS = float(os.environ.get("GUARD_AMBIENT_MAX_GAP_SECS", "300"))
_int_env = bot_env.int_env
_float_env = bot_env.float_env


# Hard cap on ambient (unaddressed) model wake-ups per group per rolling hour (0 = no cap)
AMBIENT_MAX_PER_HOUR = _int_env("GUARD_AMBIENT_MAX_PER_HOUR", 20)
# Trailing dispatch for ambient messages blocked by dispatch gap:
# holds the latest fresh unaddressed message and dispatches once when the gap opens.
AMBIENT_TRAILING_ENABLED = _env_flag("GUARD_AMBIENT_TRAILING", "1")
AMBIENT_TRAILING_MAX_WAIT_SECS = max(
    0.0, _float_env("GUARD_AMBIENT_TRAILING_MAX_WAIT_SECS", 90.0)
)
AMBIENT_MAX_AGE_SECS = max(0.0, _float_env("GUARD_AMBIENT_MAX_AGE_SECS", 60.0))
_TRAILING_DELAY_BUFFER_SECS = 0.3
# Active conversation window, min gap & unlimited flag shared with wrapper (0 = no count cap during active convo)
ACTIVE_CONV_WINDOW_SECS = max(0.0, _float_env("ACTIVE_CONV_WINDOW_SECS", 60.0))
ACTIVE_CONV_MIN_GAP_SECS = max(0.0, _float_env("ACTIVE_CONV_MIN_GAP_SECS", 10.0))
ACTIVE_CONV_MAX_PER_WINDOW = _int_env("ACTIVE_CONV_MAX_PER_WINDOW", 1)
ACTIVE_CONV_UNLIMITED = ACTIVE_CONV_MAX_PER_WINDOW <= 0
# Unaddressed image-only / sticker-only messages (vision calls are expensive):
# outside a conversation the bot just took part in, drop repeats of the same
# picture and allow at most IMAGE_AMBIENT_MAX per IMAGE_AMBIENT_WINDOW_SECS.
IMAGE_BUDGET_ENABLED = _env_flag("GUARD_IMAGE_BUDGET", "1")
IMAGE_CONVO_SECS = float(
    os.environ.get("GUARD_IMAGE_CONVO_SECS", "").strip()
    or os.environ.get("ACTIVE_CONV_WINDOW_SECS", "").strip()
    or "60"
)
IMAGE_DEDUP_SECS = float(os.environ.get("GUARD_IMAGE_DEDUP_SECS", "3600"))
IMAGE_AMBIENT_WINDOW_SECS = float(os.environ.get("GUARD_IMAGE_AMBIENT_WINDOW_SECS", "600"))
IMAGE_AMBIENT_MAX = int(os.environ.get("GUARD_IMAGE_AMBIENT_MAX", "1"))
# Inbound QQ poke (戳一戳 / 拍一拍) awareness: forward pokes targeting the bot
POKE_LISTEN_ENABLED = _env_flag("GUARD_POKE_LISTEN", "1")
POKE_COOLDOWN_SECS = max(0.0, _float_env("GUARD_POKE_COOLDOWN_SECS", 15.0))
# Inbound group_increase (新人进群) awareness: batch newcomers and notify the bot
JOIN_LISTEN_ENABLED = _env_flag("GUARD_JOIN_LISTEN", "1")
JOIN_BATCH_SECS = max(0.0, _float_env("GUARD_JOIN_BATCH_SECS", 6.0))
JOIN_COOLDOWN_SECS = max(0.0, _float_env("GUARD_JOIN_COOLDOWN_SECS", 60.0))
# Inbound quoted image vision & merged-forward chat record reading (hot-reloaded from bot.env)
VISION_QUOTED_IMAGES = _env_flag("VISION_QUOTED_IMAGES", "1")
FORWARD_MSG_READ_ENABLED = _env_flag("FORWARD_MSG_READ_ENABLED", "1")
FORWARD_MSG_READ_IMAGES = _env_flag("FORWARD_MSG_READ_IMAGES", "1")
# Micro-debounce & same-sender follow-up protection (hot-reloaded from bot.env; 0 = disabled)
BARE_MENTION_DEBOUNCE_SECS = max(0.0, _float_env("GUARD_BARE_MENTION_DEBOUNCE_SECS", 2.0))
DM_IMAGE_DEBOUNCE_SECS = max(0.0, _float_env("GUARD_DM_IMAGE_DEBOUNCE_SECS", 1.5))
FOLLOWUP_WINDOW_SECS = max(
    0.0, _float_env("GUARD_FOLLOWUP_WINDOW_SECS", chat_scheduler.ACTIVE_FOLLOWUP_WINDOW_SECS)
)
PRIORITY_QUEUE_MAXLEN = max(
    4, _int_env("GUARD_PRIORITY_QUEUE_MAXLEN", chat_scheduler.PRIORITY_QUEUE_MAXLEN)
)
RECONNECT_PRESERVE_SECS = max(
    0.0,
    _float_env(
        "GUARD_RECONNECT_PRESERVE_SECS", chat_scheduler.RECONNECT_PRESERVE_MAX_AGE_SECS
    ),
)

_LIVE_ENV_LAST_CHECK = -10.0
try:
    _LIVE_ENV_MTIME = os.stat(bot_env.ENV_FILE).st_mtime_ns
except OSError:
    _LIVE_ENV_MTIME = None


def _maybe_reload_live_guard_flags(ambient_gate=None):
    """Hot-reload live group whitelist, ambient listen/trailing, active convo, poke/join listen, media read & silent notice flags when bot.env changes."""
    global AMBIENT_LISTEN_ENABLED, GROUP_WHITELIST_ENABLED, GROUP_WHITELIST_IDS, SILENT_IDLE_RESET
    global AMBIENT_DISPATCH_MIN_GAP_SECS, AMBIENT_BACKOFF_ENABLED, AMBIENT_MAX_GAP_SECS, AMBIENT_MAX_PER_HOUR
    global AMBIENT_TRAILING_ENABLED, AMBIENT_TRAILING_MAX_WAIT_SECS, AMBIENT_MAX_AGE_SECS
    global ACTIVE_CONV_WINDOW_SECS, ACTIVE_CONV_MIN_GAP_SECS, ACTIVE_CONV_MAX_PER_WINDOW, ACTIVE_CONV_UNLIMITED
    global POKE_LISTEN_ENABLED, POKE_COOLDOWN_SECS
    global JOIN_LISTEN_ENABLED, JOIN_BATCH_SECS, JOIN_COOLDOWN_SECS
    global VISION_QUOTED_IMAGES, FORWARD_MSG_READ_ENABLED, FORWARD_MSG_READ_IMAGES
    global BARE_MENTION_DEBOUNCE_SECS, DM_IMAGE_DEBOUNCE_SECS, FOLLOWUP_WINDOW_SECS
    global _LIVE_ENV_LAST_CHECK, _LIVE_ENV_MTIME
    now = time.monotonic()
    if now - _LIVE_ENV_LAST_CHECK < 1.0:
        return
    _LIVE_ENV_LAST_CHECK = now
    try:
        st = os.stat(bot_env.ENV_FILE)
    except OSError:
        return
    if _LIVE_ENV_MTIME is not None and st.st_mtime_ns == _LIVE_ENV_MTIME:
        return
    _LIVE_ENV_MTIME = st.st_mtime_ns
    parsed = {}
    try:
        with open(bot_env.ENV_FILE, "r", encoding="utf-8-sig") as f:
            for line in f:
                item = bot_env._parse_line(line)
                if item:
                    parsed[item[0]] = item[1]
    except OSError:
        return

    def _to_flag(val, default):
        raw = parsed.get(val, default)
        return str(raw).strip().lower() not in ("", "0", "false", "no", "off")

    def _to_nonneg_float(val, default):
        raw = parsed.get(val)
        if raw is None or not str(raw).strip():
            return float(default)
        try:
            return max(0.0, float(str(raw).strip()))
        except ValueError:
            return float(default)

    def _to_int(val, default):
        raw = parsed.get(val)
        if raw is None or not str(raw).strip():
            return int(default)
        try:
            return int(float(str(raw).strip()))
        except ValueError:
            return int(default)

    new_ambient = _to_flag("GUARD_AMBIENT_LISTEN", "1")
    new_amb_gap = _to_nonneg_float("GUARD_AMBIENT_GAP_SECS", 20.0)
    new_amb_backoff = _to_flag("GUARD_AMBIENT_BACKOFF", "1")
    new_amb_max_gap = max(new_amb_gap, _to_nonneg_float("GUARD_AMBIENT_MAX_GAP_SECS", 300.0))
    new_amb_max_per_hour = max(0, _to_int("GUARD_AMBIENT_MAX_PER_HOUR", 20))
    new_trailing = _to_flag("GUARD_AMBIENT_TRAILING", "1")
    new_trailing_max_wait = _to_nonneg_float("GUARD_AMBIENT_TRAILING_MAX_WAIT_SECS", 90.0)
    new_amb_max_age = _to_nonneg_float("GUARD_AMBIENT_MAX_AGE_SECS", 60.0)
    new_ac_window = _to_nonneg_float("ACTIVE_CONV_WINDOW_SECS", 60.0)
    new_ac_min_gap = _to_nonneg_float("ACTIVE_CONV_MIN_GAP_SECS", 10.0)
    new_ac_max = _to_int("ACTIVE_CONV_MAX_PER_WINDOW", 1)
    new_ac_unlimited = new_ac_max <= 0
    new_wl_enabled = _to_flag("GROUP_WHITELIST_ENABLED", "0")
    new_wl_ids = {
        x.strip()
        for x in str(parsed.get("GROUP_WHITELIST_IDS", "")).split(",")
        if x.strip()
    }
    new_silent_idle = _to_flag("CC_SILENT_IDLE_RESET", "1")
    new_poke_listen = _to_flag("GUARD_POKE_LISTEN", "1")
    new_poke_cd = _to_nonneg_float("GUARD_POKE_COOLDOWN_SECS", 15.0)
    new_join_listen = _to_flag("GUARD_JOIN_LISTEN", "1")
    new_join_batch = _to_nonneg_float("GUARD_JOIN_BATCH_SECS", 6.0)
    new_join_cd = _to_nonneg_float("GUARD_JOIN_COOLDOWN_SECS", 60.0)
    new_quoted_img = _to_flag("VISION_QUOTED_IMAGES", "1")
    new_fwd_read = _to_flag("FORWARD_MSG_READ_ENABLED", "1")
    new_fwd_imgs = _to_flag("FORWARD_MSG_READ_IMAGES", "1")
    new_bare_db = _to_nonneg_float("GUARD_BARE_MENTION_DEBOUNCE_SECS", 2.0)
    new_dm_img_db = _to_nonneg_float("GUARD_DM_IMAGE_DEBOUNCE_SECS", 1.5)
    new_followup_win = _to_nonneg_float(
        "GUARD_FOLLOWUP_WINDOW_SECS", chat_scheduler.ACTIVE_FOLLOWUP_WINDOW_SECS
    )
    if (
        new_ambient != AMBIENT_LISTEN_ENABLED
        or new_amb_gap != AMBIENT_DISPATCH_MIN_GAP_SECS
        or new_amb_backoff != AMBIENT_BACKOFF_ENABLED
        or new_amb_max_gap != AMBIENT_MAX_GAP_SECS
        or new_amb_max_per_hour != AMBIENT_MAX_PER_HOUR
        or new_trailing != AMBIENT_TRAILING_ENABLED
        or new_trailing_max_wait != AMBIENT_TRAILING_MAX_WAIT_SECS
        or new_amb_max_age != AMBIENT_MAX_AGE_SECS
        or new_ac_window != ACTIVE_CONV_WINDOW_SECS
        or new_ac_min_gap != ACTIVE_CONV_MIN_GAP_SECS
        or new_ac_max != ACTIVE_CONV_MAX_PER_WINDOW
        or new_ac_unlimited != ACTIVE_CONV_UNLIMITED
        or new_wl_enabled != GROUP_WHITELIST_ENABLED
        or new_wl_ids != GROUP_WHITELIST_IDS
        or new_silent_idle != SILENT_IDLE_RESET
        or new_poke_listen != POKE_LISTEN_ENABLED
        or new_poke_cd != POKE_COOLDOWN_SECS
        or new_join_listen != JOIN_LISTEN_ENABLED
        or new_join_batch != JOIN_BATCH_SECS
        or new_join_cd != JOIN_COOLDOWN_SECS
        or new_quoted_img != VISION_QUOTED_IMAGES
        or new_fwd_read != FORWARD_MSG_READ_ENABLED
        or new_fwd_imgs != FORWARD_MSG_READ_IMAGES
        or new_bare_db != BARE_MENTION_DEBOUNCE_SECS
        or new_dm_img_db != DM_IMAGE_DEBOUNCE_SECS
        or new_followup_win != FOLLOWUP_WINDOW_SECS
    ):
        AMBIENT_LISTEN_ENABLED = new_ambient
        AMBIENT_DISPATCH_MIN_GAP_SECS = new_amb_gap
        AMBIENT_BACKOFF_ENABLED = new_amb_backoff
        AMBIENT_MAX_GAP_SECS = new_amb_max_gap
        AMBIENT_MAX_PER_HOUR = new_amb_max_per_hour
        AMBIENT_TRAILING_ENABLED = new_trailing
        AMBIENT_TRAILING_MAX_WAIT_SECS = new_trailing_max_wait
        AMBIENT_MAX_AGE_SECS = new_amb_max_age
        ACTIVE_CONV_WINDOW_SECS = new_ac_window
        ACTIVE_CONV_MIN_GAP_SECS = new_ac_min_gap
        ACTIVE_CONV_MAX_PER_WINDOW = new_ac_max
        ACTIVE_CONV_UNLIMITED = new_ac_unlimited
        if ambient_gate is not None:
            ambient_gate.base_gap = AMBIENT_DISPATCH_MIN_GAP_SECS
            ambient_gate.backoff = AMBIENT_BACKOFF_ENABLED
            ambient_gate.max_gap = max(AMBIENT_DISPATCH_MIN_GAP_SECS, AMBIENT_MAX_GAP_SECS)
            ambient_gate.max_per_hour = AMBIENT_MAX_PER_HOUR
            ambient_gate.active_conv_secs = ACTIVE_CONV_WINDOW_SECS
            ambient_gate.active_conv_min_gap = ACTIVE_CONV_MIN_GAP_SECS
            ambient_gate.active_conv_unlimited = ACTIVE_CONV_UNLIMITED
            if hasattr(ambient_gate, "image_convo_secs"):
                ambient_gate.image_convo_secs = max(float(ambient_gate.image_convo_secs or 0), float(ACTIVE_CONV_WINDOW_SECS))
        GROUP_WHITELIST_ENABLED = new_wl_enabled
        GROUP_WHITELIST_IDS = new_wl_ids
        SILENT_IDLE_RESET = new_silent_idle
        POKE_LISTEN_ENABLED = new_poke_listen
        POKE_COOLDOWN_SECS = new_poke_cd
        JOIN_LISTEN_ENABLED = new_join_listen
        JOIN_BATCH_SECS = new_join_batch
        JOIN_COOLDOWN_SECS = new_join_cd
        VISION_QUOTED_IMAGES = new_quoted_img
        FORWARD_MSG_READ_ENABLED = new_fwd_read
        FORWARD_MSG_READ_IMAGES = new_fwd_imgs
        BARE_MENTION_DEBOUNCE_SECS = new_bare_db
        DM_IMAGE_DEBOUNCE_SECS = new_dm_img_db
        FOLLOWUP_WINDOW_SECS = new_followup_win
        log(
            f"Hot-reloaded live flags from bot.env: "
            f"ambient_listen={AMBIENT_LISTEN_ENABLED}, "
            f"ambient_trailing={AMBIENT_TRAILING_ENABLED} "
            f"(max_wait={AMBIENT_TRAILING_MAX_WAIT_SECS:g}s, max_age={AMBIENT_MAX_AGE_SECS:g}s), "
            f"active_conv={ACTIVE_CONV_WINDOW_SECS:g}s "
            f"(min_gap={ACTIVE_CONV_MIN_GAP_SECS:g}s, unlimited={ACTIVE_CONV_UNLIMITED}), "
            f"poke_listen={POKE_LISTEN_ENABLED} (cd={POKE_COOLDOWN_SECS:g}s), "
            f"join_listen={JOIN_LISTEN_ENABLED} (batch={JOIN_BATCH_SECS:g}s, cd={JOIN_COOLDOWN_SECS:g}s), "
            f"debounce=(bare={BARE_MENTION_DEBOUNCE_SECS:g}s, dm_img={DM_IMAGE_DEBOUNCE_SECS:g}s), "
            f"followup_win={FOLLOWUP_WINDOW_SECS:g}s, "
            f"quoted_images={VISION_QUOTED_IMAGES}, "
            f"forward_read={FORWARD_MSG_READ_ENABLED} (images={FORWARD_MSG_READ_IMAGES}), "
            f"group_whitelist={GROUP_WHITELIST_ENABLED} ({len(GROUP_WHITELIST_IDS)} groups), "
            f"silent_idle_reset={SILENT_IDLE_RESET}"
        )


# Long replies -> merged-forward chat record card (see build_forward_request)
FORWARD_LONG_MSG_GROUP = _env_flag("FORWARD_LONG_MSG_GROUP", "1")
FORWARD_LONG_MSG_DM = _env_flag("FORWARD_LONG_MSG_DM", "0")
# "Long" = more than this many characters, or more than this many lines
FORWARD_MIN_CHARS = int(os.environ.get("FORWARD_MIN_CHARS", "300"))
FORWARD_MIN_LINES = int(os.environ.get("FORWARD_MIN_LINES", "12"))
# Each bubble inside the card holds at most this many characters
FORWARD_NODE_MAX_CHARS = max(100, int(os.environ.get("FORWARD_NODE_MAX_CHARS", "800")))
FORWARD_NICKNAME = (
    os.environ.get("FORWARD_NICKNAME", "").strip()
    or next(
        (x.strip() for x in os.environ.get("BOT_CALL_NAMES", "").split(",") if x.strip()),
        "",
    )
    or "哈基米"
)

BLOCKED_OUTBOUND_PATTERNS = (
    "消息已收到，将在当前任务完成后处理",
    "訊息已收到，將在目前任務完成後處理",
    "Message received — will process",
    "Message received, will process",
    "消息队列已满",
    "訊息佇列已滿",
    "Message queue is full",
    "上一个请求仍在处理中",
    "上一個請求仍在處理中",
    "Previous request still processing",
)

# Belt-and-suspenders filter for cc-connect's idle auto-reset notices
# (MsgSessionAutoResetIdle / MsgSessionClosingGraceful) even if an unpatched
# cc-connect binary is used. Respects CC_SILENT_IDLE_RESET (default 1).
SILENT_IDLE_RESET = _env_flag("CC_SILENT_IDLE_RESET", "1")
_IDLE_RESET_OUTBOUND_RE = re.compile(
    r"^(?:"
    r"⏰\s*因空闲超过\s*\d+\s*分钟，已自动切换到新会话。"
    r"|⏰\s*因閒置超過\s*\d+\s*分鐘，已自動切換到新會話。"
    r"|⏰\s*Session auto-reset after\s+\d+\s+minute\(s\) of inactivity\."
    r"|⏰\s*\d+\s*分以上操作がなかったため、新しいセッションに自動切り替えました。"
    r"|⏰\s*La sesión se reinició automáticamente tras\s+\d+\s+minuto\(s\) de inactividad\."
    r"|⏳\s*正在结束上一个会话（通常几秒钟，最多2分钟）。新会话将自动启动。"
    r"|⏳\s*正在結束上一個會話（通常幾秒鐘，最多2分鐘）。新會話將自動啟動。"
    r"|⏳\s*Wrapping up your previous session \(usually a few seconds, up to 2 minutes\)\. Your new session will start automatically\."
    r"|⏳\s*前のセッションを終了中です（通常は数秒、最大2分）。新しいセッションは自動的に開始されます。"
    r"|⏳\s*Cerrando la sesión anterior \(normalmente unos segundos, hasta 2 minutos\)\. La nueva sesión se iniciará automáticamente\."
    r")$"
)

# Mirrors the patched cc-connect's CC_COMMANDS_ADMIN_ONLY (default on): only
# ADMIN_QQ_IDS can trigger cc-connect "/" commands; for everyone else a leading
# "/" is ordinary chat text.
COMMANDS_ADMIN_ONLY = _env_flag("CC_COMMANDS_ADMIN_ONLY", "1")

# A message that came in while the group was busy is shown to the model in the
# running turn (after that turn's own message). When the model replies there,
# the wrapper lists those message ids in its done signal and they are dropped
# from the queue here instead of waking cc-connect for an empty turn. Only plain
# chat is dropped: pictures, stickers, forwards, cards, real commands and
# replies (which may quote a picture, forward card or older message outside the
# recent window) still go to the wrapper, which has full metadata.
COVERED_TTL_SECS = 900.0
COVERED_MAX_PER_CHAT = 200
_COVERED_MAX_PER_SIGNAL = 50
_COVERED_DROPPABLE_SEG_TYPES = frozenset({"text", "at", "face"})
_COVERED_MID_RE = re.compile(r"-?\d{1,20}")
_COVERED_SENDER_IMAGE_WINDOW_SECS = 65.0
_COVERED_GROUP_IMAGE_WINDOW_SECS = 95.0
_COVERED_GROUP_FORWARD_WINDOW_SECS = 125.0

# cc-connect's permission prompt and its "still waiting" hint (core/i18n.go
# MsgPermissionPrompt / MsgPermissionHint) both end with this choice line.
# While one is outstanding the turn is blocked on the user's reply, so that
# reply must skip the busy gate (cc-connect answers it before the session lock).
PERMISSION_PROMPT_MARKERS = (
    "**允许** / **拒绝** / **允许所有**",
    "**允許** / **拒絕** / **允許所有**",
    "**allow** / **deny** / **allow all**",
)

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def log(msg):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] [ws-guard] {msg}", flush=True)


_SKIPPED_MEM_QUEUE = queue.Queue(maxsize=512)
_SKIPPED_MEM_WORKER_LOCK = threading.Lock()
_SKIPPED_MEM_WORKER_STARTED = False


def _skipped_memory_worker():
    """Dedicated background thread persisting skipped group messages to SQLite."""
    while True:
        item = _SKIPPED_MEM_QUEUE.get()
        try:
            if not isinstance(item, dict):
                continue
            user_memory.record_chat_message(
                chat_key=f"g:{item['group_id']}",
                role="user",
                text=item["plain_text"],
                sender_uid=item["user_id"],
                sender_name=item["sender_name"],
                is_group=True,
                group_id=item["group_id"],
                auto_consolidate=bool(item.get("auto_consolidate", True)),
            )
        except Exception as exc:
            log(f"Async record_skipped memory error: {exc}")
        finally:
            _SKIPPED_MEM_QUEUE.task_done()


def _ensure_skipped_memory_worker():
    global _SKIPPED_MEM_WORKER_STARTED
    if _SKIPPED_MEM_WORKER_STARTED:
        return
    with _SKIPPED_MEM_WORKER_LOCK:
        if _SKIPPED_MEM_WORKER_STARTED:
            return
        worker = threading.Thread(
            target=_skipped_memory_worker,
            daemon=True,
            name="ws-guard-mem-writer",
        )
        worker.start()
        _SKIPPED_MEM_WORKER_STARTED = True


# ---------------------------------------------------------------------------
# Minimal RFC 6455 Async WebSocket framing (stdlib only, zero dependencies)
# ---------------------------------------------------------------------------

MAX_WS_FRAME_BYTES = 16 * 1024 * 1024
MAX_WS_MESSAGE_BYTES = 32 * 1024 * 1024
MAX_WS_HEADER_LINES = 64
MAX_WS_HEADER_LINE_BYTES = 8192


def _xor_mask(payload: bytes, mask: bytes) -> bytes:
    """Fast RFC 6455 4-byte XOR masking/unmasking using C-level big-int ops."""
    n = len(payload)
    if n == 0:
        return b""
    if n <= 65536:
        full_mask = (mask * ((n + 3) // 4))[:n]
        return (
            int.from_bytes(payload, "big") ^ int.from_bytes(full_mask, "big")
        ).to_bytes(n, "big")
    chunk_size = 65536  # multiple of 4 preserves mask byte alignment
    chunk_mask_int = int.from_bytes(mask * (chunk_size // 4), "big")
    out = bytearray()
    mv = memoryview(payload)
    for offset in range(0, n, chunk_size):
        chunk = mv[offset : offset + chunk_size]
        clen = len(chunk)
        if clen == chunk_size:
            out.extend(
                (int.from_bytes(chunk, "big") ^ chunk_mask_int).to_bytes(clen, "big")
            )
        else:
            rem_mask = (mask * ((clen + 3) // 4))[:clen]
            out.extend(
                (
                    int.from_bytes(chunk, "big") ^ int.from_bytes(rem_mask, "big")
                ).to_bytes(clen, "big")
            )
    return bytes(out)


class WSClosed(Exception):
    pass


class AsyncWS:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, is_client: bool):
        self.reader = reader
        self.writer = writer
        self.is_client = is_client
        self._write_lock = asyncio.Lock()
        self.closed = False

    async def send_frame(self, opcode: int, payload: bytes):
        if self.closed:
            raise WSClosed()
        async with self._write_lock:
            if self.closed:
                raise WSClosed()
            fin_op = 0x80 | (opcode & 0x0F)
            length = len(payload)
            if (opcode & 0x0F) >= 0x8 and length > 125:
                payload = payload[:125]
                length = len(payload)
            mask_bit = 0x80 if self.is_client else 0x00
            header = bytearray([fin_op])
            if length < 126:
                header.append(mask_bit | length)
            elif length < 65536:
                header.append(mask_bit | 126)
                header.extend(struct.pack("!H", length))
            else:
                header.append(mask_bit | 127)
                header.extend(struct.pack("!Q", length))
            if self.is_client:
                mask = os.urandom(4)
                header.extend(mask)
                masked = _xor_mask(payload, mask)
                self.writer.write(bytes(header) + masked)
            else:
                self.writer.write(bytes(header) + payload)
            await self.writer.drain()

    async def send_text(self, text: str):
        await self.send_frame(0x1, text.encode("utf-8"))

    async def send_pong(self, payload: bytes = b""):
        await self.send_frame(0xA, payload)

    async def send_ping(self, payload: bytes = b""):
        await self.send_frame(0x9, payload)

    async def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except Exception:
            pass

    async def recv_text(self, timeout: float = None) -> str:
        async def _recv_inner() -> str:
            fragments = []
            total_bytes = 0
            while True:
                try:
                    hdr = await self.reader.readexactly(2)
                except (asyncio.IncompleteReadError, ConnectionError, OSError):
                    raise WSClosed()
                b1, b2 = hdr[0], hdr[1]
                fin = bool(b1 & 0x80)
                rsv = b1 & 0x70
                opcode = b1 & 0x0F
                masked = bool(b2 & 0x80)
                length = b2 & 0x7F

                # RFC 6455 protocol & DoS validation BEFORE reading payload
                if rsv != 0:
                    await self.close()
                    raise WSClosed()
                if (not self.is_client) and (not masked):
                    await self.close()
                    raise WSClosed()
                if opcode not in (0x0, 0x1, 0x2, 0x8, 0x9, 0xA):
                    await self.close()
                    raise WSClosed()
                if opcode >= 0x8:  # control frames MUST be unfragmented and <= 125 bytes
                    if (not fin) or length > 125:
                        await self.close()
                        raise WSClosed()

                try:
                    if length == 126:
                        length = struct.unpack("!H", await self.reader.readexactly(2))[0]
                    elif length == 127:
                        length = struct.unpack("!Q", await self.reader.readexactly(8))[0]
                except (asyncio.IncompleteReadError, ConnectionError, OSError):
                    raise WSClosed()

                if length > MAX_WS_FRAME_BYTES:
                    await self.close()
                    raise WSClosed()
                if opcode in (0x0, 0x1, 0x2):
                    if opcode == 0x0 and not fragments:
                        await self.close()
                        raise WSClosed()
                    if opcode in (0x1, 0x2) and fragments:
                        await self.close()
                        raise WSClosed()
                    if total_bytes + length > MAX_WS_MESSAGE_BYTES:
                        await self.close()
                        raise WSClosed()

                try:
                    mask = await self.reader.readexactly(4) if masked else None
                    payload = await self.reader.readexactly(length) if length else b""
                except (asyncio.IncompleteReadError, ConnectionError, OSError):
                    raise WSClosed()

                if masked and mask:
                    payload = _xor_mask(payload, mask)

                if opcode == 0x8:  # close
                    raise WSClosed()
                if opcode == 0x9:  # ping
                    try:
                        await self.send_pong(payload)
                    except Exception:
                        pass
                    continue
                if opcode == 0xA:  # pong
                    continue
                if opcode in (0x1, 0x2, 0x0):
                    fragments.append(payload)
                    total_bytes += len(payload)
                    if fin:
                        return b"".join(fragments).decode("utf-8", errors="replace")

        if timeout is not None and timeout > 0:
            try:
                return await asyncio.wait_for(_recv_inner(), timeout=timeout)
            except asyncio.TimeoutError:
                raise
        return await _recv_inner()


async def ws_client_connect(url: str, token: str = "") -> AsyncWS:
    parsed = urlparse(url)
    scheme = (parsed.scheme or "ws").lower()
    if scheme not in ("ws", "wss"):
        raise ValueError(f"Unsupported WebSocket scheme: {scheme!r}")
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "wss" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    if scheme == "wss":
        ssl_ctx = ssl.create_default_context()
        reader, writer = await asyncio.open_connection(
            host, port, ssl=ssl_ctx, server_hostname=host
        )
    else:
        reader, writer = await asyncio.open_connection(host, port)
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_hdr = f"[{host}]" if ":" in host else host
        headers = [
            f"GET {path} HTTP/1.1",
            f"Host: {host_hdr}:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        if token:
            headers.append(f"Authorization: Bearer {token}")
        req = ("\r\n".join(headers) + "\r\n\r\n").encode("utf-8")
        writer.write(req)
        await writer.drain()

        status_line = await reader.readline()
        if b"101" not in status_line:
            raise ConnectionError(f"Upstream WS upgrade failed: {status_line!r}")
        header_count = 0
        while True:
            line = await reader.readline()
            if not line or line in (b"\r\n", b"\n"):
                break
            header_count += 1
            if header_count > MAX_WS_HEADER_LINES or len(line) > MAX_WS_HEADER_LINE_BYTES:
                raise ConnectionError("Upstream WS response headers exceed limit")
        return AsyncWS(reader, writer, is_client=True)
    except BaseException:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def _send_http_error(writer: asyncio.StreamWriter, status: str):
    try:
        writer.write(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("ascii"))
        await writer.drain()
    except Exception:
        pass


async def ws_server_handshake_prepare(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> str:
    """Validate HTTP WS upgrade request and return Sec-WebSocket-Key WITHOUT sending 101 yet."""
    try:
        req_line = await reader.readline()
    except ValueError:
        await _send_http_error(writer, "431 Request Header Fields Too Large")
        raise WSClosed()
    if not req_line:
        raise WSClosed()
    if len(req_line) > MAX_WS_HEADER_LINE_BYTES:
        await _send_http_error(writer, "431 Request Header Fields Too Large")
        raise WSClosed()

    req_parts = req_line.decode("latin1").strip().split(" ")
    if len(req_parts) < 2 or req_parts[0].upper() != "GET":
        await _send_http_error(writer, "400 Bad Request")
        raise WSClosed()
    req_target = req_parts[1]

    headers = {}
    header_lines = 0
    while True:
        try:
            line = await reader.readline()
        except ValueError:
            await _send_http_error(writer, "431 Request Header Fields Too Large")
            raise WSClosed()
        if not line or line in (b"\r\n", b"\n"):
            break
        if len(line) > MAX_WS_HEADER_LINE_BYTES:
            await _send_http_error(writer, "431 Request Header Fields Too Large")
            raise WSClosed()
        header_lines += 1
        if header_lines > MAX_WS_HEADER_LINES:
            await _send_http_error(writer, "431 Request Header Fields Too Large")
            raise WSClosed()
        if b":" not in line:
            await _send_http_error(writer, "400 Bad Request")
            raise WSClosed()
        k, v = line.decode("latin1").split(":", 1)
        kl = k.strip().lower()
        if kl in headers:
            if kl in ("origin", "authorization", "sec-websocket-key"):
                await _send_http_error(writer, "400 Bad Request")
                raise WSClosed()
        headers[kl] = v.strip()

    # Block CSWSH: reject ANY handshake carrying a browser Origin header
    if "origin" in headers:
        log("Rejected WS client handshake carrying browser Origin header (403)")
        await _send_http_error(writer, "403 Forbidden")
        raise WSClosed()

    # Authenticate incoming WS client when token is configured (Fail-Closed)
    expected_tok = _expected_ws_auth_token()
    if expected_tok:
        cand_tok = ""
        auth_hdr = headers.get("authorization", "")
        if auth_hdr.lower().startswith("bearer "):
            cand_tok = auth_hdr[7:].strip()
        if not cand_tok:
            try:
                qs = parse_qs(urlparse(req_target).query)
                vals = qs.get("access_token") or []
                if vals:
                    cand_tok = str(vals[0]).strip()
            except Exception:
                cand_tok = ""
        if not cand_tok or not hmac.compare_digest(
            cand_tok.encode("utf-8"), expected_tok.encode("utf-8")
        ):
            log("Rejected unauthenticated WS client handshake (401)")
            await _send_http_error(writer, "401 Unauthorized")
            raise WSClosed()

    ws_key = headers.get("sec-websocket-key", "")
    if not ws_key or any(ch in ws_key for ch in ("\r", "\n", " ")):
        await _send_http_error(writer, "400 Bad Request")
        raise WSClosed()
    return ws_key


async def ws_server_handshake_finish(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, ws_key: str) -> AsyncWS:
    accept = base64.b64encode(
        hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
    ).decode("ascii")
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n"
        "\r\n"
    ).encode("ascii")
    writer.write(resp)
    await writer.drain()
    return AsyncWS(reader, writer, is_client=False)


async def ws_server_handshake(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> AsyncWS:
    ws_key = await ws_server_handshake_prepare(reader, writer)
    return await ws_server_handshake_finish(reader, writer, ws_key)


# ---------------------------------------------------------------------------
# OneBot v11 message classification & guard state
# ---------------------------------------------------------------------------

def extract_outbound_text(params: dict) -> str:
    msg = params.get("message")
    if isinstance(msg, str):
        return msg
    if isinstance(msg, list):
        parts = []
        for seg in msg:
            if isinstance(seg, dict) and seg.get("type") == "text":
                parts.append(str((seg.get("data") or {}).get("text", "")))
        return "".join(parts)
    return ""


def is_blocked_outbound(obj: dict) -> bool:
    action = obj.get("action")
    if action not in ("send_group_msg", "send_private_msg", "send_msg"):
        return False
    params = obj.get("params") or {}
    txt = extract_outbound_text(params)
    if any(pat in txt for pat in BLOCKED_OUTBOUND_PATTERNS):
        return True
    if SILENT_IDLE_RESET and _IDLE_RESET_OUTBOUND_RE.match(txt.strip()):
        return True
    return False


def is_permission_prompt(params: dict) -> bool:
    txt = extract_outbound_text(params)
    return any(m in txt for m in PERMISSION_PROMPT_MARKERS)


SEND_ACTIONS = ("send_group_msg", "send_private_msg", "send_msg")


def _cq_unescape(text: str) -> str:
    # Same unescaping NapCat applies to the text parts of a CQ-code string message
    return onebot_common.unescape_cq_value(text, unescape_comma=False)


def outbound_pure_text(params: dict):
    """Text of an outbound message that is nothing but text, else None.

    Anything with a CQ code or a non-text segment (image, file, @, reply ...) is
    left alone: those can't be carried into a forward card unchanged.
    """
    msg = params.get("message")
    if isinstance(msg, str):
        if "[CQ:" in msg:
            return None
        auto_escape = params.get("auto_escape")
        if auto_escape is True or str(auto_escape).lower() == "true":
            return msg
        return _cq_unescape(msg)
    if isinstance(msg, list) and msg:
        parts = []
        for seg in msg:
            if not isinstance(seg, dict) or seg.get("type") != "text":
                return None
            parts.append(str((seg.get("data") or {}).get("text", "")))
        return "".join(parts)
    return None


def is_long_text(text: str) -> bool:
    text = text.strip()
    return len(text) > FORWARD_MIN_CHARS or text.count("\n") + 1 > FORWARD_MIN_LINES


def _hard_split(text: str, max_chars: int):
    """Split by lines, then cut lines that alone exceed max_chars."""
    out, cur = [], ""
    for line in text.split("\n"):
        while len(line) > max_chars:
            if cur:
                out.append(cur)
                cur = ""
            out.append(line[:max_chars])
            line = line[max_chars:]
        if cur and len(cur) + 1 + len(line) > max_chars:
            out.append(cur)
            cur = line
        else:
            cur = f"{cur}\n{line}" if cur else line
    if cur:
        out.append(cur)
    return out


def split_forward_nodes(text: str, max_chars: int = None):
    """Split a long reply into chat-bubble sized pieces.

    Paragraph (blank line) boundaries are preferred, a ``` code block is never
    split at its inner blank lines, and small paragraphs are packed together.
    """
    max_chars = max_chars or FORWARD_NODE_MAX_CHARS
    paras, cur, in_code = [], [], False
    for line in text.strip().split("\n"):
        if line.strip().startswith("```"):
            in_code = not in_code
        if not line.strip() and not in_code:
            if cur:
                paras.append("\n".join(cur).strip("\n"))
                cur = []
            continue
        cur.append(line)
    if cur:
        paras.append("\n".join(cur).strip("\n"))

    nodes, buf = [], ""
    for para in paras:
        pieces = [para] if len(para) <= max_chars else _hard_split(para, max_chars)
        for piece in pieces:
            if buf and len(buf) + 2 + len(piece) > max_chars:
                nodes.append(buf)
                buf = piece
            else:
                buf = f"{buf}\n\n{piece}" if buf else piece
    if buf:
        nodes.append(buf)
    return [n for n in nodes if n.strip()] or [text]


def build_forward_request(obj: dict, actor_role: str = "member"):
    """Rewrite a long pure-text send_*_msg into a merged-forward request.

    Returns the new request dict (same echo), or None to send the original.
    """
    if not _plugin_enabled("long_msg_forward"):
        return None
    action = obj.get("action")
    if action not in SEND_ACTIONS:
        return None
    params = obj.get("params") or {}
    group_id = params.get("group_id")
    user_id = params.get("user_id")
    msg_type = params.get("message_type")
    if action == "send_group_msg" or (
        action == "send_msg" and (msg_type == "group" or (not msg_type and group_id))
    ):
        if not group_id:
            return None
        gid_str = str(group_id).strip()
        eff = bot_permissions.resolve_capability("forward_long_msg", group_id=gid_str)
        perm_ok = bot_permissions.is_allowed(
            "forward_long_msg", actor_role=actor_role, group_id=gid_str, is_dm=False
        )
        if not perm_ok:
            return None
        if not FORWARD_LONG_MSG_GROUP and not eff.get("overridden"):
            return None
        new_action, target = "send_group_forward_msg", {"group_id": group_id}
    else:
        if not user_id or not FORWARD_LONG_MSG_DM:
            return None
        if not bot_permissions.is_allowed(
            "forward_long_msg", actor_role=actor_role, group_id=None, is_dm=True
        ):
            return None
        new_action, target = "send_private_forward_msg", {"user_id": user_id}

    text = outbound_pure_text(params)
    if text is None or not is_long_text(text):
        return None

    sender = {"user_id": BOT_QQ_ID, "nickname": FORWARD_NICKNAME} if BOT_QQ_ID else {
        "nickname": FORWARD_NICKNAME
    }
    nodes = [
        {"type": "node", "data": dict(sender, content=[{"type": "text", "data": {"text": piece}}])}
        for piece in split_forward_nodes(text)
    ]
    req = {"action": new_action, "params": dict(target, messages=nodes)}
    if "echo" in obj:
        req["echo"] = obj["echo"]
    return req


def api_response_ok(obj: dict) -> bool:
    try:
        retcode = int(obj.get("retcode", 0) or 0)
    except (TypeError, ValueError):
        retcode = -1
    return retcode == 0 and str(obj.get("status", "ok")).lower() != "failed"


def normalize_inbound_mface(obj: dict, raw: str) -> str:
    """Convert OneBot `mface` (QQ market sticker) segments with safe public URLs into `image`
    segments so cc-connect downloads them just like regular images/stickers.
    Returns `raw` unchanged when no `mface` segment is present or sticker vision is disabled.
    """
    if not _sticker_vision_enabled():
        return raw
    msg = obj.get("message")
    if not isinstance(msg, list):
        return raw
    changed = False
    new_segs = []
    for seg in msg:
        if isinstance(seg, dict) and seg.get("type") == "mface":
            dt = seg.get("data") or {}
            url = str(dt.get("url") or "").strip()
            summary = str(dt.get("summary") or "").strip()
            if url:
                if onebot_common.is_safe_public_url(url, resolve_dns=True, allow_fake_ip_qq_media=True):
                    new_segs.append(
                        {
                            "type": "image",
                            "data": {
                                "url": url,
                                "summary": summary or "[商城表情]",
                                "sub_type": 1,
                            },
                        }
                    )
                else:
                    log(f"Blocked unsafe mface URL: {url[:120]}")
                    new_segs.append({"type": "text", "data": {"text": summary or "[商城表情]"}})
                changed = True
                continue
            elif summary:
                new_segs.append({"type": "text", "data": {"text": summary}})
                changed = True
                continue
        new_segs.append(seg)
    if not changed:
        return raw
    patched = dict(obj)
    patched["message"] = new_segs
    return json.dumps(patched, ensure_ascii=False)


def annotate_inbound_reply_forward(
    obj: dict, raw: str, is_group: bool, chat_id: str, sender_id: str
) -> str:
    """Attach an HMAC-signed reply/forward wire marker so cc-connect never drops
    forward-only or reply+@bot-only messages and agy-acp-wrapper knows the exact
    message_id, reply_id, and forward_ids without guessing from history.
    """
    if not isinstance(obj, dict):
        return raw
    plain = extract_outbound_text(obj).strip()
    # A marker suffix would land in a command's arguments, so leave real
    # commands alone. Under CC_COMMANDS_ADMIN_ONLY cc-connect parses "/" and
    # "!" text as commands only for admins; anyone else's "/..." or "!..." is
    # plain chat and keeps its reply/forward context like any other message.
    if plain[:1] in ("/", "!") and (
        not COMMANDS_ADMIN_ONLY or str(sender_id or "").strip() in ADMIN_QQ_IDS
    ):
        return raw

    reply_id, forward_ids = onebot_common.extract_reply_and_forward_ids(obj.get("message"))
    fwd_enabled = _forward_read_enabled(is_group=is_group)
    effective_fwds = forward_ids if fwd_enabled else []
    if not reply_id and not effective_fwds:
        return raw

    try:
        ev_ts = int(obj.get("time") or 0)
    except (TypeError, ValueError):
        ev_ts = 0
    if ev_ts <= 0:
        ev_ts = int(time.time())

    marker = onebot_common.build_context_wire_marker(
        mid=str(obj.get("message_id") or "").strip(),
        reply_id=reply_id,
        forward_ids=effective_fwds,
        ts=ev_ts,
        chat_type="group" if is_group else "private",
        chat_id=chat_id if is_group else sender_id,
        sender_id=sender_id,
        secret=_internal_ipc_secret(),
    )
    if not marker:
        if plain:
            return raw
        # Fallback when NAPCAT_TOKEN is unset: inject minimal text so cc-connect
        # still invokes wrapper (which falls back to NapCat history lookup).
        marker = "[合并转发]" if effective_fwds else "[引用消息]"

    try:
        patched = json.loads(raw)
        if not isinstance(patched, dict):
            patched = dict(obj)
    except Exception:
        patched = dict(obj)

    msg = patched.get("message")
    suffix = ("\n" if plain else "") + marker
    if isinstance(msg, list):
        new_segs = list(msg)
        new_segs.append({"type": "text", "data": {"text": suffix}})
        patched["message"] = new_segs
    elif isinstance(msg, str):
        patched["message"] = msg + suffix
    else:
        patched["message"] = [{"type": "text", "data": {"text": marker}}]
    return json.dumps(patched, ensure_ascii=False)


def annotate_inbound_bare_mention(obj: dict, raw: str) -> str:
    """Append an HMAC-signed bare-@bot marker so cc-connect delivers a bare @bot event."""
    if not isinstance(obj, dict):
        return raw
    try:
        patched = json.loads(raw)
        if not isinstance(patched, dict):
            patched = dict(obj)
    except Exception:
        patched = dict(obj)

    is_group = str(obj.get("message_type") or "").strip().lower() == "group" or bool(
        obj.get("group_id")
    )
    sender_id = str(obj.get("user_id") or "").strip()
    chat_id = str(obj.get("group_id") or "").strip() if is_group else sender_id
    try:
        ev_ts = int(obj.get("time") or 0)
    except (TypeError, ValueError):
        ev_ts = 0
    if ev_ts <= 0:
        ev_ts = int(time.time())

    if NAPCAT_TOKEN:
        marker = onebot_common.make_bare_mention_marker(
            secret=_internal_ipc_secret(),
            chat_type="group" if is_group else "private",
            chat_id=chat_id,
            sender_id=sender_id,
            ts=ev_ts,
        )
    else:
        marker = onebot_common.BARE_MENTION_MARKER
    if not marker:
        marker = onebot_common.BARE_MENTION_MARKER

    msg = patched.get("message")
    if isinstance(msg, list):
        new_segs = list(msg)
        new_segs.append({"type": "text", "data": {"text": marker}})
        patched["message"] = new_segs
    elif isinstance(msg, str):
        patched["message"] = msg + marker
    else:
        patched["message"] = [{"type": "text", "data": {"text": marker}}]
    return json.dumps(patched, ensure_ascii=False)


_URL_FILEID_RE = re.compile(r"[?&]fileid=([^&]+)")


def image_fingerprints(segments) -> list:
    """Stable ids for the pictures in a message (same picture -> same id).

    image: NapCat's `file` (an md5-style name) / file_unique / file_id, else the
    url's fileid parameter (rkey changes per fetch, so never the whole url);
    mface: package + emoji id.
    """
    fps = []
    if not isinstance(segments, list):
        return fps
    for seg in segments:
        if not isinstance(seg, dict):
            continue
        st = seg.get("type", "")
        dt = seg.get("data") or {}
        fp = ""
        if st == "image":
            for k in ("file_unique", "file", "file_id"):
                v = str(dt.get(k) or "").strip()
                if v and not v.startswith(("http://", "https://", "base64://")):
                    fp = "img:" + v.lower()
                    break
            if not fp:
                m = _URL_FILEID_RE.search(str(dt.get("url") or ""))
                if m:
                    fp = "img:" + m.group(1)
        elif st == "mface":
            eid = str(dt.get("emoji_id") or "").strip()
            if eid:
                fp = f"mface:{str(dt.get('emoji_package_id') or '').strip()}:{eid}"
        if fp and fp not in fps:
            fps.append(fp)
    return fps


class AmbientGate:
    """Per-group pacing of unaddressed (lurking) model turns. Pure state, no I/O.

    - gap: base gap doubled per consecutive ambient NO_REPLY turn, capped;
      during active conversation window, capped by active_conv_min_gap
    - hourly cap on ambient dispatches
    - image-only messages outside a live conversation: de-dup + small budget
    """

    MAX_STREAK = 10
    ACTIVE_CONV_SAFETY_CAP = 60

    def __init__(
        self,
        base_gap=AMBIENT_DISPATCH_MIN_GAP_SECS,
        max_gap=AMBIENT_MAX_GAP_SECS,
        max_per_hour=AMBIENT_MAX_PER_HOUR,
        backoff=AMBIENT_BACKOFF_ENABLED,
        image_budget=IMAGE_BUDGET_ENABLED,
        image_convo_secs=IMAGE_CONVO_SECS,
        image_dedup_secs=IMAGE_DEDUP_SECS,
        image_window_secs=IMAGE_AMBIENT_WINDOW_SECS,
        image_max=IMAGE_AMBIENT_MAX,
        active_conv_secs=None,
        active_conv_unlimited=False,
        active_conv_min_gap=ACTIVE_CONV_MIN_GAP_SECS,
        group_cfg_fn=None,
    ):
        self.base_gap = max(0.0, float(base_gap))
        self.max_gap = max(self.base_gap, float(max_gap))
        self.max_per_hour = int(max_per_hour)
        self.backoff = bool(backoff)
        self.image_budget = bool(image_budget)
        self.image_convo_secs = float(image_convo_secs)
        self.active_conv_secs = (
            self.image_convo_secs if active_conv_secs is None else float(active_conv_secs)
        )
        self.active_conv_unlimited = bool(active_conv_unlimited)
        self.active_conv_min_gap = max(
            0.0,
            float(
                ACTIVE_CONV_MIN_GAP_SECS
                if active_conv_min_gap is None
                else active_conv_min_gap
            ),
        )
        self.group_cfg_fn = group_cfg_fn
        self.image_dedup_secs = float(image_dedup_secs)
        self.image_window_secs = float(image_window_secs)
        self.image_max = int(image_max)
        self.last_dispatch = {}
        self.silent_streak = {}
        self.dispatch_hist = collections.defaultdict(collections.deque)
        self.active_conv_hist = collections.defaultdict(collections.deque)
        self.image_hist = collections.defaultdict(collections.deque)
        self.image_seen = collections.defaultdict(collections.OrderedDict)
        self.last_bot_spoke = {}
        self._cap_logged_at = {}

    def _cfg_for(self, chat_key: str) -> dict:
        if callable(self.group_cfg_fn) and isinstance(chat_key, str) and chat_key.startswith("g:"):
            try:
                return self.group_cfg_fn(chat_key[2:]) or {}
            except Exception:
                return {}
        return {}

    def current_gap(self, chat_key: str) -> float:
        cfg = self._cfg_for(chat_key)
        base_gap = (
            max(0.0, float(cfg["guard_ambient_gap_secs"]))
            if "guard_ambient_gap_secs" in cfg
            else self.base_gap
        )
        use_backoff = (
            bool(cfg["guard_ambient_backoff"])
            if "guard_ambient_backoff" in cfg
            else self.backoff
        )
        max_gap = max(base_gap, self.max_gap)
        streak = self.silent_streak.get(chat_key, 0) if use_backoff else 0
        return min(base_gap * (2 ** streak), max_gap) if streak else base_gap

    def in_convo(self, chat_key: str, now: float) -> bool:
        ts = self.last_bot_spoke.get(chat_key, 0.0)
        return ts > 0 and (now - ts) < self.image_convo_secs

    def in_active_convo(self, chat_key: str, now: float) -> bool:
        cfg = self._cfg_for(chat_key)
        if cfg.get("active_conv_followup") is False:
            return False
        ac_secs = (
            max(0.0, float(cfg["active_conv_window_secs"]))
            if "active_conv_window_secs" in cfg
            else self.active_conv_secs
        )
        ts = self.last_bot_spoke.get(chat_key, 0.0)
        return ac_secs > 0 and ts > 0 and (now - ts) < ac_secs

    def effective_gap(self, chat_key: str, now: float) -> float:
        gap = self.current_gap(chat_key)
        if self.in_active_convo(chat_key, now):
            cfg = self._cfg_for(chat_key)
            ac_min_gap = (
                max(0.0, float(cfg["active_conv_min_gap_secs"]))
                if "active_conv_min_gap_secs" in cfg
                else self.active_conv_min_gap
            )
            return min(gap, ac_min_gap)
        return gap

    def gap_wait(self, chat_key: str, now: float) -> float:
        """Pure query (no state mutation): seconds until dispatch gap opens (0.0 if open)."""
        last = self.last_dispatch.get(chat_key, 0.0)
        if last <= 0:
            return 0.0
        wait = self.effective_gap(chat_key, now) - (now - last)
        return wait if wait > 0.0 else 0.0

    @staticmethod
    def _trim(dq, now, window):
        while dq and now - dq[0] >= window:
            dq.popleft()

    def _record_image_seen(self, chat_key, now, fingerprints):
        seen = self.image_seen[chat_key]
        for fp in fingerprints:
            seen.pop(fp, None)
            seen[fp] = now
        while len(seen) > 300:
            seen.popitem(last=False)

    def _image_check(self, chat_key, now, fingerprints, record=True):
        """(ok, reason). Records sightings on rejection or when record=True."""
        seen = self.image_seen[chat_key]
        for fp, ts in list(seen.items()):
            if now - ts < self.image_dedup_secs:
                break
            seen.pop(fp, None)
        dup = any(
            fp in seen and now - seen[fp] < self.image_dedup_secs for fp in fingerprints
        )
        if dup:
            self._record_image_seen(chat_key, now, fingerprints)
            return False, "image_dup"
        hist = self.image_hist[chat_key]
        self._trim(hist, now, self.image_window_secs)
        if self.image_max <= 0 or len(hist) >= self.image_max:
            self._record_image_seen(chat_key, now, fingerprints)
            return False, "image_budget"
        if record:
            self._record_image_seen(chat_key, now, fingerprints)
        return True, ""

    def allow(self, chat_key: str, now: float, image_only=False, fingerprints=()) -> tuple:
        """Decide (and on success record) one ambient dispatch. Returns (ok, reason)."""
        cfg = self._cfg_for(chat_key)
        ac_unlim = (
            (int(cfg["active_conv_max_per_window"]) <= 0)
            if "active_conv_max_per_window" in cfg
            else self.active_conv_unlimited
        )
        in_live_convo = self.in_convo(chat_key, now)
        counts_image = bool(image_only and self.image_budget and not in_live_convo)
        # ACTIVE_CONV_UNLIMITED must NEVER disable image deduplication during live convo
        dedup_live_image = bool(image_only and self.image_budget and in_live_convo and ac_unlim)
        fps = list(fingerprints or ()) if (counts_image or dedup_live_image) else []
        if counts_image:
            ok, reason = self._image_check(chat_key, now, fps, record=False)
            if not ok:
                return False, reason
        elif dedup_live_image and fps:
            seen = self.image_seen[chat_key]
            for fp, ts in list(seen.items()):
                if now - ts < self.image_dedup_secs:
                    break
                seen.pop(fp, None)
            if any(fp in seen and now - seen[fp] < self.image_dedup_secs for fp in fps):
                self._record_image_seen(chat_key, now, fps)
                return False, "image_dup"
        if self.gap_wait(chat_key, now) > 0.0:
            return False, "gap"
        max_ph = (
            int(cfg["guard_ambient_max_per_hour"])
            if "guard_ambient_max_per_hour" in cfg
            else self.max_per_hour
        )
        bypass_hour_cap = bool(ac_unlim and self.in_active_convo(chat_key, now))
        hist = self.dispatch_hist[chat_key]
        self._trim(hist, now, 3600.0)
        if bypass_hour_cap:
            ac_hist = self.active_conv_hist[chat_key]
            self._trim(ac_hist, now, 3600.0)
            if len(ac_hist) >= self.ACTIVE_CONV_SAFETY_CAP:
                if now - self._cap_logged_at.get(chat_key, 0.0) > 600:
                    self._cap_logged_at[chat_key] = now
                    log(
                        f"Active conversation safety cap reached in {chat_key} "
                        f"({self.ACTIVE_CONV_SAFETY_CAP}/h); throttling"
                    )
                return False, "hour_cap"
        elif max_ph > 0 and len(hist) >= max_ph:
            if now - self._cap_logged_at.get(chat_key, 0.0) > 600:
                self._cap_logged_at[chat_key] = now
                log(f"Ambient hourly cap reached in {chat_key} ({max_ph}/h); lurking quietly")
            return False, "hour_cap"
        self.last_dispatch[chat_key] = now
        if bypass_hour_cap:
            self.active_conv_hist[chat_key].append(now)
        else:
            hist.append(now)
        if counts_image:
            self._record_image_seen(chat_key, now, fps)
            self.image_hist[chat_key].append(now)
        elif dedup_live_image and fps:
            self._record_image_seen(chat_key, now, fps)
        return True, ""

    def _set_streak(self, chat_key: str, value: int):
        old = self.silent_streak.get(chat_key, 0)
        value = max(0, min(int(value), self.MAX_STREAK))
        if value == old:
            return
        old_gap = self.current_gap(chat_key)
        if value:
            self.silent_streak[chat_key] = value
        else:
            self.silent_streak.pop(chat_key, None)
        new_gap = self.current_gap(chat_key)
        if self.backoff and new_gap != old_gap:
            log(f"Ambient back-off {chat_key}: streak {old} -> {value}, gap {old_gap:.0f}s -> {new_gap:.0f}s")

    def on_turn_done(self, chat_key: str, silent: bool, woke_model: bool, ambient: bool):
        if not silent:
            self._set_streak(chat_key, 0)
        elif woke_model and ambient:
            self._set_streak(chat_key, self.silent_streak.get(chat_key, 0) + 1)

    def on_addressed(self, chat_key: str):
        self._set_streak(chat_key, 0)

    def on_bot_spoke(self, chat_key: str, now: float):
        self.last_bot_spoke[chat_key] = now
        self._set_streak(chat_key, 0)


def analyze_inbound_group_event(obj: dict, bot_msg_ids: set):
    """Classify a OneBot group message event.

    Returns dict:
      ignore: bool (drop completely)
      priority: bool (explicit @bot, reply to bot, direct name, or admin slash cmd)
      soft_call: bool (sounds like calling bot)
      mentioned_other_only: bool
      bare_mention: bool (explicit @bot with no text/media/forward/reply)
      group_id: str
      user_id: str
      sender_name: str
      plain_text: str
    """
    uid = str(obj.get("user_id", ""))
    gid = str(obj.get("group_id", ""))
    sender = obj.get("sender") or {}
    sender_name = (sender.get("card") or sender.get("nickname") or uid).strip()

    res = {
        "ignore": False,
        "priority": False,
        "soft_call": False,
        "mentioned_other_only": False,
        "bare_mention": False,
        "group_id": gid,
        "user_id": uid,
        "sender_name": sender_name,
        "plain_text": "",
        # Picture(s) with no meaningful text, and stable ids of those pictures
        "image_only": False,
        "image_fps": [],
    }

    if (BOT_QQ_ID and uid == BOT_QQ_ID) or uid in IGNORED_BOT_QQ_IDS:
        res["ignore"] = True
        return res
    if sender_name.lower() in IGNORED_BOT_NAMES:
        res["ignore"] = True
        return res

    msg = obj.get("message")
    text_parts = []
    mem_cue_parts = []
    has_image = False
    has_media = False
    has_reply = False
    has_forward = False
    mentioned_bot = False
    mentioned_other = False
    replied_to_bot = False
    sticker_vision_on = _sticker_vision_enabled()
    forward_read_on = _forward_read_enabled(is_group=True)

    if isinstance(msg, list):
        for seg in msg:
            if not isinstance(seg, dict):
                continue
            st = seg.get("type", "")
            dt = seg.get("data") or {}
            if st == "text":
                text_parts.append(str(dt.get("text", "")))
            elif st == "at":
                qq = str(dt.get("qq", ""))
                if BOT_QQ_ID and qq == BOT_QQ_ID:
                    mentioned_bot = True
                elif qq and qq != "all":
                    mentioned_other = True
            elif st == "reply":
                rid = str(dt.get("id", "")).strip()
                if rid:
                    has_reply = True
                if rid and rid in bot_msg_ids:
                    replied_to_bot = True
            elif st == "image":
                has_image = True
                has_media = True
            elif st == "face":
                raw_face = dt.get("raw") if isinstance(dt.get("raw"), dict) else {}
                face_txt = str(raw_face.get("faceText") or "").strip().lstrip("/")
                if face_txt:
                    mem_cue_parts.append(f"[表情:{face_txt}]")
                else:
                    face_id = str(dt.get("id") or "").strip()
                    _face_alias = {
                        "277": "狗头",
                        "179": "狗头",
                        "178": "斜眼笑",
                        "264": "捂脸",
                        "20": "偷笑",
                    }.get(face_id)
                    if _face_alias:
                        mem_cue_parts.append(f"[表情:{_face_alias}]")
                    elif face_id:
                        mem_cue_parts.append(f"[表情:{face_id}]")
            elif st == "mface":
                mface_added_to_text = False
                if sticker_vision_on:
                    if dt.get("url"):
                        has_image = True
                        has_media = True
                    elif dt.get("summary"):
                        text_parts.append(str(dt.get("summary")))
                        mface_added_to_text = True
                if (not mface_added_to_text) and dt.get("summary"):
                    mem_cue_parts.append(str(dt.get("summary")).strip())
            elif st == "forward":
                mem_cue_parts.append("[合并转发]")
                if forward_read_on:
                    has_forward = True
            elif st in ("record", "file"):
                has_media = True
    elif isinstance(msg, str):
        text_parts.append(msg)
        if "[CQ:face,id=277" in msg:
            mem_cue_parts.append("[表情:狗头]")
        if BOT_QQ_ID and (
            f"[CQ:at,qq={BOT_QQ_ID}]" in msg or f"[CQ:at,qq={BOT_QQ_ID}," in msg
        ):
            mentioned_bot = True
        elif "[CQ:at,qq=" in msg and "[CQ:at,qq=all]" not in msg:
            mentioned_other = True
        cq_rid, cq_fwds = onebot_common.extract_reply_and_forward_ids(msg)
        if cq_rid:
            has_reply = True
            if cq_rid in bot_msg_ids:
                replied_to_bot = True
        if cq_fwds and forward_read_on:
            has_forward = True

    plain = re.sub(r"\[CQ:[^\]]+\]", "", "".join(text_parts)).strip()
    res["plain_text"] = plain
    if plain and mem_cue_parts:
        res["memory_text"] = f"{plain} {' '.join(mem_cue_parts[:3])}".strip()
    else:
        res["memory_text"] = plain
    res["has_forward"] = has_forward
    res["has_reply"] = has_reply
    res["has_image"] = has_image
    res["has_media"] = has_media
    res["mentioned_bot"] = mentioned_bot
    res["replied_to_bot"] = replied_to_bot
    low = plain.lower()

    # cc-connect's parseMessage ignores messages with empty text and no image/file/record
    # (e.g. QQ face/json-only messages). Never mark a group busy for something cc-connect
    # drops silently, EXCEPT forward-card messages (when forward reading is enabled),
    # reply+@bot/reply-to-bot messages, or bare @bot mentions, which ws-guard annotates
    # with text markers before forwarding to cc-connect.
    bare_mention = bool(
        mentioned_bot and not plain and not has_media and not has_forward and not has_reply
    )
    res["bare_mention"] = bare_mention
    can_annotate_empty = bool(
        has_forward or (has_reply and (mentioned_bot or replied_to_bot)) or bare_mention
    )
    if not plain and not has_media and not can_annotate_empty:
        res["ignore"] = True
        return res

    direct_name = any(n in low for n in DIRECT_CALL_NAMES)
    soft_cue = (
        (_group_soft_call_enabled(gid) if gid else _plugin_enabled("soft_call_wakeup"))
        and (not direct_name)
        and any(c in low for c in SOFT_CALL_CUES)
    )
    is_admin_cmd = bool(uid and uid in ADMIN_QQ_IDS) and plain.startswith("/")

    res["mentioned_other_only"] = bool(
        mentioned_other and not mentioned_bot and not replied_to_bot and not direct_name
    )
    res["priority"] = bool(mentioned_bot or replied_to_bot or direct_name or is_admin_cmd)
    res["soft_call"] = bool(soft_cue)

    low_signal_text = signal_filter.is_low_signal_text(plain)
    if has_image and low_signal_text:
        res["image_only"] = True
        res["image_fps"] = image_fingerprints(msg)

    # Drop purely media/empty noise (?, …, emoji, 哈哈哈) when not directly calling us
    if not res["priority"] and not res["soft_call"]:
        if res["mentioned_other_only"]:
            res["ignore"] = True
        elif low_signal_text and not has_image and not has_forward:
            res["ignore"] = True

    return res


def is_bot_sender(obj: dict) -> bool:
    """Our own account, or a bot on the ignore lists (they never join a repeat chain)."""
    uid = str(obj.get("user_id", ""))
    sender = obj.get("sender") or {}
    name = (sender.get("card") or sender.get("nickname") or uid).strip().lower()
    return bool(
        (BOT_QQ_ID and uid == BOT_QQ_ID) or uid in IGNORED_BOT_QQ_IDS or name in IGNORED_BOT_NAMES
    )


def outbound_group_key(action, params: dict) -> str:
    """g:<id> for a group send, else ""."""
    gid = str(params.get("group_id") or "").strip()
    if not gid:
        return ""
    if action == "send_group_msg" or params.get("message_type") == "group" or not params.get("user_id"):
        return f"g:{gid}"
    return ""


class GuardBridge:
    def __init__(self):
        self.client_ws = None
        self.upstream_ws = None
        # Track recent bot message IDs so we detect replies to bot
        self.bot_msg_ids = collections.deque(maxlen=400)
        self.bot_msg_id_set = set()
        # Track echo -> (chat_key, sent_ts) for capturing bot's sent message_ids and
        # syncing busy-gate release with actual NapCat send completion
        self.pending_send_echoes = {}
        # Track echo -> (chat_key, text, reply_to_id, sent_ts) to archive bot replies
        # with their real OneBot message_id once NapCat confirms delivery
        self.pending_outbound_archive = {}
        self.active_send_counts = collections.defaultdict(int)
        # echo -> (original plain send request, sent_ts) for long replies rewritten
        # into a forward card; resent as-is if NapCat rejects the card
        self.forward_fallbacks = {}

        # Pure per-chat turn scheduler (busy leases, Turn-IDs, dedup, causal anchor,
        # priority queues, follow-up promotion, same-sender coalescing, micro-debounce)
        self.scheduler = chat_scheduler.ChatScheduler(
            priority_queue_maxlen=PRIORITY_QUEUE_MAXLEN,
            followup_window_secs=FOLLOWUP_WINDOW_SECS,
            reconnect_preserve_secs=RECONNECT_PRESERVE_SECS,
            busy_ttl_secs=BUSY_TTL_SECS,
            dm_busy_ttl_secs=DM_BUSY_TTL_SECS,
        )
        # Direct aliases to scheduler collections (preserves full API & test compatibility)
        self.busy_chats = self.scheduler.busy_chats
        self.active_turn_role = self.scheduler.active_turn_role
        self.active_turn_is_global_admin = self.scheduler.active_turn_is_global_admin
        self.priority_queues = self.scheduler.priority_queues
        self.latest_ambient = self.scheduler.latest_ambient
        # Micro-debounce asyncio timer tasks: chat_key -> asyncio.Task
        self.debounce_tasks = {}
        # Messages the model already answered together with an earlier turn:
        # chat_key -> OrderedDict[message_id -> reported_ts]
        self.covered_mids = {}
        # Recent inbound media timestamps per group so follow-up messages that
        # refer to just-posted pictures or forward cards are not dropped upstream
        self.recent_sender_image_ts = collections.defaultdict(dict)
        self.recent_group_image_ts = {}
        self.recent_group_forward_ts = {}
        # Ambient (lurking) pacing: gap + NO_REPLY back-off + hourly cap + image budget
        self.ambient_gate = AmbientGate(
            active_conv_secs=ACTIVE_CONV_WINDOW_SECS,
            active_conv_unlimited=ACTIVE_CONV_UNLIMITED,
            active_conv_min_gap=ACTIVE_CONV_MIN_GAP_SECS,
            group_cfg_fn=_group_listen_ov,
        )
        # Delayed release & active busy-TTL expiry tasks
        self.release_tasks = {}
        self.busy_expiry_tasks = {}
        # Ambient trailing dispatch tasks: chat_key -> asyncio.Task (and monotonic due ts)
        self.trailing_tasks = {}
        self._trailing_due = {}
        # DM chats whose current turn is blocked on a permission prompt:
        # chat_key -> prompt_ts. The next message from that chat skips the gate.
        self.awaiting_permission = {}
        # Repeat chain per group:
        # chat_key -> {key, segs, count, users, last_ts, offered_ts, followed_ts}
        self.repeat_chains = {}
        # The chain last handed to the model per group (its FOLLOW_REPEAT answer
        # may arrive after the chat has moved on)
        self.repeat_offers = {}
        self.last_repeat_offer = {}
        # Inbound poke cooldown per chat_key, sender display-name cache & synthetic msg_id counter
        self.last_inbound_poke_ts = {}
        self._poke_sender_cache = {}
        self._poke_sender_cache_lock = threading.Lock()
        self._poke_msg_seq = -(int(time.time() * 10) % 1_000_000_000 + 1000)
        # Inbound group-join batching & per-group wakeup cooldown
        self.pending_group_joins = {}
        self.group_join_tasks = {}
        self.last_group_join_ts = {}
        # Fire-and-forget background tasks (bounded to prevent poke/join task floods)
        self._bg_tasks = set()
        self._max_bg_tasks = 32

    def _spawn_bg(self, coro):
        if len(self._bg_tasks) >= self._max_bg_tasks:
            log(f"Background task cap reached ({self._max_bg_tasks}); dropping burst notice task")
            try:
                coro.close()
            except Exception:
                pass
            return None
        task = asyncio.create_task(coro)
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        return task

    async def _on_group_request(self, obj: dict):
        if group_requests is None:
            return
        gid = str(obj.get("group_id") or "").strip()
        uid = str(obj.get("user_id") or "").strip()
        sub_type = str(obj.get("sub_type") or "add").strip()
        if not gid or not _is_ascii_digits(gid):
            return
        _maybe_reload_live_guard_flags(self.ambient_gate)
        if GROUP_WHITELIST_ENABLED and gid not in GROUP_WHITELIST_IDS:
            log(f"Ignored group join request g:{gid} u:{uid} (not in group whitelist)")
            return
        if not _is_group_enabled(gid):
            log(f"Ignored group join request g:{gid} u:{uid} (group disabled)")
            return
        try:
            loop = asyncio.get_running_loop()
            res = await loop.run_in_executor(
                _GROUP_REQ_EXECUTOR,
                lambda: group_requests.handle_ws_request_event(
                    obj,
                    napcat_call=_napcat_http_post,
                    admin_qq_ids=ADMIN_QQ_IDS,
                ),
            )
            if isinstance(res, dict):
                req_obj = res.get("request") if isinstance(res.get("request"), dict) else {}
                eval_obj = res.get("evaluation") if isinstance(res.get("evaluation"), dict) else {}
                dec_obj = res.get("decision") if isinstance(res.get("decision"), dict) else {}
                status = (
                    req_obj.get("status")
                    or eval_obj.get("action")
                    or ("handled" if res.get("handled") else "pending")
                )
                detail = dec_obj.get("error") or eval_obj.get("reason") or ""
                suffix = f" ({detail})" if detail else ""
                log(f"Group join request g:{gid} u:{uid} ({sub_type}) -> {status}{suffix}")
            else:
                log(f"Group join request g:{gid} u:{uid} ({sub_type}) -> processed")
        except Exception as exc:
            log(f"Group join request g:{gid} u:{uid} ({sub_type}) error: {exc}")

    async def _on_group_increase_notice(self, obj: dict):
        if group_requests is None:
            return
        gid = str(obj.get("group_id") or "").strip()
        uid = str(obj.get("user_id") or "").strip()
        op = str(obj.get("operator_id") or "").strip()
        if not gid or not uid or not _is_ascii_digits(gid):
            return
        _maybe_reload_live_guard_flags(self.ambient_gate)
        if GROUP_WHITELIST_ENABLED and gid not in GROUP_WHITELIST_IDS:
            return
        if not _is_group_enabled(gid):
            return
        try:
            updated = await asyncio.to_thread(
                group_requests.mark_external_group_increase,
                gid,
                uid,
                operator_id=op,
            )
            if updated:
                log(
                    f"Group increase notice g:{gid} u:{uid} (op:{op or '?'}) "
                    f"-> marked {updated} pending request(s)"
                )
        except Exception as exc:
            log(f"Group increase notice g:{gid} u:{uid} error: {exc}")

    def _next_poke_msg_id(self) -> int:
        self._poke_msg_seq -= 1
        if self._poke_msg_seq < -2_000_000_000:
            self._poke_msg_seq = -1000
        return self._poke_msg_seq

    def _resolve_poke_sender(self, is_group: bool, group_id: str, user_id: str):
        """Best-effort cached lookup of (card, nickname) via NapCat HTTP API (thread-safe)."""
        cache_key = (f"g:{group_id}" if is_group else "dm", str(user_id))
        now_mono = time.monotonic()
        with self._poke_sender_cache_lock:
            cached = self._poke_sender_cache.get(cache_key)
            if cached and (now_mono - cached[2]) < 600.0:
                return cached[0], cached[1]
        card = ""
        nick = ""
        try:
            if not _is_ascii_digits(user_id):
                return "", ""
            uid_int = int(user_id)
            if is_group and _is_ascii_digits(group_id):
                ok, data, _ = _napcat_http_post(
                    "get_group_member_info",
                    {"group_id": int(group_id), "user_id": uid_int, "no_cache": False},
                    timeout=1.5,
                )
                if ok and isinstance(data, dict):
                    card = str(data.get("card") or "").strip()
                    nick = str(data.get("nickname") or "").strip()
            else:
                ok, data, _ = _napcat_http_post(
                    "get_stranger_info",
                    {"user_id": uid_int, "no_cache": False},
                    timeout=1.5,
                )
                if ok and isinstance(data, dict):
                    nick = str(data.get("remark") or data.get("nickname") or "").strip()
        except Exception:
            pass
        with self._poke_sender_cache_lock:
            if len(self._poke_sender_cache) > 500:
                cutoff = now_mono - 600.0
                for k in [k for k, v in self._poke_sender_cache.items() if v[2] < cutoff]:
                    self._poke_sender_cache.pop(k, None)
                if len(self._poke_sender_cache) > 500:
                    self._poke_sender_cache.clear()
            self._poke_sender_cache[cache_key] = (card, nick, now_mono)
        return card, nick

    async def _on_inbound_poke(self, obj: dict) -> bool:
        """Convert an inbound QQ poke notice targeting the bot into a synthetic message turn."""
        try:
            poke = onebot_common.parse_onebot_poke_notice(obj, bot_qq_id=BOT_QQ_ID)
            if not poke or not poke["targets_bot"] or poke["from_self"]:
                return False
            actor_id = poke["actor_id"]
            if not actor_id or not _is_ascii_digits(actor_id) or actor_id in IGNORED_BOT_QQ_IDS:
                return False

            is_group = bool(poke["is_group"])
            gid = poke["group_id"]
            _maybe_reload_live_guard_flags(self.ambient_gate)
            if is_group and GROUP_WHITELIST_ENABLED and gid not in GROUP_WHITELIST_IDS:
                return False
            if is_group and not _is_group_enabled(gid):
                return False
            poke_on, poke_cd = _group_poke_listen_cfg(is_group, gid)
            if not poke_on:
                return False

            chat_key = f"g:{gid}" if is_group else f"dm:{actor_id}"
            now_mono = time.monotonic()
            prev_ts = self.last_inbound_poke_ts.get(chat_key)
            if poke_cd > 0 and prev_ts is not None and (now_mono - prev_ts) < poke_cd:
                log(f"Skipped inbound poke in {chat_key} by {actor_id} (cooldown {poke_cd:g}s)")
                return False
            self.last_inbound_poke_ts[chat_key] = now_mono
            if len(self.last_inbound_poke_ts) > 200:
                cutoff = now_mono - 3600.0
                for k in [k for k, ts in self.last_inbound_poke_ts.items() if ts < cutoff]:
                    self.last_inbound_poke_ts.pop(k, None)

            card, nick = await asyncio.to_thread(
                self._resolve_poke_sender, is_group, gid, actor_id
            )
            safe_card = _sanitize_sender_field(card)
            safe_nick = _sanitize_sender_field(nick)
            sender_name = (safe_card or safe_nick or actor_id).strip()
            if sender_name.lower() in IGNORED_BOT_NAMES:
                if prev_ts is None:
                    self.last_inbound_poke_ts.pop(chat_key, None)
                else:
                    self.last_inbound_poke_ts[chat_key] = prev_ts
                return False

            now_ts = int(time.time())
            bot_id = poke["bot_id"] or BOT_QQ_ID
            wire_text = onebot_common.build_poke_marker(
                action=poke["action"],
                suffix=poke["suffix"],
                ts=now_ts,
                chat_type="group" if is_group else "private",
                chat_id=gid if is_group else actor_id,
                sender_id=actor_id,
                secret=_internal_ipc_secret(),
            )
            if is_group and bot_id:
                segments = [
                    {"type": "at", "data": {"qq": bot_id}},
                    {"type": "text", "data": {"text": wire_text}},
                ]
            else:
                segments = [{"type": "text", "data": {"text": wire_text}}]

            mid = self._next_poke_msg_id()
            synth_obj = {
                "time": now_ts,
                "self_id": int(bot_id) if _is_ascii_digits(bot_id) else 0,
                "post_type": "message",
                "message_type": "group" if is_group else "private",
                "sub_type": "normal" if is_group else "friend",
                "message_id": mid,
                "user_id": int(actor_id),
                "message": segments,
                "raw_message": wire_text,
                "sender": {
                    "user_id": int(actor_id),
                    "nickname": safe_nick or sender_name,
                    "card": safe_card if is_group else "",
                },
            }
            if is_group:
                synth_obj["group_id"] = int(gid)
            synth_raw = json.dumps(synth_obj, ensure_ascii=False)

            eff_admin = _is_effective_admin(actor_id, gid, is_group=is_group)
            in_ctx = {
                "is_group": is_group,
                "is_dm": not is_group,
                "is_poke": True,
                "group_id": gid if is_group else "",
                "user_id": actor_id,
                "chat_key": chat_key,
                "is_admin": eff_admin,
                "bot_qq_id": bot_id,
            }
            synth_obj, synth_raw, should_drop = await _apply_ws_inbound_hooks_async(synth_obj, synth_raw, in_ctx)
            if should_drop:
                return False
            # Re-check whitelist/enabled/admin if an inbound hook modified group_id or user_id
            hook_gid = str(synth_obj.get("group_id") or "").strip() if is_group else ""
            hook_uid = str(synth_obj.get("user_id") or "").strip()
            if (is_group and hook_gid != gid) or hook_uid != actor_id:
                gid = hook_gid if is_group else ""
                actor_id = hook_uid
                if not actor_id or not _is_ascii_digits(actor_id) or is_bot_sender(synth_obj):
                    return False
                if is_group:
                    if not gid or not _is_ascii_digits(gid):
                        return False
                    if GROUP_WHITELIST_ENABLED and gid not in GROUP_WHITELIST_IDS:
                        return False
                    if not _is_group_enabled(gid):
                        return False
                chat_key = f"g:{gid}" if is_group else f"dm:{actor_id}"
                eff_admin = _is_effective_admin(actor_id, gid, is_group=is_group)
            synth_obj, synth_raw = _sanitize_inbound_sender_fields(synth_obj, synth_raw)

            if _history_archive_enabled():
                arch_obj = dict(synth_obj)
                arch_text = f"[戳一戳: {poke['description']}]"
                arch_obj["message"] = [{"type": "text", "data": {"text": arch_text}}]
                arch_obj["raw_message"] = arch_text
                chat_history.record_onebot_event_async(
                    arch_obj, bot_qq_id=BOT_QQ_ID, ignored_bot_ids=IGNORED_BOT_QQ_IDS
                )

            if not self.client_ws or self.client_ws.closed:
                return False

            sender_role = "admin" if eff_admin else "member"
            is_global_admin = bool(actor_id and actor_id in ADMIN_QQ_IDS)
            if is_group:
                self.ambient_gate.on_addressed(chat_key)
            ref_mid = self.scheduler.get_last_real_mid(chat_key) if is_group else ""
            poke_meta = {
                "uid": actor_id,
                "mid": str(mid),
                "ref_mid": ref_mid,
                "ts": now_ts,
                "addr": True,
                "soft": False,
                "is_poke": True,
                "poke_description": poke["description"],
                "is_global_admin": is_global_admin,
                "plain_text": "",
            }
            log(f"Inbound poke -> {chat_key} by {sender_name}({actor_id}): {poke['description']}")
            if await self._handle_debounce_interaction(
                chat_key,
                uid=actor_id,
                raw=synth_raw,
                role=sender_role,
                is_global_admin=is_global_admin,
                meta=poke_meta,
                is_priority_or_dm=True,
            ):
                return True
            if self.is_chat_busy(chat_key):
                self._enqueue_priority(chat_key, (synth_raw, sender_role), meta=poke_meta)
                return True
            return await self._dispatch_to_client(
                chat_key,
                synth_raw,
                actor_role=sender_role,
                is_global_admin=is_global_admin,
                turn_meta=poke_meta,
            )
        except Exception as exc:
            log(f"Inbound poke handling error: {exc}")
            return False

    def _cancel_all_group_join_tasks(self):
        """Cancel all pending group-join batch timers and clear buffered newcomers."""
        for t in self.group_join_tasks.values():
            if t and not t.done():
                t.cancel()
        self.group_join_tasks.clear()
        self.pending_group_joins.clear()

    def _resolve_join_member(self, group_id: str, user_id: str):
        """Resolve a newcomer's `(card, nickname)` with get_stranger_info fallback."""
        card, nick = self._resolve_poke_sender(True, group_id, user_id)
        if not card and not nick:
            _, stranger_nick = self._resolve_poke_sender(False, "", user_id)
            if stranger_nick:
                nick = stranger_nick
                with self._poke_sender_cache_lock:
                    self._poke_sender_cache[(f"g:{group_id}", str(user_id))] = (
                        "",
                        nick,
                        time.monotonic(),
                    )
        return card, nick

    async def _on_group_join(self, obj: dict) -> bool:
        """Archive inbound group_increase notice and batch-schedule a synthetic welcome turn."""
        try:
            ev = onebot_common.parse_onebot_group_increase_notice(obj, bot_qq_id=BOT_QQ_ID)
            if not ev or ev["is_self"]:
                return False
            gid = ev["group_id"]
            uid = ev["user_id"]
            op = ev["operator_id"]
            sub_type = ev["sub_type"]
            ev_ts = ev["ts"]
            bot_id = ev["bot_id"] or BOT_QQ_ID
            if uid in IGNORED_BOT_QQ_IDS:
                return False

            _maybe_reload_live_guard_flags(self.ambient_gate)
            if GROUP_WHITELIST_ENABLED and gid not in GROUP_WHITELIST_IDS:
                return False
            if not _is_group_enabled(gid):
                return False

            card, nick = await asyncio.to_thread(self._resolve_join_member, gid, uid)
            safe_card = _sanitize_sender_field(card)
            safe_nick = _sanitize_sender_field(nick)
            display_name = prompt_diet.sanitize_nickname(safe_card or safe_nick or uid, fallback=uid)
            if display_name.lower() in IGNORED_BOT_NAMES:
                return False

            if _history_archive_enabled():
                if sub_type == "invite":
                    if op and op != uid:
                        op_card, op_nick = await asyncio.to_thread(
                            self._resolve_poke_sender, True, gid, op
                        )
                        op_name = prompt_diet.sanitize_nickname(
                            op_card or op_nick or op, fallback=op
                        )
                        via = f"被{op_name}邀请"
                    else:
                        via = "受邀进群"
                else:
                    via = "管理员同意"
                arch_text = f"[新人进群: {display_name}({uid}) · {via}]"
                arch_obj = {
                    "time": ev_ts,
                    "self_id": int(bot_id) if _is_ascii_digits(bot_id) else 0,
                    "post_type": "message",
                    "message_type": "group",
                    "sub_type": "normal",
                    "message_id": self._next_poke_msg_id(),
                    "group_id": int(gid),
                    "user_id": int(uid),
                    "message": [{"type": "text", "data": {"text": arch_text}}],
                    "raw_message": arch_text,
                    "sender": {
                        "user_id": int(uid),
                        "nickname": safe_nick or display_name,
                        "card": safe_card,
                    },
                }
                chat_history.record_onebot_event_async(
                    arch_obj, bot_qq_id=BOT_QQ_ID, ignored_bot_ids=IGNORED_BOT_QQ_IDS
                )

            join_listen_on, _, _ = _group_join_cfg(gid)
            if not join_listen_on:
                return False

            chat_key = f"g:{gid}"
            entry = {
                "group_id": gid,
                "user_id": uid,
                "name": display_name,
                "card": safe_card,
                "nickname": safe_nick or display_name,
                "operator_id": op,
                "sub_type": sub_type,
                "ts": ev_ts,
                "bot_id": bot_id,
            }
            batch = self.pending_group_joins.setdefault(chat_key, [])
            if not any(m["user_id"] == uid for m in batch):
                batch.append(entry)

            existing_task = self.group_join_tasks.get(chat_key)
            if existing_task is None or existing_task.done():
                delay = max(0.0, float(JOIN_BATCH_SECS))
                self.group_join_tasks[chat_key] = asyncio.create_task(
                    self._flush_group_join_batch(chat_key, delay)
                )
            return True
        except Exception as exc:
            log(f"Group join handling error: {exc}")
            return False

    async def _flush_group_join_batch(self, chat_key: str, delay: float) -> bool:
        """Flush a group's batched newcomers into one synthetic message turn."""
        cur_task = asyncio.current_task()
        try:
            await asyncio.sleep(max(0.0, float(delay)))
        except asyncio.CancelledError:
            if self.group_join_tasks.get(chat_key) is cur_task:
                self.group_join_tasks.pop(chat_key, None)
            return False
        if self.group_join_tasks.get(chat_key) is cur_task:
            self.group_join_tasks.pop(chat_key, None)
        batch = self.pending_group_joins.pop(chat_key, None)
        if not batch:
            return False

        try:
            gid = batch[0]["group_id"]
            _maybe_reload_live_guard_flags(self.ambient_gate)
            if GROUP_WHITELIST_ENABLED and gid not in GROUP_WHITELIST_IDS:
                return False
            if not _is_group_enabled(gid):
                return False
            join_listen_on, join_greet_on, join_cd = _group_join_cfg(gid)
            if not join_listen_on:
                return False

            capped = batch[: onebot_common._JOIN_MARKER_MAX_MEMBERS]
            summary_parts = [f"{m['name']}({m['user_id']})" for m in capped]
            if len(batch) > len(capped):
                summary_parts.append(f"等共{len(batch)}人")
            summary_str = ", ".join(summary_parts)

            if not join_greet_on:
                log(f"Skipped group join wakeup in {chat_key} ({summary_str}): greet disabled")
                return False

            now_mono = time.monotonic()
            prev_ts = self.last_group_join_ts.get(chat_key)
            if join_cd > 0 and prev_ts is not None and (now_mono - prev_ts) < join_cd:
                log(
                    f"Skipped group join wakeup in {chat_key} ({summary_str}): "
                    f"cooldown {join_cd:g}s"
                )
                return False

            if not self.client_ws or self.client_ws.closed:
                return False

            last_m = capped[-1]
            bot_id = last_m.get("bot_id") or BOT_QQ_ID
            now_ts = int(time.time())
            op_id = ""
            sub_type = last_m.get("sub_type") or "approve"
            for m in reversed(capped):
                if m.get("operator_id"):
                    op_id = m["operator_id"]
                    sub_type = m.get("sub_type") or sub_type
                    break

            wire_text = onebot_common.build_join_marker(
                user_ids=[m["user_id"] for m in capped],
                names=[m["name"] for m in capped],
                operator_id=op_id,
                sub_type=sub_type,
                ts=now_ts,
                chat_id=gid,
                secret=_internal_ipc_secret(),
            )
            if not wire_text:
                return False

            if bot_id:
                segments = [
                    {"type": "at", "data": {"qq": bot_id}},
                    {"type": "text", "data": {"text": wire_text}},
                ]
            else:
                segments = [{"type": "text", "data": {"text": wire_text}}]

            mid = self._next_poke_msg_id()
            last_uid = last_m["user_id"]
            synth_obj = {
                "time": now_ts,
                "self_id": int(bot_id) if _is_ascii_digits(bot_id) else 0,
                "post_type": "message",
                "message_type": "group",
                "sub_type": "normal",
                "message_id": mid,
                "group_id": int(gid),
                "user_id": int(last_uid),
                "message": segments,
                "raw_message": wire_text,
                "sender": {
                    "user_id": int(last_uid),
                    "nickname": _sanitize_sender_field(last_m.get("nickname") or last_m["name"]),
                    "card": _sanitize_sender_field(last_m.get("card") or ""),
                },
            }
            synth_raw = json.dumps(synth_obj, ensure_ascii=False)

            in_ctx = {
                "is_group": True,
                "is_dm": False,
                "is_join": True,
                "group_id": gid,
                "user_id": last_uid,
                "chat_key": chat_key,
                "is_admin": False,
                "bot_qq_id": bot_id,
            }
            synth_obj, synth_raw, should_drop = await _apply_ws_inbound_hooks_async(
                synth_obj, synth_raw, in_ctx
            )
            if should_drop:
                return False
            hook_gid = str(synth_obj.get("group_id") or "").strip()
            hook_uid = str(synth_obj.get("user_id") or "").strip()
            if hook_gid != gid or hook_uid != last_uid:
                if not hook_gid or not _is_ascii_digits(hook_gid) or not _is_ascii_digits(hook_uid):
                    return False
                if GROUP_WHITELIST_ENABLED and hook_gid not in GROUP_WHITELIST_IDS:
                    return False
                if not _is_group_enabled(hook_gid) or is_bot_sender(synth_obj):
                    return False
                gid = hook_gid
                chat_key = f"g:{gid}"
            synth_obj, synth_raw = _sanitize_inbound_sender_fields(synth_obj, synth_raw)

            self.last_group_join_ts[chat_key] = now_mono
            if len(self.last_group_join_ts) > 200:
                cutoff = now_mono - 3600.0
                for k in [k for k, ts in self.last_group_join_ts.items() if ts < cutoff]:
                    self.last_group_join_ts.pop(k, None)

            self.ambient_gate.on_addressed(chat_key)
            ref_mid = self.scheduler.get_last_real_mid(chat_key)
            join_meta = {
                "uid": last_uid,
                "mid": str(mid),
                "ref_mid": ref_mid,
                "ts": now_ts,
                "addr": True,
                "soft": False,
                "is_join": True,
                "is_global_admin": False,
                "plain_text": "",
            }
            log(f"Group join -> {chat_key}: {summary_str}")
            if await self._handle_debounce_interaction(
                chat_key,
                uid=last_uid,
                raw=synth_raw,
                role="autonomous",
                is_global_admin=False,
                meta=join_meta,
                is_priority_or_dm=True,
            ):
                return True
            if self.is_chat_busy(chat_key):
                self._enqueue_priority(chat_key, (synth_raw, "autonomous"), meta=join_meta)
                return True
            sent_ok = await self._dispatch_to_client(
                chat_key,
                synth_raw,
                actor_role="autonomous",
                is_global_admin=False,
                turn_meta=join_meta,
            )
            if not sent_ok:
                if prev_ts is None:
                    self.last_group_join_ts.pop(chat_key, None)
                else:
                    self.last_group_join_ts[chat_key] = prev_ts
                return False
            return True
        except Exception as exc:
            log(f"Group join batch flush error in {chat_key}: {exc}")
            return False

    def remember_bot_msg_id(self, mid):
        mid_s = str(mid or "").strip()
        if not mid_s or mid_s == "0" or mid_s in self.bot_msg_id_set:
            return
        if len(self.bot_msg_ids) == self.bot_msg_ids.maxlen:
            old = self.bot_msg_ids.popleft()
            self.bot_msg_id_set.discard(old)
        self.bot_msg_ids.append(mid_s)
        self.bot_msg_id_set.add(mid_s)

    def _prune_stale_send_echoes(self, max_age=25.0):
        cutoff = time.time() - max_age
        stale = [k for k, (_, ts) in self.pending_send_echoes.items() if ts < cutoff]
        for k in stale:
            chat_key, _ = self.pending_send_echoes.pop(k)
            if chat_key and self.active_send_counts.get(chat_key, 0) > 0:
                self.active_send_counts[chat_key] -= 1
            self.pending_outbound_archive.pop(k, None)
        stale_arch = [k for k, item in self.pending_outbound_archive.items() if item[3] < cutoff]
        for k in stale_arch:
            self.pending_outbound_archive.pop(k, None)

    def is_chat_busy(self, chat_key: str) -> bool:
        self.scheduler.busy_ttl_secs = BUSY_TTL_SECS
        self.scheduler.dm_busy_ttl_secs = DM_BUSY_TTL_SECS
        return self.scheduler.is_chat_busy(chat_key)

    def should_accept_done(self, chat_key: str, tid=0) -> bool:
        return self.scheduler.should_accept_done(chat_key, tid)

    def _enqueue_priority(self, chat_key: str, item, meta=None):
        self.scheduler.priority_queue_maxlen = PRIORITY_QUEUE_MAXLEN
        evicted = self.scheduler.enqueue_priority(chat_key, item, meta=meta)
        if evicted is not None:
            log(
                f"Priority queue full ({self.scheduler.priority_queue_maxlen}) in {chat_key}; "
                f"dropped mid={evicted.get('mid') or '?'} (reason=queue_overflow)"
            )
            if isinstance(evicted.get("info"), dict):
                self.record_skipped(evicted["info"])

    def _cancel_debounce_task(self, chat_key: str):
        prev = self.debounce_tasks.pop(chat_key, None)
        if prev and not prev.done():
            prev.cancel()

    def _cancel_all_debounce_tasks(self):
        for t in self.debounce_tasks.values():
            if t and not t.done():
                t.cancel()
        self.debounce_tasks.clear()

    def _schedule_debounce(self, chat_key: str, delay_secs: float):
        self._cancel_debounce_task(chat_key)
        task = asyncio.create_task(self._debounce_fire(chat_key, max(0.0, float(delay_secs))))
        self.debounce_tasks[chat_key] = task

    async def _debounce_fire(self, chat_key: str, delay_secs: float):
        cur_task = asyncio.current_task()
        try:
            await asyncio.sleep(delay_secs)
        except asyncio.CancelledError:
            if self.debounce_tasks.get(chat_key) is cur_task:
                self.debounce_tasks.pop(chat_key, None)
            return
        if self.debounce_tasks.get(chat_key) is cur_task:
            self.debounce_tasks.pop(chat_key, None)
        if not self.client_ws or self.client_ws.closed:
            return
        dispatched = self.scheduler.pop_debounce_dispatch(chat_key, bot_qq_id=BOT_QQ_ID)
        if dispatched is None:
            return
        raw, role, is_gadmin, meta = dispatched
        if self.is_chat_busy(chat_key):
            self._enqueue_priority(chat_key, (raw, role), meta=meta)
            return
        await self._dispatch_to_client(
            chat_key, raw, actor_role=role, is_global_admin=is_gadmin, turn_meta=meta
        )

    async def _handle_debounce_interaction(
        self,
        chat_key: str,
        *,
        uid: str,
        raw: str,
        role: str,
        is_global_admin: bool,
        meta: dict,
        is_priority_or_dm: bool,
        is_image_only_dm: bool = False,
        ambient_info: dict = None,
    ) -> bool:
        """Interact with any active micro-debounce slot. Returns True if event was fully handled."""
        action, payload = self.scheduler.inspect_debounce_on_incoming(
            chat_key,
            uid=uid,
            raw=raw,
            role=role,
            is_global_admin=is_global_admin,
            meta=meta,
            is_priority_or_dm=is_priority_or_dm,
            is_image_only_dm=is_image_only_dm,
            bot_qq_id=BOT_QQ_ID,
        )
        if action == "none":
            return False
        if action == "extend":
            self._schedule_debounce(chat_key, DM_IMAGE_DEBOUNCE_SECS)
            return True
        if action == "dispatch_merged" and payload is not None:
            self._cancel_debounce_task(chat_key)
            m_raw, m_role, m_gadmin, m_meta = payload
            log(
                f"Coalesced {m_meta.get('coalesced_count', 2)} debounced message(s) "
                f"from u:{uid} in {chat_key}"
            )
            if self.is_chat_busy(chat_key):
                self._enqueue_priority(chat_key, (m_raw, m_role), meta=m_meta)
                return True
            await self._dispatch_to_client(
                chat_key, m_raw, actor_role=m_role, is_global_admin=m_gadmin, turn_meta=m_meta
            )
            return True
        if action == "flush_then_continue" and payload is not None:
            self._cancel_debounce_task(chat_key)
            f_raw, f_role, f_gadmin, f_meta = payload
            if self.is_chat_busy(chat_key):
                self._enqueue_priority(chat_key, (f_raw, f_role), meta=f_meta)
            else:
                await self._dispatch_to_client(
                    chat_key, f_raw, actor_role=f_role, is_global_admin=f_gadmin, turn_meta=f_meta
                )
            return False
        if action == "defer_bystander":
            if ambient_info is not None:
                prev = self.latest_ambient.get(chat_key)
                if prev:
                    self.record_skipped(prev[3])
                self.latest_ambient[chat_key] = (raw, False, time.time(), ambient_info)
            return True
        return False

    def _cleanup_send_echo(self, echo):
        if echo is None:
            return None
        ekey = str(echo)
        entry = self.pending_send_echoes.pop(ekey, None)
        if entry is not None:
            send_chat_key, _ = entry
            if send_chat_key and self.active_send_counts.get(send_chat_key, 0) > 0:
                self.active_send_counts[send_chat_key] -= 1
        self.pending_outbound_archive.pop(ekey, None)
        return entry

    def mark_chat_busy(
        self,
        chat_key: str,
        actor_role: str = "member",
        is_global_admin: bool = False,
        tid: int = 0,
        sender_uid: str = "",
        was_priority: bool = False,
        bare_mention: bool = False,
    ):
        prev_rel = self.release_tasks.pop(chat_key, None)
        if prev_rel and not prev_rel.done():
            prev_rel.cancel()
        safe_role = str(actor_role or "member").strip().lower()
        if safe_role not in bot_permissions.VALID_ROLES:
            safe_role = "autonomous"
        self.scheduler.mark_busy(
            chat_key,
            actor_role=safe_role,
            is_global_admin=is_global_admin,
            tid=tid,
            sender_uid=sender_uid,
            was_priority=was_priority,
            bare_mention=bare_mention,
        )
        # A new turn starts: any prompt left from an earlier turn is stale
        self.awaiting_permission.pop(chat_key, None)
        self._schedule_busy_expiry(chat_key, tid)

    def _schedule_busy_expiry(self, chat_key: str, tid: int):
        prev = self.busy_expiry_tasks.pop(chat_key, None)
        if prev and not prev.done():
            prev.cancel()
        ttl = self.scheduler.dm_busy_ttl_secs if chat_key.startswith("dm:") else self.scheduler.busy_ttl_secs
        if ttl <= 0:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return

        async def _expire():
            try:
                await asyncio.sleep(ttl + 0.05)
                if self.scheduler.active_turn_tid.get(chat_key) != tid and tid > 0:
                    return
                if not self.scheduler.is_chat_busy(chat_key):
                    await self.drain_next(chat_key)
            except asyncio.CancelledError:
                pass
            except Exception:
                pass

        self.busy_expiry_tasks[chat_key] = loop.create_task(_expire())

    def _build_wire_raw_with_envelope(
        self, chat_key: str, raw: str, tid: int, turn_meta: dict
    ) -> str:
        """Attach HMAC-signed `[QQ回合工单 ...]` turn envelope to non-command QQ events."""
        ipc_sec = _internal_ipc_secret()
        if not ipc_sec:
            return raw
        if turn_meta.get("is_cmd"):
            return raw
        is_group = chat_key.startswith("g:")
        if not is_group and not chat_key.startswith("dm:"):
            return raw
        chat_id = chat_key[2:] if is_group else chat_key[3:]
        sender_id = str(turn_meta.get("uid") or "").strip()
        if not sender_id:
            if not is_group:
                sender_id = chat_id
            else:
                try:
                    sender_id = str((json.loads(raw) or {}).get("user_id") or "").strip()
                except Exception:
                    sender_id = ""
        if not chat_id or not sender_id:
            return raw
        env = turn_envelope.build_turn_envelope(
            secret=ipc_sec,
            chat_type="group" if is_group else "private",
            chat_id=chat_id,
            sender_id=sender_id,
            tid=tid,
            mid=str(turn_meta.get("mid") or ""),
            ref_mid=str(turn_meta.get("ref_mid") or ""),
            addr=bool(turn_meta.get("addr")),
            soft=bool(turn_meta.get("soft")),
            mids=turn_meta.get("mids") or (),
            reply_id=str(turn_meta.get("reply_id") or ""),
            forward_ids=turn_meta.get("forward_ids") or (),
            ts=int(time.time()),
        )
        if not env:
            return raw
        return turn_envelope.attach_turn_envelope_to_onebot_raw(
            raw,
            env,
            preserve_bare_mention_tail=bool(turn_meta.get("bare_mention")),
        )

    async def _dispatch_to_client(
        self,
        chat_key: str,
        raw: str,
        actor_role: str = "member",
        is_global_admin: bool = False,
        turn_meta: dict = None,
    ) -> bool:
        """Mark chat busy, refresh timestamp + Turn Envelope, and forward raw event to cc-connect."""
        meta = dict(turn_meta) if isinstance(turn_meta, dict) else {}
        if not meta:
            meta = chat_scheduler._infer_meta_from_raw(raw, role=actor_role)
            if chat_key.startswith("g:") and not meta.get("ref_mid"):
                meta["ref_mid"] = self.scheduler.get_last_real_mid(chat_key)

        # Refresh obj["time"] at dispatch time so queued/reconnected events are never
        # silently dropped by cc-connect's IsOldMessage(StartTime - 2s) check!
        now_i = int(time.time())
        try:
            parsed_ev = json.loads(raw)
            if isinstance(parsed_ev, dict) and parsed_ev.get("post_type") == "message":
                old_t = int(parsed_ev.get("time") or 0)
                if old_t < now_i - 1:
                    parsed_ev["time"] = now_i
                    raw = json.dumps(parsed_ev, ensure_ascii=False)
        except Exception:
            pass
        meta["ts"] = now_i

        # Known Go-internal commands (/status, /help, /new, etc.) are handled inside cc-connect
        # without ever reaching wrapper (no UDP done); exempt ONLY that known whitelist from busy-gate!
        plain_cmd = str(meta.get("plain_text") or "").strip()
        cmd_word = plain_cmd.lower().split(None, 1)[0] if plain_cmd[:1] in ("/", "!") else ""
        if meta.get("is_cmd") and cmd_word in _KNOWN_GO_INTERNAL_COMMANDS:
            try:
                await self.client_ws.send_text(raw)
                return True
            except Exception:
                return False

        tid = self.scheduler.next_tid()
        wire_raw = self._build_wire_raw_with_envelope(chat_key, raw, tid, meta)

        prev_busy = self.busy_chats.get(chat_key)
        prev_role = self.active_turn_role.get(chat_key)
        prev_gadmin = self.active_turn_is_global_admin.get(chat_key)
        prev_tid = self.scheduler.active_turn_tid.get(chat_key)
        prev_sender = self.scheduler.active_turn_sender.get(chat_key)

        was_priority = bool(
            meta.get("addr")
            and not meta.get("soft")
            and not meta.get("is_join")
            and not meta.get("is_repeat")
        )
        self.mark_chat_busy(
            chat_key,
            actor_role=actor_role,
            is_global_admin=is_global_admin,
            tid=tid,
            sender_uid=str(meta.get("uid") or ""),
            was_priority=was_priority,
            bare_mention=bool(meta.get("bare_mention")),
        )
        try:
            await self.client_ws.send_text(wire_raw)
            return True
        except Exception:
            if prev_busy is None:
                self.busy_chats.pop(chat_key, None)
            else:
                self.busy_chats[chat_key] = prev_busy
            if prev_role is None:
                self.active_turn_role.pop(chat_key, None)
            else:
                self.active_turn_role[chat_key] = prev_role
            if prev_gadmin is None:
                self.active_turn_is_global_admin.pop(chat_key, None)
            else:
                self.active_turn_is_global_admin[chat_key] = prev_gadmin
            if prev_tid is None:
                self.scheduler.active_turn_tid.pop(chat_key, None)
            else:
                self.scheduler.active_turn_tid[chat_key] = prev_tid
            if prev_sender is None:
                self.scheduler.active_turn_sender.pop(chat_key, None)
            else:
                self.scheduler.active_turn_sender[chat_key] = prev_sender
            return False

    def track_repeat(self, chat_key: str, obj: dict, info: dict) -> str:
        """Update the group's repeat chain with this human message.

        Returns "offer" when the model should now decide whether to join the
        chain, "skip" when the message only continues a chain (it isn't
        dispatched), else "" (handle the message as usual).
        """
        if not _plugin_enabled("repeat_chain"):
            return ""
        sig = repeat_chain.signature(obj.get("message"))
        info["repeat_key"] = sig[0] if sig else None
        now = time.time()
        chain = self.repeat_chains.get(chat_key)
        if sig and chain and chain["key"] == sig[0] and now - chain["last_ts"] <= repeat_chain.WINDOW_SECS:
            chain["count"] += 1
            chain["users"].add(info["user_id"])
            chain["last_ts"] = now
        else:
            chain = {
                "key": sig[0] if sig else None,
                "segs": sig[1] if sig else None,
                "count": 1,
                "users": {info["user_id"]},
                "last_ts": now,
                "offered_ts": 0.0,
                "followed_ts": 0.0,
            }
            self.repeat_chains[chat_key] = chain
        if not chain["key"] or chain["count"] < 2 or info["priority"] or info["soft_call"]:
            return ""
        if info["ignore"]:
            # e.g. a bare QQ face: cc-connect drops it without a turn, so it can't
            # be offered to the model (the group would stay busy until the TTL)
            return ""
        if chain["offered_ts"] or chain["followed_ts"]:
            return "skip"
        if chain["count"] < repeat_chain.MIN_COUNT or len(chain["users"]) < 2:
            return "skip"
        if now - self.last_repeat_offer.get(chat_key, 0.0) < repeat_chain.COOLDOWN_SECS:
            return "skip"
        chain["offered_ts"] = now
        self.last_repeat_offer[chat_key] = now
        self.repeat_offers[chat_key] = chain
        return "offer"

    def take_follow_token(self, chat_key: str):
        """Segments to send for the model's FOLLOW_REPEAT answer, or None to drop it."""
        chain = self.repeat_offers.get(chat_key) if chat_key else None
        if not chain or chain["followed_ts"] or time.time() - chain["offered_ts"] > 300.0:
            return None
        chain["followed_ts"] = time.time()
        return chain["segs"]

    def outbound_repeats_chain(self, chat_key: str, params: dict) -> bool:
        """True if a model reply would say again what the bot already repeated.

        The first time a reply matches the current chain it is let through and
        the chain counts as followed, so the bot never joins the same chain twice.
        """
        chain = self.repeat_chains.get(chat_key)
        if not chain or not chain["key"]:
            return False
        sig = repeat_chain.signature(params.get("message"))
        if not sig or sig[0] != chain["key"]:
            return False
        if not chain["followed_ts"]:
            chain["followed_ts"] = time.time()
            return False
        return True

    async def ack_dropped_send(self, echo):
        if self.client_ws and not self.client_ws.closed:
            ack = {"status": "ok", "retcode": 0, "data": {"message_id": 0}}
            if echo is not None:
                ack["echo"] = echo
            await self.client_ws.send_text(json.dumps(ack, ensure_ascii=False))

    def ambient_check(self, chat_key: str, info) -> tuple:
        """Single gate for every unaddressed (lurking) dispatch path. Returns (ok, reason)."""
        info = info or {}
        ok, reason = self.ambient_gate.allow(
            chat_key,
            time.time(),
            image_only=bool(info.get("image_only")),
            fingerprints=info.get("image_fps") or (),
        )
        if not ok and reason.startswith("image"):
            log(f"Skipped unaddressed picture in {chat_key} ({reason})")
        return ok, reason

    def ambient_allow(self, chat_key: str, info) -> bool:
        """Compatibility wrapper returning bool."""
        ok, _reason = self.ambient_check(chat_key, info)
        return ok

    def _cancel_trailing_task(self, chat_key: str):
        prev = self.trailing_tasks.pop(chat_key, None)
        self._trailing_due.pop(chat_key, None)
        if prev and not prev.done():
            prev.cancel()

    def _schedule_trailing_dispatch(self, chat_key: str, wait_secs: float):
        delay = max(0.0, float(wait_secs)) + _TRAILING_DELAY_BUFFER_SECS
        due = time.monotonic() + delay
        existing = self.trailing_tasks.get(chat_key)
        existing_due = self._trailing_due.get(chat_key)
        if (
            existing
            and not existing.done()
            and existing_due is not None
            and abs(existing_due - due) <= 0.5
        ):
            return
        self._cancel_trailing_task(chat_key)
        task = asyncio.create_task(self._trailing_dispatch_after(chat_key, delay))
        self.trailing_tasks[chat_key] = task
        self._trailing_due[chat_key] = due
        log(f"Ambient trailing dispatch scheduled in {chat_key} in {wait_secs:.0f}s")

    async def _trailing_dispatch_after(self, chat_key: str, delay: float):
        cur_task = asyncio.current_task()
        try:
            await asyncio.sleep(delay)
        except asyncio.CancelledError:
            if self.trailing_tasks.get(chat_key) is cur_task:
                self.trailing_tasks.pop(chat_key, None)
                self._trailing_due.pop(chat_key, None)
            return
        if self.trailing_tasks.get(chat_key) is cur_task:
            self.trailing_tasks.pop(chat_key, None)
            self._trailing_due.pop(chat_key, None)
        if not self.client_ws or self.client_ws.closed:
            return
        if self.is_chat_busy(chat_key):
            return
        await self.drain_next(chat_key)

    @staticmethod
    def record_skipped(info: dict):
        """Record a message that will never reach the wrapper into user memory.

        Messages that ARE dispatched are recorded by agy-acp-wrapper.py, so this
        is only called for dropped / superseded ones (no double recording).
        Offloaded to a bounded background worker thread so SQLite write locks
        never freeze the asyncio OneBot WebSocket event loop.
        """
        if not info:
            return
        mem_text = str(info.get("memory_text") or info.get("plain_text") or "").strip()
        if not mem_text:
            return
        extraction_on = _plugin_enabled("memory_extraction")
        if not (
            extraction_on
            or _plugin_enabled("memory_continuity")
            or _plugin_enabled("memory_recall")
        ):
            return
        payload = {
            "group_id": str(info.get("group_id") or ""),
            "plain_text": mem_text,
            "user_id": str(info.get("user_id") or ""),
            "sender_name": str(info.get("sender_name") or ""),
            "auto_consolidate": bool(extraction_on),
        }
        _ensure_skipped_memory_worker()
        try:
            _SKIPPED_MEM_QUEUE.put_nowait(payload)
        except queue.Full:
            try:
                _SKIPPED_MEM_QUEUE.get_nowait()
                _SKIPPED_MEM_QUEUE.task_done()
            except queue.Empty:
                pass
            try:
                _SKIPPED_MEM_QUEUE.put_nowait(payload)
            except queue.Full:
                log("Skipped-memory queue full; dropped message")

    def _note_inbound_group_media(self, chat_key: str, obj: dict):
        """Record recent inbound image/forward timestamps so follow-up questions aren't dropped."""
        if not str(chat_key).startswith("g:") or not isinstance(obj, dict):
            return
        msg = obj.get("message")
        has_img = False
        has_fwd = False
        sticker_on = _sticker_vision_enabled()
        fwd_on = _forward_read_enabled(is_group=True)
        if isinstance(msg, list):
            for seg in msg:
                if not isinstance(seg, dict):
                    continue
                st = seg.get("type")
                dt = seg.get("data") or {}
                if st == "image" or (st == "mface" and sticker_on and dt.get("url")):
                    has_img = True
                elif st == "forward" and fwd_on:
                    has_fwd = True
        elif isinstance(msg, str):
            if "[CQ:image," in msg or "[CQ:image]" in msg:
                has_img = True
            if fwd_on and onebot_common.extract_reply_and_forward_ids(msg)[1]:
                has_fwd = True
        if not has_img and not has_fwd:
            return
        now = time.time()
        if has_img:
            self.recent_group_image_ts[chat_key] = now
            uid = str(obj.get("user_id") or "").strip()
            if uid:
                sender_map = self.recent_sender_image_ts[chat_key]
                sender_map[uid] = now
                if len(sender_map) > 32:
                    cutoff = now - _COVERED_SENDER_IMAGE_WINDOW_SECS
                    for k in [k for k, ts in sender_map.items() if ts < cutoff]:
                        sender_map.pop(k, None)
        if has_fwd:
            self.recent_group_forward_ts[chat_key] = now

    def mark_covered(self, chat_key: str, mids) -> int:
        """Remember ids the model already answered and drop their queued copies."""
        if not str(chat_key).startswith("g:") or not isinstance(mids, (list, tuple)):
            return 0
        now = time.time()
        book = self.covered_mids.setdefault(chat_key, collections.OrderedDict())
        for mid in mids[-_COVERED_MAX_PER_SIGNAL:]:
            m = str(mid).strip()
            if _COVERED_MID_RE.fullmatch(m):
                book.pop(m, None)
                book[m] = now
        while len(book) > COVERED_MAX_PER_CHAT:
            book.popitem(last=False)
        return self.purge_covered(chat_key)

    def _covered_info(self, chat_key: str, raw):
        """The analyzed event if `raw` is plain chat the model already answered, else None."""
        book = self.covered_mids.get(chat_key)
        if not book:
            return None
        try:
            obj = json.loads(raw)
        except (TypeError, ValueError):
            return None
        if not isinstance(obj, dict):
            return None
        mid = str(obj.get("message_id") or "").strip()
        reported = book.get(mid)
        if reported is None:
            return None
        now = time.time()
        if now - reported > COVERED_TTL_SECS:
            book.pop(mid, None)
            return None
        segs = obj.get("message")
        if not isinstance(segs, list) or not segs:
            return None
        for seg in segs:
            if not isinstance(seg, dict) or seg.get("type") not in _COVERED_DROPPABLE_SEG_TYPES:
                return None
        info = analyze_inbound_group_event(obj, self.bot_msg_id_set)
        clean_plain = onebot_common.strip_bare_mention_markers(
            onebot_common.strip_context_wire_markers(str(info.get("plain_text") or ""))
        )
        info["plain_text"] = clean_plain
        plain = clean_plain.lstrip()
        uid = str(info.get("user_id") or "").strip()
        if plain[:1] in ("/", "!") and (
            not COMMANDS_ADMIN_ONLY or uid in ADMIN_QQ_IDS
        ):
            return None
        # Keep addressed/soft-call follow-ups that may pull recently posted group
        # pictures or forward cards via wrapper context vision/forward expansion.
        if info.get("priority") or info.get("soft_call"):
            sender_img_ts = (self.recent_sender_image_ts.get(chat_key) or {}).get(uid, 0.0)
            if sender_img_ts and (now - sender_img_ts) <= _COVERED_SENDER_IMAGE_WINDOW_SECS:
                return None
            grp_img_ts = self.recent_group_image_ts.get(chat_key, 0.0)
            if (
                grp_img_ts
                and (now - grp_img_ts) <= _COVERED_GROUP_IMAGE_WINDOW_SECS
                and onebot_common.IMAGE_CUE_RE.search(plain)
            ):
                return None
            grp_fwd_ts = self.recent_group_forward_ts.get(chat_key, 0.0)
            if (
                grp_fwd_ts
                and (now - grp_fwd_ts) <= _COVERED_GROUP_FORWARD_WINDOW_SECS
                and onebot_common.FORWARD_CUE_RE.search(plain)
            ):
                return None
        return info

    def _covered_queue_item_info(self, chat_key: str, item):
        if isinstance(item, tuple):
            if len(item) >= 4:
                raw = item[0]  # soft call
            elif len(item) >= 2 and item[1] in ("admin", "member"):
                raw = item[0]  # @ / reply / name call
            else:
                return None  # repeat-chain offer: the model decides on joining anew
        else:
            raw = item
        return self._covered_info(chat_key, raw)

    def purge_covered(self, chat_key: str) -> int:
        """Drop queued messages of chat_key that the model already answered."""
        dropped = 0
        pq = self.priority_queues.get(chat_key)
        if pq:
            keep = []
            for item in list(pq):
                info = self._covered_queue_item_info(chat_key, item)
                if info is None:
                    keep.append(item)
                    continue
                dropped += 1
                skip_info = (
                    item[3]
                    if (isinstance(item, tuple) and len(item) >= 4 and isinstance(item[3], dict))
                    else info
                )
                self.record_skipped(skip_info)
            if dropped:
                pq.clear()
                pq.extend(keep)
        amb = self.latest_ambient.get(chat_key)
        if amb:
            info = self._covered_info(chat_key, amb[0])
            if info is not None:
                self.latest_ambient.pop(chat_key, None)
                self._cancel_trailing_task(chat_key)
                self.record_skipped(amb[3] if isinstance(amb[3], dict) else info)
                dropped += 1
        if dropped:
            log(f"Dropped {dropped} queued message(s) in {chat_key}: already answered together with an earlier turn")
        return dropped

    def schedule_chat_release(self, chat_key: str, silent: bool = False):
        prev = self.release_tasks.get(chat_key)
        if prev and not prev.done():
            prev.cancel()
        self.release_tasks[chat_key] = asyncio.create_task(
            self._release_after_delay(chat_key, silent=silent)
        )

    async def _release_after_delay(self, chat_key: str, silent: bool = False):
        try:
            if silent:
                await asyncio.sleep(SILENT_DONE_DELAY_SECS)
            else:
                # Give cc-connect a brief moment to emit send_group_msg / send_private_msg
                await asyncio.sleep(0.25)
                deadline = time.monotonic() + SEND_ECHO_WAIT_CAP_SECS
                while time.monotonic() < deadline:
                    self._prune_stale_send_echoes()
                    while (
                        self.active_send_counts.get(chat_key, 0) > 0
                        and time.monotonic() < deadline
                    ):
                        await asyncio.sleep(0.05)
                    # Settle window so multi-chunk replies and cc-connect session.Unlock finish
                    await asyncio.sleep(POST_SEND_SETTLE_SECS)
                    if self.active_send_counts.get(chat_key, 0) == 0:
                        break
            self.scheduler.release_busy(chat_key)
            self.awaiting_permission.pop(chat_key, None)
            await self.drain_next(chat_key)
        except asyncio.CancelledError:
            pass

    async def drain_next(self, chat_key: str):
        if not self.client_ws or self.client_ws.closed:
            return
        if self.is_chat_busy(chat_key):
            return

        gid = chat_key[2:] if chat_key.startswith("g:") else ""
        if gid and not _is_group_enabled(gid):
            self.priority_queues.pop(chat_key, None)
            self.latest_ambient.pop(chat_key, None)
            self._cancel_trailing_task(chat_key)
            self._cancel_debounce_task(chat_key)
            self.scheduler.pending_debounce.pop(chat_key, None)
            return

        if self.scheduler.has_pending_debounce(chat_key):
            return

        if gid and self.covered_mids.get(chat_key):
            self.purge_covered(chat_key)

        soft_on = _group_soft_call_enabled(gid) if gid else _plugin_enabled("soft_call_wakeup")
        amb_on = _group_ambient_listen_enabled(gid) if gid else _ambient_listen_enabled()
        trailing_on = _group_trailing_enabled(gid) if gid else bool(AMBIENT_TRAILING_ENABLED)

        # 1. Priority queue first (explicit @bot / reply / name call / poke / follow-up / DM),
        #    with automatic same-sender coalescing (NEVER cross-user).
        def _ambient_allow_cb(ck, sinfo):
            _maybe_reload_live_guard_flags(self.ambient_gate)
            return self.ambient_allow(ck, sinfo)

        def _is_gadmin_cb(ck, uid_s):
            if ck.startswith("dm:"):
                return ck[3:] in ADMIN_QQ_IDS
            return bool(uid_s and uid_s in ADMIN_QQ_IDS)

        batch = self.scheduler.pop_next_priority_batch(
            chat_key,
            soft_on=soft_on,
            amb_on=amb_on,
            ambient_allow_fn=_ambient_allow_cb,
            record_skipped_fn=self.record_skipped,
            is_global_admin_fn=_is_gadmin_cb,
            bot_qq_id=BOT_QQ_ID,
        )
        if batch is not None:
            raw, role, queued_is_gadmin, batch_meta = batch
            if batch_meta.get("coalesced_count", 1) > 1:
                log(
                    f"Coalesced {batch_meta['coalesced_count']} queued message(s) "
                    f"from u:{batch_meta.get('uid') or '?'} in {chat_key}"
                )
            await self._dispatch_to_client(
                chat_key,
                raw,
                actor_role=role,
                is_global_admin=queued_is_gadmin,
                turn_meta=batch_meta,
            )
            return

        # 2. Otherwise latest coalesced ambient message (respecting gentle gap)
        amb = self.latest_ambient.pop(chat_key, None)
        if amb:
            _maybe_reload_live_guard_flags(self.ambient_gate)
            raw, is_soft, enqueued_ts, info = amb
            if is_soft and not soft_on:
                is_soft = False
            if not amb_on and not is_soft:
                self._cancel_trailing_task(chat_key)
                self.record_skipped(info)
                return
            # Drop stale ambient messages older than AMBIENT_MAX_AGE_SECS
            now = time.time()
            age = max(0.0, now - enqueued_ts)
            if age > AMBIENT_MAX_AGE_SECS and not is_soft:
                self._cancel_trailing_task(chat_key)
                self.record_skipped(info)
                return
            if not is_soft:
                ok, reason = self.ambient_check(chat_key, info)
                if not ok:
                    if reason == "gap" and trailing_on:
                        wait = self.ambient_gate.gap_wait(chat_key, time.time())
                        if (
                            wait <= AMBIENT_TRAILING_MAX_WAIT_SECS
                            and (age + wait) <= AMBIENT_MAX_AGE_SECS
                        ):
                            self.latest_ambient[chat_key] = (raw, is_soft, enqueued_ts, info)
                            self._schedule_trailing_dispatch(chat_key, wait)
                            return
                    self._cancel_trailing_task(chat_key)
                    self.record_skipped(info)
                    return
            self._cancel_trailing_task(chat_key)
            amb_meta = chat_scheduler._infer_meta_from_raw(
                raw, role="autonomous", is_soft=is_soft, soft_info=info
            )
            amb_meta["addr"] = False
            amb_meta["soft"] = bool(is_soft)
            amb_meta["is_repeat"] = False
            if chat_key.startswith("g:") and not amb_meta.get("ref_mid"):
                amb_meta["ref_mid"] = self.scheduler.get_last_real_mid(chat_key)
            # Soft-calling and ambient chatter NEVER grant "admin" (capped at "autonomous")
            await self._dispatch_to_client(
                chat_key,
                raw,
                actor_role="autonomous",
                is_global_admin=False,
                turn_meta=amb_meta,
            )

    async def handle_upstream_message(self, raw: str):
        if not self.client_ws or self.client_ws.closed:
            return
        try:
            obj = json.loads(raw)
        except Exception:
            await self.client_ws.send_text(raw)
            return

        # Capture message_id from NapCat API response to our bot's sends
        echo = obj.get("echo")
        if echo is not None and str(echo) in self.forward_fallbacks:
            original_raw, _ = self.forward_fallbacks.pop(str(echo))
            if not api_response_ok(obj) and self.upstream_ws and not self.upstream_ws.closed:
                # Forward card rejected: send the original plain message with the
                # same echo; its response is what cc-connect will get
                log(
                    f"Forward card failed (retcode={obj.get('retcode')}, "
                    f"msg={obj.get('message') or obj.get('wording')}), "
                    f"falling back to plain message (echo={echo})"
                )
                try:
                    await self.upstream_ws.send_text(original_raw)
                    return
                except Exception as e:
                    log(f"Fallback plain send failed: {e}")
                    self._cleanup_send_echo(echo)
                except BaseException:
                    self._cleanup_send_echo(echo)
                    raise
        if echo is not None and str(echo) in self.pending_send_echoes:
            send_chat_key, _ = self.pending_send_echoes.pop(str(echo))
            if send_chat_key and self.active_send_counts.get(send_chat_key, 0) > 0:
                self.active_send_counts[send_chat_key] -= 1
            data = obj.get("data")
            sent_mid = ""
            if isinstance(data, dict) and data.get("message_id"):
                sent_mid = str(data["message_id"])
                self.remember_bot_msg_id(sent_mid)
            arch = self.pending_outbound_archive.pop(str(echo), None)
            if arch and api_response_ok(obj) and _history_archive_enabled():
                arch_key, arch_text, arch_reply_id, arch_ts = arch
                chat_history.record_outbound_bot_message_async(
                    chat_key=arch_key,
                    text=arch_text,
                    message_id=sent_mid,
                    bot_qq_id=BOT_QQ_ID,
                    bot_name=FORWARD_NICKNAME,
                    reply_to_id=arch_reply_id,
                    ts=arch_ts,
                )

        post_type = obj.get("post_type")
        if post_type == "request" and obj.get("request_type") == "group" and group_requests is not None:
            self._spawn_bg(self._on_group_request(obj))
        elif post_type == "notice" and obj.get("notice_type") == "group_increase":
            if group_requests is not None:
                self._spawn_bg(self._on_group_increase_notice(obj))
            self._spawn_bg(self._on_group_join(obj))
        elif post_type == "notice" and (
            (obj.get("notice_type") == "notify" and obj.get("sub_type") == "poke")
            or obj.get("notice_type") == "poke"
        ):
            self._spawn_bg(self._on_inbound_poke(obj))
        if post_type != "message":
            await self.client_ws.send_text(raw)
            return

        msg_type = obj.get("message_type")

        # Private DM: gate per user_id so DM never hits busy queue either
        if msg_type == "private":
            _maybe_reload_live_guard_flags(self.ambient_gate)
            uid = str(obj.get("user_id", "")).strip()
            if is_bot_sender(obj):
                return
            in_ctx = {
                "is_group": False,
                "is_dm": True,
                "group_id": "",
                "user_id": uid,
                "chat_key": f"dm:{uid}",
                "is_admin": uid in ADMIN_QQ_IDS,
                "bot_qq_id": BOT_QQ_ID,
            }
            obj, raw, should_drop = await _apply_ws_inbound_hooks_async(obj, raw, in_ctx)
            if should_drop:
                return
            # Re-verify user_id / bot-sender if hook modified user_id
            hook_uid = str(obj.get("user_id", "")).strip()
            if hook_uid != uid:
                uid = hook_uid
                if not uid or (BOT_QQ_ID and uid == BOT_QQ_ID) or uid in IGNORED_BOT_QQ_IDS:
                    return
            obj, raw = _sanitize_inbound_sender_fields(obj, raw)
            chat_key = f"dm:{uid}"
            dm_dup_sig = hashlib.sha1(
                json.dumps(obj.get("message"), ensure_ascii=False, sort_keys=True).encode("utf-8", errors="ignore")
            ).hexdigest()[:12]
            if self.scheduler.is_duplicate_inbound(
                chat_key, obj.get("message_id"), sender_id=uid, content_sig=dm_dup_sig
            ):
                log(
                    f"Dropped duplicate inbound DM in {chat_key} "
                    f"mid={obj.get('message_id')} (reason=inbound_dup)"
                )
                return
            ref_mid = self.scheduler.note_real_message(chat_key, obj.get("message_id"))
            if _history_archive_enabled():
                chat_history.record_onebot_event_async(
                    obj, bot_qq_id=BOT_QQ_ID, ignored_bot_ids=IGNORED_BOT_QQ_IDS
                )
            if isinstance(obj.get("message"), list) and any(
                isinstance(s, dict) and s.get("type") == "mface" for s in obj.get("message")
            ):
                raw = await asyncio.to_thread(normalize_inbound_mface, obj, raw)
            else:
                raw = normalize_inbound_mface(obj, raw)
            plain = extract_outbound_text(obj).strip()
            msg_segs = obj.get("message")
            sticker_vision_on = _sticker_vision_enabled()
            dm_reply_id, dm_fwd_ids = onebot_common.extract_reply_and_forward_ids(msg_segs)
            has_dm_forward = bool(dm_fwd_ids and _forward_read_enabled(is_group=False))
            has_dm_reply = bool(dm_reply_id)
            has_dm_image = False
            has_other_media = False
            if isinstance(msg_segs, list):
                for s in msg_segs:
                    if not isinstance(s, dict):
                        continue
                    st = s.get("type")
                    if st == "image" or (
                        sticker_vision_on and st == "mface" and (s.get("data") or {}).get("url")
                    ):
                        has_dm_image = True
                    elif st in ("record", "file"):
                        has_other_media = True
            elif isinstance(msg_segs, str):
                if "[CQ:image," in msg_segs or "[CQ:image]" in msg_segs:
                    has_dm_image = True
                if "[CQ:record," in msg_segs or "[CQ:file," in msg_segs:
                    has_other_media = True
            has_media = has_dm_image or has_other_media
            if not plain and not has_media and not has_dm_forward and not has_dm_reply:
                return
            is_global_admin = bool(uid and uid in ADMIN_QQ_IDS)
            dm_role = "admin" if is_global_admin else "member"
            is_dm_cmd = bool(
                plain[:1] in ("/", "!")
                and (is_global_admin or not _env_flag("CC_COMMANDS_ADMIN_ONLY", "1"))
            )
            try:
                dm_ts = int(obj.get("time") or 0) or int(time.time())
            except (TypeError, ValueError):
                dm_ts = int(time.time())
            dm_meta = {
                "uid": uid,
                "mid": str(obj.get("message_id") or "").strip(),
                "ref_mid": ref_mid,
                "ts": dm_ts,
                "addr": True,
                "soft": False,
                "is_cmd": is_dm_cmd,
                "reply_id": dm_reply_id,
                "forward_ids": dm_fwd_ids if has_dm_forward else [],
                "plain_text": plain,
                "has_image": has_dm_image,
                "is_global_admin": is_global_admin,
            }
            if is_global_admin and plain.startswith("/"):
                cmd_word = plain.lower().split(None, 1)[0]
                if cmd_word in ("/compact", "/compress"):
                    await self._handle_debounce_interaction(
                        chat_key,
                        uid=uid,
                        raw=raw,
                        role="admin",
                        is_global_admin=True,
                        meta=dm_meta,
                        is_priority_or_dm=True,
                    )
                    if self.is_chat_busy(chat_key):
                        self._enqueue_priority(chat_key, (raw, "admin"), meta=dm_meta)
                        return
                    await self._dispatch_to_client(
                        chat_key, raw, actor_role="admin", is_global_admin=True, turn_meta=dm_meta
                    )
                    return
            raw = annotate_inbound_reply_forward(
                obj, raw, is_group=False, chat_id=uid, sender_id=uid
            )
            if self.is_chat_busy(chat_key):
                if self.awaiting_permission.pop(chat_key, None) is not None:
                    # The turn is waiting for exactly this reply (allow / deny /
                    # allow all). Queuing it would deadlock until the busy TTL.
                    # If cc-connect doesn't take it as an answer it re-sends the
                    # hint, which re-arms awaiting_permission.
                    log(f"Permission reply from {chat_key} passed through busy gate")
                    await self.client_ws.send_text(raw)
                    return
                self._enqueue_priority(chat_key, (raw, dm_role), meta=dm_meta)
                return
            is_image_only_dm = bool(
                has_dm_image
                and not plain
                and not has_other_media
                and not has_dm_forward
                and not has_dm_reply
                and not is_dm_cmd
            )
            if await self._handle_debounce_interaction(
                chat_key,
                uid=uid,
                raw=raw,
                role=dm_role,
                is_global_admin=is_global_admin,
                meta=dm_meta,
                is_priority_or_dm=True,
                is_image_only_dm=is_image_only_dm,
            ):
                return
            if (
                is_image_only_dm
                and DM_IMAGE_DEBOUNCE_SECS > 0
                and not self.priority_queues.get(chat_key)
            ):
                self.scheduler.start_debounce(
                    chat_key,
                    kind="dm_image",
                    raw=raw,
                    role=dm_role,
                    is_global_admin=is_global_admin,
                    meta=dm_meta,
                )
                self._schedule_debounce(chat_key, DM_IMAGE_DEBOUNCE_SECS)
                return
            await self._dispatch_to_client(
                chat_key, raw, actor_role=dm_role, is_global_admin=is_global_admin, turn_meta=dm_meta
            )
            return

        # Group message: smart pre-filter + per-group in-flight gate
        if msg_type == "group":
            _maybe_reload_live_guard_flags(self.ambient_gate)
            self.scheduler.followup_window_secs = FOLLOWUP_WINDOW_SECS
            raw_gid = str(obj.get("group_id", "")).strip()
            if GROUP_WHITELIST_ENABLED and raw_gid not in GROUP_WHITELIST_IDS:
                return
            if not _is_group_enabled(raw_gid):
                return
            if is_bot_sender(obj):
                return
            raw_uid = str(obj.get("user_id", "")).strip()
            eff_admin = _is_effective_admin(raw_uid, raw_gid, is_group=True)
            in_ctx = {
                "is_group": True,
                "is_dm": False,
                "group_id": raw_gid,
                "user_id": raw_uid,
                "chat_key": f"g:{raw_gid}",
                "is_admin": eff_admin,
                "bot_qq_id": BOT_QQ_ID,
            }
            obj, raw, should_drop = await _apply_ws_inbound_hooks_async(obj, raw, in_ctx)
            if should_drop:
                return
            # Re-run group whitelist, group-enabled, bot-sender, and admin checks if hook mutated IDs
            hook_gid = str(obj.get("group_id", "")).strip()
            hook_uid = str(obj.get("user_id", "")).strip()
            if hook_gid != raw_gid or hook_uid != raw_uid:
                raw_gid = hook_gid
                raw_uid = hook_uid
                if not raw_gid or (GROUP_WHITELIST_ENABLED and raw_gid not in GROUP_WHITELIST_IDS):
                    return
                if not _is_group_enabled(raw_gid):
                    return
                if is_bot_sender(obj):
                    return
                eff_admin = _is_effective_admin(raw_uid, raw_gid, is_group=True)
            obj, raw = _sanitize_inbound_sender_fields(obj, raw)
            chat_key = f"g:{raw_gid}"
            grp_dup_sig = hashlib.sha1(
                json.dumps(obj.get("message"), ensure_ascii=False, sort_keys=True).encode("utf-8", errors="ignore")
            ).hexdigest()[:12]
            if self.scheduler.is_duplicate_inbound(
                chat_key, obj.get("message_id"), sender_id=raw_uid, content_sig=grp_dup_sig
            ):
                log(
                    f"Dropped duplicate inbound group message in {chat_key} "
                    f"mid={obj.get('message_id')} (reason=inbound_dup)"
                )
                return
            ref_mid = self.scheduler.note_real_message(chat_key, obj.get("message_id"))
            if _history_archive_enabled():
                chat_history.record_onebot_event_async(
                    obj, bot_qq_id=BOT_QQ_ID, ignored_bot_ids=IGNORED_BOT_QQ_IDS
                )
            info = analyze_inbound_group_event(obj, self.bot_msg_id_set)
            chat_key = f"g:{info['group_id']}"
            self._note_inbound_group_media(chat_key, obj)
            repeat = (
                self.track_repeat(chat_key, obj, info)
                if _plugin_enabled("repeat_chain")
                else ""
            )
            if isinstance(obj.get("message"), list) and any(
                isinstance(s, dict) and s.get("type") == "mface" for s in obj.get("message")
            ):
                raw = await asyncio.to_thread(normalize_inbound_mface, obj, raw)
            else:
                raw = normalize_inbound_mface(obj, raw)

            is_global_admin = bool(raw_uid and raw_uid in ADMIN_QQ_IDS)
            grp_reply_id, grp_fwd_ids = onebot_common.extract_reply_and_forward_ids(
                obj.get("message")
            )
            has_grp_fwd = bool(grp_fwd_ids and _forward_read_enabled(is_group=True))
            try:
                grp_ts = int(obj.get("time") or 0) or int(time.time())
            except (TypeError, ValueError):
                grp_ts = int(time.time())
            is_grp_cmd = bool(
                info["plain_text"][:1] in ("/", "!")
                and (is_global_admin or not _env_flag("CC_COMMANDS_ADMIN_ONLY", "1"))
            )
            sender_role = "admin" if eff_admin else "member"
            grp_meta = {
                "uid": raw_uid,
                "mid": str(obj.get("message_id") or "").strip(),
                "ref_mid": ref_mid,
                "ts": grp_ts,
                "addr": bool(info["priority"]),
                "soft": bool(info["soft_call"] and not info["priority"]),
                "is_cmd": is_grp_cmd,
                "bare_mention": bool(info.get("bare_mention")),
                "reply_id": grp_reply_id,
                "forward_ids": grp_fwd_ids if has_grp_fwd else [],
                "plain_text": info.get("plain_text", ""),
                "has_image": bool(info.get("has_image")),
                "is_global_admin": is_global_admin,
                "info": info,
            }

            if is_global_admin and info["plain_text"].startswith("/"):
                cmd_word = info["plain_text"].lower().split(None, 1)[0]
                if cmd_word in ("/compact", "/compress"):
                    await self._handle_debounce_interaction(
                        chat_key,
                        uid=raw_uid,
                        raw=raw,
                        role="admin",
                        is_global_admin=True,
                        meta=grp_meta,
                        is_priority_or_dm=True,
                    )
                    if self.is_chat_busy(chat_key):
                        self._enqueue_priority(chat_key, (raw, "admin"), meta=grp_meta)
                        return
                    await self._dispatch_to_client(
                        chat_key, raw, actor_role="admin", is_global_admin=True, turn_meta=grp_meta
                    )
                    return

            raw = annotate_inbound_reply_forward(
                obj, raw, is_group=True, chat_id=raw_gid, sender_id=raw_uid
            )
            if info.get("bare_mention"):
                raw = annotate_inbound_bare_mention(obj, raw)

            if repeat == "skip":
                # Just another copy of a chain: nothing new for the model to answer
                self.record_skipped(info)
                return
            if repeat == "offer":
                chain = self.repeat_chains[chat_key]
                repeat_perm_ok = bot_permissions.is_allowed(
                    "repeat_follow", actor_role="autonomous", group_id=raw_gid, is_dm=False
                )
                if repeat_perm_ok and isinstance(chain.get("segs"), list):
                    if any(
                        isinstance(s, dict) and s.get("type") in ("image", "mface")
                        for s in chain["segs"]
                    ):
                        repeat_perm_ok = bot_permissions.is_allowed(
                            "send_sticker_reply",
                            actor_role="autonomous",
                            group_id=raw_gid,
                            is_dm=False,
                        )
                if not repeat_perm_ok:
                    self.record_skipped(info)
                    return
                log(
                    f"Repeat chain in {chat_key} ({chain['count']} in a row): "
                    f"asking the model whether to join: {repeat_chain.describe(chain['key'])[:40]}"
                )
                # The chain's first message may still be waiting as ambient chatter
                prev = self.latest_ambient.get(chat_key)
                if prev and prev[3].get("repeat_key") == chain["key"]:
                    self.latest_ambient.pop(chat_key, None)
                    self._cancel_trailing_task(chat_key)
                    self.record_skipped(prev[3])
                rep_meta = dict(grp_meta, addr=False, soft=False, is_repeat=True, is_global_admin=False)
                await self._handle_debounce_interaction(
                    chat_key,
                    uid=raw_uid,
                    raw=raw,
                    role="autonomous",
                    is_global_admin=False,
                    meta=rep_meta,
                    is_priority_or_dm=True,
                )
                # Not paced like ambient chatter: a chain is over in seconds
                if self.is_chat_busy(chat_key):
                    self._enqueue_priority(chat_key, (raw, "autonomous"), meta=rep_meta)
                    return
                await self._dispatch_to_client(
                    chat_key, raw, actor_role="autonomous", is_global_admin=False, turn_meta=rep_meta
                )
                return

            if info["ignore"]:
                # Even when ignoring `@other` chatter from real humans, still record
                # meaningful text into per-user long-term memory!
                if info["mentioned_other_only"] and info["user_id"] not in IGNORED_BOT_QQ_IDS:
                    self.record_skipped(info)
                return

            if self.covered_mids.get(chat_key) and self._covered_info(chat_key, raw) is not None:
                log(
                    f"Dropped 1 late message in {chat_key}: "
                    "already answered together with an earlier turn"
                )
                self.record_skipped(info)
                return

            if self.scheduler.has_pending_debounce(chat_key):
                if await self._handle_debounce_interaction(
                    chat_key,
                    uid=raw_uid,
                    raw=raw,
                    role=sender_role if info["priority"] else ("autonomous" if info["soft_call"] else "member"),
                    is_global_admin=is_global_admin if info["priority"] else False,
                    meta=grp_meta,
                    is_priority_or_dm=bool(info["priority"] or info["soft_call"]),
                    ambient_info=None if (info["priority"] or info["soft_call"]) else info,
                ):
                    return

            if info["priority"] or info["soft_call"]:
                # Someone is talking to the bot: lurking back-off no longer applies
                self.ambient_gate.on_addressed(chat_key)

            if info["priority"]:
                if self.is_chat_busy(chat_key):
                    self._enqueue_priority(chat_key, (raw, sender_role), meta=grp_meta)
                    return
                if (
                    info.get("bare_mention")
                    and not is_grp_cmd
                    and BARE_MENTION_DEBOUNCE_SECS > 0
                    and not self.priority_queues.get(chat_key)
                ):
                    self.scheduler.start_debounce(
                        chat_key,
                        kind="bare_mention",
                        raw=raw,
                        role=sender_role,
                        is_global_admin=is_global_admin,
                        meta=grp_meta,
                    )
                    self._schedule_debounce(chat_key, BARE_MENTION_DEBOUNCE_SECS)
                    return
                await self._dispatch_to_client(
                    chat_key,
                    raw,
                    actor_role=sender_role,
                    is_global_admin=is_global_admin,
                    turn_meta=grp_meta,
                )
                return

            # Same-sender follow-up protection: if the user who just addressed the bot
            # sends a follow-up image/forward/text within FOLLOWUP_WINDOW_SECS, never let
            # bystander ambient chatter overwrite it in single-slot latest_ambient!
            is_followup = (not info["soft_call"]) and self.scheduler.is_active_sender_followup(
                chat_key,
                raw_uid,
                has_image=bool(info.get("has_image")),
                has_forward=bool(info.get("has_forward")),
                plain_text=info.get("plain_text", ""),
                mentioned_other_only=bool(info.get("mentioned_other_only")),
                low_signal=signal_filter.is_low_signal_text(info.get("plain_text", "")),
            )
            if is_followup:
                self.ambient_gate.on_addressed(chat_key)
                followup_meta = dict(
                    grp_meta,
                    addr=True,
                    soft=False,
                    is_followup=True,
                    is_global_admin=False,
                )
                # Standalone unaddressed follow-up caps role at "member" (never escalates to admin
                # on its own, while coalescing with a queued admin @bot from the same user keeps admin)
                if self.is_chat_busy(chat_key):
                    self._enqueue_priority(chat_key, (raw, "member"), meta=followup_meta)
                    return
                await self._dispatch_to_client(
                    chat_key,
                    raw,
                    actor_role="member",
                    is_global_admin=False,
                    turn_meta=followup_meta,
                )
                return

            # Ambient or soft-call group message
            if not _group_ambient_listen_enabled(raw_gid) and not info["soft_call"]:
                self.record_skipped(info)
                return

            if self.is_chat_busy(chat_key):
                if info["soft_call"]:
                    # Soft-calling NEVER grants "admin" role (capped at "autonomous")
                    soft_meta = dict(grp_meta, addr=False, soft=True, is_global_admin=False)
                    self._enqueue_priority(
                        chat_key, (raw, "autonomous", True, info), meta=soft_meta
                    )
                else:
                    # Keep only the latest ambient message per busy group; the one
                    # it replaces will never be dispatched, so record that one now
                    prev = self.latest_ambient.get(chat_key)
                    if prev:
                        self.record_skipped(prev[3])
                    self.latest_ambient[chat_key] = (raw, False, time.time(), info)
                return

            if not info["soft_call"]:
                ok, reason = self.ambient_check(chat_key, info)
                if not ok:
                    if reason == "gap" and _group_trailing_enabled(raw_gid):
                        now = time.time()
                        wait = self.ambient_gate.gap_wait(chat_key, now)
                        if (
                            wait <= AMBIENT_TRAILING_MAX_WAIT_SECS
                            and wait <= AMBIENT_MAX_AGE_SECS
                        ):
                            prev = self.latest_ambient.pop(chat_key, None)
                            if prev:
                                self.record_skipped(prev[3])
                            self.latest_ambient[chat_key] = (raw, False, now, info)
                            self._schedule_trailing_dispatch(chat_key, wait)
                            return
                    self.record_skipped(info)
                    return
                # Newer ambient message is dispatching now: supersede any pending trailing message
                prev = self.latest_ambient.pop(chat_key, None)
                if prev:
                    self.record_skipped(prev[3])
                self._cancel_trailing_task(chat_key)

            amb_turn_meta = dict(
                grp_meta,
                addr=False,
                soft=bool(info["soft_call"]),
                is_global_admin=False,
            )
            # Soft-calling and ambient chatter NEVER grant "admin" (capped at "autonomous")
            await self._dispatch_to_client(
                chat_key,
                raw,
                actor_role="autonomous",
                is_global_admin=False,
                turn_meta=amb_turn_meta,
            )
            return

        obj, raw = _sanitize_inbound_sender_fields(obj, raw)
        await self.client_ws.send_text(raw)

    async def handle_client_message(self, raw: str):
        try:
            obj = json.loads(raw)
        except Exception:
            if self.upstream_ws and not self.upstream_ws.closed:
                await self.upstream_ws.send_text(raw)
            return
        if not isinstance(obj, dict):
            if self.upstream_ws and not self.upstream_ws.closed:
                await self.upstream_ws.send_text(raw)
            return

        def _extract_send_target(cur_obj):
            act = cur_obj.get("action")
            prm = cur_obj.get("params") or {}
            ck = ""
            gid_out = ""
            is_dm_out = False
            if act in SEND_ACTIONS:
                if act == "send_group_msg" or prm.get("group_id"):
                    g = str(prm.get("group_id") or "").strip()
                    if g:
                        ck = f"g:{g}"
                        gid_out = g
                elif prm.get("user_id"):
                    u = str(prm.get("user_id") or "").strip()
                    if u:
                        ck = f"dm:{u}"
                        is_dm_out = True
            role_out = self.active_turn_role.get(
                ck,
                "admin" if (is_dm_out and ck[3:] in ADMIN_QQ_IDS) else ("member" if is_dm_out else "autonomous"),
            )
            if is_dm_out:
                gadmin_out = bool(ck[3:] in ADMIN_QQ_IDS and role_out == "admin")
            else:
                gadmin_out = bool(self.active_turn_is_global_admin.get(ck, False) and role_out == "admin")
            return act, prm, ck, gid_out, is_dm_out, role_out, gadmin_out

        action, params, send_chat_key, outbound_gid, outbound_is_dm, outbound_role, outbound_is_global_admin = (
            _extract_send_target(obj)
        )
        echo = obj.get("echo")

        # Run plugin outbound hooks BEFORE core security filters so core filters
        # (is_blocked_outbound, repeat_chain, filter_outbound_onebot_send) ALWAYS have final say!
        if action in SEND_ACTIONS:
            out_ctx = {
                "action": action,
                "is_group": (not outbound_is_dm) and bool(outbound_gid),
                "is_dm": outbound_is_dm,
                "group_id": outbound_gid,
                "user_id": send_chat_key[3:] if outbound_is_dm else "",
                "chat_key": send_chat_key,
                "actor_role": outbound_role,
                "is_repeat_follow": bool(
                    extract_outbound_text(params).strip() == repeat_chain.FOLLOW_TOKEN
                ),
                "bot_qq_id": BOT_QQ_ID,
            }
            orig_gid = outbound_gid
            obj, raw, drop_by_plugin = await _apply_ws_outbound_hooks_async(obj, raw, out_ctx)
            if drop_by_plugin:
                log(f"Dropped outbound message by plugin hook ({send_chat_key or action})")
                await self.ack_dropped_send(echo)
                return
            action, params, send_chat_key, outbound_gid, outbound_is_dm, outbound_role, outbound_is_global_admin = (
                _extract_send_target(obj)
            )
            if action not in SEND_ACTIONS:
                log(f"Dropped outbound message whose action was rewritten by plugin hook to {action!r}")
                await self.ack_dropped_send(echo)
                return
            if outbound_gid and outbound_gid != orig_gid:
                if (GROUP_WHITELIST_ENABLED and outbound_gid not in GROUP_WHITELIST_IDS) or not _is_group_enabled(outbound_gid):
                    log(f"Dropped outbound message redirected by plugin hook to disallowed group {outbound_gid}")
                    await self.ack_dropped_send(echo)
                    return

        # Belt-and-suspenders: NEVER let hardcoded busy-queue or idle-reset notices hit QQ!
        if is_blocked_outbound(obj):
            echo = obj.get("echo")
            log(f"Blocked hardcoded cc-connect system notice (echo={echo})")
            await self.ack_dropped_send(echo)
            return

        was_repeat_follow = False
        if action in SEND_ACTIONS and _plugin_enabled("repeat_chain"):
            p = obj.get("params") or {}
            group_key = outbound_group_key(action, p)
            if extract_outbound_text(p).strip() == repeat_chain.FOLLOW_TOKEN:
                gid_for_repeat = group_key[2:] if group_key.startswith("g:") else ""
                if not gid_for_repeat or not bot_permissions.is_allowed(
                    "repeat_follow", actor_role="autonomous", group_id=gid_for_repeat, is_dm=False
                ):
                    log(f"Dropped {repeat_chain.FOLLOW_TOKEN} blocked by repeat_follow permission in {group_key or 'DM'}")
                    await self.ack_dropped_send(echo)
                    return
                # The model chose to join a repeat chain: send an exact copy
                segs = self.take_follow_token(group_key)
                if segs is None:
                    log(f"Dropped stray {repeat_chain.FOLLOW_TOKEN} (to {group_key or 'a DM'})")
                    await self.ack_dropped_send(echo)
                    return
                obj = dict(obj)
                obj["params"] = {k: v for k, v in p.items() if k != "auto_escape"}
                obj["params"]["message"] = segs
                raw = json.dumps(obj, ensure_ascii=False)
                was_repeat_follow = True
                log(f"Joining repeat chain in {group_key}")
            elif group_key and self.outbound_repeats_chain(group_key, p):
                log(f"Dropped model reply that repeats a chain already joined in {group_key}")
                await self.ack_dropped_send(echo)
                return

        if action in SEND_ACTIONS:
            params = obj.get("params") or {}
            if send_chat_key.startswith("dm:") and is_permission_prompt(params):
                self.awaiting_permission[send_chat_key] = time.time()
                log(f"Permission prompt sent to {send_chat_key}; next reply skips busy gate")

            # Hard gateway enforcement on outbound @ / @all / reply / image / CQ codes (FINAL SAY).
            # Offload to worker thread when message contains CQ codes or list segments that may
            # trigger DNS/HTTP image proxying so the asyncio WS loop never blocks.
            _out_msg = params.get("message")
            _needs_thread = isinstance(_out_msg, (list, dict)) or (isinstance(_out_msg, str) and "[CQ:" in _out_msg)
            if _needs_thread:
                filtered_obj, drop_send, guard_notes = await asyncio.to_thread(
                    qq_actions.filter_outbound_onebot_send,
                    obj,
                    actor_role=outbound_role,
                    group_id=outbound_gid,
                    is_dm=outbound_is_dm,
                    is_repeat_follow=was_repeat_follow,
                    is_global_admin=outbound_is_global_admin,
                )
            else:
                filtered_obj, drop_send, guard_notes = qq_actions.filter_outbound_onebot_send(
                    obj,
                    actor_role=outbound_role,
                    group_id=outbound_gid,
                    is_dm=outbound_is_dm,
                    is_repeat_follow=was_repeat_follow,
                    is_global_admin=outbound_is_global_admin,
                )
            if guard_notes:
                log(
                    f"Permission guard on {send_chat_key or action} ({outbound_role}): "
                    f"{', '.join(guard_notes)}"
                )
            if drop_send:
                log(f"Dropped outbound message after permission guard ({send_chat_key or action})")
                await self.ack_dropped_send(echo)
                return
            if send_chat_key.startswith("g:"):
                self.ambient_gate.on_bot_spoke(send_chat_key, time.time())
            if filtered_obj is not obj:
                obj = filtered_obj
                raw = json.dumps(obj, ensure_ascii=False)
        if action in SEND_ACTIONS and send_chat_key and _history_archive_enabled():
            post_params = obj.get("params") or {}
            if not is_permission_prompt(post_params):
                rendered_out = chat_history.render_onebot_message(
                    post_params.get("message"), bot_qq_id=BOT_QQ_ID
                )
                if rendered_out["text"]:
                    if echo is not None:
                        self.pending_outbound_archive[str(echo)] = (
                            send_chat_key,
                            rendered_out["text"],
                            rendered_out["reply_to_id"],
                            int(time.time()),
                        )
                    else:
                        chat_history.record_outbound_bot_message_async(
                            chat_key=send_chat_key,
                            text=rendered_out["text"],
                            bot_qq_id=BOT_QQ_ID,
                            bot_name=FORWARD_NICKNAME,
                            reply_to_id=rendered_out["reply_to_id"],
                        )
        if action in SEND_ACTIONS and echo is not None:
            self.pending_send_echoes[str(echo)] = (send_chat_key, time.time())
            if send_chat_key:
                self.active_send_counts[send_chat_key] += 1
            if len(self.pending_send_echoes) > 200:
                self._prune_stale_send_echoes(max_age=60.0)

        fwd = (
            build_forward_request(obj, actor_role=outbound_role)
            if _plugin_enabled("long_msg_forward")
            else None
        )
        if fwd is not None:
            if echo is not None:
                if len(self.forward_fallbacks) > 50:
                    cutoff = time.time() - 60.0
                    for k in [k for k, (_, ts) in self.forward_fallbacks.items() if ts < cutoff]:
                        self.forward_fallbacks.pop(k, None)
                self.forward_fallbacks[str(echo)] = (raw, time.time())
            nodes = fwd["params"]["messages"]
            log(
                f"Long reply ({sum(len(n['data']['content'][0]['data']['text']) for n in nodes)} chars) "
                f"-> {fwd['action']} with {len(nodes)} node(s) (echo={echo})"
            )
            raw = json.dumps(fwd, ensure_ascii=False)

        if self.upstream_ws and not self.upstream_ws.closed:
            try:
                await self.upstream_ws.send_text(raw)
            except BaseException:
                self._cleanup_send_echo(echo)
                if echo is not None:
                    self.forward_fallbacks.pop(str(echo), None)
                raise
        else:
            self._cleanup_send_echo(echo)
            if echo is not None:
                self.forward_fallbacks.pop(str(echo), None)

    async def handle_client_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            ws_key = await asyncio.wait_for(ws_server_handshake_prepare(reader, writer), timeout=15.0)
        except Exception as e:
            log(f"Client WS handshake failed: {e}")
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return

        # Connect upstream NapCat WS BEFORE sending 101 Switching Protocols!
        # Returning HTTP 503 preserves cc-connect's exponential reconnect backoff.
        try:
            uws = await asyncio.wait_for(
                ws_client_connect(UPSTREAM_WS_URL, token=NAPCAT_TOKEN), timeout=15.0
            )
        except Exception as e:
            log(f"Failed to connect upstream NapCat WS ({UPSTREAM_WS_URL}): {e}")
            await _send_http_error(writer, "503 Service Unavailable")
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return

        try:
            cws = await asyncio.wait_for(ws_server_handshake_finish(reader, writer, ws_key), timeout=10.0)
        except Exception as e:
            log(f"Client WS 101 finish failed: {e}")
            await uws.close()
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return

        log("cc-connect connected to ws-guard")
        # Close any previous stale connection & reset transient tasks BEFORE publishing
        # the new sockets so old pump/background coroutines cannot race onto the new WS!
        old_cws = self.client_ws
        old_uws = self.upstream_ws
        self.client_ws = None
        self.upstream_ws = None
        if old_cws and not old_cws.closed:
            await old_cws.close()
        if old_uws and not old_uws.closed:
            await old_uws.close()

        for t in self.release_tasks.values():
            if t and not t.done():
                t.cancel()
        self.release_tasks.clear()
        for t in self.busy_expiry_tasks.values():
            if t and not t.done():
                t.cancel()
        self.busy_expiry_tasks.clear()
        for t in self.trailing_tasks.values():
            if t and not t.done():
                t.cancel()
        self.trailing_tasks.clear()
        self._trailing_due.clear()
        self._cancel_all_debounce_tasks()
        self._cancel_all_group_join_tasks()
        self.awaiting_permission.clear()
        self.covered_mids.clear()
        self.recent_sender_image_ts.clear()
        self.recent_group_image_ts.clear()
        self.recent_group_forward_ts.clear()
        self.pending_send_echoes.clear()
        self.pending_outbound_archive.clear()
        self.active_send_counts.clear()
        self.forward_fallbacks.clear()
        self.scheduler.reconnect_preserve_secs = RECONNECT_PRESERVE_SECS
        ready_chats = self.scheduler.on_ws_reconnect(
            record_skipped_fn=self.record_skipped, bot_qq_id=BOT_QQ_ID
        )
        self.client_ws = cws
        self.upstream_ws = uws
        log(f"Connected upstream to NapCat WS ({UPSTREAM_WS_URL})")
        if ready_chats:
            log(f"Resuming {len(ready_chats)} chat(s) with fresh queued messages after reconnect")
            for rck in ready_chats:
                self._spawn_bg(self.drain_next(rck))

        async def pump_upstream():
            try:
                while True:
                    try:
                        msg = await uws.recv_text(timeout=45.0)
                    except asyncio.TimeoutError:
                        await uws.send_ping(b"hb")
                        continue
                    await self.handle_upstream_message(msg)
            except WSClosed:
                pass
            except Exception as e:
                log(f"Upstream pump error: {e}")

        async def pump_client():
            try:
                while True:
                    msg = await cws.recv_text()
                    await self.handle_client_message(msg)
            except WSClosed:
                pass
            except Exception as e:
                log(f"Client pump error: {e}")

        t1 = asyncio.create_task(pump_upstream())
        t2 = asyncio.create_task(pump_client())
        _done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        await cws.close()
        await uws.close()
        if self.client_ws is cws:
            self._cancel_all_debounce_tasks()
            self._cancel_all_group_join_tasks()
            self.client_ws = None
        if self.upstream_ws is uws:
            self.upstream_ws = None
        log("Bridge session closed")


class UDPDoneProtocol(asyncio.DatagramProtocol):
    def __init__(self, bridge: GuardBridge):
        self.bridge = bridge

    def datagram_received(self, data: bytes, addr):
        try:
            if not data or len(data) > _UDP_MAX_DATAGRAM_BYTES:
                return
            if _is_loopback_host(LISTEN_HOST):
                src_ip = str(addr[0]) if isinstance(addr, (tuple, list)) and addr else ""
                if not _is_loopback_host(src_ip):
                    log(f"Rejected UDP notification from non-loopback source {src_ip!r}")
                    return
            obj = json.loads(data.decode("utf-8", errors="ignore"))
            if not isinstance(obj, dict):
                return
            secret = _udp_hmac_secret()
            if secret and not _verify_udp_payload(obj, secret):
                log("Rejected UDP notification with missing/invalid HMAC signature or stale timestamp")
                return
            busy_key = obj.get("busy_chat_key")
            if busy_key:
                bkey = str(busy_key).strip()
                if bkey:
                    existing_role = None
                    if (
                        hasattr(self.bridge, "active_turn_role")
                        and hasattr(self.bridge, "is_chat_busy")
                        and self.bridge.is_chat_busy(bkey)
                    ):
                        existing_role = self.bridge.active_turn_role.get(bkey)
                    # NEVER overwrite an existing higher/different active role; constrain UDP-set role to "autonomous"
                    if existing_role in bot_permissions.VALID_ROLES:
                        safe_role = existing_role
                    else:
                        safe_role = "autonomous"
                    if hasattr(self.bridge, "active_turn_is_global_admin"):
                        existing_gadmin = bool(self.bridge.active_turn_is_global_admin.get(bkey, False))
                        self.bridge.mark_chat_busy(
                            bkey,
                            actor_role=safe_role,
                            is_global_admin=(existing_gadmin if safe_role == existing_role else False),
                        )
                    else:
                        self.bridge.mark_chat_busy(bkey, actor_role=safe_role)
            chat_key = obj.get("done_chat_key")
            if chat_key:
                ckey = str(chat_key).strip()
                if ckey:
                    tid = obj.get("tid", 0)
                    if hasattr(self.bridge, "should_accept_done") and not self.bridge.should_accept_done(
                        ckey, tid
                    ):
                        active_tid = (
                            self.bridge.scheduler.active_turn_tid.get(ckey)
                            if hasattr(self.bridge, "scheduler")
                            else None
                        )
                        log(
                            f"Ignored stale UDP done in {ckey} "
                            f"(tid={tid}, active={active_tid})"
                        )
                        return
                    silent = bool(obj.get("silent", False))
                    covered = obj.get("covered_mids")
                    if covered:
                        # Before the release below drains the queue
                        self.bridge.mark_covered(ckey, covered)
                    # woke_model / ambient are newer fields; an older wrapper omits them,
                    # which counts as "no model call" and never grows the back-off.
                    self.bridge.ambient_gate.on_turn_done(
                        ckey,
                        silent=silent,
                        woke_model=bool(obj.get("woke_model", False)),
                        ambient=bool(obj.get("ambient", False)),
                    )
                    self.bridge.schedule_chat_release(ckey, silent=silent)
        except Exception:
            pass

    def error_received(self, exc):
        # Ignore transient Windows IOCP WSAECONNRESET errors on UDP sockets
        pass


async def _memory_idle_flush_loop():
    """Periodically flush idle chat windows with undistilled raw_messages."""
    try:
        # Gentle startup catch-up so pre-restart pending messages flush soon after reboot
        await asyncio.sleep(30.0)
        cycle = 0
        while True:
            cycle += 1
            try:
                if _plugin_enabled("memory_extraction"):
                    res = await asyncio.to_thread(user_memory.run_idle_flush)
                    if isinstance(res, dict) and res.get("windows_flushed", 0) > 0:
                        log(
                            f"Memory idle flush: flushed {res.get('windows_flushed', 0)}/"
                            f"{res.get('windows_checked', 0)} window(s)"
                        )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log(f"Memory idle flush error: {exc}")

            if cycle % 10 == 0:
                try:
                    ckpt = await asyncio.to_thread(user_memory.checkpoint_wal, mode="PASSIVE")
                    if isinstance(ckpt, dict) and ckpt.get("log_frames", 0) > 0:
                        log(
                            "Memory WAL PASSIVE checkpoint: "
                            f"checkpointed={ckpt.get('checkpointed_frames', 0)}/"
                            f"{ckpt.get('log_frames', 0)} frames"
                        )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    log(f"Memory WAL checkpoint error: {exc}")

            await asyncio.sleep(180.0)
    except asyncio.CancelledError:
        return


async def _memory_sleep_loop():
    """Periodically check and run the overnight Sleep memory maintenance cycle."""
    try:
        while True:
            await asyncio.sleep(1800.0)
            try:
                sleep_on = _plugin_enabled("memory_sleep")
                keep_cleanup = bool(
                    _plugin_setting("memory_sleep", "keep_rule_cleanup", True)
                )
                if not sleep_on and not keep_cleanup:
                    continue
                ready, reason = await asyncio.to_thread(user_memory.should_run_sleep)
                if ready:
                    if sleep_on:
                        log(f"Starting memory sleep cycle ({reason})")
                        report = await asyncio.to_thread(user_memory.run_sleep_cycle)
                    else:
                        log(
                            f"Starting memory sleep rule-only cleanup ({reason}, "
                            "memory_sleep plugin disabled, llm_fn=False)"
                        )
                        report = await asyncio.to_thread(
                            user_memory.run_sleep_cycle, llm_fn=False
                        )
                    if isinstance(report, dict) and report.get("ran"):
                        log(
                            "Memory sleep cycle finished: "
                            f"merged={report.get('merged_duplicates', 0)}, "
                            f"conflicts_resolved={report.get('conflicts_resolved', 0)}, "
                            f"conflicts_flagged={report.get('conflicts_flagged', 0)}, "
                            f"profiles={report.get('profiles_refreshed', 0)}, "
                            f"archived={report.get('archived_count', 0)}, "
                            f"purged_raw={report.get('purged_raw_count', 0)}, "
                            f"embeddings={report.get('embeddings_backfilled', 0)}, "
                            f"interrupted={report.get('interrupted', False)}"
                        )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log(f"Memory sleep cycle error: {exc}")
    except asyncio.CancelledError:
        return


def _extract_sync_count(res: dict, *keys) -> int:
    for k in keys:
        v = res.get(k)
        if isinstance(v, bool):
            continue
        if isinstance(v, int):
            return v
        if isinstance(v, list):
            return len(v)
    return 0


async def _group_request_sync_loop(bridge: GuardBridge):
    """Periodically sync group join requests from NapCat HTTP API as a fail-safe."""
    if group_requests is None:
        return
    try:
        await asyncio.sleep(4.0)
        while True:
            try:
                res = await asyncio.to_thread(
                    group_requests.sync_from_napcat,
                    napcat_call=_napcat_http_post,
                )
                if isinstance(res, dict):
                    added = _extract_sync_count(
                        res, "synced_new", "added", "new", "new_count", "inserted"
                    )
                    updated = _extract_sync_count(
                        res, "synced_updated", "updated", "updated_count"
                    )
                    if added > 0 or updated > 0:
                        log(f"Group request sync: added={added}, updated={updated}")
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log(f"Group request sync error: {exc}")

            disconnected = bridge.upstream_ws is None or bridge.upstream_ws.closed
            await asyncio.sleep(30.0 if disconnected else 120.0)
    except asyncio.CancelledError:
        return


async def async_main():
    bridge = GuardBridge()
    loop = asyncio.get_running_loop()

    transport, _ = await loop.create_datagram_endpoint(
        lambda: UDPDoneProtocol(bridge),
        local_addr=(LISTEN_HOST, UDP_NOTIFY_PORT),
    )
    server = await asyncio.start_server(
        bridge.handle_client_connection, LISTEN_HOST, LISTEN_PORT
    )
    log(
        f"Listening WS on ws://{LISTEN_HOST}:{LISTEN_PORT} -> {UPSTREAM_WS_URL} "
        f"(UDP done notify on {LISTEN_HOST}:{UDP_NOTIFY_PORT})"
    )
    bg_tasks = [
        asyncio.create_task(_memory_idle_flush_loop()),
        asyncio.create_task(_memory_sleep_loop()),
        asyncio.create_task(_group_request_sync_loop(bridge)),
    ]
    try:
        async with server:
            await server.serve_forever()
    finally:
        for task in bg_tasks:
            task.cancel()
        if bg_tasks:
            await asyncio.gather(*bg_tasks, return_exceptions=True)
        transport.close()


if __name__ == "__main__":
    for _stream in (sys.stdout, sys.stderr):
        if _stream is not None and hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    missing = [k for k, v in (("BOT_QQ_ID", BOT_QQ_ID), ("NAPCAT_TOKEN", NAPCAT_TOKEN), ("ADMIN_QQ_IDS", ADMIN_QQ_IDS)) if not v]
    if missing:
        log(f"Missing settings {missing}: check bot.env ({bot_env.ENV_FILE})")
        sys.exit(2)
    try:
        asyncio.run(async_main())
    except KeyboardInterrupt:
        pass
