#!/usr/bin/env python3
"""Persistent per-chat mood state, scope-isolated user affinity, empathy prompts,
and visual image-memory helpers inspired by MaiBot & A_Memorix.

Standard library + project `onebot_common` & `memory_engine` only.
"""

from __future__ import annotations

import datetime
import hashlib
import math
import re
import threading
import time
from typing import Any, Iterable

from hakimi.infra.reply_metadata import split_hidden_meta, strip_hidden_meta_tags
import onebot_common
from memory_engine import db, quality_gate

try:
    import social_ml
except Exception:
    social_ml = None

VALID_MOODS: tuple[str, ...] = (
    "平静",
    "开心",
    "害羞",
    "炸毛",
    "委屈",
    "得意",
    "心疼共情",
    "困倦",
    "好奇",
)
_MOOD_ALIASES: dict[str, str] = {
    "正常": "平静",
    "淡定": "平静",
    "高兴": "开心",
    "愉快": "开心",
    "兴奋": "开心",
    "脸红": "害羞",
    "羞涩": "害羞",
    "生气": "炸毛",
    "恼羞成怒": "炸毛",
    "烦躁": "炸毛",
    "伤心": "委屈",
    "难过": "委屈",
    "失落": "委屈",
    "骄傲": "得意",
    "傲娇": "得意",
    "心疼": "心疼共情",
    "共情": "心疼共情",
    "温柔": "心疼共情",
    "犯困": "困倦",
    "累了": "困倦",
}

MOOD_HALF_LIFE_SECS = 1200.0
MOOD_REGRESS_MIN_SECS = 900.0
BASELINE_VALENCE = 0.10
VALENCE_HALF_LIFE_SECS = 14400.0
AFFINITY_MIN = -20
AFFINITY_MAX = 100
AFFINITY_DELTA_MIN = -3
AFFINITY_DELTA_MAX = 3

MOOD_HALF_LIVES_SECS: dict[str, float] = {
    "平静": 1200.0,
    "好奇": 360.0,
    "炸毛": 600.0,
    "害羞": 720.0,
    "得意": 900.0,
    "开心": 1200.0,
    "困倦": 1800.0,
    "心疼共情": 3600.0,
    "委屈": 4800.0,
}

MOOD_VALENCE_SHIFT: dict[str, float] = {
    "平静": 0.00,
    "开心": 0.25,
    "害羞": 0.10,
    "炸毛": -0.20,
    "委屈": -0.30,
    "得意": 0.18,
    "心疼共情": -0.10,
    "困倦": -0.05,
    "好奇": 0.08,
}

MOOD_VOICE_PROFILE: dict[str, tuple[str, float]] = {
    "平静": ("自然随和，可带点猫猫的小俏皮", 1.00),
    "开心": ("语气轻快雀跃，话里带笑意，乐意接梗捧场", 0.85),
    "害羞": ("话变短、语气发软略带慌乱，可用省略号停顿或轻轻嘴硬", 1.10),
    "炸毛": ("带点小脾气和不服气，短句快吐反击，别一味顺从", 0.75),
    "委屈": ("声音放轻闷闷的，带点小失落与撒娇感，别强装没事", 1.25),
    "得意": ("小骄傲翘尾巴，轻轻邀功或俏皮自夸", 0.90),
    "心疼共情": ("收起玩梗和敷衍，语气放柔认真接住对方情绪、轻声顺毛陪伴", 1.15),
    "困倦": ("懒洋洋反应慢半拍，句子软绵绵的", 1.30),
    "好奇": ("兴致勃勃带轻追问，对眼前话题很有兴趣", 0.85),
}

_REFLEX_LOCK = threading.Lock()
_POKE_STREAK: dict[tuple[str, str, str], list[int]] = {}
_INBOUND_AFF_COOLDOWN: dict[tuple[str, str, str], int] = {}
_AFFINITY_CARRY: dict[tuple[str, str, str], float] = {}

_POKE_STREAK_WINDOW_SECS = 180
_INBOUND_AFF_COOLDOWN_SECS = 120

_INBOUND_DISTRESS_RE = re.compile(
    r"(?:好难过|难过死了|好累|心累|好委屈|委屈死了|撑不住|崩溃|崩了|心态崩|想哭|哭了|难受死了|"
    r"抑郁|好焦虑|失眠|被骂了|挂科|裁员|失业|失恋|烦死了|emo了|破防了|倒大霉|呜呜+|嘤嘤+)",
    re.IGNORECASE,
)
_INBOUND_COAX_RE = re.compile(
    r"(?:对不起|抱歉|我错了|错了错了|别生气|不气了|消消气|顺顺毛|摸摸不气|原谅我|赔罪|小鱼干|猫条|罐头|哄哄)"
)
_INBOUND_PRAISE_RE = re.compile(
    r"(?:好可爱|超可爱|真可爱|最喜欢你|喜欢你|爱你|摸摸头|摸头|贴贴|抱抱|蹭蹭|亲亲|乖猫|好猫|好棒|真棒|好厉害|夸夸|想你了|辛苦啦|舔舔)"
)
_INBOUND_TEASE_RE = re.compile(
    r"(?:笨猫|傻猫|蠢猫|臭猫|坏猫|人工智障|真蠢|真笨|闭嘴|滚开|讨厌你|不要你了|丢掉你)"
)
_TEASE_NEG_PREFIX_RE = re.compile(r"(?:不是|才不是|不算)\s*$")


def reset_inbound_reflex_state() -> None:
    """Clear in-memory poke streak, cooldown, and affinity carry caches (mainly for tests)."""
    with _REFLEX_LOCK:
        _POKE_STREAK.clear()
        _INBOUND_AFF_COOLDOWN.clear()
        _AFFINITY_CARRY.clear()




def _normalize_mood(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    if s in VALID_MOODS:
        return s
    if s in _MOOD_ALIASES:
        return _MOOD_ALIASES[s]
    for m in VALID_MOODS:
        if m in s:
            return m
    for k, v in _MOOD_ALIASES.items():
        if k in s:
            return v
    return ""


def _clamp_int(val: Any, lo: int, hi: int, default: int) -> int:
    try:
        num = int(float(str(val).strip()))
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, num))


def compute_image_fingerprint(raw_bytes: bytes) -> str:
    """Return deterministic 20-char SHA-1 fingerprint for image bytes."""
    if not raw_bytes:
        return ""
    return hashlib.sha1(raw_bytes).hexdigest()[:20]


def affinity_tier_label(score: int) -> str:
    s = int(score or 0)
    if s <= -5:
        return "有点疏远/警惕"
    if s < 10:
        return "普通群友/初识"
    if s < 30:
        return "熟人（可自然互损开玩笑）"
    if s < 60:
        return "很熟的好友（语气更放松护短）"
    return "非常亲近信赖（更容易害羞心软）"


def _clamp_float(val: Any, lo: float, hi: float, default: float) -> float:
    try:
        num = float(str(val).strip())
    except (TypeError, ValueError):
        return default
    if math.isnan(num) or math.isinf(num):
        return default
    return max(lo, min(hi, num))


def _valence_label(val: float) -> str:
    if val >= 0.35:
        return "明朗"
    if val <= -0.20:
        return "低落"
    return "平和"


def _affinity_behavior_hint(score: int, expressiveness: int = 2) -> str:
    s = int(score or 0)
    if s <= -5:
        return "保持距离感，语气略冷淡克制"
    if s < 10:
        return ""
    if s < 30:
        return "可自然互损开玩笑"
    if s < 60:
        return "熟络好友，语气放松亲切，会自然护短"
    if expressiveness >= 3:
        return "非常亲近信赖，极易心软、害羞、轻撒娇并偏心护短"
    return "非常亲近信赖，更容易心软、害羞、轻撒娇或偏心护短"


def format_mood_snapshot(mood_info: dict[str, Any]) -> str:
    """Format compact single-line mood snapshot (including anger mode & valence) for diagnostics."""
    if not isinstance(mood_info, dict) or not mood_info.get("mood"):
        return "未启用"
    mood = str(mood_info.get("mood") or "平静")
    intensity = _clamp_int(mood_info.get("intensity"), 1, 5, 1)
    reason = str(mood_info.get("reason") or "").strip()
    anger_mode = str(mood_info.get("anger_mode") or "").strip()
    val_label = str(mood_info.get("valence_label") or _valence_label(float(mood_info.get("valence", BASELINE_VALENCE))))
    val_num = float(mood_info.get("valence", BASELINE_VALENCE))

    mood_disp = mood
    if mood == "炸毛" and anger_mode:
        mood_disp = "炸毛·真生气" if anger_mode == "serious" else "炸毛·假生气"
    reason_seg = f"·{reason}" if reason else ""
    return f"{mood_disp}({intensity}/5){reason_seg} | 底色={val_label}({val_num:+.2f})"


def get_effective_mood(
    chat_key: str,
    *,
    is_poke: bool = False,
    db_path: str | None = None,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Return time-decayed two-layer mood state for `chat_key` without writing to DB."""
    ck = str(chat_key or "").strip()
    now = int(now_ts) if now_ts is not None else db.now_ts()
    dt_cn = datetime.datetime.fromtimestamp(now, tz=db.TZ_CN)
    late_night = 1 <= dt_cn.hour < 6
    target_valence = -0.05 if late_night else BASELINE_VALENCE

    raw_mood = "平静"
    raw_intensity = 1
    raw_reason = ""
    raw_valence = target_valence
    raw_anger_mode = ""
    updated_at = 0

    if ck:
        try:
            with db.read_conn(db_path) as conn:
                try:
                    row = conn.execute(
                        "SELECT mood, intensity, reason, valence, anger_mode, updated_at "
                        "FROM chat_moods WHERE chat_key = ?",
                        (ck,),
                    ).fetchone()
                except Exception:
                    row = conn.execute(
                        "SELECT mood, intensity, reason, updated_at FROM chat_moods WHERE chat_key = ?",
                        (ck,),
                    ).fetchone()
            if row is not None:
                raw_mood = _normalize_mood(str(row["mood"] or "")) or "平静"
                raw_intensity = _clamp_int(row["intensity"], 1, 5, 1)
                raw_reason = str(row["reason"] or "").strip()
                updated_at = int(row["updated_at"] or 0)
                keys = row.keys() if hasattr(row, "keys") else ()
                if "valence" in keys:
                    raw_valence = _clamp_float(row["valence"], -1.0, 1.0, target_valence)
                if "anger_mode" in keys:
                    am = str(row["anger_mode"] or "").strip().lower()
                    if am in ("playful", "serious"):
                        raw_anger_mode = am
        except Exception:
            pass

    elapsed = max(0, now - updated_at) if updated_at > 0 else 999999
    if updated_at > 0:
        eff_valence = target_valence + (raw_valence - target_valence) * (
            0.5 ** (float(elapsed) / VALENCE_HALF_LIFE_SECS)
        )
        eff_valence = round(max(-1.0, min(1.0, eff_valence)), 3)
    else:
        eff_valence = round(target_valence, 3)

    if raw_mood == "平静" or updated_at <= 0:
        eff_mood = "困倦" if late_night else "平静"
        eff_intensity = 2 if late_night else 1
        eff_reason = "深夜有点犯困" if late_night else ""
        eff_anger_mode = ""
    else:
        half_life = (
            2400.0
            if (raw_mood == "炸毛" and raw_anger_mode == "serious")
            else MOOD_HALF_LIVES_SECS.get(raw_mood, MOOD_HALF_LIFE_SECS)
        )
        decayed = 1.0 + (raw_intensity - 1) * (0.5 ** (float(elapsed) / max(60.0, half_life)))
        eff_intensity = max(1, min(5, int(math.floor(decayed + 0.49))))
        regress_secs = min(MOOD_REGRESS_MIN_SECS, half_life * 0.75)
        if elapsed >= regress_secs and eff_intensity <= 1:
            eff_mood = "困倦" if late_night else "平静"
            eff_intensity = 2 if late_night else 1
            eff_reason = "深夜有点犯困" if late_night else ""
            eff_anger_mode = ""
        else:
            eff_mood = raw_mood
            eff_reason = raw_reason
            eff_anger_mode = (raw_anger_mode or "playful") if eff_mood == "炸毛" else ""

    voice_hint, delay_mult = MOOD_VOICE_PROFILE.get(eff_mood, ("自然随和", 1.0))
    if eff_mood == "炸毛" and eff_anger_mode == "serious":
        voice_hint = "语气硬邦邦且不耐烦，需持续顺毛安抚"
        delay_mult = 0.80

    transient_hint = "被轻轻戳了一下" if (is_poke and eff_mood in ("平静", "困倦")) else ""
    return {
        "mood": eff_mood,
        "intensity": eff_intensity,
        "reason": eff_reason,
        "transient_hint": transient_hint,
        "updated_at": updated_at,
        "valence": eff_valence,
        "valence_label": _valence_label(eff_valence),
        "anger_mode": eff_anger_mode,
        "voice_hint": voice_hint,
        "delay_mult": delay_mult,
    }


def get_bubble_delay_multiplier(
    chat_key: str,
    *,
    db_path: str | None = None,
    now_ts: int | None = None,
) -> float:
    """Return clamped inter-bubble typing delay multiplier for `chat_key`."""
    try:
        info = get_effective_mood(chat_key, db_path=db_path, now_ts=now_ts)
        mult = float(info.get("delay_mult", 1.0))
        return max(0.65, min(1.35, mult))
    except Exception:
        return 1.0


def get_user_affinity(
    *,
    is_group: bool,
    sender_uid: str,
    db_path: str | None = None,
) -> int:
    """Return scope-isolated affinity score (-20..100).

    Groups read ONLY `user_public`; DMs read `dm:<uid>` (falling back to `user_public`).
    """
    uid = db.sanitize_uid(sender_uid)
    if not uid:
        return 0
    try:
        with db.read_conn(db_path) as conn:
            if is_group:
                row = conn.execute(
                    "SELECT score FROM user_affinities WHERE scope = 'user_public' AND user_id = ?",
                    (uid,),
                ).fetchone()
                return _clamp_int(row["score"], AFFINITY_MIN, AFFINITY_MAX, 0) if row else 0
            dm_row = conn.execute(
                "SELECT score FROM user_affinities WHERE scope = ? AND user_id = ?",
                (f"dm:{uid}", uid),
            ).fetchone()
            if dm_row is not None:
                return _clamp_int(dm_row["score"], AFFINITY_MIN, AFFINITY_MAX, 0)
            pub_row = conn.execute(
                "SELECT score FROM user_affinities WHERE scope = 'user_public' AND user_id = ?",
                (uid,),
            ).fetchone()
            return _clamp_int(pub_row["score"], AFFINITY_MIN, AFFINITY_MAX, 0) if pub_row else 0
    except Exception:
        return 0


def build_emotion_prompt_sections(
    ctx: dict[str, Any],
    settings: dict[str, Any],
    *,
    poke_desc: str = "",
    db_path: str | None = None,
    now_ts: int | None = None,
) -> tuple[str, str]:
    """Build `(static_empathy_guide, dynamic_state_line)` for wrapper prompt injection."""
    if bool(ctx.get("is_task")):
        return "", ""

    enable_mood = bool(settings.get("enable_mood_state", True))
    enable_empathy = bool(settings.get("enable_empathy_guide", True))
    enable_split = bool(settings.get("enable_bubble_split", True))
    max_bubbles = _clamp_int(settings.get("max_bubbles"), 1, 5, 3)

    is_group = bool(ctx.get("is_group"))
    gid = str(ctx.get("group_id") or "").strip()
    uid = str(ctx.get("sender_id") or "").strip()
    is_lurking = bool(ctx.get("is_lurking"))
    chat_key = db.make_chat_key(is_group=is_group, group_id=gid, user_id=uid)

    expressiveness = _clamp_int(settings.get("emotion_expressiveness"), 1, 3, 2)

    guide_parts: list[str] = []
    if enable_empathy:
        empathy_line = (
            "先判断对方这句的真实情绪与场景，再顺着人设反应："
            "1.对方难过、焦虑或倾诉受挫时，收起傲娇玩梗，先真诚顺毛安抚与共情，不敷衍不讲大道理；"
            "2.对方开心、晒成果或分享趣事时真诚捧场；"
            "3.对方调侃、夸你或连戳逗你时，结合当前心情与熟悉度自然害羞嘴硬或反击；"
            "4.遇到恶意抬杠或凶人时可冷淡敷衍或设定边界。"
        )
        if expressiveness >= 3:
            empathy_line += "情绪表达可以更鲜活外放一些，敢撒娇、会心软、有小脾气也会认真心疼，仍保持纯文字不写括号动作。"
        guide_parts.append(empathy_line)
    if enable_split and max_bubbles > 1:
        guide_parts.append(
            f"短聊情绪明显、有停顿吐槽、先愣一下再接话或连珠炮时，积极用 `||` 拆成 2~{max_bubbles} 条短气泡"
            "（如 `？||你再戳一下试试`）；长回答、解释问题或代码块不要用 `||`。"
        )
    if enable_mood:
        guide_parts.append(
            f"只要本轮对话有情绪触动、亲近感或小波动，就在<reply> 内的正文末尾（</reply> 之前）附隐藏状态标签"
            f"（仅自己记录，发给QQ前会自动删掉）：`[[MOOD: state={'|'.join(VALID_MOODS)} intensity=1~5 affinity=-2~+2 reason=\"4~10字原因\"]]`。"
        )

    static_guide = (
        f"[情绪感知与当前心境: {' '.join(guide_parts)}]" if guide_parts else ""
    )

    dynamic_line = ""
    if enable_mood:
        mood_info = get_effective_mood(
            chat_key, is_poke=bool(poke_desc), db_path=db_path, now_ts=now_ts
        )
        score = get_user_affinity(is_group=is_group, sender_uid=uid, db_path=db_path)
        tier = affinity_tier_label(score)
        mood = mood_info["mood"]
        intensity = mood_info["intensity"]
        hint = mood_info["transient_hint"]
        val_label = mood_info.get("valence_label") or "平和"
        val_num = float(mood_info.get("valence", BASELINE_VALENCE))
        anger_mode = mood_info.get("anger_mode") or ""
        voice_hint = mood_info.get("voice_hint") or ""

        # Save prompt weight on unaddressed ambient lurk turns when state is neutral
        engaged = (not is_lurking) or bool(poke_desc)
        if not (is_lurking and not poke_desc and mood == "平静" and val_label == "平和" and score == 0):
            mood_disp = mood
            if mood == "炸毛" and anger_mode:
                mood_disp = "炸毛·真生气" if anger_mode == "serious" else "炸毛·假生气"
            extras = [hint] if hint else []
            extra_str = f"·{'/'.join(extras)}" if extras else ""
            show_voice = bool(voice_hint) and (mood != "平静" or (engaged and expressiveness >= 2))
            voice_seg = f" | 语感={voice_hint}" if show_voice else ""
            aff_hint = _affinity_behavior_hint(score, expressiveness) if engaged else ""
            aff_hint_seg = f"（{aff_hint}）" if aff_hint else ""
            remind_parts: list[str] = []
            if engaged:
                remind_parts.append("情绪有波动时在 </reply> 前附[[MOOD:心情:1~5:+1:原因]]")
                if enable_split and max_bubbles > 1:
                    remind_parts.append("短句停顿可用||分气泡")
                if expressiveness >= 3:
                    remind_parts.append("情绪可更鲜活自然")
            remind_seg = f" | 表达提示: {'，'.join(remind_parts)}" if remind_parts else ""
            dynamic_line = (
                f"[当前心境: 底色={val_label}({val_num:+.2f}) | 心情={mood_disp}({intensity}/5{extra_str})"
                f"{voice_seg} | 对该发言者熟悉度={tier}({score:+d}){aff_hint_seg}{remind_seg}]"
            )

    return static_guide, dynamic_line


def observe_inbound_images(
    *,
    is_group: bool,
    group_id: str,
    sender_uid: str,
    sender_name: str,
    image_items: Iterable[dict[str, str]],
    db_path: str | None = None,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Record inbound image fingerprints and return known visual-memory notes + unseen fps."""
    items = [
        {
            "fp": str(it.get("fp") or "").strip(),
            "kind": str(it.get("kind") or "图片").strip()[:20] or "图片",
        }
        for it in (image_items or ())
        if str(it.get("fp") or "").strip()
    ]
    if not items:
        return {"notes": [], "pending_fps": []}

    scope = db.chat_scope_for(is_group=is_group, group_id=group_id, user_id=sender_uid)
    uid = db.sanitize_uid(sender_uid)
    sname = quality_gate.sanitize_prompt_singleline(sender_name or uid, max_len=40)
    now = int(now_ts) if now_ts is not None else db.now_ts()

    notes: list[str] = []
    pending_fps: list[str] = []
    seen_fps: set[str] = set()

    try:
        with db.write_tx(db_path) as conn:
            for item in items:
                fp = item["fp"]
                if fp in seen_fps:
                    continue
                seen_fps.add(fp)
                kind = item["kind"]
                row = conn.execute(
                    "SELECT description, seen_count, kind FROM image_memories "
                    "WHERE scope = ? AND fingerprint = ?",
                    (scope, fp),
                ).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO image_memories("
                        "scope, fingerprint, kind, description, sender_uid, sender_name, "
                        "seen_count, first_seen_at, last_seen_at"
                        ") VALUES (?, ?, ?, '', ?, ?, 1, ?, ?)",
                        (scope, fp, kind, uid, sname, now, now),
                    )
                    pending_fps.append(fp)
                else:
                    old_desc = str(row["description"] or "").strip()
                    new_cnt = int(row["seen_count"] or 1) + 1
                    row_kind = str(row["kind"] or kind)
                    conn.execute(
                        "UPDATE image_memories SET seen_count = ?, last_seen_at = ?, "
                        "sender_uid = CASE WHEN ? != '' THEN ? ELSE sender_uid END, "
                        "sender_name = CASE WHEN ? != '' THEN ? ELSE sender_name END "
                        "WHERE scope = ? AND fingerprint = ?",
                        (new_cnt, now, uid, uid, sname, sname, scope, fp),
                    )
                    if old_desc:
                        safe_desc = quality_gate.sanitize_prompt_singleline(old_desc, max_len=48)
                        notes.append(f"这张{row_kind}以前出现过（第 {new_cnt} 次见到，特征：{safe_desc}）")
                    else:
                        pending_fps.append(fp)
    except Exception:
        return {"notes": notes, "pending_fps": pending_fps}

    return {"notes": notes, "pending_fps": pending_fps}


def _normalize_anger_mode(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    if not s:
        return ""
    if s in ("serious", "real", "true") or any(k in s for k in ("真生气", "真怒", "冷战")):
        return "serious"
    if s in ("playful", "fake", "tsundere") or any(k in s for k in ("假生气", "撒娇", "闹着玩")):
        return "playful"
    return ""


def _parse_mood_payload(body: str) -> dict[str, Any]:
    raw = str(body or "").strip()
    if not raw:
        return {}
    args = onebot_common.parse_directive_args(raw)
    if args:
        mood = _normalize_mood(args.get("state") or args.get("mood") or "")
        intensity = _clamp_int(args.get("intensity") or args.get("level"), 1, 5, 0)
        delta = _clamp_int(args.get("affinity") or args.get("delta"), AFFINITY_DELTA_MIN, AFFINITY_DELTA_MAX, 0)
        reason = str(args.get("reason") or args.get("why") or "").strip()
        anger_mode = _normalize_anger_mode(args.get("mode") or args.get("anger_mode") or reason)
        if mood or delta != 0:
            return {
                "mood": mood,
                "intensity": intensity or 2,
                "affinity_delta": delta,
                "reason": reason,
                "anger_mode": anger_mode,
            }

    # Shorthand: "害羞:3:+1" or "害羞 3 +1 原因"
    parts = [p.strip() for p in re.split(r"[:：\s]+", raw) if p.strip()]
    if not parts:
        return {}
    mood = _normalize_mood(parts[0])
    intensity = 2
    delta = 0
    reason = ""
    anger_mode = ""
    for tok in parts[1:]:
        am = _normalize_anger_mode(tok)
        if am and not anger_mode:
            anger_mode = am
            continue
        if re.fullmatch(r"[+-]\d+", tok):
            delta = _clamp_int(tok, AFFINITY_DELTA_MIN, AFFINITY_DELTA_MAX, 0)
        elif tok.isdigit() and 1 <= int(tok) <= 5 and intensity == 2:
            intensity = int(tok)
        elif not reason:
            reason = tok
    if not mood and delta == 0:
        return {}
    if not anger_mode and reason:
        anger_mode = _normalize_anger_mode(reason)
    return {
        "mood": mood,
        "intensity": intensity,
        "affinity_delta": delta,
        "reason": reason,
        "anger_mode": anger_mode,
    }


def _parse_img_mem_payload(body: str) -> str:
    raw = str(body or "").strip()
    if not raw:
        return ""
    args = onebot_common.parse_directive_args(raw)
    if args:
        candidate = args.get("desc") or args.get("description") or args.get("text") or ""
        if candidate:
            return candidate.strip()
    return raw.strip("\"' ")


def _apply_mood_and_affinity_tx(
    conn: Any,
    *,
    ck: str,
    is_group: bool,
    uid: str,
    now: int,
    cur_eff: dict[str, Any],
    mood_update: dict[str, Any] | None,
    affinity_delta: int = 0,
    affinity_gain_mult: float = 1.0,
    db_key: str = "",
) -> dict[str, Any]:
    """Persist mood (with two-layer valence & anger step-down) and affinity inside an open write_tx."""
    meta: dict[str, Any] = {
        "mood_updated": False,
        "affinity_delta": 0,
    }
    if mood_update and ck and mood_update.get("mood"):
        req_mood = _normalize_mood(str(mood_update["mood"]))
        if req_mood:
            req_intensity = _clamp_int(mood_update.get("intensity"), 1, 5, 2)
            delta_for_mode = int(mood_update.get("affinity_delta") or affinity_delta or 0)
            reason = quality_gate.sanitize_prompt_singleline(
                mood_update.get("reason") or "", max_len=32
            )
            if quality_gate.is_sensitive(reason):
                reason = ""

            req_anger_mode = str(mood_update.get("anger_mode") or "").strip().lower()
            if req_mood == "炸毛":
                if req_anger_mode not in ("playful", "serious"):
                    req_anger_mode = (
                        "serious" if (req_intensity >= 4 and delta_for_mode < 0) else "playful"
                    )
            else:
                req_anger_mode = ""

            # True vs Playful anger coaxing: serious anger steps down gradually unless overridden by 心疼共情
            write_mood = req_mood
            write_intensity = req_intensity
            write_anger_mode = req_anger_mode
            write_reason = reason
            if (
                cur_eff.get("mood") == "炸毛"
                and cur_eff.get("anger_mode") == "serious"
                and int(cur_eff.get("intensity") or 0) >= 3
                and req_mood in ("平静", "开心", "害羞", "得意")
            ):
                write_mood = "炸毛"
                write_intensity = max(1, int(cur_eff["intensity"]) - 2)
                write_anger_mode = "playful"
                write_reason = reason or "气消了一半但还有点小脾气"

            base_val = float(cur_eff.get("valence", BASELINE_VALENCE))
            val_shift = MOOD_VALENCE_SHIFT.get(write_mood, 0.0) * (max(1, write_intensity) / 3.0)
            if cur_eff.get("mood") == "委屈" and req_mood == "开心":
                val_shift += 0.15  # 喜克悲
            new_valence = round(max(-1.0, min(1.0, base_val + val_shift)), 3)

            try:
                conn.execute(
                    "INSERT INTO chat_moods(chat_key, mood, intensity, reason, valence, anger_mode, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(chat_key) DO UPDATE SET "
                    "mood = excluded.mood, intensity = excluded.intensity, "
                    "reason = excluded.reason, valence = excluded.valence, "
                    "anger_mode = excluded.anger_mode, updated_at = excluded.updated_at",
                    (ck, write_mood, write_intensity, write_reason, new_valence, write_anger_mode, now),
                )
            except Exception:
                conn.execute(
                    "INSERT INTO chat_moods(chat_key, mood, intensity, reason, updated_at) "
                    "VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(chat_key) DO UPDATE SET "
                    "mood = excluded.mood, intensity = excluded.intensity, "
                    "reason = excluded.reason, updated_at = excluded.updated_at",
                    (ck, write_mood, write_intensity, write_reason, now),
                )
            meta["mood_updated"] = True
            meta["mood"] = write_mood
            meta["intensity"] = write_intensity
            meta["reason"] = write_reason
            meta["valence"] = new_valence
            meta["anger_mode"] = write_anger_mode

    delta = int(affinity_delta or 0)
    if delta != 0 and uid:
        delta = max(AFFINITY_DELTA_MIN, min(AFFINITY_DELTA_MAX, delta))
        aff_scope = "user_public" if is_group else f"dm:{uid}"
        row = conn.execute(
            "SELECT score FROM user_affinities WHERE scope = ? AND user_id = ?",
            (aff_scope, uid),
        ).fetchone()
        if row is not None:
            base_score = int(row["score"] or 0)
        elif not is_group:
            pub_row = conn.execute(
                "SELECT score FROM user_affinities WHERE scope = 'user_public' AND user_id = ?",
                (uid,),
            ).fetchone()
            base_score = int(pub_row["score"] or 0) if pub_row is not None else 0
        else:
            base_score = 0

        # Progressive relationship XP damping ("越熟涨得越慢"); negative deltas apply in full
        eff_delta = delta
        if delta > 0:
            if base_score >= 60:
                if delta >= 2:
                    eff_delta = max(1, delta // 2)
                else:
                    eff_delta = 1 if base_score < 85 else 0
            elif base_score >= 30:
                eff_delta = min(delta, 2)
            if eff_delta > 0 and affinity_gain_mult != 1.0:
                try:
                    mult_val = float(affinity_gain_mult)
                    if math.isnan(mult_val) or math.isinf(mult_val):
                        mult_val = 1.0
                except (TypeError, ValueError):
                    mult_val = 1.0
                mult_val = max(0.5, min(4.0, mult_val))
                with _REFLEX_LOCK:
                    carry_key = (db_key, aff_scope, uid)
                    prev_carry = float(_AFFINITY_CARRY.get(carry_key, 0.0))
                    scaled = eff_delta * mult_val + prev_carry
                    int_part = int(math.floor(scaled + 1e-9))
                    _AFFINITY_CARRY[carry_key] = round(max(0.0, scaled - int_part), 4)
                eff_delta = max(0, min(6, int_part))

        new_score = max(AFFINITY_MIN, min(AFFINITY_MAX, base_score + eff_delta))
        conn.execute(
            "INSERT INTO user_affinities(scope, user_id, score, updated_at) "
            "VALUES (?, ?, ?, ?) "
            "ON CONFLICT(scope, user_id) DO UPDATE SET "
            "score = excluded.score, updated_at = excluded.updated_at",
            (aff_scope, uid, new_score, now),
        )
        meta["affinity_delta"] = eff_delta
        meta["affinity_score"] = new_score
    return meta


def _social_emotion_response(kind, current, score, boost):
    mood, intensity, reason, anger_mode, affinity = "", 0, "", "", 0
    if kind == "coax":
        if current.get("mood") == "炸毛":
            if current.get("anger_mode") == "serious" and int(current.get("intensity") or 0) >= 3:
                mood, intensity, reason = "开心", 2, "被哄了气消一半"
            else:
                mood = "害羞" if score >= 25 else "开心"
                intensity, reason, affinity = 2, "被顺毛哄好了", 1
        elif current.get("mood") == "委屈":
            mood, intensity, reason, affinity = "开心", min(5, 3 + boost), "被安慰开心起来", 1
    elif kind == "praise":
        affinity = 1
        if score >= 25:
            mood, intensity, reason = "害羞", min(5, 3 + boost), "被熟人夸奖贴贴"
        else:
            mood, intensity, reason = "开心", min(5, 2 + boost), "被夸奖心情变好"
    elif kind == "tease":
        if score >= 30:
            mood, intensity, reason = "委屈", min(5, 3 + boost), "被熟人凶了有点委屈"
        else:
            mood, intensity, reason, anger_mode = "炸毛", min(5, 2 + boost), "被调侃有点小脾气", "playful"
    elif kind == "distress":
        mood, intensity, reason = "心疼共情", min(5, 3 + boost), "听出对方语气有点低落"
    elif kind == "sarcasm":
        if score >= 30:
            mood, intensity, reason = "委屈", 2, "感觉被熟人阴阳了"
        else:
            mood, intensity, reason, anger_mode = "炸毛", 2, "感觉对方在说反话", "playful"
    elif kind == "excitement":
        mood, intensity, reason = "开心", min(5, 2 + boost), "被对方的好消息感染"
    if not mood:
        return {}, 0
    return {"mood": mood, "intensity": intensity, "reason": reason, "anger_mode": anger_mode}, affinity


def apply_inbound_emotion_trigger(
    *,
    chat_key: str,
    is_group: bool,
    sender_uid: str,
    user_text: str = "",
    is_poke: bool = False,
    expressiveness: int = 2,
    affinity_gain_mult: float = 1.0,
    db_path: str | None = None,
    now_ts: int | None = None,
    enable_ml_emotion: bool = False,
    ml_min_conf: float = 0.62,
    ml_db_path: str | None = None,
) -> dict[str, Any]:
    """React to clear rules first, then optionally use local emotion classification."""
    ck = str(chat_key or "").strip()
    uid = db.sanitize_uid(sender_uid)
    now = int(now_ts) if now_ts is not None else db.now_ts()
    exp = _clamp_int(expressiveness, 1, 3, 2)
    boost = 1 if exp >= 3 else 0
    text = str(user_text or "").strip()

    empty_res = {
        "triggered": False,
        "kind": "",
        "mood": "",
        "intensity": 0,
        "reason": "",
        "valence": BASELINE_VALENCE,
        "anger_mode": "",
        "affinity_delta": 0,
    }
    if not ck:
        return empty_res

    cur_eff = get_effective_mood(ck, db_path=db_path, now_ts=now)
    score = get_user_affinity(is_group=is_group, sender_uid=uid, db_path=db_path) if uid else 0
    aff_scope = "user_public" if is_group else f"dm:{uid}"
    db_key = str(db_path or "")

    trig_kind = ""
    mood_update: dict[str, Any] = {}
    raw_aff_delta = 0

    if is_poke:
        trig_kind = "poke"
        with _REFLEX_LOCK:
            pkey = (db_key, ck, uid or "_")
            hist = [t for t in _POKE_STREAK.get(pkey, ()) if 0 <= (now - t) <= _POKE_STREAK_WINDOW_SECS]
            hist.append(now)
            _POKE_STREAK[pkey] = hist[-20:]
            streak = len(hist)
        if cur_eff.get("mood") == "炸毛" and cur_eff.get("anger_mode") == "serious":
            mood_update = {
                "mood": "炸毛",
                "intensity": max(int(cur_eff.get("intensity") or 4), 4),
                "reason": "正在气头上还被戳",
                "anger_mode": "serious",
            }
        elif streak < 3:
            if cur_eff.get("mood") in ("平静", "困倦", "好奇"):
                mood_update = {
                    "mood": "好奇",
                    "intensity": 1 if streak == 1 else 2,
                    "reason": "被戳了一下" if streak == 1 else "又被戳了一下",
                    "anger_mode": "",
                }
        elif streak < 5:
            mood_update = {
                "mood": "害羞",
                "intensity": min(5, (2 if streak == 3 else 3) + boost),
                "reason": f"被连戳了{streak}下有点害羞",
                "anger_mode": "",
            }
        elif streak < 10:
            mood_update = {
                "mood": "炸毛",
                "intensity": min(5, 2 + boost),
                "reason": f"被连戳了{streak}下有点小脾气",
                "anger_mode": "playful",
            }
        else:
            base_int = min(5, 3 + (streak - 10) // 2)
            mood_update = {
                "mood": "炸毛",
                "intensity": min(5, base_int + boost),
                "reason": f"被狂戳了{streak}下炸毛了",
                "anger_mode": "playful",
            }
    elif text and _INBOUND_DISTRESS_RE.search(text):
        trig_kind = "distress"
        mood_update = {
            "mood": "心疼共情",
            "intensity": min(5, 3 + boost),
            "reason": "察觉对方情绪低落",
            "anger_mode": "",
        }
    elif text and cur_eff.get("mood") in ("炸毛", "委屈") and _INBOUND_COAX_RE.search(text):
        trig_kind = "coax"
    elif text and _INBOUND_PRAISE_RE.search(text):
        trig_kind = "praise"
    elif text:
        tease_m = _INBOUND_TEASE_RE.search(text)
        if tease_m and not _TEASE_NEG_PREFIX_RE.search(text[:tease_m.start()]):
            trig_kind = "tease"

    if trig_kind in ("coax", "praise", "tease"):
        mood_update, raw_aff_delta = _social_emotion_response(trig_kind, cur_eff, score, boost)
    elif not mood_update and not is_poke and enable_ml_emotion and social_ml is not None and len(text) >= 2:
        try:
            result = social_ml.classify_emotion_ml(text, scope=ck, db_path=ml_db_path, now_ts=now)
            label = result["label"]
            if label != "neutral" and result["confidence"] >= ml_min_conf and result["margin"] >= 0.16:
                mood_update, raw_aff_delta = _social_emotion_response(label, cur_eff, score, boost)
                if mood_update:
                    trig_kind = f"ml:{label}"
        except Exception:
            pass

    if not mood_update:
        return empty_res

    eff_aff_req = 0
    if raw_aff_delta > 0 and uid:
        with _REFLEX_LOCK:
            ckey = (db_key, aff_scope, uid)
            last_cd = _INBOUND_AFF_COOLDOWN.get(ckey)
            if last_cd is None or now < last_cd or (now - last_cd) >= _INBOUND_AFF_COOLDOWN_SECS:
                _INBOUND_AFF_COOLDOWN[ckey] = now
                eff_aff_req = raw_aff_delta

    try:
        with db.write_tx(db_path) as conn:
            tx_meta = _apply_mood_and_affinity_tx(
                conn,
                ck=ck,
                is_group=is_group,
                uid=uid,
                now=now,
                cur_eff=cur_eff,
                mood_update=mood_update,
                affinity_delta=eff_aff_req,
                affinity_gain_mult=affinity_gain_mult,
                db_key=db_key,
            )
    except Exception:
        return empty_res

    return {
        "triggered": True,
        "kind": trig_kind,
        "mood": tx_meta.get("mood") or "",
        "intensity": int(tx_meta.get("intensity") or 0),
        "reason": tx_meta.get("reason") or "",
        "valence": float(tx_meta.get("valence", cur_eff.get("valence", BASELINE_VALENCE))),
        "anger_mode": tx_meta.get("anger_mode") or "",
        "affinity_delta": int(tx_meta.get("affinity_delta") or 0),
    }


def extract_and_apply_hidden_tags(
    raw_text: str,
    *,
    chat_key: str,
    is_group: bool,
    group_id: str = "",
    sender_uid: str = "",
    sender_name: str = "",
    pending_img_fps: Iterable[str] = (),
    allow_mood_write: bool = True,
    allow_img_write: bool = True,
    affinity_gain_mult: float = 1.0,
    db_path: str | None = None,
    now_ts: int | None = None,
) -> tuple[str, dict[str, Any]]:
    """Strip hidden [[MOOD:...]] / [[IMG_MEM:...]] tags and apply valid state updates."""
    text = str(raw_text or "")
    meta: dict[str, Any] = {
        "mood_updated": False,
        "affinity_delta": 0,
        "image_saved": False,
    }
    if not text:
        return "", meta

    cleaned, mood_matches, img_matches, deduped = split_hidden_meta(text)
    if deduped:
        meta["deduped_duplicate_reply"] = True

    now = int(now_ts) if now_ts is not None else db.now_ts()
    uid = db.sanitize_uid(sender_uid)
    ck = str(chat_key or "").strip()

    last_mood_update: dict[str, Any] = {}
    if allow_mood_write and mood_matches:
        for body in mood_matches:
            parsed = _parse_mood_payload(body)
            if parsed:
                last_mood_update = parsed

    saved_img_desc = ""
    if allow_img_write and img_matches:
        for body in img_matches:
            cand = quality_gate.sanitize_prompt_singleline(_parse_img_mem_payload(body), max_len=40)
            if cand and not quality_gate.is_sensitive(cand):
                saved_img_desc = cand

    pending_list = [str(fp).strip() for fp in (pending_img_fps or ()) if str(fp).strip()]
    need_db = bool(
        (last_mood_update and ck)
        or (last_mood_update.get("affinity_delta") and uid)
        or (saved_img_desc and pending_list)
    )
    if not need_db:
        return cleaned, meta

    cur_eff = (
        get_effective_mood(ck, db_path=db_path, now_ts=now)
        if (last_mood_update and ck and last_mood_update.get("mood"))
        else {"mood": "平静", "intensity": 1, "valence": BASELINE_VALENCE, "anger_mode": ""}
    )

    try:
        with db.write_tx(db_path) as conn:
            tx_meta = _apply_mood_and_affinity_tx(
                conn,
                ck=ck,
                is_group=is_group,
                uid=uid,
                now=now,
                cur_eff=cur_eff,
                mood_update=last_mood_update if (last_mood_update and ck and last_mood_update.get("mood")) else None,
                affinity_delta=int(last_mood_update.get("affinity_delta") or 0) if last_mood_update else 0,
                affinity_gain_mult=affinity_gain_mult,
                db_key=str(db_path or ""),
            )
            meta.update(tx_meta)
            if meta["mood_updated"]:
                meta["llm_mood"] = last_mood_update["mood"]

            if saved_img_desc and pending_list:
                img_scope = db.chat_scope_for(
                    is_group=is_group, group_id=group_id, user_id=uid
                )
                sname = quality_gate.sanitize_prompt_singleline(sender_name or uid, max_len=40)
                target_fp = pending_list[0]
                cur = conn.execute(
                    "UPDATE image_memories SET description = ?, last_seen_at = ? "
                    "WHERE scope = ? AND fingerprint = ?",
                    (saved_img_desc, now, img_scope, target_fp),
                )
                if cur.rowcount == 0:
                    conn.execute(
                        "INSERT INTO image_memories("
                        "scope, fingerprint, kind, description, sender_uid, sender_name, "
                        "seen_count, first_seen_at, last_seen_at"
                        ") VALUES (?, ?, '图片', ?, ?, ?, 1, ?, ?)",
                        (img_scope, target_fp, saved_img_desc, uid, sname, now, now),
                    )
                meta["image_saved"] = True
    except Exception:
        pass

    return cleaned, meta
