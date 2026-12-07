"""Shared QQ bot capability & permission policy engine (Python 3.9 stdlib only).

Single source of truth for granular QQ action & capability permissions shared by:
- ``agy-acp-wrapper.py`` (prompt capability hints, action execution, local/web tool gating)
- ``onebot-ws-guard.py`` (hard gateway enforcement on outbound @/reply/image/forward/repeat)
- ``qq_actions.py`` (runtime permission evaluation before calling NapCat APIs)
- ``webui/`` (visual permission management console with instant hot-reload)

Storage: ``data/bot_permissions.json`` (cross-process locked via ``file_lock.py`` and
atomically replaced; consumers hot-reload automatically when the file's mtime changes).
"""

from collections.abc import Mapping
import copy
import datetime
import json
import math
import os
import posixpath
import re
import sys
import tempfile
import threading
import time

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import bot_env  # noqa: E402,F401
from file_lock import atomic_replace, file_lock  # noqa: E402

_DEFAULT_PERMISSIONS_FILE = os.path.join(_SCRIPT_DIR, "data", "bot_permissions.json")
PERMISSIONS_FILE = (
    os.environ.get("BOT_PERMISSIONS_FILE", "").strip()
    or _DEFAULT_PERMISSIONS_FILE
)


def get_permissions_file(path=None):
    """Resolve active policy JSON path (supports dynamic BOT_PERMISSIONS_FILE in tests)."""
    if path:
        return path
    if PERMISSIONS_FILE != _DEFAULT_PERMISSIONS_FILE:
        return PERMISSIONS_FILE
    return os.environ.get("BOT_PERMISSIONS_FILE", "").strip() or _DEFAULT_PERMISSIONS_FILE

VALID_ROLES = ("admin", "member", "autonomous")

ROLE_META = [
    {
        "id": "admin",
        "label": "管理员",
        "desc": "管理员私聊，或在群聊中由管理员明确 @ / 回复 / 点名触发",
    },
    {
        "id": "member",
        "label": "普通群友",
        "desc": "非管理员私聊，或在群聊中由普通群友明确 @ / 回复 / 点名触发",
    },
    {
        "id": "autonomous",
        "label": "机器人自主",
        "desc": "群聊无人点名时的被动监听主动冒泡、续聊或跟风复读",
    },
]

CAPABILITY_CATEGORIES = [
    {
        "id": "recall",
        "title": "消息撤回",
        "desc": "控制机器人撤回自己刚发的消息，或作为群管撤回他人消息的权限",
        "icon": "rotate",
    },
    {
        "id": "mention",
        "title": "@提及他人",
        "desc": "控制机器人发送真实 QQ @ 提及（单人 @ 与 @全体成员独立管控）",
        "icon": "users",
    },
    {
        "id": "media",
        "title": "图片与表情包",
        "desc": "控制机器人发送网络图、工作区本地图、复用群内表情包/跟图，以及本地表情包库的发送与收藏",
        "icon": "sparkles",
    },
    {
        "id": "interaction",
        "title": "QQ 互动动作",
        "desc": "引用回复指定消息、戳一戳（拍一拍）与消息贴表情回应",
        "icon": "chat",
    },
    {
        "id": "group_admin",
        "title": "群管理高危操作",
        "desc": "禁言、踢人、改群名片、设群精华等高风险操作（默认全部关闭，需机器人为群管）",
        "icon": "shield",
    },
    {
        "id": "builtin",
        "title": "已有能力统一收口",
        "desc": "统一管控跟风复读、长回复合并转发、只读联网搜索与管理员私聊本地工具",
        "icon": "sliders",
    },
]

# Full declarative catalog of all 22 managed capabilities across 6 categories.
CAPABILITY_CATALOG = [
    # --- 1. Recall ---
    {
        "id": "recall_self",
        "category": "recall",
        "label": "撤回机器人自己的消息",
        "desc": "允许机器人撤回自己在当前聊天中发出的消息（例如发错字、说错话或管理员让撤回）。",
        "risk": "low",
        "group_only": False,
        "requires_group_admin": False,
        "role_locks": {},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": False, "autonomous": True},
        },
    },
    {
        "id": "recall_others",
        "category": "recall",
        "label": "撤回他人消息（群管）",
        "desc": "允许机器人在群聊中撤回其他群成员发出的消息（需机器人拥有群管理员/群主身份）。",
        "risk": "high",
        "group_only": True,
        "requires_group_admin": True,
        "role_locks": {"member": False, "autonomous": False},
        "default": {
            "enabled": False,
            "roles": {"admin": True, "member": False, "autonomous": False},
        },
    },
    # --- 2. Mention ---
    {
        "id": "at_member",
        "category": "mention",
        "label": "@指定群友",
        "desc": "允许机器人在群聊回复中发送真实 QQ @ 提及指定成员（受单条上限保护，防刷屏）。",
        "risk": "low",
        "group_only": True,
        "requires_group_admin": False,
        "role_locks": {},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": True, "autonomous": True},
        },
    },
    {
        "id": "at_all",
        "category": "mention",
        "label": "@全体成员",
        "desc": "允许机器人发送 @全体成员（极高扰民风险，需机器人为群管/群主；未放行时网关层强力拦截）。",
        "risk": "critical",
        "group_only": True,
        "requires_group_admin": True,
        "role_locks": {"member": False, "autonomous": False},
        "default": {
            "enabled": False,
            "roles": {"admin": True, "member": False, "autonomous": False},
        },
    },
    # --- 3. Media ---
    {
        "id": "send_image_url",
        "category": "media",
        "label": "发送网络图片",
        "desc": "允许机器人下载并发送公网 HTTP/HTTPS 图片（内置 SSRF 防护与图片格式校验）。",
        "risk": "medium",
        "group_only": False,
        "requires_group_admin": False,
        "role_locks": {},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": True, "autonomous": False},
        },
    },
    {
        "id": "send_image_local",
        "category": "media",
        "label": "发送工作区本地图片",
        "desc": "允许机器人发送白名单本地目录（默认 workspace/）内的图片文件，仅限全局管理员，严禁越界读取其他路径。",
        "risk": "high",
        "group_only": False,
        "global_admin_only": True,
        "requires_group_admin": False,
        "role_locks": {"member": False, "autonomous": False},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": False, "autonomous": False},
        },
    },
    {
        "id": "send_sticker_reply",
        "category": "media",
        "label": "发表情包 / 群内跟图",
        "desc": "允许机器人复用当前聊天近期出现过的表情包或图片回复，以及允许图片复读。",
        "risk": "low",
        "group_only": False,
        "requires_group_admin": False,
        "role_locks": {},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": True, "autonomous": True},
        },
    },
    {
        "id": "send_sticker_library",
        "category": "media",
        "label": "发送本地表情包库表情",
        "desc": "允许机器人从 WebUI「表情包库」里按编号或含义挑选已标注的表情包发送（受单轮发图上限与插件冷却限制）。",
        "risk": "low",
        "group_only": False,
        "requires_group_admin": False,
        "role_locks": {},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": True, "autonomous": True},
        },
    },
    {
        "id": "collect_sticker",
        "category": "media",
        "label": "收藏聊天中的表情包入库",
        "desc": "允许机器人把聊天中看到的有趣表情包存进本地表情包库，并在后台调用视觉模型自动标注（受每日收藏上限与库容量限制）。",
        "risk": "medium",
        "group_only": False,
        "requires_group_admin": False,
        "role_locks": {},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": True, "autonomous": True},
        },
    },
    # --- 4. Interaction ---
    {
        "id": "reply_quote",
        "category": "interaction",
        "label": "引用回复指定消息",
        "desc": "允许机器人在回复时附带 QQ 原生引用回复气泡，精准指向某一条历史消息。",
        "risk": "low",
        "group_only": False,
        "requires_group_admin": False,
        "role_locks": {},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": True, "autonomous": True},
        },
    },
    {
        "id": "poke",
        "category": "interaction",
        "label": "戳一戳（拍一拍）",
        "desc": "允许机器人调用群聊/私聊戳一戳动作（受内置冷却时间限制，防止连戳刷屏）。",
        "risk": "low",
        "group_only": False,
        "requires_group_admin": False,
        "role_locks": {},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": True, "autonomous": True},
        },
    },
    {
        "id": "emoji_react",
        "category": "interaction",
        "label": "消息贴表情回应",
        "desc": "允许机器人给当前聊天中的指定消息贴上 QQ 表情回应（点赞、爱心、大笑等）。",
        "risk": "low",
        "group_only": False,
        "requires_group_admin": False,
        "role_locks": {},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": True, "autonomous": True},
        },
    },
    # --- 5. Group Admin ---
    {
        "id": "group_ban",
        "category": "group_admin",
        "label": "群成员禁言 / 解禁",
        "desc": "允许机器人禁言或解除禁言群成员（永不可禁言管理员和机器人自身，时长受上限保护）。",
        "risk": "critical",
        "group_only": True,
        "requires_group_admin": True,
        "role_locks": {"member": False, "autonomous": False},
        "default": {
            "enabled": False,
            "roles": {"admin": True, "member": False, "autonomous": False},
        },
    },
    {
        "id": "group_kick",
        "category": "group_admin",
        "label": "踢出群成员",
        "desc": "允许机器人将指定成员移出群聊（极高危操作；永不可踢管理员和机器人自身）。",
        "risk": "critical",
        "group_only": True,
        "requires_group_admin": True,
        "role_locks": {"member": False, "autonomous": False},
        "default": {
            "enabled": False,
            "roles": {"admin": True, "member": False, "autonomous": False},
        },
    },
    {
        "id": "group_card",
        "category": "group_admin",
        "label": "修改群名片",
        "desc": "允许机器人修改指定群成员的群昵称/群名片（需机器人为群管，或仅改自己名片）。",
        "risk": "high",
        "group_only": True,
        "requires_group_admin": True,
        "role_locks": {"member": False, "autonomous": False},
        "default": {
            "enabled": False,
            "roles": {"admin": True, "member": False, "autonomous": False},
        },
    },
    {
        "id": "group_essence",
        "category": "group_admin",
        "label": "设为 / 移出群精华消息",
        "desc": "允许机器人将群消息设为精华或移出群精华（需机器人为群管/群主）。",
        "risk": "high",
        "group_only": True,
        "requires_group_admin": True,
        "role_locks": {"member": False, "autonomous": False},
        "default": {
            "enabled": False,
            "roles": {"admin": True, "member": False, "autonomous": False},
        },
    },
    {
        "id": "group_join_approve",
        "category": "group_admin",
        "label": "审批群成员入群申请",
        "desc": "允许机器人在对话中同意或拒绝群成员的加群申请（需机器人为群管/群主；支持在群聊或管理员私聊中审批）。",
        "risk": "high",
        "group_only": False,
        "requires_group_admin": True,
        "role_locks": {"member": False, "autonomous": False},
        "default": {
            "enabled": False,
            "roles": {"admin": True, "member": False, "autonomous": False},
        },
    },
    # --- 6. Builtin capabilities convergence ---
    {
        "id": "repeat_follow",
        "category": "builtin",
        "label": "群聊跟风复读",
        "desc": "收口管控复读能力（与 bot.env 的 REPEAT_ENABLED 协同，支持按单个群独立开关复读）。",
        "risk": "low",
        "group_only": True,
        "requires_group_admin": False,
        "role_locks": {},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": True, "autonomous": True},
        },
    },
    {
        "id": "forward_long_msg",
        "category": "builtin",
        "label": "长回复自动合并转发",
        "desc": "收口管控超长消息转聊天记录卡片（与 FORWARD_LONG_MSG_* 协同，支持按群独立开关）。",
        "risk": "low",
        "group_only": False,
        "requires_group_admin": False,
        "role_locks": {},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": True, "autonomous": True},
        },
    },
    {
        "id": "web_search",
        "category": "builtin",
        "label": "联网搜索（只读）",
        "desc": "控制群聊与普通私聊是否放行只读联网搜索（search_web），支持按群独立关闭。",
        "risk": "low",
        "group_only": False,
        "requires_group_admin": False,
        "role_locks": {},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": True, "autonomous": True},
        },
    },
    {
        "id": "chat_history_lookup",
        "category": "builtin",
        "label": "自主翻查聊天记录",
        "desc": "当上下文被压缩、会话重置或超出近期窗口时，允许机器人自主翻阅和搜索当前群聊/私聊的原始历史记录（严格隔离在当前会话，绝不跨群或串私聊）。",
        "risk": "low",
        "group_only": False,
        "requires_group_admin": False,
        "role_locks": {},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": True, "autonomous": True},
        },
    },
    {
        "id": "admin_dm_local_tools",
        "category": "builtin",
        "label": "管理员私聊本地文件与命令",
        "desc": "总控管理员私聊中的本地读写文件与终端命令执行（仅限管理员私聊；普通群友与自主触发永久锁定禁用）。",
        "risk": "critical",
        "group_only": False,
        "dm_admin_only": True,
        "requires_group_admin": False,
        "role_locks": {"member": False, "autonomous": False},
        "default": {
            "enabled": True,
            "roles": {"admin": True, "member": False, "autonomous": False},
        },
    },
]

CAPABILITY_MAP = {c["id"]: c for c in CAPABILITY_CATALOG}

DEFAULT_LIMITS = {
    "max_actions_per_turn": 3,
    "max_at_per_msg": 3,
    "max_images_per_turn": 2,
    "max_ban_secs": 86400,
    "poke_cooldown_secs": 15,
    "allowed_local_image_dirs": ["workspace"],
}

LIMIT_SPECS = [
    {
        "key": "max_actions_per_turn",
        "label": "单轮最大 QQ 动作数",
        "type": "int",
        "min": 1,
        "max": 10,
        "unit": "次",
        "desc": "机器人单次回合中最多可执行的 QQ 动作（撤回/戳一戳/发图/贴表情/群管等）总次数。",
    },
    {
        "key": "max_at_per_msg",
        "label": "单条消息最大 @ 人数",
        "type": "int",
        "min": 1,
        "max": 10,
        "unit": "人",
        "desc": "单条群聊回复中最多允许 @ 多少位成员，超出部分自动转为纯文本防刷屏。",
    },
    {
        "key": "max_images_per_turn",
        "label": "单轮最多发送图片数",
        "type": "int",
        "min": 1,
        "max": 5,
        "unit": "张",
        "desc": "单次回合中机器人最多主动发送的图片/表情包张数。",
    },
    {
        "key": "max_ban_secs",
        "label": "单次禁言时长上限",
        "type": "int",
        "min": 60,
        "max": 2592000,
        "unit": "秒",
        "desc": "开启群禁言权限时，单次允许禁言的最长秒数（默认 86400 秒 = 1 天，最大 30 天）。",
    },
    {
        "key": "poke_cooldown_secs",
        "label": "同会话戳一戳冷却",
        "type": "int",
        "min": 0,
        "max": 600,
        "unit": "秒",
        "desc": "同一群聊/私聊中两次戳一戳之间的最小间隔秒数，防止连戳扰民。",
    },
    {
        "key": "allowed_local_image_dirs",
        "label": "本地发图允许目录（项目相对路径）",
        "type": "tags",
        "desc": "仅允许从这些项目子目录发送本地图片（严禁 .. 或绝对路径，默认 workspace）。",
    },
]

_LIMIT_SPEC_BY_KEY = {s["key"]: s for s in LIMIT_SPECS}
GROUP_LIMIT_KEYS = (
    "max_actions_per_turn",
    "max_at_per_msg",
    "max_images_per_turn",
    "max_ban_secs",
    "poke_cooldown_secs",
)

GROUP_LISTENING_SPECS = [
    # --- triggers ---
    {
        "key": "ambient_listen",
        "section": "triggers",
        "label": "主动潜水监听与冒泡",
        "type": "bool",
        "env_key": "GUARD_AMBIENT_LISTEN",
        "default": True,
        "desc": "允许未点名时旁听群聊并择机接梗冒泡；独立开启时即使全局关闭冒泡也会在本群生效，但仍需 config.toml 未开启严格仅 @ 模式。",
    },
    {
        "key": "active_conv_followup",
        "section": "triggers",
        "label": "刚发言后短时续聊",
        "type": "bool",
        "env_key": "",
        "default": True,
        "desc": "机器人刚在本群发言后的活跃窗口内，群友接话可更快连续回应。",
    },
    {
        "key": "soft_call_wakeup",
        "section": "triggers",
        "label": "模糊昵称（猫系词）唤醒",
        "type": "bool",
        "env_key": "",
        "default": True,
        "desc": "提到猫猫/小紫等模糊词时唤醒判断；聊真猫较多的群可单独关闭防误触。",
    },
    {
        "key": "poke_listen",
        "section": "triggers",
        "label": "响应群聊戳一戳",
        "type": "bool",
        "env_key": "GUARD_POKE_LISTEN",
        "default": True,
        "desc": "群友拍一拍机器人时唤醒回应。",
    },
    {
        "key": "join_welcome",
        "section": "triggers",
        "label": "新人进群主动欢迎",
        "type": "bool",
        "env_key": "GUARD_JOIN_LISTEN",
        "default": True,
        "desc": "新成员进群时合批唤醒机器人发言欢迎；关闭后仅静默记入历史。",
    },
    {
        "key": "join_mention",
        "section": "triggers",
        "label": "欢迎新人时允许 @新人",
        "type": "bool",
        "env_key": "",
        "default": True,
        "desc": "欢迎语中允许附带 @新人，仍受本群 @指定群友 权限约束。",
    },
    # --- gateway ---
    {
        "key": "guard_ambient_gap_secs",
        "section": "gateway",
        "label": "网关潜水派发最小间隔",
        "type": "int",
        "min": 0,
        "max": 600,
        "unit": "秒",
        "env_key": "GUARD_AMBIENT_GAP_SECS",
        "default": 20,
        "desc": "ws-guard 向模型派发未点名潜水消息的最小基础间隔秒数。",
    },
    {
        "key": "guard_ambient_trailing",
        "section": "gateway",
        "label": "潜水尾沿补看",
        "type": "bool",
        "env_key": "GUARD_AMBIENT_TRAILING",
        "default": True,
        "desc": "间隔内最后一条消息在间隔放开时自动补派。",
    },
    {
        "key": "guard_ambient_backoff",
        "section": "gateway",
        "label": "连续静默指数退避",
        "type": "bool",
        "env_key": "GUARD_AMBIENT_BACKOFF",
        "default": True,
        "desc": "连续 NO_REPLY 时派发间隔翻倍省流。",
    },
    {
        "key": "guard_ambient_max_per_hour",
        "section": "gateway",
        "label": "每小时潜水唤醒上限",
        "type": "int",
        "min": 0,
        "max": 300,
        "unit": "次",
        "zero_label": "不限",
        "env_key": "GUARD_AMBIENT_MAX_PER_HOUR",
        "default": 20,
        "desc": "每小时最多派发多少次无人点名的潜水唤醒（0 表示不限）。",
    },
    {
        "key": "poke_wakeup_cooldown_secs",
        "section": "gateway",
        "label": "被戳唤醒冷却时间",
        "type": "int",
        "min": 0,
        "max": 600,
        "unit": "秒",
        "zero_label": "无冷却",
        "env_key": "GUARD_POKE_COOLDOWN_SECS",
        "default": 15,
        "desc": "同一群内两次被戳唤醒之间的冷却秒数（0 表示无冷却）。",
    },
    {
        "key": "join_cooldown_secs",
        "section": "gateway",
        "label": "进群欢迎冷却时间",
        "type": "int",
        "min": 0,
        "max": 600,
        "unit": "秒",
        "zero_label": "无冷却",
        "env_key": "GUARD_JOIN_COOLDOWN_SECS",
        "default": 60,
        "desc": "同一群内两次新人进群欢迎之间的冷却秒数（0 表示无冷却）。",
    },
    # --- pacing ---
    {
        "key": "ambient_min_gap_secs",
        "section": "pacing",
        "label": "主动冒泡最小间隔",
        "type": "int",
        "min": 0,
        "max": 3600,
        "unit": "秒",
        "env_key": "AMBIENT_MIN_GAP_SECS",
        "default": 45,
        "desc": "两次主动插话之间的最小秒数。",
    },
    {
        "key": "ambient_window_secs",
        "section": "pacing",
        "label": "主动冒泡统计窗口",
        "type": "int",
        "min": 10,
        "max": 7200,
        "unit": "秒",
        "env_key": "AMBIENT_WINDOW_SECS",
        "default": 600,
        "desc": "统计主动冒泡次数上限的时间窗口长度。",
    },
    {
        "key": "ambient_max_per_window",
        "section": "pacing",
        "label": "窗口内最大冒泡次数",
        "type": "int",
        "min": 0,
        "max": 50,
        "unit": "次",
        "zero_label": "不限",
        "env_key": "AMBIENT_MAX_PER_WINDOW",
        "default": 4,
        "desc": "统计窗口内允许主动冒泡的次数上限（0 表示不限次数）。",
    },
    {
        "key": "active_conv_window_secs",
        "section": "pacing",
        "label": "活跃续聊窗口",
        "type": "int",
        "min": 0,
        "max": 600,
        "unit": "秒",
        "env_key": "ACTIVE_CONV_WINDOW_SECS",
        "default": 60,
        "desc": "刚发言后多少秒内视为热聊。",
    },
    {
        "key": "active_conv_min_gap_secs",
        "section": "pacing",
        "label": "活跃续聊最小间隔",
        "type": "int",
        "min": 0,
        "max": 300,
        "unit": "秒",
        "env_key": "ACTIVE_CONV_MIN_GAP_SECS",
        "default": 10,
        "desc": "热聊窗口内连续接话的最小间隔秒数。",
    },
    {
        "key": "active_conv_max_per_window",
        "section": "pacing",
        "label": "活跃续聊次数上限",
        "type": "int",
        "min": 0,
        "max": 50,
        "unit": "次",
        "zero_label": "不限",
        "env_key": "ACTIVE_CONV_MAX_PER_WINDOW",
        "default": 4,
        "desc": "热聊状态下的主动续聊次数上限（0 表示不限次数）。",
    },
]

GROUP_LISTENING_SPEC_MAP = {s["key"]: s for s in GROUP_LISTENING_SPECS}

GROUP_LISTENING_PRESETS = [
    {
        "id": "inherit_all",
        "name": "继承全局",
        "badge": "默认",
        "desc": "清空本群所有冒泡与监听覆写，完全跟随全局行为配置与插件状态。",
        "listening": {},
    },
    {
        "id": "lively_water",
        "name": "活跃水群",
        "badge": "高频互动",
        "desc": "开启主动冒泡、热聊无限续接、模糊唤醒、戳一戳与迎新，缩短冒泡间隔。",
        "listening": {
            "ambient_listen": True,
            "active_conv_followup": True,
            "soft_call_wakeup": True,
            "poke_listen": True,
            "join_welcome": True,
            "join_mention": True,
            "guard_ambient_gap_secs": 15,
            "guard_ambient_trailing": True,
            "guard_ambient_backoff": True,
            "guard_ambient_max_per_hour": 40,
            "ambient_min_gap_secs": 30,
            "ambient_window_secs": 600,
            "ambient_max_per_window": 6,
            "active_conv_window_secs": 75,
            "active_conv_min_gap_secs": 8,
            "active_conv_max_per_window": 0,
        },
    },
    {
        "id": "balanced_chat",
        "name": "均衡日常",
        "badge": "推荐",
        "desc": "适度主动接梗冒泡与热聊续接，兼顾群聊活跃度与 Token 开销。",
        "listening": {
            "ambient_listen": True,
            "active_conv_followup": True,
            "soft_call_wakeup": True,
            "poke_listen": True,
            "join_welcome": True,
            "guard_ambient_gap_secs": 25,
            "guard_ambient_trailing": True,
            "guard_ambient_backoff": True,
            "guard_ambient_max_per_hour": 20,
            "ambient_min_gap_secs": 60,
            "ambient_window_secs": 600,
            "ambient_max_per_window": 3,
            "active_conv_window_secs": 60,
            "active_conv_min_gap_secs": 12,
            "active_conv_max_per_window": 3,
        },
    },
    {
        "id": "quiet_mention",
        "name": "安静点名（关冒泡）",
        "badge": "防打扰",
        "desc": "关闭无人点名时的被动潜水冒泡与迎新，保留 @/回复/点名、软呼与戳一戳。",
        "listening": {
            "ambient_listen": False,
            "active_conv_followup": False,
            "soft_call_wakeup": True,
            "poke_listen": True,
            "join_welcome": False,
        },
    },
    {
        "id": "strict_at_only",
        "name": "极简省流（仅点名）",
        "badge": "省流",
        "desc": "关闭本群一切被动冒泡、模糊词唤醒、戳一戳唤醒与进群欢迎，仅在明确 @/回复/叫名字时响应。",
        "listening": {
            "ambient_listen": False,
            "active_conv_followup": False,
            "soft_call_wakeup": False,
            "poke_listen": False,
            "join_welcome": False,
        },
    },
]

GROUP_LISTENING_PRESET_MAP = {p["id"]: p for p in GROUP_LISTENING_PRESETS}

PERMISSION_TEMPLATES = [
    {
        "id": "safe_default",
        "name": "保守安全（默认）",
        "badge": "推荐",
        "desc": "开启基础互动（@人、引用、戳一戳、贴表情、撤回自己、复读、合并转发、联网搜索）；关闭全部群管高危操作与 @全体成员。",
        "global": {c["id"]: copy.deepcopy(c["default"]) for c in CAPABILITY_CATALOG},
    },
    {
        "id": "lively_interactive",
        "name": "活跃互动",
        "badge": "互动",
        "desc": "放开更多群友互动：允许普通群友让机器人发网络图、复用表情包、戳一戳、贴表情、引用回复和 @人，仍关闭全部群管高危操作。",
        "global": {
            "recall_self": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "recall_others": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "at_member": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "at_all": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "send_image_url": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "send_image_local": {"enabled": True, "roles": {"admin": True, "member": False, "autonomous": False}},
            "send_sticker_reply": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "send_sticker_library": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "collect_sticker": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "reply_quote": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "poke": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "emoji_react": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "group_ban": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "group_kick": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "group_card": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "group_essence": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "group_join_approve": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "repeat_follow": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "forward_long_msg": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "web_search": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "chat_history_lookup": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "admin_dm_local_tools": {"enabled": True, "roles": {"admin": True, "member": False, "autonomous": False}},
        },
    },
    {
        "id": "group_moderator",
        "name": "管理员群管助手",
        "badge": "群管",
        "desc": "为管理员开放撤回他人消息、禁言、改群名片、设群精华、审批入群申请与 @全体成员（均严格限定仅管理员可触发，绝不对普通群友或自主触发开放）。",
        "global": {
            "recall_self": {"enabled": True, "roles": {"admin": True, "member": False, "autonomous": True}},
            "recall_others": {"enabled": True, "roles": {"admin": True, "member": False, "autonomous": False}},
            "at_member": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "at_all": {"enabled": True, "roles": {"admin": True, "member": False, "autonomous": False}},
            "send_image_url": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": False}},
            "send_image_local": {"enabled": True, "roles": {"admin": True, "member": False, "autonomous": False}},
            "send_sticker_reply": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "send_sticker_library": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "collect_sticker": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "reply_quote": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "poke": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "emoji_react": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "group_ban": {"enabled": True, "roles": {"admin": True, "member": False, "autonomous": False}},
            "group_kick": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "group_card": {"enabled": True, "roles": {"admin": True, "member": False, "autonomous": False}},
            "group_essence": {"enabled": True, "roles": {"admin": True, "member": False, "autonomous": False}},
            "group_join_approve": {"enabled": True, "roles": {"admin": True, "member": False, "autonomous": False}},
            "repeat_follow": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "forward_long_msg": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "web_search": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "chat_history_lookup": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "admin_dm_local_tools": {"enabled": True, "roles": {"admin": True, "member": False, "autonomous": False}},
        },
    },
    {
        "id": "minimal_text",
        "name": "极简纯文字",
        "badge": "极简",
        "desc": "仅保留纯文本聊天、联网搜索、合并转发与管理员私聊工具；关闭所有撤回、@人、发图、戳一戳、贴表情、复读与群管操作。",
        "global": {
            "recall_self": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "recall_others": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "at_member": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "at_all": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "send_image_url": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "send_image_local": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "send_sticker_reply": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "send_sticker_library": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "collect_sticker": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "reply_quote": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "poke": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "emoji_react": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "group_ban": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "group_kick": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "group_card": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "group_essence": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "group_join_approve": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "repeat_follow": {"enabled": False, "roles": {"admin": True, "member": False, "autonomous": False}},
            "forward_long_msg": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "web_search": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "chat_history_lookup": {"enabled": True, "roles": {"admin": True, "member": True, "autonomous": True}},
            "admin_dm_local_tools": {"enabled": True, "roles": {"admin": True, "member": False, "autonomous": False}},
        },
    },
]

_TEMPLATE_BY_ID = {t["id"]: t for t in PERMISSION_TEMPLATES}

_GROUP_ID_RE = re.compile(r"^[0-9]{5,15}$")
_QQ_ID_RE = re.compile(r"^[0-9]{5,15}$")
_SAFE_REL_DIR_RE = re.compile(r"^[A-Za-z0-9_.\-\u4e00-\u9fff/]+$")
_FORBIDDEN_LOCAL_DIRS = {
    "data",
    "napcat",
    "backup",
    ".tools",
    ".git",
    ".venv",
    "webui",
    "installer",
    "plugins",
    "memory_engine",
    "patches",
    "dist",
}

TRIGGER_PLUGIN_BY_LISTENING_KEY = {
    "ambient_listen": "ambient_listen",
    "active_conv_followup": "ambient_listen",
    "soft_call_wakeup": "soft_call_wakeup",
    "poke_listen": "poke_wakeup",
    "join_welcome": "group_join_welcome",
    "join_mention": "group_join_welcome",
}

_cache_lock = threading.Lock()
_cached_policy = None
_cached_mtime = None
_cached_path = None
_cached_from_disk = False
_last_stat_check = -10.0

_live_env_lock = threading.Lock()
_live_env_cache = {}
_live_env_mtime = None
_live_env_path = None
_live_env_last_check = -10.0


def invalidate_cache():
    """Clear cached policy & live-env snapshots (useful in tests and hot-reload)."""
    global _cached_policy, _cached_mtime, _cached_path, _cached_from_disk, _last_stat_check
    global _live_env_cache, _live_env_mtime, _live_env_path, _live_env_last_check
    with _cache_lock:
        _cached_policy = None
        _cached_mtime = None
        _cached_path = None
        _cached_from_disk = False
        _last_stat_check = -10.0
    with _live_env_lock:
        _live_env_cache = {}
        _live_env_mtime = None
        _live_env_path = None
        _live_env_last_check = -10.0


def _now_iso():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


_to_bool = bot_env.coerce_bool


def is_safe_local_dir(raw_dir, project_dir=None):
    """Return True iff `raw_dir` is a clean relative subdirectory confined within `project_dir`."""
    s = str(raw_dir or "").strip()
    if not s or "\x00" in s or ":" in s:
        return False
    raw_posix = s.replace("\\", "/")
    if raw_posix.startswith("/") or raw_posix.startswith("."):
        return False
    raw_parts = [p for p in raw_posix.split("/") if p != ""]
    if not raw_parts or any(p in (".", "..") for p in raw_parts):
        return False
    norm = posixpath.normpath(raw_posix).strip("/")
    if not norm or norm in (".", "..") or norm.startswith("/") or norm.startswith("."):
        return False
    parts = norm.split("/")
    if any(not p or p in (".", "..") for p in parts):
        return False
    if not _SAFE_REL_DIR_RE.match(norm):
        return False
    top = parts[0].lower()
    if top in _FORBIDDEN_LOCAL_DIRS:
        return False
    proj_real = os.path.realpath(project_dir or _SCRIPT_DIR)
    proj_real_nc = os.path.normcase(proj_real)
    cand_real = os.path.realpath(os.path.join(proj_real, *parts))
    cand_real_nc = os.path.normcase(cand_real)
    try:
        if os.path.commonpath([proj_real_nc, cand_real_nc]) != proj_real_nc:
            return False
    except ValueError:
        return False
    if cand_real_nc == proj_real_nc:
        return False
    rel_after_real = os.path.relpath(cand_real, proj_real).replace("\\", "/")
    top_real = rel_after_real.split("/", 1)[0].lower()
    if not top_real or top_real in (".", "..") or top_real in _FORBIDDEN_LOCAL_DIRS:
        return False
    return True


def _sanitize_local_dirs(raw):
    if isinstance(raw, str):
        items = [x.strip() for x in raw.split(",") if x.strip()]
    elif isinstance(raw, list):
        items = [str(x).strip() for x in raw if str(x).strip()]
    else:
        return list(DEFAULT_LIMITS["allowed_local_image_dirs"])

    cleaned = []
    seen = set()
    for item in items:
        s = str(item or "").strip()
        if not is_safe_local_dir(s):
            continue
        norm = posixpath.normpath(s.replace("\\", "/")).strip("/")
        if norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    return cleaned or list(DEFAULT_LIMITS["allowed_local_image_dirs"])


_is_safe_local_dir = is_safe_local_dir


def _safe_int_coercion(raw_val):
    if isinstance(raw_val, bool):
        return None
    try:
        fv = float(raw_val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(fv):
        return None
    return int(fv)


def _sanitize_limits(raw_limits):
    src = raw_limits if isinstance(raw_limits, dict) else {}
    out = copy.deepcopy(DEFAULT_LIMITS)
    for spec in LIMIT_SPECS:
        k = spec["key"]
        if k not in src:
            continue
        if spec["type"] == "int":
            v = _safe_int_coercion(src[k])
            if v is None:
                continue
            v = max(spec["min"], min(spec["max"], v))
            out[k] = v
        elif spec["type"] == "tags":
            out[k] = _sanitize_local_dirs(src[k])
    return out


def _sanitize_group_limits(raw_limits):
    """Sanitize sparse per-group numeric safety limits; excludes allowed_local_image_dirs."""
    if not isinstance(raw_limits, dict):
        return {}
    out = {}
    for k in GROUP_LIMIT_KEYS:
        if k not in raw_limits or raw_limits[k] is None or raw_limits[k] == "":
            continue
        spec = _LIMIT_SPEC_BY_KEY.get(k)
        if not spec or spec.get("type") != "int":
            continue
        v = _safe_int_coercion(raw_limits[k])
        if v is None:
            continue
        out[k] = max(spec["min"], min(spec["max"], v))
    return out


def _sanitize_group_admins(raw_admins):
    """Sanitize per-group admin QQ list (5~15 digits, deduplicated, max 50)."""
    if isinstance(raw_admins, str):
        items = [x.strip() for x in re.split(r"[\s,;]+", raw_admins) if x.strip()]
    elif isinstance(raw_admins, (list, tuple, set)):
        items = [str(x or "").strip() for x in raw_admins]
    else:
        return []
    out = []
    seen = set()
    for item in items:
        if not _QQ_ID_RE.match(item) or item in seen:
            continue
        seen.add(item)
        out.append(item)
        if len(out) >= 50:
            break
    return out


def _sanitize_group_listening(raw_listening):
    """Sanitize sparse per-group bubble/listening overrides against GROUP_LISTENING_SPECS."""
    if not isinstance(raw_listening, dict):
        return {}
    out = {}
    for spec in GROUP_LISTENING_SPECS:
        k = spec["key"]
        if k not in raw_listening or raw_listening[k] is None:
            continue
        val = raw_listening[k]
        if spec["type"] == "bool":
            out[k] = _to_bool(val, bool(spec["default"]))
        elif spec["type"] == "int":
            if val == "":
                continue
            iv = _safe_int_coercion(val)
            if iv is None:
                continue
            out[k] = max(int(spec["min"]), min(int(spec["max"]), iv))
    return out


def _apply_role_locks(cap_id, roles_dict):
    spec = CAPABILITY_MAP.get(cap_id)
    if not spec:
        return roles_dict
    locks = spec.get("role_locks") or {}
    for role, forced in locks.items():
        if role in VALID_ROLES:
            roles_dict[role] = bool(forced)
    return roles_dict


def _sanitize_cap_entry(cap_id, raw_entry, fallback):
    res = {
        "enabled": bool(fallback["enabled"]),
        "roles": {r: bool(fallback["roles"].get(r, False)) for r in VALID_ROLES},
    }
    if isinstance(raw_entry, dict):
        if "enabled" in raw_entry and raw_entry["enabled"] is not None:
            res["enabled"] = _to_bool(raw_entry["enabled"], res["enabled"])
        raw_roles = raw_entry.get("roles")
        if isinstance(raw_roles, dict):
            for r in VALID_ROLES:
                if r in raw_roles and raw_roles[r] is not None:
                    res["roles"][r] = _to_bool(raw_roles[r], res["roles"][r])
    _apply_role_locks(cap_id, res["roles"])
    return res


def _sanitize_group_override(cap_id, raw_override):
    """Sanitize a partial per-group override; returns {} if empty."""
    if not isinstance(raw_override, dict):
        return {}
    spec = CAPABILITY_MAP.get(cap_id)
    if not spec:
        return {}
    locks = spec.get("role_locks") or {}
    out = {}
    if "enabled" in raw_override and raw_override["enabled"] is not None:
        out["enabled"] = _to_bool(raw_override["enabled"], False)
    raw_roles = raw_override.get("roles")
    if isinstance(raw_roles, dict):
        roles_out = {}
        for r in VALID_ROLES:
            if r in raw_roles and raw_roles[r] is not None:
                val = _to_bool(raw_roles[r], False)
                if r in locks:
                    val = bool(locks[r])
                roles_out[r] = val
        if roles_out:
            out["roles"] = roles_out
    return out


def default_policy():
    return {
        "version": 1,
        "updated_at": "",
        "limits": copy.deepcopy(DEFAULT_LIMITS),
        "global": {
            c["id"]: copy.deepcopy(c["default"])
            for c in CAPABILITY_CATALOG
        },
        "groups": {},
    }


def normalize_policy(raw):
    """Normalize arbitrary JSON dict into a clean, schema-valid policy dict."""
    base = default_policy()
    if not isinstance(raw, dict):
        return base

    base["version"] = 1
    if isinstance(raw.get("updated_at"), str):
        base["updated_at"] = raw["updated_at"].strip()
    base["limits"] = _sanitize_limits(raw.get("limits"))

    raw_global = raw.get("global") if isinstance(raw.get("global"), dict) else {}
    for c in CAPABILITY_CATALOG:
        cid = c["id"]
        base["global"][cid] = _sanitize_cap_entry(cid, raw_global.get(cid), c["default"])

    raw_groups = raw.get("groups") if isinstance(raw.get("groups"), dict) else {}
    clean_groups = {}
    for raw_gid, gdata in raw_groups.items():
        gid = str(raw_gid or "").strip()
        if not _GROUP_ID_RE.match(gid) or not isinstance(gdata, dict):
            continue
        label = str(gdata.get("label") or "").strip()[:80]
        enabled = (
            _to_bool(gdata.get("enabled"), True)
            if "enabled" in gdata and gdata.get("enabled") is not None
            else True
        )
        clean_admins = _sanitize_group_admins(gdata.get("admins"))
        raw_ov = gdata.get("overrides") if isinstance(gdata.get("overrides"), dict) else {}
        clean_ov = {}
        for cid, ov_val in raw_ov.items():
            if cid not in CAPABILITY_MAP:
                continue
            if CAPABILITY_MAP[cid].get("dm_admin_only"):
                continue
            sanitized = _sanitize_group_override(cid, ov_val)
            if sanitized:
                clean_ov[cid] = sanitized
        clean_limits = _sanitize_group_limits(gdata.get("limits"))
        clean_listening = _sanitize_group_listening(gdata.get("listening"))
        # Keep group entry if any field differs from pure default
        if (not enabled) or label or clean_admins or clean_ov or clean_limits or clean_listening:
            entry = {
                "label": label,
                "overrides": clean_ov,
            }
            if not enabled:
                entry["enabled"] = False
            if clean_admins:
                entry["admins"] = clean_admins
            if clean_limits:
                entry["limits"] = clean_limits
            if clean_listening:
                entry["listening"] = clean_listening
            clean_groups[gid] = entry
    base["groups"] = clean_groups
    return base


def _fail_closed_policy():
    """Minimal fail-closed policy returned when an existing policy file cannot be read."""
    return {
        "version": 1,
        "updated_at": "",
        "limits": copy.deepcopy(DEFAULT_LIMITS),
        "global": {
            c["id"]: {
                "enabled": False,
                "roles": {r: False for r in VALID_ROLES},
            }
            for c in CAPABILITY_CATALOG
        },
        "groups": {},
        "_fail_closed": True,
    }


def _lock_path_for(path):
    return path + ".lock"


def _write_policy_locked(clean, target_norm):
    parent = os.path.dirname(target_norm)
    os.makedirs(parent, exist_ok=True)
    text = json.dumps(clean, ensure_ascii=False, indent=2) + "\n"
    fd, tmp = tempfile.mkstemp(prefix=".bot_perm_", suffix=".tmp", dir=parent)
    fd_owned = True
    try:
        f = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
        fd_owned = False
        with f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        atomic_replace(tmp, target_norm)
    except Exception:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        st = os.stat(target_norm)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def load_policy(path=None, force=False):
    """Load policy from disk with fail-closed mtime hot-reload caching.

    - Acquires shared ``file_lock`` BEFORE ``fstat`` and reading.
    - On lock timeout, I/O error, or corrupt JSON: preserves the last valid cached
      policy (never binding ``default_policy()`` to the unreadable file's mtime!),
      or returns a fail-closed minimal policy without caching mtime when no prior
      valid cache exists.
    - Always returns a ``copy.deepcopy`` so callers cannot mutate shared cache.
    """
    global _cached_policy, _cached_mtime, _cached_path, _cached_from_disk, _last_stat_check
    target = os.path.abspath(get_permissions_file(path))
    now = time.monotonic()

    with _cache_lock:
        if (
            not force
            and _cached_policy is not None
            and _cached_path == target
            and (now - _last_stat_check) < 0.8
        ):
            return copy.deepcopy(_cached_policy)

    # Quick stat check outside file_lock to avoid lock overhead when unchanged
    if not force:
        try:
            st_quick = os.stat(target)
            quick_mtime = (st_quick.st_mtime_ns, st_quick.st_size)
        except FileNotFoundError:
            quick_mtime = None
        except OSError:
            quick_mtime = "ERR"

        if quick_mtime != "ERR":
            with _cache_lock:
                if (
                    _cached_policy is not None
                    and _cached_path == target
                    and _cached_mtime == quick_mtime
                ):
                    _last_stat_check = now
                    return copy.deepcopy(_cached_policy)

    # Acquire file_lock BEFORE fstat & reading from disk
    pol = None
    file_sig = None
    missing_file = False
    read_failed = False
    try:
        with file_lock(_lock_path_for(target), exclusive=False):
            try:
                with open(target, "r", encoding="utf-8-sig") as f:
                    st = os.fstat(f.fileno())
                    file_sig = (st.st_mtime_ns, st.st_size)
                    raw = json.load(f)
            except FileNotFoundError:
                missing_file = True
                raw = None
            if not missing_file:
                if isinstance(raw, dict):
                    pol = normalize_policy(raw)
                else:
                    read_failed = True
    except Exception:
        read_failed = True

    if missing_file:
        pol = default_policy()
        with _cache_lock:
            _cached_policy = pol
            _cached_mtime = None
            _cached_path = target
            _cached_from_disk = False
            _last_stat_check = now
        return copy.deepcopy(pol)

    if read_failed or pol is None:
        with _cache_lock:
            if _cached_policy is not None and _cached_path == target and _cached_from_disk:
                return copy.deepcopy(_cached_policy)
        return copy.deepcopy(_fail_closed_policy())

    with _cache_lock:
        _cached_policy = pol
        _cached_mtime = file_sig
        _cached_path = target
        _cached_from_disk = True
        _last_stat_check = now
    return copy.deepcopy(pol)


def save_policy(policy, path=None):
    """Validate, lock, and atomically write policy to disk."""
    global _cached_policy, _cached_mtime, _cached_path, _cached_from_disk, _last_stat_check
    target = os.path.abspath(get_permissions_file(path))
    clean = normalize_policy(policy)
    clean["updated_at"] = _now_iso()

    with file_lock(_lock_path_for(target), exclusive=True):
        mtime = _write_policy_locked(clean, target)
        with _cache_lock:
            _cached_policy = copy.deepcopy(clean)
            _cached_mtime = mtime
            _cached_path = target
            _cached_from_disk = True
            _last_stat_check = time.monotonic()
    return copy.deepcopy(clean)


def mutate_policy(mutator_fn, path=None):
    """Atomically read-modify-write policy JSON under an exclusive cross-process file_lock.

    ``mutator_fn(policy_dict)`` may either mutate ``policy_dict`` in place and return
    ``None``, or return a new policy dict. Raises ``ValueError`` if an existing disk
    file is corrupt rather than silently overwriting it with defaults.
    """
    global _cached_policy, _cached_mtime, _cached_path, _cached_from_disk, _last_stat_check
    target = os.path.abspath(get_permissions_file(path))
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)

    with file_lock(_lock_path_for(target), exclusive=True):
        try:
            with open(target, "r", encoding="utf-8-sig") as f:
                raw = json.load(f)
            if not isinstance(raw, dict):
                raise ValueError("权限策略文件格式无效，拒绝覆盖")
            cur = normalize_policy(raw)
        except FileNotFoundError:
            cur = default_policy()
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"读取权限策略文件失败，拒绝覆盖: {exc}") from exc

        draft = copy.deepcopy(cur)
        res = mutator_fn(draft)
        nxt = draft if res is None else res
        clean = normalize_policy(nxt)
        clean["updated_at"] = _now_iso()
        mtime = _write_policy_locked(clean, target)
        with _cache_lock:
            _cached_policy = copy.deepcopy(clean)
            _cached_mtime = mtime
            _cached_path = target
            _cached_from_disk = True
            _last_stat_check = time.monotonic()
    return copy.deepcopy(clean)


def apply_template(template_id, keep_groups=True, keep_limits=True, path=None):
    """Apply a built-in permission template to global rules and persist atomically."""
    tpl = _TEMPLATE_BY_ID.get(str(template_id or "").strip())
    if not tpl:
        raise ValueError(f"未知的权限模板: {template_id}")

    def _mutate(cur):
        nxt = default_policy()
        nxt["global"] = copy.deepcopy(tpl["global"])
        if keep_groups:
            nxt["groups"] = cur.get("groups") or {}
        if keep_limits:
            nxt["limits"] = cur.get("limits") or copy.deepcopy(DEFAULT_LIMITS)
        return nxt

    return mutate_policy(_mutate, path=path)


def resolve_capability(capability_id, group_id=None, policy=None):
    """Return effective rule for ``capability_id`` in ``group_id`` (or global/DM)."""
    spec = CAPABILITY_MAP.get(capability_id)
    if not spec:
        return {
            "capability": capability_id,
            "known": False,
            "enabled": False,
            "roles": {r: False for r in VALID_ROLES},
            "source": "unknown",
            "overridden": False,
        }

    pol = policy if isinstance(policy, Mapping) else load_policy()
    glob = (pol.get("global") or {}).get(capability_id) or spec["default"]
    eff_enabled = bool(glob.get("enabled", False))
    eff_roles = {
        r: bool((glob.get("roles") or {}).get(r, False))
        for r in VALID_ROLES
    }
    source = "global"
    overridden = False

    gid = str(group_id or "").strip()
    if gid and not spec.get("dm_admin_only"):
        g_entry = (pol.get("groups") or {}).get(gid)
        if isinstance(g_entry, Mapping):
            ov = (g_entry.get("overrides") or {}).get(capability_id)
            if isinstance(ov, Mapping) and ov:
                overridden = True
                source = f"group:{gid}"
                if "enabled" in ov and ov["enabled"] is not None:
                    eff_enabled = bool(ov["enabled"])
                if isinstance(ov.get("roles"), Mapping):
                    for r in VALID_ROLES:
                        if r in ov["roles"] and ov["roles"][r] is not None:
                            eff_roles[r] = bool(ov["roles"][r])

    _apply_role_locks(capability_id, eff_roles)
    return {
        "capability": capability_id,
        "known": True,
        "enabled": eff_enabled,
        "roles": eff_roles,
        "source": source,
        "overridden": overridden,
    }


def check_permission(
    capability_id,
    actor_role="member",
    group_id=None,
    is_dm=False,
    policy=None,
    is_global_admin=None,
):
    """Evaluate whether ``actor_role`` may invoke ``capability_id`` in this chat.

    Returns dict:
        {
          "allowed": bool,
          "capability": str,
          "label": str,
          "actor_role": str,
          "group_id": str,
          "source": str,        # "global" | "group:<gid>" | "plugin_disabled" | "plugin_error" | "hard_rule" | "unknown"
          "overridden": bool,
          "reason": str,        # Human-readable Chinese reason
        }
    """
    role = str(actor_role or "member").strip().lower()
    if role not in VALID_ROLES:
        role = "member"
    gid = "" if is_dm else str(group_id or "").strip()
    spec = CAPABILITY_MAP.get(capability_id)
    if not spec:
        return {
            "allowed": False,
            "capability": str(capability_id),
            "label": str(capability_id),
            "actor_role": role,
            "group_id": gid,
            "source": "unknown",
            "overridden": False,
            "reason": f"未知能力「{capability_id}」，按默认拒绝拦截",
        }

    label = spec["label"]
    role_label = {"admin": "管理员", "member": "普通群友", "autonomous": "机器人自主"}.get(role, role)

    # Scope safety checks (Fail-Closed)
    if spec.get("group_only") and (is_dm or not gid):
        return {
            "allowed": False,
            "capability": capability_id,
            "label": label,
            "actor_role": role,
            "group_id": gid,
            "source": "hard_rule",
            "overridden": False,
            "reason": f"「{label}」仅支持在指定 QQ 群聊中使用",
        }
    if spec.get("dm_admin_only") and (not is_dm or role != "admin" or is_global_admin is not True):
        return {
            "allowed": False,
            "capability": capability_id,
            "label": label,
            "actor_role": role,
            "group_id": gid,
            "source": "hard_rule",
            "overridden": False,
            "reason": f"「{label}」永久锁定仅限全局管理员私聊使用",
        }
    if spec.get("global_admin_only"):
        if role != "admin" or is_global_admin is not True:
            return {
                "allowed": False,
                "capability": capability_id,
                "label": label,
                "actor_role": role,
                "group_id": gid,
                "source": "hard_rule",
                "overridden": False,
                "reason": f"「{label}」仅限全局管理员使用，分群管理员与普通成员不可访问宿主机本地文件",
            }

    pol = policy if isinstance(policy, Mapping) else load_policy()
    if not is_dm and gid and not is_group_enabled(gid, policy=pol):
        return {
            "allowed": False,
            "capability": capability_id,
            "label": label,
            "actor_role": role,
            "group_id": gid,
            "source": f"group:{gid}",
            "overridden": True,
            "reason": f"群 {gid} 已关闭本群响应总开关",
        }

    # Master plugin switch check (static AST + JSON only — NEVER executes third-party plugins in host!)
    try:
        from hakimi.infra import plugins as _hplugins
        plug_res = _hplugins.check_capability_plugin(capability_id)
    except Exception as exc:
        return {
            "allowed": False,
            "capability": capability_id,
            "label": label,
            "actor_role": role,
            "group_id": gid,
            "source": "plugin_error",
            "overridden": False,
            "reason": f"插件状态校验异常，按默认拒绝拦截「{label}」: {exc}",
        }
    if not isinstance(plug_res, dict) or not plug_res.get("allowed", False):
        plug_dict = plug_res if isinstance(plug_res, dict) else {}
        return {
            "allowed": False,
            "capability": capability_id,
            "label": label,
            "actor_role": role,
            "group_id": gid,
            "source": "plugin_disabled",
            "overridden": False,
            "reason": plug_dict.get("reason") or f"所属插件已关闭，无法使用「{label}」",
            "plugin_id": plug_dict.get("plugin_id", ""),
            "plugin_name": plug_dict.get("plugin_name", ""),
        }

    eff = resolve_capability(capability_id, group_id=gid or None, policy=pol)
    scope_desc = f"群 {gid} 独立覆写" if eff["overridden"] else "全局策略"

    if not eff["enabled"]:
        return {
            "allowed": False,
            "capability": capability_id,
            "label": label,
            "actor_role": role,
            "group_id": gid,
            "source": eff["source"],
            "overridden": eff["overridden"],
            "reason": f"{scope_desc}已关闭「{label}」总开关",
        }

    if not eff["roles"].get(role, False):
        return {
            "allowed": False,
            "capability": capability_id,
            "label": label,
            "actor_role": role,
            "group_id": gid,
            "source": eff["source"],
            "overridden": eff["overridden"],
            "reason": f"{scope_desc}未向「{role_label}」开放「{label}」权限",
        }

    return {
        "allowed": True,
        "capability": capability_id,
        "label": label,
        "actor_role": role,
        "group_id": gid,
        "source": eff["source"],
        "overridden": eff["overridden"],
        "reason": f"已按{scope_desc}向「{role_label}」放行「{label}」",
    }


def is_allowed(
    capability_id,
    actor_role="member",
    group_id=None,
    is_dm=False,
    policy=None,
    is_global_admin=None,
):
    return bool(
        check_permission(
            capability_id,
            actor_role=actor_role,
            group_id=group_id,
            is_dm=is_dm,
            policy=policy,
            is_global_admin=is_global_admin,
        )["allowed"]
    )


def get_limits(policy=None, group_id=None):
    pol = policy if isinstance(policy, Mapping) else load_policy()
    raw_lim = pol.get("limits")
    if isinstance(raw_lim, Mapping):
        base = {
            k: (list(v) if isinstance(v, (list, tuple)) else copy.deepcopy(v))
            for k, v in raw_lim.items()
        }
    else:
        base = copy.deepcopy(DEFAULT_LIMITS)
    gid = str(group_id or "").strip()
    if gid:
        g_entry = (pol.get("groups") or {}).get(gid)
        if isinstance(g_entry, Mapping):
            g_limits = g_entry.get("limits")
            if isinstance(g_limits, Mapping):
                for k in GROUP_LIMIT_KEYS:
                    if k in g_limits and g_limits[k] is not None:
                        base[k] = g_limits[k]
    return base


def _load_live_env_map():
    """Load bot.env key-value map with fast 0.8s mtime-based caching."""
    global _live_env_cache, _live_env_mtime, _live_env_path, _live_env_last_check
    env_path = getattr(bot_env, "ENV_FILE", "") or ""
    if not env_path:
        return {}
    now = time.monotonic()
    with _live_env_lock:
        if (
            _live_env_path == env_path
            and (now - _live_env_last_check) < 0.8
        ):
            return dict(_live_env_cache)
        _live_env_last_check = now
        try:
            st = os.stat(env_path)
            mtime = (st.st_mtime_ns, st.st_size)
        except OSError:
            mtime = None
        if _live_env_path == env_path and _live_env_mtime == mtime:
            return dict(_live_env_cache)

    parsed = {}
    read_ok = True
    if mtime is not None:
        try:
            with open(env_path, "r", encoding="utf-8-sig") as f:
                for line in f:
                    item = bot_env._parse_line(line)
                    if item:
                        parsed[item[0]] = item[1]
        except OSError:
            read_ok = False

    if not read_ok:
        with _live_env_lock:
            if _live_env_path == env_path:
                return dict(_live_env_cache)
        return {}

    with _live_env_lock:
        _live_env_cache = parsed
        _live_env_mtime = mtime
        _live_env_path = env_path
    return dict(parsed)


def is_group_enabled(group_id, policy=None):
    """Return True unless the group explicitly sets enabled=False."""
    gid = str(group_id or "").strip()
    if not gid:
        return True
    pol = policy if isinstance(policy, Mapping) else load_policy()
    if pol.get("_fail_closed"):
        return False
    g_entry = (pol.get("groups") or {}).get(gid)
    if isinstance(g_entry, Mapping) and g_entry.get("enabled") is False:
        return False
    return True


def get_group_admins(group_id, policy=None):
    """Return list of per-group admin QQ strings for ``group_id``."""
    gid = str(group_id or "").strip()
    if not gid:
        return []
    pol = policy if isinstance(policy, Mapping) else load_policy()
    g_entry = (pol.get("groups") or {}).get(gid)
    if not isinstance(g_entry, Mapping):
        return []
    admins = g_entry.get("admins")
    return list(admins) if isinstance(admins, (list, tuple)) else []


def is_group_admin_user(user_id, group_id=None, global_admins=None, policy=None):
    """True if ``user_id`` is a global admin or a per-group admin for ``group_id``."""
    uid = str(user_id or "").strip()
    if not uid:
        return False
    if global_admins:
        gset = {str(x).strip() for x in global_admins if str(x).strip()}
        if uid in gset:
            return True
    gid = str(group_id or "").strip()
    if gid:
        return uid in get_group_admins(gid, policy=policy)
    return False


def get_group_listening_overrides(group_id, policy=None):
    """Return sparse copy of per-group listening overrides for ``group_id``."""
    gid = str(group_id or "").strip()
    if not gid or not _GROUP_ID_RE.match(gid):
        return {}
    pol = policy if isinstance(policy, Mapping) else load_policy()
    g_entry = (pol.get("groups") or {}).get(gid)
    if not isinstance(g_entry, Mapping):
        return {}
    lst = g_entry.get("listening")
    return dict(lst) if isinstance(lst, Mapping) else {}


def resolve_group_listening(
    group_id=None,
    policy=None,
    env_overrides=None,
    plugin_cfg=None,
    enforce_plugin_master=False,
):
    """Resolve effective group listening & bubbling parameters with global baseline + overrides."""
    pol = policy if isinstance(policy, Mapping) else load_policy()
    live_env = env_overrides if isinstance(env_overrides, Mapping) else _load_live_env_map()

    def _raw_env(key):
        if key in live_env:
            return live_env.get(key)
        return os.environ.get(key)

    def env_bool(key, default=True):
        raw = _raw_env(key)
        if raw is None or (isinstance(raw, str) and not raw.strip()):
            return bool(default)
        return _to_bool(raw, bool(default))

    def env_int(spec):
        key = spec.get("env_key") or ""
        raw = _raw_env(key) if key else None
        if raw is None or (isinstance(raw, str) and not raw.strip()):
            val = int(spec["default"])
        else:
            parsed_iv = _safe_int_coercion(str(raw).strip())
            val = int(spec["default"]) if parsed_iv is None else parsed_iv
        return max(int(spec["min"]), min(int(spec["max"]), val))

    try:
        from hakimi.infra import plugins as _hplugins
    except Exception:
        _hplugins = None

    def plug_on(pid, default=False):
        if _hplugins is None:
            return bool(default)
        try:
            if isinstance(plugin_cfg, dict):
                return bool(_hplugins.is_enabled(pid, config=plugin_cfg))
            return bool(_hplugins.is_enabled(pid))
        except Exception:
            # Fail-Closed on plugin lookup exception
            return False

    def plug_setting(pid, key, default=True):
        if _hplugins is None:
            return default
        try:
            if isinstance(plugin_cfg, dict):
                return _hplugins.get_setting(pid, key, default, config=plugin_cfg)
            return _hplugins.get_setting(pid, key, default)
        except Exception:
            return False if isinstance(default, bool) else default

    plugin_master = {
        k: bool(plug_on(pid))
        for k, pid in TRIGGER_PLUGIN_BY_LISTENING_KEY.items()
    }

    global_values = {
        "ambient_listen": bool(env_bool("GUARD_AMBIENT_LISTEN", True) and plugin_master["ambient_listen"]),
        "active_conv_followup": bool(
            plugin_master["active_conv_followup"]
            and plug_setting("ambient_listen", "active_conv_followup", True)
        ),
        "soft_call_wakeup": bool(plugin_master["soft_call_wakeup"]),
        "poke_listen": bool(
            env_bool("GUARD_POKE_LISTEN", True)
            and plugin_master["poke_listen"]
            and bool(plug_setting("poke_wakeup", "allow_group", True))
        ),
        "join_welcome": bool(
            env_bool("GUARD_JOIN_LISTEN", True)
            and plugin_master["join_welcome"]
            and bool(plug_setting("group_join_welcome", "greet", True))
        ),
        "join_mention": bool(
            plugin_master["join_mention"]
            and plug_setting("group_join_welcome", "mention_newcomer", True)
        ),
    }
    for spec in GROUP_LISTENING_SPECS:
        k = spec["key"]
        if k in global_values:
            continue
        if spec["type"] == "bool":
            ek = spec.get("env_key") or ""
            global_values[k] = env_bool(ek, spec["default"]) if ek else bool(spec["default"])
        elif spec["type"] == "int":
            global_values[k] = env_int(spec)

    gid = str(group_id or "").strip()
    overrides = get_group_listening_overrides(gid, policy=pol) if gid else {}
    values = dict(global_values)
    sources = {spec["key"]: "global" for spec in GROUP_LISTENING_SPECS}
    for k, v in overrides.items():
        if k in values:
            values[k] = v
            sources[k] = f"group:{gid}"

    effective_values = dict(values)
    for k, master_on in plugin_master.items():
        if not master_on and k in effective_values:
            effective_values[k] = False
            if enforce_plugin_master:
                values[k] = False
                sources[k] = "plugin_disabled"

    return {
        "enabled": is_group_enabled(gid, policy=pol) if gid else True,
        "values": values,
        "effective_values": effective_values,
        "global_values": global_values,
        "plugin_master": plugin_master,
        "overrides": overrides,
        "sources": sources,
    }


def get_effective_matrix(group_id=None, policy=None):
    """Return full capability resolution map for UI display."""
    pol = policy if isinstance(policy, Mapping) else load_policy()
    out = {}
    for c in CAPABILITY_CATALOG:
        cid = c["id"]
        out[cid] = resolve_capability(cid, group_id=group_id, policy=pol)
    return out


def infer_actor_role(is_admin, is_group, directly_addressed=True, soft_calling=False):
    """Canonical mapping from turn metadata to permission role.

    Ambiguous soft-call wakeups (``soft_calling=True`` without direct addressing)
    NEVER grant ``"admin"`` and are capped at ``"autonomous"``.
    """
    if not is_group:
        return "admin" if is_admin else "member"
    if directly_addressed:
        return "admin" if is_admin else "member"
    if soft_calling:
        return "autonomous"
    return "autonomous"


def is_valid_group_id(group_id):
    return bool(_GROUP_ID_RE.match(str(group_id or "").strip()))
