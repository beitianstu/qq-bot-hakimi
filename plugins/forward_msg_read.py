"""Built-in plugin: Inbound QQ merged-forward chat record reader."""

from typing import Any, Dict

from bot_plugins import BotPlugin


class ForwardMsgReadPlugin(BotPlugin):
    id = "forward_msg_read"
    name = "转发聊天记录解析"
    version = "1.0.0"
    category = "capabilities"
    order = 15
    description = (
        "群聊或私聊收到 QQ 合并转发聊天记录卡片，或回复引用某条合并转发卡片时，"
        "自动调用 NapCat 拉取并展开其中的发言人、时间、文本、嵌套记录与可选图片，供模型准确阅读与总结。"
        "关闭后不再拉取转发内容，仅显示 [合并转发]。"
    )
    author = "内置"
    builtin = True
    default_enabled = True
    hot_reload = True
    affects_sandbox_prompt = False
    env_flags = ("FORWARD_MSG_READ_ENABLED",)
    related_views = ("config", "workbench")

    token_impact = {
        "level": "medium",
        "per_turn_tokens": 180,
        "per_session_tokens": 0,
        "background_llm": False,
        "extra_turns": False,
        "summary": "仅在收到或引用合并转发聊天记录时按上限展开文本与图片，普通聊天零额外 Token 开销",
    }

    settings_schema = (
        {
            "key": "read_images",
            "label": "解析转发聊天记录里的图片",
            "type": "bool",
            "default": True,
            "description": "开启后，转发聊天记录里附带的图片与表情包也会一并拉取给模型识图（需开启视觉理解插件）",
        },
        {
            "key": "allow_group",
            "label": "群聊解析转发的聊天记录",
            "type": "bool",
            "default": True,
            "description": "群聊中直接转发或引用合并转发聊天记录时自动展开阅读",
        },
        {
            "key": "allow_dm",
            "label": "私聊解析转发的聊天记录",
            "type": "bool",
            "default": True,
            "description": "私聊中直接转发或引用合并转发聊天记录时自动展开阅读",
        },
        {
            "key": "max_nodes",
            "label": "单条转发最多展开消息条数",
            "type": "int",
            "default": 20,
            "min": 3,
            "max": 50,
            "description": "限制单次展开的聊天记录条数，避免超长合集占用过多上下文",
        },
        {
            "key": "max_chars",
            "label": "单条转发最大展开字数",
            "type": "int",
            "default": 2500,
            "min": 400,
            "max": 6000,
            "description": "超出字数上限时自动截断尾部并提示省略",
        },
        {
            "key": "max_depth",
            "label": "嵌套转发最大展开层数",
            "type": "int",
            "default": 2,
            "min": 1,
            "max": 3,
            "description": "转发卡片内再嵌套转发卡片时的最大递归解析层数",
        },
    )

    def estimate_token_usage(
        self, enabled: bool, settings: Dict[str, Any]
    ) -> Dict[str, Any]:
        base = super().estimate_token_usage(enabled, settings)
        if not enabled:
            return base
        allow_group = bool(settings.get("allow_group", True))
        allow_dm = bool(settings.get("allow_dm", True))
        if not allow_group and not allow_dm:
            base["per_turn_active"] = 0
            return base
        read_imgs = bool(settings.get("read_images", True))
        max_chars = max(400, min(6000, int(settings.get("max_chars") or 2500)))
        scope_factor = 1.0 if (allow_group and allow_dm) else 0.6
        char_factor = 0.55 + 0.45 * min(1.0, float(max_chars) / 2500.0)
        img_factor = 1.0 if read_imgs else 0.65
        base["per_turn_active"] = int(
            round(base["per_turn_max"] * min(1.0, scope_factor * char_factor * img_factor))
        )
        return base
