"""Built-in plugin: Emotion engine (MaiBot-style mood state, empathy, bubble split, image & correction loops)."""

from typing import Any, Dict

from bot_plugins import BotPlugin


class EmotionEnginePlugin(BotPlugin):
    id = "emotion_engine"
    name = "情感心流与共情表达"
    version = "1.2.0"
    category = "enhancement"
    order = 15
    description = (
        "借鉴 MaiBot、A_Memorix、定与回响：支持入站情绪直觉触发（连戳/夸奖/难过/顺毛）、慢速情绪底色与分情绪半衰期、"
        "真/假生气与情绪相克、可调情感表现力档位、按心情调节 || 气泡发送节奏，以及熟图指纹记忆与即时纠错。"
    )
    author = "内置"
    builtin = True
    default_enabled = True
    hot_reload = True
    affects_sandbox_prompt = False
    related_views = ("persona", "memory")

    token_impact = {
        "level": "low",
        "per_turn_tokens": 45,
        "per_session_tokens": 180,
        "background_llm": False,
        "extra_turns": False,
        "summary": "首次会话注入约 180 tokens 共情与多气泡规范，每轮仅附一行约 35~50 tokens 心境状态；关闭后零消耗",
    }

    settings_schema = (
        {
            "key": "enable_mood_state",
            "label": "启用持续心情与亲密度状态机",
            "type": "bool",
            "default": True,
            "description": "跨轮记录心情波动与熟人好感度，随时间自然回归平静，零额外模型调用",
        },
        {
            "key": "enable_empathy_guide",
            "label": "启用情绪场景共情判断",
            "type": "bool",
            "default": True,
            "description": "提示模型先分辨对方难过/开心/调戏/抬杠，动态切换顺毛或傲娇策略",
        },
        {
            "key": "enable_bubble_split",
            "label": "启用情绪多气泡拆句发送（||）",
            "type": "bool",
            "default": True,
            "description": "短聊有情绪停顿时，模型可用 || 拆成 2~3 条气泡按打字延迟连续发出",
        },
        {
            "key": "max_bubbles",
            "label": "单次回复最多拆分气泡数",
            "type": "int",
            "min": 1,
            "max": 5,
            "default": 3,
            "description": "防止 || 连发刷屏，默认最多 3 条短气泡",
        },
        {
            "key": "enable_image_memory",
            "label": "启用熟图/表情包视觉指纹记忆",
            "type": "bool",
            "default": True,
            "description": "记住群友常发的图片/梗图特征，下次再发时自动认出（群聊与私聊严格隔离）",
        },
        {
            "key": "enable_correction_feedback",
            "label": "启用「你记错了」即时记忆纠错",
            "type": "bool",
            "default": True,
            "description": "检测到群友纠正旧记忆时，立刻降权争议记忆并在本轮结束后触发重整",
        },
        {
            "key": "enable_inbound_triggers",
            "label": "启用入站情绪直觉触发（连戳/夸夸/难过/顺毛）",
            "type": "bool",
            "default": True,
            "description": "在模型回复前即时感知连戳、夸奖、难过倾诉、调侃与顺毛道歉并切换心境，零额外 Token",
        },
        {
            "key": "emotion_expressiveness",
            "label": "情感表现力档位（1=克制 / 2=生动 / 3=热烈）",
            "type": "int",
            "min": 1,
            "max": 3,
            "default": 2,
            "description": "控制情绪触发强度、语感提示丰富度与 || 拆气泡积极度，保存后热重载生效",
        },
        {
            "key": "member_affinity_mult",
            "label": "普通群友正向好感增长倍率",
            "type": "float",
            "min": 0.5,
            "max": 4.0,
            "default": 1.5,
            "description": "仅放大非管理员群友的正向好感增量（默认 1.5x，小数余数自动跨轮累积；负向扣分不放大）",
        },
    )

    def estimate_token_usage(
        self, enabled: bool, settings: Dict[str, Any]
    ) -> Dict[str, Any]:
        base = super().estimate_token_usage(enabled, settings)
        if not enabled:
            return base
        per_sess = 0
        if settings.get("enable_empathy_guide", True):
            per_sess += 95
        if settings.get("enable_bubble_split", True):
            per_sess += 40
        if settings.get("enable_mood_state", True):
            per_sess += 45
        per_turn = 52 if settings.get("enable_mood_state", True) else 0
        if settings.get("enable_image_memory", True):
            per_turn += 10
        base["per_session_active"] = per_sess
        base["per_turn_active"] = per_turn
        return base
