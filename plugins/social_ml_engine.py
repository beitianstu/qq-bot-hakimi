"""Built-in locally trained chat style and social signal plugin."""

from bot_plugins import BotPlugin


class SocialMLEnginePlugin(BotPlugin):
    id = "social_ml_engine"
    name = "群友拟真机器学习引擎"
    version = "1.0.0"
    category = "enhancement"
    order = 16
    description = "按会话学习高光短句、群聊插话时机和隐晦情绪。"
    builtin = True
    default_enabled = True
    hot_reload = True
    affects_sandbox_prompt = False
    related_views = ("memory", "persona")
    settings_schema = (
        {"key": "enable_style_fewshot", "label": "检索本会话高光短句", "type": "bool", "default": True},
        {"key": "max_style_exemplars", "label": "每轮最多引用几条短句", "type": "int", "min": 1, "max": 3, "default": 2},
        {"key": "enable_room_classifier", "label": "根据群聊气氛过滤潜水轮", "type": "bool", "default": True},
        {"key": "room_speak_threshold", "label": "潜水轮最低开口概率", "type": "float", "min": 0.10, "max": 0.75, "default": 0.32},
        {"key": "enable_ml_emotion", "label": "识别隐晦情绪与反话", "type": "bool", "default": True},
        {"key": "ml_emotion_min_conf", "label": "触发情绪的最低置信度", "type": "float", "min": 0.50, "max": 0.90, "default": 0.62},
    )

