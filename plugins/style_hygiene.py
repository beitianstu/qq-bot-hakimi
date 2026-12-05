"""Built-in plugin: Per-turn style reinforcement & motif/opener anti-repetition."""

from typing import Any, Dict

from bot_plugins import BotPlugin


class StyleHygienePlugin(BotPlugin):
    id = "style_hygiene"
    name = "每轮风格强化与口癖防重"
    version = "1.0.0"
    category = "enhancement"
    order = 10
    description = (
        "提供本地零 Token 短句口语化后处理；在 lean/full 与管理员私聊模式下还会注入 [回复风格] 复述提醒及口癖/垫词防重警告。"
        "V4 群聊/普通私聊模式由顶部静态宪法与 20 轮净身洗白控制风格漂移，仅保留本地口语化后处理（零 Token）。"
    )
    author = "内置"
    builtin = True
    default_enabled = True
    hot_reload = True
    affects_sandbox_prompt = False
    related_views = ("persona", "config")

    token_impact = {
        "level": "high",
        "per_turn_tokens": 285,
        "per_session_tokens": 0,
        "background_llm": False,
        "extra_turns": False,
        "summary": "V4 模式下仅走零 Token 本地后处理；lean/full 与管理员私聊每轮注入 328~416 字风格与防重提醒",
    }

    settings_schema = (
        {
            "key": "inject_style_reminder",
            "label": "每轮注入 [回复风格] 提醒（仅 lean/full 及管理员私聊生效）",
            "type": "bool",
            "default": True,
            "description": "V4 模式自动跳过；在 lean/full 或管理员私聊下关闭此项可省约 240 tokens/轮",
        },
        {
            "key": "inject_motif_guard",
            "label": "注入高频口癖与开头垫词防重提示（V4 模式下自动跳过）",
            "type": "bool",
            "default": True,
            "description": "V4 模式靠净身洗白控漂移不注入负向提醒；在 lean/full/v2 下命中高频词时追加约 45~85 字纠偏",
        },
        {
            "key": "casual_postprocess",
            "label": "本地短句口语化后处理（全模式生效，零 Token）",
            "type": "bool",
            "default": True,
            "description": "纯本地正则：将短回复逗号转空格并去掉句尾句号，不消耗任何 Token",
        },
    )

    def estimate_token_usage(
        self, enabled: bool, settings: Dict[str, Any]
    ) -> Dict[str, Any]:
        base = super().estimate_token_usage(enabled, settings)
        if not enabled:
            return base
        active = 0
        if settings.get("inject_style_reminder", True):
            active += 245
        if settings.get("inject_motif_guard", True):
            active += 40
        base["per_turn_active"] = active
        return base
