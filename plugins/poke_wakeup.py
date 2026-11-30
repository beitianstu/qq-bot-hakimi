"""Built-in plugin: Inbound QQ poke (戳一戳 / 拍一拍) awareness & wakeup."""

from bot_plugins import BotPlugin


class PokeWakeupPlugin(BotPlugin):
    id = "poke_wakeup"
    name = "戳一戳感知与唤醒"
    version = "1.0.0"
    category = "interaction"
    order = 25
    description = (
        "群聊或私聊中有人戳一戳（拍一拍）机器人时，ws-guard 会将该通知转达给机器人使其“看见”并自然回应"
        "（自带防连戳冷却）。关闭后立即忽略被戳通知，不影响机器人主动使用戳一戳动作。"
    )
    author = "内置"
    builtin = True
    default_enabled = True
    hot_reload = True
    affects_sandbox_prompt = False
    env_flags = ("GUARD_POKE_LISTEN",)
    related_views = ("config", "workbench", "permissions")

    token_impact = {
        "level": "low",
        "per_turn_tokens": 0,
        "per_session_tokens": 0,
        "background_llm": False,
        "extra_turns": True,
        "summary": "仅在有人戳机器人时触发 1 次对话轮次，普通文字聊天零额外 Token 开销",
    }

    settings_schema = (
        {
            "key": "allow_group",
            "label": "响应群聊戳一戳",
            "type": "bool",
            "default": True,
            "description": "群友在群里拍一拍 / 戳一戳机器人时通知机器人",
        },
        {
            "key": "allow_dm",
            "label": "响应私聊戳一戳",
            "type": "bool",
            "default": True,
            "description": "好友在私聊窗口拍一拍 / 戳一戳机器人时通知机器人",
        },
    )
