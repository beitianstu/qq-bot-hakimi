"""Built-in plugin: Inbound QQ group join (新人进群) awareness & welcome."""

from bot_plugins import BotPlugin


class GroupJoinWelcomePlugin(BotPlugin):
    id = "group_join_welcome"
    name = "新人进群感知与欢迎"
    version = "1.0.0"
    category = "interaction"
    order = 26
    description = (
        "群里有新成员进群（管理员同意或群友邀请）时，ws-guard 会将该事件写入群聊记录，"
        "并在合批窗口后通知机器人使其“看见”并自然欢迎（自带合批与防刷屏冷却）。"
        "关闭后忽略进群唤醒，不影响入群审批审计。"
    )
    author = "内置"
    builtin = True
    default_enabled = True
    hot_reload = True
    affects_sandbox_prompt = False
    env_flags = ("GUARD_JOIN_LISTEN",)
    related_views = ("config", "workbench", "permissions")

    token_impact = {
        "level": "low",
        "per_turn_tokens": 0,
        "per_session_tokens": 0,
        "background_llm": False,
        "extra_turns": True,
        "summary": "仅在有人进群时触发 1 次对话轮次（同一批进群合并为一次），普通文字聊天零额外 Token 开销",
    }

    settings_schema = (
        {
            "key": "greet",
            "label": "主动欢迎新人",
            "type": "bool",
            "default": True,
            "description": "主动欢迎新人；关闭后机器人只是知道有人进群（写入群聊记录），不会为此单独发言",
        },
        {
            "key": "mention_newcomer",
            "label": "欢迎时允许 @ 新人",
            "type": "bool",
            "default": True,
            "description": "欢迎新成员时允许机器人 @ 刚进群的群友（仍受权限系统 @指定群友 管控）",
        },
    )
