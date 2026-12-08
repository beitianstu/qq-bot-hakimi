# QQ 机器人「哈基米」二改增强版（`v2-mod`）

> 本仓库为 **[hlulu123/qq-bot-hakimi](https://github.com/hlulu123/qq-bot-hakimi)**（`v2.0` 纯原生 Python 异步三进程架构）的社区二改分支，遵循原项目 **GNU GPL-3.0** 开源协议（详见 [`LICENSE`](./LICENSE)）。
>
> 在上游 **NapCatQQ（OneBot v11）+ 纯原生 Python 3.9+ 异步三进程引擎（零 Go / 零 `cc-connect`）+ Memory Engine V3（Schema v5）+ Prompt V4 + 本地 Web 控制台** 的基础上，重点强化了**拟人化情感与好感度引擎**、**三套零外部依赖的本地社交机器学习模型**、**双向主动戳一戳**、**多 ACP 后端 / 多人设自动切换**以及 **Windows WebUI 响应性能**。

---

## 本 Fork 二改新增特性

### 1. 拟人化情感状态机与好感度引擎（`emotion_state.py` · `plugins/emotion_engine.py`）
- **连续情绪底色与 8 态心情**：维护 `平静 / 开心 / 得意 / 好奇 / 害羞 / 委屈 / 炸毛 / 困倦` 8 种情绪、1~5 级强度与连续效价底色（`valence`），随时间与互动自然演化与回落。
- **180 秒戳一戳阶梯反射**：群聊内连续戳机器人会在 180 秒时间窗内触发阶梯情绪反馈（`1~2` 次好奇、`3~4` 次害羞、`5~9` 次假生气炸毛、`10+` 次情绪升级），结合 3 档表达丰富度提示词注入。
- **按身份好感度倍率与小数结转**：普通群友支持可配置倍率（默认 `1.5x`）并通过精确小数结转累加器（`_AFFINITY_CARRY`）累积成长，群聊与私聊好感度严格分域隔离。
- **隐藏标签协议与防双回复截断**：支持 `<reply>` 信封及非信封兼容回退路径下的 `[[MOOD:...]]` / `[[IMG_MEM:...]]` 提取（`hakimi/infra/reply_metadata.py`），自动剥离隐藏标签并拦截模型偶发重复生成两段回复的问题；短句多气泡拆分发送间隔受情绪节奏动态调节（`>= 0.50s`）。

### 2. 三套纯标准库本地社交 ML 引擎（`social_ml.py` · `plugins/social_ml_engine.py`）
全程仅用 **Python 3.9+ 标准库 + SQLite（`data/social_ml.db`）**，零第三方 ML 依赖，支持从现有 `runtime.db` / `turn_diagnostics.db` 冷启动：
1. **动态语风 Few-Shot**：从高互动/正反馈历史对话中自动沉淀与检索语风示例，让回复更贴近本群语境。
2. **在线读空气逻辑回归（Read-the-Room SGD）**：根据文本信号、群聊活跃度、距离上次发言间隔、发言人好感度与北京时间时段实时打分；潜水轮次先做门控过滤，并在发送后开启 90 秒群众反馈闭环在线更新权重。
3. **本地朴素贝叶斯情绪/反讽分类器 + 自我蒸馏**：识别群聊嘲讽、夸赞、安慰与情绪倾向作为入站兜底，并利用模型自身的 `[[MOOD:...]]` 输出进行按作用域蒸馏强化。

### 3. 双向主动戳一戳 A + B（`qq_actions.py` · `plugins/qq_actions.py` · `hakimi/daemons/core.py`）
- **对话内自主戳**：模型在合适语境下可通过 `[[QQ:poke]]` 主动戳回群友，跨进程文件锁冷却（默认每群 240 秒）。
- **白天零模型后台主动戳**：仅在北京时间白天运行后台定时巡检，无需唤醒大模型即可按好感度加权挑选近期活跃的熟悉群友悄悄戳一下。

### 4. 多 ACP 后端与多人设自动切换（`hakimi/acp/backend.py` · `hakimi/infra/env.py`）
- **双后端支持**：通过 `ACP_AGENT` 在 `agy`（Antigravity CLI）与 `dsh`（DeepSeek Harness）之间切换，支持协议级模型/思考深度协商以及自定义 `ACP_AGENT_CMD` / `ACP_AGENT_CWD`。
- **三人设模板自动切换**：内置 `docs/GEMINI_哈基米猫娘.md`、`docs/GEMINI_GPT龙娘.md`、`docs/GEMINI_DeepSeek鲸鱼娘.md`，开启 `PERSONA_AUTO_SWITCH=1` 后随当前对话模型自动同步沙箱与 WebUI 人设编辑器。

### 5. 回合诊断 `/information` 与引用发送人感知（`turn_diagnostics.py` · `hakimi/qq/prompt.py`）
- **管理员 `/information` 诊断指令**：支持查看最近一轮或指定偏移/包含沉默轮次的完整诊断合并转发卡片（唤醒原因、情绪前后快照、好感度变化、模型后端、Token 耗时等）。
- **引用上下文增强**：自动提取被引用消息的发送人身份与摘要文本注入模型提示词，避免多人群聊接话指代错乱。

### 6. Windows 体验与 WebUI 响应优化（`webui/services.py` · `webui/stores.py`）
- 修复 Windows 跨盘符场景下 `os.path.relpath` 抛出 `ValueError` 的问题；
- 优化本地 WebUI 端口探测、进程巡检缓存与按群权限计算逻辑，降低总览页与权限页刷新卡顿。

---

## 原生 `v2.0` 底座亮点（继承自上游）

- **纯原生 Python 异步三进程引擎（零 Go / 零 `cc-connect`）**：由 `hakimi-supervisor` 统一守护 `hakimi-core`（直连 NapCat WS/HTTP + 原生异步 ACP 会话池 + Control API `:9820`）与 `hakimi-worker`（全局单例后台 LLM 执行器），崩溃指数退避自启（1s → 30s）。
- **统一运行态数据库（`data/runtime.db`）**：SQLite WAL + FTS5 统一管理消息归档、会话状态、表情包索引、Token 统计与持久化快/慢后台任务队列。
- **Memory Engine V3（`data/memory.db` · Schema v5）**：不可变账本 `ledger.py`、防反馈污染防火墙 `firewall.py`、Wiki 知识页 `wiki.py`、4 通道混合召回、夜间 4 阶段 Sleep 与可视化 DLQ。
- **Prompt V4 与混合结构化出站协议**：静态规则前缀保 KV Cache、8 张按需加载技能卡、20 轮自动预摘要洗白，以及 `<reply>` / `<silent/>` / `<lookup>` 严格信封防泄露守卫。
- **纵深安全隔离**：独立 `BOT_AGY_HOME` / `BOT_AGY_ADMIN_HOME`、非管理员全程锁死 `chat-sandbox/`、SSRF 防护下载器、第三方插件无密钥隔离子进程，以及本地 WebUI Bearer Token + CSRF 防护。

---

## Web 控制台预览

纯 Python 3.9+ 标准库实现（仅监听 `127.0.0.1:8765`，带本地令牌鉴权与 CSRF 防护），内置插件热重载、权限沙盒、Token 统计、长期记忆、人设编辑等页面：

<table>
  <tr>
    <td align="center" width="50%">
      <img src="./docs/screenshots/webui-overview.png" alt="控制台总览" />
      <br />
      <sub><b>控制台总览</b> · 服务链路状态、配置体检与运行指标一览</sub>
    </td>
    <td align="center" width="50%">
      <img src="./docs/screenshots/webui-plugins.png" alt="模块化插件与省流预设" />
      <br />
      <sub><b>插件管理与省流预设</b> · 内置情绪引擎与社交 ML 插件热开关</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="./docs/screenshots/webui-permissions.png" alt="细粒度 QQ 动作权限与沙盒" />
      <br />
      <sub><b>权限与沙盒</b> · 22 项 QQ 动作按身份与按群细粒度管控</sub>
    </td>
    <td align="center" width="50%">
      <img src="./docs/screenshots/webui-tokens.png" alt="分群 Token 用量统计" />
      <br />
      <sub><b>Token 用量统计</b> · 24 小时消耗趋势、沉默率与分群明细</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="./docs/screenshots/webui-memory.png" alt="长期记忆与群友画像" />
      <br />
      <sub><b>长期记忆档案</b> · 群友画像、私聊隔离、Wiki 知识页、DLQ 与 Sleep 整理</sub>
    </td>
    <td align="center" width="50%">
      <img src="./docs/screenshots/webui-persona.png" alt="人设与角色卡分栏编辑器" />
      <br />
      <sub><b>人设与指令编辑</b> · 实时分栏预览、多模型人设自动同步与回滚</sub>
    </td>
  </tr>
</table>

---

## 快速开始

### 1. 拉取本分支代码
```bash
git clone -b v2-mod https://github.com/beitianstu/qq-bot-hakimi.git
cd qq-bot-hakimi
```

### 2. 准备环境与配置
- **基础依赖**：Python 3.9+（核心零第三方依赖；可选安装 `Pillow>=10.4,<12` 用于识别 GIF 动图表情包）、Antigravity CLI (`agy`)，以及 Docker（macOS/Linux）或 Windows 原生 NapCat。
- **生成配置**：运行向导生成本地 `bot.env` 并编译沙箱人设（`bot.env` 与 `data/` 已被 `.gitignore` 忽略，不会被误提交）：
  ```bash
  python setup_wizard.py
  ```
- **可选增强环境变量（写入 `bot.env`）**：
  - `ACP_AGENT=agy`（或 `dsh` 切换至 DeepSeek Harness）
  - `AGY_CHAT_MODEL=gemini-4-hydrogen`（聊天模型与 `AGY_THOUGHT_LEVEL=low`）
  - `PERSONA_AUTO_SWITCH=1`（按聊天模型自动切换三套内置人设模板）

### 3. 启动与运维命令
```bash
# 环境与配置自检
python bot_runner.py doctor

# 启动后台机器人（hakimi-supervisor + hakimi-core + hakimi-worker）
python bot_runner.py start-bg

# 启动并自动免密打开本地 Web 控制台（http://127.0.0.1:8765）
python bot_runner.py webui open

# 查看状态 / 热重载 / 停止
python bot_runner.py status
python bot_runner.py restart-ws-guard
python bot_runner.py stop-all
```

> 更多平台细则可参考 [macOS 部署指南](./installer/macos/%E9%83%A8%E7%BD%B2%E6%8C%87%E5%8D%97-macOS.md) 与 [Windows 部署指南](./installer/windows/%E9%83%A8%E7%BD%B2%E6%8C%87%E5%8D%97-Windows.md)。

---

## 系统架构（Architecture B 原生三进程）

```text
QQ ⇄ NapCat（Docker 容器或 Windows 原生版；仅绑 127.0.0.1：3000 HTTP / 3001 WS / 6099 WebUI）
        ⇅ OneBot v11 WebSocket + Keep-Alive HTTP
     hakimi-core（python -m hakimi.daemons.core；内嵌 Control API 127.0.0.1:9820 + SSE）
        ├─ hakimi/qq/    → 三轨消息解耦、调度与潜水退避、Prompt V4 组装（情绪/Few-Shot/引用注入）、
        │                  只读查表 (skill/wiki/history)、三阶段原子出站 + 自主戳协调
        ├─ hakimi/acp/   → 原生异步 ACP 客户端（agy / dsh 多后端协商）、群聊/私聊隔离池、双层沙箱
        └─ hakimi/infra/ → 结构化出站协议 + 隐藏元数据提取（reply_metadata.py）、防泄露守卫、插件隔离
        └─ 扩展引擎       → emotion_state.py（情绪与好感度）、social_ml.py（3 套本地 ML）、turn_diagnostics.py

     hakimi-worker（python -m hakimi.daemons.worker；全局单例后台 LLM 执行器）
        └─ worker_jobs 快/慢双通道：窗口记忆提炼 + DLQ、夜间 4 阶段 Sleep、第 20 轮洗白、表情包视觉标注

     数据层（SQLite WAL + FTS5）：
        ├─ data/runtime.db          → 消息归档、会话状态、表情包索引、Token 统计、后台任务队列
        ├─ data/memory.db           → Memory Engine V3（Schema v5）+ 情绪/好感度/图片记忆表
        ├─ data/social_ml.db        → 动态语风样本、读空气 SGD 权重、情绪/反讽分类器样本与统计
        └─ data/turn_diagnostics.db → /information 回合诊断快照
```

---

## 核心目录与模块说明

| 路径 | 作用 |
| --- | --- |
| `emotion_state.py` & `plugins/emotion_engine.py` | 情感状态机、8 态心情与连续效价衰减、180 秒戳一戳阶梯反射、小数结转好感度与表情记忆 |
| `social_ml.py` & `plugins/social_ml_engine.py` | 纯标准库三套本地 ML 引擎（动态语风 Few-Shot / 在线读空气 SGD / 情绪反讽分类与自我蒸馏） |
| `turn_diagnostics.py` | 管理员 `/information` 合集诊断卡片查询与渲染 |
| `hakimi/acp/backend.py` & `hakimi/infra/reply_metadata.py` | `agy` / `dsh` 多后端命令与模型协商、`[[MOOD:...]]`/`[[IMG_MEM:...]]` 提取与双回复截断 |
| `hakimi/daemons/` | 原生三进程引擎：`core.py`（主控、主动戳调度、ML 反馈闭环）、`worker.py`、`runner.py` |
| `hakimi/qq/` & `hakimi/infra/` | OneBot 协议、并发调度、Prompt V4 组装、只读查表、三阶段原子出站与安全基础设施 |
| `hakimi/store/` & `memory_engine/` | 运行态数据库（`runtime.db`）与 Memory Engine V3（`memory.db`，Schema v5） |
| `bot_permissions.py` & `qq_actions.py` | 22 项细粒度 QQ 权限策略与 NapCat 动作执行（含跨进程文件锁自主戳冷却） |
| `bot_plugins.py` & `plugins/` | 21 项内置插件热重载与第三方无密钥隔离子进程模板（详见 [`plugins/README.md`](./plugins/README.md)） |
| `workspace/GEMINI.md` & `docs/GEMINI_*.md` | 线上人设主文件与多模型人设模板（启动/保存时原子编译同步到 `chat-sandbox/`） |
| `webui/` | 本地 Web 控制台（纯标准库 HTTP 服务，含跨盘符路径修复与性能优化） |
| `docs/` & `tools/` | 架构说明（[人设设计](./docs/CHARACTER_CARD.md)、[Prompt 瘦身](./docs/PROMPT_DIET_V2.md)、[独立 agy 规划](./docs/AGY_SPLIT_PLAN.md)）与审计工具 |
| `tests/` | 隔离单元测试与回归套件（覆盖核心引擎、情绪系统、社交 ML、多后端与 WebUI） |

---

## 安全与权限模型

| 会话 | 工作目录 | 本地文件 / 命令 | 工具与出站安全策略 |
| --- | --- | --- | --- |
| 管理员私聊 | `workspace/`（可选独立 `BOT_AGY_ADMIN_HOME`） | 允许 | 默认自动放行；含不可信转发/群聊污染时自动拦截高危出站动作 |
| 群聊（含管理员发言） | `chat-sandbox/` | **完全禁止** | 仅允许严格校验后的只读联网搜索，其余工具触发即中止本轮 |
| 非管理员私聊 | `chat-sandbox/` | **完全禁止** | 同上 |

- 所有本地端口默认仅绑定 `127.0.0.1`，WebUI 与 Control API 均开启随机 Token 鉴权与 CSRF 防护。

---

## 运行测试

```bash
# 运行全部回归测试（建议在无外部 bot.env 干扰下执行）
python -X utf8 -m unittest discover -s tests -v

# 快速验证本 Fork 核心增强模块
python -X utf8 -m unittest tests/test_v2_port_phase1.py tests/test_social_ml.py tests/test_v2_port_backend.py -v
```

---

## 开源协议与致谢

- 本项目遵循 **GNU General Public License v3.0（GPL-3.0）** 开源协议，详见 [`LICENSE`](./LICENSE)。
- 架构底座、Memory Engine V3、Prompt V4 与 Web 控制台均源自原作者 **[@hlulu123](https://github.com/hlulu123)** 的优秀开源项目 **[hlulu123/qq-bot-hakimi](https://github.com/hlulu123/qq-bot-hakimi)**，感谢原作者在 [Issue #2](https://github.com/hlulu123/qq-bot-hakimi/issues/2) 中慷慨授权开源二改并补全 GPL-3.0 协议！
