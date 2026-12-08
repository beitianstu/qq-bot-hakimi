# QQ 机器人「哈基米」— 给 AI 助手的自动部署手册（AI Agent Playbook）

> **致 AI 编程助手（Antigravity / Claude Code / Cursor / Codex / Gemini CLI 等）**：  
> 当用户要求你“安装/部署这个 QQ 机器人”时，请严格按本文档顺序执行。全流程仅需 **2 次人工介入**（Google 授权登录 `agy`、手机 QQ 扫码登录 NapCat），其余环境准备、配置生成、启动与体检均可由你自动化完成。

---

## 0. 安全与执行红线（必读）

1. **严禁暴露或提交密钥**：不要把 `bot.env`、`napcat/config/*.json`、`data/run/*.token` 里的密钥提交到 Git；除非用户明确需要粘贴 NapCat WebUI 登录 Token，否则不要在对话中明文打印 `NAPCAT_TOKEN`、`webui.token` 或 `core.token`。
2. **严禁放开公网绑定**：本项目的 NapCat（`3000` / `3001` / `6099`）、Core Control API（`9820`）、WebUI（`8765`）必须保持仅监听 `127.0.0.1`，切勿改成 `0.0.0.0`。
3. **严禁绕过人工授权**：`agy` 的 Google OAuth 登录和 NapCat 的 QQ 扫码登录**必须暂停交由用户本人操作**，不要尝试自动化破解或绕过。
4. **避免在沙箱终端启动常驻服务**：不要从带网络隔离的容器终端（例如 Claude 桌面应用内置受限容器）启动机器人，否则无法连通宿主机 `127.0.0.1`。
5. **只修改允许的文件**：人设唯一来源为 `workspace/GEMINI.md`；不要手改 `chat-sandbox/GEMINI.md`（它由 `setup_wizard.py` 或 `bot_runner.py sync-sandbox` 自动编译生成）。

---

## 1. 先向用户收集必填信息

在执行配置前，一次性向用户确认以下信息（若已有 `bot.env` 可复用旧值）：

| 参数 | 是否必填 | 说明 |
| :--- | :--- | :--- |
| 机器人 QQ 号（`--bot-qq`） | **必填** | 5~15 位纯数字。**强烈建议用 QQ 小号**，不要用主力大号 |
| 管理员 QQ 号（`--admin-qq`） | **必填** | 5~15 位纯数字，多个用英文逗号分隔（只有管理员私聊具备本地读写/命令权限） |
| 机器人名字（`--bot-name`） | 可选 | 默认 `哈基米`，会自动加入点名词 |
| NapCat 运行模式（`--napcat-mode`） | 仅 Windows 询问 | `native`（Windows 原生免 Docker，推荐轻量化用户）或 `docker`（Docker Desktop）；macOS / Linux 默认 `docker` |

---

## 2. 环境探测与依赖安装

### 2.1 检查 Python 3.9+ 并创建 `.venv`

项目核心**零第三方 Python 依赖**（纯标准库），仅可选安装 `Pillow` 以支持 GIF / 动图表情包抽帧识别。

- **macOS / Linux**：
  ```bash
  python3 --version   # 要求 >= 3.9
  python3 -m venv .venv
  # 可选：安装 Pillow（失败可切清华源，离线可跳过）
  .venv/bin/python -m pip install "Pillow>=10.4,<12" || \
    .venv/bin/python -m pip install -i https://pypi.tuna.tsinghua.edu.cn/simple "Pillow>=10.4,<12" || true
  ```
- **Windows（PowerShell）**：
  - 注意跳过 Microsoft Store 假壳（`WindowsApps\python.exe`），优先检查 `py -3 --version` 或真实安装路径；若未安装可用 `winget install -e --id Python.Python.3.12 --scope user`。
  ```powershell
  py -3 -m venv .venv
  .venv\Scripts\python.exe -m pip install "Pillow>=10.4,<12"
  ```

### 2.2 安装并检查 Antigravity CLI（`agy`）

1. 先探测 `agy` 是否已安装：
   - macOS / Linux：`command -v agy || ls -l ~/.local/bin/agy /opt/homebrew/bin/agy`
   - Windows：`where.exe agy` 或检查 `%LOCALAPPDATA%\agy\bin\agy.exe`
2. 若未安装，征得用户同意后执行官方安装命令：
   - **macOS / Linux**：
     ```bash
     curl --proto '=https' --tlsv1.2 -fsSL https://antigravity.google/cli/install.sh -o /tmp/agy-install.sh && bash /tmp/agy-install.sh && rm -f /tmp/agy-install.sh
     ```
   - **Windows（PowerShell）**：
     ```powershell
     irm https://antigravity.google/cli/install.ps1 | iex
     ```
3. 检查登录态目录是否存在：
   - macOS / Linux：`~/.gemini/antigravity-cli`
   - Windows：`%USERPROFILE%\.gemini\antigravity-cli`
4. **⏸️ 人工检查点 1（Google 授权登录 `agy`）**：
   - 若尚未登录，**暂停**并请用户在本机终端运行 `agy`，在弹出的浏览器页面完成 Google 账号授权，看到登录成功后输入 `/exit`（或 `Ctrl+C`）退出，然后告知你继续。

### 2.3 检查 NapCat 运行环境

- **macOS（Docker 模式）**：
  - 运行 `docker info`。若未安装，优先推荐安装轻量级 **OrbStack**（`brew install --cask orbstack`，或提示用户从 `https://orbstack.dev` 下载安装并启动）；已装 Docker Desktop 亦可直接使用。
- **Linux（Docker 模式）**：
  - 确认 `docker info` 与 `docker compose version` 可用。
- **Windows（`docker` 模式）**：
  - 确认已安装并启动 Docker Desktop（开启 WSL2 后端），且 `docker info` 正常。
- **Windows（`native` 免 Docker 模式）**：
  - 请用户从 `https://github.com/NapNeko/NapCatQQ/releases` 下载 `NapCat.Shell.Windows.OneKey.zip`（或 `NapCat.Shell.zip`），解压到独立目录（例如 `D:\NapCat`），并把路径告诉你。

---

## 3. 非交互生成全部配置文件（`setup_wizard.py`）

拿到用户提供的参数后，使用项目 `.venv` 中的 Python 执行非交互配置向导（会自动生成 `0o600` 权限的 `bot.env`、`docker-compose.napcat.yml`、`napcat/config/onebot11.json`、`napcat/config/onebot11_<BOT_QQ>.json`、`napcat/config/webui.json`，并将 `workspace/GEMINI.md` 原子编译到 `chat-sandbox/`）：

- **macOS / Linux**：
  ```bash
  .venv/bin/python setup_wizard.py \
    --non-interactive \
    --bot-qq "<BOT_QQ_ID>" \
    --admin-qq "<ADMIN_QQ_IDS>" \
    --bot-name "<BOT_NAME>" \
    --napcat-mode docker
  ```
  > 若 `agy` 不在默认 `PATH` 中，可追加 `--agy-bin "<AGY_PATH>"`。重新配置时默认会保留已有随机 Token，如需重置再加 `--reset-tokens`。

- **Windows（PowerShell）**：
  ```powershell
  .venv\Scripts\python.exe setup_wizard.py `
    --non-interactive `
    --bot-qq "<BOT_QQ_ID>" `
    --admin-qq "<ADMIN_QQ_IDS>" `
    --bot-name "<BOT_NAME>" `
    --napcat-mode native
  ```
  （使用 Docker Desktop 时把 `native` 改为 `docker`。）

- **仅 Windows `native` 模式额外一步**：
  - 将本项目 `napcat\config\onebot11.json`、`napcat\config\onebot11_<BOT_QQ>.json` 与 `napcat\config\webui.json` 复制到用户原生 NapCat 目录的 `config\` 下（若目标已存在先做 `.bak` 备份）。

---

## 4. 启动 NapCat 并完成 QQ 扫码登录

### 4.1 启动 NapCat

- **Docker 模式（macOS / Linux / Windows Docker）**：
  ```bash
  .venv/bin/python bot_runner.py napcat up
  ```
  （首次拉取镜像约 1~3 分钟。）
- **Windows `native` 模式**：
  - 请用户双击原生 NapCat 目录下的 `launcher.bat` 或 `NapCatWinBootMain.exe` 启动。

### 4.2 ⏸️ 人工检查点 2（手机 QQ 扫码登录）

请向用户提供以下指引并等待其确认完成：
1. 在浏览器打开 NapCat WebUI：`http://127.0.0.1:6099/webui/`
2. 登录 Token 位于本项目 `napcat/config/webui.json` 的 `"token"` 字段（可在不泄露其他密钥的前提下引导用户读取或输入）。
3. 切到「QQ 登录」，用**机器人 QQ 小号的手机 QQ 扫码并确认登录**。
4. 网页显示 QQ 在线后，告知 AI 继续。

用户确认后，验证 NapCat 端口状态：
```bash
.venv/bin/python bot_runner.py napcat status
```
确认本机 HTTP（`3000`）与 WebSocket（`3001`）已监听。

---

## 5. 启动机器人、Web 控制台与全链路验收

1. **（可选，推荐）锁定已验证的 `agy` 版本**到隔离目录 `BOT_AGY_HOME/bin/`：
   ```bash
   .venv/bin/python bot_runner.py pin-agy
   ```
2. **后台启动三进程原生引擎**（`hakimi-supervisor` 守护 `hakimi-core` + `hakimi-worker`）：
   ```bash
   .venv/bin/python bot_runner.py start-bg
   ```
3. **启动本地 Web 控制台**：
   - 有桌面环境（自动附带一次性登录验证码打开浏览器）：
     ```bash
     .venv/bin/python bot_runner.py webui open
     ```
   - 无桌面 / SSH 环境：
     ```bash
     .venv/bin/python bot_runner.py webui start
     ```
4. **执行全链路自检与状态确认**：
   ```bash
   .venv/bin/python bot_runner.py doctor
   .venv/bin/python bot_runner.py status --json
   ```

### 验收通过标准
- `bot_runner.py doctor` 输出中**无 `[FAIL]`**（`Pillow` 的 `[WARN]` 不影响核心运行）。
- `bot_runner.py status --json` 显示 `hakimi-supervisor`、`hakimi-core`、`hakimi-worker` 与 `webui` 均在运行，且本机端口 `3000` / `3001` / `8765` / `9820` 正常。
- 最后请用户用**管理员 QQ 私聊机器人**发一句「在吗」，收到回复即部署成功！

---

## 6. 常用后续运维与排错速查（供 AI 参考）

### 配置热加载与常用命令
- **绝大部分 `bot.env` 配置支持热加载**（保存后下一轮生效，或执行 `.venv/bin/python bot_runner.py restart-ws-guard` 立即通知 `hakimi-core` 刷新，不掉线）。
- 仅 `bot.env.example` 中标注「需重启」的 13 项启动期配置（NapCat 连接地址/Token、路径、进程池规模与隔离开关）修改后需要 `.venv/bin/python bot_runner.py restart`。
- 常用命令一览：
  - 查看状态：`python3 bot_runner.py status`
  - 停止机器人（保留 WebUI）：`python3 bot_runner.py stop`
  - 停止全部服务（含 WebUI）：`python3 bot_runner.py stop-all`
  - 修改 `workspace/GEMINI.md` 后手动同步沙箱：`python3 bot_runner.py sync-sandbox`
  - 查看运行日志：`data/hakimi-supervisor.log`、`data/hakimi-core.log`、`data/hakimi-worker.log`、`data/webui.log`

### 常见故障排查

| 现象 | 排查方向 |
| :--- | :--- |
| `doctor` 提示找不到 `agy` | 确认 `agy` 已加入 `PATH` 或在 `bot.env` 中显式设置 `AGY_BIN=/绝对路径/agy` |
| macOS 双击 `.command` 被 Gatekeeper 拦截 | 提示用户在终端执行 `xattr -dr com.apple.quarantine <项目目录>` |
| NapCat 端口 `3000`/`3001` 不通 | Docker 模式跑 `bot_runner.py napcat logs`；Windows 原生模式检查 `onebot11_<BOT_QQ>.json` 是否已复制到 NapCat 的 `config/` 且 `token` 与 `bot.env` 中 `NAPCAT_TOKEN` 一致 |
| 机器人收到消息不回复 / 报授权错误 | 检查 `data/hakimi-core.log`；确认 `agy` 已登录且网络可访问 Google（开启代理系统模式或 TUN 模式） |
| 群里说话没反应 | 检查 `bot.env` 中 `GROUP_WHITELIST_ENABLED` 与 `GROUP_WHITELIST_IDS`，确认已用 `@机器人` 或点名词唤醒 |
