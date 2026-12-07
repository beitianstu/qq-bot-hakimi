#!/usr/bin/env bash
# 通过 Control API 热重载 hakimi-core 配置与权限策略（不中断 QQ 在线连接）。
# 双击，或在 Terminal.app 里运行 open restart-ws-guard.command 。
# 不要从 Claude 桌面应用（含它的终端面板）里直接运行：从那里启动的进程连不上 127.0.0.1。
set -euo pipefail

export PATH="${PATH:-}:/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ -x "$PROJECT_DIR/.venv/bin/python3" ]; then
  PY="$PROJECT_DIR/.venv/bin/python3"
elif command -v python3 >/dev/null 2>&1; then
  PY="$(command -v python3)"
elif [ -x "/usr/bin/python3" ]; then
  PY="/usr/bin/python3"
else
  echo "未找到 Python 3" >&2
  exit 1
fi

cd "$PROJECT_DIR"
"$PY" "$PROJECT_DIR/bot_runner.py" restart-ws-guard

sleep 2
LOG_FILE="$PROJECT_DIR/data/hakimi-core.log"
if [ ! -f "$LOG_FILE" ] && [ -f "$PROJECT_DIR/data/ws-guard.log" ]; then
  LOG_FILE="$PROJECT_DIR/data/ws-guard.log"
fi
if [ -f "$LOG_FILE" ]; then
  echo ""
  echo "$(basename "$LOG_FILE") 最后几行："
  tail -n 6 "$LOG_FILE"
fi
echo ""
echo "这个窗口可以关掉。"
