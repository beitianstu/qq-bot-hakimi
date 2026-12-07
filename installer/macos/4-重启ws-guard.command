#!/usr/bin/env bash
# 通过 Control API 热重载 hakimi-core 配置与权限策略（不中断 QQ 在线连接）
set -u

export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:${PATH:-}:/usr/bin:/bin:/usr/sbin:/sbin"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

find_python() {
  local cand=""
  for cand in \
    "$PROJECT_DIR/.venv/bin/python3" \
    "/opt/homebrew/bin/python3" \
    "/usr/local/bin/python3" \
    "$(command -v python3 2>/dev/null || true)" \
    "/usr/bin/python3"; do
    if [ -n "$cand" ] && [ -x "$cand" ]; then
      if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
        printf '%s\n' "$cand"
        return 0
      fi
    fi
  done
  return 1
}

PY="$(find_python || true)"
if [ -z "$PY" ]; then
  echo "[错误] 未找到可用的 Python 3.9+，请先运行「1-一键安装与配置.command」。"
  read -r -p "按回车键关闭窗口..." _ || true
  exit 1
fi

cd "$PROJECT_DIR"
echo "=========================================="
echo "  热重载 hakimi-core 配置与权限策略"
echo "=========================================="
"$PY" "$PROJECT_DIR/bot_runner.py" restart-ws-guard || true

LOG_FILE="$PROJECT_DIR/data/hakimi-core.log"
if [ ! -f "$LOG_FILE" ] && [ -f "$PROJECT_DIR/data/ws-guard.log" ]; then
  LOG_FILE="$PROJECT_DIR/data/ws-guard.log"
fi
if [ -f "$LOG_FILE" ]; then
  echo ""
  echo "---------- 最近 $(basename "$LOG_FILE") 日志（最后 20 行）----------"
  tail -n 20 "$LOG_FILE" || true
  echo "----------------------------------------------------"
fi

echo ""
read -r -p "按回车键关闭窗口..." _ || true
