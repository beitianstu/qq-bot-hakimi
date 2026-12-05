#!/usr/bin/env bash
# QQ 机器人「哈基米」后台启动器（macOS）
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

echo "=========================================="
echo "  QQ 机器人「哈基米」后台启动"
echo "=========================================="

if [ ! -f "$PROJECT_DIR/bot.env" ]; then
  echo "[提示] 未找到配置文件 bot.env！"
  echo "请先双击运行「1-一键安装与配置.command」完成初始化配置。"
  echo ""
  read -r -p "按回车键关闭窗口..." _ || true
  exit 1
fi

PY="$(find_python || true)"
if [ -z "$PY" ]; then
  echo "[错误] 未找到可用的 Python 3.9+，请先运行「1-一键安装与配置.command」。"
  echo ""
  read -r -p "按回车键关闭窗口..." _ || true
  exit 1
fi

cd "$PROJECT_DIR"

# 检测是否为本机原生 NapCat 模式（NAPCAT_MODE=native 或 onebot11*.json 仅绑定 127.0.0.1）
is_native_napcat=0
if [ -f "$PROJECT_DIR/bot.env" ]; then
  if "$PY" -c '
import os, sys
sys.path.insert(0, sys.argv[1])
import bot_env
env = bot_env.parse_file(os.path.join(sys.argv[1], "bot.env"))
mode = (os.environ.get("NAPCAT_MODE") or env.get("NAPCAT_MODE") or "").strip().lower()
raise SystemExit(0 if mode == "native" else 1)
' "$PROJECT_DIR" 2>/dev/null; then
    is_native_napcat=1
  fi
fi

if [ "$is_native_napcat" -eq 0 ]; then
  if "$PY" -c '
import glob, json, os, sys
cfg_dir = os.path.join(sys.argv[1], "napcat", "config")
files = sorted(glob.glob(os.path.join(cfg_dir, "onebot11*.json")))
hosts = []
for fpath in files:
    try:
        with open(fpath, "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
        net = data.get("network") if isinstance(data, dict) else None
        if not isinstance(net, dict):
            continue
        for key in ("websocketServers", "httpServers"):
            for srv in (net.get(key) or []):
                if isinstance(srv, dict):
                    h = str(srv.get("host") or "").strip()
                    if h:
                        hosts.append(h)
    except Exception:
        continue
raise SystemExit(0 if (hosts and all(h == "127.0.0.1" for h in hosts)) else 1)
' "$PROJECT_DIR" 2>/dev/null; then
    is_native_napcat=1
  fi
fi

# 如果处于 Docker 模式且存在 docker-compose.napcat.yml、Docker 正在运行、napcat 容器尚未启动，则自动拉起
COMPOSE_FILE="$PROJECT_DIR/docker-compose.napcat.yml"
if [ "$is_native_napcat" -eq 1 ]; then
  echo "[信息] 检测到本机原生 NapCat 模式，跳过 Docker 容器启动。"
elif [ -f "$COMPOSE_FILE" ] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  running_cid="$(docker compose -f "$COMPOSE_FILE" ps --status running -q 2>/dev/null || true)"
  if [ -z "$running_cid" ]; then
    echo "[信息] 检测到 NapCat 容器未运行，正在自动启动..."
    docker compose -f "$COMPOSE_FILE" up -d || true
    sleep 2
  fi
fi

if ! "$PY" "$PROJECT_DIR/bot_runner.py" start-bg; then
  echo ""
  echo "[错误] 机器人启动失败！请检查上方提示，或双击「6-环境体检(Doctor).command」排查。"
  echo ""
  read -r -p "按回车键关闭窗口..." _ || true
  exit 1
fi

echo ""
"$PY" "$PROJECT_DIR/bot_runner.py" webui open || true

echo ""
echo "提示：停止机器人请双击「5-停止全部服务.command」。"
read -r -p "按回车键关闭窗口..." _ || true
