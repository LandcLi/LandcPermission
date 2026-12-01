#!/usr/bin/env bash
# 一键部署（本机形态）：把控制平面摆好、起起来，并把数据平面要的配置打出来。
#
# 为什么需要它：部署原来靠手抄环境变量，抄漏一个的报错各不相同（有的是「拒绝启动」，
# 有的是「能启动但所有票被拒」）。把这件事写成脚本，第一个好处是**必须回答
# 「到底几个必填」** —— 写的时候才发现是 4 个必填 + 1 个可选，不是 5 个都必须：
#
#   LANDCNOTE_DB          必填。缺了 note-mcp 直接拒绝启动
#   LANDCNOTE_TICKET      必填（带票时）。与 PUBKEY 要么都给要么都不给
#   LANDCNOTE_PUBKEY      必填（带票时）。可以是多把，逗号分隔（轮换期）
#   LANDC_REVOCATIONS     必填（带票时）。缺了 fail-closed，所有票报 unavailable
#   LANDCNOTE_ACT_AS      可选。「代谁操作」，不给就是票里的主体
#
# 幂等：重复跑**不会换掉已有的私钥**。换私钥等于所有旧票作废，那不该是
# 「再跑一次部署脚本」的副作用。
#
# 用法：
#   bash tooling/deploy-local.sh --sso http://127.0.0.1:8081
#   bash tooling/deploy-local.sh --sso ... --port 9090 --dir /var/lib/landc-ticket
#   bash tooling/deploy-local.sh --sso ... --admin-ids 42   # 指定引导管理员
#   bash tooling/deploy-local.sh --stop          # 停掉上一次起的那个
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PORT=8080
DATA_DIR="$REPO_ROOT/data"
SSO_URL=""
SEED_FILE=""
RETIRED_FILE=""
ADMIN_IDS=""
DO_STOP=0
FOREGROUND=0

while [ $# -gt 0 ]; do
  case "$1" in
    --sso) SSO_URL="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --dir) DATA_DIR="${2:-}"; shift 2 ;;
    --seed-file) SEED_FILE="${2:-}"; shift 2 ;;
    --retired) RETIRED_FILE="${2:-}"; shift 2 ;;
    --admin-ids) ADMIN_IDS="${2:-}"; shift 2 ;;
    --foreground) FOREGROUND=1; shift ;;
    --stop) DO_STOP=1; shift ;;
    -h|--help) sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "不认识的参数：$1（--help 看用法）" >&2; exit 3 ;;
  esac
done

# Windows 上的 python/go 不认 /tmp 这类 POSIX 路径，配置里要写 C:/ 形式。
# 非 Windows 上 cygpath 不存在，原样返回。
mpath() { cygpath -m "$1" 2>/dev/null || printf '%s' "$1"; }

PID_FILE="$DATA_DIR/permission.pid"
CFG="$DATA_DIR/config.yaml"
KEY="${SEED_FILE:-$DATA_DIR/ticket.key}"
REV="$DATA_DIR/revocations.txt"
PUB_FILE="$DATA_DIR/pubkey.txt"
LOG="$DATA_DIR/permission.log"

mkdir -p "$DATA_DIR"

# ---------------- --stop ----------------
if [ "$DO_STOP" -eq 1 ]; then
  if [ -f "$PID_FILE" ]; then
    pid="$(cat "$PID_FILE")"
    if kill "$pid" 2>/dev/null; then echo "已停止 pid $pid"; else echo "pid $pid 已经不在了"; fi
    rm -f "$PID_FILE"
  else
    echo "没有 pid 文件（$PID_FILE），可能不是用这个脚本起的"
  fi
  exit 0
fi

# ---------------- 前置 ----------------
if ! command -v go >/dev/null 2>&1; then
  echo "go 不在 PATH 里。先装 Go（或用项目里的 toolchain-env.sh 注入）" >&2
  exit 2
fi
# SSO 是**必须存在**的外部依赖，不是可选项：签票要自省调用方令牌，没有 SSO
# 就签不出票。宁可在这里报错，也不要起一个「能启动、但 /issue 永远 503」的服务。
if [ -z "$SSO_URL" ]; then
  echo "缺 --sso <url>：签票要拿调用方令牌去 SSO 自省，这一项没有默认值。" >&2
  echo "  例：bash tooling/deploy-local.sh --sso http://127.0.0.1:8081" >&2
  exit 2
fi

# ---------------- 私钥：有就复用 ----------------
if [ -f "$KEY" ]; then
  echo "复用已有私钥 $KEY（公钥不变，旧票继续有效）"
else
  # 32 字节 seed 的 hex。优先用 python（两个平台都有），退回 openssl。
  if command -v python3 >/dev/null 2>&1; then
    python3 -c "import os,sys;sys.stdout.write(os.urandom(32).hex())" > "$KEY"
  elif command -v python >/dev/null 2>&1; then
    python -c "import os,sys;sys.stdout.write(os.urandom(32).hex())" > "$KEY"
  elif command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32 | tr -d '\n' > "$KEY"
  else
    echo "没有 python3/python/openssl，生成不了私钥" >&2
    exit 2
  fi
  echo "生成新私钥 $KEY（这是签发权，别提交进 git，权限设成仅服务账号可读）"
fi
if [ "$(wc -c < "$KEY" | tr -d ' ')" != "64" ]; then
  echo "私钥 $KEY 应是 64 个 hex 字符，实际 $(wc -c < "$KEY" | tr -d ' ') 个" >&2
  exit 2
fi

# ---------------- 配置：有就保留 ----------------
if [ -f "$CFG" ]; then
  echo "复用已有配置 $CFG（要重写就删掉它再跑；覆盖会把端口/路径改回默认）"
else
  cat > "$CFG" << YAML
server:
  addr: "127.0.0.1"
  port: $PORT
  use_default_routes: true
database:
  driver: "sqlite"
  dsn: "$(mpath "$DATA_DIR/permission.db")"
  auto_migrate: true
redis:
  addr: ""
jwt:
  secret: "$(python3 -c "import os;print(os.urandom(24).hex())" 2>/dev/null || echo "change-me-at-least-32-characters-long")"
  issuer: "landc-permission"
log:
  level: "info"
  output: "console"
other:
  server:
    gin_mode: "release"
  permission:
    effective_cache_ttl_seconds: 30
  ticket:
    sso_base_url: "$SSO_URL"
    private_key_file: "$(mpath "$KEY")"
    revocation_file: "$(mpath "$REV")"
  security:
    # 管理接口（/api/permission/*、/api/role/*）认 SSO 令牌，判据是
    # 「SSO 说你是谁」+「本服务说你能不能管权限」。首次部署没有任何人
    # 持有 permission:manage，所以这里必须先点名一个引导管理员，
    # 否则管理接口全部 403（而不是 401 —— 身份是清楚的，缺的是授权）。
    sso_base_url: "$SSO_URL"
    admin_user_ids: [$ADMIN_IDS]
YAML
  # 轮换期才加这一项。写进配置的是**文件**而不是内联字符串：
  # 旧公钥可能有几把，而文件里能写注释说明「这把是什么时候的、什么时候能删」。
  if [ -n "$RETIRED_FILE" ]; then
    printf '    retired_pubkeys_file: "%s"\n' "$(mpath "$RETIRED_FILE")" >> "$CFG"
    if [ ! -f "$RETIRED_FILE" ]; then
      printf '# 轮换期仍信任的旧公钥，每行一把 64 hex。旧票全部过期后删掉对应行。\n' > "$RETIRED_FILE"
      echo "建了空的旧公钥文件 $RETIRED_FILE（里面还没有钥匙）"
    fi
  fi
  echo "生成配置 $CFG"
fi

# ---------------- 构建 ----------------
BIN="$DATA_DIR/permission$(go env GOEXE 2>/dev/null)"
echo "构建 $BIN ..."
if ! ( cd "$REPO_ROOT" && go build -o "$BIN" ./cmd/api ); then
  echo "构建失败" >&2
  exit 1
fi

# ---------------- 起服务 ----------------
BASE="http://127.0.0.1:$PORT"
if [ "$FOREGROUND" -eq 1 ]; then
  echo "前台运行（Ctrl-C 停止）：$BASE"
  exec env LANDC_CONFIG="$CFG" "$BIN"
fi

# 已经有实例在跑就先停掉，否则端口冲突，而那个报错和「配置错」长得不像。
if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  echo "先停掉上一次的实例（pid $(cat "$PID_FILE")）"
  kill "$(cat "$PID_FILE")" 2>/dev/null
  for _ in $(seq 1 50); do kill -0 "$(cat "$PID_FILE")" 2>/dev/null || break; sleep 0.2; done
fi

LANDC_CONFIG="$CFG" "$BIN" >"$LOG" 2>&1 &
PID=$!
echo "$PID" > "$PID_FILE"

ready=0
for _ in $(seq 1 100); do
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "控制平面启动失败，日志尾部：" >&2
    tail -20 "$LOG" >&2
    rm -f "$PID_FILE"
    exit 1
  fi
  if curl -s -o /dev/null --max-time 1 "$BASE/api/ticket/pubkey" 2>/dev/null; then ready=1; break; fi
  sleep 0.2
done
if [ "$ready" -eq 0 ]; then
  echo "20 秒内没就绪，日志尾部：" >&2
  tail -20 "$LOG" >&2
  exit 1
fi

# ---------------- 把数据平面要的东西准备好并打印 ----------------
BODY="$(curl -s "$BASE/api/ticket/pubkey")"
PUB="$(printf '%s' "$BODY" | python3 -c "
import json,sys
d=json.load(sys.stdin)
print(d['data']['public_key'])
" 2>/dev/null)"
if [ -z "$PUB" ]; then
  echo "拿到了 /pubkey 但解析不出 public_key。原始响应：" >&2
  printf '%s\n' "$BODY" >&2
  exit 1
fi
printf '%s\n' "$PUB" > "$PUB_FILE"

echo
echo "------------------------------------------------------------"
echo "控制平面  $BASE   （pid $PID，日志 $LOG）"
echo "公钥      $(printf '%s' "$PUB" | tr ',' ' ')   （已写入 $PUB_FILE）"
if printf '%s' "$PUB" | grep -q ','; then
  echo "          ↑ 这串里有 $(printf '%s' "$PUB" | awk -F, '{print NF}') 把：轮换期是正常的"
fi
echo "撤销表    $REV"
echo
echo "数据平面这样配（把这 4 行放进 MCP 的 env，或 CLI 的 --ticket/--pubkey 参数）："
echo "  LANDCNOTE_DB=...（资料库路径）"
echo "  LANDCNOTE_TICKET=<拿到的票>"
echo "  LANDCNOTE_PUBKEY=$(printf '%s' "$PUB")"
echo "  LANDC_REVOCATIONS=$(mpath "$REV")"
echo
echo "拿一张票（需要一枚能通过 SSO 自省的令牌）："
echo "  curl -s -X POST $BASE/api/ticket/issue \\"
echo "    -H 'Authorization: Bearer <token>' -H 'Content-Type: application/json' \\"
echo "    -d '{\"capabilities\":[{\"resource\":\"note\",\"actions\":[\"read\"]}]}'"
echo
echo "停掉： bash tooling/deploy-local.sh --dir $DATA_DIR --stop"
echo "------------------------------------------------------------"
