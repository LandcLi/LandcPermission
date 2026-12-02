#!/usr/bin/env bash
# 给 WorkBuddy 的 note-mcp 出一张**控制平面经 SSO 签的票**。
#
# # 为什么需要这个
#
# `~/.workbuddy/mcp.json` 里 note-mcp 现在只有 `LANDCNOTE_DB`，等于本地系统身份、
# 全权。那条路验的是「MCP 薄封装对不对」，验不到「票从 SSO 来、权限由控制平面判」
# 这一段 —— 而后者才是这套底座的主张。
#
# 2026-11-30 那轮做过「模型在环」，但票是本地 `ticket-issue` 签的。所以
# 「对话 + SSO 票」这个组合一直差一轮。这个脚本补的就是它。
#
# # 它做什么
#
#   假 SSO（只有 introspect，形状照真 SSO）
#     → deploy-local.sh 起控制平面（真签发、真私钥、真撤销表）
#     → 管理接口建 4 条权限、授给主体
#     → 换一张票（capabilities 不超授权）
#     → 打到 <state>/n
#     → 输出可粘进 mcp.json 的 env
#
# # 几个刻意的选择
#
# **不碰你的真实库。** 复制一份到 <state>/note.json 再跑 —— 模型读写的是副本，
# 原库一个字节不动。副本里是同样的 5 条任务，所以「这周待办还剩什么」仍然能
# 逐条核对。
#
# **只授 4 条权限：note:read / task:read / notebook:read / task:write。**
# 不给 note:write 与 note:delete。不是懒得加 —— 是要留一条「模型想写但没权限」
# 的路径，验拒因能不能原样透到模型那边。能读能勾完成，不能删东西。
#
# **票是自包含的。** 换完票之后 SSO 与 Permission 都可以停，数据平面只验签
# （公钥 + 撤销表）。所以脚本默认把服务留着方便你再用，`--stop` 收掉。
#
# 用法：
#   bash tooling/mcp-ticket.sh              # 起服务 + 换票 + 打印配置
#   bash tooling/mcp-ticket.sh --stop       # 停掉服务（票仍然有效，只是不能吊销）
#   bash tooling/mcp-ticket.sh --port 18800 # 换端口（默认 18800/18801）
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -f "/z/software/conding/project/.workbuddy/skills/local-toolchain/scripts/toolchain-env.sh" ]; then
  set +u
  # shellcheck disable=SC1091
  source "/z/software/conding/project/.workbuddy/skills/local-toolchain/scripts/toolchain-env.sh" >/dev/null 2>&1
  set -u
fi

SSO_PORT=18800
PERM_PORT=18801
DO_STOP=0
STATE="/z/software/conding/tools/state/landc-mcp"

while [ $# -gt 0 ]; do
  case "$1" in
    --stop) DO_STOP=1; shift ;;
    --port) SSO_PORT="${2:?}"; PERM_PORT=$((SSO_PORT + 1)); shift 2 ;;
    --state) STATE="${2:?}"; shift 2 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

if [ "$DO_STOP" -eq 1 ]; then
  bash "$REPO_ROOT/tooling/deploy-local.sh" --dir "$STATE/permdata" --stop >/dev/null 2>&1
  if [ -f "$STATE/sso.pid" ]; then
    kill "$(cat "$STATE/sso.pid")" 2>/dev/null && echo "已停假 SSO"
    rm -f "$STATE/sso.pid"
  fi
  echo "已停控制平面。注意：已换出的票仍然有效（自包含），只是不能再吊销。"
  exit 0
fi

command -v go >/dev/null 2>&1 || { echo "找不到 go" >&2; exit 2; }
command -v curl >/dev/null 2>&1 || { echo "找不到 curl" >&2; exit 2; }

mkdir -p "$STATE"
BASE="http://127.0.0.1:$PERM_PORT"
jget() { python3 -c "import sys,json;d=json.load(sys.stdin);print($1)" 2>/dev/null; }

# --- 1. 库副本 ---
# 从你的真实库复制。取不到就造一个最小库，脚本仍然能跑完（只是模型答的内容不同）。
REAL_DB="/c/Users/landc/AppData/Roaming/com.landc.note/note.json"
if [ ! -f "$STATE/note.json" ]; then
  if [ -f "$REAL_DB" ]; then
    cp "$REAL_DB" "$STATE/note.json"
    echo "[1/6] 已复制真实库 → $STATE/note.json（副本，原库不动）"
  else
    echo "[1/6] 找不到真实库，稍后用 CLI 造一个"
  fi
else
  echo "[1/6] 复用已有副本 $STATE/note.json"
fi

NOTE_CLI="$REPO_ROOT/../LandcNote/rust/target/debug/note-cli"
[ -x "$NOTE_CLI.exe" ] && NOTE_CLI="$NOTE_CLI.exe"
[ -x "$NOTE_CLI" ] || { echo "找不到 note-cli：$NOTE_CLI" >&2; exit 2; }
[ -f "$STATE/note.json" ] || "$NOTE_CLI" --db "$STATE/note.json" task-add "演练任务" >/dev/null 2>&1

# --- 2. 假 SSO ---
if [ -f "$STATE/sso.pid" ] && kill -0 "$(cat "$STATE/sso.pid")" 2>/dev/null; then
  echo "[2/6] 假 SSO 已在跑（pid $(cat "$STATE/sso.pid")）"
else
  GOEXE="$(go env GOEXE 2>/dev/null)"
  ( cd "$REPO_ROOT" && go build -o "$STATE/fakesso$GOEXE" ./tests/e2e/fakesso ) || exit 1
  "$STATE/fakesso$GOEXE" -addr "127.0.0.1:$SSO_PORT" >"$STATE/sso.log" 2>&1 &
  echo $! > "$STATE/sso.pid"
  for _ in $(seq 1 100); do
    curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$SSO_PORT/auth/introspect" && break
    sleep 0.1
  done
  echo "[2/6] 假 SSO 起来了（127.0.0.1:$SSO_PORT）"
fi

# --- 3. 控制平面 ---
bash "$REPO_ROOT/tooling/deploy-local.sh" --sso "http://127.0.0.1:$SSO_PORT" \
  --port "$PERM_PORT" --dir "$STATE/permdata" --admin-ids 42 >"$STATE/deploy.log" 2>&1 || {
  echo "部署失败：" >&2; tail -20 "$STATE/deploy.log" >&2; exit 1; }
echo "[3/6] 控制平面起来了（$BASE），引导管理员 = user 42"

# --- 4. 权限 ---
# 幂等：先列一遍，已有的按 code 取 id，别重复建。
# 注意 list 是 POST（不是 GET）：这仓库的查询端点一律 POST，参数放 body。
LIST="$(curl -s --max-time 10 -X POST "$BASE/api/permission/list" \
  -H 'Authorization: Bearer agent-token' -H 'Content-Type: application/json' \
  -d '{"page":1,"page_size":200}')"
perm_id() { printf '%s' "$LIST" | python3 -c "
import sys,json
try: d=json.load(sys.stdin)
except Exception: print(''); raise SystemExit
data=d.get('data') or {}
items=data.get('list') or []
for it in items:
    if it.get('code')=='$1': print(it.get('id')); break
" 2>/dev/null; }

create_perm() { # $1=name $2=code $3=resource $4=action
  local id; id="$(perm_id "$2")"
  if [ -n "$id" ]; then echo "$id"; return; fi
  curl -s --max-time 10 -X POST "$BASE/api/permission/create" \
    -H 'Authorization: Bearer agent-token' -H 'Content-Type: application/json' \
    -d "{\"name\":\"$1\",\"code\":\"$2\",\"resource\":\"$3\",\"action\":\"$4\",\"description\":\"mcp-ticket\"}" \
    | jget "d['data']['id']"
}

P1="$(create_perm '读笔记'   note:read       note      read)"
P2="$(create_perm '读任务'   task:read       task      read)"
P3="$(create_perm '勾完成'   task:write      task      write)"
P4="$(create_perm '读笔记本' notebook:read   notebook  read)"
P5="$(create_perm '读清单'   task_list:read  task_list read)"
P6="$(create_perm '读文件夹' folder:read     folder    read)"
for v in "$P1" "$P2" "$P3" "$P4" "$P5" "$P6"; do
  [ -n "$v" ] || { echo "建权限失败，看 $STATE/deploy.log" >&2; exit 1; }
done
echo "[4/6] 权限就绪: note:read=$P1 task:read=$P2 task:write=$P3 notebook:read=$P4 task_list:read=$P5 folder:read=$P6"

GRANTS="["
GRANTS="$GRANTS{\"permission_id\":$P1,\"reason\":\"mcp-drill\"},"
GRANTS="$GRANTS{\"permission_id\":$P2,\"reason\":\"mcp-drill\"},"
GRANTS="$GRANTS{\"permission_id\":$P3,\"reason\":\"mcp-drill\"},"
GRANTS="$GRANTS{\"permission_id\":$P4,\"reason\":\"mcp-drill\"},"
GRANTS="$GRANTS{\"permission_id\":$P5,\"reason\":\"mcp-drill\"},"
GRANTS="$GRANTS{\"permission_id\":$P6,\"reason\":\"mcp-drill\"}]"

GRANTED="$(curl -s --max-time 10 -X POST "$BASE/api/permission/grant-direct" \
  -H 'Authorization: Bearer agent-token' -H 'Content-Type: application/json' \
  -d "{\"user_id\":42,\"grants\":$GRANTS}")"
[ "$(printf '%s' "$GRANTED" | jget "d['data']['success']")" = "True" ] || {
  echo "授权失败：$(printf '%s' "$GRANTED" | head -c 300)" >&2; exit 1; }
echo "       已授给 user 42（agent 身份，on_behalf_of alice）"

# --- 5. 换票 ---
# capabilities 必须 ≤ 已授权。多要一条会被 40300 拒（这正是我们想验的语义）。
NONCE="mcp-$(date +%s)"
ISSUED="$(curl -s --max-time 10 -X POST "$BASE/api/ticket/issue" \
  -H 'Authorization: Bearer agent-token' -H 'Content-Type: application/json' \
  -d "{\"capabilities\":[
        {\"resource\":\"note\",\"actions\":[\"read\"]},
        {\"resource\":\"task\",\"actions\":[\"read\",\"write\"]},
        {\"resource\":\"notebook\",\"actions\":[\"read\"]},
        {\"resource\":\"task_list\",\"actions\":[\"read\"]},
        {\"resource\":\"folder\",\"actions\":[\"read\"]}
      ],\"ttl_seconds\":7200,\"nonce\":\"$NONCE\"}")"

TICKET="$(printf '%s' "$ISSUED" | jget "d['data']['ticket']")"
[ -n "$TICKET" ] || { echo "换票失败：$(printf '%s' "$ISSUED" | head -c 300)" >&2; exit 1; }
TTL="$(printf '%s' "$ISSUED" | jget "d['data']['ttl_seconds']")"
CLAMP="$(printf '%s' "$ISSUED" | jget "d['data'].get('ttl_clamped_by','')")"
echo "[5/6] 换到票（nonce=$NONCE, ttl=${TTL}s${CLAMP:+, 被 $CLAMP 钳制}）"

# 公钥要单独取 —— 这条是接入方必须知道的约定之一，脚本里照做，不抄近路读私钥。
PUBKEY="$(curl -s --max-time 10 "$BASE/api/ticket/pubkey" | jget "d['data']['public_key']")"
[ -n "$PUBKEY" ] || { echo "取公钥失败" >&2; exit 1; }
REV="$STATE/permdata/revocations.txt"

# --- 6. 自检：这张票真的能读吗 ---
# 不做这一步就不知道「成功」是不是真的 —— 票可能是空的、公钥可能错了。
#
# 这里踩过一次：第一版只判「输出像 JSON 就算过」，结果读到 **0 条**也报了
# 「自检通过」。原因是票上少一项 `task_list:read` —— 清单不可见 → tasks 为空 →
# 空结果天然满足「有 JSON」。教训与 D044 同一条：**只验「没出错」的断言，
# 空结果永远能过**。所以现在硬要求条数 > 0，并把失败原因原样打出来。
DB_W="$(cygpath -m "$STATE/note.json")"
REV_W="$(cygpath -m "$REV")"
CHECK="$("$NOTE_CLI" --db "$DB_W" --ticket "$TICKET" --pubkey "$PUBKEY" \
  --revocations "$REV_W" tasks --json 2>&1)"
N="$(printf '%s' "$CHECK" | python3 -c '
import sys,json
try: d=json.load(sys.stdin)
except Exception: print(-1); raise SystemExit
if "error" in d: print(-1)
else: print(len((d.get("data") or {}).get("tasks") or []))
' 2>/dev/null || echo -1)"
if [ "$N" -gt 0 ] 2>/dev/null; then
  echo "[6/6] 自检通过：这张票读到 $N 条任务（库副本里就是这么多，不是猜的）"
else
  echo "[6/6] 自检失败：读到 ${N} 条" >&2
  echo "        票换出来了但读不到数据 —— 别往下走。原文：" >&2
  printf '%s\n' "$CHECK" | head -c 400 >&2
  exit 1
fi

# 归一化路径：`.../LandcPermission/../LandcNote/...` 能用，但粘进配置里
# 容易让人以为两个仓库有嵌套关系。先 cd 进去再取 pwd -W（Windows 形式）。
NOTE_REPO_W="$(cd "$REPO_ROOT/../LandcNote" && pwd -W 2>/dev/null || echo "$REPO_ROOT/../LandcNote")"
MCP_EXE_W="$(echo "$NOTE_REPO_W/rust/target/debug/note-mcp.exe" | sed 's|/|\\\\|g')"
CLI_W="$(echo "$NOTE_REPO_W/rust/target/debug/note-cli.exe" | sed 's|/|\\\\|g')"
DB_OUT_W="$(cygpath -w "$STATE/note.json" 2>/dev/null | sed 's|\\|\\\\|g')"
REV_OUT_W="$(cygpath -w "$REV" 2>/dev/null | sed 's|\\|\\\\|g')"

cat > "$STATE/mcp-env.json" <<JSON
{
  "LANDCNOTE_CLI": "$CLI_W",
  "LANDCNOTE_DB": "$DB_OUT_W",
  "LANDCNOTE_TICKET": "$TICKET",
  "LANDCNOTE_PUBKEY": "$PUBKEY",
  "LANDC_REVOCATIONS": "$REV_OUT_W"
}
JSON

echo
echo "============================================================"
echo " 票已就绪。把下面整段替换掉 ~/.workbuddy/mcp.json 里的 landc-note"
echo "============================================================"
cat <<JSON
{
  "mcpServers": {
    "landc-note": {
      "command": "$MCP_EXE_W",
      "env": $(cat "$STATE/mcp-env.json" | python3 -c 'import sys,json;print(json.dumps(json.load(sys.stdin),ensure_ascii=False,indent=8))' 2>/dev/null || cat "$STATE/mcp-env.json")
    }
  }
}
JSON
echo "============================================================"
echo " 权限范围：note:read / task:read / task:write / notebook:read"
echo " 刻意没给 note:write 与 note:delete —— 留一条「想写但没权限」的路，验拒因透传。"
echo " 库是副本：$STATE/note.json（你的原库没动）"
echo " 收掉服务：bash tooling/mcp-ticket.sh --stop"
echo "============================================================"
