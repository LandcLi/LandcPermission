#!/usr/bin/env bash
# 新应用接入演练：条件四「从决定做到可用 ≤ 1 天」的可测部分。
#
# 先说清这条演练**不能**证明什么：它测的是「机械步骤」——起服务、换票、读数据
# 各要多久，一共几个必须知道的约定。它测不了「读懂这个系统」的时间，那部分靠
# 文档质量，只有真·第三个人接一次才知道。
#
# 能测的部分也要测准，所以这里从**空目录**开始，用新写的
# `examples/minimal-app`（零依赖，只用标准库）走一遍完整链路：
#   假 SSO → 控制平面签票 → 数据平面验签 → 读出数据
# 全程计时，并数「接入方必须自己知道的约定」有几条。
#
# 用法：bash tooling/onboard-drill.sh
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -f "/z/software/conding/project/.workbuddy/skills/local-toolchain/scripts/toolchain-env.sh" ]; then
  set +u
  # shellcheck disable=SC1091
  source "/z/software/conding/project/.workbuddy/skills/local-toolchain/scripts/toolchain-env.sh" >/dev/null 2>&1
  set -u
fi

NOTE_REPO="${LANDCNOTE_NOTE_REPO:-}"
[ -z "$NOTE_REPO" ] && NOTE_REPO="$(cd "$REPO_ROOT/../LandcNote" 2>/dev/null && pwd || true)"
if [ -z "$NOTE_REPO" ] || [ ! -d "$NOTE_REPO/rust" ]; then
  echo "找不到 LandcNote（数据平面）。用 LANDCNOTE_NOTE_REPO=<路径> 指定。" >&2
  exit 2
fi

command -v go >/dev/null 2>&1 || { echo "找不到 go" >&2; exit 2; }
command -v curl >/dev/null 2>&1 || { echo "找不到 curl" >&2; exit 2; }

START=$(date +%s)
W="$(mktemp -d)"
SSO_PORT=$((18600 + RANDOM % 200))
PERM_PORT=$((SSO_PORT + 200))
SSO_PID=""

cleanup() {
  [ -n "$SSO_PID" ] && kill "$SSO_PID" 2>/dev/null
  bash "$REPO_ROOT/tooling/deploy-local.sh" --dir "$W/permdata" --stop >/dev/null 2>&1
  find "$W" -type f -delete 2>/dev/null
  find "$W" -depth -type d -exec rmdir {} + 2>/dev/null
}
trap cleanup EXIT

step() { printf '\n[%3ds] %s\n' "$(( $(date +%s) - START ))" "$1"; }

step "1/5 准备数据平面（note-cli + 一个装了任务的库）"
NOTE_CLI="$NOTE_REPO/rust/target/debug/note-cli"
[ -x "$NOTE_CLI.exe" ] && NOTE_CLI="$NOTE_CLI.exe"
[ -x "$NOTE_CLI" ] || {
  echo "找不到 note-cli：$NOTE_CLI（先在 LandcNote/rust 里 cargo build -p note-cli）" >&2
  exit 2
}
"$NOTE_CLI" --db "$W/note.json" task-add "接入演练的任务" >/dev/null 2>&1
"$NOTE_CLI" --db "$W/note.json" add "接入演练的笔记" --body "正文" >/dev/null 2>&1

step "2/5 起控制平面（假 SSO + deploy-local.sh）"
GOEXE="$(go env GOEXE 2>/dev/null)"
( cd "$REPO_ROOT" && go build -o "$W/fakesso$GOEXE" ./tests/e2e/fakesso ) || exit 1
"$W/fakesso$GOEXE" -addr "127.0.0.1:$SSO_PORT" >"$W/sso.log" 2>&1 &
SSO_PID=$!
for _ in $(seq 1 100); do
  curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$SSO_PORT/auth/introspect" && break
  sleep 0.1
done
# --admin-ids 42：假 SSO 里 agent-token 对应 user 42，把他设成引导管理员，
# 这样下一步「用 SSO 令牌调管理接口」才进得去。全新部署没有这个点名人，
# 管理面就永远 403 —— 那个循环依赖是设计上必须显式打破的。
bash "$REPO_ROOT/tooling/deploy-local.sh" --sso "http://127.0.0.1:$SSO_PORT" \
  --port "$PERM_PORT" --dir "$W/permdata" --admin-ids 42 >"$W/deploy.log" 2>&1 || {
  echo "部署失败：" >&2; tail -20 "$W/deploy.log" >&2; exit 1
}

# 授权：这一步是「接入」里最容易被漏掉的一步 —— 服务起来了、票也换了，
# 但主体名下没有 note:read，签票会被拒（40300 申请的能力超出已有授权）。
#
# 走的是**管理接口**，凭据就是上一步换票用的同一个 SSO 令牌（agent-token）。
# 这一段以前是「走不通就退回 seed 程序写库」，那等于承认「接入还得写 Go」；
# 管理面认 SSO 令牌之后，这里不再有兜底 —— 走不通就是失败，如实报错。
BASE="http://127.0.0.1:$PERM_PORT"
jget() { python3 -c "import sys,json;d=json.load(sys.stdin);print($1)" 2>/dev/null; }

CREATED="$(curl -s --max-time 10 -X POST "$BASE/api/permission/create" \
  -H 'Authorization: Bearer agent-token' -H 'Content-Type: application/json' \
  -d '{"name":"note read","code":"note:read","resource":"note","action":"read","description":"onboard"}')"
PERM_ID="$(printf '%s' "$CREATED" | jget "d['data']['id']")"
[ -n "$PERM_ID" ] || {
  echo "    管理接口建权限失败：$(printf '%s' "$CREATED" | head -c 200)" >&2; exit 1; }

GRANTED="$(curl -s --max-time 10 -X POST "$BASE/api/permission/grant-direct" \
  -H 'Authorization: Bearer agent-token' -H 'Content-Type: application/json' \
  -d "{\"user_id\":42,\"grants\":[{\"permission_id\":$PERM_ID,\"reason\":\"onboard\"}]}")"
GRANT_OK="$(printf '%s' "$GRANTED" | jget "d['data']['success']")"
[ "$GRANT_OK" = "True" ] || {
  echo "    管理接口授权失败：$(printf '%s' "$GRANTED" | head -c 200)" >&2; exit 1; }
echo "    授权走的是管理接口（/api/permission/create + /grant-direct），未使用 seed"

step "3/5 编译新应用（examples/minimal-app，零依赖）"
( cd "$REPO_ROOT" && go build -o "$W/app$GOEXE" ./examples/minimal-app ) || exit 1

step "4/5 跑：换票 → 验签 → 读数据"
"$W/app$GOEXE" \
  --permission "http://127.0.0.1:$PERM_PORT" \
  --token agent-token \
  --note-cli "$NOTE_CLI" \
  --db "$W/note.json" \
  --revocations "$W/permdata/revocations.txt" >"$W/app.log" 2>&1
APP_RC=$?
sed 's/^/    /' "$W/app.log"
[ "$APP_RC" -eq 0 ] || { echo "新应用接入失败（rc=$APP_RC）" >&2; exit 1; }

step "5/5 收尾"
ELAPSED=$(( $(date +%s) - START ))
echo
echo "------------------------------------------------------------"
echo "机械步骤总耗时 ${ELAPSED}s（含编译）"
echo
echo "接入方必须自己知道的约定（这几条都不在代码里，只能靠文档）："
echo "  1 令牌从哪来：SSO 登录 → Authorization: Bearer"
echo "  2 公钥要单独取：GET /api/ticket/pubkey"
echo "  3 票要申请：POST /api/ticket/issue，capabilities 不能超授权"
echo "  4 两个平面的封套不同：控制平面 {code:10000}，数据平面 {ok:true}"
echo "------------------------------------------------------------"
echo "注意：这里测不到「读懂系统」的时间。真·第三方接一次才有那部分数据。"
