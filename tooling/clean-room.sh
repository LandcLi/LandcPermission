#!/usr/bin/env bash
# 干净环境部署验证：条件五「别人能跑起来」这半句。
#
# 本机验过「能起、能签、能读」不等于别人能跑 —— 我自己这台机器上有：
#   · 已经装好的 Go、已经热好的模块缓存；
#   · 上次跑剩下的 data/ 目录（私钥、sqlite、pid 文件）；
#   · 一个还在跑的旧实例。
# 这些「本地状态」任意一条都能替别人挡掉一个真实的坎。所以这里只做一件事：
# **从 git 里 clone 一份干净的树，在空目录里按 README 的方式跑**，
# 把每一步实际卡住的地方记下来。
#
# 用法：
#   bash tooling/clean-room.sh            # clone 当前 HEAD 并部署
#   bash tooling/clean-room.sh --keep     # 保留工作目录
#
# 退出码：0 全过｜1 有失败｜2 环境不满足
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEEP="${1:-}"

if [ -f "/z/software/conding/project/.workbuddy/skills/local-toolchain/scripts/toolchain-env.sh" ]; then
  set +u
  # shellcheck disable=SC1091
  source "/z/software/conding/project/.workbuddy/skills/local-toolchain/scripts/toolchain-env.sh" >/dev/null 2>&1
  set -u
fi

command -v go >/dev/null 2>&1 || { echo "找不到 go" >&2; exit 2; }
command -v git >/dev/null 2>&1 || { echo "找不到 git" >&2; exit 2; }
command -v curl >/dev/null 2>&1 || { echo "找不到 curl" >&2; exit 2; }

OK=0
BAD=0
check() {
  if [ "$2" = "$3" ]; then
    printf '  \033[32m✔\033[0m %s\n' "$1"
    OK=$((OK + 1))
  else
    printf '  \033[31m✗\033[0m %s\n      期望：%s\n      实际：%s\n' "$1" "$2" "$3"
    BAD=$((BAD + 1))
  fi
}

W="$(mktemp -d)"
SSO_PORT=$((18300 + RANDOM % 200))
PERM_PORT=$((SSO_PORT + 200))
SSO_PID=""
cleanup() {
  [ -n "$SSO_PID" ] && kill "$SSO_PID" 2>/dev/null
  # 用脚本自己的 --stop，顺便验它可用
  if [ -x "$W/repo/tooling/deploy-local.sh" ]; then
    bash "$W/repo/tooling/deploy-local.sh" --dir "$W/permdata" --stop >/dev/null 2>&1
  fi
  if [ "$KEEP" = "--keep" ]; then
    echo "工作目录保留在 $W"
  else
    find "$W" -type f -delete 2>/dev/null
    find "$W" -depth -type d -exec rmdir {} + 2>/dev/null
  fi
}
trap cleanup EXIT

echo "1) 从 git clone 一份干净的树（不带 data/、不带构建产物、不带配置）"
# `safe.directory=*` 只是为了本地验证：本机仓库在网络盘上，owner SID 与当前用户
# 不同，git 会以「dubious ownership」拒绝读取**源**仓库。真·别人的机器上是干净的
# checkout，不需要这一项 —— 所以它只出现在这个脚本里，产品脚本里一处都没有。
git -c safe.directory='*' clone -q "$REPO_ROOT" "$W/repo" 2>"$W/clone.err"
CLONE_RC=$?
check "clone 成功" "0" "$CLONE_RC"
if [ "$CLONE_RC" != 0 ]; then
  sed -n '1,5p' "$W/clone.err" >&2
fi
check "干净树里没有 data/ 目录" "absent" \
  "$([ -d "$W/repo/data" ] && echo present || echo absent)"
check "干净树里没有 config.yaml" "absent" \
  "$([ -f "$W/repo/config.yaml" ] && echo present || echo absent)"
check "干净树里没有私钥" "0" "$(find "$W/repo" -name '*.key' -not -path '*/.git/*' | wc -l | tr -d ' ')"

echo
echo "2) 起一个「外部 SSO」（假 SSO 只实现 introspect，形状是真的）"
GOEXE="$(go env GOEXE 2>/dev/null)"
( cd "$W/repo" && go build -o "$W/fakesso$GOEXE" ./tests/e2e/fakesso ) || {
  echo "编译 fakesso 失败（干净树里缺这个包？）" >&2
  exit 1
}
"$W/fakesso$GOEXE" -addr "127.0.0.1:$SSO_PORT" >"$W/sso.log" 2>&1 &
SSO_PID=$!
up=0
for _ in $(seq 1 100); do
  if curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$SSO_PORT/.well-known/openid-configuration" 2>/dev/null \
     || curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$SSO_PORT/" 2>/dev/null; then up=1; break; fi
  sleep 0.1
done
check "假 SSO 起来了" "1" "$up"

echo
echo "3) 一键部署（README 里那一条命令）"
( cd "$W/repo" && bash tooling/deploy-local.sh --sso "http://127.0.0.1:$SSO_PORT" \
    --port "$PERM_PORT" --dir "$W/permdata" >"$W/deploy1.log" 2>&1 )
RC=$?
check "deploy-local.sh 退出 0" "0" "$RC"
if [ "$RC" != 0 ]; then
  echo "首次部署日志：" >&2
  tail -25 "$W/deploy1.log" >&2
fi

PUB1="$(cat "$W/permdata/pubkey.txt" 2>/dev/null)"
check "拿到公钥（64 hex）" "64" "${#PUB1}"
check "公钥是 hex" "yes" "$(printf '%s' "$PUB1" | grep -Eq '^[0-9a-f]{64}$' && echo yes || echo no)"
check "配置里写的是正斜杠路径（Windows 上反斜杠会毁掉 YAML）" "yes" \
  "$(grep -q '\\\\' "$W/permdata/config.yaml" 2>/dev/null && echo no || echo yes)"
check "服务活着（/pubkey 可访问）" "200" \
  "$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$PERM_PORT/api/ticket/pubkey")"

echo
echo "4) 再跑一次：必须复用私钥，而不是换一把（换钥匙 = 所有旧票作废）"
( cd "$W/repo" && bash tooling/deploy-local.sh --sso "http://127.0.0.1:$SSO_PORT" \
    --port "$PERM_PORT" --dir "$W/permdata" >"$W/deploy2.log" 2>&1 )
check "第二次部署退出 0" "0" "$?"
PUB2="$(cat "$W/permdata/pubkey.txt" 2>/dev/null)"
check "公钥没变（幂等）" "$PUB1" "$PUB2"

echo
echo "5) 停掉"
bash "$W/repo/tooling/deploy-local.sh" --dir "$W/permdata" --stop >"$W/stop.log" 2>&1
check "–-stop 退出 0" "0" "$?"
check "端口不再响应" "000" \
  "$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$PERM_PORT/api/ticket/pubkey" 2>/dev/null)"

echo
echo "---- 汇总 ----"
printf '  通过 %d，失败 %d\n' "$OK" "$BAD"
if [ "$BAD" -gt 0 ]; then
  exit 1
fi
printf '  说明：SSO 用假实现顶替（只做 introspect）。换真 SSO 时唯一要改的是 --sso 的值，\n'
printf '        以及「拿一张票」那一步要真的过一遍 SSO 登录（见 tooling/e2e-ticket.sh）。\n'
exit 0
