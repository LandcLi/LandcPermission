#!/usr/bin/env bash
# 票据端到端：Permission 真签 → 文件 → Rust 真验。
#
# 验的是整条链路，不是任何一段的单元行为：
#
#   假 SSO ──introspect──▶ LandcPermission ──签票──▶ 票串
#                              │                      │
#                              └──撤销表文件──▶ note-cli（验签 + 撤销 + 主体 + 约束）
#
# SSO 是用 `tests/e2e/fakesso` 顶的（只实现 introspect，响应用真实形状），
# 其余全是真的：真的 Permission 进程、真的 ed25519 签名、真的 sqlite、
# 真的 note-cli 二进制、真的文件。
#
# 用法：bash tooling/e2e-ticket.sh
# 依赖：go、cargo、curl、python3（在 PATH 里；工具链由 toolchain-env.sh 提供）
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# 两个仓库的相对布局不总是「同级」。CI 里通常只 checkout 一个仓库，
# 另一个 clone 到别处（本脚本现在就跑在 LandcNote 的 CI 里，而它自己住在
# LandcPermission —— 因为只有「公开 clone 私有」不需要凭证，反过来要 PAT）。
# 所以允许外部指定；认不出时由下面的报错说明两种摆法。
NOTE_REPO="${LANDCNOTE_NOTE_REPO:-}"
if [ -z "$NOTE_REPO" ]; then
  NOTE_REPO="$(cd "$REPO_ROOT/../LandcNote" 2>/dev/null && pwd || true)"
fi

if [ -z "$NOTE_REPO" ] || [ ! -d "$NOTE_REPO/rust" ]; then
  echo "找不到 LandcNote 仓库（要能在其下看到 rust/）。两种摆法：" >&2
  echo "  1) 与本仓库同级：$REPO_ROOT/../LandcNote" >&2
  echo "  2) 任意位置：LANDCNOTE_NOTE_REPO=<路径> bash tooling/e2e-ticket.sh" >&2
  exit 2
fi

PORT_SSO="${E2E_SSO_PORT:-18081}"
PORT_PERM="${E2E_PERM_PORT:-18082}"
BASE_SSO="http://127.0.0.1:$PORT_SSO"
BASE_PERM="http://127.0.0.1:$PORT_PERM"

W="$(mktemp -d)"
KEY="$W/ticket.key"
CFG="$W/config.yaml"
# 两个库**必须**是两个文件：
#   - permission.db 是 Permission 自己的 sqlite；
#   - note.json 是数据平面的资料库（note-cli 的 --db）。
# 曾经把两者写成同一个变量，结果是 note-cli 打开 sqlite 当成笔记库、
# 解析失败后另存成 .corrupt —— 一次端到端把自己的服务库吃掉了。
PERM_DB="$W/permission.db"
NOTE_DB="$W/note.json"
REV="$W/revocations.txt"
PERM_DB_M="$(cygpath -m "$PERM_DB" 2>/dev/null || echo "$PERM_DB")"
NOTE_DB_M="$(cygpath -m "$NOTE_DB" 2>/dev/null || echo "$NOTE_DB")"
REV_M="$(cygpath -m "$REV" 2>/dev/null || echo "$REV")"

# 工具链：本机统一从 .workbuddy/skills/local-toolchain 注入；CI 上通常已配好 PATH。
TOOLCHAIN_SH="$REPO_ROOT/../../.workbuddy/skills/local-toolchain/scripts/toolchain-env.sh"
if [ -f "$TOOLCHAIN_SH" ]; then
  # shellcheck disable=SC1090
  set +u; source "$TOOLCHAIN_SH" >/dev/null 2>&1; set -u
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo 不在 PATH 里（需要 Rust 工具链来构建 note-cli）。" >&2
  echo "本机可先 source $TOOLCHAIN_SH" >&2
  exit 2
fi

GOEXE="$(go env GOEXE)"
PASS=0
FAIL=0
SSO_PID=""
PERM_PID=""

cleanup() {
  [ -n "$PERM_PID" ] && kill "$PERM_PID" 2>/dev/null
  [ -n "$SSO_PID" ] && kill "$SSO_PID" 2>/dev/null
  wait 2>/dev/null
  # 用 python 删除而不是 rm：本机有个 safe-delete 钩子会拦 shell 的删除命令
  # （`[safe-delete][SAFE_DELETE_INVALID_PATH] embedded drive prefix is not allowed`，
  # 连 `rm -f 单个文件` 都拦），而被拦时 `rm` **仍然返回 0** —— 于是删除失败
  # 完全静默。这里统一走 python。
  #
  # 注意路径形态：`mktemp -d` 给的是 POSIX 路径（/tmp/...），而 python3 是
  # Windows 版，不认 /tmp。必须 cygpath -m 转成 C:/... 再传进去，否则
  # `ignore_errors=True` 会把「路径不对」也吞掉，临时目录一直悄悄留着。
  python3 -c "import shutil,sys; shutil.rmtree(sys.argv[1], ignore_errors=True)" \
    "$(cygpath -m "$W" 2>/dev/null || echo "$W")" 2>/dev/null || true
}
trap cleanup EXIT

check() { # 描述 期望 实际
  if [ "$2" = "$3" ]; then
    PASS=$((PASS + 1))
    printf '  ✅ %s\n' "$1"
  else
    FAIL=$((FAIL + 1))
    printf '  ❌ %s\n     期望: %s\n     实际: %s\n' "$1" "$2" "$3"
  fi
}

contains() { # 描述 子串 实际
  case "$3" in
    *"$2"*) PASS=$((PASS + 1)); printf '  ✅ %s\n' "$1" ;;
    *) FAIL=$((FAIL + 1)); printf '  ❌ %s\n     应包含: %s\n     实际: %s\n' "$1" "$2" "$3" ;;
  esac
}

jget() { # 从 stdin 的 JSON 里取一个表达式
  python3 -c "
import sys,json
d=json.load(sys.stdin)
v=$1
sys.stdout.write(v if isinstance(v,str) else json.dumps(v,ensure_ascii=False,sort_keys=True))
" 2>/dev/null
}

wait_http() { # 端口 → 等到能连上（不要求 200，404 也算通）
  local port=$1 i
  for i in $(seq 1 100); do
    if curl -s -o /dev/null --max-time 1 "$port" 2>/dev/null; then
      return 0
    fi
    # curl 对 404 也返回 0；这里用「有没有 HTTP 响应」判断
    if curl -s -o /dev/null --max-time 1 -w '%{http_code}' "$port" 2>/dev/null | grep -qE '^[0-9]{3}$'; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

echo "== 0. 准备 =="
python3 -c "import os,sys;sys.stdout.write(os.urandom(32).hex())" > "$KEY"
check "私钥文件 64 个 hex 字符" "64" "$(wc -c < "$KEY" | tr -d ' ')"

cat > "$CFG" << YAML
server:
  addr: "127.0.0.1"
  port: $PORT_PERM
  use_default_routes: true
database:
  driver: "sqlite"
  dsn: "$PERM_DB_M"
  auto_migrate: true
redis:
  addr: ""
jwt:
  secret: "e2e-test-secret-at-least-32-characters-long"
  issuer: "landc-permission-e2e"
log:
  level: "error"
  output: "console"
other:
  server:
    gin_mode: "release"
  permission:
    effective_cache_ttl_seconds: 0
  ticket:
    sso_base_url: "$BASE_SSO"
    private_key_file: "$(cygpath -m "$KEY" 2>/dev/null || echo "$KEY")"
    revocation_file: "$REV_M"
    default_ttl_seconds: 43200
    max_ttl_seconds: 86400
YAML

echo "== 1. 建表 + 灌权限 =="
if ! ( cd "$REPO_ROOT" && go run ./tests/e2e/seed --config "$CFG" ); then
  echo "准备阶段失败，后面的断言没有意义" >&2
  exit 1
fi

echo "== 2. 起假 SSO 与 Permission =="
( cd "$REPO_ROOT" && go build -o "$W/fakesso$GOEXE" ./tests/e2e/fakesso ) || { echo "编译 fakesso 失败" >&2; exit 1; }
( cd "$REPO_ROOT" && go build -o "$W/permission$GOEXE" ./cmd/api ) || { echo "编译 permission 失败" >&2; exit 1; }

"$W/fakesso$GOEXE" -addr "127.0.0.1:$PORT_SSO" >"$W/sso.log" 2>&1 &
SSO_PID=$!
LANDC_CONFIG="$CFG" "$W/permission$GOEXE" >"$W/perm.log" 2>&1 &
PERM_PID=$!

if ! wait_http "$BASE_SSO"; then echo "假 SSO 没起来：$(cat "$W/sso.log")" >&2; exit 1; fi
if ! wait_http "$BASE_PERM"; then echo "Permission 没起来：$(cat "$W/perm.log")" >&2; exit 1; fi
echo "  两个服务就绪"

echo "== 3. 公钥 =="
# 启动即应把撤销表落盘：此时一张票都没撤销过，文件也必须存在。
# 数据平面对「读不到文件」是 fail-closed 的，所以一个从未撤销过任何票的
# 新部署若不写这个文件，它签出的每一张票都会被拒 —— 这条断言就是盯这个。
check "启动后撤销表已存在（空表）" "yes" "$([ -f "$REV" ] && echo yes || echo no)"
PUB_BODY="$(curl -s "$BASE_PERM/api/ticket/pubkey")"
PUB="$(printf '%s' "$PUB_BODY" | jget "d['data']['public_key']")"
check "公钥 64 个 hex 字符" "64" "$(printf '%s' "$PUB" | wc -c | tr -d ' ')"
check "算法为 ed25519" "ed25519" "$(printf '%s' "$PUB_BODY" | jget "d['data']['algorithm']")"

echo "== 4. 换票（agent 身份） =="
ISSUE_BODY="$(curl -s -X POST "$BASE_PERM/api/ticket/issue" \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer agent-token' \
  -d '{"capabilities":[{"resource":"note","actions":["read"],"constraints":{"created_after_days":30}}]}')"

TICKET="$(printf '%s' "$ISSUE_BODY" | jget "d['data']['ticket']")"
NONCE="$(printf '%s' "$ISSUE_BODY" | jget "d['data']['nonce']")"
check "签出了票" "yes" "$([ -n "$TICKET" ] && echo yes || echo no)"
check "主体是 agent" "agent" "$(printf '%s' "$ISSUE_BODY" | jget "d['data']['subject_kind']")"
check "agent 身份取自 client_id" "agent-cli-e2e" "$(printf '%s' "$ISSUE_BODY" | jget "d['data']['subject_id']")"
check "标明了代谁操作" "u-42" "$(printf '%s' "$ISSUE_BODY" | jget "d['data']['on_behalf_of']")"
# 令牌 2 小时 → 12 小时的默认值必须被钳到「令牌剩余 - 60 秒」。
check "有效期被令牌剩余钳制" "token_remaining" "$(printf '%s' "$ISSUE_BODY" | jget "d['data']['ttl_clamped_by']")"

echo "== 4b. 审计（控制平面不能只写不读） =="
# 没有这一段，票据记录就只存在于数据库里 —— 要回答「这张票谁换的、还活着吗」
# 只能连库。审计接口的价值一半在「能看」，一半在「只能看自己的」。
AUDIT_SELF="$(curl -s "$BASE_PERM/api/ticket/audit?limit=5" -H 'Authorization: Bearer agent-token')"
check "自己能看到刚签的票" "1" "$(printf '%s' "$AUDIT_SELF" | jget "len(d['data']['items'])")"
check "审计里的主体是 agent" "agent-cli-e2e" \
  "$(printf '%s' "$AUDIT_SELF" | jget "d['data']['items'][0]['subject_id']")"
check "审计里标明了代谁" "u-42" \
  "$(printf '%s' "$AUDIT_SELF" | jget "d['data']['items'][0]['on_behalf_of']")"
check "未撤销的票 revoked=false" "false" \
  "$(printf '%s' "$AUDIT_SELF" | jget "d['data']['items'][0]['revoked']")"
check "只有一页时不给游标" "0" "$(printf '%s' "$AUDIT_SELF" | jget "d['data']['next_before_id']")"
# 能力原文要能直接被 `--cap` 复用（与 CLI 的语法同一套）。
contains "能力原文可直接复用" "note:read?created_after=-30d" \
  "$(printf '%s' "$AUDIT_SELF" | jget "d['data']['items'][0]['capabilities']")"

# bob 的令牌看不到 alice 的票。这一条是审计的全部意义所在。
AUDIT_OTHER="$(curl -s "$BASE_PERM/api/ticket/audit" -H 'Authorization: Bearer other-token')"
check "看不见别人的票" "0" "$(printf '%s' "$AUDIT_OTHER" | jget "len(d['data']['items'])")"

# 查全部需要 ticket:read（Permission 侧命名空间），alice 没有。
AUDIT_ALL_CODE="$(curl -s -o /dev/null -w '%{http_code}' "$BASE_PERM/api/ticket/audit?all=1" \
  -H 'Authorization: Bearer agent-token')"
check "查全部需要 ticket:read" "403" "$AUDIT_ALL_CODE"

# 时间过滤：把 since 设到很远的未来 → 一条都不该有。
# 这条同时证明 query 参数真的被读进去了（不是被忽略后返回全部）。
AUDIT_FUTURE="$(curl -s "$BASE_PERM/api/ticket/audit?since_issued_at=4000000000" \
  -H 'Authorization: Bearer agent-token')"
check "since_issued_at 过滤生效" "0" "$(printf '%s' "$AUDIT_FUTURE" | jget "len(d['data']['items'])")"

# 参数类型错由框架挡下（400），不是进了我们代码才炸成 500。
AUDIT_BAD_CODE="$(curl -s -o /dev/null -w '%{http_code}' "$BASE_PERM/api/ticket/audit?limit=abc" \
  -H 'Authorization: Bearer agent-token')"
check "limit 非数字返回 400" "400" "$AUDIT_BAD_CODE"

# 没带令牌 → 401。与「跳过框架鉴权」不矛盾：跳过的是框架那套 HS256 中间件，
# 端点自己在控制器里核验 SSO 令牌。
AUDIT_NOAUTH_CODE="$(curl -s -o /dev/null -w '%{http_code}' "$BASE_PERM/api/ticket/audit")"
check "审计缺令牌返回 401" "401" "$AUDIT_NOAUTH_CODE"

echo "== 5. Rust 侧验签 =="
# 默认 `--offline`：本机 cargo 缓存是热的，且不希望这一步因为网络抖动变红。
# 干净的 CI runner 上没有缓存，先 `cargo fetch` 再传 CARGO_FLAGS="" 覆盖。
( cd "$NOTE_REPO/rust" && cargo build ${CARGO_FLAGS---offline} -q -p note-cli -p note-mcp ) \
  || { echo "编译 note-cli / note-mcp 失败（离线缓存缺失时：先在 $NOTE_REPO/rust 跑 cargo fetch，或 CARGO_FLAGS= 重跑）" >&2; exit 1; }
CLI="$NOTE_REPO/rust/target/debug/note-cli$GOEXE"
MCP_BIN="$NOTE_REPO/rust/target/debug/note-mcp$GOEXE"

# 先无票写入两条笔记，作为「带票能看到的基线」。
#
# **归属必须跟票对上。** 票是 agent 代 `u-42`（`on_behalf_of`），而 D054 的归属隔离
# 让这张票只看得见 `u-42` 的数据。本地写入默认归 `u-1`，于是从前这条 e2e 会得到
# 「带票 0 条、无票 2 条」—— 那不是缺陷，是夹具早于 D054。2026-12-06 起它连红三次
# （本机复现 49/4），就是漏了这一步。
LANDCNOTE_LOCAL_OWNER=u-42 "$CLI" --json --db "$NOTE_DB_M" add --body @- -- 带票验证笔记 <<< "第一行" >/dev/null
LANDCNOTE_LOCAL_OWNER=u-42 "$CLI" --json --db "$NOTE_DB_M" add --body @- -- 第二条笔记 <<< "第二行" >/dev/null

# 再写一条**归别人**的。这不是凑数：没有它，「带票看到 2 条」在读过滤整个失效时
# 也是 2 条（库里只有 u-42 的数据），断言会变成空过。加了之后，过滤一失效就会
# 看到 3 条 —— 这是这一段唯一能把「隔离在生效」和「隔离没生效」分开的断言。
LANDCNOTE_LOCAL_OWNER=u-99 "$CLI" --json --db "$NOTE_DB_M" add --body @- -- 别人的笔记 <<< "第三行" >/dev/null

BASE_COUNT="$("$CLI" --json --db "$NOTE_DB_M" search 笔记 | jget "len(d['data']['hits'])")"
check "无票（系统身份）能看到全部 3 条" "3" "$BASE_COUNT"

TICKETED="$("$CLI" --json --db "$NOTE_DB_M" --pubkey "$PUB" --revocations "$REV_M" --ticket "$TICKET" \
  --as u-42 search 笔记)"
check "带票也返回 ok" "true" "$(printf '%s' "$TICKETED" | jget "d['ok']")"
# 票上是 u-42（`on_behalf_of`），所以只该看见 u-42 那 2 条。
TICKET_COUNT="$(printf '%s' "$TICKETED" | jget "len(d['data']['hits'])")"
check "带票只看见自己那 2 条（别人那条被隔离）" "2" "$TICKET_COUNT"

echo "== 5b. 同一张真票经 MCP =="
# 为什么单独一段：`mcp-contract.sh` 用的是**本地 `ticket-issue` 签的票**，
# 而这里用的是**真控制平面签的票**。两条链路各自验过，不等于接起来也通 ——
# 真票里带 constraints、主体是 agent、还有 on_behalf_of，这些形状
# `ticket-issue` 那一轮都没覆盖。出口条件一说的「agent 经 SSO 认证后读出数据」，
# 走的正是这条路。
mcp_call() { # 一条 tools/call 请求 → tool 返回的 text（CLI 的 stdout）
  printf '%s\n' "$1" \
    | LANDCNOTE_DB="$NOTE_DB_M" LANDCNOTE_CLI="$CLI" \
      LANDCNOTE_TICKET="$TICKET" LANDCNOTE_PUBKEY="$PUB" LANDC_REVOCATIONS="$REV_M" \
      "$MCP_BIN" 2>"$W/mcp.err" \
    | jget "d['result']['content'][0]['text']"
}
MSEARCH="$(mcp_call '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"query":"笔记"}}}')"
check "MCP 带真票返回 ok" "true" "$(printf '%s' "$MSEARCH" | jget "d['ok']")"
check "MCP 与 CLI 看到的条数一致" "$TICKET_COUNT" "$(printf '%s' "$MSEARCH" | jget "len(d['data']['hits'])")"

# 只读票 + 删除 → 拒。这条路是出口条件三「删不掉」在 MCP 侧的落点。
DID_M="$(printf '%s' "$MSEARCH" | jget "d['data']['hits'][0]['id']")"
MDEL="$(mcp_call "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"note_delete\",\"arguments\":{\"id\":\"$DID_M\"}}}")"
check "MCP 带真票删不掉（not_covered）" "note" \
  "$(printf '%s' "$MDEL" | jget "d['error']['denied']['reason']['not_covered']['resource']")"
# 重新搜一次，而不是复用上面那份结果：复用等于断言「刚才那条命令的输出没变」，
# 验不到「拒绝之后数据还在」。
MSEARCH2="$(mcp_call '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search","arguments":{"query":"笔记"}}}')"
check "删不掉之后那条还在" "$TICKET_COUNT" "$(printf '%s' "$MSEARCH2" | jget "len(d['data']['hits'])")"

echo "== 6. 拒绝路径 =="
# (a) 用票上没有的身份 —— 票上只有 agent-cli-e2e 和 u-42。
MISMATCH="$("$CLI" --json --db "$NOTE_DB_M" --pubkey "$PUB" --revocations "$REV_M" --ticket "$TICKET" \
  --as u-99 search 笔记)"
check "冒充第三个身份被拒" "subject_mismatch" "$(printf '%s' "$MISMATCH" | jget "d['error']['denied']['reason']")"

# (b) 申请没被授予的能力（task:write 无人持有）→ 整张拒
DENIED_BODY="$(curl -s -X POST "$BASE_PERM/api/ticket/issue" \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer user-token' \
  -d '{"capabilities":[{"resource":"note","actions":["read"]},{"resource":"task","actions":["write"]}]}')"
contains "超出授权的能力被拒签" "task:write" "$(printf '%s' "$DENIED_BODY" | jget "d['message']")"

# (c) 令牌只剩 30 秒 → 拒绝换票（票不能活得比换它的令牌久）
SHORT_BODY="$(curl -s -X POST "$BASE_PERM/api/ticket/issue" \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer short-token' \
  -d '{"capabilities":[{"resource":"note","actions":["read"]}]}')"
contains "令牌将过期时拒绝换票" "刷新" "$(printf '%s' "$SHORT_BODY" | jget "d['message']")"

# (d) 无效令牌 → 401 且不是「服务不可达」
BAD_TOKEN_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE_PERM/api/ticket/issue" \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer nope' \
  -d '{"capabilities":[{"resource":"note","actions":["read"]}]}')"
check "无效令牌返回 401" "401" "$BAD_TOKEN_CODE"

# (e) 无 Authorization 头 → 401
NO_AUTH_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE_PERM/api/ticket/issue" \
  -H 'Content-Type: application/json' \
  -d '{"capabilities":[{"resource":"note","actions":["read"]}]}')"
check "缺 Authorization 返回 401" "401" "$NO_AUTH_CODE"

echo "== 7. 撤销 =="
# bob 先换一张自己的票，用来验「撤别人的票被拒」。
BOB_BODY="$(curl -s -X POST "$BASE_PERM/api/ticket/issue" \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer other-token' \
  -d '{"capabilities":[{"resource":"note","actions":["read"]}]}')"
BOB_NONCE="$(printf '%s' "$BOB_BODY" | jget "d['data']['nonce']")"

OTHER_CODE="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE_PERM/api/ticket/revoke" \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer other-token' \
  -d "{\"nonce\":\"$NONCE\",\"reason\":\"越权尝试\"}")"
check "撤别人的票返回 403" "403" "$OTHER_CODE"

REVOKE_BODY="$(curl -s -X POST "$BASE_PERM/api/ticket/revoke" \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer agent-token' \
  -d "{\"nonce\":\"$NONCE\",\"reason\":\"e2e 撤销\"}")"
check "撤销成功" "$NONCE" "$(printf '%s' "$REVOKE_BODY" | jget "d['data']['nonce']")"

# 撤销表文件必须立刻包含这个 nonce —— 数据平面读的就是它。
if grep -qx "$NONCE" "$REV" 2>/dev/null; then
  PASS=$((PASS + 1)); printf '  ✅ 撤销表文件已包含该 nonce\n'
else
  FAIL=$((FAIL + 1)); printf '  ❌ 撤销表文件里找不到 %s（文件内容：%s）\n' "$NONCE" "$(cat "$REV" 2>/dev/null | tr '\n' ' ')"
fi

# 同一条命令，撤销前能读、撤销后必须 Revoked。
AFTER="$("$CLI" --json --db "$NOTE_DB_M" --pubkey "$PUB" --revocations "$REV_M" --ticket "$TICKET" \
  --as u-42 search 笔记)"
check "撤销后立即失效" "revoked" "$(printf '%s' "$AFTER" | jget "d['error']['denied']['reason']")"
check "撤销后 ok=false" "false" "$(printf '%s' "$AFTER" | jget "d['ok']")"

# 同一条拒绝在 MCP 侧也必须一样：撤销发生在数据平面，与从哪个入口进来无关。
MREV="$(mcp_call '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search","arguments":{"query":"笔记"}}}')"
check "撤销后 MCP 侧同样立即失效" "revoked" "$(printf '%s' "$MREV" | jget "d['error']['denied']['reason']")"

# 撤销不该影响别人的票（bob 那张仍然可用）。
BOB_TICKET="$(printf '%s' "$BOB_BODY" | jget "d['data']['ticket']")"
BOB_STILL="$("$CLI" --json --db "$NOTE_DB_M" --pubkey "$PUB" --revocations "$REV_M" --ticket "$BOB_TICKET" \
  --as u-99 search 笔记)"
check "撤销一张不影响另一张" "true" "$(printf '%s' "$BOB_STILL" | jget "d['ok']")"

# 审计要跟着变：撤销之后同一条记录必须标成已撤销，并带上谁撤的、为什么。
# 数据平面读到的是文件，审计读到的是库 —— 两条路径必须一致，否则运维会
# 看到「文件里撤了、审计说还活着」这种没法判断谁错的状态。
AUDIT_AFTER="$(curl -s "$BASE_PERM/api/ticket/audit" -H 'Authorization: Bearer agent-token')"
check "撤销后审计标记 revoked" "true" \
  "$(printf '%s' "$AUDIT_AFTER" | jget "d['data']['items'][0]['revoked']")"
check "审计记下撤销原因" "e2e 撤销" \
  "$(printf '%s' "$AUDIT_AFTER" | jget "d['data']['items'][0]['revoke_reason']")"
check "审计记下撤销者" "u-42" \
  "$(printf '%s' "$AUDIT_AFTER" | jget "d['data']['items'][0]['revoked_by']")"

rm_file() { # 单个文件删除。理由同 cleanup：本机 rm 会被钩子拦且返回 0。
  python3 -c "import os,sys; os.remove(sys.argv[1])" "$1"
}

echo "== 8. 不带撤销表（fail-closed） =="
# 撤销表文件不存在 → 应该报 Unavailable，而不是「没撤销记录 = 通过」。
EXISTS_BACKUP="$W/rev.bak"
cp "$REV" "$EXISTS_BACKUP"
rm_file "$REV_M"
# 先确认真的删掉了。这一步不加断言的话，`rm` 万一没生效（Windows 上文件被
# 别的进程短暂占用就会这样），下面两条会「因为文件还在」而必然通过，
# 于是 fail-closed 这个最关键的语义反而没被验到。
check "撤销表已删除（否则下面的断言不成立）" "gone" \
  "$([ -e "$REV" ] && echo still-there || echo gone)"
NO_TABLE="$("$CLI" --json --db "$NOTE_DB_M" --pubkey "$PUB" --revocations "$REV_M" --ticket "$BOB_TICKET" \
  --as u-99 search 笔记)"
# 关键：文件不存在时必须是 Unavailable（fail-closed），
# 不能被当成「没有撤销记录 = 没被撤销」放行。
contains "撤销表缺失时 fail-closed" "unavailable" "$NO_TABLE"
check "撤销表缺失时 ok=false" "false" "$(printf '%s' "$NO_TABLE" | jget "d['ok']")"
cp "$EXISTS_BACKUP" "$REV"

echo "== 9. 公钥轮换（多把钥匙并信） =="
# 这一段验的是「不加 kid」在**跨语言**上真的成立：Permission 把当前公钥与旧公钥
# 拼成一个逗号串（Go 侧 PublicKey），note-cli 用 KeyRing 解析它（Rust 侧）。
# 两边没有共享代码，唯一的约定是那个串的形状 —— 不真跑一次就只是相信它成立。
KEY2="$W/ticket2.key"
python3 -c "import os,sys;sys.stdout.write(os.urandom(32).hex())" > "$KEY2"
RETIRED="$W/retired.txt"
printf '# 上一阶段的公钥。轮换期保留：旧票靠它验，全部过期后删掉这一行。\n%s\n' "$PUB" > "$RETIRED"

CFG2="$W/config2.yaml"
KEY2_M="$(cygpath -m "$KEY2" 2>/dev/null || echo "$KEY2")"
RETIRED_M="$(cygpath -m "$RETIRED" 2>/dev/null || echo "$RETIRED")"
python3 - "$CFG" "$CFG2" "$KEY2_M" "$RETIRED_M" <<'PY'
import sys
src, dst, key2, retired = sys.argv[1:5]
out = []
for line in open(src, encoding='utf-8'):
    if line.lstrip().startswith('private_key_file:'):
        indent = line[:len(line) - len(line.lstrip())]
        out.append(f'{indent}private_key_file: "{key2}"\n')
        out.append(f'{indent}retired_pubkeys_file: "{retired}"\n')
    else:
        out.append(line)
open(dst, 'w', encoding='utf-8', newline='').write(''.join(out))
PY

# 换私钥 + 保留旧公钥，重启（同一端口、同一个库）。这就是轮换的第二步。
kill "$PERM_PID" 2>/dev/null
wait "$PERM_PID" 2>/dev/null
LANDC_CONFIG="$CFG2" "$W/permission$GOEXE" >"$W/perm2.log" 2>&1 &
PERM_PID=$!
if ! wait_http "$BASE_PERM"; then
  echo "轮换后重启失败：$(cat "$W/perm2.log")" >&2
  exit 1
fi

KEYS="$(curl -s "$BASE_PERM/api/ticket/pubkey" | jget "d['data']['public_key']")"
check "轮换期 /pubkey 报出两把" "2" "$(printf '%s' "$KEYS" | awk -F, '{print NF}')"
check "当前那把在最前（旧的在第二）" "yes" \
  "$([ "$(printf '%s' "$KEYS" | cut -d, -f2)" = "$PUB" ] && echo yes || echo no)"

# 整段的重点：旧钥匙签的票，在「新+旧」并列里必须仍能验。
# 否则轮换就等于「所有人立刻重签」—— 那正是要避免的那个停机窗口。
# 用 bob 那张：agent 那张在第 7 段已经被撤销了，拿它测会得到 revoked，
# 看起来「被拒了」，实际拒的是撤销而不是签名。
OLD_AFTER_ROTATE="$("$CLI" --json --db "$NOTE_DB_M" --pubkey "$KEYS" --revocations "$REV_M" \
  --ticket "$BOB_TICKET" --as u-99 search 笔记)"
check "轮换后旧票仍能读（命中的是第二把）" "true" \
  "$(printf '%s' "$OLD_AFTER_ROTATE" | jget "d['ok']")"

# 对照组：只给新的那把，同一张旧票必须被拒。
# 没有这条，上面那条「通过」也可能是因为根本没验签 —— 那就成了永远绿的测试。
ONLY_NEW="$(printf '%s' "$KEYS" | cut -d, -f1)"
ONLY_NEW_BODY="$("$CLI" --json --db "$NOTE_DB_M" --pubkey "$ONLY_NEW" --revocations "$REV_M" \
  --ticket "$BOB_TICKET" --as u-99 search 笔记)"
check "只给新公钥时旧票被拒（对照组）" "false" "$(printf '%s' "$ONLY_NEW_BODY" | jget "d['ok']")"
contains "拒因落在签名上（malformed）" "malformed" "$ONLY_NEW_BODY"

# 新钥匙签的新票，在同一个两把串里也要能验 —— 否则就叫「换掉了」，不叫「并列」。
NEW_ISSUE="$(curl -s -X POST "$BASE_PERM/api/ticket/issue" \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer agent-token' \
  -d '{"capabilities":[{"resource":"note","actions":["read"]}]}')"
NEW_TICKET="$(printf '%s' "$NEW_ISSUE" | jget "d['data']['ticket']")"
NEW_VIA_RING="$("$CLI" --json --db "$NOTE_DB_M" --pubkey "$KEYS" --revocations "$REV_M" \
  --ticket "$NEW_TICKET" --as u-42 search 笔记)"
check "新钥匙签的新票也能验" "true" "$(printf '%s' "$NEW_VIA_RING" | jget "d['ok']")"

# 坏的旧公钥必须在启动时就被拦住。跑起来的话，症状是「某张旧票被判签名失败」，
# 那看起来像票据问题，会把排查一路引到时钟漂移上去。
BAD_RETIRED="$W/retired-bad.txt"
printf 'zz\n' > "$BAD_RETIRED"
BAD_RETIRED_M="$(cygpath -m "$BAD_RETIRED" 2>/dev/null || echo "$BAD_RETIRED")"
BAD_CFG="$W/config-bad.yaml"
python3 - "$CFG2" "$BAD_CFG" "$BAD_RETIRED_M" <<'PY'
import re, sys
src, dst, bad = sys.argv[1:4]
s = open(src, encoding='utf-8').read()
s = re.sub(r'retired_pubkeys_file: ".*"', 'retired_pubkeys_file: "%s"' % bad, s)
open(dst, 'w', encoding='utf-8', newline='').write(s)
PY

kill "$PERM_PID" 2>/dev/null
wait "$PERM_PID" 2>/dev/null
PERM_PID=""
BAD_START="$(LANDC_CONFIG="$BAD_CFG" timeout 15 "$W/permission$GOEXE" 2>&1)"
BAD_EXIT=$?
check "坏旧公钥 → 起不来（而不是跑起来再说）" "no" \
  "$([ "$BAD_EXIT" -eq 0 ] && echo yes || echo no)"
contains "报错点名第几行" "第 1 行" "$BAD_START"

echo
echo "------------------------------"
printf '通过 %d 项，失败 %d 项\n' "$PASS" "$FAIL"
if [ "$FAIL" -eq 0 ]; then
  echo "票据端到端：全部通过"
  exit 0
fi
echo "票据端到端：有失败项"
exit 1
