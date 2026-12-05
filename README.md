# LandcPermission

基于 RBAC 模型的权限管理系统，提供角色管理、权限管理、用户-角色绑定、权限校验等功能，支持组织架构驱动的自动授权。**支持多种权限模型扩展（RBAC、ABAC、ACL）**。

## 功能特性

### 角色管理
- 角色 CRUD（唯一 code 约束）
- 角色启用/禁用

### 权限管理
- 权限 CRUD（resource + action 模型）
- 支持资源通配符匹配（如 `user.*` 匹配 `user.profile`）
- 支持 action 通配符（`admin` 和 `*` 匹配所有操作）

### 授权绑定
- 角色-权限绑定（assign/revoke）
- 用户-角色绑定（assign/revoke）
- **用户直接权限**：绕过角色直接把权限授予某个用户，支持设置过期时间与授权原因
- 查询用户的所有角色和有效权限

### 管理动作审计
- 每次管理请求自动留痕（谁 / 何时 / 哪个端点 / 成没成 / 请求体），表 `manage_audits`
- **被拒的越权尝试也记**；无身份的请求不记（防灌表）
- 按路径前缀在中间件里记，新增管理端点无需改代码即自动被覆盖
- 查询端点 `GET /api/permission/audit/list`（只认 GET，参数走 query），支持按人、按端点、只看被拒、游标翻页

### 用户直接权限

角色是「批量授权」的抽象，但总有几类场景套不进角色模型：

- **应急授权**：线上故障时临时给运维开一个写权限，事后自动失效
- **外部协作**：外包/顾问只做一件事，不值得为它建一个角色
- **例外处理**：某人比其角色多一项权限，但不应影响同角色的其他人

`user_permissions` 表承载这类定向授权。最终有效权限的合成规则：

```
有效权限 = 角色权限（含组织继承） ∪ 未过期的直接权限
```

- `expire_at` 为 `NULL` 表示永久有效；非空且已过期时在**校验阶段**被过滤，
  正确性不依赖任何后台清理任务
- 重复授予同一权限是幂等操作，会刷新过期时间与授权原因
- 授权记录保留 `reason` 字段，便于事后审计「这次提权是谁批的、为什么」

### 权限校验
- `CheckPermission(userID, resource, action)` — 一行代码完成权限校验
- `CheckPermissionWithContext(ctx)` — 支持多种权限模型的扩展校验
- 聚合直接分配的角色 + 组织继承的角色 + 未过期的直接权限
- 通配符资源匹配

### 多权限模型支持
- **RBAC**（默认）：基于角色的访问控制
- **ABAC**：基于属性的访问控制（用户属性、资源属性、环境属性）
- **ACL**：访问控制列表
- 通过 DI 机制可灵活切换和扩展权限模型

### 组织驱动授权（可选）
- 通过 `OrgRoleProvider` 接口对接 LandcOrg，自动聚合用户从部门/岗位继承的角色
- 未注册 Provider 时仅使用直接分配的角色（向后兼容，默认关闭）

启用方式：在配置文件里填 `other.org_service.base_url`，服务启动时会自动注入
`integration/orgrole` 的远程适配器：

```yaml
other:
  org_service:
    base_url: "http://127.0.0.1:8083"   # LandcOrg 地址
```

有效权限的完整口径：

```
有效权限 = 直接分配角色的权限 ∪ 组织继承角色的权限 ∪ 未过期直接权限
```

设计要点：
- Permission 不依赖 LandcOrg 的代码，两者通过 HTTP 契约解耦，可独立发布
- 路由契约由 `meta.Meta` 声明（`/api/org-role/get-user-inherited-roles`），
  由 `tests/sqlite/org_provider_test.go` 的假服务端守住一致性
- 查询超时 3 秒；LandcOrg 不可用时自动降级为只用直接角色与直接权限，
  权限判定不报错、不阻塞

## 技术栈

- **框架**：`github.com/LandcLi/landc-go/frame`（配置 / DB / 缓存 / JWT / DI / Web / 健康检查）
- **Web**：Gin；路由由 `meta.Meta` 标签声明，框架自动注册
- **数据库**：SQLite（默认，纯 Go 驱动，零外部依赖）或 MySQL（生产）
- **缓存**：Redis（可选，缺失时自动降级为进程内 LRU）
- **日志**：`landc-go/log`

## 项目结构

```
LandcPermission/
├── api/                        接口定义（请求/响应 + meta 路由标签）
│   ├── permission/             权限管理（含角色绑定、用户绑定、权限校验）
│   └── role/                   角色管理
├── dao/                        数据访问接口
├── internal/                   内部实现（可通过 DI Override 替换）
│   ├── controller/
│   ├── dao_impl/
│   └── service_impl/
├── model/                      数据模型（Role / Permission / RolePermission / UserRole）
├── sdk/                        HTTP SDK（远程调用）
├── service/                    服务接口
├── sqls/                       MySQL 初始化脚本
├── tests/sqlite/               SQLite 端到端冒烟
├── utility/                    配置 / DB / 日志
├── cmd/api/main.go             独立运行入口
└── LandcPermission.go          库入口（InitDefault / InitWithConfig / RegisterHandlers）
```

## 快速开始

### 1. 准备配置并启动

```bash
cp config.example.yaml config.yaml
go run ./cmd/api
```

默认使用 SQLite，首次启动自动在 `data/landc_permission.db` 建表
（`database.auto_migrate: true`），无需 MySQL / Redis。

配置路径默认是**当前工作目录**下的 `config.yaml`；要放别处用环境变量
`LANDC_CONFIG=<路径>` 指定（`data/landc_permission.db` 这类相对路径仍按工作目录算）。

> **这段只能起一个「不签票」的服务。** `config.example.yaml` 里的 `other.ticket`
> 整段是注释，直接 `cp` 过来的配置**没有** `sso_base_url` / `private_key_file`，
> 于是 `/api/ticket/issue` 会返回 503。要签票先按「接入一个新应用」那节配好这一段，
> 或直接用 `tooling/deploy-local.sh`（它一次生成密钥、写配置、起服务并打印数据平面的 env）。

```bash
curl http://127.0.0.1:8082/health
```

> **端口有两个默认值，别混。** 本文所有示例用 `8082`，那是 `config.example.yaml` 里的
> `server.port`。用 `tooling/deploy-local.sh` 起服务时它的默认端口是 **8080**，脚本会打印
> `BASE=http://127.0.0.1:8080`，照那个改，或加 `--port 8082` 与本文对齐。

创建角色：

```bash
curl -X POST http://127.0.0.1:8082/api/role/create \
  -H 'Content-Type: application/json' \
  -d '{"name":"管理员","code":"admin","description":"默认管理员角色"}'
```

### 2. 切换到 MySQL（生产）

```yaml
database:
  driver: "mysql"
  dsn: "root:password@tcp(127.0.0.1:3306)/landc_permission?charset=utf8mb4&parseTime=True&loc=Local"
  auto_migrate: false
```

```bash
mysql -u root -p < sqls/init.sql
```

### 3. 嵌入到其他系统（库模式）

```go
// 方式一：挂到宿主已有的 gin 引擎（不自带中间件链，由宿主决定）
if err := landcpermission.RegisterHandlers(ginEngine); err != nil {
    return err
}

// 方式二：连配置与中间件一起装配（使用独立 Server）
server, err := landcpermission.InitDefault("config.yaml")

// 方式三：用显式配置 + 已有 gin 引擎
landcpermission.InitWithConfigAndGin(permCfg, ginEngine)
```

库模式只注册控制器，不会创建 engine、不会调用 `Run`，宿主可继续追加自有路由。

### 4. Docker 部署

```bash
docker build -t landc-permission:0.2.1 .

docker run -d --name landc-permission \
  -p 8082:8082 \
  -v "$(pwd)/data:/app/data" \
  landc-permission:0.2.1
```

镜像要点：

- 多阶段构建，产物是 `CGO_ENABLED=0` 静态二进制（纯 Go SQLite 驱动，运行阶段无需 gcc）
- 以非 root 用户 `app` 运行，`/app/data` 与 `/app/logs` 已预建并授权
- 内置 `HEALTHCHECK` 打 `/health`，可直接被 compose / k8s 探活
- 时区固定 `Asia/Shanghai`（`tzdata` 已安装）——权限的 `expire_at` 是绝对时间，
  缺时区库会导致过期判断偏移

挂载 `data/` 是关键：不挂载时容器重建会丢掉 SQLite 库。


## 接入一个新应用（从零到读数据）

这一节写给**第一次接这套底座的人**。它假设你只读过这一节，没读过源码。

接入分两方，别混在一起：

| 谁做 | 做什么 | 频率 |
|---|---|---|
| 运维 / 管理员 | 建权限、给某个人授权 | 一次性（改权限时才来） |
| 应用 | 拿令牌 → 取公钥 → 换票 → 用票读数据 | 每次启动 / 每张票 |

### 没有 SSO 时：先起一个假 SSO（只在本地试跑需要）

本仓库自带一个只有 `/auth/introspect` 的假 SSO，路径 `tests/e2e/fakesso`。
默认的 `config.example.yaml` 指向真 SSO（`127.0.0.1:8081`），本机没有它时管理接口返回
`50002`（HTTP 503，不是 401 也不是权限不足）、换票接口返回 `50300`，消息里会带上
`dial tcp ... connection refused` 这类原文。

```bash
# 在 LandcPermission 仓库根目录，前台起（另开一个终端做后面的步骤）
go run ./tests/e2e/fakesso -addr 127.0.0.1:18081
```

它认三个**硬编码**令牌，没有别的：

| 令牌 | 自省结果 | 用途 |
|---|---|---|
| `user-token` | user 42 / alice，无 `client_id` | 票上记 `kind=user` |
| `agent-token` | user 42 / alice + `client_id=cli-e2e` | 票上记 `kind=agent`（接入应用走这条） |
| `other-token` | user 99 / bob | 验「撤掉别人的票」「冒充」这类用例 |

未知令牌返回 `active=false`（OAuth2 规范如此，是 200 不是 401）—— 令牌写错时看到的是
「未授权」而不是「令牌不存在」，别急着怀疑服务。

把两处配置指向它（`admin_user_ids` 必须是假 SSO 令牌解析出的那个 user）：

```yaml
other:
  ticket:
    sso_base_url: "http://127.0.0.1:18081"
    private_key_file: "./keys/note-ticket.key"     # 生成方式见下面第 5 条
    revocation_file: "./data/note-ticket-revocations.txt"
  security:
    sso_base_url: "http://127.0.0.1:18081"
    admin_user_ids: [42]
```

之后本文所有 `TOKEN` 填 `agent-token`（或 `user-token`）。**换回真 SSO 时这两段都要改回去**，
`admin_user_ids` 也要换成真 SSO 里的 user_id。

### 第 0 步（运维）：建权限 + 授权

管理接口认的是 **SSO 令牌**，不是本服务的令牌。所以先要有一个管理员：

1. 在 `config.yaml` 的 `other.security.admin_user_ids` 里写上你的 SSO `user_id`，
   重启服务（这一项只用于**引导**，见配置样例里的说明）；
2. 用 SSO 登录拿到令牌，调管理接口：

```bash
PERM=http://127.0.0.1:8082
TOKEN=<你的 SSO 访问令牌>

# 建一条权限：note:read
curl -X POST $PERM/api/permission/create \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"读取笔记","code":"note:read","resource":"note","action":"read"}'
# → {"code":10000,"data":{"id":1,...}}

# 授给要用的那个人（这里 user_id=42）
curl -X POST $PERM/api/permission/grant-direct \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"user_id":42,"grants":[{"permission_id":1,"reason":"接入"}]}'
# → {"code":10000,"data":{"success":true}}
```

授权之后建议把 `admin_user_ids` 清空（改为给管理员授 `permission:manage`），
让「谁是管理员」变成库里可审计的数据 —— 名单只是让第一次授权成为可能。

### 第 1~4 步（应用）：四次调用

> **数据平面在哪**：`note-cli` 属于 LandcNote，在它的 `rust/` 目录下。
> 构建：`cd LandcNote/rust && cargo build -p note-cli`，产物在 `rust/target/debug/note-cli`
> （Windows 上是 `note-cli.exe`）。
>
> 2026-12-05 之前 `main` 只有 Flutter 端、**没有 `rust/`**，按默认分支 clone 的人会在
> 「准备 note-cli」这一步直接卡住，且报错（找不到文件）不会把人引向「换分支」。
> 现在 `main` 已快进到开发线同一提交，两条分支都能用（`feat/rust-core` 仍在）。

```bash
# 1 令牌：走 SSO 登录拿，形如 Authorization: Bearer <token>
#   本地没有 SSO 实例时：用 tooling/onboard-drill.sh 起的假 SSO（tests/e2e/fakesso），
#   令牌用它的 agent-token，并让 --admin-ids 指向该令牌解析出的 user。
# 2 公钥（不需要鉴权，谁都能取）
curl $PERM/api/ticket/pubkey
# → 字段是 data.public_key（64 hex）+ data.algorithm="ed25519"

# 3 换票：capabilities 不能超出第 0 步授过的范围，否则整张拒签（40300）
curl -X POST $PERM/api/ticket/issue \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"capabilities":[{"resource":"note","actions":["read"]}],"ttl_seconds":3600}'

# 4 用票读数据（数据平面，note-cli 是数据平面的客户端）
note-cli search "关键词" --ticket <票> --pubkey <公钥> --revocations <撤销表文件>
```

**空库先造数据，否则第 4 步一定没结果。** 数据平面读的是本地笔记库，全新环境里它是空的，
`search` 只会返回空数组 —— 看起来像「票没生效」。造数据要么用不带票的本地方式
（单机语义，`note-cli add "测试笔记" --db <库文件>`，不需要票），要么换一张带 `note:write`
的票（`capabilities: [{"resource":"note","actions":["write"]}]`，且第 0 步的授权范围要覆盖它）。

**第 3 步的 `actions` 是数组，不是 `action`。** 权限定义（第 0 步）用的是单数
`"action":"read"`，票的 capabilities 用的是复数 `"actions":["read"]` —— 把前者的形状
抄到后者会被拒：`40001 票据请求不合法: capabilities[0].actions 不能为空`。

完整可运行版本见 `examples/minimal-app/main.go`——**只有标准库，零依赖**。
那是刻意为之：如果接入需要先理解一套 SDK，「一天接完」就不成立。

### 五个会绊住你的地方

1. **两个平面的封套不一样。** 控制平面（本服务）是 `{code, data}`，`code=10000`
   表示成功（不是 `0`）；数据平面（note-cli / 数据服务）是 `{ok, data}`。
   按 `code==0` 判成功会把「全红」看成「全绿」。
2. **公钥要单独取。** 它不在换票的响应里，`GET /api/ticket/pubkey`（字段 `data.public_key`）。
   写成 `/publickey` 会得到 401 —— 那个路径不存在，但被鉴权中间件先拦了，
   看起来像「令牌不对」，实际是路径不对。
3. **票的有效期会被令牌钳制。** 你申请 12 小时、令牌只剩 30 分钟，票就只有 30 分钟。
   请求超了上限会被钳制并在响应里说明，不会报错。
4. **撤销表是文件，而且对 `note-cli` 是必填的。** 带 `--ticket` 就必须同时给
   `--revocations <文件>` 或设 `LANDC_REVOCATIONS`：数据平面**不猜默认路径**（猜错等于
   放行），所以不给会直接报 usage 错误。跨机部署时要确保这份文件可读，否则数据平面
   fail-closed，所有票都被拒（看起来像「签票坏了」）。
   **撤销表由谁生成**：控制平面把库里的撤销记录全量写成这个文件，启动时写一次、
   每次撤销再重写一次。它**是异步的**：`/health` 通了之后文件才出现（本机实测晚
   约 0.2 秒，记录多时更久），启动瞬间 `ls` 看不到不代表没生成。只有
   `deploy-local.sh` 会打印这个路径，手工 `go run` 得从
   `other.ticket.revocation_file` 看。
5. **私钥从哪来。** `other.ticket.private_key_file` 要的是 **32 字节 seed 的 hex（64 字符）**，
   用 `cargo run -p ticket-issue -- keygen --out ./keys/note-ticket.key` 生成
   （`ticket-issue` 在 LandcNote 的 `rust/` 下）；`deploy-local.sh` 会自动做这一步并复用已有私钥
   —— 换私钥等于旧票全废，所以它不会「再跑一次就换一把」。

### 错误码对照

| 码 | 含义 | 该做什么 |
|---|---|---|
| 40001 | 请求体不合法（如 `capabilities[0].actions` 为空） | 按上面「第 1~4 步」的形状改：`actions` 是数组，不是 `action` |
| 40100 | 未授权（管理接口） | 令牌无效或过期，重新登录 |
| 40300 | 禁止 / 申请的能力超出授权 | 管理接口：找管理员授权；换票：确认 `capabilities` 在已授范围内 |
| 50002 | 依赖服务不可达（管理接口，自省失败） | 找运维，不是权限问题；消息里有 `connection refused` 就说明 SSO 没起 |
| 50300 | 签票不可用。两种情形共用这个码，看消息分：SSO 不可达（可重试）／「票据能力未启用」（`other.ticket` 没配，要改配置） | 先看消息判断，别一律当配置错 |

**这张表有 CI 守着。** `tooling/check-doc-contract.py` 把本文件里的端点、HTTP 方法、
错误码、JSON 字段名与代码逐项比对，不一致就让 `lint` job 红。它就是为了挡「改了代码
忘了改文档」—— 那种错不会让任何测试变红，只会让外部开发者照抄失败。

## 使用 SDK（远程调用模式）

```go
import (
    "github.com/LandcLi/LandcPermission/api/permission"
    "github.com/LandcLi/LandcPermission/sdk"
)

// 注册远程实现
permission.PermissionGateway.Override(
    sdk.NewRemotePermissionController("http://permission-service:8082"),
)

// 使用方式与本地完全一致
ctrl := permission.GetPermissionController()
resp, err := ctrl.CheckPermission(ctx, &v1.CheckPermissionRequest{
    UserID:   1,
    Resource: "user.profile",
    Action:   "write",
})
fmt.Println(resp.Allowed) // true or false
```

## API 接口

### 角色接口

| 接口 | 路径 | 描述 |
|------|------|------|
| CreateRole | POST /api/role/create | 创建角色 |
| UpdateRole | POST /api/role/update | 更新角色 |
| DeleteRole | POST /api/role/delete | 删除角色 |
| GetRole | POST /api/role/get | 获取角色详情 |
| ListRoles | POST /api/role/list | 角色列表（分页） |

### 权限接口

| 接口 | 路径 | 描述 |
|------|------|------|
| CreatePermission | POST /api/permission/create | 创建权限 |
| UpdatePermission | POST /api/permission/update | 更新权限 |
| DeletePermission | POST /api/permission/delete | 删除权限 |
| GetPermission | POST /api/permission/get | 获取权限详情 |
| ListPermissions | POST /api/permission/list | 权限列表（分页） |
| AssignPermissions | POST /api/permission/assign-to-role | 给角色分配权限 |
| RevokePermissions | POST /api/permission/revoke-from-role | 撤销角色权限 |
| GetRolePermissions | POST /api/permission/get-role-permissions | 获取角色的所有权限 |
| AssignRoles | POST /api/permission/assign-roles | 给用户分配角色 |
| RevokeRoles | POST /api/permission/revoke-roles | 撤销用户角色 |
| GetUserRoles | POST /api/permission/get-user-roles | 获取用户的所有角色 |
| GetUserPermissions | POST /api/permission/get-user-permissions | 获取用户的有效权限 |
| GrantUserPermissions | POST /api/permission/grant-direct | 授予用户直接权限（可设过期时间） |
| RevokeUserPermissions | POST /api/permission/revoke-direct | 撤销用户直接权限 |
| GetUserDirectPermissions | POST /api/permission/get-direct | 查询用户直接授权记录 |
| GetUserEffectivePermissions | POST /api/permission/get-effective | 查询用户最终有效权限（角色 ∪ 直接） |
| CheckPermission | POST /api/permission/check | 权限校验 |
| CheckPermissions | POST /api/permission/check-batch | 批量权限校验（一次判多项） |

授予直接权限示例：

```bash
curl -X POST http://127.0.0.1:8082/api/permission/grant-direct \
  -H 'Content-Type: application/json' \
  -d '{
    "user_id": 1001,
    "grants": [
      {"permission_id": 7, "expire_at": "2026-10-26T00:00:00Z", "reason": "线上故障应急"}
    ]
  }'
```

### 管理动作审计

**每一次管理请求都会留一条账**（表 `manage_audits`）：谁、什么时候、调了哪个端点、成没成、请求体是什么。

```bash
# 谁最近动过权限（最后 20 条）
curl 'http://127.0.0.1:8082/api/permission/audit/list?limit=20' \
  -H "Authorization: Bearer $SSO_TOKEN"

# 只看被拒的 —— 排查「谁在越权尝试」从这里进
curl 'http://127.0.0.1:8082/api/permission/audit/list?only_denied=true' \
  -H "Authorization: Bearer $SSO_TOKEN"

# 只看某个人的动作
curl 'http://127.0.0.1:8082/api/permission/audit/list?actor_id=42' \
  -H "Authorization: Bearer $SSO_TOKEN"
```

翻页用 `before_id`（传上一页的 `next_before_id`），不要用时间：同一秒内可以发生多次管理动作，按时间翻会整批跳过或重复。

三条规则值得知道，都是刻意的：

| 情形 | 记不记 | 为什么 |
|---|---|---|
| 成功（2xx） | 记 | 这是账本的主体 |
| 被拒（403）/ 参数错（400） | **记** | 越权尝试是审计里最该被翻到的一类；「试过但没被允许」往往比「改成功了」更值得看 |
| 无身份（401） | **不记** | 没有身份就没有「谁」；若也记，任何人反复打就能把审计表灌满。这类请求属于访问日志 |

审计是在**中间件里按路径前缀**记的，不是逐个端点写在控制器里 —— 这样新增管理端点会自动留痕，不会因为「忘了补一行」而静默漏记。代价是「授了什么」以请求体原文存在 `body` 列（已脱敏、超过 2 KB 截断），不能直接按列查。

每条响应都带 `X-Request-Id`（调用方自己传了就沿用），用它可以一次把「这次调用的审计 + 服务日志」对上。

> 生产环境若关闭 `database.auto_migrate`，要手工执行 `sqls/init.sql` 里 `manage_audits`、`issued_tickets`、`ticket_revocations` 三段建表语句。否则对应写入会失败 —— 失败只记 error 日志、不影响请求结果，表现为「一切正常，账本在丢」。

表会一直长，清理用 `sqls/retention.sql`（手工执行，默认保留 180 天，改文件开头的两个 `SET` 即可）。服务里没有「删审计」的能力，这是刻意的。

**撤销表不能按时间盲删**：撤销文件是全量导出的，删掉一条未过期票的撤销记录，等于让那张票重新可用。脚本先按「对应票已过期」筛撤销，再清签发记录，且长期票对应的撤销永不清理。执行完要**重启 LandcPermission**，让它全量重写撤销文件给数据平面。

### 票据接口

| 端点 | 鉴权 | 用途 |
|---|---|---|
| `POST /api/ticket/issue` | 调用方的 SSO 令牌（服务端自省） | 用令牌换票 |
| `POST /api/ticket/revoke` | 调用方的 SSO 令牌（服务端自省） | 撤自己的一张票（按 nonce） |
| `GET /api/ticket/pubkey` | 无 | 取签发公钥（hex，可能逗号分隔多个） |
| `GET /api/ticket/audit` | 调用方的 SSO 令牌 | 查签发记录（看全部需要 `ticket:read`） |
| `POST /api/ticket/revoke-account` | **`X-Service-Key`（服务间）** | 撤账号名下全部未过期票 |

`revoke-account` 是账号生命周期钩子，只给 LandcUserManager 用（注销、改密时级联撤销）：

```bash
curl -X POST $PERM/api/ticket/revoke-account \
  -H 'X-Service-Key: <与 other.service_auth.key 一致>' \
  -H 'Content-Type: application/json' \
  -d '{"user_id":42,"reason":"account-deactivated"}'
# → data.revoked / already_revoked / active / exported / revocation_count
```

- 撤的是 `subject_id = u-<id>` **与** `on_behalf_of = u-<id>` 两个方向 —— agent 代他换的票同样停。
- **为什么不用用户令牌**：调用发生在注销/改密过程中，用户可能已不存在，或手里正是即将作废的那张令牌。
- `other.service_auth.key` 未配置时该端点**恒 401**（漏配只会更严格），启动日志会 warn 一句「注销/改密不会级联撤销已签发的票」。
- 撤销后会**同步重写撤销表文件**，数据平面下一次读就能看到。

## 权限模型
```
用户 ──(user_roles)──> 角色 ──(role_permissions)──> 权限(resource + action)
  │                      ↑
  │      组织继承（可选） │
  │                      │
  ├──(org_members)──> 部门 ──(department_roles)──> 角色
  │                └──> 岗位 ──(position_roles)──> 角色
  │
  └──(user_permissions)──> 权限(resource + action)   ← 直接授权，绕过角色
```

### 权限匹配规则

| 权限定义 | 请求 | 是否匹配 |
|----------|------|----------|
| `resource=user, action=read` | `user, read` | ✅ |
| `resource=user, action=admin` | `user, read` | ✅ (admin 匹配所有) |
| `resource=*, action=admin` | `任意, 任意` | ✅ (超级权限) |
| `resource=user.*, action=write` | `user.profile, write` | ✅ (通配符) |
| `resource=user, action=write` | `user, read` | ❌ |

## 自定义扩展

所有接口层（Controller / Service / DAO）都可以通过 DI Override 替换：

```go
// 替换权限校验逻辑
service.RegisterPermissionService(myCustomPermissionService)

// 替换数据存储
dao.RegisterRoleDAO(myRedisRoleDAO)

// 对接组织架构（从 LandcOrg 获取继承角色）
service.RegisterOrgRoleProvider(orgRoleService)
```

## 多权限模型扩展

### 使用 ABAC 权限模型

```go
import (
    "github.com/LandcLi/LandcPermission/internal/service_impl/abac"
    "github.com/LandcLi/LandcPermission/service"
)

// 定义 ABAC 策略
policies := []service.ABACPolicy{
    {
        ID:          1,
        Name:        "部门数据访问策略",
        Description: "只允许访问本部门数据",
        Conditions: []service.PolicyCondition{
            {
                AttributeType: service.AttributeTypeUser,
                AttributeKey:  "department_id",
                Operator:      service.ConditionOperatorEqual,
                Value:         "resource.department_id", // 动态引用
            },
        },
        Effect:   service.PolicyEffectAllow,
        Priority: 100,
    },
}

// 注册 ABAC 校验器
abac.RegisterABACChecker(policies)

// 使用权限校验（带上下文）
permCtx := model.NewPermissionContext(ctx, userID, "user.profile", "read").
    WithUserAttributes(map[string]interface{}{
        "department_id": 1,
        "level":         "manager",
    }).
    WithResourceAttributes(map[string]interface{}{
        "department_id": 1,
        "sensitivity":   "high",
    }).
    WithEnvironmentAttrs(map[string]interface{}{
        "time": time.Now(),
        "ip":   "192.168.1.1",
    })

allowed, err := service.GetPermissionService().CheckPermissionWithContext(permCtx)
```

### 使用 ACL 权限模型

```go
// 实现 ACLPermissionChecker 接口
type MyACLChecker struct{}

func (c *MyACLChecker) CheckPermission(ctx *model.PermissionContext) (bool, error) {
    return c.CheckACL(ctx.UserID, ctx.Resource, ctx.Action)
}

func (c *MyACLChecker) GetModelType() service.PermissionModelType {
    return service.PermissionModelACL
}

// 注册 ACL 校验器
service.RegisterPermissionChecker(&MyACLChecker{})
```

### API 接口（支持多权限模型）

```bash
# RBAC 基础校验
POST /api/permission/check
{
    "user_id": 1,
    "resource": "user.profile",
    "action": "write"
}

# 批量校验：前端渲染菜单/按钮时一次问清，避免几十次往返
POST /api/permission/check-batch
{
    "user_id": 1,
    "checks": [
        {"resource": "order", "action": "export"},
        {"resource": "user",  "action": "view"}
    ]
}
# → {"results":[{"resource":"order","action":"export","allowed":true},
#               {"resource":"user","action":"view","allowed":false}]}

# 多权限模型校验（支持 ABAC/ACL）
POST /api/permission/check-with-context
{
    "user_id": 1,
    "resource": "user.profile",
    "action": "write",
    "tenant_id": 100,
    "attrs": {
        "user_attributes": {
            "department_id": 1,
            "level": "manager"
        },
        "resource_attributes": {
            "owner_id": 1,
            "sensitivity": "high"
        },
        "environment_attrs": {
            "ip": "192.168.1.1",
            "time": "2024-01-01T10:00:00Z"
        }
    }
}
```

## 许可证

MIT License
