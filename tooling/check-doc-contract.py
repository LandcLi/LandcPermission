#!/usr/bin/env python3
"""检查文档与代码的一致性 —— 文档里说的端点、方法、错误码、字段名，代码里必须真的有。

# 这份文件的出处（重要）

**三个仓库共用同一份脚本**：

- `LandcPermission/tooling/check-doc-contract.py`
- `LandcSSO/tooling/check-doc-contract.py`
- `LandcUserManager/tooling/check-doc-contract.py`

正文（判据与实现）三份必须一字不差；唯一允许不同的是开头那几个配置表
（`ALLOW_PATHS` / `KNOWN_CONFLICTS` / `UNDOCUMENTED_OK` / `ALLOW_CODES` / `ALLOW_FIELDS`），
因为它们记的是「这个仓库里谁的端点、谁的例外」。

改一处必须同步另两处（没有自动同步，跨仓库 CI 互相拉不可靠）。
2026-12-05 的真实状态：三份正文曾经一致，但**文件头说明已经漂了**——Permission
那份还写着「每个 `/api/...` 路径」「三种报告」，而实现早已不限定前缀、也检查了四项。
靠人守就会这样，所以文件头也按同一份改。

# 为什么需要这个脚本

2026-12-05 的两次准第三方盲测抓出三处「照抄必错」：`/api/ticket/publickey`（真实是
`/pubkey`）、`data.pubkey`（真实是 `data.public_key`）、`capabilities.action`
（真实是 `actions` 数组）。三处都不是笔误，是**改代码时没人回头改文档**，
而 `tooling/e2e-ticket.sh` 一直绿 —— 因为它读的是真实字段名。

结论：**能执行的契约会自我保护，散文不会。** 这个脚本把散文里最关键的那部分
（端点、方法、错误码、字段名）变成可执行的断言，让「文档过期」在 CI 里就红，
而不是等到下一个外部开发者照抄失败。

# 判据（正反两个方向都查）

1. **正向路由**：文档里出现的每个疑似端点路径，必须是真实路由（`path:"..."` tag **或**
   `engine.GET("/x", ...)` 这种直接注册）。前缀**不限定** `/api`：LandcSSO 用的是
   `/auth/*`、`/client/*`，写死 `/api` 会让整个仓库的路径校验静默失效。
   放宽项：`/x/y/*` 通配按前缀匹配；只写了前缀（`/api/permission`）算命中；
   `docs/`、`cmd/` 这类目录路径、带文件扩展名的路径、外部主机的示例 URL 不算端点。
2. **方法**：能判定方法的，方法与注册值必须一致。两种写法都要认：README 的
   `GET /x` 同行写法，以及 `docs/` 里「URL 一行、`- **方法**: POST` 另起一行」。
   确实冲突但「改哪边还没定」的进 KNOWN_CONFLICTS，打印 [SKIP] 而不是判红。
3. **反向路由**：注册了却在文档里找不到的端点同样判红 —— 调用方按文档办事会以为
   它不存在。故意不写的进 UNDOCUMENTED_OK 并写原因。
4. **错误码双向**：文档表里的每个 5 位码必须在代码里出现过；本仓库自定义的码必须
   出现在表里。自定义码可能是**推导**出来的（`core.ErrorCodeCustomMin + 429`），
   只搜字面量会漏。
5. **字段名**：文档里当字段写的（`data.x`、`"x":`、`SomeResponse.x`）必须是真实
   `json:"..."` 标签。

三类报告都要给「证据行」，否则修的人还得自己找。[PLAN] 是已登记的规划段
（文档写了、代码没有），不算失败但必须打印出来，不能静默。

用法：`python tooling/check-doc-contract.py [--repo-root .] [--readme 别的文件.md]`
（给了 `--readme` 就只扫这一份，变异验证用；默认扫 `README.md` + `docs/*.md`）
退出码：0 全绿，1 有不一致，2 脚本自身出错。
"""

import re
import sys
import pathlib
import argparse
import subprocess

# 反向路径白名单：真实注册了、但**故意不写进 README 的端点**。
# 每一条都要写原因，否则就是拿白名单掩盖「文档漏了端点」这种最该报的错。
UNDOCUMENTED_OK = {
}

# 路径白名单：文档里提到、但**不属于本仓库注册路由**的东西（跨仓库端点）。
# 同一份脚本会被多个仓库共用，所以这里按「它属于谁」写清楚。
ALLOW_PATHS = {
    "/auth/introspect": "LandcSSO 的端点，LandcPermission 只是调用方",
    "/auth/login": "LandcSSO 的端点",
    "/auth/refresh": "LandcSSO 的端点",
    "/api/common/send-verify-code": "LandcUserManager 的端点，LandcSSO 只是转发调用",
}

# 已知冲突：文档与代码确实不一致，但**改哪边还没定**，所以先不判红、也不许偷偷改掉。
# 这里每一条都必须写明「为什么不定」，否则就是拿白名单掩盖问题。
KNOWN_CONFLICTS = {
    ("GET", "/auth/authorize"):
        "代码 tag 是 method:\"POST\"，README 与 docs/api.md 都写 GET。OAuth2 授权端点标准要求 GET"
        "（浏览器重定向、参数在 query）。2026-12-05 实测：GET 与 POST 都返回 401（未匹配路由被"
        "鉴权中间件兜底成 401，不是 404），所以**无法据此判定 GET 到底有没有注册** —— "
        "待定：补 GET 路由，还是把文档改成 POST。",
}

# 错误码白名单：代码里没定义、但文档必须写的东西。
# 框架 `landc-go` 的码不在这里 —— 脚本会去模块缓存里把它们捞出来（见 framework_codes）。
ALLOW_CODES = {}

# 字段名白名单：文档里当成 JSON 键写、但**本来就不是本仓库结构体字段**的。
# check-with-context 的 `context` 是一张自由键值表，键由调用方定义，不可能在 struct 里。
# `phone` / `action` / `verifyCode` 属于 LandcUserManager 的请求体，LandcSSO 只是转发，
# 所以在 SSO 仓库里查不到对应 struct —— 不是文档错。
ALLOW_FIELDS = {
    "department_id", "level", "owner_id", "sensitivity", "time",
    "phone", "action",
}

# 业务码可能在框架里（`core.ErrorCodeInvalidParams` 之类）。这些模块的源码要一起扫，
# 否则「文档写了 40001、本次仓库里搜不到」会被误判成文档错。
FRAMEWORK_MODULES = ["github.com/LandcLi/landc-go/api", "github.com/LandcLi/landc-go/frame"]

METHOD_RE = re.compile(r"\b(GET|POST|PUT|DELETE|PATCH)\b")
# 前后边界都要卡：`cmd/api/main.go` 里的 `/api/main` 后面跟着 `.go`，不是端点。
# 但**不能**把「前面是字母」一律排除 —— README 里最常见的写法是 `curl $PERM/api/ticket/pubkey`，
# `/api` 前面就是变量名的末位 `M`。第一版用 `(?<![\w/.])` 把这类全漏了，
# 变异验证时「改回 `/publickey` 脚本照样绿」才发现（M2 不漏红）。
#
# 也不能把前缀写死成 `/api`：LandcSSO 的路由是 `/auth/*`、`/client/*`，
# 写死 `/api` 会让整个仓库的路径校验**静默失效**（2026-12-05 在 SSO 上实跑才发现：
# 文档里的 `/user/send-verify-code` 根本不存在，脚本却一句没提，只报了 2 处字段名）。
#
# 段首允许 `.` 与 `:`：`/.well-known/openid-configuration`（OIDC 发现文档，点开头）
# 与 `/auth/callback/:provider`（gin 参数段）都会被原样写进文档。2026-12-05 补反向
# 路由检查时，这两种写法让两条**已经写在 README 里**的路由被判成「文档漏写」——
# 检查器自己的盲点不该由人去加白名单来擦屁股。
#
# 但**收尾仍要卡 `(?![\w.])`**：段内允许 `.` 之后，`cmd/api/main.go` 会被切成
# `/api/main.go` 当成端点（Permission 与 SSO 一次报了 4 处这种假红）。
# 以文件扩展名收尾的「路径」是文档在指代码文件（`cmd/api/main.go`、
# `tests/sqlite/org_provider_test.go`），不是端点。收尾断言挡不住，因为点已经
# 在匹配里了 —— 所以显式按扩展名挡掉（见 doc_claims 里的 FILE_EXT_TAIL_RE）。
PATH_RE = re.compile(r"(?<![:./])(/[a-zA-Z.][a-zA-Z0-9_.\-]*(?:/[A-Za-z0-9_:.\-]+)+)(?![\w.])")
FILE_EXT_TAIL_RE = re.compile(r"\.(go|md|py|sh|ya?ml|json|sql|db|js|ts|rs|toml|ini|conf)$")
# `docs/api.md` 的写法是「URL 一行、方法另起一行」：
#   - **URL**: `/auth/refresh-token`
#   - **方法**: POST
# 只认同一行的方法（README 的 `GET /path` 风格）会让整个 docs/api.md 的**方法校验
# 全部跳过** —— 2026-12-05 变异 S4（把刷新令牌的方法从 POST 改成 GET）脚本照样绿才发现。
METHOD_LINE_RE = re.compile(r"^\s*[-*|]?\s*\*{0,2}方法\*{0,2}\s*[:：]\s*(GET|POST|PUT|DELETE|PATCH)\b", re.I)


# 文档里出现的 `docs/…`、`cmd/…` 这类目录路径不是端点，也不是以 `/` 开头就会命中，
# 但去掉前缀限制后会命中 `xxx/docs/api` 之类的写法，所以按第一段白名单挡掉。
PATH_NOT_ENDPOINT_DIRS = {
    "docs", "doc", "cmd", "internal", "frame", "tooling", "examples", "tests", "test",
    "data", "scripts", "sqls", "pkg", "vendor", "model", "service", "dao", "utility",
    "serverlib", "sdk", "config", "assets", "ui", "web", "lib", "src", "keys", "logs",
    "target",  # 构建产物目录（rust/target/debug/note-cli）被正文引用后切出来的一段
}
CODE_IN_TABLE_RE = re.compile(r"^\|\s*(\d{5})\s*\|")
CODE_IN_GO_RE = re.compile(r"\b(?:code\w*|apiErr)\s*=?\s*\(?\s*(\d{5})\b")
# 框架的写法是 `ErrorCodeInvalidParams ErrorCode = 40001`
CODE_CONST_RE = re.compile(r"\bErrorCode\w*\s+ErrorCode\s*=\s*(\d{5})\b")
# 业务仓库会拿框架的常量做偏移：`const ErrorCodeAccountLocked core.ErrorCode =
# core.ErrorCodeCustomMin + 429`（LUM 的锁定码 60429 就是这么来的）。
# 只认字面量时这种码抽不到，**而它恰恰是唯一一个「调用方必须知道」的自定义码** ——
# 2026-12-05 把本脚本搬到 LUM 时实跑：报「错误码 0 个」却判绿，就是漏在这里。
CODE_DEF_RE = re.compile(
    r"\b(ErrorCode\w*)\s+(?:core\.)?ErrorCode\s*=\s*"
    r"(?:(?P<lit>\d{5})|(?:core\.)?(?P<base>ErrorCode\w*)\s*\+\s*(?P<off>\d+))\b"
)
# 文档里把字段当字段写的三种形态：
#   1. `data.pubkey`（响应外壳内的键）；
#   2. JSON 例子里的 `"public_key":`；
#   3. `GetUserInfoResponse.password_changed_at`（点名结构体 + 字段）。
# 第 3 种原先没抽：2026-12-05 在 LUM 上做变异 M5（把 `password_changed_at` 改错）
# 脚本照样绿 —— 因为它压根没看这类写法。而这类写法最容易过期：改字段名的人
# 只会改代码，不会回头改文档里那句「这个字段叫 X」。
FIELD_RE = re.compile(
    r"data\.([a-z][a-z0-9_]{2,})"
    r'|"([a-z][a-z0-9_]{2,})"\s*:'
    r"|\b([A-Z]\w*(?:Response|Request))\.([a-z][A-Za-z0-9_]{2,})"
)
JSON_TAG_RE = re.compile(r'json:"([A-Za-z0-9_]+)')
# 直接挂 gin 的路由：`engine.GET("/auth/jwks", handler)`。
GIN_ROUTE_RE = re.compile(r'\.(GET|POST|PUT|DELETE|PATCH)\(\s*"([^"]+)"')
# 文档里长得像路径、但不是本仓库端点的东西。每一条都要能说出为什么：
PATH_ALLOW_PREFIXES = (
    "/app/",      # Docker 容器内目录（/app/data、/app/logs），不是 HTTP 端点
    "/e2e/",      # 仓库子目录被正文引用（tests/e2e/fakesso）后被切出来的一段
    "/wechat/", "/github/", "/alipay/", "/dingtalk/", "/qq/",  # 第三方平台回调地址，本仓库不注册
)

# 示例里出现的**外部主机 URL**：`https://example.com/profile/admin`、
# `https://open.weixin.qq.com/connect/qrconnect?...` 是「某个字段的示例取值」，
# 不是本服务的端点。扫之前先把这类 URL 抹成等长空白（保持列偏移不变，`before`
# 的切片才不会错位）；localhost / 127.0.0.1 的 URL 不抹 —— `curl http://127.0.0.1:18081/api/x`
# 正是最常见的端点写法，抹掉就等于不检查了。
FOREIGN_URL_RE = re.compile(r"https?://(?!localhost|127\.|0\.0\.0\.0|\[::1\])[^\s\"'`)>\]]+")



def iter_go_files(root: pathlib.Path):
    for go in sorted(root.rglob("*.go")):
        parts = go.relative_to(root).parts
        if "vendor" in parts or "testdata" in parts:
            continue
        if "tests" in parts or go.name.endswith("_test.go"):
            continue
        yield go


def go_routes(repo: pathlib.Path):
    """抽真实路由。**两种注册形式都要认**：

    1. 框架的结构体 tag：`path:"..." method:"..."`（LandcPermission 用这个）；
    2. 直接挂在 gin 上：`engine.GET("/auth/jwks", ...)`（LandcSSO 的 OIDC/回调端点用这个）。

    只认第 1 种时，SSO 的 `/auth/jwks`、`/auth/userinfo` 会被误判成「文档写了、代码没有」——
    2026-12-05 在 SSO 上实跑才发现这个漏检。

    范围是**全仓库**而不只是 `api/`：`integration/orgrole` 这类适配器也会注册路由，
    只扫 `api/` 会把它误判成「文档写了、代码里没有」。
    """
    routes = {}
    for go in iter_go_files(repo):
        text = go.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r'path:"([^"]+)"\s+method:"([A-Z]+)"', text):
            routes.setdefault(m.group(1), set()).add(m.group(2))
        for m in re.finditer(r'method:"([A-Z]+)"\s+path:"([^"]+)"', text):
            routes.setdefault(m.group(2), set()).add(m.group(1))
        for m in GIN_ROUTE_RE.finditer(text):
            routes.setdefault(m.group(2), set()).add(m.group(1))
    return routes


def route_matches(path: str, routes):
    """文档里的路径是否命中真实路由。

    真实路由可能带 gin 参数段（`/auth/callback/:provider`）：
    文档写 `/auth/callback/github` 或原样写 `:provider` 都算命中。
    """
    return path in routes or any(_seg_match(real, path) for real in routes)


def _seg_match(real: str, doc: str) -> bool:
    real_segs = real.strip("/").split("/")
    doc_segs = doc.strip("/").split("/")
    if len(real_segs) != len(doc_segs):
        return False
    return all(r.startswith(":") or r == d for r, d in zip(real_segs, doc_segs))


def methods_for(path: str, routes):
    """文档路径对应的真实方法集合（容忍参数段）。"""
    if path in routes:
        return routes[path]
    out = set()
    for real, ms in routes.items():
        if _seg_match(real, path):
            out |= ms
    return out


def go_codes(repo: pathlib.Path):
    """从本仓库 Go 源码抽 5 位业务码。"""
    codes = {}
    for go in iter_go_files(repo):
        rel = go.relative_to(repo).as_posix()
        for i, line in enumerate(go.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if line.lstrip().startswith("//"):
                continue
            for m in CODE_IN_GO_RE.finditer(line):
                codes.setdefault(int(m.group(1)), f"{rel}:{i}")
    return codes


def framework_codes(repo: pathlib.Path):
    """去 Go 模块缓存里读框架的错误码常量。

    返回 `(code -> 位置, 符号名 -> 数值)`；后者给本仓库推导 `ErrorCodeCustomMin + N`
    用。解析不到（比如离线、依赖没下载）时返回 None —— 调用方要把它当「未验」而不是
    「全对」，否则一次下载失败就会让这份校验静默失效。
    """
    found = {}
    symbols = {}
    for mod in FRAMEWORK_MODULES:
        try:
            out = subprocess.run(
                ["go", "list", "-m", "-f", "{{.Dir}}", mod],
                cwd=str(repo), capture_output=True, text=True, timeout=120,
            )
        except Exception:
            return None
        d = out.stdout.strip()
        if out.returncode != 0 or not d or not pathlib.Path(d).is_dir():
            return None
        for go in pathlib.Path(d).rglob("*.go"):
            if go.name.endswith("_test.go"):
                continue
            for i, line in enumerate(go.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                for m in CODE_CONST_RE.finditer(line):
                    found.setdefault(int(m.group(1)), f"{mod}/{go.name}:{i}")
                for m in CODE_DEF_RE.finditer(line):
                    if m.group("lit"):
                        symbols[m.group(1)] = int(m.group("lit"))
    return found, symbols


def local_codes(repo: pathlib.Path, fw_symbols):
    """本仓库定义的业务码，以及其中**确实是本仓库自定义**的那些。

    返回值 `(全部数值码, 自定义码 -> 位置)`：前者并入「文档写了、代码里有」的比对，
    后者用于反向检查（自定义码必须出现在 README 的错误码表里）。

    推导写法（`ErrorCodeCustomMin + 429`）要反复迭代到不动点：偏移基准本身也可能是
    本仓库定义的（比如某个仓库又定义了自己的段起点）。
    """
    symbols = dict(fw_symbols or {})
    exprs = []  # (base, offset, name, where)
    literal = {}
    for go in iter_go_files(repo):
        rel = go.relative_to(repo).as_posix()
        for i, line in enumerate(go.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if line.lstrip().startswith("//"):
                continue
            for m in CODE_DEF_RE.finditer(line):
                where = f"{rel}:{i}"
                if m.group("lit"):
                    symbols[m.group(1)] = int(m.group("lit"))
                    literal[m.group(1)] = where
                else:
                    exprs.append((m.group("base"), int(m.group("off")), m.group(1), where))

    resolved = {}
    changed = True
    while changed:
        changed = False
        for base, off, name, where in exprs:
            if name in resolved or base not in symbols:
                continue
            symbols[name] = symbols[base] + off
            resolved[name] = where
            changed = True

    all_codes = {v: w for v, w in
                 ((symbols[n], w) for n, w in {**literal, **resolved}.items())}
    # 本仓库自定义 = 字面量定义 + 推导定义；框架那批别名不在其中（调用方查框架文档即可）
    custom = {symbols[n]: w for n, w in {**literal, **resolved}.items()}
    return all_codes, custom



def json_tags(repo: pathlib.Path):
    """本仓库所有 `json:"..."` 标签 —— 文档里当成字段名写的东西应该落在这里面。"""
    tags = set()
    for go in iter_go_files(repo):
        for m in JSON_TAG_RE.finditer(go.read_text(encoding="utf-8", errors="replace")):
            tags.add(m.group(1))
    return tags


def doc_claims(docs):
    """从文档抽「路径 + 方法」的断言、错误码表、以及当 JSON 键用的字段名。

    收**多份**文档而不只是 README：接口明细常常写在 `docs/api.md` 里，README 只做索引。
    2026-12-05 补反向路由检查时在 SSO 上实跑：`/client/list`、`/client/update`、
    `/client/delete` 被判「文档漏写」，其实一条不落地写在 `docs/api.md` 里 ——
    只扫 README 会把「文档分层」误判成「文档缺失」。
    """
    claims = []  # (path, method|None, 出处, raw)
    table_codes = {}  # code -> 出处
    fields = {}  # name -> (出处, raw)
    for doc, label in docs:
        method_pending = set()  # 还没配上方法的 claim 下标（方法在下一行）
        for i, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            where = f"{label}:{i}"
            ml = METHOD_LINE_RE.match(line)
            if ml and method_pending:
                # 方法行归属「最近一条没写方法的 URL 声明」
                claims[max(method_pending)][1] = ml.group(1).upper()
                method_pending.clear()
            m = CODE_IN_TABLE_RE.match(line)
            if m:
                table_codes.setdefault(int(m.group(1)), where)
            # 外部主机的示例 URL 先抹成等长空白：偏移不变，但里面的 `/profile/admin`
            # 不会再被当成端点。
            line = FOREIGN_URL_RE.sub(lambda mm: " " * len(mm.group(0)), line)
            for pm in PATH_RE.finditer(line):
                path = pm.group(1).rstrip("/")
                if FILE_EXT_TAIL_RE.search(path):
                    continue
                before = line[: pm.start()]
                # 反过来：`github.com/LandcLi/LandcPermission/api/permission` 是 import 路径。
                # 判据是「同一行有 github.com、且 /api 前面紧贴着一个字母」——`$PERM/api` 不满足后者
                # （前面是 `$` + 变量名，但紧贴的是字母 M……）所以再要求前面不是 `$` 结尾的变量。
                if "github.com/" in line and before and before[-1].isalnum() and "$" not in before:
                    continue
                mm = METHOD_RE.search(before)
                first = path.split("/")[1] if "/" in path else ""
                if first in PATH_NOT_ENDPOINT_DIRS:
                    continue
                if any(path.startswith(pfx) for pfx in PATH_ALLOW_PREFIXES):
                    continue
                # 括号里的 `a/b/c` 是枚举值（`console/zap/logrus/std`），不是端点。
                # 判据是「括号 + 紧贴在单词后面」两条同时成立：
                #   - `（console/zap/logrus/std）`：路径前一个字符是字母 → 枚举；
                #   - `（`/api/org-role/get-user-inherited-roles`）`（Permission README:80）：
                #     路径前是反引号 → 是真端点在括号里被引用，**不能吞**（吞过一次假红）；
                #   - `curl $PERM/api/ticket/pubkey`：前面是字母 M 但不在括号里 → 真端点。
                # 只判「括号在附近」会吞掉第二种，只判「前面是字母」会吞掉 curl 那种。
                tail20 = before[-20:]
                paren_here = "(" in tail20 or "（" in tail20
                glued_to_word = bool(before) and before[-1].isalnum() and "$" not in before
                if paren_here and glued_to_word:
                    continue
                claims.append([path, mm.group(1) if mm else None, where, line.strip()])
                if mm is None:
                    method_pending.add(len(claims) - 1)
            for fm in FIELD_RE.finditer(line):
                name = fm.group(1) or fm.group(2) or fm.group(4)
                if name:
                    fields.setdefault(name, (where, line.strip()))
    return [tuple(c) for c in claims], table_codes, fields


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--readme", default=None, help="默认取 <repo-root>/README.md；变异验证时指别的文件")
    args = ap.parse_args()
    repo = pathlib.Path(args.repo_root).resolve()
    if args.readme:
        docs = [(pathlib.Path(args.readme), "README")]
    else:
        readme = repo / "README.md"
        if not readme.exists():
            print(f"[ERR] 找不到 {readme}")
            return 2
        docs = [(readme, "README")]
        # `docs/*.md` 一起扫：接口明细写在那里是常态，只认 README 会把「分层」判成「缺失」。
        for extra in sorted((repo / "docs").glob("*.md")):
            docs.append((extra, f"docs/{extra.name}"))

    routes = go_routes(repo)
    fw = framework_codes(repo)
    fw_codes, fw_symbols = fw if fw is not None else (None, {})
    codes = go_codes(repo)
    local_all, local_custom = local_codes(repo, fw_symbols)
    for code, where in local_all.items():
        codes.setdefault(code, where)
    tags = json_tags(repo)
    claims, table_codes, fields = doc_claims(docs)
    if not routes:
        print("[ERR] 一个路由都没抽出来 —— 抽取逻辑失效了，别当成「文档全对」")
        return 2
    if not tags:
        print("[ERR] 一个 json 标签都没抽出来 —— 同上，抽取失效不算通过")
        return 2

    fails = []
    planned = {}  # 前缀 -> 原因（文档里承诺了、代码里没有，已显式登记）

    def prefix_plan(path):
        """ALLOW_PATHS 里以 `/` 结尾的键按**前缀**放行，并记一笔 [PLAN]。

        这类不是「写错」，是「文档承诺了一段还没实现的接口」。放行但不能静默：
        结尾把它打出来，免得下一个人以为文档说的都跑得通。
        """
        for pfx, reason in ALLOW_PATHS.items():
            if pfx.endswith("/") and path.startswith(pfx):
                planned[pfx] = reason
                return True
        return False

    # 判据 1/2：路径与方法
    seen = set()
    method_claims = {}  # path -> {method: 出处}
    for path, method, where, raw in claims:
        if method:
            method_claims.setdefault(path, {}).setdefault(method, where)
        if path in seen:
            continue
        seen.add(path)
        if path in ALLOW_PATHS or prefix_plan(path):
            continue
        if "*" in path:
            # 通配写法只做前缀检查
            prefix = path.split("*")[0].rstrip("/")
            if not any(p.startswith(prefix) for p in routes):
                fails.append(f"{where} 通配路径 {path} 没有任何真实路由以它为前缀")
            continue
        if not route_matches(path, routes):
            # 只写了前缀（如 `/api/permission`，真实路由是 `/api/permission/create`）不算错：
            # 文档常在「这一段都有哪些接口」的叙述里这么写。
            if any(p.startswith(path + "/") for p in routes):
                continue
            near = [p for p in routes if p.rsplit("/", 1)[0] == path.rsplit("/", 1)[0]]
            hint = f"；同前缀的真实路由：{', '.join(sorted(near))}" if near else ""
            fails.append(f"{where} 路径 {path} 在代码里不存在{hint}\n    证据：{raw}")
            continue
        real_methods = methods_for(path, routes)
        if method and method not in real_methods:
            if (method, path) in KNOWN_CONFLICTS:
                print(f"[SKIP] {method} {path} —— 已知冲突，待定：{KNOWN_CONFLICTS[(method, path)][:40]}…")
                continue
            fails.append(
                f"{where} {method} {path} 方法不对，代码里是 "
                f"{'/'.join(sorted(real_methods))}\n    证据：{raw}"
            )

    # 判定方法不能跟着「按路径去重」走：同一个路径常在正文里先被提到（不带方法），
    # 真正声明方法的是后面的表格行。按路径去重会让表格那一行**永远不被检查** ——
    # 2026-12-05 变异 P4（把表格里的 GET 改成 POST）就是这么漏的：前面的 curl 举例
    # 先占了 seen，表格行被跳过，脚本照样绿。
    for path, per_method in method_claims.items():
        if not route_matches(path, routes):
            continue
        real_methods = methods_for(path, routes)
        for method, where_m in per_method.items():
            if method in real_methods:
                continue
            if (method, path) in KNOWN_CONFLICTS:
                continue  # 上面已经打过 [SKIP]
            fails.append(
                f"{where_m} {method} {path} 方法不对，代码里是 {'/'.join(sorted(real_methods))}"
            )

    # 判据 1 的反向：注册了但文档没写的端点。调用方按文档办事就永远发现不了它。
    # 用参数段匹配而不是字符串比：文档写 `/auth/callback/:provider` 与代码写的一样，
    # 但文档也可能写 `/auth/callback/github`（示例形式），两边都算写过。
    documented = [p for p, _m, _l, _r in claims]
    for real in sorted(routes):
        if real in ALLOW_PATHS or real in UNDOCUMENTED_OK:
            continue
        if real in documented:
            continue
        if any(_seg_match(real, d) or _seg_match(d, real) for d in documented):
            continue
        # 只写了前缀（`/auth/*` 或 `/auth`）也算交代过这一段
        if any(real.startswith(d + "/") or real.startswith(d.rstrip("*")) for d in documented):
            continue
        fails.append(f"路由 {real}（{'/'.join(sorted(routes[real]))}）已注册，但文档里没有 —— 调用方按文档办事找不到它")

    # 判据 3：错误码，双向
    if fw_codes is None:
        # 依赖没下载 / 离线时拿不到框架源码。**这时候不能说「通过」**，
        # 因为框架那批码（40001/50002/50300…）根本没参与比对。
        print("[WARN] 取不到 landc-go 源码（依赖未下载或离线），错误码的双向校验**本次跳过**")
        print("       跳过不等于通过：文档里的 4xxxx/5xxxx 码这次没有被比对过。")
    else:
        all_codes = dict(fw_codes)
        all_codes.update(codes)
        for code, where in table_codes.items():
            if code in ALLOW_CODES or code in all_codes:
                continue
            fails.append(f"{where} 错误码 {code} 在代码里找不到（表里写了、实现里没有）")
        # 反向只查**本仓库**定义的码：框架那 14 个通用码（40000/40400/40500…）服务几乎
        # 不会返回，要求文档把它们全列出来只是噪音，反而会让人把表当成百科。
        for code, where in codes.items():
            if code in table_codes or code in ALLOW_CODES:
                continue
            fails.append(f"{where} 本仓库定义了错误码 {code}，但文档的错误码表没写（调用方查不到含义）")

    # 判据 4：文档里当 JSON 键写的字段名，必须是真实存在的 json 标签
    for name, (where, raw) in fields.items():
        if name in tags or name in ALLOW_FIELDS:
            continue
        fails.append(f"{where} 字段名 `{name}` 不是任何 struct 的 json 标签\n    证据：{raw}")

    # [PLAN] 必须在判红之前打印：否则一旦有别的错，登记过的规划段就跟着看不见了。
    for pfx, reason in planned.items():
        print(f"[PLAN] {pfx} —— 文档写了、代码里没有，已登记：{reason}")

    if fails:
        print(f"[FAIL] 文档与代码不一致：{len(fails)} 处\n")
        for f in fails:
            print("- " + f)
        print("\n修法：改文档对齐代码（除非代码本身错了）。")
        return 1

    scope = "路由 + 错误码 + 字段名" if fw_codes is not None else "路由 + 字段名（错误码未验）"
    print(
        f"[OK] {scope}：路由 {len(seen)} 个路径 / 错误码 {len(table_codes)} 个 / "
        f"字段名 {len(fields)} 个，与代码一致"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
