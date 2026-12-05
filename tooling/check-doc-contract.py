#!/usr/bin/env python3
"""检查 README 与代码的一致性 —— 文档里说的端点、方法、错误码，代码里必须真的有。

# 为什么需要这个脚本

2026-12-05 的两次准第三方盲测抓出三处「照抄必错」：`/api/ticket/publickey`（真实是
`/pubkey`）、`data.pubkey`（真实是 `data.public_key`）、`capabilities.action`
（真实是 `actions` 数组）。三处都不是笔误，是**改代码时没人回头改文档**，
而 `tooling/e2e-ticket.sh` 一直绿 —— 因为它读的是真实字段名。

结论：**能执行的契约会自我保护，散文不会。** 这个脚本把散文里最关键的那部分
（端点、方法、错误码）变成可执行的断言，让「文档过期」在 CI 里就红，
而不是等到下一个外部开发者照抄失败。

# 判据

1. README 里出现的每个 `/api/...` 路径，必须在 `api/**/*.go` 的 `path:"..."` 里存在。
   放宽项：`/api/x/*` 这种带通配的写法按前缀匹配，`/auth/introspect` 这类**别人的**
   端点不属于本仓库，列入 ALLOW_PATHS 并写原因。
2. 能判定方法的（同一行有 `-X POST` 或 `POST /api/...`），方法与注册值必须一致。
3. README 错误码表里的每个 5 位码，必须在代码里出现过；代码里定义的业务码
   也必须在表里出现（否则调用方看到了也查不到含义）。

三种报告都要给「证据行」，否则修的人还得自己找。

用法：`python tooling/check-doc-contract.py [--repo-root .]`
退出码：0 全绿，1 有不一致，2 脚本自身出错。
"""

import re
import sys
import pathlib
import argparse
import subprocess

# 路径白名单：文档里提到、但不属于本仓库注册路由的东西。
ALLOW_PATHS = {
    "/auth/introspect": "LandcSSO 的端点，本仓库只是调用方",
    "/auth/login": "LandcSSO 的端点",
    "/auth/refresh": "LandcSSO 的端点",
}

# 错误码白名单：代码里没定义、但文档必须写的东西。
# 框架 `landc-go` 的码不在这里 —— 脚本会去模块缓存里把它们捞出来（见 framework_codes）。
ALLOW_CODES = {}

# 字段名白名单：文档里当成 JSON 键写、但**本来就不是结构体字段**的。
# check-with-context 的 `context` 是一张自由键值表，键由调用方定义，不可能在 struct 里。
ALLOW_FIELDS = {
    "department_id", "level", "owner_id", "sensitivity", "time",
}

# 业务码可能在框架里（`core.ErrorCodeInvalidParams` 之类）。这些模块的源码要一起扫，
# 否则「文档写了 40001、本次仓库里搜不到」会被误判成文档错。
FRAMEWORK_MODULES = ["github.com/LandcLi/landc-go/api", "github.com/LandcLi/landc-go/frame"]

METHOD_RE = re.compile(r"\b(GET|POST|PUT|DELETE|PATCH)\b")
# 前后边界都要卡：`cmd/api/main.go` 里的 `/api/main` 后面跟着 `.go`，不是端点。
# 但**不能**把「前面是字母」一律排除 —— README 里最常见的写法是 `curl $PERM/api/ticket/pubkey`，
# `/api` 前面就是变量名的末位 `M`。第一版用 `(?<![\w/.])` 把这类全漏了，
# 变异验证时「改回 `/publickey` 脚本照样绿」才发现（M2 不漏红）。
PATH_RE = re.compile(r"(?<![/.])(/api/[A-Za-z0-9_\-/]+)(?![\w.])")
CODE_IN_TABLE_RE = re.compile(r"^\|\s*(\d{5})\s*\|")
CODE_IN_GO_RE = re.compile(r"\b(?:code\w*|apiErr)\s*=?\s*\(?\s*(\d{5})\b")
# 框架的写法是 `ErrorCodeInvalidParams ErrorCode = 40001`
CODE_CONST_RE = re.compile(r"\bErrorCode\w*\s+ErrorCode\s*=\s*(\d{5})\b")
# 文档里的字段名：`data.pubkey` 这种取法，或 JSON 例子里的 `"public_key":`。
# 卡掉 `"resource":"note"` 里的值（后面跟 `,`/`}` 的字符串不是键）。
FIELD_RE = re.compile(r'data\.([a-z][a-z0-9_]{2,})|"([a-z][a-z0-9_]{2,})"\s*:')
JSON_TAG_RE = re.compile(r'json:"([A-Za-z0-9_]+)')


def iter_go_files(root: pathlib.Path):
    for go in sorted(root.rglob("*.go")):
        parts = go.relative_to(root).parts
        if "vendor" in parts or "testdata" in parts:
            continue
        if "tests" in parts or go.name.endswith("_test.go"):
            continue
        yield go


def go_routes(repo: pathlib.Path):
    """从 `path:"..." method:"..."` tag 抽真实路由。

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
    return routes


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

    解析不到（比如离线、依赖没下载）时返回 None —— 调用方要把它当「未验」而不是
    「全对」，否则一次下载失败就会让这份校验静默失效。
    """
    found = {}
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
    return found


def json_tags(repo: pathlib.Path):
    """本仓库所有 `json:"..."` 标签 —— 文档里当成字段名写的东西应该落在这里面。"""
    tags = set()
    for go in iter_go_files(repo):
        for m in JSON_TAG_RE.finditer(go.read_text(encoding="utf-8", errors="replace")):
            tags.add(m.group(1))
    return tags


def doc_claims(readme: pathlib.Path):
    """从 README 抽「路径 + 方法」的断言、错误码表、以及当 JSON 键用的字段名。"""
    claims = []  # (path, method|None, line_no, raw)
    table_codes = {}  # code -> line_no
    fields = {}  # name -> line_no（第一次出现）
    for i, line in enumerate(readme.read_text(encoding="utf-8").splitlines(), 1):
        m = CODE_IN_TABLE_RE.match(line)
        if m:
            table_codes.setdefault(int(m.group(1)), i)
        for pm in PATH_RE.finditer(line):
            path = pm.group(1).rstrip("/")
            before = line[: pm.start()]
            # 反过来：`github.com/LandcLi/LandcPermission/api/permission` 是 import 路径。
            # 判据是「同一行有 github.com、且 /api 前面紧贴着一个字母」——`$PERM/api` 不满足后者
            # （前面是 `$` + 变量名，但紧贴的是字母 M……）所以再要求前面不是 `$` 结尾的变量。
            if "github.com/" in line and before and before[-1].isalnum() and "$" not in before:
                continue
            mm = METHOD_RE.search(before)
            claims.append((path, mm.group(1) if mm else None, i, line.strip()))
        for fm in FIELD_RE.finditer(line):
            name = fm.group(1) or fm.group(2)
            if name:
                fields.setdefault(name, (i, line.strip()))
    return claims, table_codes, fields


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--readme", default=None, help="默认取 <repo-root>/README.md；变异验证时指别的文件")
    args = ap.parse_args()
    repo = pathlib.Path(args.repo_root).resolve()
    readme = pathlib.Path(args.readme) if args.readme else repo / "README.md"
    if not readme.exists():
        print(f"[ERR] 找不到 {readme}")
        return 2

    routes = go_routes(repo)
    codes = go_codes(repo)
    fw_codes = framework_codes(repo)
    tags = json_tags(repo)
    claims, table_codes, fields = doc_claims(readme)
    if not routes:
        print("[ERR] 一个路由都没抽出来 —— 抽取逻辑失效了，别当成「文档全对」")
        return 2
    if not tags:
        print("[ERR] 一个 json 标签都没抽出来 —— 同上，抽取失效不算通过")
        return 2

    fails = []

    # 判据 1/2：路径与方法
    seen = set()
    for path, method, lineno, raw in claims:
        if path in seen:
            continue
        seen.add(path)
        if path in ALLOW_PATHS:
            continue
        if "*" in path:
            # 通配写法只做前缀检查
            prefix = path.split("*")[0].rstrip("/")
            if not any(p.startswith(prefix) for p in routes):
                fails.append(f"README:{lineno} 通配路径 {path} 没有任何真实路由以它为前缀")
            continue
        if path not in routes:
            near = [p for p in routes if p.rsplit("/", 1)[0] == path.rsplit("/", 1)[0]]
            hint = f"；同前缀的真实路由：{', '.join(sorted(near))}" if near else ""
            fails.append(f"README:{lineno} 路径 {path} 在代码里不存在{hint}\n    证据：{raw}")
            continue
        if method and method not in routes[path]:
            fails.append(
                f"README:{lineno} {method} {path} 方法不对，代码里是 "
                f"{'/'.join(sorted(routes[path]))}\n    证据：{raw}"
            )

    # 判据 3：错误码，双向
    if fw_codes is None:
        # 依赖没下载 / 离线时拿不到框架源码。**这时候不能说「通过」**，
        # 因为框架那批码（40001/50002/50300…）根本没参与比对。
        print("[WARN] 取不到 landc-go 源码（依赖未下载或离线），错误码的双向校验**本次跳过**")
        print("       跳过不等于通过：文档里的 4xxxx/5xxxx 码这次没有被比对过。")
    else:
        all_codes = dict(fw_codes)
        all_codes.update(codes)
        for code, lineno in table_codes.items():
            if code in ALLOW_CODES or code in all_codes:
                continue
            fails.append(f"README:{lineno} 错误码 {code} 在代码里找不到（表里写了、实现里没有）")
        # 反向只查**本仓库**定义的码：框架那 14 个通用码（40000/40400/40500…）服务几乎
        # 不会返回，要求文档把它们全列出来只是噪音，反而会让人把表当成百科。
        for code, where in codes.items():
            if code in table_codes or code in ALLOW_CODES:
                continue
            fails.append(f"{where} 本仓库定义了错误码 {code}，但 README 的错误码表没写（调用方查不到含义）")

    # 判据 4：文档里当 JSON 键写的字段名，必须是真实存在的 json 标签
    for name, (lineno, raw) in fields.items():
        if name in tags or name in ALLOW_FIELDS:
            continue
        fails.append(f"README:{lineno} 字段名 `{name}` 不是任何 struct 的 json 标签\n    证据：{raw}")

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
