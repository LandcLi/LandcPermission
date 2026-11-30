#!/usr/bin/env bash
# Go 版本的一致性检查：只允许一个事实源（go.mod 的 toolchain 行）。
#
# # 为什么需要它
#
# GO-2026-6859 是 Go 标准库（net/http）的漏洞，1.26.11 修。它只可能靠
# **换编译用的工具链** 修掉，改任何一行业务代码都没用。而修之前，版本号
# 写在三类地方，彼此不知道对方：
#
#   go.mod       toolchain go1.26.5     ← 本机 go 命令认这个
#   ci.yml       go-version: "1.26.10"  ← 六个 job 各写一遍
#   Dockerfile   FROM golang:1.26-alpine ← 决定发布镜像里的二进制
#
# 三处各自声明、互不知道对方。于是「升了两处、漏了一处」只是时间问题，
# 而漏掉的那处**仍然是绿的** —— 安全扫描器被绕过的样子，和通过一模一样。
#
# # 检查什么
#
# 1. go.mod 必须有 toolchain 行（没有就没有事实源，直接红）
# 2. go 指令不得高于 toolchain（Go 自己会拒绝，这里提前说人话）
# 3. Dockerfile 的 golang 镜像 tag 必须与 toolchain 完全相同
#    —— 不是「不低于」：允许高于就等于允许两个版本并存，「哪个才是真的」又没了
# 4. 所有 workflow 里不许出现 `go-version:`（只许 go-version-file）
#
# 退出码：0 一致｜1 不一致或不唯一
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 2

# 工作区可能是 CRLF（Windows 检出），CI 上是 LF —— 两种都要能跑
strip_cr() { tr -d '\r'; }

fail=0
problem() {
  echo "  ✗ $*" >&2
  fail=1
}

# ---------- 1. 事实源 ----------
expected="$(awk '$1 == "toolchain" { print $2; exit }' go.mod | strip_cr)"
if [ -z "$expected" ]; then
  echo "go.mod 里没有 toolchain 行：工具链版本没有事实源。" >&2
  echo "  加上一行：toolchain go1.26.11" >&2
  exit 1
fi
expected="${expected#go}"

go_directive="$(awk '$1 == "go" { print $2; exit }' go.mod | strip_cr)"

echo "事实源：go.mod toolchain go$expected（go 指令 $go_directive）"

# ---------- 2. go 指令不得高于 toolchain ----------
if [ -n "$go_directive" ]; then
  # sort -V 比较：更高的版本排在后面
  higher="$(printf '%s\n%s\n' "$go_directive" "$expected" | sort -V | tail -1)"
  if [ "$higher" = "$go_directive" ] && [ "$go_directive" != "$expected" ]; then
    problem "go.mod 的 go 指令（$go_directive）高于 toolchain（$expected）：go 命令会直接报错"
  fi
fi

# ---------- 3. Dockerfile ----------
# 只看以 FROM 开头、且镜像为 golang 的行；注释里提到版本不算
docker_versions="$(awk '/^[[:space:]]*FROM[[:space:]]+golang:/ { line=$0; sub(/^[[:space:]]*FROM[[:space:]]+golang:/, "", line); sub(/[-@[:space:]].*$/, "", line); print line }' Dockerfile | strip_cr)"

if [ -z "$docker_versions" ]; then
  problem "Dockerfile 里没找到 FROM golang:<版本>：无法确认发布镜像用的 Go 是哪一个"
else
  for v in $docker_versions; do
    if [ "$v" = "$expected" ]; then
      echo "  ✓ Dockerfile：golang:$v"
    else
      lower="$(printf '%s\n%s\n' "$v" "$expected" | sort -V | head -1)"
      if [ "$lower" = "$v" ]; then
        problem "Dockerfile 用的是 golang:$v，比 go.mod 的 $expected 旧 —— 发布镜像里的二进制会带着已知漏洞，而 CI 全绿"
      else
        problem "Dockerfile 用的是 golang:$v，比 go.mod 的 $expected 新 —— 那两个版本哪个才算真的？把 go.mod 的 toolchain 一起升上去"
      fi
      echo "    改法：Dockerfile 的 FROM 与 go.mod 的 toolchain 取同一个版本" >&2
    fi
  done
fi

# ---------- 4. workflow 里不许写死 ----------
for f in .github/workflows/*.yml .github/workflows/*.yaml; do
  [ -e "$f" ] || continue
  # 只认 YAML 键 `go-version:`；`go-version-file:` 是允许的（它是在读事实源）
  hits="$(grep -n '^[[:space:]]*go-version:[[:space:]]' "$f" | strip_cr)"
  if [ -n "$hits" ]; then
    problem "$f 里写死了 Go 版本（应该改成 go-version-file: go.mod）"
    printf '%s\n' "$hits" | sed 's/^/    /' >&2
  fi
done
if [ "$fail" -eq 0 ]; then
  echo "  ✓ 所有 workflow 都通过 go-version-file 读取版本"
fi

if [ "$fail" -ne 0 ]; then
  echo "" >&2
  echo "Go 版本不一致。只改 go.mod 的 toolchain 行，其余各处跟着它走。" >&2
  exit 1
fi

echo "ok: Go 版本单一事实源 go$expected，Dockerfile 与 workflow 均一致"
