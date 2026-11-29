// 生成跨语言票据夹具（golden fixture）。
//
// 用法：
//
//	cd repos/LandcPermission && go run ./tests/fixtures/genfixture
//
// 输出写到 stdout，人工贴进 LandcNote 的
// `rust/core-note/tests/fixtures/go_signed_ticket.txt`。
//
// # 为什么夹具是「Go 签好的票」而不是「两边各自签完比对」
//
// 数据平面**只验不签**（05 拒绝 HMAC 的理由：数据平面有签发能力，
// 「只验不签」这条边界就破了）。所以能验的东西只有一种：别人签好的票。
// 这份夹具就是「Go 控制平面签的、Rust 必须能验过」的那一张。
//
// # 为什么所有输入都是固定值
//
// 夹具要能复现：种子固定、issued_at 固定、nonce 固定。任何随机成分都会让
// 「上次生成的」和「这次生成的」不一样，夹具就失去了「钉住」的意义。
//
// Rust 侧用 `issued_at + 100` 当作「现在」来验，所以 expires_at 永远有效 ——
// 这条测试不会随时间腐坏。
package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"os"

	"github.com/LandcLi/LandcPermission/internal/ticket"
)

func main() {
	// 固定种子。与 Rust 侧 `ticket-issue keygen` 生成的文件同格式（32 字节）。
	seed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)

	// 2026-01-01T00:00:00Z。固定值，不取当前时间。
	const issuedAt int64 = 1767225600
	expiresAt := issuedAt + 3600

	t := &ticket.Ticket{
		Subject: ticket.Subject{
			Kind:       ticket.KindAgent,
			ID:         "agent-cli-fixture",
			OnBehalfOf: "u-42",
		},
		Capabilities: []ticket.Capability{
			{
				Resource:    ticket.ResourceNote,
				Actions:     []string{ticket.ActionRead},
				Constraints: &ticket.Constraints{CreatedAfter: "-30d"},
			},
			{
				Resource: ticket.ResourceTask,
				Actions:  []string{ticket.ActionRead, ticket.ActionWrite},
			},
		},
		IssuedAt:  issuedAt,
		ExpiresAt: &expiresAt,
		Nonce:     "fixture-nonce-0001",
	}

	payload, err := ticket.MarshalPayload(t)
	if err != nil {
		fail(err)
	}
	raw, err := ticket.Sign(t, seed)
	if err != nil {
		fail(err)
	}
	pub, err := ticket.PublicKeyHex(seed)
	if err != nil {
		fail(err)
	}

	// 自己先验一遍：签出一张验不过的夹具，比没有夹具更糟 ——
	// Rust 侧会红，而你会先怀疑 Rust。
	if _, err := ticket.Verify(raw, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), issuedAt+100); err != nil {
		fail(fmt.Errorf("夹具自验失败（不该发生）: %w", err))
	}

	fmt.Println("# LandcNote 跨语言票据夹具 —— 由 LandcPermission 的 Go 实现签发。")
	fmt.Println("# 重新生成：cd repos/LandcPermission && go run ./tests/fixtures/genfixture")
	fmt.Println("# 校验方：LandcNote rust/core-note/tests/go_ticket.rs（用 issued_at+100 当「现在」）。")
	fmt.Println("#")
	fmt.Println("# 种子固定为 32 个 0x42，issued_at 固定为 2026-01-01T00:00:00Z。")
	fmt.Println("# 下面三行是机器读的，改格式要同时改 go_ticket.rs。")
	fmt.Printf("pubkey=%s\n", pub)
	fmt.Printf("issued_at=%d\n", issuedAt)
	fmt.Printf("expires_at=%d\n", expiresAt)
	fmt.Println()
	fmt.Println("# payload（base64 之前的内容，便于人眼比对字段名与顺序）")
	fmt.Printf("payload=%s\n", payload)
	fmt.Println()
	fmt.Println("# 票本体：base64url(payload).base64url(sig)，无填充")
	fmt.Printf("ticket=%s\n", raw)
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "生成夹具失败: %v\n", err)
	os.Exit(1)
}
