package ticket

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

// fixedSeed 是测试夹具用的种子。固定值不是为了方便，是为了让
// payload 与签名字节可复现 —— 换个种子，golden 断言就没法钉死。
var fixedSeed = bytes.Repeat([]byte{0x42}, ed25519.SeedSize)

// nowForTest 是一个固定时刻，2026-01-01 00:00:00 UTC。
const nowForTest int64 = 1767225600

func sample() *Ticket {
	return &Ticket{
		Subject: Subject{Kind: KindAgent, ID: "agent-cli", OnBehalfOf: "u-1"},
		Capabilities: []Capability{
			{
				Resource:    ResourceNote,
				Actions:     []string{ActionRead},
				Constraints: &Constraints{CreatedAfter: "-30d"},
			},
			{Resource: ResourceTask, Actions: []string{ActionRead, ActionWrite}},
		},
		IssuedAt: nowForTest,
		Nonce:    "n-1",
	}
}

// TestPayloadGolden 钉死 payload 字节。
//
// 这条断言的作用不是「现在对」，而是「以后改字段顺序 / 加 omitempty / 打开
// HTML 转义时立刻红」。payload 字节是签名的输入，它一变，所有已签发的票
// 都验不过 —— 但这种错只在跨版本时才暴露，本地跑什么都正常。
func TestPayloadGolden(t *testing.T) {
	got, err := MarshalPayload(sample())
	if err != nil {
		t.Fatalf("MarshalPayload: %v", err)
	}

	// 逐字节与 Rust serde 的输出形状对齐：
	//   - 键顺序 = 结构体声明顺序
	//   - on_behalf_of 有值才出现
	//   - constraints / created_after 有值才出现
	//   - actions 是数组，空也给 []（这里非空，但 task 那条没有 constraints 键）
	want := `{"subject":{"kind":"agent","id":"agent-cli","on_behalf_of":"u-1"},` +
		`"capabilities":[` +
		`{"resource":"note","actions":["read"],"constraints":{"created_after":"-30d"}},` +
		`{"resource":"task","actions":["read","write"]}` +
		`],"issued_at":1767225600,"nonce":"n-1"}`

	if string(got) != want {
		t.Errorf("payload 字节变了 —— 签名的输入变了，已签发的票会集体失效\n got: %s\nwant: %s", got, want)
	}
}

// TestPayloadGoldenWithExpiry 钉死带 expires_at 的 payload。
//
// 为什么单独一条：上面那条样本没有 expires_at。如果只留那一条，
// 把 `expires_at` 的 json tag 拼成 `expire_at` 也不会红 —— 而 Rust 侧
// 对 `expires_at` 标了 `#[serde(default)]`，拼错会被静默当成 None，
// 于是**本该过期的票变成永不过期**。这是最坏的失败形态：
// 不报错、不告警，只是撤销窗口从「几小时」变成「永远」。
func TestPayloadGoldenWithExpiry(t *testing.T) {
	tk := sample()
	exp := nowForTest + 3600
	tk.ExpiresAt = &exp

	got, err := MarshalPayload(tk)
	if err != nil {
		t.Fatalf("MarshalPayload: %v", err)
	}
	want := `{"subject":{"kind":"agent","id":"agent-cli","on_behalf_of":"u-1"},` +
		`"capabilities":[` +
		`{"resource":"note","actions":["read"],"constraints":{"created_after":"-30d"}},` +
		`{"resource":"task","actions":["read","write"]}` +
		`],"issued_at":1767225600,"expires_at":1767229200,"nonce":"n-1"}`

	if string(got) != want {
		t.Errorf("带 expires_at 的 payload 与期望不同\n got: %s\nwant: %s", got, want)
	}
}

// TestPayloadKeySet 断言 payload 里出现的键**集合**恰好是协议规定的那些。
//
// 与逐条 golden 互补：golden 保证「值对了」，这条保证「键名一个不多一个不少」。
// 任何 json tag 拼错、多加了字段、少写了字段，都会在这里红 ——
// 而且它与具体取值无关，所以样本怎么改都不用维护。
func TestPayloadKeySet(t *testing.T) {
	tk := sample()
	exp := nowForTest + 3600
	tk.ExpiresAt = &exp

	payload, err := MarshalPayload(tk)
	if err != nil {
		t.Fatalf("MarshalPayload: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil {
		t.Fatalf("payload 不是合法 JSON: %v", err)
	}

	assertKeys(t, "顶层", raw, []string{"subject", "capabilities", "issued_at", "expires_at", "nonce"})

	var subject map[string]json.RawMessage
	if err := json.Unmarshal(raw["subject"], &subject); err != nil {
		t.Fatalf("subject 不是对象: %v", err)
	}
	assertKeys(t, "subject", subject, []string{"kind", "id", "on_behalf_of"})

	var caps []map[string]json.RawMessage
	if err := json.Unmarshal(raw["capabilities"], &caps); err != nil {
		t.Fatalf("capabilities 不是数组: %v", err)
	}
	if len(caps) != 2 {
		t.Fatalf("capabilities 长度应为 2，得到 %d", len(caps))
	}
	assertKeys(t, "capabilities[0]", caps[0], []string{"resource", "actions", "constraints"})
	assertKeys(t, "capabilities[1]", caps[1], []string{"resource", "actions"})

	var cons map[string]json.RawMessage
	if err := json.Unmarshal(caps[0]["constraints"], &cons); err != nil {
		t.Fatalf("constraints 不是对象: %v", err)
	}
	assertKeys(t, "constraints", cons, []string{"created_after"})

	// 顺手确认类型：issued_at 是数字不是字符串（Rust 的 i64 不认 "123"）。
	var issuedAt int64
	if err := json.Unmarshal(raw["issued_at"], &issuedAt); err != nil {
		t.Errorf("issued_at 必须是数字，实际: %s", raw["issued_at"])
	}
}

// assertKeys 比较键集合，多一个少一个都报出来。
func assertKeys(t *testing.T, where string, obj map[string]json.RawMessage, want []string) {
	t.Helper()
	got := make([]string, 0, len(obj))
	for k := range obj {
		got = append(got, k)
	}
	sort.Strings(got)
	sorted := append([]string(nil), want...)
	sort.Strings(sorted)
	if len(got) != len(sorted) {
		t.Errorf("%s 的键集合不同\n got: %v\nwant: %v", where, got, sorted)
		return
	}
	for i := range got {
		if got[i] != sorted[i] {
			t.Errorf("%s 的键集合不同\n got: %v\nwant: %v", where, got, sorted)
			return
		}
	}
}

// TestNoHTMLEscape 确认关掉了 HTML 转义。
// 开着的话，ID 里有个 `<` 就变成 `\u003c`，与 serde 不一致。
func TestNoHTMLEscape(t *testing.T) {
	tk := sample()
	tk.Subject.ID = "a<b>&c"
	got, err := MarshalPayload(tk)
	if err != nil {
		t.Fatalf("MarshalPayload: %v", err)
	}
	if bytes.Contains(got, []byte(`\u003c`)) || bytes.Contains(got, []byte(`\u0026`)) {
		t.Errorf("payload 仍带 HTML 转义（与 serde 不一致）: %s", got)
	}
	if !strings.Contains(string(got), `"id":"a<b>&c"`) {
		t.Errorf("ID 应原样输出: %s", got)
	}
}

// TestEmptySlicesKeepBrackets 确认空数组不会被 omitempty 吃掉。
// serde 的 Vec 序列化成 []，省掉键会变成 missing field。
func TestEmptySlicesKeepBrackets(t *testing.T) {
	tk := sample()
	tk.Capabilities = []Capability{{Resource: ResourceNote, Actions: []string{ActionRead}}}
	got, err := MarshalPayload(tk)
	if err != nil {
		t.Fatalf("MarshalPayload: %v", err)
	}
	if !strings.Contains(string(got), `"actions":["read"]`) {
		t.Errorf("actions 应始终是数组: %s", got)
	}
	if strings.Contains(string(got), "constraints") {
		t.Errorf("nil 的 constraints 不该出现: %s", got)
	}
	if strings.Contains(string(got), "expires_at") {
		t.Errorf("nil 的 expires_at 不该出现: %s", got)
	}
}

// TestSignVerifyRoundTrip 是签发端自洽的最低要求。
func TestSignVerifyRoundTrip(t *testing.T) {
	raw, err := Sign(sample(), fixedSeed)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pub := ed25519.NewKeyFromSeed(fixedSeed).Public().(ed25519.PublicKey)

	got, err := Verify(raw, pub, nowForTest)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Subject.ID != "agent-cli" || got.Subject.OnBehalfOf != "u-1" {
		t.Errorf("主体往返后变了: %+v", got.Subject)
	}
	if len(got.Capabilities) != 2 {
		t.Fatalf("能力数量往返后变了: %d", len(got.Capabilities))
	}
	if got.Capabilities[0].Constraints == nil || got.Capabilities[0].Constraints.CreatedAfter != "-30d" {
		t.Errorf("约束往返后变了: %+v", got.Capabilities[0].Constraints)
	}
}

// TestTamperedPayloadRejected 是「签名覆盖的是 payload 字节」的证明。
func TestTamperedPayloadRejected(t *testing.T) {
	raw, err := Sign(sample(), fixedSeed)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pub := ed25519.NewKeyFromSeed(fixedSeed).Public().(ed25519.PublicKey)

	// 把 subject 从 agent 改成 system：形状仍然合法，只有签名能拦。
	payload, _, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	forged := strings.Replace(string(payload), `"kind":"agent"`, `"kind":"system"`, 1)
	if forged == string(payload) {
		t.Fatal("替换没生效，测试本身写错了")
	}
	_, sig, _ := Parse(raw)
	tampered := b64.EncodeToString([]byte(forged)) + "." + b64.EncodeToString(sig)

	if _, err := Verify(tampered, pub, nowForTest); err == nil {
		t.Error("改过 payload 的票应当验签失败")
	}
}

// TestPublicKeyHexStable 确认公钥导出稳定 —— 它会被人抄进 CLI 的 --pubkey，
// 换个种子就变，但同一种子必须永远同一串。
func TestPublicKeyHexStable(t *testing.T) {
	first, err := PublicKeyHex(fixedSeed)
	if err != nil {
		t.Fatalf("PublicKeyHex: %v", err)
	}
	second, _ := PublicKeyHex(fixedSeed)
	if first != second {
		t.Errorf("同一 seed 两次导出不一致: %s vs %s", first, second)
	}
	if len(first) != 64 {
		t.Errorf("ed25519 公钥 hex 应为 64 字符，得到 %d: %s", len(first), first)
	}
	if _, err := PublicKeyHex([]byte{1, 2, 3}); err == nil {
		t.Error("长度不对的种子应报错")
	}
}

// TestValidateRejectsBadShapes 逐条钉住形状校验。
func TestValidateRejectsBadShapes(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Ticket)
		want   string // 期望的错误里包含的子串
	}{
		{"未知 kind", func(t *Ticket) { t.Subject.Kind = "robot" }, "subject.kind"},
		{"空 subject.id", func(t *Ticket) { t.Subject.ID = "  " }, "subject.id"},
		{"空 nonce", func(t *Ticket) { t.Nonce = "" }, "nonce"},
		{"无能力", func(t *Ticket) { t.Capabilities = nil }, "capabilities"},
		{"issued_at 非正", func(t *Ticket) { t.IssuedAt = 0 }, "issued_at"},
		{"expires_at 不晚于 issued_at", func(t *Ticket) { v := t.IssuedAt; t.ExpiresAt = &v }, "expires_at"},
		{"未知 resource", func(t *Ticket) { t.Capabilities[0].Resource = "calendar" }, "不在协议内"},
		{"空 actions", func(t *Ticket) { t.Capabilities[0].Actions = nil }, "actions 不能为空"},
		{"未知 action", func(t *Ticket) { t.Capabilities[0].Actions = []string{"execute"} }, "未知动作"},
		{"重复 action", func(t *Ticket) {
			t.Capabilities[0].Actions = []string{ActionRead, ActionRead}
		}, "重复"},
		{"约束出现在 write 上", func(t *Ticket) {
			t.Capabilities[1].Constraints = &Constraints{CreatedAfter: "-7d"}
		}, "规则 2"},
		{"约束是空对象", func(t *Ticket) {
			t.Capabilities[0].Constraints = &Constraints{}
		}, "空对象"},
		{"相对时间缺 d", func(t *Ticket) {
			t.Capabilities[0].Constraints.CreatedAfter = "-30"
		}, "只接受"},
		{"相对时间多余后缀", func(t *Ticket) {
			t.Capabilities[0].Constraints.CreatedAfter = "-30dd"
		}, "只接受"},
		{"相对时间 0 天", func(t *Ticket) {
			t.Capabilities[0].Constraints.CreatedAfter = "-0d"
		}, "只接受"},
		{"相对时间正号", func(t *Ticket) {
			t.Capabilities[0].Constraints.CreatedAfter = "+30d"
		}, "只接受"},
		{"相对时间带空格", func(t *Ticket) {
			t.Capabilities[0].Constraints.CreatedAfter = "-30d "
		}, "只接受"},
		{"相对时间超上限", func(t *Ticket) {
			t.Capabilities[0].Constraints.CreatedAfter = "-3651d"
		}, "上限"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tk := sample()
			c.mutate(tk)
			err := tk.Validate()
			if err == nil {
				t.Fatal("应当校验失败，实际通过了")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("错误信息应包含 %q，实际: %v", c.want, err)
			}
			// 签不出来才是真的拒 —— Validate 只被 Sign 调用，但这里再钉一层。
			if _, err := Sign(tk, fixedSeed); err == nil {
				t.Error("Sign 不该签出一张形状不合法的票")
			}
		})
	}
}

// TestValidateAcceptsGoodShapes 是对照组：合法的形状不能被误拒。
func TestValidateAcceptsGoodShapes(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Ticket)
	}{
		{"最简", func(t *Ticket) {}},
		{"长期票（无 expires_at）", func(t *Ticket) { t.ExpiresAt = nil }},
		{"多个资源", func(t *Ticket) {
			t.Capabilities = append(t.Capabilities,
				Capability{Resource: ResourceNotebook, Actions: []string{ActionRead}})
		}},
		{"同一 subject 自分（无 on_behalf_of）", func(t *Ticket) {
			t.Subject = Subject{Kind: KindUser, ID: "u-1"}
		}},
		{"上限整好 3650 天", func(t *Ticket) {
			t.Capabilities[0].Constraints.CreatedAfter = "-3650d"
		}},
		{"一天", func(t *Ticket) {
			t.Capabilities[0].Constraints.CreatedAfter = "-1d"
		}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tk := sample()
			c.mutate(tk)
			if err := tk.Validate(); err != nil {
				t.Errorf("不该被拒: %v", err)
			}
		})
	}
}

// TestRelativeDays 钉住 HTTP 入参到协议字符串的换算。
func TestRelativeDays(t *testing.T) {
	if got, err := RelativeDays(30); err != nil || got != "-30d" {
		t.Errorf("RelativeDays(30) = %q, %v", got, err)
	}
	for _, bad := range []int{0, -1, MaxRelativeDays + 1} {
		if _, err := RelativeDays(bad); err == nil {
			t.Errorf("RelativeDays(%d) 应当报错", bad)
		}
	}
}
