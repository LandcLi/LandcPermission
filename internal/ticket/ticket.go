// Package ticket 是票据的编解码与签名，纯函数，不碰 DB / HTTP。
//
// # 为什么单独一个包
//
// 票的序列化是这个功能里唯一「错了会静默失效」的地方：Go 侧多一个 omitempty，
// Rust 侧就少一个字段；字段顺序变了，payload 字节就变了。把它做成纯函数包，
// 才能在不知道路由、数据库、配置的情况下把形状钉死并单测。
//
// # 与 Rust 的对齐方式
//
// Rust 侧 `core-note/src/ticket.rs` 的 serde 定义是本包的唯一真源，字段名、
// 顺序、可选性逐条对应：
//
//	Rust                                  Go
//	Subject { kind, id, on_behalf_of }    Subject{Kind, ID, OnBehalfOf}       (omitempty)
//	Capability { resource, actions,       Capability{Resource, Actions,
//	             constraints }                         Constraints}            (omitempty)
//	Constraints { created_after }         Constraints{CreatedAfter}           (omitempty)
//	Ticket { subject, capabilities,       Ticket{Subject, Capabilities,
//	         issued_at, expires_at, nonce }        IssuedAt, ExpiresAt, Nonce}
//
// 三处刻意的取舍：
//   - `actions` / `capabilities` **不加** omitempty。Rust 的 `Vec` 序列化成 `[]`，
//     加了 omitempty 就会省掉整个键，serde 直接报 missing field。
//   - 关掉 HTML 转义。Go 默认把 `<` `>` `&` 写成 `\u003c` 这种，serde 不转义。
//     虽然两边都能解析，但 payload 字节会不一样，比对和排查都变难。
//   - `on_behalf_of` 用 `omitempty` 而不是指针。Rust 是 `Option<String>`，
//     `Some("")` 与 `None` 语义不同 —— 用空串 + omitempty 保证「要么有值要么没键」，
//     避免签出 `{"on_behalf_of":""}` 这种 Rust 会解析成 `Some("")` 的形状。
package ticket

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// 资源与动作是闭合枚举。新增应用要改协议版本，不许在这里偷偷加。
const (
	ResourceNote     = "note"
	ResourceNotebook = "notebook"
	ResourceFolder   = "folder"
	ResourceTask     = "task"
	ResourceTaskList = "task_list"
)

const (
	ActionRead   = "read"
	ActionWrite  = "write"
	ActionDelete = "delete"
)

// 主体种类。
const (
	KindUser   = "user"
	KindAgent  = "agent"
	KindSystem = "system"
)

// b64 是票据用的编码：base64url、无填充。
// 与 Rust 侧 `URL_SAFE_NO_PAD` 完全一致 —— 换了填充方式，票就解不开。
var b64 = base64.RawURLEncoding

// Subject 是一次调用的主体。
//
// `OnBehalfOf` 与 `ID` 并列进审计；Rust 侧的 `assert_subject` 认这两个之一。
type Subject struct {
	Kind       string `json:"kind"`
	ID         string `json:"id"`
	OnBehalfOf string `json:"on_behalf_of,omitempty"`
}

// Constraints 目前只允许一个键（05 要素三）。
type Constraints struct {
	// CreatedAfter 形如 "-30d"。**不接受绝对时间戳**：时区与时钟漂移不进协议。
	CreatedAfter string `json:"created_after,omitempty"`
}

// Capability 是「对某类资源能做哪些动作」。
type Capability struct {
	Resource    string       `json:"resource"`
	Actions     []string     `json:"actions"`
	Constraints *Constraints `json:"constraints,omitempty"`
}

// Ticket 是一张待签的票。
type Ticket struct {
	Subject      Subject      `json:"subject"`
	Capabilities []Capability `json:"capabilities"`
	IssuedAt     int64        `json:"issued_at"`
	// ExpiresAt 为 nil 表示长期票，靠撤销表失效（v1 允许）。
	ExpiresAt *int64 `json:"expires_at,omitempty"`
	// Nonce 是撤销表的定位键。
	Nonce string `json:"nonce"`
}

// 形状校验用的白名单。
var (
	validResources = map[string]bool{
		ResourceNote: true, ResourceNotebook: true, ResourceFolder: true,
		ResourceTask: true, ResourceTaskList: true,
	}
	validActions = map[string]bool{
		ActionRead: true, ActionWrite: true, ActionDelete: true,
	}
	validKinds = map[string]bool{KindUser: true, KindAgent: true, KindSystem: true}
)

// relativeRe 是 `-<正整数>d` 的完整匹配。
//
// 用 `^...$` 而不是 Search：`-30d ` 这种带空格的、`-30dd` 这种重复后缀的
// 都必须拒。宽松匹配会让「签出去能验过、但语义不是想要的」票流到生产。
var relativeRe = regexp.MustCompile(`^-([1-9][0-9]*)d$`)

// MaxRelativeDays 是 `created_after` 的上限（10 年）。
//
// 定上限不是为了安全，是为了抓错：把「30 天」写成「30000」时，
// 上限会当场拒，而不是签出一张「什么都能读」的票看起来一切正常。
const MaxRelativeDays = 3650

// Validate 校验形状，返回第一条问题。
//
// 这是签发端的**自校验**：签出一张 Rust 会拒的票，错误会在使用时刻才暴露，
// 而那时调用方只会看到「票据格式错误」，根本不知道是签发端的问题。
// 所以这里的规则与 Rust `verify_ticket` 一一对应，宁可签不出来。
func (t *Ticket) Validate() error {
	if !validKinds[t.Subject.Kind] {
		return fmt.Errorf("subject.kind 只认 user|agent|system，收到 %q", t.Subject.Kind)
	}
	if strings.TrimSpace(t.Subject.ID) == "" {
		return errors.New("subject.id 不能为空")
	}
	if strings.TrimSpace(t.Nonce) == "" {
		return errors.New("nonce 不能为空（撤销表靠它定位）")
	}
	if len(t.Capabilities) == 0 {
		return errors.New("capabilities 不能为空（不给能力的票没有意义）")
	}
	if t.IssuedAt <= 0 {
		return errors.New("issued_at 必须是正数（unix 秒）")
	}
	if t.ExpiresAt != nil && *t.ExpiresAt <= t.IssuedAt {
		return fmt.Errorf("expires_at=%d 不晚于 issued_at=%d", *t.ExpiresAt, t.IssuedAt)
	}

	for i, cap := range t.Capabilities {
		if !validResources[cap.Resource] {
			return fmt.Errorf("capabilities[%d].resource=%q 不在协议内", i, cap.Resource)
		}
		if len(cap.Actions) == 0 {
			return fmt.Errorf("capabilities[%d].actions 不能为空", i)
		}
		seen := make(map[string]bool, len(cap.Actions))
		for _, a := range cap.Actions {
			if !validActions[a] {
				return fmt.Errorf("capabilities[%d].actions 含未知动作 %q", i, a)
			}
			if seen[a] {
				return fmt.Errorf("capabilities[%d].actions 重复 %q", i, a)
			}
			seen[a] = true
		}

		// 规则 2：约束只允许出现在 read 上，否则整张票拒。
		//
		// 为什么不是「忽略 write 上的约束」：那会让调用方以为「这张票只能改
		// 最近 30 天的」而实际能改全部 —— 票上写着的限制不生效，比不写更危险。
		if cap.Constraints != nil {
			if cap.Constraints.CreatedAfter == "" {
				return fmt.Errorf("capabilities[%d].constraints 是空对象（要么去掉，要么给 created_after）", i)
			}
			if !relativeRe.MatchString(cap.Constraints.CreatedAfter) {
				return fmt.Errorf(
					"capabilities[%d].constraints.created_after=%q 只接受 -<正整数>d（如 \"-30d\"）",
					i, cap.Constraints.CreatedAfter,
				)
			}
			days, _ := strconv.Atoi(cap.Constraints.CreatedAfter[1 : len(cap.Constraints.CreatedAfter)-1])
			if days > MaxRelativeDays {
				return fmt.Errorf(
					"capabilities[%d].constraints.created_after 超过上限 %d 天（收到 %d，是不是多写了个 0）",
					i, MaxRelativeDays, days,
				)
			}
			for _, a := range cap.Actions {
				if a != ActionRead {
					return fmt.Errorf(
						"capabilities[%d]：约束出现在 %s 动作上（规则 2：只允许 read）", i, a,
					)
				}
			}
		}
	}
	return nil
}

// MarshalPayload 产出 payload 字节。**签名签的就是这份字节**，不是 base64 串。
//
// 关闭 HTML 转义的理由：Go 默认把 `<` `>` `&` 写成 `\u003c` / `\u003e` / `\u0026`，
// 而 serde 不转义。两边虽然都能解析，但同一个票在两套实现下字节不同，
// golden 比对、日志排查、以及「把 payload 打印出来人看」都会变难。
func MarshalPayload(t *Ticket) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(t); err != nil {
		return nil, fmt.Errorf("序列化票失败: %w", err)
	}
	// Encoder 每条记录后加一个换行，签名不要它。
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Sign 校验形状、序列化、签名，返回 `base64url(payload).base64url(sig)`。
//
// seed 是 32 字节 ed25519 种子 —— 与 Rust `ticket-issue` 的 `--key` 文件同格式
// （32 字节 hex），所以两边可以互换密钥，便于把现有测试夹具搬过来。
func Sign(t *Ticket, seed []byte) (string, error) {
	if len(seed) != ed25519.SeedSize {
		return "", fmt.Errorf("私钥必须是 %d 字节种子，收到 %d", ed25519.SeedSize, len(seed))
	}
	if err := t.Validate(); err != nil {
		return "", err
	}
	payload, err := MarshalPayload(t)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), payload)
	return b64.EncodeToString(payload) + "." + b64.EncodeToString(sig), nil
}

// PublicKeyHex 由种子导出公钥（hex），用于灌给数据平面的 `--pubkey`。
func PublicKeyHex(seed []byte) (string, error) {
	if len(seed) != ed25519.SeedSize {
		return "", fmt.Errorf("私钥必须是 %d 字节种子，收到 %d", ed25519.SeedSize, len(seed))
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return fmt.Sprintf("%x", pub), nil
}

// ParsePublicKeyHex 校验一把 hex 公钥（64 个 hex 字符）。
//
// 存在的原因：轮换期仍信任的旧公钥要在**启动时**逐把验过。若留到验签时才发现
// 某把是坏的，症状是「某张旧票被判签名失败」—— 那看起来像票据问题，会把人
// 从票一路查到时钟漂移，而真正的错在配置文件里少了一个字符。
func ParsePublicKeyHex(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	raw, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("公钥不是 hex: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf(
			"公钥必须是 %d 字节（%d 个 hex 字符），实际 %d 字节",
			ed25519.PublicKeySize, ed25519.PublicKeySize*2, len(raw),
		)
	}
	return ed25519.PublicKey(raw), nil
}

// Parse 把票串拆回 payload 与签名（不验签，给测试和排查用）。
func Parse(raw string) (payload, sig []byte, err error) {
	head, tail, ok := strings.Cut(raw, ".")
	if !ok {
		return nil, nil, errors.New("票必须是 base64url(payload).base64url(sig) 两段")
	}
	if head == "" || tail == "" {
		return nil, nil, errors.New("票的两段都不能为空")
	}
	if payload, err = b64.DecodeString(head); err != nil {
		return nil, nil, fmt.Errorf("payload 不是 base64url: %w", err)
	}
	if sig, err = b64.DecodeString(tail); err != nil {
		return nil, nil, fmt.Errorf("签名不是 base64url: %w", err)
	}
	return payload, sig, nil
}

// UnmarshalPayload 反序列化 payload，用于「自己签的票自己读得回来」的自检。
func UnmarshalPayload(payload []byte) (*Ticket, error) {
	var t Ticket
	if err := json.Unmarshal(payload, &t); err != nil {
		return nil, fmt.Errorf("payload 不是合法的票: %w", err)
	}
	return &t, nil
}

// Verify 验签 + 形状校验 + 过期检查。
//
// 这是给测试和诊断用的**本地**实现。生产的数据平面用 Rust 的 `verify_ticket`，
// 两边不共享代码 —— 本函数的用途是「签发端自己先验一遍」，
// 让「签出一张验不过的票」在签发这一步就红。
func Verify(raw string, pub ed25519.PublicKey, nowSecs int64) (*Ticket, error) {
	payload, sig, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, payload, sig) {
		return nil, errors.New("签名验证失败")
	}
	t, err := UnmarshalPayload(payload)
	if err != nil {
		return nil, err
	}
	if err := t.Validate(); err != nil {
		return nil, err
	}
	if t.ExpiresAt != nil && nowSecs >= *t.ExpiresAt {
		return nil, errors.New("票已过期")
	}
	return t, nil
}

// RelativeDays 把天数转成协议里的 `-<n>d`。
func RelativeDays(days int) (string, error) {
	if days <= 0 {
		return "", fmt.Errorf("created_after_days 必须为正，收到 %d", days)
	}
	if days > MaxRelativeDays {
		return "", fmt.Errorf("created_after_days 超过上限 %d，收到 %d", MaxRelativeDays, days)
	}
	return fmt.Sprintf("-%dd", days), nil
}
