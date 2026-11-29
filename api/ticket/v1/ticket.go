package v1

import "github.com/LandcLi/landc-go/frame/pkg/meta"

// 票据的三个端点。
//
// # 为什么入参是结构化 JSON 而不是 `note:read?created_after=-30d` 字符串
//
// 那条字符串语法现在只有 Rust 会解析。如果 HTTP 入参也用字符串，Go 就要
// 再写一遍解析器 —— 两份实现，两种对边界的理解（`-30d` 后面多个空格算不算错？
// actions 用 `+` 还是 `,`？）。协议里最容易被复制错的恰恰是这种小语法。
//
// 所以：字符串语法**只存在于数据平面**（给人用），HTTP 走结构化字段，
// Go 只做结构映射（`created_after_days: 30` → `"-30d"`）。这样两边
// 不需要对同一段文本达成一致，只需要对同一组语义达成一致。

// CapabilitySpec 是一条申请的能力。
type CapabilitySpec struct {
	// Resource 只认 note / notebook / folder / task / task_list。
	Resource string `json:"resource" binding:"required"`
	// Actions 只认 read / write / delete。
	Actions []string `json:"actions" binding:"required,min=1,max=3"`
	// Constraints 可选。规则 2：带约束的能力只能申请 read。
	Constraints *ConstraintsSpec `json:"constraints"`
}

// ConstraintsSpec 是能力约束。
type ConstraintsSpec struct {
	// CreatedAfterDays 表示「只看最近 N 天创建的」。0 或不传表示不约束。
	//
	// 用天数而不是时间戳：时区与时钟漂移不进协议（与 Rust 侧
	// `RelativeTime` 同一个理由）。上限 3650 天，超了拒签。
	CreatedAfterDays int `json:"created_after_days"`
}

// IssueTicketRequest 用一枚 SSO 令牌换一张票。
type IssueTicketRequest struct {
	meta.Meta    `path:"/api/ticket/issue" method:"POST"`
	Capabilities []CapabilitySpec `json:"capabilities" binding:"required,min=1,max=20"`
	// TTLSeconds 是期望有效期。0 表示用服务端默认值。
	// 实际值还会被「配置上限」与「令牌剩余有效期」钳制 —— 看响应里的 ttl_clamped_by。
	TTLSeconds int64 `json:"ttl_seconds"`
	// Nonce 可选。给了就必须是没用过的（用于幂等重试时识别重复提交）。
	Nonce string `json:"nonce"`
}

// IssueTicketResponse 是签发结果。
type IssueTicketResponse struct {
	// Ticket 是 `base64url(payload).base64url(sig)`，直接交给数据平面。
	Ticket string `json:"ticket"`
	Nonce  string `json:"nonce"`

	IssuedAt  int64 `json:"issued_at"`
	ExpiresAt int64 `json:"expires_at"`

	// Subject 是票上的主体。回给调用方是为了让它能核对「我被记成了谁」——
	// agent 的身份取自令牌的 client_id，调用方可能并不知道自己被记成这个。
	SubjectKind string `json:"subject_kind"`
	SubjectID   string `json:"subject_id"`
	OnBehalfOf  string `json:"on_behalf_of,omitempty"`

	// TTLSeconds 是**实际生效**的有效期。ttl_clamped_by 非空时它与请求值不同，
	// 调用方必须看这个值而不是自己算的。
	TTLSeconds   int64  `json:"ttl_seconds"`
	TTLClampedBy string `json:"ttl_clamped_by,omitempty"`
}

// RevokeTicketRequest 撤销一张票。
type RevokeTicketRequest struct {
	meta.Meta `path:"/api/ticket/revoke" method:"POST"`
	Nonce     string `json:"nonce" binding:"required"`
	// Reason 是撤销原因。留空允许，但会记进审计 —— 撤错时这是唯一的线索。
	Reason string `json:"reason"`
}

// RevokeTicketResponse 是撤销结果。
type RevokeTicketResponse struct {
	Nonce string `json:"nonce"`
	// Exported 是重写后的撤销表路径。空表示未配置导出（撤销不会传给数据平面）。
	Exported string `json:"exported,omitempty"`
	// RevocationCount 是撤销表当前总条数，便于判断「这次是不是真写进去了」。
	RevocationCount int `json:"revocation_count"`
}

// PublicKeyRequest 取签发公钥。GET，无入参。
type PublicKeyRequest struct {
	meta.Meta `path:"/api/ticket/pubkey" method:"GET"`
}

// PublicKeyResponse 是公钥。
type PublicKeyResponse struct {
	// PublicKey 是 64 个 hex 字符（ed25519，32 字节）。
	PublicKey string `json:"public_key"`
	// Algorithm 固定 "ed25519"，便于将来换算法时调用方能分辨。
	Algorithm string `json:"algorithm"`
}
