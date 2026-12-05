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

// RevokeAccountRequest 撤销某个账号名下的全部未过期票（D053）。
//
// # 为什么这个端点不要用户令牌，要服务密钥
//
// 调用方是账号系统（LandcUserManager）的注销/改密流程。那一刻用户可能
// 已经不存在（注销），或手里的令牌正是即将被作废的那个（改密）——
// 拿用户令牌调用在这个时机上天然不可靠。而「谁有权撤销」必须钉死，
// 否则任意人传一个 user_id 就能把别人踢下线。所以：共享密钥 +
// 只接受内网调用，与 SSO 调 LUM `/userinfo` 的做法同一条路子。
//
// 路径放在 `/api/ticket/` 下，但不进「票据端点=用户令牌」那套鉴权：
// 控制器里第一行校验 X-Service-Key，没配密钥时恒 401（漏配只会更严格）。
type RevokeAccountRequest struct {
	meta.Meta `path:"/api/ticket/revoke-account" method:"POST"`

	// UserID 是要撤销的账号 ID（与 LUM users.id 同一套，不是 u- 前缀字符串）。
	// 主体格式 (`u-<id>`) 由本服务拼，不让账号系统知道票协议的内部写法。
	UserID uint `json:"user_id" binding:"required"`
	// Reason 是撤销原因（如 "account-deactivated" / "password-changed"），进审计。
	Reason string `json:"reason"`
}

// RevokeAccountResponse 是批量撤销结果。
type RevokeAccountResponse struct {
	Subject         string `json:"subject"`
	Revoked         int    `json:"revoked"`
	AlreadyRevoked  int    `json:"already_revoked"`
	Active          int    `json:"active"`
	Exported        string `json:"exported,omitempty"`
	RevocationCount int    `json:"revocation_count"`
}

// PublicKeyResponse 是公钥。
type PublicKeyResponse struct {
	// PublicKey 是 64 个 hex 字符（ed25519，32 字节）。
	PublicKey string `json:"public_key"`
	// Algorithm 固定 "ed25519"，便于将来换算法时调用方能分辨。
	Algorithm string `json:"algorithm"`
}

// AuditRequest 查签发记录。
//
// # 为什么用 GET + query 而不是 POST + JSON
//
// 这是只读查询，GET 可被 curl / 浏览器直接打开、可缓存、可在日志里完整复现。
// 审计是出事时第一个要用的东西，少一步「拼一个 JSON body」都是好的。
//
// # 为什么游标是 before_id 而不是时间
//
// 同一秒签多张票很正常（脚本批量换票）。按 issued_at 做游标会把这批同秒记录
// 整批跳过或重复 —— 分页在审计里漏数据，比不能分页严重得多。
// id 自增且唯一，顺序与签发顺序一致，是天然稳定的游标。
type AuditRequest struct {
	meta.Meta `path:"/api/ticket/audit" method:"GET"`

	// All 为 true 查全部；需要 `ticket:read` 权限（Permission 侧命名空间）。
	All bool `json:"all" source:"query"`
	// Subject 只看某个主体（`u-<id>` / `agent-<client_id>`）。
	// 指向别人时同样需要 `ticket:read`。与 all 同时给会 400。
	Subject string `json:"subject" source:"query"`
	// BeforeID 是分页游标：传上一页的 next_before_id。
	BeforeID uint `json:"before_id" source:"query"`
	// SinceIssuedAt 只看该时刻（unix 秒）之后签发的票。
	SinceIssuedAt int64 `json:"since_issued_at" source:"query"`
	// Limit 每页条数，默认 50，上限 200（超了被钳制，不会报错）。
	Limit int `json:"limit" source:"query"`
}

// AuditItemResponse 是一条签发记录。
type AuditItemResponse struct {
	Nonce         string `json:"nonce"`
	SubjectKind   string `json:"subject_kind"`
	SubjectID     string `json:"subject_id"`
	OnBehalfOf    string `json:"on_behalf_of,omitempty"`
	Capabilities  string `json:"capabilities"`
	IssuedAt      int64  `json:"issued_at"`
	ExpiresAt     int64  `json:"expires_at"`
	CallerTokenFP string `json:"caller_token_fp,omitempty"`

	// Revoked 与其后的字段来自撤销表。审计要回答的第一个问题永远是
	// 「这张票现在还活着吗」—— 让调用方自己去 join 撤销表是设计上的偷懒。
	Revoked      bool   `json:"revoked"`
	RevokedAt    int64  `json:"revoked_at,omitempty"`
	RevokedBy    string `json:"revoked_by,omitempty"`
	RevokeReason string `json:"revoke_reason,omitempty"`
}

// AuditResponse 是审计结果。
type AuditResponse struct {
	Items []AuditItemResponse `json:"items"`
	// NextBeforeID 为 0 表示没有更多。非零时也可能下一页为空
	// （恰好一页的边界情形）—— 空页是准确的，猜「有没有下一页」才会错。
	NextBeforeID uint `json:"next_before_id"`
}
