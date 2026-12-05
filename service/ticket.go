package service

import (
	"context"
	"errors"
	"time"

	"github.com/LandcLi/LandcPermission/internal/ticket"
	"github.com/LandcLi/LandcPermission/model"
)

// IdentityVerifier 是「这枚令牌是谁」的判定能力。
//
// 接口定义在消费者侧（Permission），实现由 integration/ssoauth 提供，
// 与 OrgRoleProvider 同一套边界做法：Permission 不反向依赖 LandcSSO 的代码，
// 两个仓库可独立发布。
type IdentityVerifier interface {
	// Verify 返回令牌对应的身份。
	//   - 令牌无效/过期/撤销 → 返回包装了 ssoauth.ErrInactive 的错误
	//   - 自省服务不可达   → 返回包装了 ssoauth.ErrUnavailable 的错误
	// 两者都由调用方区分对待（前者 401、后者 503），不可混为一谈：
	// 混了会让 SSO 抖动时把用户踢下线。
	Verify(ctx context.Context, token string) (*CallerIdentity, error)
}

// CallerIdentity 是一次调用的调用方身份。
type CallerIdentity struct {
	UserID uint
	// Username 供审计，不参与判定。
	Username string
	// ClientID 非空表示「经某个 OAuth 客户端发起」，票的主体会被记成 agent。
	ClientID string
	Scope    string
	// ExpiresAt 是令牌自身的过期时刻（unix 秒）。
	// 票的有效期不得超出它 —— 见 TicketService.Issue 的说明。
	ExpiresAt int64
}

// CapabilityChecker 是票据签发要用的最小权限判定能力。
//
// 单独抽一个窄接口而不是直接吃 PermissionService：签发只需要「批量判一批
// (resource, action)」这件事。收整个 PermissionService 会让测试被迫实现
// 二十多个方法（或者嵌入 nil 接口等着 panic），实测下来那是「测试写不动 →
// 干脆不写」的起点。
//
// service.PermissionService 天然满足本接口（方法签名相同），所以装配处
// 直接传它即可，不需要适配器。
type CapabilityChecker interface {
	CheckPermissions(userID uint, checks []model.PermissionCheck) ([]model.PermissionCheckResult, error)
}

// TicketService 是票据的签发 / 撤销 / 导出。
//
// # 为什么签发要判权限
//
// 票是「授权的载体」，不是「授权的来源」。如果签发端点只要登录就给票，
// 那票据体系就退化成一个"把 RBAC 结果抄一遍"的中间层，抄错了没人发现。
// 所以签发时逐条问 Permission：申请的能力是否已被授予当前用户，任何一条
// 不被允许就整张拒签（不签"部分能力"的票 —— 那会让调用方以为自己能删）。
type TicketService interface {
	// Ready 返回票据能力是否可用（私钥是否已加载、SSO 地址是否配置）。
	// 未配置时返回错误，控制器据此返回 503 而不是 500。
	Ready() error

	// Issue 用一枚调用方令牌换一张票。
	//
	// 失败分类（由控制器映射到 HTTP 状态码）：
	//   - ErrTicketNotConfigured → 503
	//   - ssoauth.ErrInactive    → 401（该重新登录）
	//   - ssoauth.ErrUnavailable → 503（SSO 不可达，可重试）
	//   - ErrTicketNotPermitted  → 403（能力超出授权，该申请权限）
	//   - 其它                   → 400（入参不合法）
	Issue(ctx context.Context, token string, req IssueRequest) (*IssueResult, error)

	// Revoke 撤销一张票。
	//
	// 只允许撤销「自己的」票：票的 subject.id 或 on_behalf_of 必须等于
	// 调用方身份。这不是防篡改（有签名），是防止 A 撤销 B 的票 ——
	// 那是个拒绝服务面。管理员批量撤销留给 RevokeAccount（服务间调用）。
	//
	// 撤销成功后**同步重写撤销表文件**，数据平面下一次读就能看到（同机 1 秒内）。
	Revoke(ctx context.Context, token string, req RevokeRequest) (*RevokeResult, error)

	// RevokeAccount 撤销某个账号名下所有仍可能生效的票（D053）。
	//
	// # 为什么需要它
	//
	// 票是自包含 ed25519 凭据：数据平面本地验签 + 查撤销表，**不问主体还在不在**
	// （D018 离线可用的代价）。所以账号注销、改密这些「控制平面的事」碰不到
	// 已经发出去的票 —— 实测过：注销后旧票仍能读，这不是 bug，是没做。
	//
	// 语义是「以这个人为凭据的东西全停」：subject_id = u-<id> 与
	// on_behalf_of = u-<id> 两个方向都撤（agent 代持票同样算）。
	//
	// # 为什么没有 token 参数
	//
	// 调用方是账号系统的服务间调用（注销/改密流程），手上没有「这个用户的令牌」——
	// 用户可能已经不存在了，或正处在改密前一刻。所以身份校验不在这里，
	// 在控制器层用共享密钥（X-Service-Key）钉死；本方法只管批量撤销。
	//
	// 不存在的票、已撤销的票都不算错：这个操作是幂等的，返回值区分
	// 「这次新撤了几张」与「本来就撤过」。
	RevokeAccount(ctx context.Context, userID uint, reason string) (*RevokeAccountResult, error)

	// PublicKey 返回签发公钥（hex）。数据平面用它验签。
	PublicKey() (string, error)

	// Audit 查签发记录（含撤销状态）。
	//
	// # 为什么需要它
	//
	// 没有这个接口，控制平面是**只能写不能读**的：票签出去了、撤销了，记录都在
	// 库里，但要回答「这张票谁换的」「我上周给 agent 开了多久的权限」只能连数据库。
	// 一个不可观测的授权服务，出事时第一反应是「先关掉它」。
	//
	// # 谁能看谁
	//
	//   - 不带参数 → 只看自己：`u-<我>` 或 `agent-<我的 client_id>` 换出的票
	//   - all=true 或指定别人的 subject → 需要 `ticket:read` 权限（Permission 侧命名空间）
	//
	// `ticket:read` 是 Permission 自己资源表里的名字，**不是**票协议内的能力
	// （协议白名单只有 note/notebook/folder/task/task_list，申请 `ticket:read`
	// 的票会被协议层拒）。同一个词在两个命名空间里，读代码时别串。
	Audit(ctx context.Context, token string, q AuditQuery) (*AuditResult, error)

	// ExportRevocations 把撤销表导出到配置的路径，返回导出条数。
	// Revoke 内部会调用它；单独暴露是为了「库被外部改过之后手工重建文件」。
	ExportRevocations() (string, error)
}

// IssueRequest 是签发入参（已从 HTTP 层解耦，不含 token —— 它在 ctx 之外单传）。
type IssueRequest struct {
	// Capabilities 是申请的能力。为空即拒（不给能力的票没有意义）。
	Capabilities []ticket.Capability
	// TTLSeconds 是期望的有效期；0 表示用配置的默认值。
	// 实际值会被配置上限与「令牌剩余有效期」双重钳制。
	TTLSeconds int64
	// Nonce 可指定，便于调用方幂等重试；为空则服务端生成。
	Nonce string
}

// IssueResult 是签发结果。
type IssueResult struct {
	// Ticket 是 `base64url(payload).base64url(sig)`。
	Ticket string
	Nonce  string
	// IssuedAt / ExpiresAt 是 unix 秒。ExpiresAt 为 0 表示长期票。
	IssuedAt  int64
	ExpiresAt int64
	// Subject 是票上的主体，回给调用方便于核对「我被记成了谁」。
	SubjectKind string
	SubjectID   string
	OnBehalfOf  string
	// TTLSeconds 是**实际**生效的有效期。与请求不同时会与请求值不等，
	// 调用方必须看这个而不是自己算的 —— 被钳制过还按请求值算是错的。
	TTLSeconds int64
	// TTLClampedBy 说明有效期被什么钳制了："" / "max_ttl" / "token_remaining"。
	TTLClampedBy string
}

// RevokeRequest 是撤销入参。
type RevokeRequest struct {
	Nonce  string
	Reason string
}

// RevokeResult 是撤销结果。
type RevokeResult struct {
	Nonce string
	// Exported 是重写后的撤销表路径。
	Exported string
	// RevocationCount 是撤销表当前总条数。
	RevocationCount int
}

// RevokeAccountResult 是按账号批量撤销的结果。
type RevokeAccountResult struct {
	// Subject 是被撤销的主体（`u-<id>`），回给调用方便于核对对象。
	Subject string
	// Revoked 是本次**新写入**的撤销条数（已撤销的不计入）。
	Revoked int
	// AlreadyRevoked 是命中记录里本来就已撤销的条数。
	AlreadyRevoked int
	// Active 是本次查到的未过期票总数（= Revoked + AlreadyRevoked）。
	Active int
	// Exported 是重写后的撤销表路径。空表示未配置导出（撤销不会传给数据平面）。
	Exported string
	// RevocationCount 是撤销表当前总条数。
	RevocationCount int
}

// AuditQuery 是审计查询入参。
type AuditQuery struct {
	// All 为 true 表示查全部（需要 ticket:read 权限）。
	All bool
	// Subject 非空表示只看该主体（`u-<id>` 或 `agent-<client_id>`）。
	// 指向别人时同样需要 ticket:read。
	Subject string
	// BeforeID 是分页游标（上一页最后一条的 id）；0 表示第一页。
	BeforeID uint
	// SinceIssuedAt 是时间过滤（unix 秒），0 表示不限。
	SinceIssuedAt int64
	// Limit 是每页条数；0 用默认值，超过上限会被钳制。
	Limit int
}

// AuditItem 是一条签发记录的对外形状。
type AuditItem struct {
	Nonce         string
	SubjectKind   string
	SubjectID     string
	OnBehalfOf    string
	Capabilities  string
	IssuedAt      int64
	ExpiresAt     int64 // 0 表示长期票
	CallerTokenFP string

	// Revoked 与其后的字段来自撤销表。未撤销时 RevokedAt 为 0。
	//
	// 合成一条记录而不是要求调用方自己 join：审计要回答的第一个问题
	// 永远是「这张票现在还活着吗」，把这个问题留给调用方去拼是设计上的偷懒。
	Revoked      bool
	RevokedAt    int64
	RevokedBy    string
	RevokeReason string
}

// AuditResult 是审计结果。
type AuditResult struct {
	Items []AuditItem
	// NextBeforeID 是下一页游标；0 表示没有更多。
	//
	// 注意：返回「恰好一页」时也可能给出非零游标（此时下一页为空）。
	// 不为此多查一条：那是为了省掉一次空请求，代价是让「有没有下一页」
	// 变成一个可能撒谎的字段 —— 而空页本身是准确的。
	NextBeforeID uint
}

// 票据服务的错误分类。控制器靠 errors.Is 映射状态码。
var (
	// ErrTicketNotConfigured 表示票据能力未启用（缺私钥或 SSO 地址）。
	ErrTicketNotConfigured = errors.New("票据能力未配置")

	// ErrTicketNotPermitted 表示申请的能力超出调用方已有授权。
	ErrTicketNotPermitted = errors.New("申请的能力超出已有授权")

	// ErrTicketBadRequest 表示入参不合法（TTL 超上限、能力形状错等）。
	ErrTicketBadRequest = errors.New("票据请求不合法")

	// ErrTicketNotFound 表示要撤销的票不存在。
	ErrTicketNotFound = errors.New("票据不存在")

	// ErrTicketForbidden 表示越权操作（撤别人的票）。
	ErrTicketForbidden = errors.New("无权操作这张票")

	// ErrIdentityInvalid 表示调用方的令牌无效、已过期或已撤销。
	// 与下面的 Unavailable 必须分开：混成一个，SSO 抖一下就会把所有用户踢下线。
	ErrIdentityInvalid = errors.New("调用方身份无效或已过期")

	// ErrIdentityUnavailable 表示身份服务（SSO）不可达。
	ErrIdentityUnavailable = errors.New("身份服务不可达")
)

// TicketOptions 是装配票据服务需要的配置。
//
// 私钥由调用方（bootstrap）从文件读出并解码后传入 —— service 层不碰文件系统，
// 这样「启动时读一次、坏了就起不来」这条判断留在 bootstrap，可单独测。
type TicketOptions struct {
	// Seed 是 32 字节 ed25519 种子。与 Rust `ticket-issue` 的 --key 文件同格式。
	Seed []byte
	// RetiredPublicKeys 是轮换期仍信任的旧公钥（hex，64 字符一把）。
	//
	// **只影响 `/pubkey` 的返回值，不影响签票。** 用途见
	// `config.TicketConfig.RetiredPubkeyFile` 的注释：换钥匙时先让数据平面
	// 同时拿新旧两把，等旧票过期再把旧的摘掉 —— 期间没人需要重签票。
	RetiredPublicKeys []string
	// DefaultTTL 是请求未指定 ttl_seconds 时用的有效期。
	DefaultTTL time.Duration
	// MaxTTL 是硬上限。请求超过它会被钳到它（并在响应里说明）。
	MaxTTL time.Duration
	// RevocationFile 是撤销表导出路径。为空表示只写库、不导出文件
	// （那样数据平面只能读到旧表，撤销不会生效 —— bootstrap 会 warn）。
	RevocationFile string
}

// ticketSvc 由 internal/service_impl/ticket 的 Configure 装配。
//
// 用包级变量而不是 di 容器：di.Provide 是「已注册就跳过」，而票据能力需要在
// 测试里反复装配不同的私钥/SSO 地址；跳过会让第二次装配静默失效，
// 表现为「改了配置但行为没变」—— 比直接覆盖难查得多。
var ticketSvc TicketService

// RegisterTicketService 装配票据服务实现。仅供 internal/service_impl/ticket 调用。
func RegisterTicketService(impl TicketService) {
	ticketSvc = impl
}

// GetTicketService 返回票据服务。未装配时返回一个「永远说未配置」的实现，
// 而不是 nil —— 控制器里有 4 处调用点，每处都判空迟早漏一处。
func GetTicketService() TicketService {
	if ticketSvc == nil {
		return unconfiguredTicket{}
	}
	return ticketSvc
}

// unconfiguredTicket 是未装配时的占位实现。
type unconfiguredTicket struct{}

func (unconfiguredTicket) Ready() error { return ErrTicketNotConfigured }

func (unconfiguredTicket) Issue(context.Context, string, IssueRequest) (*IssueResult, error) {
	return nil, ErrTicketNotConfigured
}

func (unconfiguredTicket) Revoke(context.Context, string, RevokeRequest) (*RevokeResult, error) {
	return nil, ErrTicketNotConfigured
}

func (unconfiguredTicket) RevokeAccount(context.Context, uint, string) (*RevokeAccountResult, error) {
	return nil, ErrTicketNotConfigured
}

func (unconfiguredTicket) PublicKey() (string, error) { return "", ErrTicketNotConfigured }

func (unconfiguredTicket) Audit(context.Context, string, AuditQuery) (*AuditResult, error) {
	return nil, ErrTicketNotConfigured
}

func (unconfiguredTicket) ExportRevocations() (string, error) { return "", ErrTicketNotConfigured }
