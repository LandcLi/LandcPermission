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
	// 那是个拒绝服务面。管理员批量撤销留给后续（需要 ticket:admin 权限点）。
	//
	// 撤销成功后**同步重写撤销表文件**，数据平面下一次读就能看到（同机 1 秒内）。
	Revoke(ctx context.Context, token string, req RevokeRequest) (*RevokeResult, error)

	// PublicKey 返回签发公钥（hex）。数据平面用它验签。
	PublicKey() (string, error)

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

func (unconfiguredTicket) PublicKey() (string, error) { return "", ErrTicketNotConfigured }

func (unconfiguredTicket) ExportRevocations() (string, error) { return "", ErrTicketNotConfigured }
