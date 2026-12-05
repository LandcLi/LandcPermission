package ticket

import (
	"crypto/subtle"
	"errors"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/LandcLi/landc-go/api/core"
	"github.com/LandcLi/landc-go/frame/pkg/di"

	ticketapi "github.com/LandcLi/LandcPermission/api/ticket"
	v1 "github.com/LandcLi/LandcPermission/api/ticket/v1"
	"github.com/LandcLi/LandcPermission/internal/ticket"
	"github.com/LandcLi/LandcPermission/service"
	"github.com/LandcLi/LandcPermission/utility/config"
)

func init() {
	di.Provide[ticketapi.TicketController]("ticket.controller", &ticketControllerImpl{})
}

type ticketControllerImpl struct{}

var _ ticketapi.TicketController = (*ticketControllerImpl)(nil)

// 错误码取 landc-go 的统一体系，HTTP 状态由 web 层按码段映射：
// 40100→401、40300→403、40400→404、40001→400、50300→503。
const (
	codeInvalidParams = int(core.ErrorCodeInvalidParams) // 40001
	codeUnauthorized  = int(core.ErrorCodeUnauthorized)  // 40100
	codeForbidden     = int(core.ErrorCodeForbidden)     // 40300
	codeNotFound      = int(core.ErrorCodeNotFound)      // 40400
	codeUnavailable   = 50300
)

func (c *ticketControllerImpl) Issue(ctx *gin.Context, req *v1.IssueTicketRequest) (*v1.IssueTicketResponse, error) {
	token, err := bearerToken(ctx)
	if err != nil {
		return nil, err
	}

	in := service.IssueRequest{
		Capabilities: convertCaps(req.Capabilities),
		TTLSeconds:   req.TTLSeconds,
		Nonce:        strings.TrimSpace(req.Nonce),
	}

	res, err := service.GetTicketService().Issue(ctx.Request.Context(), token, in)
	if err != nil {
		return nil, mapErr(err)
	}

	return &v1.IssueTicketResponse{
		Ticket:       res.Ticket,
		Nonce:        res.Nonce,
		IssuedAt:     res.IssuedAt,
		ExpiresAt:    res.ExpiresAt,
		SubjectKind:  res.SubjectKind,
		SubjectID:    res.SubjectID,
		OnBehalfOf:   res.OnBehalfOf,
		TTLSeconds:   res.TTLSeconds,
		TTLClampedBy: res.TTLClampedBy,
	}, nil
}

func (c *ticketControllerImpl) Revoke(ctx *gin.Context, req *v1.RevokeTicketRequest) (*v1.RevokeTicketResponse, error) {
	token, err := bearerToken(ctx)
	if err != nil {
		return nil, err
	}

	res, err := service.GetTicketService().Revoke(ctx.Request.Context(), token, service.RevokeRequest{
		Nonce:  strings.TrimSpace(req.Nonce),
		Reason: strings.TrimSpace(req.Reason),
	})
	if err != nil {
		return nil, mapErr(err)
	}

	return &v1.RevokeTicketResponse{
		Nonce:           res.Nonce,
		Exported:        res.Exported,
		RevocationCount: res.RevocationCount,
	}, nil
}

func (c *ticketControllerImpl) RevokeAccount(ctx *gin.Context, req *v1.RevokeAccountRequest) (*v1.RevokeAccountResponse, error) {
	if err := requireServiceKey(ctx); err != nil {
		return nil, err
	}

	res, err := service.GetTicketService().RevokeAccount(ctx.Request.Context(), req.UserID, strings.TrimSpace(req.Reason))
	if err != nil {
		return nil, mapErr(err)
	}

	return &v1.RevokeAccountResponse{
		Subject:         res.Subject,
		Revoked:         res.Revoked,
		AlreadyRevoked:  res.AlreadyRevoked,
		Active:          res.Active,
		Exported:        res.Exported,
		RevocationCount: res.RevocationCount,
	}, nil
}

// requireServiceKey 校验入站服务间调用凭证。
//
// 三个决定：
//
//  1. **不接受用户令牌**。调用发生在注销/改密流程中，用户可能已不存在，
//     或手里正是即将作废的令牌 —— 那个时机上「用户本人授权」不可用。
//  2. **未配置密钥时恒拒绝**（而不是放行）。漏配的表现是 401 且文案明确，
//     不是「端点裸奔」。
//  3. **恒定时间比较**。逐字节比较会把密钥泄漏成响应耗时差；这里成本为零，
//     没有理由不这么做。
func requireServiceKey(ctx *gin.Context) error {
	cfg := config.GetConfig()
	if cfg.ServiceAuth.Key == "" {
		return core.NewError(core.ErrorCode(codeUnauthorized),
			"该端点需要服务间调用凭证，但本服务未配置 other.service_auth.key")
	}
	got := ctx.GetHeader(serviceKeyHeader)
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(cfg.ServiceAuth.Key)) != 1 {
		return core.NewError(core.ErrorCode(codeUnauthorized), "服务间调用凭证无效（X-Service-Key）")
	}
	return nil
}

// serviceKeyHeader 是入站服务间调用凭证的请求头名，与 LandcUserManager、
// LandcSSO 用的同一个（三处必须一致，改一处要同步）。
const serviceKeyHeader = "X-Service-Key"

func (c *ticketControllerImpl) PublicKey(ctx *gin.Context, _ *v1.PublicKeyRequest) (*v1.PublicKeyResponse, error) {
	key, err := service.GetTicketService().PublicKey()
	if err != nil {
		return nil, mapErr(err)
	}
	return &v1.PublicKeyResponse{PublicKey: key, Algorithm: "ed25519"}, nil
}

func (c *ticketControllerImpl) Audit(ctx *gin.Context, req *v1.AuditRequest) (*v1.AuditResponse, error) {
	token, err := bearerToken(ctx)
	if err != nil {
		return nil, err
	}

	res, err := service.GetTicketService().Audit(ctx.Request.Context(), token, service.AuditQuery{
		All:           req.All,
		Subject:       strings.TrimSpace(req.Subject),
		BeforeID:      req.BeforeID,
		SinceIssuedAt: req.SinceIssuedAt,
		Limit:         req.Limit,
	})
	if err != nil {
		return nil, mapErr(err)
	}

	out := &v1.AuditResponse{
		Items:        make([]v1.AuditItemResponse, 0, len(res.Items)),
		NextBeforeID: res.NextBeforeID,
	}
	for _, it := range res.Items {
		out.Items = append(out.Items, v1.AuditItemResponse{
			Nonce:         it.Nonce,
			SubjectKind:   it.SubjectKind,
			SubjectID:     it.SubjectID,
			OnBehalfOf:    it.OnBehalfOf,
			Capabilities:  it.Capabilities,
			IssuedAt:      it.IssuedAt,
			ExpiresAt:     it.ExpiresAt,
			CallerTokenFP: it.CallerTokenFP,
			Revoked:       it.Revoked,
			RevokedAt:     it.RevokedAt,
			RevokedBy:     it.RevokedBy,
			RevokeReason:  it.RevokeReason,
		})
	}
	return out, nil
}

// bearerToken 从 Authorization 头取出 Bearer 令牌。
//
// 不复用框架中间件的解析：那套中间件用的是本服务自己的 HS256 密钥，
// 而这里要的是 SSO 签发的令牌原文 —— 我们只负责把它转交给 SSO 自省，
// 不在本地做任何判断。
func bearerToken(ctx *gin.Context) (string, error) {
	head := ctx.GetHeader("Authorization")
	if head == "" {
		return "", core.NewError(core.ErrorCode(codeUnauthorized),
			"缺少 Authorization 头（需要 SSO 签发的 Bearer 令牌）")
	}
	scheme, rest, ok := strings.Cut(head, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(rest) == "" {
		return "", core.NewError(core.ErrorCode(codeUnauthorized),
			"Authorization 头格式应为 `Bearer <token>`")
	}
	return strings.TrimSpace(rest), nil
}

// convertCaps 把传输层结构转成协议层的票能力。
//
// 只做结构映射，**不做语义判断**：`created_after_days` → `"-30d"` 的合法性
// （正整数、不超上限）由协议层 `Validate` 判定。放在这里判会让同一套规则
// 在两处维护，迟早不一致。
func convertCaps(specs []v1.CapabilitySpec) []ticket.Capability {
	out := make([]ticket.Capability, 0, len(specs))
	for _, s := range specs {
		c := ticket.Capability{
			Resource: s.Resource,
			Actions:  append([]string(nil), s.Actions...),
		}
		if s.Constraints != nil && s.Constraints.CreatedAfterDays != 0 {
			// 天数为 0 视作「不给约束」（JSON 里省略与显式 0 语义相同）。
			// 非法值原样传下去（比如负数），让协议层的 Validate 统一报错。
			c.Constraints = &ticket.Constraints{
				CreatedAfter: daysToRelative(s.Constraints.CreatedAfterDays),
			}
		}
		out = append(out, c)
	}
	return out
}

// daysToRelative 把天数写成协议要求的 `-<n>d`。
//
// 非法值不在这里拦，只是拼出来让协议层拒 —— 但负数拼出来是 "-(-1)d" 这种，
// 报错信息会很难懂。所以这里对非正数返回一个明显不合法但仍可读的形式，
// 让 Validate 的报错指向真正的原因。
func daysToRelative(days int) string {
	if days <= 0 {
		// 交给 Validate：它会说「只接受 -<正整数>d」。
		return "invalid"
	}
	return "-" + itoa(days) + "d"
}

// itoa 避免为一次转换引入 strconv 的 import 噪音。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// mapErr 把服务层错误翻译成带业务码的 HTTP 错误。
//
// 分类原则：调用方能自己纠正的（令牌过期、权限不足、参数错）给 4xx，
// 调用方纠正不了的（未配置、下游不可达）给 5xx。混成 500 会让调用方
// 重试一个永远不会成功的请求；混成 400 会让运维以为是自己用错了。
func mapErr(err error) error {
	switch {
	case err == nil:
		return nil

	case errors.Is(err, service.ErrIdentityInvalid):
		return apiErr(codeUnauthorized, "调用方身份无效、已过期或已撤销，请重新登录后重试", err)

	case errors.Is(err, service.ErrIdentityUnavailable):
		// 503 而不是 500：这是「等一下可能就好了」，调用方可以按可重试处理。
		return apiErr(codeUnavailable, "身份服务（SSO）暂时不可达，请稍后重试", err)

	case errors.Is(err, service.ErrTicketNotConfigured):
		return apiErr(codeUnavailable, "票据能力未启用：本服务未配置签发私钥或 SSO 地址（见 other.ticket 段）", err)

	case errors.Is(err, service.ErrTicketNotPermitted):
		// 带上 err.Error()：它包含**具体是哪条能力**（如 `task:write`）。
		// 只说「权限不足」会让调用方逐条试，而真正该做的是去申请那一条。
		// 这里不担心泄露：调用方本来就知道自己申请了什么。
		return apiErr(codeForbidden, err.Error()+"（请先申请对应权限）", err)

	case errors.Is(err, service.ErrTicketForbidden):
		return apiErr(codeForbidden, "无权操作这张票：只能撤销自己申请过的票", err)

	case errors.Is(err, service.ErrTicketNotFound):
		return apiErr(codeNotFound, "票据不存在", err)

	case errors.Is(err, service.ErrTicketBadRequest):
		return apiErr(codeInvalidParams, err.Error(), err)
	}

	// 认不出来的错误原样交给框架：它会给 500 并记录完整错误链。
	return err
}

// apiErr 构造带业务码的错误，并把原始错误挂在 Cause 上。
//
// Cause 不进响应体（web 层只透出 Code + Message，见 frame/pkg/web/handler.go），
// 但会被框架的日志打出来 —— 排查时能看到「为什么 401」的底层原因，
// 调用方只看得到「请重新登录」。
func apiErr(code int, msg string, cause error) *core.Error {
	e := core.NewError(core.ErrorCode(code), msg)
	e.Cause = cause
	return e
}
