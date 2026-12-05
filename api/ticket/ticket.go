package ticket

import (
	"github.com/gin-gonic/gin"

	v1 "github.com/LandcLi/LandcPermission/api/ticket/v1"
	"github.com/LandcLi/landc-go/frame/pkg/di"
)

// TicketController 是票据的 HTTP 入口。
//
// # 为什么这几个方法收 *gin.Context 而不是 context.Context
//
// 它们要读 `Authorization` 头。项目的 controller 惯例是收 context.Context，
// 而框架传进来的是 `c.Request.Context()` —— 一个干净的标准 context，里面
// 没有 HTTP 信息。要在那套签名下拿到头，就得自己在中间件里往 ctx 塞值，
// 再约定一个 key；那是一条隐式契约，看接口签名完全看不出来。
//
// 收 *gin.Context 是显式的：签名本身就写着「我要 HTTP 上下文」。
// 框架的 createHandler 原生支持这种签名（见 landc-go frame/pkg/web/handler.go）。
type TicketController interface {
	// Issue 用调用方的 SSO 令牌换一张票。
	//
	// 鉴权**不依赖框架的 JWT 中间件**：那套用本服务自己的 HS256 密钥，
	// 而调用方带的是 SSO 签发的令牌。本方法自己调 SSO 自省（introspect）。
	// 这也是这三个路由被登记进 AuthWithSkip 的原因 —— 详见 LandcPermission.go。
	Issue(ctx *gin.Context, req *v1.IssueTicketRequest) (*v1.IssueTicketResponse, error)

	// Revoke 撤销一张票。只能撤自己的。
	Revoke(ctx *gin.Context, req *v1.RevokeTicketRequest) (*v1.RevokeTicketResponse, error)

	// RevokeAccount 撤销账号名下全部未过期票（服务间调用，X-Service-Key 鉴权）。
	RevokeAccount(ctx *gin.Context, req *v1.RevokeAccountRequest) (*v1.RevokeAccountResponse, error)

	// PublicKey 取签发公钥。不需要令牌 —— 公钥本来就是公开信息，
	// 而且数据平面在配 `--pubkey` 时就要拿到它。
	PublicKey(ctx *gin.Context, req *v1.PublicKeyRequest) (*v1.PublicKeyResponse, error)

	// Audit 查签发记录。默认只看自己的票；查全部需要 `ticket:read` 权限。
	Audit(ctx *gin.Context, req *v1.AuditRequest) (*v1.AuditResponse, error)
}

// TicketGateway 是票据控制器的服务网关。
var TicketGateway = di.NewGateway[TicketController]("ticket.controller")

// GetTicketController 返回已注册的实现。
func GetTicketController() TicketController {
	return TicketGateway.Get()
}
