package landcpermission

// 管理面（`/api/permission/*` 与 `/api/role/*`）的鉴权。
//
// # 为什么不能复用框架的 JWT 中间件
//
// 框架的 `middleware.Auth()` 用**本服务自己的** HS256 密钥（`jwt.secret`）验令牌。
// 但管理接口的真实调用方是「配权限的人」—— 他手里只有 **SSO 签发**的令牌。
// 两把密钥不同，所以照框架默认走，所有合法调用都会在中间件那一层 401。
//
// 这个洞此前一直存在，只是没被发现：`tests/sqlite` 里的管理端点测试走的是
// `RegisterHandlers`（库模式，不挂中间件），而独立部署走 `InitWithConfig`
// （挂中间件）。**测试验的那条路，和线上跑的那条路不是同一条** ——
// 与 D044「只验不出现的断言」同一类错误：绿的是测试，不是功能。
//
// 接入演练（`tooling/onboard-drill.sh`）撞出来时才暴露：脚本走管理接口
// 授权失败，退回 seed 程序插库。也就是说「接入一个新应用」这件事，
// 至今仍然需要写 Go 并拿到服务器上的配置文件。这正是阶跃 2 条件四
// （从决定做到可用 ≤ 1 天）的唯一硬阻塞。
//
// # 为什么认 SSO 令牌，而不是发一张本服务的令牌
//
// 另一条路是加一个「令牌交换」端点：拿 SSO 令牌换一张本服务 JWT，然后管理
// 端点照旧验 HS256。否决它的原因是它凭空长出第二套凭据的生命周期 ——
// 交换出来的令牌多久过期、怎么吊销、注销 SSO 之后还能用多久，每一个问题
// 都是新的洞（D046 刚为票据体系回答过一遍同样的问题）。
//
// 认 SSO 令牌不引入第二套权威：谁能管理由 SSO 说「这个人是谁」+ 本服务说
// 「这个人能不能管权限」两句话共同决定，各管各的，没有中间凭据需要维护。
//
// # 判据
//
// 通过自省只回答「你是谁」。**能不能管**是另一个问题，用两把尺子量：
//
//  1. `other.security.admin_user_ids` 里点名的人 —— 引导用，见
//     `config.SecurityConfig` 的说明；
//  2. 否则查权限表：持有 `(permission, manage)` 的人。
//
// 第 2 条让「谁是管理员」变成一条**可审计的数据**（谁在什么时候被谁授了
// 这个权限），而不是散落在配置文件里的名单。名单只用于让第一次授权成为可能。
//
// # 失败分类
//
// 三种错必须分开，混了会让人查错方向：
//   - 401：令牌无效 / 过期 / 已撤销 —— 去重新登录；
//   - 403：令牌有效，但这个人没有管理权限 —— 去找管理员授权；
//   - 503：SSO 不可达 / 管理面没配置 / 查权限时数据库不可用 —— 找运维。
//
// 尤其 403 与 503 不能混：把「数据库抖了一下」报成「你没有权限」，
// 运维会去找权限配置，实际问题在数据库。

import (
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"

	"github.com/LandcLi/landc-go/frame/pkg/response"

	"github.com/LandcLi/LandcPermission/service"
)

const (
	// ManageResource / ManageAction 是进入管理面所需的权限对。
	//
	// 用一条普通权限而不是布尔标志：这样「授某人管理权」可以走已有的
	// 授权接口、写进已有审计、带 expires_at 自动过期 —— 不需要为管理员
	// 单独发明一套生命周期。
	ManageResource = "permission"
	ManageAction   = "manage"
)

// managePathPrefixes 是管理端点的路径前缀。
//
// 用前缀而不是逐条列举：端点有 23 个，逐条维护必然会漂（新增一条忘了加，
// 它就裸奔）。前缀的代价是「/api/permissionXXX」这种相邻路径会被误判 ——
// 但本服务的路由形状固定是 `/api/<模块>/<动作>`，不存在这种路径。
var managePathPrefixes = []string{"/api/permission/", "/api/role/"}

// IsManagePath 判断某个请求路径是否属于管理面。
func IsManagePath(path string) bool {
	for _, p := range managePathPrefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// managePermissionChecker 是管理面判定「能不能管」所需的最小能力。
//
// 窄接口而不是直接吃 PermissionService：本中间件只问一个问题
// （这个用户有没有 (ManageResource, ManageAction)），收整个服务会让
// 测试被迫实现二十多个方法 —— 那是「测试写不动 → 干脆不写」的起点
// （与 `service.CapabilityChecker` 同一判断）。
//
// service.PermissionService 天然满足本接口，装配处直接传它即可。
type managePermissionChecker interface {
	CheckPermission(userID uint, resource, action string) (bool, error)
}

// manageAuthority 是管理面鉴权当前持有的能力。
//
// 用可变持有而不是构造时注入：中间件在 `server.Engine().Use()` 时就装上了，
// 而自省器与权限服务要到 `initInfrastructure` 才就绪。两者的时序差一步，
// 所以中间件每次请求现取。
type manageAuthority struct {
	mu       sync.RWMutex
	verifier service.IdentityVerifier
	checker  managePermissionChecker
	admins   map[uint]struct{}
	// disabled 非空表示管理面不可用，内容是给调用方看的原因。
	// 不能用「verifier == nil」表示：那既可能是「没配 SSO」，也可能是
	// 「配了但装配失败」，前者要 503 并指引配置，后者是 bug，不该静默同等处理。
	disabled string
}

var manageAuth = &manageAuthority{}

// confer 装配管理面鉴权能力。admins 为空是合法的（只认权限表）。
func (m *manageAuthority) confer(verifier service.IdentityVerifier, checker managePermissionChecker, admins []uint) {
	set := make(map[uint]struct{}, len(admins))
	for _, id := range admins {
		if id > 0 {
			set[id] = struct{}{}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.verifier = verifier
	m.checker = checker
	m.admins = set
	m.disabled = ""
}

// disable 标记管理面不可用，并记下原因。
func (m *manageAuthority) disable(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.verifier = nil
	m.checker = nil
	m.admins = nil
	m.disabled = reason
}

type manageSnapshot struct {
	verifier service.IdentityVerifier
	checker  managePermissionChecker
	admins   map[uint]struct{}
	disabled string
}

func (m *manageAuthority) snapshot() manageSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return manageSnapshot{m.verifier, m.checker, m.admins, m.disabled}
}

// canManage 判断某个用户是否有管理权限。
//
// 返回 (false, err) 表示**问不到**（数据库不可用），调用方必须报 503 而不是 403。
// 这两者混起来会让一次数据库抖动看起来像「你的权限被撤了」。
func (s manageSnapshot) canManage(userID uint) (bool, error) {
	if _, ok := s.admins[userID]; ok {
		return true, nil
	}
	if s.checker == nil {
		return false, errors.New("权限服务未装配")
	}
	return s.checker.CheckPermission(userID, ManageResource, ManageAction)
}

// manageGuard 是管理端点的鉴权中间件。
//
// 必须与 `AuthWithSkip(manageEndpointPaths()...)` 配合：框架中间件先把管理路径
// 放行，再由本中间件接管。**两处任何一处漏了，端点就是裸的** ——
// 为此有一条按已注册路由遍历的测试（`TestEveryManageRouteRequiresIdentity`）
// 钉住「每个管理端点都必须先过身份这一关」。
func manageGuard() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !IsManagePath(c.Request.URL.Path) {
			c.Next()
			return
		}

		snap := manageAuth.snapshot()
		if snap.disabled != "" {
			response.ErrorWithHTTPStatus(c, http.StatusServiceUnavailable,
				response.CodeInternalServerError, "管理接口不可用："+snap.disabled)
			c.Abort()
			return
		}

		token, err := bearerToken(c)
		if err != nil {
			response.Unauthorized(c, err.Error())
			c.Abort()
			return
		}

		identity, err := snap.verifier.Verify(c.Request.Context(), token)
		if err != nil {
			switch {
			case errors.Is(err, service.ErrIdentityUnavailable):
				// SSO 抖动不是「你没登录」—— 报 401 会让客户端清掉本地令牌，
				// 用户被踢下线，而问题在服务端。
				response.ErrorWithHTTPStatus(c, http.StatusServiceUnavailable,
					response.CodeExternalAPIError, "SSO 不可达，无法校验令牌："+err.Error())
			default:
				response.Unauthorized(c, "令牌无效："+err.Error())
			}
			c.Abort()
			return
		}

		allowed, err := snap.canManage(identity.UserID)
		if err != nil {
			response.ErrorWithHTTPStatus(c, http.StatusServiceUnavailable,
				response.CodeDatabaseError, "查询管理权限失败："+err.Error())
			c.Abort()
			return
		}
		if !allowed {
			response.Forbidden(c, "没有管理权限（需要 "+ManageResource+":"+ManageAction+
				"，或由 other.security.admin_user_ids 指定）")
			c.Abort()
			return
		}

		// 与框架中间件保持同一组键：下游控制器按 `user_id` 取当前用户，
		// 换一条鉴权路径不该让它们拿到不同的东西。
		c.Set("user_id", identity.UserID)
		c.Set("username", identity.Username)
		c.Next()
	}
}

// bearerToken 从 Authorization 头取出 Bearer 令牌。
//
// 与 `internal/controller/ticket` 的同名逻辑一致（两处都要：票据端点在控制器里
// 取，管理端点在中间件里取）。差异在错误处理：控制器把它包成业务错误码，
// 这里直接给 401 —— 中间件层没有业务语义。
func bearerToken(c *gin.Context) (string, error) {
	head := c.GetHeader("Authorization")
	if head == "" {
		return "", errors.New("缺少 Authorization 头（管理接口需要 SSO 签发的 Bearer 令牌）")
	}
	scheme, rest, ok := strings.Cut(head, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(rest) == "" {
		return "", errors.New("Authorization 头格式应为 `Bearer <token>`")
	}
	return strings.TrimSpace(rest), nil
}
