package landcpermission

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/gin-gonic/gin"

	framecache "github.com/LandcLi/landc-go/frame/pkg/cache"
	frameconfig "github.com/LandcLi/landc-go/frame/pkg/config"
	framedb "github.com/LandcLi/landc-go/frame/pkg/db"
	"github.com/LandcLi/landc-go/frame/pkg/di"
	"github.com/LandcLi/landc-go/frame/pkg/meta"
	"github.com/LandcLi/landc-go/frame/pkg/middleware"
	"github.com/LandcLi/landc-go/frame/pkg/web"
	"github.com/LandcLi/landc-go/log/facade"

	manageauditapi "github.com/LandcLi/LandcPermission/api/manageaudit"
	manageauditv1 "github.com/LandcLi/LandcPermission/api/manageaudit/v1"
	"github.com/LandcLi/LandcPermission/api/permission"
	permissionv1 "github.com/LandcLi/LandcPermission/api/permission/v1"
	"github.com/LandcLi/LandcPermission/api/role"
	rolev1 "github.com/LandcLi/LandcPermission/api/role/v1"
	ticketapi "github.com/LandcLi/LandcPermission/api/ticket"
	ticketv1 "github.com/LandcLi/LandcPermission/api/ticket/v1"
	"github.com/LandcLi/LandcPermission/dao"
	"github.com/LandcLi/LandcPermission/integration/orgrole"
	"github.com/LandcLi/LandcPermission/integration/ssoauth"
	_ "github.com/LandcLi/LandcPermission/internal" // 触发默认实现注册（DI）
	permissionsvc "github.com/LandcLi/LandcPermission/internal/service_impl/permission"
	ticketsvc "github.com/LandcLi/LandcPermission/internal/service_impl/ticket"
	ticketlib "github.com/LandcLi/LandcPermission/internal/ticket"
	"github.com/LandcLi/LandcPermission/model"
	"github.com/LandcLi/LandcPermission/service"
	"github.com/LandcLi/LandcPermission/utility/config"
	"github.com/LandcLi/LandcPermission/utility/logger"
)

// InitDefault 从配置文件路径初始化，返回 web.Server。
// 框架全权管理配置加载，LPM 仅通过 config.GetConfig() 做类型化访问。
func InitDefault(configPath string) (*web.Server, error) {
	if err := frameconfig.InitGlobalConfigWithPathAndEnv(configPath); err != nil {
		return nil, fmt.Errorf("框架加载配置失败: %w", err)
	}
	return InitWithConfig(config.GetConfig())
}

// InitWithConfig 从配置对象初始化，返回 web.Server。
func InitWithConfig(cfg *config.Config) (*web.Server, error) {
	if cfg == nil {
		return nil, fmt.Errorf("配置不能为空")
	}
	if cfg.Server.GinMode != "" {
		gin.SetMode(cfg.Server.GinMode)
	}

	server := web.NewServer(&web.ServerConfig{
		Addr: fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port),
	})

	// 框架级中间件（trace / CORS / recovery / 鉴权）
	//
	// 两个鉴权中间件串联，各管一段：
	//   authMiddleware   —— 框架 JWT，跳过票据端点与**管理端点**；
	//   manageGuard      —— 接管管理端点：认 SSO 令牌 + 判管理权限。
	//
	// 顺序不能反：manageGuard 只处理管理路径，非管理路径必须已经由
	// authMiddleware 做过判断（否则一个都不认识，请求直穿到控制器）。
	server.Engine().Use(
		middleware.Trace(), middleware.CORS(), middleware.Recovery(),
		authMiddleware(), manageGuard(),
	)

	if err := initInfrastructure(cfg); err != nil {
		return nil, err
	}

	if cfg.Server.UserDefaultRoute {
		if err := RegisterToRouter(server); err != nil {
			return nil, err
		}
	}
	return server, nil
}

// InitWithConfigAndGin 使用已有 Gin 引擎初始化（库模式 / 嵌入到宿主）。
func InitWithConfigAndGin(cfg *config.Config, ginEngine *gin.Engine) error {
	if cfg == nil {
		return fmt.Errorf("配置不能为空")
	}
	if ginEngine == nil {
		return fmt.Errorf("gin 引擎不能为空")
	}
	if cfg.Server.GinMode != "" {
		gin.SetMode(cfg.Server.GinMode)
	}

	ginEngine.Use(middleware.Trace(), middleware.CORS(), middleware.Recovery())

	if err := initInfrastructure(cfg); err != nil {
		return err
	}
	if cfg.Server.UserDefaultRoute {
		return RegisterHandlers(ginEngine)
	}
	return nil
}

// authMiddleware 是框架 JWT 中间件，跳过票据端点与**管理端点**。
//
// # 为什么要跳过票据端点
//
// 框架的 `middleware.Auth()` 用**本服务自己的** HS256 密钥验令牌（jwt.secret）。
// 而票据端点的调用方带的是 **SSO 签发的**令牌 —— 两把密钥不同，
// 不跳过的话，所有合法调用都会在中间件那一层被 401，根本到不了控制器。
//
// # 跳过后谁给票据端点鉴权
//
// 控制器内部：`service.GetTicketService().Issue/Revoke` 第一件事就是调 SSO
// 的自省接口验证令牌。所以「跳过」不等于「不鉴权」，只是把鉴权的位置从
// 中间件挪到了控制器 —— 而且验的是同一个权威（SSO），比本地验更严格
// （本地验只看签名与 exp，自省还能识别已撤销的令牌）。
//
// `publickey` 也跳过：公钥本来就是公开信息，数据平面在配 `--pubkey` 时
// 就要拿到它，要求先登录才能取会让首次接入凭空多一道手续。
//
// # 为什么要跳过管理端点（以及跳过后谁管）
//
// 同一个理由，但结论不同：管理端点同样由 SSO 令牌调用，所以框架这层必须跳过；
// 不同的是一跳过去就没人管了 —— 票据端点在控制器里自鉴权，而管理端点有 23 个
// 控制器方法，逐个加鉴权必然漏。所以管理端点交给紧随其后的 `manageGuard`
// 中间件统一接管（认 SSO 令牌 + 判「这个人能不能管权限」）。
//
// # 一处必须守住的纪律
//
// 票据这三个路径的鉴权全靠控制器自己的第一行。**新增任何票据端点时，
// 必须同时把它加进 skip 列表，并在控制器里做身份校验** —— 忘了做，
// 那个端点就是裸的。`internal/controller/ticket` 的测试钉住了
// 「不带令牌 → 401」，加端点时请同时加一条同样的断言。
//
// 管理端点的纪律略有不同：新端点只要落在 `/api/permission/` 或 `/api/role/`
// 前缀下，`manageGuard` 就自动接管；但**仍要加进 skip 列表**，否则框架那层
// 先把它 401 掉。漏加的后果是「端点用不了」（响亮），不是「端点裸奔」（安静）——
// 方向算安全，但仍然是个故障。`TestEveryManageRouteRequiresIdentity` 遍历
// 已注册路由来钉这一点。
func authMiddleware() gin.HandlerFunc {
	paths := append(ticketEndpointPaths(), manageEndpointPaths()...)
	return middleware.AuthWithSkip(paths...)
}

// manageEndpointPaths 返回管理端点的路径列表（供框架中间件跳过）。
//
// 与 ticketEndpointPaths 同一种做法：从请求结构体的 meta 标签读，不用字面量。
// 字面量与路由注册是两份副本，改一处忘另一处时，症状是「框架把管理请求 401 掉」
// 或「跳过了一条不存在的路径」（后者完全静默）。
//
// 新增管理端点时必须在这里补一行 —— 这不是可以靠前缀自动发现的：`AuthWithSkip`
// 只接受精确路径。漏补不会让端点裸奔（`manageGuard` 仍按前缀拦），但会让它
// 401 且报「authorization header is required」，容易误判成鉴权配置坏了。
func manageEndpointPaths() []string {
	reqs := []interface{}{
		// permission
		&permissionv1.CreatePermissionRequest{},
		&permissionv1.UpdatePermissionRequest{},
		&permissionv1.DeletePermissionRequest{},
		&permissionv1.GetPermissionRequest{},
		&permissionv1.ListPermissionsRequest{},
		&permissionv1.AssignPermissionsRequest{},
		&permissionv1.RevokePermissionsRequest{},
		&permissionv1.GetRolePermissionsRequest{},
		&permissionv1.AssignRolesRequest{},
		&permissionv1.RevokeRolesRequest{},
		&permissionv1.GetUserRolesRequest{},
		&permissionv1.GetUserPermissionsRequest{},
		&permissionv1.GrantUserPermissionsRequest{},
		&permissionv1.RevokeUserPermissionsRequest{},
		&permissionv1.GetUserDirectPermissionsRequest{},
		&permissionv1.GetUserEffectivePermissionsRequest{},
		&permissionv1.CheckPermissionRequest{},
		&permissionv1.CheckPermissionWithContextRequest{},
		// 管理动作审计（路径落在 /api/permission/ 下，按前缀被 manageGuard 接管）
		&manageauditv1.ListAuditsRequest{},
		// role
		&rolev1.CreateRoleRequest{},
		&rolev1.UpdateRoleRequest{},
		&rolev1.DeleteRoleRequest{},
		&rolev1.GetRoleRequest{},
		&rolev1.ListRolesRequest{},
	}
	out := make([]string, 0, len(reqs))
	for _, req := range reqs {
		if p, ok := meta.Data(req)["path"].(string); ok && p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ManageEndpointPaths 返回管理端点的路径列表，供库模式的宿主配置鉴权跳过。
func ManageEndpointPaths() []string { return manageEndpointPaths() }

// ticketEndpointPaths 从请求结构体的 meta 标签里读出票据端点路径。
//
// 不用字面量：`AuthWithSkip` 的路径必须与路由注册时用的路径**逐字符一致**，
// 否则跳过会失效（表现为「换票接口永远 401」）。而路由是由同一批 struct tag
// 生成的 —— 从这里读，两边就不会漂移。
func ticketEndpointPaths() []string {
	reqs := []interface{}{
		&ticketv1.IssueTicketRequest{},
		&ticketv1.RevokeTicketRequest{},
		&ticketv1.RevokeAccountRequest{},
		&ticketv1.PublicKeyRequest{},
		&ticketv1.AuditRequest{},
	}
	out := make([]string, 0, len(reqs))
	for _, req := range reqs {
		if p, ok := meta.Data(req)["path"].(string); ok && p != "" {
			out = append(out, p)
		}
	}
	return out
}

// RegisterToRouter 把本系统的控制器注册到 server（独立部署使用）。
// controllerInstances 返回本服务全部控制器的实例。
//
// # 为什么要有这个函数
//
// 控制器有两条注册路径：独立部署走 `RegisterToRouter(server)`，库模式走
// `RegisterHandlers(router)`。两边各抄一份清单，就必然出现「新增端点只加
// 了一处」—— 症状是库模式下那个端点 404，而独立部署一切正常，最难查的
// 那种不一致。本次加审计端点时这个坑当场就踩了：只改了 RegisterHandlers，
// 走 InitWithConfig 的测试立刻 404。
//
// 所以清单只留一份，两条路径都从这里取。顺序即路由注册顺序（同名路由的
// 冲突判定依赖它，别随手调整）。
func controllerInstances() []interface{} {
	return []interface{}{
		role.GetRoleController(),
		permission.GetPermissionController(),
		ticketapi.GetTicketController(),
		manageauditapi.GetAuditController(),
	}
}

func RegisterToRouter(server *web.Server) error {
	for _, c := range controllerInstances() {
		if err := server.RegisterHandler(c); err != nil {
			return fmt.Errorf("注册控制器失败(%T): %w", c, err)
		}
	}
	return nil
}

// RegisterHandlers 把本系统的控制器注册到任意 gin 路由（嵌入到宿主时使用）。
// 不会挂载全局中间件：中间件链由宿主决定。
//
// 注意：宿主模式下 `authMiddleware()` 的票据跳过**不生效**。宿主若也挂了
// 它自己的 JWT 中间件，票据端点会被那道中间件拦下。此时宿主必须同样
// 把 `TicketEndpointPaths()` 加进自己的跳过列表 —— 这是库模式的已知约束，
// 不是 bug。独立部署（InitWithConfig）没有这个问题。
func RegisterHandlers(router gin.IRouter) error {
	for _, c := range controllerInstances() {
		if _, err := web.RegisterHandlers(router, c); err != nil {
			return fmt.Errorf("注册控制器失败(%T): %w", c, err)
		}
	}
	return nil
}

// TicketEndpointPaths 返回票据端点的路径列表，供库模式的宿主配置鉴权跳过。
func TicketEndpointPaths() []string { return ticketEndpointPaths() }

// initInfrastructure 初始化日志 / DB / 缓存 / 表结构。
// 前置条件：调用方已完成框架配置加载（InitDefault 或宿主 bootstrap）。
func initInfrastructure(cfg *config.Config) error {
	logger.InitLogger(&cfg.Log)

	if err := framedb.InitGlobalDBWithDefault(); err != nil {
		return fmt.Errorf("初始化数据库失败: %w", err)
	}
	if err := framecache.InitGlobalCacheWithDefault(); err != nil {
		return fmt.Errorf("初始化缓存失败: %w", err)
	}
	if err := EnsureSchema(); err != nil {
		return err
	}
	wireOrgService(cfg)
	wirePermissionCache(cfg)
	if err := wireTicket(cfg); err != nil {
		return err
	}
	wireManageAuth(cfg)
	return nil
}

// wireManageAuth 装配管理面鉴权（`/api/permission/*`、`/api/role/*`）。
//
// # 没配 SSO 就明说，不要静默
//
// 管理面需要自省 SSO 令牌才能回答「你是谁」。没配 SSO 地址时本服务没有第二
// 权威可用（本服务自己的 JWT 密钥没有任何签发方 —— 全仓搜 `jwt.secret` 只有
// 中间件在读它），硬编码放行等于把权限表交给全互联网。
//
// 所以这里选择「明确不可用」：所有管理请求返回 503 并带上这段原因。
// 与票据的取舍一致 —— 配错了要响亮，不要等到某个 agent 半夜拿不到票。
func wireManageAuth(cfg *config.Config) {
	if cfg == nil {
		manageAuth.disable("配置为空")
		return
	}
	if cfg.Security.SSOBaseURL == "" {
		manageAuth.disable(
			"未配置 SSO 地址。管理接口需要用 SSO 令牌判断调用方身份，请配置 " +
				"other.security.sso_base_url（未配置时回落到 other.ticket.sso_base_url）")
		return
	}

	manageAuth.confer(
		ssoauth.New(cfg.Security.SSOBaseURL),
		service.GetPermissionService(),
		service.GetManageAuditService(),
		cfg.Security.AdminUserIDs,
	)

	// 全新部署 + 空名单 = 管理面进不去（还没有任何人持有 permission:manage）。
	// 这不是错误 —— 名单本来就该在授出第一个管理权限后清空 —— 但要让人知道
	// 第一次该怎么进门，否则「管理接口全部 403」会被当成故障排查很久。
	if len(cfg.Security.AdminUserIDs) == 0 {
		facade.Warnf(
			"管理面只认权限表中的 %s:%s，当前 other.security.admin_user_ids 为空；"+
				"若这是全新部署，请先在其中列出一个引导管理员，否则没有任何人能调用管理接口",
			ManageResource, ManageAction,
		)
	}
}

// wirePermissionCache 按配置设定「有效权限缓存」的存活时间。
// 设为 0 即关闭缓存，排查「权限改了不生效」时先关它。
func wirePermissionCache(cfg *config.Config) {
	if cfg == nil {
		return
	}
	permissionsvc.SetEffectiveCacheTTL(cfg.Cache.EffectiveTTL)
}

// wireOrgService 按配置接入 LandcOrg 的组织继承角色（可选能力）。
//
// 未配置 other.org_service.base_url 时保持不集成：权限判定只用直接分配的
// 角色与直接权限，行为与未引入本能力前一致。配置后，有效权限会并入用户从
// 部门 / 岗位继承的角色；LandcOrg 不可用时自动降级为只用直接角色
// （见 internal/service_impl/permission 的 getAllUserRoleIDs）。
func wireOrgService(cfg *config.Config) {
	if cfg == nil || cfg.Org.BaseURL == "" {
		return
	}

	// LandcOrg 已启用鉴权，服务间调用没有用户 token，带上共享密钥放行。
	var opts []di.RemoteOption
	if cfg.Org.ServiceKey != "" {
		opts = append(opts, di.WithHeaders(map[string]string{
			orgrole.ServiceKeyHeader: cfg.Org.ServiceKey,
		}))
	}

	// 用 Override 而非 Provide：重复初始化（测试、宿主热重启）时替换旧实例，
	// 避免残留指向旧 base_url 的 provider。
	service.OverrideOrgRoleProvider(orgrole.NewRemoteProvider(cfg.Org.BaseURL, opts...))
}

// wireTicket 装配票据签发能力（可选）。
//
// # 配置了就必须成功，没配置就整体关闭
//
// 配了私钥却读不出来 → **启动失败**，不降级。理由：签票是安全边界，
// 「配错了但服务照跑」会让运维以为票据可用，直到某个 agent 半夜拿不到票。
// 起不来是更早、更响的失败。
//
// 没配置（两个字段都空）→ 完全不装配，控制器返回 503 并说明原因。
// 这样单机试用（不需要票，直接跑 CLI）不受影响。
func wireTicket(cfg *config.Config) error {
	if cfg == nil || !cfg.Ticket.Enabled() {
		if cfg != nil && (cfg.Ticket.SSOBaseURL != "" || cfg.Ticket.PrivateKeyFile != "") {
			// 只配了一半：这是最糟的状态 —— 看上去配了，实际不可用。
			return fmt.Errorf(
				"票据配置不完整：other.ticket 的 sso_base_url 与 private_key_file 必须同时给（当前 sso_base_url=%q private_key_file=%q）",
				cfg.Ticket.SSOBaseURL, cfg.Ticket.PrivateKeyFile,
			)
		}
		return nil
	}

	seed, err := loadTicketSeed(cfg.Ticket.PrivateKeyFile)
	if err != nil {
		return err
	}
	retired, err := loadRetiredPubkeys(cfg.Ticket.RetiredPubkeyFile)
	if err != nil {
		return err
	}

	if err := ticketsvc.Configure(
		ssoauth.New(cfg.Ticket.SSOBaseURL),
		service.GetPermissionService(),
		dao.GetTicketDAO(),
		service.TicketOptions{
			Seed:              seed,
			RetiredPublicKeys: retired,
			DefaultTTL:        cfg.Ticket.DefaultTTL,
			MaxTTL:            cfg.Ticket.MaxTTL,
			RevocationFile:    cfg.Ticket.RevocationFile,
		},
	); err != nil {
		return err
	}

	// 启动时就把撤销表落一次盘。
	//
	// 数据平面对「读不到撤销表」是 fail-closed 的（Rust `FileRevocations`
	// 打不开文件就返回 `Unavailable`，整张票作废）。所以一个**从没撤销过任何票**
	// 的新部署，如果控制平面不主动写出文件，数据平面会把所有票都拒掉 ——
	// 而且要等到第一次真正用票才发现，离原因（`FileRevocations` 的语义）
	// 很远，看起来像「签票坏了」。
	//
	// 写出来的是一张只有注释头的空表；因为导出是全量重写，重启写一遍是幂等的，
	// 也不会覆盖掉已有的撤销记录。
	//
	// 写失败 → 启动失败。这条与配置错误同级：撤销表路径不可写，意味着
	// 之后的每一次撤销都无法传给数据平面，等于「撤销了但不生效」。
	if _, err := service.GetTicketService().ExportRevocations(); err != nil {
		return fmt.Errorf("票据撤销表初始化失败（数据平面读不到撤销表会拒绝所有票）: %w", err)
	}

	// 级联撤销端点（/api/ticket/revoke-account）的入站密钥。
	//
	// 这里只 warn 不拦启动：没配密钥时该端点恒 401，票据体系其余部分照常工作。
	// 但「注销不撤票」会悄悄回来 —— 而它正是 D053 要关掉的洞，所以必须留一条
	// 能被搜到的日志，否则表现成「注销了，旧票还能读」的幽灵问题。
	if cfg.ServiceAuth.Key == "" {
		facade.Warnf("other.service_auth.key 未配置：/api/ticket/revoke-account 将恒返回 401，账号注销/改密不会级联撤销已签发的票（D053）")
	}
	return nil
}

// loadTicketSeed 读取并解析 ed25519 私钥文件。
//
// 文件格式与 Rust `ticket-issue keygen --out` 产出的一致：
// 32 字节 seed 的 hex（64 字符），允许尾随空白。两边可互换密钥，
// 所以「用 ticket-issue 生成的测试密钥」可以直接灌进来做端到端测试。
func loadTicketSeed(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取票据私钥 %s 失败: %w", path, err)
	}
	s := strings.TrimSpace(string(raw))
	if len(s) != 64 {
		return nil, fmt.Errorf(
			"票据私钥 %s 应为 32 字节 seed 的 hex（64 个字符），实际 %d 个字符",
			path, len(s),
		)
	}
	seed, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("票据私钥 %s 不是合法 hex: %w", path, err)
	}
	return seed, nil
}

// loadRetiredPubkeys 读轮换期仍信任的旧公钥。每行一把 hex，允许空行与 `#` 注释。
//
// 三种情况分开处理，因为正确反应不同：
//   - 没配（空路径）：没有旧钥匙，正常；
//   - 配了但文件打不开：**启动失败**。当成「没有」会让轮换静默失效 ——
//     重启后旧票突然全废，而日志里只有一行容易被略过的 warn；
//   - 某一把不合法：**启动失败**并点名第几行，理由同上。
//
// 与 `private_key_file` 同一条判据：签票/信任公钥都是安全边界，
// 「配错了但服务照跑」会让运维以为票据可用，直到某个 agent 半夜拿不到票。
func loadRetiredPubkeys(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf(
			"读取旧公钥文件 %s 失败（配了这一项就要求它存在；不轮换就删掉它）: %w", path, err,
		)
	}
	var out []string
	for i, line := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		pub, err := ticketlib.ParsePublicKeyHex(s)
		if err != nil {
			return nil, fmt.Errorf("旧公钥文件 %s 第 %d 行: %w", path, i+1, err)
		}
		out = append(out, fmt.Sprintf("%x", pub))
	}
	return out, nil
}

// Models 返回本系统负责的持久化模型（模型清单唯一来源）。
func Models() []interface{} {
	return []interface{}{
		&model.Role{},
		&model.Permission{},
		&model.RolePermission{},
		&model.UserRole{},
		&model.UserPermission{},
		&model.IssuedTicket{},
		&model.Revocation{},
		&model.ManageAudit{},
	}
}

// EnsureSchema 按配置决定是否自动建表（受 database.auto_migrate 控制），幂等。
// SQLite / 开发测试环境开启即可开箱使用；MySQL 生产环境由 sqls/init.sql 接管。
func EnsureSchema() error {
	if err := framedb.AutoMigrateIfEnabled(Models()...); err != nil {
		return fmt.Errorf("自动建表失败: %w", err)
	}
	return nil
}
