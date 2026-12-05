package config

import (
	"strconv"
	"time"

	frameconfig "github.com/LandcLi/landc-go/frame/pkg/config"
	"github.com/LandcLi/landc-go/log/facade"
)

// Config represents the application configuration.
type Config struct {
	Server   ServerConfig
	Database DatabaseConfig
	Redis    RedisConfig
	Log      facade.LogConfig
	Org      OrgServiceConfig
	Cache    CacheConfig
	Ticket   TicketConfig
	Security SecurityConfig
	// ServiceAuth 是**入站**服务间调用的共享密钥（`other.service_auth` 段）。
	//
	// 与 Org.ServiceKey（出站时发给 LandcOrg）方向相反，别混：
	// 那个是我们证明「我是合法的调用方」，这个是对方证明「我是合法的调用方」。
	ServiceAuth ServiceAuthConfig
}

// ServiceAuthConfig 是入站服务间调用的共享密钥。
//
// 目前只有一个消费点：`POST /api/ticket/revoke-account`（账号系统注销/改密后
// 级联撤销票）。它不能用用户令牌鉴权 —— 调用发生时用户可能已经不存在。
//
// Key 为空表示**不启用**：此时该端点恒 401（漏配只会更严格，不会放开）。
// 必须与 LandcUserManager 的 `other.credential_revocation.service_key` 一致。
type ServiceAuthConfig struct {
	Key string
}

// SecurityConfig 是管理面（`/api/permission/*`、`/api/role/*`）的鉴权配置
// （`other.security` 段）。
//
// # 为什么管理面需要单独的配置，而不复用票据那套
//
// 票据端点的调用方是「要票的应用」，它带的是 SSO 令牌；管理端点的调用方是
// 「配权限的人」，带的也是 SSO 令牌。两者都要自省，但**判据不同**：
// 票据端点只问「你是谁」，管理端点还要问「你凭什么改权限表」。
// 把两件事塞进一个配置，会让「谁能管权限」这个最关键的问题失去显式答案。
type SecurityConfig struct {
	// SSOBaseURL 是管理面自省令牌用的 SSO 地址（形态 http://host:port）。
	//
	// 留空时回落到 `other.ticket.sso_base_url` —— 绝大多数部署两者是同一个
	// SSO，没必要写两遍。两者都空 → 管理面不可用（请求返回 503 并说明原因），
	// 而不是「默认放行」或「默认拒绝但不解释」。
	SSOBaseURL string

	// AdminUserIDs 是**引导管理员**名单，按 SSO 的 user_id 列。
	//
	// 它解决的是一个循环依赖：要给人授 `permission:manage`，得先能调管理接口；
	// 而调管理接口要求调用方已有 `permission:manage`。全新部署里没有任何人
	// 有这个权限，管理面就永远进不去。
	//
	// 名单里的人始终被视为管理员，与权限表无关。这是运维信任根，和
	// `jwt.secret` 同一级别 —— 能改配置文件的人本来就能改库。
	//
	// 留空是**合法**的（此时管理面只认权限表里的 `permission:manage`），
	// 但全新部署会因此进不去，启动时会打一条 warn 说明怎么配。
	AdminUserIDs []uint
}

// TicketConfig 是票据签发能力（`other.ticket` 段）。
//
// # 为什么用「私钥路径非空」当开关，而不是一个 enabled 布尔
//
// 两个开关必然会被配错一次（enabled: true 但没给私钥）。用「给了私钥就是开」
// 只有一种状态，没有不一致的余地。要关掉就删掉配置。
type TicketConfig struct {
	// SSOBaseURL 是 LandcSSO 的地址，用于自省调用方令牌（形态 http://host:port）。
	SSOBaseURL string

	// PrivateKeyFile 是 ed25519 私钥文件的路径。
	// 文件内容为 32 字节 seed 的 hex（64 个字符，允许尾部换行），
	// 与 Rust `ticket-issue keygen` 产出的格式完全一致 —— 两边可互换密钥。
	//
	// 这个文件等价于签发权：谁能读它就能签出任意票。别提交进 git。
	PrivateKeyFile string

	// RetiredPubkeyFile 是**轮换期仍信任的旧公钥**文件：每行一把 64 hex，
	// 允许空行与 `#` 注释（与 Rust 侧 `--pubkey @文件` 同一种写法）。
	// 留空表示不轮换，只信任当前那一把。
	//
	// 它只影响「数据平面该信哪些公钥」（`GET /api/ticket/pubkey` 的返回值），
	// **不影响签票** —— 签票永远用 PrivateKeyFile。所以换钥匙的步骤是：
	//
	//  1. 新 seed 写进 private_key_file，旧公钥加进本文件，重启；
	//  2. 数据平面重新拉一次 /pubkey（或重启），手里变成「新+旧」两把；
	//  3. 等旧票全部过期，删掉本文件里那一行，重启。
	//
	// 全程不需要谁重签票，也没有「旧票立刻全废」的停机窗口。
	// 这就是「不加 kid」换来的东西：票的字节形状一个字没变。
	RetiredPubkeyFile string

	// DefaultTTL 是请求未指定有效期时用的值。
	DefaultTTL time.Duration
	// MaxTTL 是硬上限。请求超过它会被钳制（响应里会说明）。
	MaxTTL time.Duration

	// RevocationFile 是撤销表的导出路径（数据平面读的那个文件）。
	// 留空表示不导出 —— 那会让撤销「只写库，不生效」，启动时会 warn。
	RevocationFile string
}

// Enabled 表示票据能力是否被配置了。
func (t TicketConfig) Enabled() bool {
	return t.SSOBaseURL != "" && t.PrivateKeyFile != ""
}

// 票据默认与上限。默认 12 小时：一张票覆盖一个工作日，够用又不至于太长。
// 上限 24 小时：再长就该重新走一次登录，而不是拿一张隔夜的票。
const (
	defaultTicketTTL = 12 * time.Hour
	maxTicketTTL     = 24 * time.Hour
)

// CacheConfig 控制进程内缓存的行为。
type CacheConfig struct {
	// EffectiveTTL 是「用户有效权限」缓存的存活时间。
	// 0 表示关闭缓存（排查「权限改了不生效」时先把它设为 0）。
	EffectiveTTL time.Duration
}

// defaultEffectiveCacheTTL 与 internal/service_impl/permission 的默认值保持一致。
const defaultEffectiveCacheTTL = 30 * time.Second

// OrgServiceConfig 描述与 LandcOrg 的集成方式（可选）。
// BaseURL 留空表示不集成：权限判定只使用直接分配的角色。
type OrgServiceConfig struct {
	BaseURL string
	// ServiceKey 服务间调用凭证，随请求以 X-Service-Key 头发给 LandcOrg。
	//
	// LandcOrg 已启用鉴权，服务间调用没有用户 token，必须靠这个共享密钥放行。
	// 必须与 LandcOrg 的 other.service_auth.key 完全一致；留空则不带该头，
	// LandcOrg 会返回 401，集成能力降级为「只用直接角色」。
	ServiceKey string
}

// ServerConfig represents server configuration.
type ServerConfig struct {
	Host             string
	Port             int
	GinMode          string
	EnableCORS       bool
	UserDefaultRoute bool
}

// DatabaseConfig represents database configuration.
type DatabaseConfig struct {
	DSN             string
	MaxIdleConns    int
	MaxOpenConns    int
	ConnMaxLifetime int
}

// RedisConfig represents redis configuration.
type RedisConfig struct {
	Addr     string
	Password string
	DB       int
	PoolSize int
}

// GetConfig 从框架全局配置中提取类型化配置。
// 配置由框架全权加载和管理，此函数仅做类型转换。
func GetConfig() *Config {
	fc := frameconfig.GetConfig()
	if fc == nil {
		panic("框架配置未初始化，请先调用 frameconfig.InitGlobalConfigWithPath")
	}

	return extractConfig(fc)
}

func extractConfig(fc *frameconfig.Config) *Config {
	cfg := &Config{
		Server: ServerConfig{
			Host:             fc.Server.Addr,
			Port:             fc.Server.Port,
			UserDefaultRoute: fc.Server.UseDefaultRoutes,
		},
		Database: DatabaseConfig{
			DSN:             fc.Database.DSN,
			MaxOpenConns:    fc.Database.MaxOpenConns,
			MaxIdleConns:    fc.Database.MaxIdleConns,
			ConnMaxLifetime: fc.Database.ConnMaxLifetime,
		},
		Redis: RedisConfig{
			Addr:     fc.Redis.Addr,
			Password: fc.Redis.Password,
			DB:       fc.Redis.DB,
			PoolSize: fc.Redis.PoolSize,
		},
	}

	// 从自定义配置提取 GinMode / CORS / 组织服务地址。
	//
	// 读取统一走框架的 GetOtherString / GetOtherBool：它们按嵌套路径下钻，
	// 且框架在解析配置时会把 other: 段的子键提升一层（历史文档把业务配置
	// 写在 other 段下，而 Other 的语义是未声明的顶层键）。此前本包自己写的
	// 下钻逻辑只能处理其中一种写法，另一种会静默取空。
	cfg.Server.GinMode = fc.GetOtherString("server", "gin_mode")
	if b, ok := fc.GetOtherBool("server", "enable_cors"); ok {
		cfg.Server.EnableCORS = b
	} else if b, ok := fc.GetOtherBool("enable_cors"); ok {
		// 兼容顶层写法
		cfg.Server.EnableCORS = b
	}
	cfg.Org.BaseURL = fc.GetOtherString("org_service", "base_url")
	cfg.Org.ServiceKey = fc.GetOtherString("org_service", "service_key")

	// 有效权限缓存存活时间（秒）。未配置用默认 30s；显式写 0 表示关闭缓存。
	cfg.Cache.EffectiveTTL = defaultEffectiveCacheTTL
	if v, ok := fc.GetOtherPath("permission", "effective_cache_ttl_seconds"); ok {
		cfg.Cache.EffectiveTTL = time.Duration(toInt(v)) * time.Second
	}

	// 票据签发（other.ticket 段）。
	cfg.Ticket.SSOBaseURL = fc.GetOtherString("ticket", "sso_base_url")
	cfg.Ticket.PrivateKeyFile = fc.GetOtherString("ticket", "private_key_file")
	cfg.Ticket.RetiredPubkeyFile = fc.GetOtherString("ticket", "retired_pubkeys_file")
	cfg.Ticket.RevocationFile = fc.GetOtherString("ticket", "revocation_file")
	cfg.Ticket.DefaultTTL = defaultTicketTTL
	if v, ok := fc.GetOtherPath("ticket", "default_ttl_seconds"); ok {
		cfg.Ticket.DefaultTTL = time.Duration(toInt(v)) * time.Second
	}
	cfg.Ticket.MaxTTL = maxTicketTTL
	if v, ok := fc.GetOtherPath("ticket", "max_ttl_seconds"); ok {
		cfg.Ticket.MaxTTL = time.Duration(toInt(v)) * time.Second
	}

	// 管理面鉴权（other.security 段）。
	//
	// 顺序有意义：SSOBaseURL 的回落目标在上一段才被赋值，所以这一段必须排在
	// Ticket 之后。反过来写会静默拿到空字符串 —— 那种 bug 不会报错，只会让
	// 管理面在「只配了 ticket.sso_base_url」的部署里 503。
	cfg.Security.SSOBaseURL = fc.GetOtherString("security", "sso_base_url")
	if cfg.Security.SSOBaseURL == "" {
		cfg.Security.SSOBaseURL = cfg.Ticket.SSOBaseURL
	}
	if v, ok := fc.GetOtherPath("security", "admin_user_ids"); ok {
		cfg.Security.AdminUserIDs = toUintSlice(v)
	}

	// 入站服务间调用密钥（other.service_auth.key）。
	cfg.ServiceAuth.Key = fc.GetOtherString("service_auth", "key")

	// 从框架 LogConfig 转换为 facade.LogConfig
	cfg.Log = facade.LogConfig{
		Provider:    "console",
		Name:        "landc-permission",
		Level:       parseLogLevel(fc.Log.Level),
		Format:      fc.Log.Format,
		OutputPath:  fc.Log.Output,
		MaxLogSize:  int64(fc.Log.MaxSize),
		MaxLogFiles: fc.Log.MaxBackups,
		MaxLogAge:   time.Duration(fc.Log.MaxAge) * 24 * time.Hour,
	}

	return cfg
}

// toInt 把配置里读到的数值统一成 int。
// yaml 解码出 int，json 解码出 float64，两条路径都要能处理。
func toInt(v interface{}) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case uint:
		return int(n)
	case float64:
		return int(n)
	case string:
		if i, err := strconv.Atoi(n); err == nil {
			return i
		}
	}
	return 0
}

// toUintSlice 把配置里读到的列表统一成 []uint。
//
// 与 toInt 同一个理由：yaml 解码出 []interface{} 里装 int，json 装 float64。
// 非法/负数/0 一律丢掉 —— user_id 从 1 开始，0 不是「第一个用户」而是「没给」，
// 留着会让「谁都没配」与「配了 0」看起来一样。
func toUintSlice(v interface{}) []uint {
	var out []uint
	add := func(x interface{}) {
		if n := toInt(x); n > 0 {
			out = append(out, uint(n))
		}
	}
	switch arr := v.(type) {
	case []interface{}:
		for _, x := range arr {
			add(x)
		}
	case []int:
		for _, x := range arr {
			add(x)
		}
	case []uint:
		for _, x := range arr {
			add(x)
		}
	case []string:
		for _, x := range arr {
			add(x)
		}
	}
	return out
}

// parseLogLevel 解析日志级别字符串
func parseLogLevel(level string) facade.LogLevel {
	switch level {
	case "debug":
		return facade.DebugLevel
	case "info":
		return facade.InfoLevel
	case "warn", "warning":
		return facade.WarnLevel
	case "error":
		return facade.ErrorLevel
	case "fatal":
		return facade.FatalLevel
	default:
		return facade.InfoLevel
	}
}
