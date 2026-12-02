// Package manageauth_test 是管理面鉴权的端到端测试。
//
// # 为什么要单独一个包
//
// 框架的 `InitGlobalConfigWithPathAndEnv` 是**只生效一次**的：内部
// `if globalConfig != nil { return nil }` —— 第二次调用不报错、也不做任何事。
// 于是「同一进程里用两份不同配置起两个服务」这件事不可能，测试只能共享一份配置。
//
// `tests/sqlite` 里已经有一批测试用各自的临时目录初始化配置（它们实际共享
// 第一次生效的那份）。若把管理面测试塞进去，配置里有没有 `other.security`
// 就取决于**测试执行顺序** —— 那种测试会偶发红，而且红得没法复现。
//
// 所以这里单独开包：自己的 TestMain、自己的一份配置、自己起一次服务。
// 包之间是独立二进制，互不干扰。
package manageauth_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	frameconfig "github.com/LandcLi/landc-go/frame/pkg/config"
	framedb "github.com/LandcLi/landc-go/frame/pkg/db"

	landcpermission "github.com/LandcLi/LandcPermission"
	"github.com/LandcLi/LandcPermission/utility/config"
)

// 假 SSO 认识的令牌。user_id 是断言的一部分，改这里要同步改用例。
const (
	TokenBootstrapAdmin = "admin-token"   // user 1：靠 admin_user_ids 进门
	TokenGranted        = "granted-token" // user 8：靠权限表里的 permission:manage 进门
	TokenOrdinary       = "member-token"  // user 7：登录了，但没有管理权限
	TokenRevoked        = "revoked-token" // 自省返回 active=false
)

const (
	UIDBootstrapAdmin = 1
	UIDGranted        = 8
	UIDOrdinary       = 7
)

// manageConfigTemplate 与生产同构，只额外多一段 other.security。
//
// dsn 用正斜杠：Windows 路径写进 YAML 双引号时 `\U` 之类会被当成非法转义，
// 解析失败后框架**静默回落到默认配置**（表现为去连 3306 MySQL）。
const manageConfigTemplate = `
server:
  port: 0
  host: "127.0.0.1"
  use_default_routes: true
database:
  driver: "sqlite"
  dsn: "%s"
  auto_migrate: true
redis:
  addr: ""
jwt:
  secret: "manage-guard-test-secret-key-at-least-32-chars"
  issuer: "landc-permission-test"
log:
  level: "error"
  output: "console"
other:
  server:
    gin_mode: "test"
    use_default_route: true
  security:
    sso_base_url: "%s"
    admin_user_ids: [%d]
`

var (
	once   sync.Once
	base   string      // 被测服务的地址
	engine *gin.Engine // 被测引擎，供路由断言使用
	sso    *httptest.Server
	work   string
)

// TestMain 起假 SSO、写配置、走完整生产入口（InitWithConfig）起服务。
//
// 用 InitWithConfig 而不是 RegisterHandlers：后者是库模式，不挂中间件。
// 「管理接口拿不到票」这个洞之所以藏了很久，正是因为旧测试走的是库模式 ——
// 测的那条路与线上跑的那条路不是同一条。
func TestMain(m *testing.M) {
	gin.SetMode(gin.TestMode)

	dir, err := os.MkdirTemp("", "manageauth-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mktemp: %v\n", err)
		os.Exit(1)
	}
	work = dir

	sso = startFakeSSO()

	cfgPath := filepath.Join(dir, "config.yaml")
	body := fmt.Sprintf(manageConfigTemplate,
		filepath.ToSlash(filepath.Join(dir, "data", "permission.db")), sso.URL, UIDBootstrapAdmin)
	if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write config: %v\n", err)
		os.Exit(1)
	}
	if err := frameconfig.InitGlobalConfigWithPathAndEnv(cfgPath); err != nil {
		fmt.Fprintf(os.Stderr, "init config: %v\n", err)
		os.Exit(1)
	}

	server, err := landcpermission.InitWithConfig(config.GetConfig())
	if err != nil {
		fmt.Fprintf(os.Stderr, "InitWithConfig: %v\n", err)
		os.Exit(1)
	}
	engine = server.Engine()
	httpSrv := httptest.NewServer(engine)
	base = httpSrv.URL

	code := m.Run()

	httpSrv.Close()
	sso.Close()
	_ = framedb.Close()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// startFakeSSO 起一个只实现 /auth/introspect 的假 SSO。
//
// 响应形状照抄真 SSO（`{code,message,data}` + 同样的字段名）：形状不一致的话
// 对方改了契约这边不会有任何感知。真形状由 integration/ssoauth 的单测钉住。
func startFakeSSO() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/introspect", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		type data struct {
			Active   bool   `json:"active"`
			UserID   uint   `json:"user_id"`
			Username string `json:"username"`
			Exp      int64  `json:"exp"`
		}
		var d data
		switch req.Token {
		case TokenBootstrapAdmin:
			d = data{Active: true, UserID: UIDBootstrapAdmin, Username: "root", Exp: 4102444800}
		case TokenGranted:
			d = data{Active: true, UserID: UIDGranted, Username: "ops", Exp: 4102444800}
		case TokenOrdinary:
			d = data{Active: true, UserID: UIDOrdinary, Username: "alice", Exp: 4102444800}
		default:
			d = data{Active: false}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 10000, "message": "success", "data": d,
		})
	})
	return httptest.NewServer(mux)
}
