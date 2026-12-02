package landcpermission

// 管理面鉴权的包内测试：只覆盖那些**没法靠改配置复现**的分支。
//
// 全链路用例在 `tests/manageauth`（走 InitWithConfig 真服务）。这里留下的是：
//   - 管理面被显式关闭（未配置 SSO）时的行为；
//   - SSO 不可达与「令牌无效」的区分；
//   - 路径归属判定。
//
// 为什么不能塞进全链路测试：框架的全局配置只生效一次
// （`InitGlobalConfigWithPathAndEnv` 内部 `if globalConfig != nil { return nil }`），
// 一个测试进程里造不出「这份配置没配 SSO」的第二份实例。
//
// 注意这些用例会改包级 `manageAuth`，所以每个 case 结束都要还原 ——
// 否则同包后面的测试会拿到上一条留下的状态。

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/LandcLi/LandcPermission/integration/ssoauth"
	"github.com/LandcLi/LandcPermission/service"
)

// callGuard 直接跑一次 manageGuard，返回状态码与响应体。
func callGuard(t *testing.T, method, path, token string) (int, string) {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(method, path, nil)
	if token != "" {
		c.Request.Header.Set("Authorization", "Bearer "+token)
	}
	manageGuard()(c)
	return w.Code, w.Body.String()
}

// restoreManageAuth 把包级状态还原成「关闭」，避免污染同包其他测试。
func restoreManageAuth(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { manageAuth.disable("测试结束") })
}

// 没配 SSO → 503 且指出该配哪一项。
//
// 不能是 401：那会让调用方以为「令牌不对，去重新登录」，而实际上部署少配了东西。
// 也不能放行：本服务自己没有任何签发 JWT 的地方，放行等于把权限表交出去。
func TestManageGuardDisabledWhenNotConfigured(t *testing.T) {
	restoreManageAuth(t)
	manageAuth.disable("未配置 SSO 地址，请配置 other.security.sso_base_url")

	status, body := callGuard(t, http.MethodPost, "/api/role/create", "")
	if status != http.StatusServiceUnavailable {
		t.Fatalf("未配置 SSO 应 503，实际 %d：%s", status, body)
	}
	if got := body; !contains(got, "sso_base_url") {
		t.Fatalf("503 应指出该配哪一项，实际：%s", got)
	}
}

// SSO 不可达 → 503，不能报 401。
//
// 报 401 会让客户端清掉本地令牌，把用户踢下线；而问题在服务端。
// 这条与 `TestManageRejectsInvalidToken`（active=false → 401）是一对：
// **同一个自省调用，两种失败必须给出两种结论**。
func TestManageGuardUnavailableWhenSSOUnreachable(t *testing.T) {
	restoreManageAuth(t)
	// 127.0.0.1:9 是 discard 端口，本机正常情况没人监听。
	// 注意本机连未监听端口不是立即拒绝，会挂到超时才断，
	// 所以依赖 ssoauth 的 2s 超时（DefaultTimeout）。
	manageAuth.confer(ssoauth.New("http://127.0.0.1:9"), nil, nil, nil)

	status, body := callGuard(t, http.MethodPost, "/api/role/create", "any-token")
	if status != http.StatusServiceUnavailable {
		t.Fatalf("SSO 不可达应 503，实际 %d：%s", status, body)
	}
}

// 查权限时权限服务没装配 → 503（不是 403）。
//
// 403 的意思是「你没有这个权限」，会把运维引到权限配置上去；
// 而真实原因是服务内部没装配好。
func TestManageGuardCheckerMissingIsNotForbidden(t *testing.T) {
	restoreManageAuth(t)

	// 起一个恒返 active=true 的假 SSO，让流程走到「判权限」那一步。
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":10000,"message":"ok","data":{"active":true,"user_id":55,"username":"u","exp":4102444800}}`))
	}))
	defer fake.Close()

	manageAuth.confer(ssoauth.New(fake.URL), nil, nil, nil) // checker 故意给 nil

	status, body := callGuard(t, http.MethodPost, "/api/role/create", "tok")
	if status != http.StatusServiceUnavailable {
		t.Fatalf("权限服务缺失应 503，实际 %d：%s", status, body)
	}
}

// 路径归属：前缀内的走 guard，前缀外的一律放行（交给别的中间件）。
//
// 这条防的是「前缀写宽了」——比如只写 `/api/` 会把票据端点也吞进来，
// 而票据端点自带鉴权，两边都管会互相打架。
func TestIsManagePath(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/api/permission/create", true},
		{"/api/permission/grant-direct", true},
		{"/api/role/list", true},
		// 票据端点不归管理面管
		{"/api/ticket/issue", false},
		{"/api/ticket/revoke", false},
		{"/api/ticket/publickey", false},
		// 相邻前缀不该被误吞
		{"/api/permissions", false},
		{"/api/roles", false},
		{"/healthz", false},
	}
	for _, c := range cases {
		if got := IsManagePath(c.path); got != c.want {
			t.Errorf("IsManagePath(%q) = %v，期望 %v", c.path, got, c.want)
		}
	}
}

// contains 是一个不用 strings.Contains 的本地判断 —— 仅为避免在本文件
// 引入一个只出现一次的 import。逻辑简单到不值得抽公共包。
func contains(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// 保证 service 包被用到（IdentityVerifier 是 confer 的参数类型）。
var _ service.IdentityVerifier = (*ssoauth.Introspector)(nil)
