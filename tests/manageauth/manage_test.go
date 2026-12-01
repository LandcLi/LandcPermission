package manageauth_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	framedb "github.com/LandcLi/landc-go/frame/pkg/db"

	landcpermission "github.com/LandcLi/LandcPermission"
	"github.com/LandcLi/LandcPermission/model"
	"github.com/LandcLi/LandcPermission/service"
)

// callManage 发一个管理请求，返回 HTTP 状态码与原始响应体。
func callManage(t *testing.T, path, token string, body any) (int, string) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(http.MethodPost, base+path, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func createRoleBody(code string) map[string]string {
	return map[string]string{"name": code, "code": code, "description": "manage-auth-test"}
}

func countRole(t *testing.T, code string) int64 {
	t.Helper()
	var n int64
	if err := framedb.GetDB().Model(&model.Role{}).Where("code = ?", code).Count(&n).Error; err != nil {
		t.Fatalf("count roles: %v", err)
	}
	return n
}

// 无令牌 → 401，且必须是 manageGuard 报的。
//
// 区分来源不是吹毛求疵：框架中间件与 guard 都会回 401，但前者说明
// 「管理路径没被 skip」—— 那意味着 guard 根本没跑。
func TestManageRejectsWithoutToken(t *testing.T) {
	status, raw := callManage(t, "/api/role/create", "", createRoleBody("no_token"))
	if status != http.StatusUnauthorized {
		t.Fatalf("无令牌应 401，实际 %d：%s", status, raw)
	}
	if !strings.Contains(raw, "管理接口") {
		t.Fatalf("401 应来自 manageGuard（消息含「管理接口」），实际：%s", raw)
	}
}

// 无效令牌 → 401（自省 active=false）。
func TestManageRejectsInvalidToken(t *testing.T) {
	status, raw := callManage(t, "/api/role/create", TokenRevoked, createRoleBody("bad_token"))
	if status != http.StatusUnauthorized {
		t.Fatalf("无效令牌应 401，实际 %d：%s", status, raw)
	}
}

// 登录了但没有管理权限 → 403（不是 401，也不是 200）。
//
// 这组测试的核心：它把「身份」与「权限」两个判据分开。
// 只做第一条（自省通过就放行）的实现会在这里红。
func TestManageRejectsNonAdmin(t *testing.T) {
	status, raw := callManage(t, "/api/role/create", TokenOrdinary, createRoleBody("non_admin"))
	if status != http.StatusForbidden {
		t.Fatalf("无管理权限应 403，实际 %d：%s", status, raw)
	}
	if !strings.Contains(raw, "permission:manage") {
		t.Fatalf("403 应说明缺哪个权限，实际：%s", raw)
	}
	// 403 而库里多了一条，是最糟的组合。
	if n := countRole(t, "non_admin"); n != 0 {
		t.Fatalf("被拒的请求不应落库，实际写入 %d 条", n)
	}
}

// 正对照：引导管理员名单里的人可以管理，且真的落库。
func TestManageAllowsBootstrapAdmin(t *testing.T) {
	status, raw := callManage(t, "/api/role/create", TokenBootstrapAdmin, createRoleBody("by_admin"))
	if status != http.StatusOK {
		t.Fatalf("引导管理员应放行，实际 %d：%s", status, raw)
	}
	if n := countRole(t, "by_admin"); n != 1 {
		t.Fatalf("应写入 1 条角色，实际 %d（raw=%s）", n, raw)
	}
}

// 权限表里持有 permission:manage 的人也能管理 —— 这条让「谁是管理员」
// 成为可审计的数据，而不是只能靠配置文件里的名单。
func TestManageAllowsUserWithManagePermission(t *testing.T) {
	perm, err := service.GetPermissionService().CreatePermission(
		"管理权限", "permission:manage",
		landcpermission.ManageResource, landcpermission.ManageAction, "test")
	if err != nil {
		t.Fatalf("create permission: %v", err)
	}
	if err := service.GetPermissionService().GrantUserPermissions(UIDGranted, []model.UserPermission{
		{PermissionID: perm.ID, Reason: "test"},
	}); err != nil {
		t.Fatalf("grant: %v", err)
	}

	status, raw := callManage(t, "/api/role/create", TokenGranted, createRoleBody("by_granted"))
	if status != http.StatusOK {
		t.Fatalf("持有 permission:manage 应放行，实际 %d：%s", status, raw)
	}
}

// 遍历所有管理端点：**每一个**都必须先过身份这一关。
//
// 防的是「新增管理端点忘了加进 skip 列表」—— 那种情况下框架中间件会先 401，
// 消息是 "authorization header is required"（不含「管理接口」）。功能上仍然
// 拒绝，不会有安全洞，但说明 skip 列表这份手工维护的副本已经漂了。
func TestEveryManageRouteRequiresIdentity(t *testing.T) {
	paths := landcpermission.ManageEndpointPaths()
	if len(paths) == 0 {
		t.Fatal("ManageEndpointPaths 为空 —— skip 列表会失效，管理端点将全部 401")
	}
	for _, p := range paths {
		status, raw := callManage(t, p, "", nil)
		if status != http.StatusUnauthorized {
			t.Errorf("%s：无令牌应 401，实际 %d（%s）", p, status, raw)
			continue
		}
		if !strings.Contains(raw, "管理接口") {
			t.Errorf("%s：401 来自框架中间件而非 manageGuard，说明该路径没进 skip 列表（%s）", p, raw)
		}
	}
}
