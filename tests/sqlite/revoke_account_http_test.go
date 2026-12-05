package sqlite_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	landcpermission "github.com/LandcLi/LandcPermission"
	"github.com/LandcLi/LandcPermission/dao"
	"github.com/LandcLi/LandcPermission/service"
)

// 级联撤销端点的鉴权面。
//
// 这里验的不是「撤销对不对」（服务层用例已覆盖），而是**入口有没有门**：
// 这个端点不接受用户令牌，只接受 X-Service-Key。三种输入必须分开：
//   - 没带 → 401
//   - 带错 → 401
//   - 带对 → 200 且真的撤到了票
//
// 为什么这组断言不能省：控制器是唯一做鉴权的地方（框架 JWT 中间件被
// `ticketEndpointPaths` 跳过了）。忘了写第一行，端点就是裸的 —— 任何人
// 传一个 user_id 就能让别人的 agent 全部掉线。而裸奔的端点**功能测试照样全绿**。
func TestRevokeAccountRequiresServiceKey(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicket(t, perms, defaultIdentity())

	// 先造一张 u-42 的票，好让「带对密钥」那一步有可观测量。
	issued, err := service.GetTicketService().Issue(context.Background(), "tok", service.IssueRequest{
		Capabilities: sampleCaps(),
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	engine := gin.New()
	if err := landcpermission.RegisterHandlers(engine); err != nil {
		t.Fatalf("RegisterHandlers: %v", err)
	}
	srv := httptest.NewServer(engine)
	defer srv.Close()

	post := func(key string) (int, map[string]any) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"user_id": 42, "reason": "account-deactivated"})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/ticket/revoke-account", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("X-Service-Key", key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	if status, _ := post(""); status != http.StatusUnauthorized {
		t.Errorf("不带密钥应 401，实际 %d", status)
	}
	if status, _ := post("wrong-key"); status != http.StatusUnauthorized {
		t.Errorf("密钥错误应 401，实际 %d", status)
	}

	// 反向对照：带对密钥必须成功，并且真的撤到了刚才那张票。
	// 只验「前两次 401」是空结果断言 —— 端点整个坏掉（永远 401）也能过。
	status, body := post("test-service-key")
	if status != http.StatusOK {
		t.Fatalf("正确密钥应 200，实际 %d：%v", status, body)
	}
	data, _ := body["data"].(map[string]any)
	if data == nil {
		t.Fatalf("响应缺 data：%v", body)
	}
	if got := data["revoked"]; got != float64(1) {
		t.Errorf("应撤到 1 张票，实际 %v（data=%v）", got, data)
	}
	if got := data["subject"]; got != "u-42" {
		t.Errorf("subject 应为 u-42，实际 %v", got)
	}

	// 兜底：撤完之后再从库里确认这张票确实被标记了。
	revoked, err := dao.GetTicketDAO().IsRevoked(issued.Nonce)
	if err != nil {
		t.Fatalf("IsRevoked: %v", err)
	}
	if !revoked {
		t.Error("HTTP 200 但票没被撤销：端点只回了个成功")
	}
}
