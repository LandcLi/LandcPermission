package ssoauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/LandcLi/LandcPermission/service"
)

// 这一组测试守的是「跨仓库契约」：本包不 import LandcSSO，路由与请求形状
// 靠 meta 标签与对方保持一致。没有这组测试，对方改了路径或字段名，
// 本包不会有任何编译错误 —— 只会在部署后表现为「换票永远 401」。

func TestVerifyHitsIntrospectPath(t *testing.T) {
	var gotPath, gotMethod string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotMethod = r.Method
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		// 生产 SSO 会包装成 {code,message,data}，这里照那个形状来。
		_, _ = w.Write([]byte(`{"code":10000,"message":"success","data":{"active":true,"user_id":42,"username":"alice","client_id":"cli-1","scope":"openid","exp":2000000000}}`))
	}))
	defer srv.Close()

	id, err := New(srv.URL).Verify(context.Background(), "tok-abc")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if gotPath != "/auth/introspect" {
		t.Errorf("路径应为 /auth/introspect（与 SSO api/auth/v1 一致），实际 %q", gotPath)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("方法应为 POST，实际 %q", gotMethod)
	}
	if gotBody["token"] != "tok-abc" {
		t.Errorf("请求体的 token 字段不对: %v", gotBody)
	}
	if id.UserID != 42 || id.Username != "alice" || id.ClientID != "cli-1" {
		t.Errorf("身份解析不对: %+v", id)
	}
	if id.ExpiresAt != 2000000000 {
		t.Errorf("exp 没解析出来: %d", id.ExpiresAt)
	}
}

func TestVerifyUnwrappedResponseAlsoAccepted(t *testing.T) {
	// 有些部署的网关会剥掉 {code,data} 外壳。di 的解包逻辑兼容裸对象，
	// 这里钉住它 —— 否则换网关时会出现「只在生产出问题」。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active":true,"user_id":7,"username":"bob"}`))
	}))
	defer srv.Close()

	id, err := New(srv.URL).Verify(context.Background(), "tok")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if id.UserID != 7 {
		t.Errorf("UserID 应为 7，实际 %d", id.UserID)
	}
}

func TestVerifyInactiveIsIdentityInvalid(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":10000,"message":"success","data":{"active":false}}`))
	}))
	defer srv.Close()

	_, err := New(srv.URL).Verify(context.Background(), "expired-token")
	if !errors.Is(err, service.ErrIdentityInvalid) {
		t.Fatalf("应返回 ErrIdentityInvalid，实际: %v", err)
	}
	// 关键的反向断言：绝不能是 Unavailable —— 那会让调用方重试一个永远不会成功的请求。
	if errors.Is(err, service.ErrIdentityUnavailable) {
		t.Error("令牌无效不该被报成「服务不可达」")
	}
}

func TestVerifyNoUserIsIdentityInvalid(t *testing.T) {
	// active 但没有 user_id（client_credentials 令牌）。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":10000,"message":"success","data":{"active":true,"client_id":"svc"}}`))
	}))
	defer srv.Close()

	_, err := New(srv.URL).Verify(context.Background(), "svc-token")
	if !errors.Is(err, service.ErrIdentityInvalid) {
		t.Fatalf("无用户的令牌应被拒，实际: %v", err)
	}
}

func TestVerifyServerErrorIsUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	defer srv.Close()

	_, err := New(srv.URL).Verify(context.Background(), "tok")
	if !errors.Is(err, service.ErrIdentityUnavailable) {
		t.Fatalf("500 应报成 ErrIdentityUnavailable，实际: %v", err)
	}
	if errors.Is(err, service.ErrIdentityInvalid) {
		t.Error("服务端错误不该被报成「令牌无效」——那会把用户踢下线")
	}
}

func TestVerifyUnreachableIsUnavailable(t *testing.T) {
	// 指向一个已关闭端口：连接失败。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()

	_, err := New(url).Verify(context.Background(), "tok")
	if !errors.Is(err, service.ErrIdentityUnavailable) {
		t.Fatalf("不可达应报成 ErrIdentityUnavailable，实际: %v", err)
	}
}

func TestVerifyEmptyToken(t *testing.T) {
	// 不该为「空令牌」起一次 HTTP 请求。
	_, err := New("http://127.0.0.1:1").Verify(context.Background(), "")
	if !errors.Is(err, service.ErrIdentityInvalid) {
		t.Fatalf("空令牌应报 ErrIdentityInvalid，实际: %v", err)
	}
}
