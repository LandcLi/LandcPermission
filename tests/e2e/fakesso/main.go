// 一个只有 `/auth/introspect` 的假 SSO，给端到端脚本用。
//
// # 为什么不真起 LandcSSO
//
// 真 SSO 的登录要过 LandcUserManager（用户库、密码、验证码），一条端到端会
// 变成三个服务 + 一堆测试数据。这条链路真正需要被验的是「Permission 签发 →
// 文件 → Rust 验签 → 拒绝/通过」，而「SSO 怎么认证出 user_id」不是本仓库的事。
//
// 因此这里只实现被调用到的那一个端点，且**响应形状照 SSO 的真实形状**
// （`{code,message,data}` 包装 + 同样的字段名）—— 形状不一致的话对方改了
// 契约这边不会有任何感知。形状本身由 integration/ssoauth 的单测钉住。
//
// 令牌是硬编码的几种，不是解析出来的：这条链路验的是「签出来的票对不对」，
// 不是「令牌解析对不对」。
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"time"
)

type introspectData struct {
	Active   bool   `json:"active"`
	UserID   uint   `json:"user_id"`
	Username string `json:"username"`
	ClientID string `json:"client_id,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Exp      int64  `json:"exp,omitempty"`
}

func main() {
	addr := flag.String("addr", "127.0.0.1:18081", "监听地址")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/auth/introspect", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		data := introspectData{}
		switch req.Token {
		case "user-token":
			// 用户本人直接调用：没有 client_id → 票上记成 kind=user
			data = introspectData{
				Active: true, UserID: 42, Username: "alice",
				Scope: "openid profile", Exp: time.Now().Add(2 * time.Hour).Unix(),
			}
		case "agent-token":
			// 经注册客户端发起：有 client_id → 票上记成 kind=agent + on_behalf_of
			data = introspectData{
				Active: true, UserID: 42, Username: "alice", ClientID: "cli-e2e",
				Scope: "openid profile", Exp: time.Now().Add(2 * time.Hour).Unix(),
			}
		case "other-token":
			// 另一个用户。用来验「撤别人的票」与「--as 冒充」。
			data = introspectData{
				Active: true, UserID: 99, Username: "bob",
				Scope: "openid profile", Exp: time.Now().Add(2 * time.Hour).Unix(),
			}
		case "short-token":
			// 只剩 30 秒：应当被「令牌剩余有效期不足」拒掉换票。
			data = introspectData{
				Active: true, UserID: 42, Username: "alice",
				Scope: "openid profile", Exp: time.Now().Add(30 * time.Second).Unix(),
			}
		default:
			// 未知令牌：active=false（OAuth2 规范如此，200 + active:false）
			data = introspectData{Active: false}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 10000, "message": "success", "data": data,
		})
	})

	log.Printf("假 SSO 监听 %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
