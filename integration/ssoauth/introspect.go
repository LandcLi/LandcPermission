// Package ssoauth 把 LandcSSO 的令牌自省（introspect）能力接入 LandcPermission。
//
// # 为什么是 introspect，不是本地验 JWT
//
// 最初的方案是「拉 SSO 的 JWKS、本地验 RS256」。动手核对后发现它不成立：
// SSO 默认签名算法是 HS256，而它的 `JWKSHandler` 对对称算法**明确规定**
// 返回空 keys 集合（对称密钥不能公开）。也就是说默认部署下 jwks 里什么都没有，
// 按那个方案写，第一次部署就会失败。
//
// 能做到「本地验」的唯一途径是让 Permission 也持有 SSO 的 HS256 共享密钥。
// 但那样一来，**能读 Permission 配置的人就能伪造任意用户的 SSO 令牌** ——
// 所有接入 SSO 的系统都会跟着失守。这比「签票权」严重得多：签票只影响笔记，
// 伪造令牌影响全部。为了省一次往返付这个代价，不划算。
//
// 而签票是**低频操作**（一张票活几小时，签发次数远少于读取次数），
// 多一跳完全在预算内。这一跳还换来一个本地验没有的能力：识别**已被撤销**的
// SSO 令牌 —— 框架的 `auth.ParseToken` 只看签名和 exp，撤销后的令牌仍能通过。
//
// # 边界
//
// 本包不 import LandcSSO：路由契约通过 meta.Meta 的 path / method 声明，
// 与 SSO 的 `api/auth/v1.IntrospectRequest` 保持一致。契约一致性由本包的
// 单测用假服务端守住（断言实际请求打到的路径与请求体），两个仓库可独立发布。
//
// 本包 import service 是为了复用它的身份接口与错误分类 —— 那是消费者定义的
// 契约，实现依赖契约是正确方向（与 OrgRoleProvider 一致）。
package ssoauth

import (
	"context"
	"fmt"
	"time"

	framedi "github.com/LandcLi/landc-go/frame/pkg/di"
	"github.com/LandcLi/landc-go/frame/pkg/meta"

	"github.com/LandcLi/LandcPermission/service"
)

// DefaultTimeout 是单次自省的上限。
//
// 2 秒而不是 orgrole 的 3 秒：签发是用户能感知的操作（点了「换票」在等），
// 而组织角色查询在权限判定的热路径上、有降级路径。这里没有降级 ——
// 超时就是拒签（fail-closed），所以宁可短一点，让用户早点看到「SSO 不可达」。
const DefaultTimeout = 2 * time.Second

// introspectRequest 对应 SSO 的 api/auth/v1.IntrospectRequest。
//
// 刻意不带 ClientID / ClientSecret：SSO 的实现只在**两者都给了**的时候才校验
// 客户端凭证，而已方是内部服务、走内网。真要收紧，给配置加上这两项即可，
// 结构体加两个字段就行 —— 不需要改调用方。
type introspectRequest struct {
	meta.Meta `path:"/auth/introspect" method:"POST"`
	Token     string `json:"token"`
}

// introspectResponse 对应 SSO 的 api/auth/v1.IntrospectResponse（只取用得到的字段）。
type introspectResponse struct {
	Active   bool   `json:"active"`
	UserID   uint   `json:"user_id"`
	Username string `json:"username"`
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
	Exp      int64  `json:"exp"`
}

// Introspector 通过 HTTP 向 SSO 自省令牌。
type Introspector struct {
	client *framedi.ProxyClient
}

var _ service.IdentityVerifier = (*Introspector)(nil)

// New 创建指向 SSO 的自省客户端。
// 未显式传 WithTimeout 时用 DefaultTimeout。
func New(baseURL string, opts ...framedi.RemoteOption) *Introspector {
	all := make([]framedi.RemoteOption, 0, len(opts)+1)
	all = append(all, framedi.WithTimeout(DefaultTimeout))
	all = append(all, opts...) // 调用方选项后应用，可覆盖默认超时
	return &Introspector{client: framedi.NewProxyClient(baseURL, all...)}
}

// Verify 实现 service.IdentityVerifier。
//
// 三种返回：
//   - 成功：*service.CallerIdentity
//   - 令牌无效/过期/撤销：包装 service.ErrIdentityInvalid（该重新登录）
//   - SSO 不可达：包装 service.ErrIdentityUnavailable（可重试）
//
// 后两种都不该被当成「放行」。调用方必须 fail-closed，且**必须分开呈现**：
// 混成一个会让 SSO 抖动时把用户全踢下线。
func (i *Introspector) Verify(ctx context.Context, token string) (*service.CallerIdentity, error) {
	if token == "" {
		return nil, fmt.Errorf("%w: 空令牌", service.ErrIdentityInvalid)
	}

	resp, err := framedi.Call[introspectResponse](i.client, ctx, "Introspect",
		&introspectRequest{Token: token})
	if err != nil {
		// 传输层失败与 HTTP 非 200 都归到这里。注意 SSO 对无效令牌返回的是
		// 200 + active:false（OAuth2 规范如此），所以走到这里的一定是异常。
		return nil, fmt.Errorf("%w: %v", service.ErrIdentityUnavailable, err)
	}
	if resp == nil || !resp.Active {
		return nil, service.ErrIdentityInvalid
	}
	if resp.UserID == 0 {
		// active 但没用户：SSO 只对 client_credentials 这类无用户的令牌如此。
		// 那种令牌换不出笔记的票（票的主体必须是某个人的身份或代某个人），
		// 所以拒，而不是签一张 on_behalf_of 为空的 agent 票。
		return nil, fmt.Errorf("%w: 令牌没有关联用户（user_id=0）", service.ErrIdentityInvalid)
	}

	return &service.CallerIdentity{
		UserID:    resp.UserID,
		Username:  resp.Username,
		ClientID:  resp.ClientID,
		Scope:     resp.Scope,
		ExpiresAt: resp.Exp,
	}, nil
}
