package manageaudit

import (
	"context"

	v1 "github.com/LandcLi/LandcPermission/api/manageaudit/v1"
	"github.com/LandcLi/landc-go/frame/pkg/di"
)

// AuditController 是管理动作审计的 HTTP 入口。
//
// 只有一个读端点：写入由 `manageGuard` 在中间件里完成，不经过 HTTP ——
// 审计不允许被调用方「决定记不记」。
type AuditController interface {
	ListAudits(ctx context.Context, req *v1.ListAuditsRequest) (*v1.ListAuditsResponse, error)
}

var AuditGateway = di.NewGateway[AuditController]("manageaudit.controller")

func GetAuditController() AuditController {
	return AuditGateway.Get()
}
