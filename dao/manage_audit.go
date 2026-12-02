package dao

import (
	"github.com/LandcLi/LandcPermission/model"
	"github.com/LandcLi/landc-go/frame/pkg/di"
)

// ManageAuditDAO 是管理请求审计的存取。
//
// 只有「追加一条」与「按游标往后翻」两个操作：审计是 append-only 的，
// 这里刻意不提供 Update / Delete —— 能改的审计等于没有审计。
// 保留期清理由运维按时间整段删表，不经过本接口。
type ManageAuditDAO interface {
	Create(entry *model.ManageAudit) error
	// List 按 id 降序返回，最多 Limit 条（Limit<=0 时取默认值）。
	List(q model.ManageAuditQuery) ([]model.ManageAudit, error)
}

func RegisterManageAuditDAO(impl ManageAuditDAO) {
	di.Provide[ManageAuditDAO]("manage_audit.dao", impl)
}

func GetManageAuditDAO() ManageAuditDAO {
	return di.Require[ManageAuditDAO]("manage_audit.dao")
}
