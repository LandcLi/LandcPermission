package manage_audit

import (
	"github.com/LandcLi/LandcPermission/dao"
	"github.com/LandcLi/LandcPermission/model"
	"github.com/LandcLi/LandcPermission/service"
)

func init() {
	service.RegisterManageAuditService(&manageAuditServiceImpl{})
}

type manageAuditServiceImpl struct{}

func (s *manageAuditServiceImpl) Record(entry *model.ManageAudit) error {
	if entry == nil {
		return nil
	}
	// 超长请求体在中间件已截断过一次；这里再兜一层 ——
	// MySQL 的 size 只影响 DDL，SQLite 根本不看它，截断必须靠代码。
	if len(entry.Body) > model.ManageAuditBodyMax {
		entry.Body = entry.Body[:model.ManageAuditBodyMax]
	}
	return dao.GetManageAuditDAO().Create(entry)
}

func (s *manageAuditServiceImpl) List(q model.ManageAuditQuery) ([]model.ManageAudit, uint, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = service.DefaultManageAuditLimit
	}
	if limit > service.MaxManageAuditLimit {
		limit = service.MaxManageAuditLimit
	}
	q.Limit = limit

	rows, err := dao.GetManageAuditDAO().List(q)
	if err != nil {
		return nil, 0, err
	}

	// 只有「本页刚好取满」才可能还有下一页（精确判断要多查一条，不值得）。
	// 多给一次空页是准确的，猜「已经到底了」才会漏数据。
	if len(rows) == limit {
		return rows, rows[len(rows)-1].ID, nil
	}
	return rows, 0, nil
}
