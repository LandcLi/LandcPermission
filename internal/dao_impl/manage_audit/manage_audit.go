package manage_audit

import (
	"github.com/LandcLi/LandcPermission/dao"
	"github.com/LandcLi/LandcPermission/model"
	"github.com/LandcLi/LandcPermission/utility/db"
)

func init() {
	dao.RegisterManageAuditDAO(&manageAuditDAOImpl{})
}

type manageAuditDAOImpl struct{}

// defaultListLimit 是一页的默认条数；上限由 service 层钳制。
const defaultListLimit = 50

func (d *manageAuditDAOImpl) Create(entry *model.ManageAudit) error {
	return db.GetDB().Create(entry).Error
}

func (d *manageAuditDAOImpl) List(q model.ManageAuditQuery) ([]model.ManageAudit, error) {
	tx := db.GetDB().Model(&model.ManageAudit{})

	if q.BeforeID > 0 {
		tx = tx.Where("id < ?", q.BeforeID)
	}
	if q.ActorID > 0 {
		tx = tx.Where("actor_id = ?", q.ActorID)
	}
	if q.Path != "" {
		tx = tx.Where("path = ?", q.Path)
	}
	if q.OnlyDenied {
		tx = tx.Where("allowed = ?", false)
	}

	limit := q.Limit
	if limit <= 0 {
		limit = defaultListLimit
	}

	var rows []model.ManageAudit
	// id desc：id 唯一、created_at 不唯一，分页要稳定只能按唯一列排。
	if err := tx.Order("id desc").Limit(limit).Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}
