package ticket

import (
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/LandcLi/LandcPermission/dao"
	"github.com/LandcLi/LandcPermission/model"
	"github.com/LandcLi/LandcPermission/utility/db"
)

func init() {
	dao.RegisterTicketDAO(&ticketDAOImpl{})
}

type ticketDAOImpl struct{}

func (d *ticketDAOImpl) RecordIssue(t *model.IssuedTicket) error {
	return db.GetDB().Create(t).Error
}

func (d *ticketDAOImpl) GetIssued(nonce string) (*model.IssuedTicket, error) {
	var row model.IssuedTicket
	if err := db.GetDB().Where("nonce = ?", nonce).First(&row).Error; err != nil {
		return nil, err
	}
	return &row, nil
}

// Revoke 幂等写入撤销记录。
//
// 用 `ON CONFLICT DO NOTHING` 而不是「先查再插」：两个撤销请求同时到达时，
// 先查再插会让其中一个拿到 unique 冲突错误，表现为 500 —— 而重复撤销本来就是
// 合法操作（重试、双击、两个终端）。RowsAffected=0 即「已存在」。
//
// SQLite 与 MySQL 都由 GORM 翻译成对应的语法，不需要按驱动分支。
func (d *ticketDAOImpl) Revoke(r *model.Revocation) (bool, error) {
	if r.RevokedAt.IsZero() {
		r.RevokedAt = time.Now()
	}
	tx := db.GetDB().Clauses(clause.OnConflict{DoNothing: true}).Create(r)
	if tx.Error != nil {
		return false, tx.Error
	}
	return tx.RowsAffected > 0, nil
}

func (d *ticketDAOImpl) IsRevoked(nonce string) (bool, error) {
	var count int64
	err := db.GetDB().Model(&model.Revocation{}).Where("nonce = ?", nonce).Count(&count).Error
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (d *ticketDAOImpl) AllRevokedNonces() ([]string, error) {
	var rows []model.Revocation
	// 按撤销时间升序：导出文件的可读性与 diff 稳定性都靠这个顺序。
	// 时间相同的按 ID 兜底（同一事务里连撤多张，时间戳可能一模一样）。
	if err := db.GetDB().
		Select("nonce").
		Order("revoked_at asc, id asc").
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		if r.Nonce != "" {
			out = append(out, r.Nonce)
		}
	}
	return out, nil
}

// 让「记录不存在」的判定不依赖调用方 import gorm。
var errNotFound = gorm.ErrRecordNotFound

// IsNotFound 供 service 层判断「这张票没签发过」。
func IsNotFound(err error) bool {
	return errors.Is(err, errNotFound)
}
