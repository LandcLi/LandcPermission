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

// defaultAuditLimit 是一页的默认条数。
const defaultAuditLimit = 50

func (d *ticketDAOImpl) ListIssued(q dao.TicketQuery) ([]model.IssuedTicket, error) {
	tx := db.GetDB().Model(&model.IssuedTicket{})

	if len(q.SubjectIDs) > 0 {
		// subject_id 与 on_behalf_of 是两个方向：用户自己换的票记在 subject_id，
		// agent 换的票记在 on_behalf_of。查「我的票」必须两个方向都算上，
		// 否则用 CLI 换的票能看见、用 agent 换的票看不见 —— 而后者才是常态。
		tx = tx.Where("subject_id IN ? OR on_behalf_of IN ?", q.SubjectIDs, q.SubjectIDs)
	}
	if q.BeforeID > 0 {
		tx = tx.Where("id < ?", q.BeforeID)
	}
	if q.SinceIssuedAt > 0 {
		tx = tx.Where("issued_at >= ?", q.SinceIssuedAt)
	}

	limit := q.Limit
	if limit <= 0 {
		limit = defaultAuditLimit
	}

	var rows []model.IssuedTicket
	// id desc 而非 issued_at desc：两者顺序基本一致（自增主键按插入顺序），
	// 但 id 唯一、issued_at 不唯一 —— 分页要稳定就得以唯一列排序。
	if err := tx.Order("id desc").Limit(limit).Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// ActiveIssuedBySubject 返回该主体名下仍可能生效的签发记录。
//
// 长期票的 expires_at 是 NULL（不是 0）—— 手写 `expires_at > ?` 会把它们
// 整批漏掉，而长期票恰恰是「注销后还能用」里最严重的那一类。所以条件必须
// 写成 `IS NULL OR >`。
func (d *ticketDAOImpl) ActiveIssuedBySubject(subject string, now int64) ([]model.IssuedTicket, error) {
	var rows []model.IssuedTicket
	err := db.GetDB().Model(&model.IssuedTicket{}).
		Where("(subject_id = ? OR on_behalf_of = ?)", subject, subject).
		Where("expires_at IS NULL OR expires_at > ?", now).
		Order("id asc").
		Find(&rows).Error
	if err != nil {
		return nil, err
	}
	return rows, nil
}

func (d *ticketDAOImpl) RevocationsByNonces(nonces []string) (map[string]model.Revocation, error) {
	out := make(map[string]model.Revocation, len(nonces))
	if len(nonces) == 0 {
		return out, nil
	}
	var rows []model.Revocation
	if err := db.GetDB().Where("nonce IN ?", nonces).Find(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.Nonce] = r
	}
	return out, nil
}

// 让「记录不存在」的判定不依赖调用方 import gorm。
var errNotFound = gorm.ErrRecordNotFound

// IsNotFound 供 service 层判断「这张票没签发过」。
func IsNotFound(err error) bool {
	return errors.Is(err, errNotFound)
}
