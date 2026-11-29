package dao

import (
	"github.com/LandcLi/LandcPermission/model"
	"github.com/LandcLi/landc-go/frame/pkg/di"
)

// TicketDAO 是票据与撤销记录的持久化接口。
type TicketDAO interface {
	// RecordIssue 写一条签发记录。
	RecordIssue(t *model.IssuedTicket) error

	// GetIssued 按 nonce 取签发记录（撤销时校验归属用）。
	GetIssued(nonce string) (*model.IssuedTicket, error)

	// Revoke 写一条撤销记录。已存在时返回该记录与 revoked=false，不报错 ——
	// 重复撤销是幂等的：调用方重试不该看到 500，也不该被当成成功（要能区分）。
	Revoke(r *model.Revocation) (created bool, err error)

	// IsRevoked 判断 nonce 是否已撤销。
	IsRevoked(nonce string) (bool, error)

	// AllRevokedNonces 返回全部已撤销的 nonce，按撤销时间升序。
	// 导出撤销表用；条数在万级以内，不分页。
	AllRevokedNonces() ([]string, error)
}

func RegisterTicketDAO(impl TicketDAO) {
	di.Provide[TicketDAO]("ticket.dao", impl)
}

func GetTicketDAO() TicketDAO {
	return di.Require[TicketDAO]("ticket.dao")
}
