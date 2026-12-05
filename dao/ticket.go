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

	// ListIssued 按条件查签发记录，**按 id 倒序**（最近的在前）。
	ListIssued(q TicketQuery) ([]model.IssuedTicket, error)

	// ActiveIssuedBySubject 返回某个主体仍可能生效的签发记录（未过期）。
	//
	// 「主体」同时命中 subject_id 与 on_behalf_of：agent 代用户换出来的票，
	// subject 是 agent、on_behalf_of 是用户。账号注销/改密要让「以这个人为凭据
	// 的一切」停下来，只撤 subject_id 会漏掉那批代持票 —— 而代持票恰恰是
	// 生命周期最长、最容易被忘掉的那些。
	//
	// 已撤销的记录也一并返回：撤销是幂等的（ON CONFLICT DO NOTHING），
	// 调用方按返回值统计「这次新撤了几张」。在这里 left join 撤销表只会让
	// SQL 变长，省不下任何一次写。
	//
	// now 是 unix 秒，由调用方给，便于测试构造过期/未过期两种情形。
	ActiveIssuedBySubject(subject string, now int64) ([]model.IssuedTicket, error)

	// RevocationsByNonces 一次取一批 nonce 的撤销记录，返回 nonce → 记录的映射。
	// 不存在于映射里的即「未撤销」。
	//
	// 批量而不是逐条：审计一页 50 条，逐条查就是 50 次往返；
	// 而撤销表本身是「只增的小表」，批量查的代价可以忽略。
	RevocationsByNonces(nonces []string) (map[string]model.Revocation, error)
}

// TicketQuery 是审计查询条件。
type TicketQuery struct {
	// SubjectIDs 非空时，只返回 subject_id 或 on_behalf_of 命中其中之一的记录。
	// 空表示不限制 —— 只有「有 ticket:read 权限」的调用方才会走到这条路径。
	SubjectIDs []string

	// BeforeID > 0 时只返回 id < 它的记录。这是**游标**，不是时间过滤。
	//
	// 为什么游标用 id 而不是 issued_at：同一秒签两张票完全正常（脚本批量换票），
	// 按 issued_at 做游标会把这批同秒记录整批跳过或重复 —— 分页在审计里漏数据，
	// 比不分页严重得多。id 自增且唯一，顺序与签发顺序一致，是天然的稳定游标。
	BeforeID uint

	// SinceIssuedAt > 0 时只返回 issued_at >= 它的记录。这是**过滤**，可单独使用。
	SinceIssuedAt int64

	// Limit 是条数上限；<= 0 时由实现取一个默认值。
	Limit int
}

func RegisterTicketDAO(impl TicketDAO) {
	di.Provide[TicketDAO]("ticket.dao", impl)
}

func GetTicketDAO() TicketDAO {
	return di.Require[TicketDAO]("ticket.dao")
}
