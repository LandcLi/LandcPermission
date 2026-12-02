package service

import (
	"github.com/LandcLi/LandcPermission/model"
	"github.com/LandcLi/landc-go/frame/pkg/di"
)

// ManageAuditService 是管理请求审计的写入与查询。
//
// 窄接口：写入方是 `manageGuard`（一次请求一条），查询方是管理端口。
// 不给它加「改记录」的能力 —— 见 `model.ManageAudit` 的说明。
type ManageAuditService interface {
	// Record 追加一条审计。调用方**不应**因为失败而改变请求结果：
	// 审计写不进去是运维问题，不能让一次已经生效的授权看起来像失败了。
	// 失败只记日志，返回值供调用方决定是否告警。
	Record(entry *model.ManageAudit) error

	// List 查审计，返回本页记录与下一页游标（0 表示没有更多）。
	//
	// 游标由本方法判定而不是让调用方拿 `len(items)` 去猜：有效 limit
	// 是这里钳制的（默认 50、上限 200），调用方猜的 limit 未必是真正用的那个，
	// 猜错的表现是「翻到最后一页多一次空请求」或「少一页再也不返回」。
	// 分页知识收在一处，只在这里。
	List(q model.ManageAuditQuery) (items []model.ManageAudit, nextBeforeID uint, err error)
}

// 审计查询的分页上限。与票据审计保持同一个量级（200），
// 免得「一次拉全库」把内存和响应体一起撑爆。
const (
	DefaultManageAuditLimit = 50
	MaxManageAuditLimit     = 200
)

func RegisterManageAuditService(impl ManageAuditService) {
	di.Provide[ManageAuditService]("manage_audit.service", impl)
}

func GetManageAuditService() ManageAuditService {
	return di.Require[ManageAuditService]("manage_audit.service")
}
