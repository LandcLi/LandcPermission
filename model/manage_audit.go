package model

import "time"

// ManageAudit 是一条管理请求的审计记录。
//
// # 为什么记「请求」而不是「语义动作」
//
// 语义账（「张三在 10:32 给李四授了 note:write」）读起来更顺，但要改 9 个
// 服务方法的签名，而且**每新增一个管理端点都得记得补一条**。忘补是静默的，
// 而审计最不能接受的就是静默漏记 —— 账本少一页比没有账本更危险，因为它
// 让人以为查到的是全部。
//
// 记在 `manageGuard` 里则是**按构造完整**：任何落在 `/api/permission/` 或
// `/api/role/` 前缀下的请求都自动留痕，新端点不需要任何额外动作。代价是
// 「授了什么」以请求体原文的形式躺着（要读 JSON），不能直接按列查。
// 这个交换是值的：完整 > 顺手。
//
// # 为什么 401 不记
//
// 没有身份就没有「谁」。把匿名请求也写进来，等于给任何人一个灌满审计表的
// 把手（每个请求一行，谁都能打），而它对追责毫无帮助 —— 那类请求属于访问
// 日志。**403 反而必须记**：越权尝试是审计里最该被翻到的一类记录。
//
// # 为什么不提供更新与删除
//
// 能改的审计等于没有审计。表是 append-only 的，清理只按保留期整段丢弃，
// 不做逐条修改。
type ManageAudit struct {
	ID uint `json:"id" gorm:"primaryKey;autoIncrement"`

	// ActorID / ActorName 是经 SSO 自省确认的调用方。
	// ActorID 为 0 表示「令牌有效但取不到用户 id」的异常路径 —— 仍然记录，
	// 因为「有个身份不明的人调用了管理接口」本身就是需要被看到的事。
	ActorID   uint   `json:"actor_id" gorm:"index"`
	ActorName string `json:"actor_name" gorm:"size:128"`

	Method string `json:"method" gorm:"size:8"`
	Path   string `json:"path" gorm:"size:200;index"`
	// Status 是最终写回的 HTTP 状态码。管理面走框架的统一封套，
	// 但「成功与否」在审计里只看状态码就够 —— 业务码是给调用方的细节。
	Status int `json:"status"`
	// Allowed 为 false 覆盖 403（越权）、400（参数错）、5xx（故障）。
	// 故意不区分：审计要回答的是「这次改动发生了吗」，没发生就是没发生。
	Allowed bool `json:"allowed" gorm:"index"`

	// RequestID 用来把这条审计与同一请求的其他日志串起来。
	// 调用方可自带 `X-Request-Id`，没带则本服务生成一个并写回响应头。
	RequestID string `json:"request_id" gorm:"size:64;index"`

	// Body 是请求体原文（已脱敏、已截断）。「给谁授了什么」在这里。
	Body string `json:"body" gorm:"size:2048"`

	DurationMS int64 `json:"duration_ms"`

	CreatedAt time.Time `json:"created_at" gorm:"index"`
}

// TableName 固定表名，避免 GORM 复数化在不同版本间变化。
func (ManageAudit) TableName() string { return "manage_audits" }

// ManageAuditBodyMax 是 Body 列保留的最大字节数。
//
// 2048 的理由：够装下一条正常的管理请求（授 20 个权限的 JSON 也在几百字节），
// 又不至于让「一次传了 10 MB 的坏请求」把审计表本身撑大 —— 审计表被
// 自己的记录撑爆，比没有审计更滑稽。
const ManageAuditBodyMax = 2048

// ManageAuditQuery 是审计查询条件。
//
// 游标用 before_id 而不是时间：同一秒内可以发生多次管理动作（脚本连续授权），
// 按时间做游标会把这批同秒记录整批跳过或重复 —— 分页在审计里漏数据，
// 比不能分页严重得多。id 自增且唯一，顺序与写入顺序一致。
type ManageAuditQuery struct {
	BeforeID uint
	ActorID  uint
	Path     string
	// OnlyDenied 只看被拒的（越权尝试排查的第一入口）。
	OnlyDenied bool
	Limit      int
}
