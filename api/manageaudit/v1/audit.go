package v1

import "github.com/LandcLi/landc-go/frame/pkg/meta"

// ListAuditsRequest 查管理动作审计。
//
// # 为什么是 GET + query
//
// 与票据审计同一个理由：这是只读查询，出事时第一个要用的东西。
// GET 能被 curl 直接打开、能被浏览器收藏、能在日志里完整复现 ——
// 少一步「拼 JSON body」都是好的。
//
// # 为什么游标是 before_id
//
// 同一秒内可以发生多次管理动作（脚本连续授权）。按时间做游标会把这批
// 同秒记录整批跳过或重复，而审计最不能出的错就是「漏了一页还不自知」。
// id 自增且唯一，顺序与写入顺序一致，是天然稳定的游标。
type ListAuditsRequest struct {
	// 路径刻意落在 /api/permission/ 前缀下：manageGuard 按前缀接管，
	// 新端点不需要再单独加鉴权（漏加就是裸奔，这类「忘记」在 23 个
	// 端点的规模下迟早会发生）。
	meta.Meta `path:"/api/permission/audit/list" method:"GET"`

	// ActorID 只看某个人的动作。
	ActorID uint `json:"actor_id" source:"query"`
	// Path 只看某个端点（如 /api/permission/grant-direct）。
	Path string `json:"path" source:"query"`
	// OnlyDenied 只看被拒的 —— 排查「谁在越权尝试」的第一入口。
	OnlyDenied bool `json:"only_denied" source:"query"`
	// BeforeID 是分页游标：传上一页的 next_before_id。
	BeforeID uint `json:"before_id" source:"query"`
	// Limit 每页条数，默认 50，上限 200（超了被钳制，不报错）。
	Limit int `json:"limit" source:"query"`
}

// AuditItem 是一条管理动作记录。
type AuditItem struct {
	ID         uint   `json:"id"`
	ActorID    uint   `json:"actor_id"`
	ActorName  string `json:"actor_name"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Status     int    `json:"status"`
	Allowed    bool   `json:"allowed"`
	RequestID  string `json:"request_id,omitempty"`
	Body       string `json:"body,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	CreatedAt  int64  `json:"created_at"`
}

// ListAuditsResponse 是审计查询结果。
type ListAuditsResponse struct {
	Items []AuditItem `json:"items"`
	// NextBeforeID 为 0 表示没有更多。非零时下一页也可能为空
	// （恰好一页的边界情形）—— 空页是准确的，猜「有没有下一页」才会错。
	NextBeforeID uint `json:"next_before_id"`
}
