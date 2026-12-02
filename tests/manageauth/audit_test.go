package manageauth_test

// 管理动作审计的端到端测试。
//
// 这组测试要钉住的是「账本真的在写」这件事，而不是「字段长什么样」：
//   - 成功的管理动作必须留痕，且留痕里的 request_id 与响应头一致（证明记的
//     是这一次请求，不是凭空造的一条）；
//   - **被拒的越权尝试也必须留痕** —— 这是审计里最该被翻到的一类；
//   - 没有身份的请求不留痕（否则任何人可以灌满审计表），而且这一条要带正对照：
//     先做一次成功的调用让表里真的有行，再证明 401 那次没让行数变化。
//
// 「只验不出现」的断言（例如光看「表里没有匿名记录」）在空表上永远通过，
// 所以第 3 条必须先造出正例。

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	framedb "github.com/LandcLi/landc-go/frame/pkg/db"

	"github.com/LandcLi/LandcPermission/model"
)

// lastAudit 返回最近一条审计（id 降序）。
//
// 按 id 而不是时间取：同一秒内可以发生多次管理动作，按时间取会挑出
// 「碰巧同一秒」的那条，红绿随机。
func lastAudit(t *testing.T) *model.ManageAudit {
	t.Helper()
	var rows []model.ManageAudit
	if err := framedb.GetDB().Order("id desc").Limit(1).Find(&rows).Error; err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if len(rows) == 0 {
		return nil
	}
	return &rows[0]
}

func countAudit(t *testing.T) int64 {
	t.Helper()
	var n int64
	if err := framedb.GetDB().Model(&model.ManageAudit{}).Count(&n).Error; err != nil {
		t.Fatalf("count audit: %v", err)
	}
	return n
}

// callManageWithHeader 与 callManage 相同，但把响应头也带回来。
func callManageWithHeader(t *testing.T, path, token string, body any) (int, http.Header, string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(out)
}

// 成功的授权动作必须留痕，且记录里的 request_id 就是这次请求的 id。
//
// request_id 一致这一条是「不是假绿」的关键：它证明这条记录由本次请求产生，
// 而不是别的用例顺手写下的一行恰好长得像。
func TestManageActionLeavesAudit(t *testing.T) {
	status, header, raw := callManageWithHeader(t, "/api/role/create", TokenBootstrapAdmin,
		map[string]string{"name": "留痕角色", "code": "audited_role", "description": "audit-test"})
	if status != http.StatusOK {
		t.Fatalf("应 200，实际 %d：%s", status, raw)
	}

	reqID := header.Get("X-Request-Id")
	if reqID == "" {
		t.Fatal("响应缺少 X-Request-Id —— 调用方没有把手把一次调用和它的审计对上")
	}

	row := lastAudit(t)
	if row == nil {
		t.Fatal("管理动作没留下任何审计记录")
	}
	if row.RequestID != reqID {
		t.Fatalf("最新审计的 request_id=%q，与本次响应头 %q 不一致 —— 记的可能不是这一次请求",
			row.RequestID, reqID)
	}
	if row.ActorID != UIDBootstrapAdmin {
		t.Fatalf("actor_id 应为 %d，实际 %d", UIDBootstrapAdmin, row.ActorID)
	}
	if row.ActorName != "root" {
		t.Fatalf("actor_name 应记 SSO 返回的用户名 root，实际 %q", row.ActorName)
	}
	if row.Path != "/api/role/create" {
		t.Fatalf("path 应为 /api/role/create，实际 %q", row.Path)
	}
	if !row.Allowed || row.Status != http.StatusOK {
		t.Fatalf("成功动作应记 allowed=true / status=200，实际 allowed=%v status=%d",
			row.Allowed, row.Status)
	}
	// 审计要能回答「改了什么」：请求体里得有被创建的 code。
	if !strings.Contains(row.Body, "audited_role") {
		t.Fatalf("审计未保留请求体（应含 audited_role），实际：%q", row.Body)
	}
}

// 越权尝试必须留痕，且记为「被拒」。
//
// 这是本组里最重要的一条：只记成功动作的实现会在这里红。
// 出事时最想知道的往往不是「谁成功改了」，而是「谁试过但没被允许」。
func TestDeniedManageAttemptLeavesAudit(t *testing.T) {
	status, _, raw := callManageWithHeader(t, "/api/role/create", TokenOrdinary,
		map[string]string{"name": "越权角色", "code": "denied_role"})
	if status != http.StatusForbidden {
		t.Fatalf("应 403，实际 %d：%s", status, raw)
	}

	row := lastAudit(t)
	if row == nil {
		t.Fatal("越权尝试没留下审计 —— 这正是必须留的那一类")
	}
	if row.ActorID != UIDOrdinary {
		t.Fatalf("actor_id 应为 %d，实际 %d（被拒的请求也必须记下是谁）", UIDOrdinary, row.ActorID)
	}
	if row.Allowed {
		t.Fatal("被 403 拒掉的请求记为 allowed=true —— 账本在撒谎")
	}
	if row.Status != http.StatusForbidden {
		t.Fatalf("status 应记 403，实际 %d（提前读 c.Writer.Status 会拿到 200）", row.Status)
	}
	if row.Path != "/api/role/create" {
		t.Fatalf("path 应为 /api/role/create，实际 %q", row.Path)
	}
}

// 无身份的请求不留痕 —— 但必须带正对照，证明「没变化」不是因为压根不记账。
//
// 不做正对照，这条断言在「审计功能整个没实现」时也是绿的 —— 与 D044
// 「只验不出现的断言」同一个坑。
func TestUnauthenticatedRequestLeavesNoAudit(t *testing.T) {
	// 正对照：先做一次成功的管理调用，让表里确实有行。
	if status, raw := callManage(t, "/api/role/create", TokenBootstrapAdmin,
		map[string]string{"name": "对照角色", "code": "control_role"}); status != http.StatusOK {
		t.Fatalf("正对照的授权调用应 200，实际 %d：%s", status, raw)
	}
	before := countAudit(t)
	if before == 0 {
		t.Fatal("正对照没写进任何审计 —— 后面的「没变化」将毫无意义")
	}

	// 401：没有身份，不该产生记录。
	if status, raw := callManage(t, "/api/role/create", "", map[string]string{"code": "anon"}); status != http.StatusUnauthorized {
		t.Fatalf("无令牌应 401，实际 %d：%s", status, raw)
	}
	after := countAudit(t)
	if after != before {
		t.Fatalf("匿名请求留下了审计（%d → %d）—— 任何人可借此灌满审计表", before, after)
	}
}

// 审计查询端点：在管理面的守卫之下，且真的能读回记录。
func TestAuditListEndpoint(t *testing.T) {
	// 没有令牌 → 401：证明这个端点确实被 manageGuard 接管了。
	// 落在 /api/permission/ 前缀下是刻意的，「新端点自动被守卫」这件事要验，
	// 不能只写在注释里。
	if status, raw := callManage(t, "/api/permission/audit/list", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("审计查询端点无令牌应 401，实际 %d：%s", status, raw)
	}

	// 自己造数据，不依赖别的用例先跑过 —— 单跑这个用例时表可能是空的，
	// 而「空表返回空数组」这种断言永远绿，验不出任何东西。
	// 造 6 条是为了让 limit=5 真的走分页分支（刚好取满 → 必须给游标）。
	for i, code := range []string{"page_a", "page_b", "page_c", "page_d", "page_e", "page_f"} {
		if status, raw := callManage(t, "/api/role/create", TokenBootstrapAdmin,
			map[string]string{"name": code, "code": code}); status != http.StatusOK {
			t.Fatalf("准备第 %d 条数据失败：%d %s", i+1, status, raw)
		}
	}

	status, raw := callGet(t, "/api/permission/audit/list?limit=5", TokenBootstrapAdmin)
	if status != http.StatusOK {
		t.Fatalf("管理员查审计应 200，实际 %d：%s", status, raw)
	}

	var resp struct {
		Data struct {
			Items []struct {
				ID        uint   `json:"id"`
				ActorID   uint   `json:"actor_id"`
				Path      string `json:"path"`
				Allowed   bool   `json:"allowed"`
				RequestID string `json:"request_id"`
			} `json:"items"`
			NextBeforeID uint `json:"next_before_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("解析响应失败：%v（%s）", err, raw)
	}
	if len(resp.Data.Items) != 5 {
		t.Fatalf("limit=5 应返回 5 条，实际 %d（%s）", len(resp.Data.Items), raw)
	}
	if resp.Data.NextBeforeID == 0 {
		t.Fatal("一页取满却没给 next_before_id —— 第二页无从取起")
	}
	for _, it := range resp.Data.Items {
		if it.Path == "" || it.ActorID == 0 {
			t.Fatalf("审计条目缺 path 或 actor_id：%+v", it)
		}
		if !it.Allowed {
			t.Fatalf("刚造的都是成功调用，却读出 allowed=false：%+v", it)
		}
	}

	// 用游标翻第二页，且不能与第一页重复 —— 游标错了会重复或漏，两种都致命。
	status, raw2 := callGet(t, "/api/permission/audit/list?limit=5&before_id="+
		strconv.FormatUint(uint64(resp.Data.NextBeforeID), 10), TokenBootstrapAdmin)
	if status != http.StatusOK {
		t.Fatalf("翻第二页应 200，实际 %d：%s", status, raw2)
	}
	var resp2 struct {
		Data struct {
			Items []struct {
				ID uint `json:"id"`
			} `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw2), &resp2); err != nil {
		t.Fatalf("解析第二页失败：%v（%s）", err, raw2)
	}
	for _, a := range resp.Data.Items {
		for _, b := range resp2.Data.Items {
			if a.ID == b.ID {
				t.Fatalf("第二页重复了第一页的记录 id=%d", a.ID)
			}
		}
	}
}

// callGet 发一个 GET 请求（带令牌），返回状态码与响应体。
func callGet(t *testing.T, path, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

// 业务失败也必须按**真实状态码**记账。
//
// 这条盯着一个很容易写错的地方：审计如果放在 `c.Next()` 之前读状态码，
// 拿到的是默认的 200 —— 一次参数错的调用会被记成「成功」。账本把失败记成
// 成功，比不记更糟：事后复盘会以为改动真的生效了。
//
// 用 400（缺必填字段）而不是 500：400 由框架在绑定阶段就返回，稳定、不依赖
// 数据库状态，也不会因为日志级别变化而飘。
func TestFailedBusinessCallRecordsRealStatus(t *testing.T) {
	// 缺 code（binding:"required"）→ 400，且这一步已经过了 manageGuard。
	status, _, raw := callManageWithHeader(t, "/api/role/create", TokenBootstrapAdmin,
		map[string]string{"name": "缺字段"})
	if status != http.StatusBadRequest {
		t.Fatalf("缺必填字段应 400，实际 %d：%s", status, raw)
	}

	row := lastAudit(t)
	if row == nil {
		t.Fatal("失败的调用没留下审计")
	}
	if row.Status != http.StatusBadRequest {
		t.Fatalf("审计记的 status=%d，实际请求是 400 —— 状态码取早了（应在 c.Next() 之后读）", row.Status)
	}
	if row.Allowed {
		t.Fatal("400 被记为 allowed=true —— 账本把失败记成了成功")
	}
}
