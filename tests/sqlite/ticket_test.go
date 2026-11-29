package sqlite_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LandcLi/LandcPermission/model"
	"github.com/LandcLi/LandcPermission/service"

	"github.com/LandcLi/LandcPermission/dao"
	ticketsvc "github.com/LandcLi/LandcPermission/internal/service_impl/ticket"
	ticketlib "github.com/LandcLi/LandcPermission/internal/ticket"
	framedb "github.com/LandcLi/landc-go/frame/pkg/db"
)

// ---------------- 测试替身 ----------------

// fakeIdentity 是一个只会说「我是 u-42」的自省器。
type fakeIdentity struct {
	id  *service.CallerIdentity
	err error
}

func (f fakeIdentity) Verify(context.Context, string) (*service.CallerIdentity, error) {
	return f.id, f.err
}

// fakePerms 只实现批量判定，并记录被调用次数 ——
// 次数是「形状校验先于判权限」这条顺序的证据。
type fakePerms struct {
	allowed map[string]bool // "note:read" -> true
	calls   int
	total   int // 累计判定的条数
}

func (f *fakePerms) CheckPermissions(_ uint, checks []model.PermissionCheck) ([]model.PermissionCheckResult, error) {
	f.calls++
	out := make([]model.PermissionCheckResult, 0, len(checks))
	for _, c := range checks {
		f.total++
		out = append(out, model.PermissionCheckResult{
			Resource: c.Resource,
			Action:   c.Action,
			Allowed:  f.allowed[c.Resource+":"+c.Action],
		})
	}
	return out, nil
}

// ---------------- 装配 ----------------

var testSeed = bytes32(0x11)

func bytes32(b byte) []byte {
	out := make([]byte, ed25519.SeedSize)
	for i := range out {
		out[i] = b
	}
	return out
}

// setupTicket 用临时 SQLite + 假身份 + 假权限装配票据服务。
func setupTicket(t *testing.T, perms *fakePerms, id *service.CallerIdentity) (revocationFile string) {
	t.Helper()
	setupSQLiteEnv(t)

	// 清空票据两张表。
	//
	// 必须清：框架的 InitGlobalDBWithConfig 在 globalDB 非 nil 时直接返回、
	// **不替换实例**（landc-go frame/pkg/db/db.go:33），所以同一个测试包里的
	// 所有用例共用第一个用例建的那个库文件。不清的话，「撤销表应有 1 条」
	// 这类计数断言会被前面的用例污染 —— 表现为单跑绿、整包红。
	// 只清自己这两张表，不碰 RBAC 的表（别的用例在用）。
	framedb.GetDB().Where("1 = 1").Delete(&model.Revocation{})
	framedb.GetDB().Where("1 = 1").Delete(&model.IssuedTicket{})

	dir := t.TempDir()
	revocationFile = filepath.ToSlash(filepath.Join(dir, "revocations.txt"))

	if err := ticketsvc.Configure(
		fakeIdentity{id: id},
		perms,
		dao.GetTicketDAO(),
		service.TicketOptions{
			Seed:           testSeed,
			DefaultTTL:     12 * time.Hour,
			MaxTTL:         24 * time.Hour,
			RevocationFile: revocationFile,
		},
	); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	return revocationFile
}

func defaultIdentity() *service.CallerIdentity {
	// ExpiresAt 给一个远期时刻，否则有效期会被「令牌剩余」钳到 0 被拒。
	return &service.CallerIdentity{UserID: 42, Username: "alice", ExpiresAt: 4000000000}
}

func sampleCaps() []ticketlib.Capability {
	return []ticketlib.Capability{
		{Resource: ticketlib.ResourceNote, Actions: []string{ticketlib.ActionRead}},
	}
}

// ---------------- 签发 ----------------

func TestIssueSucceedsWhenPermitted(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicket(t, perms, defaultIdentity())

	res, err := service.GetTicketService().Issue(context.Background(), "tok", service.IssueRequest{
		Capabilities: sampleCaps(),
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// 票必须能被独立验签通过（用的是同一个公钥）。
	pub := ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey)
	tk, err := ticketlib.Verify(res.Ticket, pub, res.IssuedAt+1)
	if err != nil {
		t.Fatalf("签出来的票验不过: %v", err)
	}
	if tk.Subject.ID != "u-42" || tk.Subject.Kind != ticketlib.KindUser {
		t.Errorf("无 client_id 时应记成用户本人，实际: %+v", tk.Subject)
	}
	if tk.Subject.OnBehalfOf != "" {
		t.Errorf("用户本人申请自己的票不该有 on_behalf_of，实际: %q", tk.Subject.OnBehalfOf)
	}
	if res.Nonce != tk.Nonce {
		t.Errorf("返回的 nonce 与票内不一致: %q vs %q", res.Nonce, tk.Nonce)
	}
}

func TestIssueAgentWhenClientIDPresent(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	id := defaultIdentity()
	id.ClientID = "cli-abc"
	setupTicket(t, perms, id)

	res, err := service.GetTicketService().Issue(context.Background(), "tok", service.IssueRequest{
		Capabilities: sampleCaps(),
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if res.SubjectKind != ticketlib.KindAgent {
		t.Errorf("有 client_id 时应记成 agent，实际 %q", res.SubjectKind)
	}
	if res.SubjectID != "agent-cli-abc" {
		t.Errorf("agent 身份应来自 client_id，实际 %q", res.SubjectID)
	}
	if res.OnBehalfOf != "u-42" {
		t.Errorf("agent 必须标明代谁，实际 %q", res.OnBehalfOf)
	}
}

func TestIssueRejectedWhenAnyCapabilityDenied(t *testing.T) {
	// read 允许、delete 不允许：整张票必须拒，不能只签 read。
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicket(t, perms, defaultIdentity())

	_, err := service.GetTicketService().Issue(context.Background(), "tok", service.IssueRequest{
		Capabilities: []ticketlib.Capability{
			{Resource: ticketlib.ResourceNote, Actions: []string{ticketlib.ActionRead, ticketlib.ActionDelete}},
		},
	})
	if !errors.Is(err, service.ErrTicketNotPermitted) {
		t.Fatalf("应返回 ErrTicketNotPermitted，实际: %v", err)
	}
	// 报错要点名是哪条 —— 只说「权限不足」会让调用方逐个试。
	if !strings.Contains(err.Error(), "note:delete") {
		t.Errorf("错误信息应指出被拒的具体能力，实际: %v", err)
	}
}

func TestIssueShapeErrorDoesNotQueryPermissions(t *testing.T) {
	// 这是「先形状后权限」的证据：形状错时不该白查一次库。
	perms := &fakePerms{allowed: map[string]bool{"note:write": true}}
	setupTicket(t, perms, defaultIdentity())

	// 约束出现在 write 上 —— 形状非法（规则 2）。
	_, err := service.GetTicketService().Issue(context.Background(), "tok", service.IssueRequest{
		Capabilities: []ticketlib.Capability{
			{
				Resource:    ticketlib.ResourceNote,
				Actions:     []string{ticketlib.ActionWrite},
				Constraints: &ticketlib.Constraints{CreatedAfter: "-30d"},
			},
		},
	})
	if !errors.Is(err, service.ErrTicketBadRequest) {
		t.Fatalf("应返回 ErrTicketBadRequest，实际: %v", err)
	}
	if perms.calls != 0 {
		t.Errorf("形状非法的请求不该查权限，实际查了 %d 次", perms.calls)
	}
}

func TestIssueTTLClampedByMax(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicket(t, perms, defaultIdentity())

	res, err := service.GetTicketService().Issue(context.Background(), "tok", service.IssueRequest{
		Capabilities: sampleCaps(),
		TTLSeconds:   7 * 24 * 3600, // 7 天，超上限
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if res.TTLSeconds != 24*3600 {
		t.Errorf("应被钳到 24h，实际 %d 秒", res.TTLSeconds)
	}
	if res.TTLClampedBy != "max_ttl" {
		t.Errorf("应说明被 max_ttl 钳制，实际 %q", res.TTLClampedBy)
	}
	if res.ExpiresAt != res.IssuedAt+24*3600 {
		t.Errorf("expires_at 应与钳制后的 ttl 一致: %d vs %d", res.ExpiresAt, res.IssuedAt+24*3600)
	}
}

func TestIssueTTLClampedByTokenRemaining(t *testing.T) {
	// 令牌只剩 1 小时：票不能活 12 小时，否则就是「用短期凭据换长期凭据」。
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	id := defaultIdentity()
	id.ExpiresAt = nowSecs() + 3600
	setupTicket(t, perms, id)

	res, err := service.GetTicketService().Issue(context.Background(), "tok", service.IssueRequest{
		Capabilities: sampleCaps(),
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if res.TTLClampedBy != "token_remaining" {
		t.Errorf("应由令牌剩余钳制，实际 %q（ttl=%d）", res.TTLClampedBy, res.TTLSeconds)
	}
	// 留了 60 秒余量
	if res.TTLSeconds > 3600-60 || res.TTLSeconds < 3600-62 {
		t.Errorf("应约为 3540 秒，实际 %d", res.TTLSeconds)
	}
}

func TestIssueRejectedWhenTokenAlmostExpired(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	id := defaultIdentity()
	id.ExpiresAt = nowSecs() + 30 // 不足 60 秒余量
	setupTicket(t, perms, id)

	_, err := service.GetTicketService().Issue(context.Background(), "tok", service.IssueRequest{
		Capabilities: sampleCaps(),
	})
	if !errors.Is(err, service.ErrTicketBadRequest) {
		t.Fatalf("应拒绝并提示刷新令牌，实际: %v", err)
	}
	if !strings.Contains(err.Error(), "刷新") {
		t.Errorf("错误信息应告诉调用方去刷新令牌，实际: %v", err)
	}
}

func TestIssuePropagatesIdentityErrors(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupSQLiteEnv(t)
	if err := ticketsvc.Configure(
		fakeIdentity{err: service.ErrIdentityInvalid},
		perms, dao.GetTicketDAO(),
		service.TicketOptions{Seed: testSeed, DefaultTTL: time.Hour, MaxTTL: 2 * time.Hour},
	); err != nil {
		t.Fatalf("Configure: %v", err)
	}

	_, err := service.GetTicketService().Issue(context.Background(), "bad", service.IssueRequest{
		Capabilities: sampleCaps(),
	})
	if !errors.Is(err, service.ErrIdentityInvalid) {
		t.Fatalf("身份错误应原样透出（由控制器映射 401），实际: %v", err)
	}
}

func TestIssueRejectsDuplicateNonce(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicket(t, perms, defaultIdentity())

	in := service.IssueRequest{Capabilities: sampleCaps(), Nonce: "fixed-nonce"}
	if _, err := service.GetTicketService().Issue(context.Background(), "tok", in); err != nil {
		t.Fatalf("第一次签发应成功: %v", err)
	}
	// 同一个 nonce 再来一次：拒，并说明冲突。
	// 不返回上一张票 —— 那是「幂等」还是「凭据复用」，语义完全不同，
	// 而我们刻意不存票原文（见 model.IssuedTicket 的说明）。
	_, err := service.GetTicketService().Issue(context.Background(), "tok", in)
	if !errors.Is(err, service.ErrTicketBadRequest) {
		t.Fatalf("重复 nonce 应被拒，实际: %v", err)
	}
	if !strings.Contains(err.Error(), "已被使用") {
		t.Errorf("错误信息应说明 nonce 冲突，实际: %v", err)
	}
}

// ---------------- 审计 ----------------

// 签发记录要能回答「这些票是不是同一次登录换的」。
//
// 盯两件事：
//
//	① 指纹**真的写进去了** —— 这个字段曾经存在、有注释、有 gorm tag，但从来没人填，
//	   与 D028 删掉的那两个死枚举同源：写了不生效比没写更坏；
//	② 存的是指纹、不是令牌原文 —— 审计表里不该躺着仍然有效的凭据（同「不存票原文」）。
//
// SSO 的 `/auth/introspect` 不返回 jti，所以这个值只能自己算，这也解释了
// 为什么它不是「取自 SSO 的令牌 id」。
func TestIssueRecordsTokenFingerprint(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicket(t, perms, defaultIdentity())

	issue := func(tok string) *model.IssuedTicket {
		t.Helper()
		res, err := service.GetTicketService().Issue(context.Background(), tok, service.IssueRequest{
			Capabilities: sampleCaps(),
		})
		if err != nil {
			t.Fatalf("Issue(%q): %v", tok, err)
		}
		rec, err := dao.GetTicketDAO().GetIssued(res.Nonce)
		if err != nil {
			t.Fatalf("GetIssued(%s): %v", res.Nonce, err)
		}
		return rec
	}

	a1 := issue("token-A")
	a2 := issue("token-A")
	b := issue("token-B")

	if len(a1.CallerTokenFP) != 16 {
		t.Fatalf("指纹应是 16 个 hex（sha256 前 8 字节），实际 %q", a1.CallerTokenFP)
	}
	if _, err := hex.DecodeString(a1.CallerTokenFP); err != nil {
		t.Errorf("指纹应是 hex，实际 %q", a1.CallerTokenFP)
	}
	if strings.Contains(a1.CallerTokenFP, "token-A") || a1.CallerTokenFP == "token-A" {
		t.Errorf("存进去的是令牌原文（%q）——审计表里不该有可用凭据", a1.CallerTokenFP)
	}
	if a1.CallerTokenFP != a2.CallerTokenFP {
		t.Errorf("同一枚令牌换的两张票指纹应相同：%q vs %q", a1.CallerTokenFP, a2.CallerTokenFP)
	}
	if a1.CallerTokenFP == b.CallerTokenFP {
		t.Errorf("不同令牌的指纹不该相同（都算成 %q 说明没把令牌算进去）", a1.CallerTokenFP)
	}
}

// ---------------- 撤销 ----------------

// 新部署、一条撤销都没有，也必须把撤销表**写出来**。
//
// 这条盯的是一次真实踩坑：数据平面对「读不到撤销表」是 fail-closed 的
// （Rust `FileRevocations` 打不开文件 → `Unavailable` → 整张票作废）。
// 而撤销表原先只在「第一次撤销」时才被创建，于是**从没撤销过任何票的环境**
// 签出的每一张票都会被数据平面拒掉 —— 端到端里表现为「带票也返回 ok=false」，
// 看上去像签票坏了。
//
// 修法是在装配完成时导出一次（`wireTicket` 里那句），本用例守的是导出本身：
// 空库也要产出文件，且文件是合法空表（只有注释，没有 nonce）。
func TestExportCreatesEmptyTable(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	file := setupTicket(t, perms, defaultIdentity())
	// setupTicket 每次都开新的 t.TempDir()，所以这里可以断定文件此刻不存在 ——
	// 下面的断言验的就是「由 ExportRevocations 把它造出来」。

	path, err := service.GetTicketService().ExportRevocations()
	if err != nil {
		t.Fatalf("ExportRevocations: %v", err)
	}
	if path != file {
		t.Errorf("应导出到 %q，实际 %q", file, path)
	}

	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("空库也必须产出文件（否则数据平面会拒掉所有票）: %v", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		t.Errorf("空库导出的撤销表里不该有 nonce，发现 %q", line)
	}
	if !strings.Contains(string(raw), "LandcPermission") {
		t.Errorf("空表也应有来源注释（人要能看出这文件是谁写的），实际: %q", raw)
	}
}

func TestRevokeWritesFile(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	file := setupTicket(t, perms, defaultIdentity())

	res, err := service.GetTicketService().Issue(context.Background(), "tok", service.IssueRequest{
		Capabilities: sampleCaps(),
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	rv, err := service.GetTicketService().Revoke(context.Background(), "tok", service.RevokeRequest{
		Nonce:  res.Nonce,
		Reason: "测试撤销",
	})
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if rv.Exported != file {
		t.Errorf("应导出到 %q，实际 %q", file, rv.Exported)
	}
	if rv.RevocationCount != 1 {
		t.Errorf("撤销表应有 1 条，实际 %d", rv.RevocationCount)
	}

	// 文件内容必须是 Rust FileRevocations 能直接读的形状：
	// 一行一个 nonce，`#` 注释，无其它格式。
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("读撤销表: %v", err)
	}
	var nonces []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		nonces = append(nonces, line)
	}
	if len(nonces) != 1 || nonces[0] != res.Nonce {
		t.Errorf("撤销表内容不对: %v（期望 [%s]）", nonces, res.Nonce)
	}
}

func TestRevokeOthersTicketForbidden(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicket(t, perms, defaultIdentity())

	res, err := service.GetTicketService().Issue(context.Background(), "tok", service.IssueRequest{
		Capabilities: sampleCaps(),
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// 换成另一个用户来撤。
	if err := ticketsvc.Configure(
		fakeIdentity{id: &service.CallerIdentity{UserID: 99, ExpiresAt: 4000000000}},
		perms, dao.GetTicketDAO(),
		service.TicketOptions{Seed: testSeed, DefaultTTL: time.Hour, MaxTTL: 2 * time.Hour,
			RevocationFile: t.TempDir() + "/r.txt"},
	); err != nil {
		t.Fatalf("Configure: %v", err)
	}

	_, err = service.GetTicketService().Revoke(context.Background(), "tok", service.RevokeRequest{
		Nonce: res.Nonce,
	})
	if !errors.Is(err, service.ErrTicketForbidden) {
		t.Fatalf("撤别人的票应 403，实际: %v", err)
	}
}

func TestRevokeUnknownNonce(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicket(t, perms, defaultIdentity())

	_, err := service.GetTicketService().Revoke(context.Background(), "tok", service.RevokeRequest{
		Nonce: "does-not-exist",
	})
	if !errors.Is(err, service.ErrTicketNotFound) {
		t.Fatalf("应返回 ErrTicketNotFound，实际: %v", err)
	}
}

func TestRevokeIsIdempotent(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicket(t, perms, defaultIdentity())

	res, err := service.GetTicketService().Issue(context.Background(), "tok", service.IssueRequest{
		Capabilities: sampleCaps(),
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := service.GetTicketService().Revoke(context.Background(), "tok",
			service.RevokeRequest{Nonce: res.Nonce}); err != nil {
			t.Fatalf("第 %d 次撤销失败（重复撤销应幂等）: %v", i+1, err)
		}
	}

	nonces, err := dao.GetTicketDAO().AllRevokedNonces()
	if err != nil {
		t.Fatalf("AllRevokedNonces: %v", err)
	}
	// 只数这个 nonce 出现几次：不依赖表里总共有多少条，
	// 将来别的用例往这张表里写东西也不会让这条断言变脆。
	var hits int
	for _, n := range nonces {
		if n == res.Nonce {
			hits++
		}
	}
	if hits != 1 {
		t.Errorf("同一个 nonce 应只记录一次，实际 %d 次（全部: %v）", hits, nonces)
	}
}

// ---------------- 公钥 ----------------

func TestPublicKeyMatchesSeed(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicket(t, perms, defaultIdentity())

	got, err := service.GetTicketService().PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	want := ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey)
	if got != hex.EncodeToString(want) {
		t.Errorf("公钥与种子不匹配:\n got: %s\nwant: %s", got, hex.EncodeToString(want))
	}
	if len(got) != 64 {
		t.Errorf("公钥应是 64 个 hex 字符，实际 %d", len(got))
	}
}

// nowSecs 与票里的时间单位一致（unix 秒）。
func nowSecs() int64 { return time.Now().Unix() }
