package sqlite_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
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

	// byToken 按令牌返回不同身份。审计用例必须区分「A 的令牌」与「B 的令牌」——
	// 那正是「看不见别人的票」这条断言的全部意义。
	// 未命中时回落到 id，现有用例都只用一个身份，不需要改。
	byToken map[string]*service.CallerIdentity
}

func (f fakeIdentity) Verify(_ context.Context, token string) (*service.CallerIdentity, error) {
	if f.err != nil {
		return nil, f.err
	}
	if who, ok := f.byToken[token]; ok {
		return who, nil
	}
	return f.id, nil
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
	return setupTicketWith(t, perms, fakeIdentity{id: id})
}

// setupTicketWith 允许传入自带 byToken 的自省器（审计用例要多身份）。
func setupTicketWith(t *testing.T, perms *fakePerms, verifier service.IdentityVerifier) (revocationFile string) {
	t.Helper()
	return setupTicketOpts(t, perms, verifier, nil)
}

// setupTicketOpts 再让用例改装配项（目前只有公钥轮换要用到）。
func setupTicketOpts(
	t *testing.T,
	perms *fakePerms,
	verifier service.IdentityVerifier,
	tweak func(*service.TicketOptions),
) (revocationFile string) {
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

	opts := service.TicketOptions{
		Seed:           testSeed,
		DefaultTTL:     12 * time.Hour,
		MaxTTL:         24 * time.Hour,
		RevocationFile: revocationFile,
	}
	if tweak != nil {
		tweak(&opts)
	}
	if err := ticketsvc.Configure(verifier, perms, dao.GetTicketDAO(), opts); err != nil {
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

// ---------------- 公钥轮换 ----------------

// 一把与 testSeed 无关的旧钥匙。
func retiredKeyHex() string {
	return fmt.Sprintf("%x", ed25519.NewKeyFromSeed(bytes32(0x22)).Public())
}

// 轮换期的核心性质：`/pubkey` 是控制平面与数据平面之间**唯一**的接口，
// 少报一把就等于「旧票立刻全废」。所以钉的是「两把都在、当前那把在最前」。
func TestPublicKeyListsRetiredKeys(t *testing.T) {
	old := retiredKeyHex()
	setupTicketOpts(t, &fakePerms{}, fakeIdentity{id: defaultIdentity()}, func(o *service.TicketOptions) {
		o.RetiredPublicKeys = []string{old}
	})

	got, err := service.GetTicketService().PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	cur := hex.EncodeToString(ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey))
	parts := strings.Split(got, ",")
	if len(parts) != 2 {
		t.Fatalf("应报出 2 把公钥，实际 %d 把：%q", len(parts), got)
	}
	if parts[0] != cur {
		t.Errorf("当前公钥应在最前（先试它命中率最高），实际 %q", parts[0])
	}
	if parts[1] != old {
		t.Errorf("旧公钥应在第二位，实际 %q", parts[1])
	}
}

// 旧公钥与当前是同一把时不该重复。`/pubkey` 的返回值就是数据平面的信任列表，
// 而「列表里有几把」正是人判断轮换状态时第一眼看的数字。
func TestPublicKeyDedupesCurrentKey(t *testing.T) {
	cur := hex.EncodeToString(ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey))
	setupTicketOpts(t, &fakePerms{}, fakeIdentity{id: defaultIdentity()}, func(o *service.TicketOptions) {
		// 同一个值写两遍，且一个大写一个小写 —— 都该收成一把
		o.RetiredPublicKeys = []string{cur, strings.ToUpper(cur)}
	})

	got, err := service.GetTicketService().PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if strings.Contains(got, ",") {
		t.Errorf("只有一把钥匙时不该出现分隔符：%q", got)
	}
	if got != cur {
		t.Errorf("去重后应只剩当前公钥:\n got: %s\nwant: %s", got, cur)
	}
}

// 坏的公钥必须在**装配期**就被抓。留到验签时才发现，症状是「某张旧票被判
// 签名失败」—— 那看起来像票据问题，会把排查一路引到时钟漂移上去。
func TestConfigureRejectsBadRetiredKey(t *testing.T) {
	err := ticketsvc.Configure(
		fakeIdentity{id: defaultIdentity()},
		&fakePerms{},
		dao.GetTicketDAO(),
		service.TicketOptions{
			Seed:              testSeed,
			DefaultTTL:        12 * time.Hour,
			MaxTTL:            24 * time.Hour,
			RetiredPublicKeys: []string{"zz"},
		},
	)
	if err == nil {
		t.Fatal("坏的公钥应当让装配失败，而不是跑起来等验签时才发现")
	}
	if !strings.Contains(err.Error(), "第 1 把") {
		t.Errorf("报错要点名是第几把，否则多把配置只能靠猜：%v", err)
	}
}

// nowSecs 与票里的时间单位一致（unix 秒）。
func nowSecs() int64 { return time.Now().Unix() }

// ---------------- 审计 ----------------

// alice 与 bob 两个身份。审计的核心断言是「A 看不见 B 的票」，
// 所以必须能在一套装配里同时存在两个令牌。
func identAlice() *service.CallerIdentity {
	return &service.CallerIdentity{UserID: 42, Username: "alice", ExpiresAt: 4000000000}
}

func identBob() *service.CallerIdentity {
	return &service.CallerIdentity{UserID: 99, Username: "bob", ExpiresAt: 4000000000}
}

func auditOnce(t *testing.T, token string, q service.AuditQuery) *service.AuditResult {
	t.Helper()
	res, err := service.GetTicketService().Audit(context.Background(), token, q)
	if err != nil {
		t.Fatalf("Audit(%s, %+v): %v", token, q, err)
	}
	return res
}

func TestAuditShowsOwnTicketsOnly(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicketWith(t, perms, fakeIdentity{byToken: map[string]*service.CallerIdentity{
		"tok-a": identAlice(),
		"tok-b": identBob(),
	}})

	for i := 0; i < 2; i++ {
		if _, err := service.GetTicketService().Issue(context.Background(), "tok-a", service.IssueRequest{
			Capabilities: sampleCaps(),
		}); err != nil {
			t.Fatalf("alice 签第 %d 张: %v", i+1, err)
		}
	}
	if _, err := service.GetTicketService().Issue(context.Background(), "tok-b", service.IssueRequest{
		Capabilities: sampleCaps(),
	}); err != nil {
		t.Fatalf("bob 签票: %v", err)
	}

	alice := auditOnce(t, "tok-a", service.AuditQuery{})
	if len(alice.Items) != 2 {
		t.Fatalf("alice 应看到自己的 2 张票，实际 %d", len(alice.Items))
	}
	for _, it := range alice.Items {
		if it.SubjectID != "u-42" {
			t.Errorf("alice 的审计里混进了别人的票: %+v", it)
		}
	}

	bob := auditOnce(t, "tok-b", service.AuditQuery{})
	if len(bob.Items) != 1 {
		t.Fatalf("bob 应只看到自己的 1 张票，实际 %d", len(bob.Items))
	}
	if bob.Items[0].SubjectID != "u-99" {
		t.Errorf("bob 看到的是别人的票: %+v", bob.Items[0])
	}
}

// 用户用 CLI（令牌没有 client_id）查审计时，也要能看到自己 agent 换的票。
//
// 这条守的是 DAO 那句 `subject_id IN ? OR on_behalf_of IN ?`：
// 只查 subject_id 的话，agent 票的 subject_id 是 `agent-xxx`，用户永远看不见 ——
// 而 agent 换票恰恰是最常见的用法。
func TestAuditByUserSeesOwnAgentTickets(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	agentID := identAlice()
	agentID.ClientID = "cli-abc"
	setupTicketWith(t, perms, fakeIdentity{byToken: map[string]*service.CallerIdentity{
		"tok-user":  identAlice(),
		"tok-agent": agentID,
	}})

	if _, err := service.GetTicketService().Issue(context.Background(), "tok-agent", service.IssueRequest{
		Capabilities: sampleCaps(),
	}); err != nil {
		t.Fatalf("agent 签票: %v", err)
	}

	res := auditOnce(t, "tok-user", service.AuditQuery{})
	if len(res.Items) != 1 {
		t.Fatalf("应看到 agent 代自己换的 1 张票，实际 %d", len(res.Items))
	}
	it := res.Items[0]
	if it.SubjectID != "agent-cli-abc" || it.OnBehalfOf != "u-42" {
		t.Errorf("主体不对: %+v", it)
	}
}

func TestAuditAllRequiresTicketRead(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicketWith(t, perms, fakeIdentity{byToken: map[string]*service.CallerIdentity{
		"tok-a": identAlice(),
	}})

	if _, err := service.GetTicketService().Issue(context.Background(), "tok-a", service.IssueRequest{
		Capabilities: sampleCaps(),
	}); err != nil {
		t.Fatalf("签票: %v", err)
	}

	_, err := service.GetTicketService().Audit(context.Background(), "tok-a", service.AuditQuery{All: true})
	if !errors.Is(err, service.ErrTicketForbidden) {
		t.Fatalf("没有 ticket:read 时应返回 ErrTicketForbidden，实际: %v", err)
	}
	// 报错要指出缺的是哪个权限点，否则运维不知道该去申请什么。
	if !strings.Contains(err.Error(), "ticket:read") {
		t.Errorf("报错应点名 ticket:read，实际: %v", err)
	}
}

func TestAuditAllWithPermissionSeesEveryone(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true, "ticket:read": true}}
	setupTicketWith(t, perms, fakeIdentity{byToken: map[string]*service.CallerIdentity{
		"tok-a": identAlice(),
		"tok-b": identBob(),
	}})

	for _, tok := range []string{"tok-a", "tok-b"} {
		if _, err := service.GetTicketService().Issue(context.Background(), tok, service.IssueRequest{
			Capabilities: sampleCaps(),
		}); err != nil {
			t.Fatalf("%s 签票: %v", tok, err)
		}
	}

	res := auditOnce(t, "tok-a", service.AuditQuery{All: true})
	if len(res.Items) != 2 {
		t.Fatalf("有 ticket:read 时应看到 2 张票，实际 %d", len(res.Items))
	}
	seen := map[string]bool{}
	for _, it := range res.Items {
		seen[it.SubjectID] = true
	}
	if !seen["u-42"] || !seen["u-99"] {
		t.Errorf("应同时含两个主体，实际: %v", seen)
	}
}

func TestAuditSubjectOfOthersRequiresPermission(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicketWith(t, perms, fakeIdentity{byToken: map[string]*service.CallerIdentity{
		"tok-a": identAlice(),
	}})

	_, err := service.GetTicketService().Audit(context.Background(), "tok-a",
		service.AuditQuery{Subject: "u-99"})
	if !errors.Is(err, service.ErrTicketForbidden) {
		t.Fatalf("查别人的 subject 需要 ticket:read，实际: %v", err)
	}

	// 查自己的 subject 不需要额外权限。
	if _, err := service.GetTicketService().Audit(context.Background(), "tok-a",
		service.AuditQuery{Subject: "u-42"}); err != nil {
		t.Errorf("查自己的 subject 不该被拦: %v", err)
	}
}

func TestAuditRejectsAllWithSubject(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true, "ticket:read": true}}
	setupTicketWith(t, perms, fakeIdentity{byToken: map[string]*service.CallerIdentity{
		"tok-a": identAlice(),
	}})

	// all 与 subject 语义冲突。让其中一个静默生效，调用方会以为过滤条件起了作用 ——
	// 在审计里这比报错危险得多。
	_, err := service.GetTicketService().Audit(context.Background(), "tok-a",
		service.AuditQuery{All: true, Subject: "u-42"})
	if !errors.Is(err, service.ErrTicketBadRequest) {
		t.Fatalf("应返回 ErrTicketBadRequest，实际: %v", err)
	}
}

func TestAuditMarksRevoked(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicket(t, perms, defaultIdentity())

	issued, err := service.GetTicketService().Issue(context.Background(), "tok", service.IssueRequest{
		Capabilities: sampleCaps(),
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := service.GetTicketService().Revoke(context.Background(), "tok", service.RevokeRequest{
		Nonce:  issued.Nonce,
		Reason: "测试撤销",
	}); err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	res := auditOnce(t, "tok", service.AuditQuery{})
	if len(res.Items) != 1 {
		t.Fatalf("应有 1 条记录，实际 %d", len(res.Items))
	}
	it := res.Items[0]
	if !it.Revoked {
		t.Fatal("刚撤销的票在审计里必须标成已撤销 —— 否则审计回答不了「它还活着吗」")
	}
	if it.RevokedBy != "u-42" || it.RevokeReason != "测试撤销" {
		t.Errorf("撤销信息不全: by=%q reason=%q", it.RevokedBy, it.RevokeReason)
	}
	if it.RevokedAt == 0 {
		t.Error("撤销时间不该是 0")
	}
}

// 游标用 id 而不是 issued_at：同一秒签的票必须能一张不漏地翻完。
//
// 这条是「按时间做游标」那个方案的直接反证：换成一秒一页还能碰巧过，
// 所以下面把 5 张票全挤在同一秒里签，再用 limit=2 翻完。
func TestAuditCursorDoesNotSkipSameSecond(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicket(t, perms, defaultIdentity())

	const total = 5
	want := make(map[string]bool, total)
	for i := 0; i < total; i++ {
		res, err := service.GetTicketService().Issue(context.Background(), "tok", service.IssueRequest{
			Capabilities: sampleCaps(),
		})
		if err != nil {
			t.Fatalf("签第 %d 张: %v", i+1, err)
		}
		want[res.Nonce] = true
	}

	got := map[string]bool{}
	var cursor uint
	for page := 0; page < 10; page++ {
		res := auditOnce(t, "tok", service.AuditQuery{Limit: 2, BeforeID: cursor})
		for _, it := range res.Items {
			if got[it.Nonce] {
				t.Fatalf("翻页出现重复记录 %s —— 游标算错了", it.Nonce)
			}
			got[it.Nonce] = true
		}
		if res.NextBeforeID == 0 {
			break
		}
		cursor = res.NextBeforeID
	}

	if len(got) != total {
		t.Fatalf("翻完应得 %d 条，实际 %d（漏了 %d 条）", total, len(got), total-len(got))
	}
	for n := range want {
		if !got[n] {
			t.Errorf("漏掉了 %s", n)
		}
	}
}

func TestAuditClampsLimit(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	setupTicket(t, perms, defaultIdentity())

	// 直接写库而不是签 205 张票：本用例验的是分页上限，不是签发。
	const total = 205
	for i := 0; i < total; i++ {
		if err := dao.GetTicketDAO().RecordIssue(&model.IssuedTicket{
			Nonce:        fmt.Sprintf("audit-nonce-%03d", i),
			SubjectKind:  ticketlib.KindUser,
			SubjectID:    "u-42",
			Capabilities: "note:read",
			IssuedAt:     nowSecs(),
		}); err != nil {
			t.Fatalf("写第 %d 条: %v", i, err)
		}
	}

	res := auditOnce(t, "tok", service.AuditQuery{Limit: 10000})
	if len(res.Items) != 200 {
		t.Fatalf("limit 应被钳到 200，实际返回 %d 条", len(res.Items))
	}
	if res.NextBeforeID == 0 {
		t.Error("还有下一页却没给游标")
	}

	// 负数/0 用默认值，且不该报错。
	if r := auditOnce(t, "tok", service.AuditQuery{Limit: 0}); len(r.Items) != 50 {
		t.Errorf("limit=0 应取默认 50，实际 %d", len(r.Items))
	}
}

func TestAuditRequiresIdentity(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{}}
	setupTicketWith(t, perms, fakeIdentity{err: service.ErrIdentityInvalid})

	_, err := service.GetTicketService().Audit(context.Background(), "bad", service.AuditQuery{})
	if !errors.Is(err, service.ErrIdentityInvalid) {
		t.Fatalf("无有效身份时应返回 ErrIdentityInvalid，实际: %v", err)
	}
}

// ---------------- 按账号批量撤销（D053）----------------
//
// 这组的判据是「注销/改密之后，以这个人为凭据的东西全停」：
//   - 本人换的票（subject_id = u-42）要撤
//   - agent 代他换的票（on_behalf_of = u-42）也要撤 —— 漏掉这类，
//     等于「注销了但代理还在替他读」
//   - 别人的票不能碰（撤多了是拒绝服务面）
//   - 已过期的票不用撤（撤了只是给撤销表增加噪音）

func TestRevokeAccountCoversOwnAndAgentTicketsOnly(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{"note:read": true}}
	file := setupTicketWith(t, perms, fakeIdentity{byToken: map[string]*service.CallerIdentity{
		"tok-user":  {UserID: 42, Username: "alice", ExpiresAt: 4000000000},
		"tok-agent": {UserID: 42, Username: "alice", ClientID: "cli-abc", ExpiresAt: 4000000000},
		"tok-other": {UserID: 7, Username: "bob", ExpiresAt: 4000000000},
	}})

	issueWith := func(tok string) *service.IssueResult {
		t.Helper()
		res, err := service.GetTicketService().Issue(context.Background(), tok, service.IssueRequest{
			Capabilities: sampleCaps(),
		})
		if err != nil {
			t.Fatalf("Issue(%s): %v", tok, err)
		}
		return res
	}

	ownA := issueWith("tok-user")
	ownB := issueWith("tok-user")
	agentTicket := issueWith("tok-agent")
	otherTicket := issueWith("tok-other")

	// 一张过期的 u-42 票：不计入「未过期」，也不该被撤。
	expired := int64(1000)
	if err := framedb.GetDB().Create(&model.IssuedTicket{
		Nonce:        "expired-nonce-0001",
		SubjectKind:  "user",
		SubjectID:    "u-42",
		Capabilities: "note:read",
		IssuedAt:     expired - 3600,
		ExpiresAt:    &expired,
	}).Error; err != nil {
		t.Fatalf("写过期票: %v", err)
	}

	res, err := service.GetTicketService().RevokeAccount(context.Background(), 42, "account-deactivated")
	if err != nil {
		t.Fatalf("RevokeAccount: %v", err)
	}
	if res.Subject != "u-42" {
		t.Errorf("subject 应为 u-42，实际 %q", res.Subject)
	}
	if res.Active != 3 {
		t.Errorf("未过期票应为 3 张（本人 2 + 代持 1），实际 %d", res.Active)
	}
	if res.Revoked != 3 {
		t.Errorf("应新撤 3 张，实际 %d", res.Revoked)
	}

	for _, n := range []string{ownA.Nonce, ownB.Nonce, agentTicket.Nonce} {
		revoked, err := dao.GetTicketDAO().IsRevoked(n)
		if err != nil {
			t.Fatalf("IsRevoked(%s): %v", n, err)
		}
		if !revoked {
			t.Errorf("nonce=%s 应已撤销", n)
		}
	}
	if revoked, _ := dao.GetTicketDAO().IsRevoked(otherTicket.Nonce); revoked {
		t.Error("别人的票被撤了：这是越权（拒绝服务面）")
	}
	if revoked, _ := dao.GetTicketDAO().IsRevoked("expired-nonce-0001"); revoked {
		t.Error("已过期的票不该被写进撤销表")
	}

	// 撤销表文件里必须能看到这三张 —— 否则数据平面照旧放行。
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("读撤销表: %v", err)
	}
	for _, n := range []string{ownA.Nonce, ownB.Nonce, agentTicket.Nonce} {
		if !strings.Contains(string(raw), n) {
			t.Errorf("撤销表缺少 %s：数据平面看不到这次撤销", n)
		}
	}

	// 幂等：第二次调用不该重复计数，也不该报错。
	again, err := service.GetTicketService().RevokeAccount(context.Background(), 42, "account-deactivated")
	if err != nil {
		t.Fatalf("RevokeAccount 第二次: %v", err)
	}
	if again.Revoked != 0 || again.AlreadyRevoked != 3 {
		t.Errorf("第二次应 revoked=0 already=3，实际 revoked=%d already=%d", again.Revoked, again.AlreadyRevoked)
	}
}

func TestRevokeAccountRejectsZeroUser(t *testing.T) {
	perms := &fakePerms{allowed: map[string]bool{}}
	setupTicket(t, perms, defaultIdentity())

	if _, err := service.GetTicketService().RevokeAccount(context.Background(), 0, ""); !errors.Is(err, service.ErrTicketBadRequest) {
		t.Fatalf("user_id=0 应返回 ErrTicketBadRequest，实际: %v", err)
	}
}
