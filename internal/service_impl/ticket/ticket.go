// Package ticket 实现票据服务：签发、撤销、导出撤销表。
//
// # 这个包做判断，不做传输
//
// 它不知道 HTTP、不知道 gin、不知道 JSON 请求体长什么样。控制器负责把
// Authorization 头拆出令牌、把请求体转成 IssueRequest；本包负责「这个人能不能
// 拿这张票」「票上的主体该记成谁」「有效期钳到多少」。
//
// # 包名的三重同名
//
// `internal/ticket`（编解码）、`internal/dao_impl/ticket`（持久化）、
// `internal/service_impl/ticket`（本包）三处都叫 ticket。本文件用别名区分：
// `ticketlib` 指协议层，`ticketdao` 指持久化的错误判定。改别名时注意别把
// 三者混用 —— 它们碰巧同名，职责完全不同。
package ticket

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/LandcLi/landc-go/log/facade"

	"github.com/LandcLi/LandcPermission/dao"
	ticketdao "github.com/LandcLi/LandcPermission/internal/dao_impl/ticket"
	ticketlib "github.com/LandcLi/LandcPermission/internal/ticket"
	"github.com/LandcLi/LandcPermission/model"
	"github.com/LandcLi/LandcPermission/service"
)

// tokenSafetyMargin 是「票的有效期」与「令牌剩余有效期」之间留的余量。
//
// 不留余量的话，恰好卡在令牌过期前一刻签出的票，会在签完的瞬间
// 随令牌一起失效 —— 调用方白白失败一次，还很难理解为什么。
// 60 秒足够一次 CLI 调用跑完，又不会实质延长窗口。
const tokenSafetyMargin = 60

// ticketServiceImpl 是 service.TicketService 的唯一实现。
type ticketServiceImpl struct {
	mu sync.RWMutex
	// ready 为 nil 表示可用；非 nil 是「为什么不可用」的原因文案。
	ready    error
	seed     []byte
	verifier service.IdentityVerifier
	perms    service.CapabilityChecker
	store    dao.TicketDAO

	defaultTTL time.Duration
	maxTTL     time.Duration
	// revocationFile 为空表示「只写库、不导出文件」。
	revocationFile string

	// retired 是轮换期仍信任的旧公钥（hex），**只进 `/pubkey` 的返回值**。
	// 装配时已逐把校验并去重，之后不再变，所以读的时候可以共享引用。
	retired []string
}

var _ service.TicketService = (*ticketServiceImpl)(nil)

func (s *ticketServiceImpl) Ready() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ready
}

func (s *ticketServiceImpl) PublicKey() (string, error) {
	if err := s.Ready(); err != nil {
		return "", err
	}
	s.mu.RLock()
	seed, retired := s.seed, s.retired
	s.mu.RUnlock()
	cur, err := ticketlib.PublicKeyHex(seed)
	if err != nil {
		return "", err
	}
	if len(retired) == 0 {
		return cur, nil
	}
	// 逗号分隔，与数据平面的 `--pubkey` 多值语法是同一个（Rust 侧 `KeyRing` 认它）。
	// 当前那把放最前：它验得过的票最多，先试它就少走几轮。
	return strings.Join(append([]string{cur}, retired...), ","), nil
}

func (s *ticketServiceImpl) Issue(ctx context.Context, token string, req service.IssueRequest) (*service.IssueResult, error) {
	if err := s.Ready(); err != nil {
		return nil, err
	}

	// 1. 令牌是谁
	who, err := s.verifier.Verify(ctx, token)
	if err != nil {
		return nil, err // ErrInactive / ErrUnavailable，由控制器分类
	}

	if len(req.Capabilities) == 0 {
		return nil, fmt.Errorf("%w: 至少给一个能力（不给能力的票没有意义）", service.ErrTicketBadRequest)
	}

	subject := subjectFor(who)

	// 2. 形状自校验，先于判权限。
	//
	// 顺序有讲究：形状错是调用方写错了请求（400），权限不足是授权问题（403）。
	// 反过来先查库，会给一个「本来就要 400」的请求白跑一次权限判定，
	// 还会把「resource 拼错」报成「你没这个权限」—— 那会让调用方去申请权限，
	// 而真正该改的是他请求里的错别字。
	probe := &ticketlib.Ticket{
		Subject:      subject,
		Capabilities: req.Capabilities,
		IssuedAt:     1, // 只做形状校验，时间不重要
		Nonce:        "probe",
	}
	if err := probe.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", service.ErrTicketBadRequest, err)
	}

	// 3. 逐条判权限。任何一条不被允许 → 整张票拒。
	//
	// 不做「部分签发」：申请 (read, delete) 只批 read，调用方会以为拿到了删除权，
	// 直到真去删才发现票里没有 —— 错误发生在离原因很远的地方。
	if err := s.assertPermitted(who.UserID, req.Capabilities); err != nil {
		return nil, err
	}

	// 4. 有效期
	now := time.Now().Unix()
	ttl, clampedBy, err := s.effectiveTTL(req.TTLSeconds, who, now)
	if err != nil {
		return nil, err
	}
	expiresAt := now + ttl

	// 5. nonce
	nonce, err := s.pickNonce(req.Nonce)
	if err != nil {
		return nil, err
	}

	tk := &ticketlib.Ticket{
		Subject:      subject,
		Capabilities: req.Capabilities,
		IssuedAt:     now,
		ExpiresAt:    &expiresAt,
		Nonce:        nonce,
	}

	s.mu.RLock()
	seed := s.seed
	s.mu.RUnlock()

	raw, err := ticketlib.Sign(tk, seed)
	if err != nil {
		// 走到这里说明上面的 Validate 与 Sign 内部的 Validate 不一致，是 bug 不是入参问题。
		return nil, fmt.Errorf("签票失败: %w", err)
	}

	// 6. 落库（审计）。
	//
	// 落库失败**不回滚**：票已经签出来了，调用方手里有它，能正常用。
	// 此时返回 500 会让调用方以为没签到而重试，结果拿到第二张票 —— 更难收拾。
	// 代价是这条票在审计表里没有记录，只能从数据平面侧的日志反推。
	// 权衡依据：审计缺失是可补救的运维事故，票据语义混乱不是。
	if err := s.store.RecordIssue(&model.IssuedTicket{
		Nonce:         nonce,
		SubjectKind:   subject.Kind,
		SubjectID:     subject.ID,
		OnBehalfOf:    subject.OnBehalfOf,
		Capabilities:  describeCapabilities(req.Capabilities),
		IssuedAt:      now,
		ExpiresAt:     &expiresAt,
		CallerTokenFP: tokenFingerprint(token),
		// 只记指纹，不记令牌原文 —— 与「不存票原文」同一条理由：
		// 审计表里不该堆积仍然有效的凭据。
	}); err != nil {
		facade.Errorf("票据已签发但审计记录写入失败（票仍可用）nonce=%s subject=%s: %v",
			nonce, subject.ID, err)
	}

	return &service.IssueResult{
		Ticket:       raw,
		Nonce:        nonce,
		IssuedAt:     now,
		ExpiresAt:    expiresAt,
		SubjectKind:  subject.Kind,
		SubjectID:    subject.ID,
		OnBehalfOf:   subject.OnBehalfOf,
		TTLSeconds:   ttl,
		TTLClampedBy: clampedBy,
	}, nil
}

func (s *ticketServiceImpl) Revoke(ctx context.Context, token string, req service.RevokeRequest) (*service.RevokeResult, error) {
	if err := s.Ready(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Nonce) == "" {
		return nil, fmt.Errorf("%w: nonce 不能为空", service.ErrTicketBadRequest)
	}

	who, err := s.verifier.Verify(ctx, token)
	if err != nil {
		return nil, err
	}

	rec, err := s.store.GetIssued(req.Nonce)
	if err != nil {
		if ticketdao.IsNotFound(err) {
			return nil, fmt.Errorf("%w: %s", service.ErrTicketNotFound, req.Nonce)
		}
		return nil, err
	}

	// 归属校验：只能撤自己的票。
	//
	// 这不是防伪造（票有签名，伪造不了别人撤销），是防拒绝服务：
	// 没有这道判定，任何登录用户都能拿一个猜出来的 nonce 让别人的 agent 掉线。
	// nonce 是 16 hex，猜中概率极低，但「概率低」不是「不可能」。
	self := fmt.Sprintf("u-%d", who.UserID)
	if rec.SubjectID != self && rec.OnBehalfOf != self {
		return nil, fmt.Errorf("%w: nonce=%s 不属于当前身份", service.ErrTicketForbidden, req.Nonce)
	}

	if _, err := s.store.Revoke(&model.Revocation{
		Nonce:     req.Nonce,
		Reason:    req.Reason,
		RevokedBy: self,
		RevokedAt: time.Now(),
	}); err != nil {
		return nil, err
	}

	exported, err := s.ExportRevocations()
	if err != nil {
		// 库已写成功，文件没写成功：数据平面看不到这次撤销。
		// 这必须报错 —— 静默成功会让「撤销了但没生效」变成一个幽灵问题。
		return nil, fmt.Errorf("撤销已入库，但撤销表导出失败（数据平面暂时看不到这次撤销）: %w", err)
	}

	nonces, err := s.store.AllRevokedNonces()
	if err != nil {
		return nil, err
	}
	return &service.RevokeResult{
		Nonce:           req.Nonce,
		Exported:        exported,
		RevocationCount: len(nonces),
	}, nil
}

// RevokeAccount 撤销账号名下的全部未过期票（见 service.TicketService 的说明）。
//
// 三处刻意的选择：
//
//  1. **不做身份校验**。调用方是账号系统的服务间调用，控制层用共享密钥
//     钉死入口；在这里再验一遍令牌没有对象可验（用户可能已经不存在）。
//  2. **一条条写撤销记录，而不是加「主体级撤销」**。数据平面只认 nonce 集合
//     （`--revocations` 文件里一行一个），新增主体级语义要同步改 Rust 侧协议；
//     那是一次跨语言的协议变更，收益只是少几行文件。等撤销表真的涨到读不动
//     再说（当前量级：一天几百张）。
//  3. **导出失败必须报错**。库写成功但文件没重写 = 数据平面看不到，等于没撤；
//     这和单张撤销是同一条纪律（见 Revoke）。
func (s *ticketServiceImpl) RevokeAccount(ctx context.Context, userID uint, reason string) (*service.RevokeAccountResult, error) {
	if err := s.Ready(); err != nil {
		return nil, err
	}
	if userID == 0 {
		return nil, fmt.Errorf("%w: user_id 必须大于 0", service.ErrTicketBadRequest)
	}

	subject := fmt.Sprintf("u-%d", userID)
	now := time.Now().Unix()

	rows, err := s.store.ActiveIssuedBySubject(subject, now)
	if err != nil {
		return nil, err
	}

	revokedBy := "account-hook"
	if r := strings.TrimSpace(reason); r != "" {
		revokedBy = "account-hook:" + r
	}

	result := &service.RevokeAccountResult{Subject: subject, Active: len(rows)}
	for _, row := range rows {
		created, err := s.store.Revoke(&model.Revocation{
			Nonce:     row.Nonce,
			Reason:    reason,
			RevokedBy: revokedBy,
			RevokedAt: time.Now(),
		})
		if err != nil {
			return nil, err
		}
		if created {
			result.Revoked++
		} else {
			result.AlreadyRevoked++
		}
	}

	// 一张票都没有时也要导出一次：撤销表可能因为别的原因落后于库
	// （手工改过、上次导出失败），借这次调用把它对齐是免费的。
	exported, err := s.ExportRevocations()
	if err != nil {
		return nil, fmt.Errorf("撤销已入库，但撤销表导出失败（数据平面暂时看不到这次撤销）: %w", err)
	}
	result.Exported = exported

	nonces, err := s.store.AllRevokedNonces()
	if err != nil {
		return nil, err
	}
	result.RevocationCount = len(nonces)
	return result, nil
}

// 审计权限点。这是 Permission 自己资源表里的名字，**不是票协议内的能力** ——// 协议白名单只有 note/notebook/folder/task/task_list。同一个词在两处出现，
// 但申请 `ticket:read` 的票会被协议层拒，二者互不相干。
const (
	auditResource = "ticket"
	auditAction   = "read"
)

// 审计分页的默认与上限。
const (
	defaultAuditLimit = 50
	maxAuditLimit     = 200
)

func (s *ticketServiceImpl) Audit(ctx context.Context, token string, q service.AuditQuery) (*service.AuditResult, error) {
	if err := s.Ready(); err != nil {
		return nil, err
	}

	who, err := s.verifier.Verify(ctx, token)
	if err != nil {
		return nil, err
	}

	// 自己名下的两个身份：直接用 CLI 换票记成 user，经客户端换票记成 agent。
	// 两者都算「我的票」—— 只认其中一个，会让「用 agent 换的票自己看不见」，
	// 而那恰恰是最常见的情形。
	self := fmt.Sprintf("u-%d", who.UserID)
	ownIDs := []string{self}
	if who.ClientID != "" {
		ownIDs = append(ownIDs, "agent-"+who.ClientID)
	}

	subject := strings.TrimSpace(q.Subject)
	if q.All && subject != "" {
		// 语义冲突：一个说「全都要」，一个说「只要这一个」。
		// 让其中一个静默生效，会让调用方以为过滤条件起了作用 —— 审计里这很危险。
		return nil, fmt.Errorf("%w: all 与 subject 不能同时指定", service.ErrTicketBadRequest)
	}

	limit := q.Limit
	if limit <= 0 {
		limit = defaultAuditLimit
	}
	if limit > maxAuditLimit {
		limit = maxAuditLimit
	}

	// 可见范围。
	//
	// scopeIDs 为 nil 表示不限制（看全部）。只有两种路径能到那里：
	// all=true，或指定了一个不属于自己的 subject —— 两者都要 ticket:read。
	var scopeIDs []string
	if subject != "" {
		if !containsStr(ownIDs, subject) {
			if err := s.assertCanReadAll(who.UserID); err != nil {
				return nil, err
			}
		}
		scopeIDs = []string{subject}
	} else if !q.All {
		scopeIDs = ownIDs
	} else if err := s.assertCanReadAll(who.UserID); err != nil {
		return nil, err
	}

	since := q.SinceIssuedAt
	if since < 0 {
		since = 0
	}

	rows, err := s.store.ListIssued(dao.TicketQuery{
		SubjectIDs:    scopeIDs,
		BeforeID:      q.BeforeID,
		SinceIssuedAt: since,
		Limit:         limit,
	})
	if err != nil {
		return nil, err
	}

	nonces := make([]string, 0, len(rows))
	for _, r := range rows {
		nonces = append(nonces, r.Nonce)
	}
	revoked, err := s.store.RevocationsByNonces(nonces)
	if err != nil {
		return nil, err
	}

	out := &service.AuditResult{Items: make([]service.AuditItem, 0, len(rows))}
	for _, r := range rows {
		item := service.AuditItem{
			Nonce:         r.Nonce,
			SubjectKind:   r.SubjectKind,
			SubjectID:     r.SubjectID,
			OnBehalfOf:    r.OnBehalfOf,
			Capabilities:  r.Capabilities,
			IssuedAt:      r.IssuedAt,
			CallerTokenFP: r.CallerTokenFP,
		}
		if r.ExpiresAt != nil {
			item.ExpiresAt = *r.ExpiresAt
		}
		if rv, ok := revoked[r.Nonce]; ok {
			item.Revoked = true
			item.RevokedAt = rv.RevokedAt.Unix()
			item.RevokedBy = rv.RevokedBy
			item.RevokeReason = rv.Reason
		}
		out.Items = append(out.Items, item)
	}

	// 游标只在一页可能没取完时给。`== limit` 就认为可能还有：
	// 精确判断要多查一条，不值得 —— 多给一次空页是准确的，猜错才是问题。
	if len(rows) == limit && len(rows) > 0 {
		out.NextBeforeID = rows[len(rows)-1].ID
	}
	return out, nil
}

// assertCanReadAll 判定调用方是否有「看所有人的票」的权限。
func (s *ticketServiceImpl) assertCanReadAll(userID uint) error {
	results, err := s.perms.CheckPermissions(userID, []model.PermissionCheck{
		{Resource: auditResource, Action: auditAction},
	})
	if err != nil {
		// 判定失败不能当成「没有权限」放行，也不能当成「没权限」拒绝 ——
		// 前者是越权，后者会让数据库抖动表现成「突然看不了审计」。
		// 原样返回，由控制器落到 500，让运维看到真因。
		return fmt.Errorf("审计权限判定失败: %w", err)
	}
	for _, r := range results {
		if r.Resource == auditResource && r.Action == auditAction && r.Allowed {
			return nil
		}
	}
	return fmt.Errorf("%w: 查看全部票据需要 %s:%s 权限", service.ErrTicketForbidden, auditResource, auditAction)
}

func containsStr(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// ExportRevocations 把全部已撤销 nonce 重写成文件。//
// # 为什么全量重写而不是追加
//
// 追加会漏：库被外部清理过、或某次导出失败后，文件与库就不一致了，
// 而追加无法自愈。全量重写的结果只取决于库的当前状态，每次都是自洽的。
// 撤销表是「只增」的小表（万级以内），全量重写的成本可以忽略。
func (s *ticketServiceImpl) ExportRevocations() (string, error) {
	if err := s.Ready(); err != nil {
		return "", err
	}
	s.mu.RLock()
	path := s.revocationFile
	s.mu.RUnlock()

	if path == "" {
		// 没配路径：只写库。这不是错误 —— 单机全栈部署时数据平面与本服务
		// 同进程/同机，可能直接读库；但那样「1 秒生效」就不成立，
		// 所以启动时已经 warn 过。这里返回空路径，由调用方决定怎么呈现。
		return "", nil
	}

	nonces, err := s.store.AllRevokedNonces()
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("# LandcNote 票据撤销表。由 LandcPermission 全量重写，不要手工编辑。\n")
	b.WriteString("# 格式：一行一个 nonce，`#` 开头为注释，空行忽略（与 Rust FileRevocations 一致）。\n")
	for _, n := range nonces {
		b.WriteString(n)
		b.WriteByte('\n')
	}

	if err := writeFileAtomic(path, []byte(b.String())); err != nil {
		return "", err
	}
	return path, nil
}

// writeFileAtomic 写临时文件再 rename，避免数据平面读到写了一半的文件。
//
// Windows 上 rename 到「另一个进程正打开着读」的文件会失败（共享读也会
// 短暂挡住替换），所以重试几次。Rust 侧的读是一次性 read_to_string，
// 打开窗口在微秒级，重试 3 次（共约 30ms）足够。
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("创建撤销表目录 %s 失败: %w", dir, err)
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("写临时撤销表失败: %w", err)
	}

	var lastErr error
	for i := 0; i < 3; i++ {
		if err := os.Rename(tmp, path); err == nil {
			return nil
		} else {
			lastErr = err
			time.Sleep(10 * time.Millisecond)
		}
	}
	_ = os.Remove(tmp)
	return fmt.Errorf("替换撤销表 %s 失败: %w", path, lastErr)
}

// subjectFor 决定票上记谁。
//
// # 为什么 agent 的身份取自 client_id 而不是请求参数
//
// 请求参数是谁都能填的。让调用方自报 agent 名字，等于让 on_behalf_of 变成
// 「日志里写了什么」——审计从此不可信。
//
// client_id 来自令牌本身（SSO 签发的），调用方改不了。它天然回答
// 「这次调用是哪个已注册客户端发起的」，而这正是 agent 的定义。
//
// 没有 client_id 时按 user 记：那是用户直接用 CLI/脚本调用，
// 票上就该是他的本人身份，不需要代谁。
func subjectFor(who *service.CallerIdentity) ticketlib.Subject {
	self := fmt.Sprintf("u-%d", who.UserID)
	if who.ClientID == "" {
		return ticketlib.Subject{Kind: ticketlib.KindUser, ID: self}
	}
	return ticketlib.Subject{
		Kind:       ticketlib.KindAgent,
		ID:         "agent-" + who.ClientID,
		OnBehalfOf: self,
	}
}

// assertPermitted 逐条问 Permission：申请的能力是否已被授予。
func (s *ticketServiceImpl) assertPermitted(userID uint, caps []ticketlib.Capability) error {
	type pair struct{ resource, action string }
	seen := make(map[pair]bool)
	checks := make([]model.PermissionCheck, 0, len(caps)*3)
	for _, c := range caps {
		for _, a := range c.Actions {
			p := pair{c.Resource, a}
			if seen[p] {
				continue
			}
			seen[p] = true
			checks = append(checks, model.PermissionCheck{Resource: c.Resource, Action: a})
		}
	}

	results, err := s.perms.CheckPermissions(userID, checks)
	if err != nil {
		return fmt.Errorf("权限判定失败: %w", err)
	}

	var denied []string
	for _, r := range results {
		if !r.Allowed {
			denied = append(denied, r.Resource+":"+r.Action)
		}
	}
	if len(denied) > 0 {
		return fmt.Errorf("%w: %s", service.ErrTicketNotPermitted, strings.Join(denied, ", "))
	}
	return nil
}

// effectiveTTL 算出实际有效期，并说明被什么钳制。
//
// 三道闸，取最小：
//  1. 请求值（0 表示用默认）
//  2. 配置上限 —— 防止「申请 30 天」变成一个没人预期的长期凭据
//  3. 令牌剩余有效期 —— **这条最容易被忽略但最重要**：
//     拿一枚 1 分钟后过期的令牌换一张 7 天的票，等于用短期凭据换长期凭据，
//     把「重新登录」这个约束绕过去了。票的有效期不能超出兑换它的令牌。
func (s *ticketServiceImpl) effectiveTTL(requested int64, who *service.CallerIdentity, now int64) (ttl int64, clampedBy string, err error) {
	s.mu.RLock()
	def := s.defaultTTL
	max := s.maxTTL
	s.mu.RUnlock()

	if requested < 0 {
		return 0, "", fmt.Errorf("%w: ttl_seconds 不能为负", service.ErrTicketBadRequest)
	}
	ttl = requested
	if ttl == 0 {
		ttl = int64(def.Seconds())
	}
	if ttl <= 0 {
		return 0, "", fmt.Errorf("%w: 默认有效期为 0，请显式给 ttl_seconds", service.ErrTicketBadRequest)
	}
	if max > 0 && ttl > int64(max.Seconds()) {
		ttl = int64(max.Seconds())
		clampedBy = "max_ttl"
	}

	if who.ExpiresAt > 0 {
		remain := who.ExpiresAt - now - tokenSafetyMargin
		if remain <= 0 {
			return 0, "", fmt.Errorf(
				"%w: 调用方令牌剩余有效期不足 %d 秒，请先刷新令牌再换票",
				service.ErrTicketBadRequest, tokenSafetyMargin,
			)
		}
		if ttl > remain {
			ttl = remain
			clampedBy = "token_remaining"
		}
	}
	return ttl, clampedBy, nil
}

// tokenFingerprint 计算令牌指纹：`sha256(token)` 前 8 字节的 16 个 hex。
//
// # 为什么自己算，而不是取 SSO 给的 id
//
// `/auth/introspect` 的响应里没有 jti（只有 active / user_id / client_id /
// scope / exp 这些），没有现成的令牌标识可用。审计要回答「这些票是不是同一次
// 登录换的」，只能从原文算一个稳定摘要。
//
// # 为什么取 8 字节
//
// 指纹只做**等值比对**，不做抗碰撞承诺。这个系统一天几百张票，64 bit 的碰撞
// 概率可以忽略；而留全 32 字节只会让「这是哈希不是 id」更难被一眼看穿。
func tokenFingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:8])
}

// pickNonce 返回一个未被占用过的 nonce。
//
// 默认 8 字节随机（16 hex）。碰撞概率可以忽略，但「可以忽略」不等于「不用查」——
// nonce 是撤销表的定位键，撞了会让撤销 A 把 B 也撤掉。所以生成后查一次。
func (s *ticketServiceImpl) pickNonce(want string) (string, error) {
	if w := strings.TrimSpace(want); w != "" {
		// 调用方指定：用于幂等重试。已存在则直接拒绝 —— 不是「复用那张票」
		// （那需要返回原文，而我们刻意不存票原文），而是让调用方知道冲突。
		if _, err := s.store.GetIssued(w); err == nil {
			return "", fmt.Errorf("%w: nonce=%s 已被使用", service.ErrTicketBadRequest, w)
		} else if !ticketdao.IsNotFound(err) {
			return "", err
		}
		return w, nil
	}

	for i := 0; i < 3; i++ {
		var buf [8]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("生成 nonce 失败: %w", err)
		}
		n := hex.EncodeToString(buf[:])
		_, err := s.store.GetIssued(n)
		if ticketdao.IsNotFound(err) {
			return n, nil
		}
		if err != nil {
			return "", err
		}
		// 撞了，重来
	}
	return "", errors.New("连续三次生成 nonce 都撞车（几乎不可能是随机问题，检查 dao 是否返回了错误的错误类型）")
}

// describeCapabilities 把能力写成审计用的可读串。
//
// 存原文而不存结构化行：撤销与审计要回答的是「当时批了什么」，
// 拆成表之后协议一加字段就丢信息。这个格式与 CLI 的 `--cap` 语法一致，
// 人看到能直接拿去重签。
func describeCapabilities(caps []ticketlib.Capability) string {
	parts := make([]string, 0, len(caps))
	for _, c := range caps {
		s := c.Resource + ":" + strings.Join(c.Actions, "+")
		if c.Constraints != nil && c.Constraints.CreatedAfter != "" {
			s += "?created_after=" + c.Constraints.CreatedAfter
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ",")
}

// ---------------- 装配 ----------------

// Configure 装配票据服务。由 bootstrap（LandcPermission.go）在启动时调用。
//
// 返回错误表示配置不合法 —— **调用方应当让启动失败**，而不是降级成
// 「票据功能不可用但服务照跑」。理由：签票是安全边界，配错了却默默跑起来，
// 运维会以为「票据能用」，直到某个 agent 在半夜拿不到票。
func Configure(
	verifier service.IdentityVerifier,
	perms service.CapabilityChecker,
	store dao.TicketDAO,
	opts service.TicketOptions,
) error {
	if verifier == nil {
		return errors.New("票据装配失败：SSO 自省客户端为空")
	}
	if perms == nil {
		// 不自动从容器取：签发要判权限，那是本功能的核心；
		// 悄悄退化成「不判权限」比装配失败严重得多。
		return errors.New("票据装配失败：权限服务为空")
	}
	if store == nil {
		return errors.New("票据装配失败：票据 DAO 为空")
	}
	if len(opts.Seed) != ed25519.SeedSize {
		return fmt.Errorf("票据装配失败：私钥必须是 %d 字节种子，收到 %d", ed25519.SeedSize, len(opts.Seed))
	}
	if opts.DefaultTTL <= 0 {
		return errors.New("票据装配失败：默认有效期必须为正")
	}
	if opts.MaxTTL > 0 && opts.MaxTTL < opts.DefaultTTL {
		// 上限比默认值还小的话，每张票都会被钳制 —— 那说明配置写错了，
		// 不是「想签短票」（那种情况应该改默认值）。
		return fmt.Errorf("票据装配失败：上限 %s 小于默认值 %s", opts.MaxTTL, opts.DefaultTTL)
	}

	// 先在本地验一次「这个私钥能不能导出公钥」，避免运行到签票时才发现。
	cur, err := ticketlib.PublicKeyHex(opts.Seed)
	if err != nil {
		return fmt.Errorf("票据装配失败：%w", err)
	}

	// 旧公钥逐把验过，装配期就与当前公钥去重。去重不是洁癖：`/pubkey` 的
	// 返回值就是数据平面的信任列表，同一把出现两次会让「列表里有几把」
	// 这个数字骗人，而排查轮换问题第一眼看的正是它。
	retired := make([]string, 0, len(opts.RetiredPublicKeys))
	seen := map[string]bool{cur: true}
	for i, h := range opts.RetiredPublicKeys {
		pub, err := ticketlib.ParsePublicKeyHex(h)
		if err != nil {
			return fmt.Errorf("票据装配失败：第 %d 把旧公钥不合法: %w", i+1, err)
		}
		hex := fmt.Sprintf("%x", pub)
		if seen[hex] {
			continue
		}
		seen[hex] = true
		retired = append(retired, hex)
	}

	svc := &ticketServiceImpl{
		seed:           opts.Seed,
		verifier:       verifier,
		perms:          perms,
		store:          store,
		defaultTTL:     opts.DefaultTTL,
		maxTTL:         opts.MaxTTL,
		revocationFile: opts.RevocationFile,
		retired:        retired,
	}

	if opts.RevocationFile == "" {
		facade.Warnf("票据撤销表未配置导出路径：撤销只会写库，数据平面读不到，撤销不会生效")
	}

	service.RegisterTicketService(svc)
	return nil
}
