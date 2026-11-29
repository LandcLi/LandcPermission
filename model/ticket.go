package model

import "time"

// IssuedTicket 是一条签发记录。
//
// # 为什么不存票本身
//
// 票是 bearer 凭据：谁拿到谁就能用。审计要回答的是「谁、代谁、什么时候、
// 被允许做什么」，这些都已经是结构化字段；把票原文存进库，等于在数据库里
// 堆一堆仍然有效的凭据 —— 一次库泄露就从「读到审计」变成「拿到权限」。
// 所以这里只有字段，没有 token。
//
// # 为什么留着已过期的记录
//
// 审计价值恰恰在事后：某条笔记被谁改过，要能追到当时的授权。过期就删会让
// 追溯断档。清理另择时机（按 nonce 保留 N 天），不在写入路径上做。
type IssuedTicket struct {
	ID uint `json:"id" gorm:"primaryKey;autoIncrement"`

	// Nonce 是撤销表的定位键，也是这张票的唯一标识。
	Nonce string `json:"nonce" gorm:"uniqueIndex;size:64;not null"`

	// SubjectKind / SubjectID 是票上的主体（agent 时是本机 agent 的身份）。
	SubjectKind string `json:"subject_kind" gorm:"size:16;not null"`
	SubjectID   string `json:"subject_id" gorm:"size:128;not null;index"`

	// OnBehalfOf 是「代谁操作」。用户自己申请自己的票时为空。
	OnBehalfOf string `json:"on_behalf_of" gorm:"size:128;index"`

	// Capabilities 是能力的**原文**（如 `note:read?created_after=-30d,task:read`）。
	// 存原文而不是解析成行：撤销与审计看的是「当时批了什么」，
	// 拆成表反而会在协议加字段时丢信息。
	Capabilities string `json:"capabilities" gorm:"size:2000;not null"`

	// IssuedAt / ExpiresAt 是 unix 秒，与票内字段一致（不做时区转换，
	// 免得「库里的时间」和「票上的时间」对不上时无法判断谁错了）。
	IssuedAt  int64  `json:"issued_at" gorm:"not null;index"`
	ExpiresAt *int64 `json:"expires_at" gorm:"index"` // nil = 长期票

	// CallerTokenFP 是签发时那枚令牌的**指纹**：`sha256(token)` 前 8 字节的 16 个 hex。
	//
	// 用于事后回答「这些票是不是同一次登录换的」（同一个 session 换出来的票指纹相同）。
	// 为什么是「自己算」而不是取 SSO 给的 id：`/auth/introspect` 不返回 jti
	// （响应只有 active / user_id / client_id / scope / exp 这些），没有现成标识可用。
	//
	// 不可逆，也不该可逆：token 是高熵随机串，没有字典可查；只留 64 bit 是因为它
	// 只做等值比对，不做抗碰撞承诺 —— 一天几百张票的量级，碰撞可以忽略。
	CallerTokenFP string `json:"caller_token_fp" gorm:"size:32"`

	CreatedAt time.Time `json:"created_at"`
}

// TableName 固定表名，避免 GORM 复数化在不同版本间变化。
func (IssuedTicket) TableName() string { return "issued_tickets" }

// Revocation 是一条撤销记录。
//
// 与 IssuedTicket 分开建表而不是加个 revoked 字段：
// 撤销是**独立事件**（谁撤的、为什么），一个非空字段表达不了这些；
// 而且撤销表导出文件只依赖 nonce 一列，独立表让那条查询简单到不会错。
type Revocation struct {
	ID    uint   `json:"id" gorm:"primaryKey;autoIncrement"`
	Nonce string `json:"nonce" gorm:"uniqueIndex;size:64;not null"`

	// Reason 是撤销原因。空字符串是允许的（「就是不想让它继续用了」也是原因），
	// 但接口层会要求显式给，避免手滑撤错时无从追溯。
	Reason string `json:"reason" gorm:"size:500"`

	// RevokedBy 是执行撤销的调用方标识（SSO subject）。审计用。
	RevokedBy string `json:"revoked_by" gorm:"size:128"`

	RevokedAt time.Time `json:"revoked_at" gorm:"not null;index"`
}

func (Revocation) TableName() string { return "ticket_revocations" }
