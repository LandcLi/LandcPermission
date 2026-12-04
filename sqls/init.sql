-- LandcPermission Database Schema

CREATE TABLE IF NOT EXISTS `roles` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `name` VARCHAR(100) NOT NULL COMMENT 'Role display name',
    `code` VARCHAR(100) NOT NULL COMMENT 'Role unique code',
    `description` VARCHAR(500) DEFAULT '' COMMENT 'Role description',
    `status` TINYINT DEFAULT 1 COMMENT '1=active, 0=disabled',
    `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_name` (`name`),
    UNIQUE KEY `uk_code` (`code`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `permissions` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `name` VARCHAR(200) NOT NULL COMMENT 'Permission display name',
    `code` VARCHAR(200) NOT NULL COMMENT 'Permission unique code',
    `resource` VARCHAR(200) NOT NULL COMMENT 'Resource identifier (e.g., user.profile, order.*)',
    `action` VARCHAR(50) NOT NULL COMMENT 'Action: read/write/delete/admin/*',
    `description` VARCHAR(500) DEFAULT '' COMMENT 'Permission description',
    `status` TINYINT DEFAULT 1 COMMENT '1=active, 0=disabled',
    `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_code` (`code`),
    KEY `idx_resource` (`resource`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `role_permissions` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `role_id` BIGINT UNSIGNED NOT NULL,
    `permission_id` BIGINT UNSIGNED NOT NULL,
    `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_role_permission` (`role_id`, `permission_id`),
    KEY `idx_role_id` (`role_id`),
    KEY `idx_permission_id` (`permission_id`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `user_roles` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `role_id` BIGINT UNSIGNED NOT NULL,
    `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_user_role` (`user_id`, `role_id`),
    KEY `idx_user_id` (`user_id`),
    KEY `idx_role_id` (`role_id`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

-- 用户直接权限：绕过角色的定向授权（应急提权 / 外部协作 / 例外授权）。
-- expire_at 为 NULL 表示永久有效；非 NULL 且已过期时在校验阶段被过滤，
-- 正确性不依赖清理任务（定期清理仅用于回收空间）。
CREATE TABLE IF NOT EXISTS `user_permissions` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `user_id` BIGINT UNSIGNED NOT NULL,
    `permission_id` BIGINT UNSIGNED NOT NULL,
    `expire_at` DATETIME NULL DEFAULT NULL COMMENT 'NULL=永久有效',
    `reason` VARCHAR(500) DEFAULT '' COMMENT '授权原因，供审计追溯',
    `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_user_permission` (`user_id`, `permission_id`),
    KEY `idx_user_id` (`user_id`),
    KEY `idx_expire_at` (`expire_at`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

-- 管理动作审计：append-only，一条管理请求一行。
-- 生产环境若关闭 database.auto_migrate，必须手工执行本段，否则审计写入会失败
-- （失败只记 error 日志、不影响请求结果 —— 那意味着「看起来一切正常，账本却在丢」）。
CREATE TABLE IF NOT EXISTS `manage_audits` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `actor_id` BIGINT UNSIGNED NOT NULL DEFAULT 0 COMMENT 'SSO 自省的 user_id，0=身份异常',
    `actor_name` VARCHAR(128) DEFAULT '' COMMENT 'SSO 用户名快照，防改名后无法追溯',
    `method` VARCHAR(8) DEFAULT '',
    `path` VARCHAR(200) NOT NULL DEFAULT '',
    `status` INT NOT NULL DEFAULT 0 COMMENT '最终写回的 HTTP 状态码',
    `allowed` TINYINT(1) NOT NULL DEFAULT 0 COMMENT '0=被拒（403/400/5xx）',
    `request_id` VARCHAR(64) DEFAULT '' COMMENT '与响应头 X-Request-Id 一致',
    `body` VARCHAR(2048) DEFAULT '' COMMENT '请求体原文，已脱敏、已截断',
    `duration_ms` BIGINT NOT NULL DEFAULT 0,
    `created_at` DATETIME(3) DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (`id`),
    KEY `idx_actor_id` (`actor_id`),
    KEY `idx_path` (`path`),
    KEY `idx_allowed` (`allowed`),
    KEY `idx_request_id` (`request_id`),
    KEY `idx_created_at` (`created_at`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

-- 票据签发记录：只存字段，不存票原文（票是 bearer 凭据，入库等于泄露即可用）。
-- 生产若关闭 database.auto_migrate，必须手工执行本段 —— 否则票据写入会失败，
-- 而且与审计一样只记 error 日志、不影响请求结果，表现为「签票成功但库里没有」。
CREATE TABLE IF NOT EXISTS `issued_tickets` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `nonce` VARCHAR(64) NOT NULL COMMENT '撤销表的定位键，也是票的唯一标识',
    `subject_kind` VARCHAR(16) NOT NULL,
    `subject_id` VARCHAR(128) NOT NULL,
    `on_behalf_of` VARCHAR(128) DEFAULT '' COMMENT '代谁操作；本人申请时为空',
    `capabilities` VARCHAR(2000) NOT NULL COMMENT '能力原文，如 note:read?created_after=-30d',
    `issued_at` BIGINT NOT NULL COMMENT 'unix 秒，与票内字段一致（不做时区转换）',
    `expires_at` BIGINT DEFAULT NULL COMMENT 'unix 秒；NULL=长期票',
    `caller_token_fp` VARCHAR(32) DEFAULT '' COMMENT '签发令牌的 sha256 前 8 字节（hex）',
    `created_at` DATETIME(3) DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_nonce` (`nonce`),
    KEY `idx_subject_id` (`subject_id`),
    KEY `idx_on_behalf_of` (`on_behalf_of`),
    KEY `idx_issued_at` (`issued_at`),
    KEY `idx_expires_at` (`expires_at`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

-- 撤销记录：与签发记录分表 —— 撤销是独立事件（谁撤的、为什么），
-- 一个 revoked 字段表达不了。数据平面按 nonce 导出这个文件，
-- 所以删行等于「撤销失效」，清理策略必须比票据本身的寿命更保守。
CREATE TABLE IF NOT EXISTS `ticket_revocations` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `nonce` VARCHAR(64) NOT NULL,
    `reason` VARCHAR(500) DEFAULT '',
    `revoked_by` VARCHAR(128) DEFAULT '' COMMENT '执行撤销的 SSO subject',
    `revoked_at` DATETIME(3) NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_nonce` (`nonce`),
    KEY `idx_revoked_at` (`revoked_at`)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_unicode_ci;

-- Default roles
INSERT IGNORE INTO
    `roles` (`name`, `code`, `description`)
VALUES (
        'Super Admin',
        'super_admin',
        'Full system access'
    ),
    (
        'Admin',
        'admin',
        'Administrative access'
    ),
    (
        'User',
        'user',
        'Standard user access'
    );

-- Default permissions
INSERT IGNORE INTO
    `permissions` (
        `name`,
        `code`,
        `resource`,
        `action`,
        `description`
    )
VALUES (
        'All Access',
        'all_access',
        '*',
        'admin',
        'Full access to all resources'
    ),
    (
        'User Read',
        'user_read',
        'user',
        'read',
        'Read user information'
    ),
    (
        'User Write',
        'user_write',
        'user',
        'write',
        'Modify user information'
    ),
    (
        'Role Manage',
        'role_manage',
        'role',
        'admin',
        'Manage roles'
    ),
    (
        'Permission Manage',
        'permission_manage',
        'permission',
        'admin',
        'Manage permissions'
    );

-- Assign all permissions to super_admin
INSERT IGNORE INTO
    `role_permissions` (`role_id`, `permission_id`)
SELECT 1, id
FROM `permissions`;

-- Assign user read/write to user role
INSERT IGNORE INTO
    `role_permissions` (`role_id`, `permission_id`)
VALUES (3, 2),
    (3, 3);