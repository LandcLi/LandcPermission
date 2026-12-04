-- LandcPermission 保留期清理（手工执行，生产环境按需调度）。
--
-- # 为什么不写进服务里
--
-- 审计表与票据表都是 append-only：能改的审计等于没有审计。清理由运维按时间
-- 整段删除，不经过 DAO，服务进程永远没有「删审计」的能力。这样做的好处是
-- 删表这件事需要一次显式的、能被审计的运维动作，而不是某个请求顺带触发。
--
-- # 执行顺序不能反
--
-- 撤销表是**全量导出**的（internal/service_impl/ticket/ticket.go 的
-- ExportRevocations 每次读库重写文件）。所以删掉一条撤销记录，等于让那张票
-- 在下一次导出后重新可用 —— 只要它还没过期。
--
--   1. 先清 ticket_revocations，且只清「对应票已经过期」的；
--   2. 再清 issued_tickets。
--
-- 反过来先清签发记录，撤销记录就再也 join 不到票，只能永远留着（保守但会
-- 让表一直长）；更糟的是若按时间盲删撤销记录，未过期的票会复活。
--
-- # 可调参数
--
-- 180 天是默认值，改这两个 SET 即可，不要改下面的 WHERE。
-- 票据 TTL 上限 24h，所以 180 天前的票一定已过期；如果两个窗口都调到小于
-- 24h，第 1 步的「已过期」条件仍然是安全底线，不要为了清表去掉它。
--
-- # 执行后必须做
--
-- 重启 LandcPermission 服务。启动时会全量重写撤销表文件（LandcPermission.go
-- 的 initTicket），让数据平面手里的文件与库重新一致。不要靠「再撤一张票」
-- 去触发导出 —— 那会往刚清干净的表里又写一条，而且语义莫名其妙。
-- 注意重启前数据平面手里那份旧文件仍然有效：被清掉的撤销在这段时间里
-- 继续拒绝那张票（安全方向），重启后才真正解除。

SET @audit_cutoff = DATE_SUB(NOW(), INTERVAL 180 DAY);
SET @ticket_cutoff = UNIX_TIMESTAMP(DATE_SUB(NOW(), INTERVAL 180 DAY));

-- ① 管理审计：没有外部依赖，按时间整段删即可。
DELETE FROM `manage_audits` WHERE `created_at` < @audit_cutoff;

-- ② 撤销记录：只删「对应票已过期」的。
--    长期票（expires_at IS NULL）对应的撤销永不清理 —— 那张票理论上永远有效，
--    删掉撤销就是永久放行。
--    孤立撤销（对应票已被清掉，或票是别的实例签的）也保留：宁可表大，不可票活。
DELETE r FROM `ticket_revocations` r
INNER JOIN `issued_tickets` t ON t.`nonce` = r.`nonce`
WHERE t.`expires_at` IS NOT NULL
  AND t.`expires_at` < UNIX_TIMESTAMP();

-- ③ 签发记录：审计追溯用，过期后可清。放在最后，因为②要 join 它。
DELETE FROM `issued_tickets` WHERE `issued_at` < @ticket_cutoff;
