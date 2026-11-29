// 端到端脚本的准备步骤：建表 + 灌权限数据。
//
// 用 `InitDefault(config)` 但**不 Run** —— 它完成配置加载、连库、自动建表、
// 装配票据服务，然后把控制权交回来。这样不用起 HTTP 就能用 service 层插数据，
// 而插进去的数据形状与「通过 API 创建」完全一致（走的是同一份 DAO）。
//
// 不直接写 SQL 的原因：GORM 的时间格式、软删字段、默认值都由它自己维护，
// 手写 INSERT 会在某次模型改动后静默写进一行读不出来的数据。
package main

import (
	"flag"
	"fmt"
	"os"

	landcpermission "github.com/LandcLi/LandcPermission"
	"github.com/LandcLi/LandcPermission/model"
	"github.com/LandcLi/LandcPermission/service"
)

func main() {
	cfgPath := flag.String("config", "", "配置文件路径")
	flag.Parse()
	if *cfgPath == "" {
		fail("需要 --config")
	}

	// 只初始化，不监听端口。
	if _, err := landcpermission.InitDefault(*cfgPath); err != nil {
		fail(fmt.Sprintf("初始化失败: %v", err))
	}

	svc := service.GetPermissionService()

	// note:read —— 端到端里票申请的就是它。
	read, err := ensurePermission(svc, "note read", "note:read", "note", "read")
	if err != nil {
		fail(fmt.Sprintf("建 note:read 失败: %v", err))
	}
	// task:write —— 用来验「申请了没被授予的能力会被整张拒」。
	tw, err := ensurePermission(svc, "task write", "task:write", "task", "write")
	if err != nil {
		fail(fmt.Sprintf("建 task:write 失败: %v", err))
	}
	_ = tw

	// 只给 alice(42) 授 note:read。不授 task:write —— 那条留给「拒签」用例。
	if err := svc.GrantUserPermissions(42, []model.UserPermission{
		{PermissionID: read.ID, Reason: "e2e"},
	}); err != nil {
		fail(fmt.Sprintf("授 alice 权限失败: %v", err))
	}

	// bob(99) 也授 note:read：他要有换票能力，才能验「撤别人的票被拒」。
	if err := svc.GrantUserPermissions(99, []model.UserPermission{
		{PermissionID: read.ID, Reason: "e2e"},
	}); err != nil {
		fail(fmt.Sprintf("授 bob 权限失败: %v", err))
	}

	fmt.Println("权限数据已就绪：alice(42)/bob(99) 各有 note:read；task:write 无人持有")
}

// ensurePermission 幂等创建权限：重复运行时复用已有的那条。
func ensurePermission(svc service.PermissionService, name, code, resource, action string) (*model.Permission, error) {
	// ListPermissions 返回 (列表, 总数, error)。
	if existing, _, err := svc.ListPermissions(1, 200, "", ""); err == nil {
		for i := range existing {
			if existing[i].Code == code {
				return &existing[i], nil
			}
		}
	}
	return svc.CreatePermission(name, code, resource, action, "e2e fixture")
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}
