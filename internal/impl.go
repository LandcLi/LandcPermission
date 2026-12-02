package internal

import (
	_ "github.com/LandcLi/LandcPermission/internal/dao_impl/manage_audit"
	_ "github.com/LandcLi/LandcPermission/internal/dao_impl/permission"
	_ "github.com/LandcLi/LandcPermission/internal/dao_impl/role"
	_ "github.com/LandcLi/LandcPermission/internal/dao_impl/ticket"
	_ "github.com/LandcLi/LandcPermission/internal/dao_impl/user_permission"
	_ "github.com/LandcLi/LandcPermission/internal/dao_impl/user_role"

	_ "github.com/LandcLi/LandcPermission/internal/service_impl/manage_audit"
	_ "github.com/LandcLi/LandcPermission/internal/service_impl/permission"
	_ "github.com/LandcLi/LandcPermission/internal/service_impl/role"

	_ "github.com/LandcLi/LandcPermission/internal/controller/manageaudit"
	_ "github.com/LandcLi/LandcPermission/internal/controller/permission"
	_ "github.com/LandcLi/LandcPermission/internal/controller/role"
	_ "github.com/LandcLi/LandcPermission/internal/controller/ticket"
)
