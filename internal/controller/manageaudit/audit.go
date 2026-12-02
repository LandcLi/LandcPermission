package manageaudit

import (
	"context"

	auditapi "github.com/LandcLi/LandcPermission/api/manageaudit"
	v1 "github.com/LandcLi/LandcPermission/api/manageaudit/v1"
	"github.com/LandcLi/LandcPermission/model"
	"github.com/LandcLi/LandcPermission/service"
	"github.com/LandcLi/landc-go/frame/pkg/di"
)

func init() {
	di.Provide[auditapi.AuditController]("manageaudit.controller", &auditControllerImpl{})
}

type auditControllerImpl struct{}

func (c *auditControllerImpl) ListAudits(_ context.Context, req *v1.ListAuditsRequest) (*v1.ListAuditsResponse, error) {
	rows, next, err := service.GetManageAuditService().List(model.ManageAuditQuery{
		BeforeID:   req.BeforeID,
		ActorID:    req.ActorID,
		Path:       req.Path,
		OnlyDenied: req.OnlyDenied,
		Limit:      req.Limit,
	})
	if err != nil {
		return nil, err
	}

	out := &v1.ListAuditsResponse{
		Items:        make([]v1.AuditItem, 0, len(rows)),
		NextBeforeID: next,
	}
	for _, r := range rows {
		out.Items = append(out.Items, v1.AuditItem{
			ID:         r.ID,
			ActorID:    r.ActorID,
			ActorName:  r.ActorName,
			Method:     r.Method,
			Path:       r.Path,
			Status:     r.Status,
			Allowed:    r.Allowed,
			RequestID:  r.RequestID,
			Body:       r.Body,
			DurationMS: r.DurationMS,
			CreatedAt:  r.CreatedAt.Unix(),
		})
	}
	return out, nil
}
