package httpapi

import (
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (c *call) scope() authz.Scope {
	return authz.Scope{Global: authz.Role(c.user.Role), Teams: c.user.TeamGrants}
}

// Team routes are enabled explicitly after all their resource reads and writes
// have owner checks. Everything else still requires the installation-wide role.
func allowTeamRoute(c *call, rt route) bool {
	scope := c.scope()
	if !scope.MayUseTeamAction(rt.action) {
		return false
	}
	switch rt.method + " " + rt.path {
	case "POST /api/v1/certificates", "POST /api/v1/consumers",
		"GET /api/v1/system-setups", "POST /api/v1/system-setups", "POST /api/v1/system-setups/check",
		"GET /api/v1/system-setups/{id}", "PUT /api/v1/system-setups/{id}", "DELETE /api/v1/system-setups/{id}",
		"POST /api/v1/system-setups/{id}/continue",
		"GET /api/v1/mcp/tokens", "POST /api/v1/mcp/tokens", "POST /api/v1/mcp/tokens/reauth",
		"DELETE /api/v1/mcp/tokens/{id}", "POST /api/v1/mcp/tokens/{id}/delete":
		return true
	case "POST /api/v1/certificates/{id}/issue", "POST /api/v1/certificates/{id}/force-renew",
		"POST /api/v1/certificates/{id}/dns-plan/caa",
		"PUT /api/v1/certificates/{id}/paused", "PUT /api/v1/consumers/{id}/paused",
		"PUT /api/v1/certificates/{id}/name",
		"PUT /api/v1/certificates/{id}/renewal-timing",
		"POST /api/v1/consumers/{id}/bindings", "PUT /api/v1/consumers/{id}/bindings/{bindingId}/endpoints",
		"DELETE /api/v1/consumers/{id}/bindings/{bindingId}", "POST /api/v1/consumers/{id}/bindings/{bindingId}/probe",
		"POST /api/v1/consumers/{id}/preview", "POST /api/v1/consumers/{id}/import",
		"POST /api/v1/consumers/{id}/deploy", "POST /api/v1/consumers/{id}/redeploy",
		"POST /api/v1/consumers/{id}/rollback", "POST /api/v1/deployments/{id}/rollback",
		"POST /api/v1/deployments/{id}/retry", "POST /api/v1/jobs/{id}/retry", "POST /api/v1/jobs/{id}/run-now", "POST /api/v1/repairs",
		"POST /api/v1/jobs/{id}/close", "POST /api/v1/jobs/{id}/close/review":
		c.r = c.r.WithContext(authz.WithReadScope(c.r.Context(), scope))
		return true
	case "GET /api/v1/certificates", "GET /api/v1/certificates/{id}",
		"GET /api/v1/consumers", "GET /api/v1/consumers/{id}",
		"GET /api/v1/deployments", "GET /api/v1/deployments/{id}",
		"GET /api/v1/certificates/{id}/dns-plan", "GET /api/v1/adapters", "POST /api/v1/approvals/preview",
		"GET /api/v1/jobs", "GET /api/v1/jobs/{id}", "GET /api/v1/alerts", "POST /api/v1/alerts/clear", "GET /api/v1/approvals",
		"GET /api/v1/blackouts", "GET /api/v1/incidents", "GET /api/v1/repairs", "GET /api/v1/systems", "GET /api/v1/systems/{id}",
		"GET /api/v1/reports/certificates", "GET /api/v1/reports/expiry.ics", "GET /api/v1/hosts":
		c.r = c.r.WithContext(authz.WithReadScope(c.r.Context(), scope))
		return true
	default:
		return false
	}
}

func (s *Server) checkTeamApprovalQuestion(c *call, q lifecycle.ApprovalQuestion) error {
	ctx := c.r.Context()
	if authz.VisibleOwner(ctx, "") {
		return nil
	}
	var refs []authz.OwnedResource
	ordered := "" // the certificate that the action orders
	switch q.Action {
	case approval.ActionIssue, approval.ActionForceRenew, approval.ActionRenew:
		ordered = q.CertificateID
		refs = append(refs, authz.OwnedResource{Type: "certificate", ID: q.CertificateID})
	case approval.ActionDeliver, approval.ActionFirstDelivery, approval.ActionImportOnly, approval.ActionPair:
		if q.Action == approval.ActionPair && q.BindingID != "" {
			return authz.ErrRole
		}
		refs = append(refs, authz.OwnedResource{Type: "certificate", ID: q.CertificateID}, authz.OwnedResource{Type: "consumer", ID: q.ConsumerID})
	case approval.ActionRollback:
		if q.DeploymentID != "" {
			refs = append(refs, authz.OwnedResource{Type: "deployment", ID: q.DeploymentID})
		} else {
			refs = append(refs, authz.OwnedResource{Type: "consumer", ID: q.ConsumerID}, authz.OwnedResource{Type: "binding", ID: q.BindingID})
		}
	case approval.ActionRetry:
		job, err := s.Service.Engine.Job(ctx, q.JobID)
		if err != nil {
			return err
		}
		refs = append(refs, authz.OwnedResource{Type: job.SubjectType, ID: job.SubjectID})
		if job.SubjectType == "certificate" {
			ordered = job.SubjectID
		}
	default:
		return authz.ErrRole
	}
	team, err := c.scope().AuthorizeResources(ctx, s.db(), authz.Read, refs...)
	if err != nil || ordered == "" {
		return err
	}
	return authz.CheckKeyComputer(ctx, s.db(), team, ordered)
}

type scopedHostView struct {
	ID          string `json:"id"`
	Hostname    string `json:"hostname"`
	Environment string `json:"environment"`
	State       string `json:"state"`
}

func (s *Server) teamHosts(c *call) (int, any, error) {
	hosts, err := s.as(c).ListWorkerHosts(c.r.Context())
	if err != nil {
		return failed(err)
	}
	out := make([]scopedHostView, 0, len(hosts))
	for _, host := range hosts {
		out = append(out, scopedHostView{host.ID, host.Hostname, host.Environment, host.State})
	}
	return ok(map[string]any{"hosts": out})
}

func (s *Server) visibleTeamResource(c *call, kind, id string) (bool, error) {
	if authz.VisibleOwner(c.r.Context(), "") {
		return true, nil
	}
	_, err := c.scope().AuthorizeResources(c.r.Context(), s.db(), authz.Read, authz.OwnedResource{Type: kind, ID: id})
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, authz.ErrRole) {
		return false, nil
	}
	return err == nil, err
}

func (s *Server) teamApprovalView(c *call, grant approval.Approval) (approvalView, bool, error) {
	refs := make([]authz.OwnedResource, 0, len(grant.Objects)+1)
	if grant.CertificateID != "" {
		refs = append(refs, authz.OwnedResource{Type: "certificate", ID: grant.CertificateID})
	}
	objects := []approval.Ref{}
	for _, ref := range grant.Objects {
		switch ref.Type {
		case "certificate", "consumer", "binding", "deployment":
			refs = append(refs, authz.OwnedResource{Type: ref.Type, ID: ref.ID})
			objects = append(objects, ref)
		}
	}
	for _, id := range grant.BindingIDs {
		refs = append(refs, authz.OwnedResource{Type: "binding", ID: id})
	}
	_, err := c.scope().AuthorizeResources(c.r.Context(), s.db(), authz.Read, refs...)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, authz.ErrRole) {
		return approvalView{}, false, nil
	}
	if err != nil {
		return approvalView{}, false, err
	}
	return approvalView{ID: grant.ID, Kind: grant.Kind, State: grant.Status(s.Service.Clock.Now()), Action: grant.Action,
		CertificateID: grant.CertificateID, Objects: objects, BindingIDs: list(grant.BindingIDs),
		Actions: list(grant.Actions), CreatedAt: stamp(grant.Created), ExpiresAt: stamp(grant.Expires)}, true, nil
}
