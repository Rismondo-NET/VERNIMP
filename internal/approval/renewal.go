package approval

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

// Only the server can append this reference. An ordinary grant naming a
// certificate still works, but this grant cannot follow a replacement order.
const renewalJobType = "renewal_job"

// bindRenewal runs both at confirmation and inside the grant transaction.
func (s *Service) bindRenewal(ctx context.Context, q store.Querier, a *Approval, id string) error {
	changed := fmt.Errorf("%w: this renewal changed or is already covered. Refresh the certificate", ErrUnavailable)
	var certificateID string
	for _, ref := range a.Objects {
		if ref.Type == "certificate" {
			certificateID = ref.ID
			break
		}
	}
	if certificateID == "" || s.CurrentIssueJob == nil {
		return changed
	}
	j, err := s.CurrentIssueJob(ctx, q, certificateID)
	if errors.Is(err, store.ErrNotFound) {
		return changed
	}
	if err != nil {
		return err
	}
	if j.ID != id || j.Kind != "issue" || j.SubjectType != "certificate" || j.Params["action"] != ActionRenew ||
		j.State != engine.JobNeedsAttention || j.CauseCode != cause.ApprovalMissing || j.ApprovalID != "" {
		return changed
	}
	c, err := store.GetCertificate(ctx, q, j.SubjectID)
	if err != nil {
		return err
	}
	v, err := store.LatestVersion(ctx, q, c.ID)
	if err != nil {
		return err
	}
	if c.Paused || !strings.HasPrefix(j.IdempotencyKey, "issue:"+c.ID+":after:"+v.ID+":") ||
		c.TemplateVersionID != j.Params[templates.JobVersionParam] {
		return changed
	}
	scope := Scope{Action: ActionRenew, Certificate: c.ID, TemplateVersionID: c.TemplateVersionID,
		CAProfile: c.CAProfileID, DNSProfiles: c.DNSProfileIDs}
	if scope, err = scope.WithEnrollmentAgents(ctx, q, id); err != nil {
		return err
	}
	if !a.names(scope) {
		return changed
	}
	scope.Job = id
	need, err := s.Need(ctx, q, scope)
	if err != nil {
		return err
	}
	if need.Covered() {
		return changed
	}
	a.Objects = append(a.Objects, Ref{Type: renewalJobType, ID: id})
	return nil
}
