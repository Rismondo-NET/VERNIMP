package approval

import (
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	ActionTemplateAssign  = "certificate_template_assign"
	ActionCATemplateLogon = "ca_template_logon"
	TemplateVersionType   = "certificate_template_version"
)

// ErrTemplateVersionChanged means the proposed issuance pin is no longer current.
var ErrTemplateVersionChanged = errors.New("the certificate template version changed. Review the current certificate and submit again")

func (a Approval) templateVersion() string {
	for _, ref := range a.Objects {
		if ref.Type == TemplateVersionType {
			return ref.ID
		}
	}
	return ""
}

// withTemplatePin reads the template version that job issues with, or the one of
// the certificate without a job.
func (s Scope) withTemplatePin(ctx context.Context, q store.Querier, job string) (Scope, error) {
	if s.Certificate == "" {
		return s, nil
	}
	c, err := store.CertificateForJob(ctx, q, s.Certificate, job)
	if errors.Is(err, store.ErrNotFound) {
		return s, nil
	}
	s.TemplateVersionID = c.TemplateVersionID
	return s, err
}

func templateBoundAction(action string) bool {
	return action == ActionIssue || action == ActionRenew || action == ActionForceRenew
}
