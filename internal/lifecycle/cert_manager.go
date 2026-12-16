package lifecycle

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
)

func (a Acting) PreviewCertManager(ctx context.Context, profile string, in acmeserver.CertManagerInput) (acmeserver.CertManagerPreview, error) {
	if err := a.acmeAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return acmeserver.CertManagerPreview{}, err
	}
	preview, err := a.s.Enrollment.PreviewCertManager(ctx, profile, in)
	return preview, enrollmentError(err)
}
