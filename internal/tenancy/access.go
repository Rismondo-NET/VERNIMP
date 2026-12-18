package tenancy

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
)

// Access binds an administration operation to one already selected tenant.
// The service rechecks the generation under the platform transaction.
func (p *Platform) Access(c *Cell) (authn.TenantAccess, error) {
	if !wired(p, c) || c.ID == Combined || !c.Available() {
		return authn.TenantAccess{}, ErrUnavailable
	}
	approvals := c.Service.Approvals
	if approvals == nil || approvals.DB != c.DB || approvals.Audit != c.Audit {
		return authn.TenantAccess{}, ErrUnavailable
	}
	return authn.TenantAccess{Platform: p.Auth, Target: string(c.ID), Generation: c.Generation, DB: c.DB, Audit: c.Audit,
		ApproverChanged: func(ctx context.Context, tx *sql.Tx, actor, user string, revoke bool) error {
			_, err := approvals.ApproverChanged(ctx, tx, actor, user, revoke)
			return err
		}}, nil
}
