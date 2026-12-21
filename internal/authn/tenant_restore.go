package authn

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// TenantRecoveryAdmin revalidates the live platform session in each transaction.
// Recovery must not depend on a session belonging to the damaged tenant.
func (s *Service) TenantRecoveryAdmin(ctx context.Context, token, active, target string, change func(*sql.Tx, string, store.Tenant) error) error {
	if !s.PlatformOnly() || active == target || target == "" || change == nil {
		return store.ErrConflict
	}
	return s.registryChange(ctx, token, active, func(tx *sql.Tx, actor string) error {
		u, err := store.GetUser(ctx, tx, actor)
		if err != nil || UserSource(u) != SourceLocal {
			return store.ErrConflict
		}
		row, err := store.GetTenant(ctx, tx, target)
		if err != nil || row.State != "active" {
			return store.ErrConflict
		}
		return change(tx, actor, row)
	})
}
