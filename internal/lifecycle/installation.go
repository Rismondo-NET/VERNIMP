package lifecycle

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
)

// SetInstallationBackupLimit changes the alert about the age of the last copy
// of a tenant installation. Zero turns it off.
func (a Acting) SetInstallationBackupLimit(ctx context.Context, days int) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	if days < 0 || days > backup.MaxAgeDays {
		return invalid("maxAgeDays must be between 0 and %d", backup.MaxAgeDays)
	}
	if err := backup.SetInstallationLimit(ctx, a.s.DB, a.s.Audit, a.who.ID, days); err != nil {
		return err
	}
	return backup.CheckInstallation(ctx, a.s.DB, a.s.Audit, a.s.Clock)
}
