package app

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// Ordinary startup has no offline coordinator proof. Even a terminal row
// cannot authorize it: the final external anchor may still be outstanding.
// Permit ordinary upgrades from before 0103, not a missing current register.
func requireNoSplitAttempt(ctx context.Context, db *store.DB, legacy bool) error {
	return db.Tx(ctx, func(tx *sql.Tx) error {
		if store.CheckNoSplitAttempt(ctx, tx, legacy) != nil {
			return tenancy.ErrUnavailable
		}
		return nil
	})
}
