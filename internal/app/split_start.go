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
		var history, register bool
		if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='schema_migrations'), EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='split_attempts')`).Scan(&history, &register) != nil {
			return tenancy.ErrUnavailable
		}
		if !history {
			if legacy && !register {
				return nil
			}
			return tenancy.ErrUnavailable
		}
		version, err := store.SchemaVersion(ctx, tx)
		if err != nil {
			return tenancy.ErrUnavailable
		}
		if legacy && version < 103 && !register {
			return nil
		}
		var empty bool
		if !register || version < 103 || tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM main.split_attempts)`).Scan(&empty) != nil || !empty {
			return tenancy.ErrUnavailable
		}
		return ctx.Err()
	})
}
