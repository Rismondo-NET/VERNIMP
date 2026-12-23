package app

import (
	"context"
	"database/sql"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// Only the already verified original cell can carry a completed register.
// Check the reopened writer against the same physical file and audit tip.
func checkLinkedStart(ctx context.Context, db *store.DB, path string, role store.DatabaseRole, first *splitStartPair) error {
	if first == nil {
		return requireNoSplitAttempt(ctx, db, false)
	}
	if role.Role == "platform" || role.TenantID != first.tenant {
		if err := requireNoSplitAttempt(ctx, db, false); err != nil {
			return err
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !first.matches(path, info) {
		return tenancy.ErrUnavailable
	}
	want := first.expected.Cell
	if role.Role == "platform" {
		want = first.expected.Platform
	} else if role.TenantID != first.tenant {
		pin := first.pins()[path]
		if pin == nil || role != pin.role {
			return tenancy.ErrUnavailable
		}
		want = pin.head
	}
	return db.Tx(ctx, func(tx *sql.Tx) error {
		head, err := splitSnapshotHead(ctx, tx)
		if err != nil || head != want || !ownsPlatformTx(ctx, tx, path) {
			return tenancy.ErrUnavailable
		}
		return ctx.Err()
	})
}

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
