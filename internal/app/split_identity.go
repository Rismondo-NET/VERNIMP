package app

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The caller must finish the audit and witness
// before committing. This helper never activates a platform.
func assignSplitIdentity(ctx context.Context, source, tx *sql.Tx, order approval.SplitOrder, ref approval.SplitOrderRef, retained retainedSplitSecrets, ring *vault.Vault) error {
	i := order.Intent
	if i.IntentRef != ref.IntentRef || i.CellInstanceID == i.InstallationID ||
		order.Spent.Plan.CheckIntent(i, ref.Digest, ref.ChainHead) != nil ||
		splitrecovery.CheckMigratedCellInventory(ctx, tx) != nil || retained.check(ctx, tx, ring) != nil {
		return tenancy.ErrUnavailable
	}
	var created, before, after int64
	const original = `SELECT created_ms FROM main.instance WHERE id=1 AND instance_id=? COLLATE BINARY
		AND typeof(created_ms)='integer' AND (SELECT count(*) FROM main.instance)=1`
	const count = `SELECT total_changes() WHERE NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
		AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name COLLATE NOCASE IN ('instance','database_role'))
		AND (SELECT count(*) FROM main.database_role)=1`
	if source.QueryRowContext(ctx, original, i.InstallationID).Scan(&created) != nil ||
		tx.QueryRowContext(ctx, count).Scan(&before) != nil {
		return tenancy.ErrUnavailable
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.instance SET instance_id=? WHERE id=1 AND instance_id=? COLLATE BINARY AND created_ms=?`, i.CellInstanceID, i.InstallationID, created)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	want := store.DatabaseRole{Role: "tenant", TenantID: i.TenantID, PlatformInstanceID: i.InstallationID}
	if n, err := result.RowsAffected(); err != nil || n != 1 ||
		store.SetDatabaseRole(ctx, tx, store.DatabaseRole{Role: "combined"}, want) != nil ||
		tx.QueryRowContext(ctx, count).Scan(&after) != nil || after-before != 2 {
		return tenancy.ErrUnavailable
	}
	var got int64
	if role, err := store.GetDatabaseRole(ctx, tx); err != nil || role != want ||
		tx.QueryRowContext(ctx, original, i.CellInstanceID).Scan(&got) != nil || got != created ||
		store.CheckCellSecrets(ctx, tx, ring) != nil || retained.check(ctx, tx, ring) != nil ||
		splitrecovery.CheckMigratedCellInventory(ctx, tx) != nil {
		return tenancy.ErrUnavailable
	}
	return ctx.Err()
}
