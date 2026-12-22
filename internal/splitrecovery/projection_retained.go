package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CheckRetainedTenantTables compares the pinned combined reader to the
// transformed writer before the flip commits. Use the complete schema stream,
// including columns not exposed by application models. The caller separately
// authenticates the source, schema and the file-specific transformations.
// Approvals are included: admission recorded its own before this snapshot.
// No digest from this comparison is stored or accepted as a recovery proof.
func CheckRetainedTenantTables(ctx context.Context, source, writer *sql.Tx) error {
	if ctx == nil || ctx.Err() != nil || source == nil || writer == nil || source == writer {
		return errProjectionMAC
	}
	tables := combinedTables()
	for _, tx := range []*sql.Tx{source, writer} {
		var ok, readOnly bool
		const shape = `SELECT NOT EXISTS(SELECT 1 FROM temp.sqlite_schema)
			AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table')=?`
		if tx.QueryRowContext(ctx, "PRAGMA query_only").Scan(&readOnly) != nil || readOnly != (tx == source) ||
			tx.QueryRowContext(ctx, shape, len(tables)).Scan(&ok) != nil || !ok {
			return errProjectionMAC
		}
	}
	left, right := sha256.New(), sha256.New()
	for _, table := range tables {
		kind, ok := store.SplitTablePlan(table.name)
		if !ok {
			return errProjectionMAC
		}
		if carriedUnchanged(kind) && (!combinedTable(ctx, source, left, table) || !combinedTable(ctx, writer, right, table)) {
			return errProjectionMAC
		}
	}
	if !hmac.Equal(left.Sum(nil), right.Sum(nil)) || ctx.Err() != nil {
		return errProjectionMAC
	}
	return nil
}

// Everything the default tenant keeps as it is. The others are moved, freshly
// written, discarded or rewritten by their own checked step.
func carriedUnchanged(kind store.SplitDisposition) bool {
	switch kind {
	case store.SplitKeepTenant, store.SplitApprovals, store.SplitAlerts, store.SplitNotifications, store.SplitHeartbeat,
		store.SplitMetrics, store.SplitSetup, store.SplitAccessPolicy, store.SplitReleaseHalts:
		return true
	}
	return false
}
