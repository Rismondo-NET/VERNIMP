package store

import (
	"context"
	"database/sql"
)

// CheckSplitCellDirectoryAbsent checks an independently expected absence in
// one linked cell. Pass an empty UserRole and authn.SourceDirectory. The caller
// must fence admission, verify file, schema and generation, and open a fresh
// query-only transaction after commit. A pinned snapshot can be stale. Never
// use this as a fallback for a failed withdrawal check on an expected account.
func CheckSplitCellDirectoryAbsent(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string) error {
	if ctx == nil || b.UserRole != "" || !b.validIdentity(directorySource) || !splitSourceReady(ctx, tx, "users", SplitUsers) {
		return ErrConflict
	}
	for _, table := range [...]string{"verified_team_groups", "mcp_tokens"} {
		if plan, ok := SplitTablePlan(table); !ok || plan != SplitKeepTenant {
			return ErrConflict
		}
	}
	if !cellWithdrawalReader(ctx, tx) || !inactiveCheck(ctx, tx, `SELECT total_changes()=0`) {
		return ErrConflict
	}
	// The lookup's HAVING clause must return a row for the expected cell.
	// Neither identity key may select even a disabled or malformed candidate.
	var matches int64
	var p SplitCellDirectoryProjection
	if tx.QueryRowContext(ctx, cellDirectoryCandidates, b.PlatformInstanceID, b.TenantID, b.CellInstanceID,
		b.UserID, b.IDPTenant, b.IDPSubject).Scan(&matches, &p.UserRole, &p.Disabled) != nil || matches != 0 ||
		!inactiveCheck(ctx, tx, cellDirectoryNoReferences, b.UserID, b.IDPTenant, b.IDPSubject) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}
