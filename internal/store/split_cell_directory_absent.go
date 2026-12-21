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
	return checkDirectoryAbsent(ctx, tx, b, directorySource, false)
}

// CheckConvertedCellDirectory verifies a converted platform identity in an
// added tenant. Its actions can leave historical references, but it must have
// neither a cell account nor independent credentials or local grants.
func CheckConvertedCellDirectory(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string) error {
	return checkDirectoryAbsent(ctx, tx, b, directorySource, true)
}

func checkDirectoryAbsent(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string, converted bool) error {
	if ctx == nil || b.UserRole != "" || !b.validIdentity(directorySource) || !splitSourceReady(ctx, tx, "users", SplitUsers) {
		return ErrConflict
	}
	if !splitSourceReady(ctx, tx, "verified_team_groups", SplitDiscard) || !splitSourceReady(ctx, tx, "mcp_tokens", SplitKeepTenant) {
		return ErrConflict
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
		ctx.Err() != nil {
		return ErrConflict
	}
	check := cellDirectoryNoReferences
	if converted {
		check = `SELECT NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main') WHERE parent='users' COLLATE NOCASE) AND ` + cellDirectoryNoAccessReferences
		if !inactiveCheck(ctx, tx, cellWithdrawalGrants, b.UserID) {
			return ErrConflict
		}
	}
	if !inactiveCheck(ctx, tx, check, b.UserID, b.IDPTenant, b.IDPSubject) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}
