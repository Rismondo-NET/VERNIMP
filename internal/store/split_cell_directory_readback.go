package store

import (
	"context"
	"database/sql"
	"strings"
)

// CheckSplitCellDirectoryWithdrawal checks one disabled external projection,
// its empty group cache and absence of unrevoked owned MCP grants. Supply the
// independently recorded prior cell role and authn.SourceDirectory. The caller
// opens a fresh query-only reader after commit under the admission fence and
// verifies the file, schema and generation. A pinned snapshot cannot prove
// freshness. This checks neither approvals nor audit nor the cause of the state.
func CheckSplitCellDirectoryWithdrawal(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string) error {
	return checkCellDirectoryCleared(ctx, tx, b, directorySource, true)
}

// Require one exact projection in the specified state, without cached groups
// or open owned grants. Withdrawal and active reconciliation are disjoint.
func checkCellDirectoryCleared(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string, wantDisabled bool) error {
	if ctx == nil || !b.valid(directorySource) || !splitSourceReady(ctx, tx, "users", SplitUsers) {
		return ErrConflict
	}
	for _, table := range [...]string{"verified_team_groups", "mcp_tokens"} {
		if plan, ok := SplitTablePlan(table); !ok || plan != SplitKeepTenant {
			return ErrConflict
		}
	}
	if !cellWithdrawalReader(ctx, tx) {
		return ErrConflict
	}
	// As in LookupSplitCellDirectory, count even byte-equivalent malformed
	// candidates before requiring one exact row under both keys and raw flags.
	var candidates int64
	var role string
	var disabled bool
	if tx.QueryRowContext(ctx, cellDirectoryCandidates, b.PlatformInstanceID, b.TenantID, b.CellInstanceID,
		b.UserID, b.IDPTenant, b.IDPSubject).Scan(&candidates, &role, &disabled) != nil ||
		candidates != 1 || role != b.UserRole || disabled != wantDisabled {
		return ErrConflict
	}
	changes, groups, bound := b.state(ctx, tx)
	if !bound || changes != 0 || groups != 0 || !inactiveCheck(ctx, tx, cellWithdrawalGrants, b.UserID) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// OpenReadOnly need not enforce foreign keys; the shared schema checks inspect
// them directly. Reject a writer with preceding DML switched to query_only.
func cellWithdrawalReader(ctx context.Context, tx *sql.Tx) bool {
	var uncommitted, ignored, deferred bool
	if tx.QueryRowContext(ctx, `PRAGMA read_uncommitted`).Scan(&uncommitted) != nil || uncommitted ||
		tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignored) != nil || ignored ||
		tx.QueryRowContext(ctx, `PRAGMA defer_foreign_keys`).Scan(&deferred) != nil || deferred ||
		!inactiveCheck(ctx, tx, cellDirectorySchema) || !inactiveCheck(ctx, tx, cellMCPSchema) ||
		!inactiveCheck(ctx, tx, cellDisableSchema) || !splitUserTriggers(ctx, tx) {
		return false
	}
	// Match the writer's cache DDL without relaxing its writer-only gate.
	const prefix = "CREATE TABLE verified_team_groups ("
	body, err := migrationFS.ReadFile("migrations/0042_owner_teams.sql")
	_, tail, found := strings.Cut(strings.ReplaceAll(string(body), "\r\n", "\n"), prefix)
	definition, _, ended := strings.Cut(tail, ";")
	return err == nil && found && ended && inactiveCheck(ctx, tx, `SELECT replace(sql,char(13)||char(10),char(10))=?
		FROM main.sqlite_schema WHERE type='table' AND name='verified_team_groups'`, prefix+definition)
}

// Expiry is not revocation. Ownership, not creation, selects the grants.
// Refuse ambiguous storage rather than letting a byte-equivalent key escape.
const cellWithdrawalGrants = `SELECT NOT EXISTS(SELECT 1 FROM main.verified_team_groups
		WHERE cast(user_id AS TEXT) COLLATE BINARY=?1)
	AND NOT EXISTS(SELECT 1 FROM main.mcp_tokens
		WHERE (user_id=?1 OR cast(user_id AS TEXT) COLLATE BINARY=?1)
		AND (typeof(user_id)<>'text' OR user_id COLLATE BINARY<>?1 OR typeof(revoked_ms)<>'integer'))`
