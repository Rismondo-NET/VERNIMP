package store

import (
	"context"
	"database/sql"
	"time"
)

// RevokeSplitCellDirectoryMCP is only for confirmed full loss of authority in
// this cell, never just a group change. The caller establishes that decision,
// fences admission and issuance, verifies file/schema and generation, and passes
// the role observed by LookupSplitCellDirectory in this same immediate writer.
// Pass authn.SourceDirectory and the injected Clock.Now(). The caller owns the
// audit and commit; roll back the whole transaction on any error.
func RevokeSplitCellDirectoryMCP(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string, fullWithdrawal bool, now time.Time) (int64, error) {
	if !fullWithdrawal || now.IsZero() || !b.valid(directorySource) {
		return 0, ErrConflict
	}
	lookup := b
	lookup.UserRole = ""
	projection, err := LookupSplitCellDirectory(ctx, tx, lookup, directorySource)
	if err != nil || projection.State != SplitCellDirectoryPresent || projection.UserRole != b.UserRole {
		return 0, ErrConflict
	}
	if plan, ok := SplitTablePlan("mcp_tokens"); !ok || plan != SplitKeepTenant || !inactiveCheck(ctx, tx, cellMCPSchema) {
		return 0, ErrConflict
	}
	before, ok := cellMCPCounts(ctx, tx, b.UserID, now)
	if !ok || ctx.Err() != nil {
		return 0, ErrConflict
	}
	if before.pending == 0 {
		return 0, nil
	}
	// The ordinary account revocation includes expired entries and excludes
	// rows created for someone else. No credential material is needed here.
	if RevokeUserMCPTokens(ctx, tx, b.UserID, now) != nil || !before.revoked(ctx, tx, b, now) {
		return 0, ErrConflict
	}
	return before.pending, nil
}

// The shared projection check already rejects TEMP objects and shadows of the
// FK pragmas. The unqualified UPDATE in RevokeUserMCPTokens must hit main.
const cellMCPSchema = `SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
		WHERE type='table' AND name='mcp_tokens' AND sql GLOB 'CREATE TABLE *')
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name COLLATE NOCASE='pragma_table_xinfo'
		OR (type='trigger' AND tbl_name COLLATE NOCASE='mcp_tokens'))
	AND (SELECT count(*)=13 AND max(hidden)=0 AND group_concat(name,',' ORDER BY cid)=
		'id,token_hash,name,user_id,created_by,created_ms,last_used_ms,expires_ms,revoked_ms,revoked_reason,global_role,team_grants,scopes'
		FROM main.pragma_table_xinfo('mcp_tokens','main'))
	AND (SELECT count(*)=2 AND count(DISTINCT "from") FILTER (WHERE "from" IN ('user_id','created_by')
		AND "table"='users' AND "to"='id' AND seq=0 AND on_update='NO ACTION' AND on_delete='NO ACTION')=2
		FROM main.pragma_foreign_key_list('mcp_tokens','main'))
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema m JOIN main.pragma_foreign_key_list(m.name,'main') f
		WHERE m.type='table' AND f."table" COLLATE NOCASE='mcp_tokens')
	AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check('mcp_tokens','main'))`

type cellMCPState struct {
	direct, changes, owned, pending, stamped int64
}

// Match the existing UPDATE's owner predicate, but reject any disagreement
// with the exact text key. A prior account revocation can have the same ms.
func cellMCPCounts(ctx context.Context, tx *sql.Tx, owner string, now time.Time) (cellMCPState, bool) {
	var s cellMCPState
	err := tx.QueryRowContext(ctx, `SELECT changes(),total_changes(),count(*),
		count(*) FILTER (WHERE revoked_ms IS NULL),
		count(*) FILTER (WHERE typeof(revoked_ms)='integer' AND revoked_ms=?2 AND revoked_reason COLLATE BINARY='account')
		FROM main.mcp_tokens WHERE user_id=?1 OR cast(user_id AS TEXT) COLLATE BINARY=?1
		HAVING count(*)=count(*) FILTER (WHERE typeof(user_id)='text' AND user_id COLLATE BINARY=?1
			AND (revoked_ms IS NOT NULL OR revoked_reason COLLATE BINARY=''))`, owner, Ms(now)).
		Scan(&s.direct, &s.changes, &s.owned, &s.pending, &s.stamped)
	return s, err == nil
}

func (before cellMCPState) revoked(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, now time.Time) bool {
	after, ok := cellMCPCounts(ctx, tx, b.UserID, now)
	if !ok || after.direct != before.pending || after.changes-before.changes != before.pending ||
		after.owned != before.owned || after.pending != 0 || after.stamped-before.stamped != before.pending {
		return false
	}
	_, _, bound := b.state(ctx, tx)
	return bound && ctx.Err() == nil
}
