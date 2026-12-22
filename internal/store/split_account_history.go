package store

import (
	"context"
	"database/sql"
)

// The platform has its own journal. Check its complete membership projection
// against the preparing actor and the initial tenant at both Q and A.
func splitPlatformAccounts(ctx context.Context, tx *sql.Tx, counts map[string]int) bool {
	var tenant, actor string
	var users, members int
	if tx.QueryRowContext(ctx, `SELECT object_id,actor,(SELECT count(*) FROM main.users),
 (SELECT count(*) FROM main.tenant_members) FROM main.audit_log WHERE seq=2 AND action='access.prepared'`).Scan(&tenant, &actor, &users, &members) != nil ||
		CheckAccountMigrationPlatform(ctx, tx, tenant, actor) != nil || !migrationCounts(ctx, tx, counts, true) {
		return false
	}
	counts["users"], counts["tenant_members"] = users, members
	return true
}
