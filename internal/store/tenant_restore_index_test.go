package store

import (
	"strings"
	"testing"
)

// The tenant check in deploy.fromArchive runs before every selection write,
// including on installations with no restores in the audit log.
const tenantRestoreQuery = `SELECT COALESCE(max(seq),0) FROM audit_log
	WHERE action='tenant.restored' AND object_type='tenant' AND actor='system'`

func TestTenantRestoreUsesPartialIndex(t *testing.T) {
	db := open(t)
	var id, parent, unused int
	var plan string
	if err := db.SQL().QueryRowContext(t.Context(), "EXPLAIN QUERY PLAN "+tenantRestoreQuery).Scan(&id, &parent, &unused, &plan); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan, "INDEX audit_tenant_restore_history") {
		t.Fatalf("tenant restore plan: %s", plan)
	}
}
