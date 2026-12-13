package store

import (
	"strings"
	"testing"
)

func TestUpgradePreservesExistingWorkerIdentitiesAndConstrainsBulkCodes(t *testing.T) {
	ctx := t.Context()
	db, err := OpenMigrationReference(ctx, 66, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr)
		VALUES('h','host.example.test','127.0.0.1','lab','original','pending',1,X'FF')`)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	q := db.SQL()
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_hosts WHERE id='h' AND fingerprint='original'
		AND state='pending' AND csr=X'FF' AND enrollment_method='' AND bulk_code_id IS NULL`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("changed existing identity after upgrade: count=%d, err=%v", n, err)
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO worker_bulk_codes(id,name,environment,digest,created_ms)
		VALUES('bc','Install','lab',?,1)`, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`UPDATE worker_hosts SET enrollment_method='bulk'`,
		`UPDATE worker_hosts SET enrollment_method='adoption', bulk_code_id='bc'`,
		`UPDATE worker_bulk_codes SET digest=NULL`,
		`UPDATE worker_bulk_codes SET revoked_ms=5`,
		`UPDATE worker_bulk_codes SET expires_ms=created_ms`,
		`UPDATE worker_bulk_codes SET uses=-1`,
	} {
		if _, err := q.ExecContext(ctx, query); err == nil {
			t.Errorf("accepted inconsistent state: %s", query)
		}
	}
	migrationFixtures(t, db, `UPDATE worker_hosts SET enrollment_method='bulk', bulk_code_id='bc';
		UPDATE worker_bulk_codes SET digest=NULL, revoked_ms=5`)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
}
