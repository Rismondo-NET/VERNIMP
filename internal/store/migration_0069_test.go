package store

import "testing"

func TestBulkCodeDeletionMigrationKeepsExistingDevices(t *testing.T) {
	ctx := t.Context()
	db, err := OpenMigrationReference(ctx, 68, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	migrationFixtures(t, db, `
		INSERT INTO worker_bulk_codes(id,name,environment,created_ms,digest,revoked_ms,uses) VALUES
			('one','Rollout','lab',1,lower(hex(randomblob(32))),NULL,1),
			('two','Rollout','lab',1,NULL,4,0);
		INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,enrollment_method,bulk_code_id)
			VALUES('device','agent.example.test','192.0.2.1','lab',lower(hex(randomblob(32))),'pending',2,X'','bulk','one');`)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var linked int
	if err := db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM worker_hosts h JOIN worker_bulk_codes b ON h.bulk_code_id=b.id
			WHERE h.id='device' AND b.id='one' AND b.uses=1 AND b.digest IS NOT NULL AND b.deleted_ms IS NULL`).Scan(&linked); err != nil || linked != 1 {
		t.Fatalf("lost existing code or association: count=%d, error=%v", linked, err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE worker_bulk_codes SET deleted_ms=5 WHERE id='one'`); err == nil {
		t.Fatal("could mark a usable code as deleted")
	}
	migrationFixtures(t, db, `UPDATE worker_bulk_codes SET deleted_ms=5 WHERE id='two'`)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var revoked, deleted int64
	if err := db.SQL().QueryRowContext(ctx, `SELECT revoked_ms,deleted_ms FROM worker_bulk_codes WHERE id='two' AND digest IS NULL`).Scan(&revoked, &deleted); err != nil || revoked != 4 || deleted != 5 {
		t.Fatalf("revocation or deletion did not survive re-open: %d %d %v", revoked, deleted, err)
	}
}
