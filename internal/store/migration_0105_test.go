package store

import "testing"

func TestRetentionMigrationRemovesDeletedCodesNoHostUsed(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 103)
	defer db.Close()
	migrationFixtures(t, db, `
		INSERT INTO worker_bulk_codes(id,name,environment,created_ms,digest,revoked_ms,deleted_ms,uses) VALUES
			('live','Rollout','lab',1,lower(hex(randomblob(32))),NULL,NULL,0),
			('revoked','Rollout','lab',1,NULL,4,NULL,0),
			('deleted-unused','Rollout','lab',1,NULL,4,5,0),
			('deleted-used','Rollout','lab',1,NULL,4,5,1);
		INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,enrollment_method,bulk_code_id)
			VALUES('device','agent.example.test','192.0.2.1','lab',lower(hex(randomblob(32))),'revoked',2,X'','bulk','deleted-used');`)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var left string
	if err := db.SQL().QueryRowContext(ctx, `SELECT group_concat(id,' ') FROM (SELECT id FROM worker_bulk_codes ORDER BY id)`).Scan(&left); err != nil || left != "deleted-used live revoked" {
		t.Fatalf("codes after the upgrade: %q, %v", left, err)
	}
	// A host is not deleted by the upgrade, and only a removed one without a
	// connection can be marked.
	q := db.SQL()
	var listed int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM worker_hosts WHERE deleted_ms IS NULL`).Scan(&listed); err != nil || listed != 1 {
		t.Fatalf("hosts after the upgrade: %d, %v", listed, err)
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,deleted_ms)
		VALUES('live','live.example.test','192.0.2.2','lab',lower(hex(randomblob(32))),'active',2,X'',3)`); err == nil {
		t.Fatal("an active host was marked deleted")
	}
	if _, err := q.ExecContext(ctx, `UPDATE worker_hosts SET deleted_ms=3 WHERE id='device'`); err != nil {
		t.Fatal(err)
	}
	// Only keys of lab and staging and finished checks have a period. The server
	// plans the first pass itself, later.
	var policy string
	if err := q.QueryRowContext(ctx, `SELECT json_array(retention_lab_key_days,retention_lab_record_days,retention_staging_key_days,retention_staging_record_days,
		retention_production_key_days,retention_production_record_days,history_days,retention_next_ms,history_next_ms) FROM policy WHERE id=1`).Scan(&policy); err != nil ||
		policy != "[90,null,90,null,null,null,90,null,null]" {
		t.Fatalf("cleanup after the upgrade: %s, %v", policy, err)
	}
	for _, change := range []string{"retention_lab_key_days=0", "retention_lab_key_days=36501", "retention_lab_record_days=89", "retention_lab_record_days=36501",
		"retention_lab_key_days=NULL,retention_lab_record_days=100", "retention_staging_record_days=89", "retention_production_record_days=100",
		"retention_production_key_days=30,retention_production_record_days=29", "history_days=6", "history_days=36501"} {
		if _, err := q.ExecContext(ctx, `UPDATE policy SET `+change+` WHERE id=1`); err == nil {
			t.Errorf("accepted %s", change)
		}
	}
	for _, change := range []string{"retention_lab_key_days=NULL", "retention_lab_key_days=1,retention_lab_record_days=36500",
		"retention_production_key_days=30,retention_production_record_days=30", "history_days=NULL"} {
		if _, err := q.ExecContext(ctx, `UPDATE policy SET `+change+` WHERE id=1`); err != nil {
			t.Errorf("refused %s: %v", change, err)
		}
	}
}
