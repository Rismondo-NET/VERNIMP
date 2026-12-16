package store

import (
	"errors"
	"testing"
)

func TestDeviceProposalMigrationPreservesLegacyRequest(t *testing.T) {
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 82)
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr)
 VALUES('old','old.example.test','192.0.2.1','lab','fp1','active',1,X'01');
 INSERT INTO device_requests(id,host_id,destination,created_ms) VALUES('waiting','old','iis',1)`)
	if err := db.migrateThrough(ctx, 83, nil); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM device_requests r LEFT JOIN device_request_proposals p ON p.request_id=r.id
 WHERE r.id='waiting' AND r.destination='iis' AND r.decision IS NULL AND p.request_id IS NULL`).Scan(&n); err != nil || n != 1 {
		t.Fatal("changed legacy request", err)
	}
	var cause interface{ Code() int }
	_, err := db.SQL().ExecContext(ctx, `INSERT INTO device_request_proposals VALUES('waiting','unknown','renewal',lower(hex(zeroblob(32))))`)
	if !errors.As(err, &cause) || cause.Code() != 787 { // SQLITE_CONSTRAINT_FOREIGNKEY
		t.Fatalf("expected a foreign key error for missing observation, got %v", err)
	}
}
