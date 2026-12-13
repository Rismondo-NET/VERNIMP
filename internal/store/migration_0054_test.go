package store

import (
	"reflect"
	"testing"
)

func TestUpdatePolicyUpgradePreservesExistingEvidence(t *testing.T) {
	ctx := t.Context()
	db, err := OpenMigrationReference(ctx, 53, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	migrationFixtures(t, db, `
		INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms)
		VALUES('saved','example/repo','platform-update-token',1,X'01',X'02',11);
		UPDATE platform_updates SET token_id='saved',daily=0,checked_ms=123,next_ms=456,
			failure='update_check_failed',candidate='cached',request_id='update_old' WHERE one=1;`)
	const fields = "SELECT daily,token_id,checked_ms,next_ms,failure,candidate,request_id FROM platform_updates"
	before := readMigrationRows(t, db, fields)
	var first string
	for range 2 {
		if err := db.migrate(ctx); err != nil {
			t.Fatal(err)
		}
		var revision string
		if err := db.SQL().QueryRowContext(ctx, `SELECT policy_revision FROM platform_updates WHERE one=1`).Scan(&revision); err != nil ||
			revision == "" || first != "" && revision != first {
			t.Fatalf("missing or unstable policy revision: %v", err)
		}
		first = revision
		if !reflect.DeepEqual(before, readMigrationRows(t, db, fields)) {
			t.Fatal("the upgrade changed policy or check evidence")
		}
	}
}
