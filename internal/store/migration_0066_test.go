package store

import "testing"

func TestAlertClearanceUpgradeAndEvidenceChanges(t *testing.T) {
	ctx := t.Context()
	db, err := OpenMigrationReference(ctx, 65, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	migrationFixtures(t, db, `
		INSERT INTO users(id,username,password_hash,role,created_ms) VALUES('u','reader','','viewer',1);
		INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms,closed_ms,renewal_evidence) VALUES
			('a','certificate','cert','expiring','open','Near expiry',1,2,NULL,'{"days":7}'),
			('b','certificate','cert','clock_skew','closed','Clock',1,3,3,'{}');`)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	q := db.SQL()
	revision := func() string {
		t.Helper()
		alerts, err := ListAlerts(ctx, q)
		if err != nil || len(alerts) != 2 || alerts[0].ID != "a" || alerts[0].State != "open" ||
			alerts[0].Message != "Near expiry" || alerts[1].ID != "b" || alerts[1].State != "closed" || Ms(alerts[1].Closed) != 3 {
			t.Fatalf("changed alert history: %+v %v", alerts, err)
		}
		return AlertRevision("u", alerts[0])
	}
	first := revision()
	if err := MarkAlertCleared(ctx, q, "u", "a", first); err != nil {
		t.Fatal(err)
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if cleared, err := ClearedAlerts(ctx, q, "u"); err != nil || len(cleared) != 1 || cleared["a"] != first {
		t.Fatalf("lost clearance on restart: %v", err)
	}
	for i, days := range []int{7, 6, 7} {
		if err := SetAlertEvidence(ctx, q, "certificate", "cert", "expiring", map[string]any{"days": days}); err != nil {
			t.Fatal(err)
		}
		if (revision() == first) != (i == 0) {
			t.Fatalf("unexpected clearance after updating evidence at step %d", i)
		}
	}
}
