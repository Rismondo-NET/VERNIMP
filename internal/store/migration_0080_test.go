package store

import "testing"

func TestWindowsDestinationPolicyUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 79)
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,mode)
 VALUES('old','old.example.test','192.0.2.1','lab','fp1','active',1,X'01','deliver');
 INSERT INTO device_requests(id,host_id,destination,created_ms) VALUES('waiting','old','windows_store',1)`)
	if err := db.migrateThrough(ctx, 80, nil); err != nil {
		t.Fatal(err)
	}
	q := db.SQL()
	var choice string
	var disabled bool
	if err := q.QueryRowContext(ctx, `SELECT request_destination_choice,windows_destinations_disabled
 FROM worker_hosts CROSS JOIN access_policy WHERE id='old'`).Scan(&choice, &disabled); err != nil || choice != "inherit" || !disabled {
		t.Fatalf("upgrade changed defaults: %s %t %v", choice, disabled, err)
	}
	var n int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM device_requests JOIN worker_hosts ON worker_hosts.id=host_id
 WHERE mode='deliver' AND destination='windows_store' AND decision IS NULL`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("pending request or delivery mode lost: %d %v", n, err)
	}
	for _, bad := range []string{"UPDATE worker_hosts SET request_destination_choice='anything'", "UPDATE access_policy SET windows_destinations_disabled=2"} {
		if _, err := q.ExecContext(ctx, bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
