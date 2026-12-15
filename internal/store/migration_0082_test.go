package store

import "testing"

func TestWindowsDestinationGroupUpgrade(t *testing.T) {
	ctx := t.Context()
	db := openReferenceAt(t, ctx, 81)
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,mode,request_destination_choice)
 VALUES('old','old.example.test','192.0.2.1','lab','fp1','active',1,X'01','deliver','inherit'),
 ('other','other.example.test','192.0.2.2','lab','fp2','active',1,X'02','inspect','host');
 INSERT INTO device_requests(id,host_id,destination,created_ms) VALUES('waiting','old','windows_store',1)`)
	if err := db.migrateThrough(ctx, 82, nil); err != nil {
		t.Fatal(err)
	}
	q := db.SQL()
	for id, choice := range map[string]string{"old": "inherit", "other": "host"} {
		p, err := GetWindowsDestinationPolicy(ctx, q, id)
		if err != nil || p.Choice != choice || p.Default != "admin" || p.GroupID != "" || p.AllowsSuggestion() != (choice == "host") {
			t.Fatalf("changed policy on upgrade: %+v %v", p, err)
		}
	}
	var n int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM device_requests JOIN worker_hosts ON worker_hosts.id=host_id
 WHERE mode='deliver' AND destination='windows_store' AND decision IS NULL`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("lost pending request or mode: %d %v", n, err)
	}
	for _, bad := range []string{"UPDATE worker_hosts SET destination_group_id='missing'", "INSERT INTO windows_destination_groups VALUES('g','Group','invalid')"} {
		if _, err := q.ExecContext(ctx, bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
