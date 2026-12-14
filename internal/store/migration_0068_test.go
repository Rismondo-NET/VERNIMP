package store

import "testing"

// 0068 adds device requests next to existing hosts. An upgrade keeps every
// host as it was, and the table holds one pending request per host whose
// decision, time and decider are recorded together.
func TestDeviceRequestMigrationKeepsHostsAndConstrainsRequests(t *testing.T) {
	ctx := t.Context()
	db, err := OpenMigrationReference(ctx, 67, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,enrollment_method)
		VALUES('h','host.example.test','192.0.2.1','lab','original','active',1,X'FF',''),
		      ('p','prod.example.test','192.0.2.2','production','other','pending',2,X'EE','adoption')`)
	if err := db.migrateThrough(ctx, 68, nil); err != nil {
		t.Fatal(err)
	}
	q := db.SQL()
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_hosts WHERE (id='h' AND fingerprint='original' AND state='active' AND csr=X'FF' AND enrollment_method='')
		OR (id='p' AND fingerprint='other' AND state='pending' AND environment='production' AND enrollment_method='adoption')`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("the upgrade changed existing hosts: count=%d, err=%v", n, err)
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM device_requests`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the upgrade invented requests: count=%d, err=%v", n, err)
	}
	migrationFixtures(t, db, `INSERT INTO device_requests(id,host_id,destination,created_ms) VALUES('r1','h','auto',3)`)
	for _, query := range []string{
		`INSERT INTO device_requests(id,host_id,destination,created_ms) VALUES('r2','h','windows_store',4)`, // a second pending request
		`INSERT INTO device_requests(id,host_id,destination,created_ms) VALUES('r3','nobody','auto',4)`,     // no such host
		`UPDATE device_requests SET decision='approve' WHERE id='r1'`,                                       // without time and decider
		`UPDATE device_requests SET decision='approve',decided_ms=5 WHERE id='r1'`,                          // without decider
		`UPDATE device_requests SET decided_ms=5,decided_by='usr' WHERE id='r1'`,                            // without a decision
		`UPDATE device_requests SET decision='maybe',decided_ms=5,decided_by='usr' WHERE id='r1'`,           // unknown decision
	} {
		if _, err := q.ExecContext(ctx, query); err == nil {
			t.Errorf("accepted inconsistent state: %s", query)
		}
	}
	migrationFixtures(t, db, `UPDATE device_requests SET decision='decline',decided_ms=5,decided_by='usr' WHERE id='r1';
		INSERT INTO device_requests(id,host_id,destination,created_ms) VALUES('r4','h','windows_store',6)`)
	// The rest of the chain applies on top, and keeps the requests.
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM device_requests WHERE (id='r1' AND decision='decline' AND decided_by='usr')
		OR (id='r4' AND decision IS NULL)`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("later migrations lost device requests: count=%d, err=%v", n, err)
	}
}
