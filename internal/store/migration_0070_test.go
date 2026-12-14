package store

import "testing"

// 0070 adds the unassigned adoption marker and the reviewed address. An
// upgrade leaves every existing host assigned and without a reviewed address,
// and afterwards the schema refuses an unassigned host that is not a pending
// adoption request in the fail-closed production placeholder, and a reviewed
// address that is not the host's own address of an adopted host.
func TestUnassignedAdoptionMigrationKeepsHostsAndConstrainsTheMarkers(t *testing.T) {
	ctx := t.Context()
	db, err := OpenMigrationReference(ctx, 69, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	migrationFixtures(t, db, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,enrollment_method,mode)
		VALUES('code','code.example.test','192.0.2.1','lab','fp1','active',1,X'01','','deliver'),
		      ('adopted','adopted.example.test','192.0.2.2','production','fp2','active',2,X'02','adoption','inspect'),
		      ('waiting','waiting.example.test','192.0.2.3','production','fp3','pending',3,X'03','adoption','inspect'),
		      ('old','old.example.test','192.0.2.4','staging','fp4','revoked',4,X'04','','inspect')`)
	if err := db.migrateThrough(ctx, 70, nil); err != nil {
		t.Fatal(err)
	}
	q := db.SQL()
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_hosts WHERE environment_unassigned=0 AND reviewed_address=''`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("the upgrade marked existing hosts: %d of 4 unmarked, err=%v", n, err)
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_hosts WHERE
		(id='code' AND environment='lab' AND state='active' AND mode='deliver' AND address='192.0.2.1')
		OR (id='adopted' AND environment='production' AND state='active' AND mode='inspect')
		OR (id='waiting' AND environment='production' AND state='pending')
		OR (id='old' AND environment='staging' AND state='revoked')`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("the upgrade changed existing hosts: %d of 4 unchanged, err=%v", n, err)
	}

	for _, query := range []string{
		`UPDATE worker_hosts SET environment_unassigned=1 WHERE id='code'`,        // not an adoption request
		`UPDATE worker_hosts SET environment_unassigned=1 WHERE id='adopted'`,     // already active
		`UPDATE worker_hosts SET environment_unassigned=2 WHERE id='waiting'`,     // not a flag
		`UPDATE worker_hosts SET reviewed_address='192.0.2.1' WHERE id='code'`,    // not adopted
		`UPDATE worker_hosts SET reviewed_address='192.0.2.9' WHERE id='adopted'`, // not its address
	} {
		if _, err := q.ExecContext(ctx, query); err == nil {
			t.Errorf("accepted inconsistent state: %s", query)
		}
	}
	// A pending adoption request from an unassigned network: the placeholder
	// environment is production, and it cannot become active while unassigned.
	migrationFixtures(t, db, `UPDATE worker_hosts SET environment_unassigned=1 WHERE id='waiting'`)
	for _, query := range []string{
		`UPDATE worker_hosts SET state='active' WHERE id='waiting'`,
		`UPDATE worker_hosts SET environment='lab' WHERE id='waiting'`,
	} {
		if _, err := q.ExecContext(ctx, query); err == nil {
			t.Errorf("accepted inconsistent state: %s", query)
		}
	}
	// Adoption chooses the environment and records the reviewed address in
	// one statement, as the channel does; the address cannot drift from it.
	migrationFixtures(t, db, `UPDATE worker_hosts SET environment='lab',environment_unassigned=0,reviewed_address=address WHERE id='waiting';
		UPDATE worker_hosts SET state='active' WHERE id='waiting'`)
	if _, err := q.ExecContext(ctx, `UPDATE worker_hosts SET address='192.0.2.10' WHERE id='waiting'`); err == nil {
		t.Error("a reviewed host's address changed away from its reviewed address")
	}
	// The rest of the chain applies on top and keeps the association.
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_hosts WHERE id='waiting' AND reviewed_address='192.0.2.3'
		AND environment='lab' AND environment_unassigned=0 AND state='active'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("later migrations lost the reviewed association: count=%d, err=%v", n, err)
	}
}
