package store

import "testing"

func TestRevokeSplitCellDirectoryConnection(t *testing.T) {
	for name, setup := range map[string]string{
		"deferred":       `PRAGMA defer_foreign_keys=ON`,
		"query-only":     `PRAGMA query_only=ON`,
		"checks-off":     `PRAGMA ignore_check_constraints=ON`,
		"temp-shadow":    `CREATE TEMP TABLE verified_team_groups(v)`,
		"temp-trigger":   `CREATE TEMP TRIGGER fixture AFTER DELETE ON main.verified_team_groups BEGIN SELECT 1; END`,
		"temp-unrelated": `CREATE TEMP TABLE unrelated(v)`,
	} {
		t.Run(name, func(t *testing.T) {
			b := cellDirectoryBinding("viewer")
			db, other := cellDirectoryFixture(t, b, false)
			// Begin the immediate transaction before making it query-only.
			tx := inventoryTx(t, db.SQL())
			_, err := tx.ExecContext(t.Context(), setup)
			platformOK(t, err)
			refuseCellDirectory(t, tx, b, cellTestDirectory)
			checkCellLookup(t, tx, missingCellIdentity(b), SplitCellDirectoryProjection{})
			platformOK(t, tx.Rollback())
			checkCellDirectory(t, splitUsersReader(t, db), b, other, false, 2)
		})
	}
	t.Run("fk-off", func(t *testing.T) {
		b := cellDirectoryBinding("viewer")
		db, _ := cellDirectoryFixture(t, b, false)
		db.SQL().SetMaxOpenConns(1)
		migrationFixtures(t, db, `PRAGMA foreign_keys=OFF`)
		tx := inventoryTx(t, db.SQL())
		refuseCellDirectory(t, tx, b, cellTestDirectory)
		checkCellLookup(t, tx, missingCellIdentity(b), SplitCellDirectoryProjection{})
	})
}

func TestRevokeSplitCellDirectoryReadOnlyFile(t *testing.T) {
	// A mode=ro fixture can pass the SQL preconditions but not the DELETE.
	// This exercises an actual statement error through the public entry point.
	ctx, b := t.Context(), cellDirectoryBinding("viewer")
	db, other := cellDirectoryFixture(t, b, false)
	ro, err := OpenReadOnly(ctx, db.Path())
	platformOK(t, err)
	t.Cleanup(func() { _ = ro.Close() })
	ro.SQL().SetMaxOpenConns(1)
	migrationFixtures(t, ro, `PRAGMA foreign_keys=ON; PRAGMA query_only=OFF`)
	tx := inventoryTx(t, ro.SQL())
	if _, count, ok := b.state(ctx, tx); !ok || count != 2 || !cellDirectoryWriter(ctx, tx) {
		t.Fatal("fixture did not reach write boundary")
	}
	refuseCellDirectory(t, tx, b, cellTestDirectory)
	platformOK(t, tx.Rollback())
	checkCellDirectory(t, splitUsersReader(t, db), b, other, false, 2)
}

// The public preflight rejects triggers. Also test the private write and
// readback in isolation, with a rollback after every provisional change.
func TestRevokeSplitCellDirectoryWriteFault(t *testing.T) {
	for _, tc := range []struct {
		name, fault string
		changes     int64
	}{
		{"abort", `CREATE TRIGGER fault BEFORE DELETE ON verified_team_groups BEGIN SELECT RAISE(ABORT,'fixture'); END`, 0},
		{"ignore-one", `CREATE TRIGGER fault BEFORE DELETE ON verified_team_groups WHEN OLD.principal='` + directoryGroup + `'
			BEGIN SELECT RAISE(IGNORE); END`, 1},
		{"other-user", `CREATE TRIGGER fault AFTER DELETE ON verified_team_groups WHEN OLD.principal='` + directoryGroup + `'
			BEGIN DELETE FROM verified_team_groups WHERE user_id<>OLD.user_id; END`, 3},
		{"restored", `CREATE TRIGGER fault AFTER DELETE ON verified_team_groups BEGIN
			INSERT INTO verified_team_groups VALUES(OLD.user_id,OLD.source,OLD.principal); END`, 4},
		{"readback", `UPDATE users SET role='operator' WHERE username='fixture:first'`, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, b := t.Context(), cellDirectoryBinding("viewer")
			db, other := cellDirectoryFixture(t, b, false)
			tx := inventoryTx(t, db.SQL())
			_, err := tx.ExecContext(ctx, tc.fault)
			platformOK(t, err)
			refuseCellDirectory(t, tx, b, cellTestDirectory)
			before := transientChanges(t, tx)
			if b.remove(ctx, tx, before, 2) || transientChanges(t, tx)-before != tc.changes {
				t.Fatal("injected write fault did not reach expected refusal")
			}
			platformOK(t, tx.Rollback())
			checkCellDirectory(t, splitUsersReader(t, db), b, other, false, 2)
		})
	}
}

func TestRevokeSplitCellDirectoryLiveCeiling(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding("operator")
	db, other := cellDirectoryFixture(t, b, false)
	tx := inventoryTx(t, db.SQL())
	// A saved ceiling is not a credential. No token is created or used here.
	saved := JSONString([]TeamGrant{{TeamID: "manage", Access: "read"}})
	check := func(user string, want int) {
		t.Helper()
		got, err := effectiveMCPTeams(ctx, tx, User{ID: user}, saved)
		if err != nil || len(got) != want || want == 1 && got[0] != (TeamGrant{TeamID: "manage", Access: "read"}) {
			t.Fatal("unexpected live intersection with saved team ceiling")
		}
	}
	check(b.UserID, 1)
	check(other, 1)
	revokeCellDirectory(t, tx, b, 2)
	check(b.UserID, 0)
	check(other, 1)
}
