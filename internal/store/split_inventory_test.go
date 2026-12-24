package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"
)

func inventoryTx(t *testing.T, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	platformOK(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

func TestCheckSplitInventoryReadOnly(t *testing.T) {
	ctx := t.Context()
	db := open(t)
	migrationFixtures(t, db, `INSERT INTO ldap_sign_in(id,version,config,active,session_minutes) VALUES(1,1,'{}',0,60)`)
	ro, err := OpenReadOnly(ctx, db.Path())
	platformOK(t, err)
	t.Cleanup(func() { _ = ro.Close() })
	tx := inventoryTx(t, ro.SQL())
	platformOK(t, CheckSplitInventory(ctx, tx))

	// The caller retains its original snapshot. Only a new reader sees the row.
	migrationFixtures(t, db, `INSERT INTO tenant_role_mappings VALUES('platform',NULL,'ldap','group','g','g','admin',1)`)
	platformOK(t, CheckSplitInventory(ctx, tx))
	platformOK(t, tx.Rollback())
	if CheckSplitInventory(ctx, inventoryTx(t, ro.SQL())) == nil {
		t.Fatal("accepted an existing platform mapping")
	}
}

func TestCheckSplitInventoryMain(t *testing.T) {
	for _, tc := range []struct {
		name, setup string
		accept      bool
	}{
		{"extra", `CREATE TABLE main.unplanned_fixture(x)`, false},
		{"replaced", `ALTER TABLE main.tenant_networks RENAME TO unplanned_fixture`, false},
		{"missing", `DROP TABLE main.tenant_networks`, false},
		{"view", `DROP TABLE main.tenant_networks; CREATE VIEW main.tenant_networks AS SELECT 1 WHERE 0`, false},
		{"shadow-missing", `DROP TABLE main.tenant_networks; CREATE TEMP TABLE tenant_networks(x)`, false},
		{"shadow-occupied", `INSERT INTO main.backup_sets VALUES('s','complete',1,1); CREATE TEMP TABLE backup_sets(x)`, false},
		{"other-schemas", `CREATE TEMP TABLE tenant_role_mappings(x); INSERT INTO temp.tenant_role_mappings VALUES(1);
			ATTACH ':memory:' AS other; CREATE TABLE other.unplanned_fixture(x)`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := inventoryTx(t, open(t).SQL())
			_, err := tx.ExecContext(t.Context(), tc.setup)
			platformOK(t, err)
			err = CheckSplitInventory(t.Context(), tx)
			if (err == nil) != tc.accept {
				t.Fatalf("accept = %t, want %t", err == nil, tc.accept)
			}
			if err != nil && strings.Contains(err.Error(), "unplanned_fixture") {
				t.Fatal("schema input in error")
			}
		})
	}
}

func TestSplitProfileTables(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := sql.Open("sqlite", ":memory:")
	platformOK(t, err)
	t.Cleanup(func() { _ = db.Close() })
	tx := inventoryTx(t, db)
	for name := range tableClasses {
		if name != "sqlite_sequence" {
			_, err := tx.ExecContext(ctx, `CREATE TABLE main."`+name+`"(x)`)
			platformOK(t, err)
		}
	}
	exec := func(statement string) {
		t.Helper()
		_, err := tx.ExecContext(ctx, statement)
		platformOK(t, err)
	}
	check := func(want bool) {
		t.Helper()
		got := splitProfileTables(ctx, tx, func(name string) (int, bool) {
			switch name {
			case "users":
				return 2, true
			case "audit_log":
				return 1, true
			case "sqlite_sequence", "schema_migrations":
				return 0, false
			}
			return 0, true
		})
		if got != want {
			t.Fatalf("profile accepted = %t, want %t", got, want)
		}
	}
	exec(`CREATE TABLE counter(id INTEGER PRIMARY KEY AUTOINCREMENT); DROP TABLE counter;
		INSERT INTO main.users VALUES(1),(2); INSERT INTO main.audit_log VALUES(1);
		CREATE TEMP TABLE users(x); CREATE TEMP TABLE teams(x); INSERT INTO temp.teams VALUES(1)`)
	check(true)
	for _, drift := range []string{
		`INSERT INTO main.teams VALUES(1)`,
		`DELETE FROM main.users WHERE x=2; INSERT INTO main.audit_log VALUES(2)`,
		`DROP TABLE main.schema_migrations; CREATE TABLE main.SCHEMA_MIGRATIONS(x)`,
		`DROP TABLE main.teams; CREATE VIEW main.teams AS SELECT 1 WHERE 0; CREATE TABLE unexpected(x)`,
	} {
		exec("SAVEPOINT drift")
		exec(drift)
		check(false)
		exec("ROLLBACK TO drift; RELEASE drift")
		check(true)
	}
}

func TestCheckSplitInventorySequence(t *testing.T) {
	// A names-only fixture isolates sqlite_sequence without editing SQLite's catalog.
	db, err := sql.Open("sqlite", ":memory:")
	platformOK(t, err)
	t.Cleanup(func() { _ = db.Close() })
	tx := inventoryTx(t, db)
	for name := range tableClasses {
		if name != "sqlite_sequence" {
			_, err := tx.ExecContext(t.Context(), `CREATE TABLE "`+name+`"(x)`)
			platformOK(t, err)
		}
	}
	if CheckSplitInventory(t.Context(), tx) == nil {
		t.Fatal("accepted missing sqlite_sequence")
	}
	_, err = tx.ExecContext(t.Context(), `CREATE TABLE counter(id INTEGER PRIMARY KEY AUTOINCREMENT); DROP TABLE counter`)
	platformOK(t, err)
	platformOK(t, CheckSplitInventory(t.Context(), tx))
}

func TestCheckSplitInventoryOccupied(t *testing.T) {
	db := open(t)
	for name, values := range map[string]string{
		"tenants":                 `(id,state,is_default,generation,schema_version,created_ms,state_ms) VALUES('gone','deleted',0,1,1,1,1)`,
		"tenant_keys":             `VALUES('t',1,1,zeroblob(60),zeroblob(60),'active',1,NULL)`,
		"tenant_members":          `VALUES('u','platform',NULL,'admin',1)`,
		"tenant_role_mappings":    `VALUES('platform',NULL,'ldap','group','g','g','admin',1)`,
		"tenant_routes":           `VALUES('agent_host',zeroblob(32),'t',1)`,
		"tenant_networks":         `VALUES('t','staging','device','192.0.2.0/24',1)`,
		"device_claims":           `VALUES(zeroblob(32),'t',1)`,
		"console_permits":         `VALUES('t','b','c','','u',1)`,
		"console_keys":            `VALUES('t','f','k',1,1)`,
		"listener_names":          `VALUES('t','a.example.test',0,'allowed','[]','u',1)`,
		"shared_console_adoption": `VALUES(1,1)`,
		"backup_sets":             `VALUES('s','complete',1,1)`,
		"backup_set_members":      `VALUES('s','platform',NULL,'pending',NULL,NULL,NULL)`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := inventoryTx(t, db.SQL())
			// Isolate each child without also populating a forbidden parent.
			// These synthetic transactions always roll back.
			_, err := tx.ExecContext(t.Context(), `PRAGMA defer_foreign_keys=ON`)
			platformOK(t, err)
			platformOK(t, CheckSplitInventory(t.Context(), tx))
			_, err = tx.ExecContext(t.Context(), `INSERT INTO main."`+name+`" `+values)
			platformOK(t, err)
			if CheckSplitInventory(t.Context(), tx) == nil {
				t.Fatal("accepted nonempty split table")
			}
		})
	}
}

// Cached directory groups of a combined installation are discarded, but a new
// platform or a tenant never starts with any.
func TestCheckSplitInventoryGroups(t *testing.T) {
	tx := inventoryTx(t, open(t).SQL())
	exec := func(query string) {
		t.Helper()
		_, err := tx.ExecContext(t.Context(), query)
		platformOK(t, err)
	}
	exec(`PRAGMA defer_foreign_keys=ON; INSERT INTO main.platform_verified_groups VALUES('u','entra','group','g',1)`)
	platformOK(t, CheckSplitInventory(t.Context(), tx))
	exec(`UPDATE main.database_role SET role='platform',preparing=1`)
	if CheckSplitInventory(t.Context(), tx) == nil {
		t.Fatal("a platform kept cached groups")
	}
}

func TestCheckSplitInventoryUnavailable(t *testing.T) {
	ctx := t.Context()
	unreachable := func(string) (int, bool) {
		t.Fatal("profile accessed with an unavailable snapshot")
		return 0, false
	}
	if CheckSplitInventory(ctx, nil) == nil || splitProfileTables(ctx, nil, unreachable) {
		t.Fatal("accepted nil transaction")
	}
	tx := inventoryTx(t, open(t).SQL())
	if !splitProfileTables(ctx, tx, func(string) (int, bool) { return 0, false }) {
		t.Fatal("valid snapshot refused")
	}
	if CheckSplitInventory(nil, tx) == nil || splitProfileTables(nil, tx, unreachable) {
		t.Fatal("accepted nil context")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if CheckSplitInventory(cancelled, tx) == nil || splitProfileTables(cancelled, tx, unreachable) {
		t.Fatal("accepted cancelled context")
	}
	platformOK(t, tx.Rollback())
	if CheckSplitInventory(ctx, tx) == nil || splitProfileTables(ctx, tx, unreachable) {
		t.Fatal("accepted closed transaction")
	}
}
