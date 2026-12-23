package splitrecovery

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func cellInventoryDB(t *testing.T) *store.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fixture.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func cellInventoryTx(t *testing.T, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

func cellInventoryExec(t *testing.T, q store.Querier, statement string) {
	t.Helper()
	if _, err := q.ExecContext(t.Context(), statement); err != nil {
		t.Fatal(err)
	}
}

func checkCellInventory(t *testing.T, tx *sql.Tx, want bool) {
	t.Helper()
	changes := func() int64 {
		var n int64
		if err := tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := changes()
	err := CheckMigratedCellInventory(t.Context(), tx)
	if (err == nil) != want || (err != nil && err != errCellInventory) {
		t.Fatalf("unexpected inventory result, want success=%t", want)
	}
	if changes() != before {
		t.Fatal("inventory check changed rows")
	}
}

func TestCheckMigratedCellInventorySnapshots(t *testing.T) {
	ctx := t.Context()
	db := cellInventoryDB(t)
	reader, err := store.OpenReadOnly(ctx, db.Path())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	writer := cellInventoryTx(t, db.SQL())
	checkCellInventory(t, writer, false) // The migration seeds are still present.
	cellInventoryExec(t, writer, `DELETE FROM main.agent_console_address`)
	checkCellInventory(t, writer, false)
	cellInventoryExec(t, writer, `DELETE FROM main.server_settings`)
	checkCellInventory(t, writer, false)
	cellInventoryExec(t, writer, `DELETE FROM main.platform_updates;
		INSERT INTO main.users(id,username,password_hash,role,created_ms) VALUES
		('a','first','','admin',1),('b','second','','viewer',2)`)
	checkCellInventory(t, writer, true) // Uncommitted cleanup, still combined.
	old := cellInventoryTx(t, reader.SQL())
	checkCellInventory(t, old, false)
	if err := store.SetDatabaseRole(ctx, writer, store.DatabaseRole{Role: "combined"},
		store.DatabaseRole{Role: "tenant", TenantID: "fixture", PlatformInstanceID: "installation"}); err != nil {
		t.Fatal(err)
	}
	checkCellInventory(t, writer, true)
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	checkCellInventory(t, old, false)
	if err := old.Rollback(); err != nil {
		t.Fatal(err)
	}
	fresh := cellInventoryTx(t, reader.SQL())
	checkCellInventory(t, fresh, true)
	cellInventoryExec(t, db.SQL(), `INSERT INTO main.agent_console_address(singleton) VALUES(1)`)
	checkCellInventory(t, fresh, true)
	checkCellInventory(t, cellInventoryTx(t, reader.SQL()), false)
}

func TestCheckMigratedCellInventoryTables(t *testing.T) {
	// Derive the test set independently from the migrated schema and store plan.
	// Use isolated, names-only tables so even a single child row cannot fail
	// merely because of its FK or another forbidden row in its parent table.
	ctx := t.Context()
	rows, err := cellInventoryDB(t).SQL().QueryContext(ctx, `SELECT name FROM main.sqlite_schema WHERE type='table' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		plan, ok := store.SplitTablePlan(name)
		if !ok {
			t.Fatal("table has no split plan")
		}
		switch plan {
		case store.SplitMovePlatform, store.SplitDiscard, store.SplitNewPlatform, store.SplitRequireEmpty:
			tables = append(tables, name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(tables) != 29 { // Includes verified_team_groups, discarded with the other caches, server settings, tenant control and the shared console.
		t.Fatal("review the migrated cell table set")
	}
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tx := cellInventoryTx(t, db)
	for _, name := range tables {
		cellInventoryExec(t, tx, `CREATE TABLE main."`+name+`"(x)`)
	}
	checkCellInventory(t, tx, false) // Missing users, not an empty projection.
	cellInventoryExec(t, tx, `CREATE TABLE main.secrets(object_id,purpose);
		CREATE TABLE main.users(password_hash,directory_verified_ms); INSERT INTO main.users(password_hash) VALUES('')`)
	checkCellInventory(t, tx, true)
	for _, name := range tables {
		t.Run(name, func(t *testing.T) {
			cellInventoryExec(t, tx, `SAVEPOINT fixture; CREATE TEMP TABLE "`+name+`"(x); INSERT INTO main."`+name+`" VALUES(1)`)
			checkCellInventory(t, tx, false)
			cellInventoryExec(t, tx, `ROLLBACK TO fixture; RELEASE fixture`)
			checkCellInventory(t, tx, true)
		})
	}
	// The real schema forbids NULL. A malformed projection must still fail,
	// rather than disappearing from a password_hash<>'' predicate.
	cellInventoryExec(t, tx, `INSERT INTO main.users(password_hash) VALUES(NULL)`)
	checkCellInventory(t, tx, false)
	cellInventoryExec(t, tx, `DELETE FROM main.users WHERE password_hash IS NULL;
		CREATE TEMP TABLE sessions(x); INSERT INTO temp.sessions VALUES(1);
		CREATE TEMP TABLE users(password_hash); INSERT INTO temp.users VALUES('occupied')`)
	checkCellInventory(t, tx, true)
	cellInventoryExec(t, tx, `DELETE FROM temp.sessions; DROP TABLE main.sessions`)
	checkCellInventory(t, tx, false)
	cellInventoryExec(t, tx, `CREATE VIEW main.sessions AS SELECT 1 WHERE 0`)
	checkCellInventory(t, tx, false)
}

func TestCheckMigratedCellInventoryUsers(t *testing.T) {
	db := cellInventoryDB(t)
	cellInventoryExec(t, db.SQL(), `DELETE FROM main.agent_console_address; DELETE FROM main.server_settings; DELETE FROM main.platform_updates;
		INSERT INTO main.users(id,username,password_hash,role,created_ms) VALUES('a','first','','viewer',1)`)
	for name, value := range map[string]string{
		"nonempty": "hex(randomblob(16))", "space": "' '", "nul": "char(0)", "empty-blob": "zeroblob(0)",
	} {
		t.Run(name, func(t *testing.T) {
			tx := cellInventoryTx(t, db.SQL())
			cellInventoryExec(t, tx, `CREATE TEMP TABLE users(password_hash); INSERT INTO temp.users VALUES('')`)
			checkCellInventory(t, tx, true)
			cellInventoryExec(t, tx, `INSERT INTO main.users(id,username,password_hash,role,disabled,created_ms)
				VALUES('b','second',`+value+`,'viewer',1,2)`)
			checkCellInventory(t, tx, false)
		})
	}
}

func TestCheckMigratedCellInventoryForeignKeys(t *testing.T) {
	tx := cellInventoryTx(t, cellInventoryDB(t).SQL())
	cellInventoryExec(t, tx, `DELETE FROM main.agent_console_address; DELETE FROM main.server_settings; DELETE FROM main.platform_updates;
		CREATE TEMP TABLE team_member_sources(x); PRAGMA defer_foreign_keys=ON`)
	checkCellInventory(t, tx, true)
	cellInventoryExec(t, tx, `INSERT INTO main.team_member_sources VALUES('team','local','fixture','read')`)
	checkCellInventory(t, tx, false)
	cellInventoryExec(t, tx, `INSERT INTO main.teams(id,name) VALUES('team','fixture')`)
	checkCellInventory(t, tx, true)
}

func TestCheckMigratedCellInventoryUnavailable(t *testing.T) {
	ctx := t.Context()
	tx := cellInventoryTx(t, cellInventoryDB(t).SQL())
	cellInventoryExec(t, tx, `DELETE FROM main.agent_console_address; DELETE FROM main.server_settings; DELETE FROM main.platform_updates`)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if CheckMigratedCellInventory(ctx, nil) != errCellInventory || CheckMigratedCellInventory(cancelled, tx) != errCellInventory {
		t.Fatal("accepted missing transaction or cancelled check")
	}
	checkCellInventory(t, tx, true)
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if CheckMigratedCellInventory(ctx, tx) != errCellInventory {
		t.Fatal("accepted closed transaction")
	}
}
