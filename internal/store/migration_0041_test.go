package store

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestRecentConfirmationMigrationFillsGapsBefore0041(t *testing.T) {
	ctx := t.Context()
	migrations, err := migrationList()
	if err != nil {
		t.Fatal(err)
	}
	installed := make(map[int]string)
	for _, m := range migrations {
		if m.version <= 38 && m.version != 31 && m.version != 34 && m.version != 35 {
			installed[m.version] = m.name
		}
	}
	ref, err := OpenMigrationReference(ctx, 38, installed)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ref.Close() })
	if version, err := SchemaVersion(ctx, ref.SQL()); err != nil || version != 38 {
		t.Fatalf("expected the reference to start at schema 0038, got %d: %v", version, err)
	}
	if _, err := ref.SQL().ExecContext(ctx, `INSERT INTO users (id, username, password_hash, role, created_ms)
		VALUES ('usr_fixture','admin','','admin',1);
		INSERT INTO sessions (id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms)
		VALUES ('fixture','usr_fixture','fixture',1,100,1);`); err != nil {
		t.Fatal(err)
	}
	if _, err := ref.SQL().ExecContext(ctx, `CREATE TABLE test_applied (version INTEGER);
		CREATE TRIGGER test_migration_order AFTER INSERT ON schema_migrations
		BEGIN INSERT INTO test_applied VALUES (NEW.version); END;`); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "schema-0038.db")
	if _, err := ref.SQL().ExecContext(ctx, `VACUUM INTO ?`, path); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rows, err := db.SQL().QueryContext(ctx, `SELECT version FROM test_applied WHERE version IN (31,34,35,38,41) ORDER BY rowid`)
	if err != nil {
		t.Fatal(err)
	}
	var applied []int
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			t.Fatal(err)
		}
		applied = append(applied, version)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(applied, []int{31, 34, 35, 41}) {
		t.Fatalf("expected gaps 0031, 0034 and 0035 followed by 0041 on schema 0038, got %v", applied)
	}
	var matches int
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE id_hash='fixture'
		AND expires_ms=100 AND confirmed_ms IS NULL AND confirmed_method='' AND confirmed_role=''`).Scan(&matches); err != nil || matches != 1 {
		t.Fatalf("expected the previous session without a confirmation window, got %d matches: %v", matches, err)
	}
}
