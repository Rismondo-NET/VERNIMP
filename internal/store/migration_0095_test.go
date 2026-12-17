package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func checkTableClasses(t *testing.T, db *DB) error {
	t.Helper()
	seen := map[string]bool{}
	for _, row := range readMigrationRows(t, db, `SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name`).rows {
		name := row[0].(string)
		switch tableClasses[name] {
		case platformOnly, tenantOnly, everyFile:
			seen[name] = true
		default:
			return fmt.Errorf("unclassified table %s", name)
		}
	}
	for name := range tableClasses {
		if !seen[name] {
			return fmt.Errorf("classified table %s is missing", name)
		}
	}
	return nil
}

func TestPlatformTableClasses(t *testing.T) {
	db := open(t)
	platformOK(t, checkTableClasses(t, db))
	migrationFixtures(t, db, `CREATE TABLE notification_unclassified(id INTEGER PRIMARY KEY)`)
	if err := checkTableClasses(t, db); err == nil || !strings.Contains(err.Error(), "notification_unclassified") {
		t.Fatalf("unclassified table escaped: %v", err)
	}
}

func TestPlatformSchemaUpgrade94(t *testing.T) {
	ctx := t.Context()
	old, err := OpenMigrationReference(ctx, 94, nil)
	platformOK(t, err)
	defer old.Close()
	migrationFixtures(t, old, `INSERT INTO instance VALUES(1,'inst_test',1);
		INSERT INTO users(id,username,password_hash,role,created_ms) VALUES('u','sample','','viewer',2);
		INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms,confirmed_ms,confirmed_role,renewal_confirm)
		VALUES('digest','u','csrf-digest',3,9,4,4,'viewer',1);
		INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
		VALUES(3,'u','example','sample','object','ok','{}','','head');
		INSERT INTO device_addresses VALUES('192.0.2.10','lab','allowed')`)
	path := filepath.Join(t.TempDir(), "upgrade.db")
	_, err = old.SQL().ExecContext(ctx, `VACUUM INTO ?`, path)
	platformOK(t, err)
	db, err := Open(ctx, path)
	platformOK(t, err)
	defer db.Close()
	latest, err := LatestSchemaVersion()
	platformOK(t, err)
	fresh, err := OpenMigrationReference(ctx, latest, nil)
	platformOK(t, err)
	defer fresh.Close()
	for _, d := range []*DB{fresh, db} {
		role, err := GetDatabaseRole(ctx, d.SQL())
		if err != nil || role != (DatabaseRole{Role: "combined"}) {
			t.Fatalf("role after migration: %+v, %v", role, err)
		}
		if version, err := SchemaVersion(ctx, d.SQL()); err != nil || version != latest || version < 102 {
			t.Fatalf("schema %d: %v", version, err)
		}
		if len(readMigrationRows(t, d, `PRAGMA foreign_key_check`).rows) != 0 {
			t.Fatal("foreign key violations")
		}
	}
	// Compare exactly the catalog fields used by backup.schemaObjects, including
	// implicit indexes, triggers and NULL definitions, not just table names.
	for _, query := range []string{`SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name`, `SELECT * FROM schema_migrations ORDER BY version`} {
		if !reflect.DeepEqual(readMigrationRows(t, fresh, query), readMigrationRows(t, db, query)) {
			t.Fatalf("fresh and upgraded differ: %s", query)
		}
	}
	for _, row := range readMigrationRows(t, old, `SELECT name FROM sqlite_schema WHERE type='table' AND name<>'schema_migrations'`).rows {
		table := row[0].(string)
		// Include WITHOUT ROWID tables; order on the original columns only.
		var order []string
		for i := range readMigrationRows(t, old, `PRAGMA table_info("`+table+`")`).rows {
			order = append(order, fmt.Sprint(i+1))
		}
		query := `SELECT * FROM "` + table + `" ORDER BY ` + strings.Join(order, ",")
		before := readMigrationRows(t, old, query)
		if table == "sessions" {
			before.columns = append(before.columns, "active_tenant_id")
			for i := range before.rows {
				before.rows[i] = append(before.rows[i], nil)
			}
		}
		if !reflect.DeepEqual(before, readMigrationRows(t, db, query)) {
			t.Errorf("upgrade changed %s data", table)
		}
	}
	if _, err := installedVersions(ctx, db.SQL(), 94); err == nil || !strings.Contains(err.Error(), "newer than this release (94)") {
		t.Fatalf("old release guard: %v", err)
	}
	platformOK(t, SetDatabaseRole(ctx, db.SQL(), DatabaseRole{Role: "combined"}, DatabaseRole{Role: "platform", Preparing: true}))
	platformOK(t, db.migrate(ctx))
	if role, err := GetDatabaseRole(ctx, db.SQL()); err != nil || !role.Preparing {
		t.Fatalf("second migration reset role: %v", err)
	}
	_, err = db.SQL().ExecContext(ctx, `INSERT INTO schema_migrations VALUES(?,'future',0)`, latest+1)
	platformOK(t, err)
	if future, err := Open(ctx, path); err == nil {
		future.Close()
		t.Fatal("opened a future schema")
	} else if !strings.Contains(err.Error(), "newer than this release") {
		t.Fatal(err)
	}
}

func TestDatabaseRoleLinks(t *testing.T) {
	ctx, q := t.Context(), open(t).SQL()
	combined := DatabaseRole{Role: "combined"}
	cell := DatabaseRole{Role: "tenant", TenantID: "cell", PlatformInstanceID: "inst"}
	for _, invalid := range []DatabaseRole{{Role: "tenant"}, {Role: "tenant", TenantID: "cell"}, {Role: "tenant", TenantID: "platform", PlatformInstanceID: "inst"}, {Role: "platform", Preparing: true, TenantID: "cell"}, {Role: "unknown"}} {
		platformRefused(t, SetDatabaseRole(ctx, q, combined, invalid))
	}
	platformOK(t, SetDatabaseRole(ctx, q, combined, cell))
	platformRefused(t, SetDatabaseRole(ctx, q, combined, cell))
	if got, err := GetDatabaseRole(ctx, q); err != nil || got != cell {
		t.Fatalf("cell link: %+v %v", got, err)
	}
	platformOK(t, SetDatabaseRole(ctx, q, cell, combined))
	preparing := DatabaseRole{Role: "platform", Preparing: true}
	platformOK(t, SetDatabaseRole(ctx, q, combined, preparing))
	platformOK(t, SetDatabaseRole(ctx, q, preparing, DatabaseRole{Role: "platform"}))
	_, err := q.ExecContext(ctx, `INSERT INTO database_role(singleton,role) VALUES(2,'combined')`)
	platformRefused(t, err)
	_, err = q.ExecContext(ctx, `DELETE FROM database_role`)
	platformOK(t, err)
	if _, err := GetDatabaseRole(ctx, q); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing role: %v", err)
	}
}
