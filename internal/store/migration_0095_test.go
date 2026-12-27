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
	// Team facts are tenant data even though their only FK is to users.
	if tableClasses["verified_team_groups"] != tenantOnly {
		t.Error("team verification belongs to the tenant")
	}
	for child, class := range tableClasses {
		if class == tenantOnly {
			continue
		}
		for _, fk := range readMigrationRows(t, db, `PRAGMA foreign_key_list("`+child+`")`).rows {
			parent := strings.ToLower(fk[2].(string))
			if tableClasses[parent] == tenantOnly {
				t.Errorf("%s.%s references tenant-only table %s", child, fk[3], parent)
			}
		}
	}
	migrationFixtures(t, db, `CREATE TABLE notification_unclassified(id INTEGER PRIMARY KEY)`)
	if err := checkTableClasses(t, db); err == nil || !strings.Contains(err.Error(), "notification_unclassified") {
		t.Fatalf("unclassified table escaped: %v", err)
	}
}

func TestPlatformSchemaUpgrade94(t *testing.T) {
	t.Parallel()
	t.Run("direct", func(t *testing.T) { checkPlatformUpgrade94(t, false) })
	t.Run("resume-after-0098", func(t *testing.T) { checkPlatformUpgrade94(t, true) })
}

func checkPlatformUpgrade94(t *testing.T, interrupt bool) {
	ctx := t.Context()
	// Only the empty pre-upgrade schema is a copy. Keep the fresh reference
	// below independent of the upgrade path, including for the resumed case.
	old := openReferenceAt(t, ctx, 94)
	defer old.Close()
	migrationFixtures(t, old, `INSERT INTO instance VALUES(1,'inst_test',1);
		INSERT INTO users(id,username,password_hash,role,created_ms) VALUES('u','sample','','viewer',2);
		INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms,confirmed_ms,confirmed_role,renewal_confirm)
		VALUES('digest','u','csrf-digest',3,9,4,4,'viewer',1);
		INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
		VALUES(3,'u','example','sample','object','ok','{}','','head');
		INSERT INTO device_addresses VALUES('192.0.2.10','lab','allowed')`)
	path := filepath.Join(t.TempDir(), "upgrade.db")
	_, err := old.SQL().ExecContext(ctx, `VACUUM INTO ?`, path)
	platformOK(t, err)
	if interrupt {
		partial, err := OpenExisting(ctx, path)
		platformOK(t, err)
		platformOK(t, partial.migrateThrough(ctx, 98, nil))
		version, err := SchemaVersion(ctx, partial.SQL())
		platformOK(t, partial.Close())
		if err != nil || version != 98 {
			t.Fatalf("interrupted schema %d: %v", version, err)
		}
	}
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
		for _, added := range map[string][]string{"sessions": {"active_tenant_id"}, "worker_hosts": {"deleted_ms"}, "versions": {"deleted_before", "renewal_hold_ms", "ca_profile_id", "key_policy", "purpose"}}[table] {
			before.columns = append(before.columns, added)
			for i := range before.rows {
				before.rows[i] = append(before.rows[i], nil)
			}
		}
		// Migration 0121 gives each request the agent of its profile, and 0122
		// room for a revocation at the CA. Migration 0137 adds three columns for
		// the identities of agents.
		added := []any(nil)
		switch table {
		case "worker_hosts":
			before.columns, added = append(before.columns, "adcs_permission", "agent_root", "identity_open_ms", "identity_copied_ms", "clock_off_ms"), []any{"", "", int64(0), int64(0), int64(0)}
		case "adcs_requests":
			before.columns, added = append(before.columns, "host_id", "passed_agents", "revoked_ms"), []any{nil, "{}", nil}
			for _, profile := range readMigrationRows(t, old, `SELECT host_id FROM adcs_profiles`).rows {
				added[0] = profile[0]
			}
		}
		if table == "ca_profiles" || table == "dns_profiles" { // migration 0133
			before.columns, added = append(before.columns, "retired_ms"), []any{nil}
		}
		if table == "ca_profiles" { // migration 0152
			before.columns, added = append(before.columns, "replace_failures"), append(added, int64(0))
		}
		if table == "adcs_profiles" { // migration 0169 reads the lists by default
			before.columns, added = append(before.columns, "crl_checks", "crl_seen"), []any{int64(1), ""}
		}
		if table == "approvals" { // migration 0159; none of these is about a VERNIMP CA
			before.columns, added = append(before.columns, "ca_policy"), []any{""}
		}
		if table == "scep_profiles" { // migrations 0123 and 0171
			before.columns, added = append(before.columns, "stopped_ms", "without_label"), []any{nil, int64(0)}
		}
		if table == "bindings" { // migrations 0139 and 0171
			before.columns, added = append(before.columns, "replaced", "delivery_window"), []any{"", ""}
		}
		if table == "mcp_tokens" { // migration 0158 marks every token that is there
			before.columns, added = append(before.columns, "scopes"), []any{`["before-scopes"]`}
		}
		if table == "discovery_sightings" { // migration 0145
			before.columns, added = append(before.columns, "serving"), []any{int64(0)}
		}
		switch table { // migration 0138
		case "deployments":
			before.columns, added = append(before.columns, "separated_from"), []any{""}
		case "jobs":
			before.columns, added = append(before.columns, "yielded"), []any{int64(0)}
		case "worker_hosts":
			before.columns, added = append(before.columns, "certificates_in_use", "trust_roots", "local_keys"), append(added, "", "", int64(0)) // and 0149, 0153
		}
		for i := range before.rows {
			before.rows[i] = append(before.rows[i], added...)
		}
		if table == "policy" {
			// Migration 0105 adds both cleanups with nothing planned yet,
			// migration 0117 the default renewal time, which stays automatic.
			for _, c := range []struct {
				name  string
				value any
			}{{"retention_lab_key_days", int64(90)}, {"retention_lab_record_days", nil}, {"retention_staging_key_days", int64(90)},
				{"retention_staging_record_days", nil}, {"retention_production_key_days", nil}, {"retention_production_record_days", nil},
				{"retention_next_ms", nil}, {"retention_last", "{}"}, {"history_days", int64(90)}, {"history_next_ms", nil}, {"history_last", "{}"}, {"renewal_share", nil}, {"redelivery", int64(1)}, {"redelivery_attempts", int64(10)}, {"continue_held", int64(1)}, {"inspect_days", int64(7)}, {"confirm_again", ""}} {
				before.columns = append(before.columns, c.name)
				for i := range before.rows {
					before.rows[i] = append(before.rows[i], c.value)
				}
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

func TestPlatformStorageConstraints(t *testing.T) {
	db := platformFixture(t)
	// Each update starts from valid rows, including optional values in their
	// populated state. Match CHECK errors, not a failed FK or a malformed query.
	migrationFixtures(t, db, `UPDATE database_role SET role='tenant',tenant_id='b',platform_instance_id='instance';
		INSERT INTO users(id,username,password_hash,role,created_ms) VALUES('u','sample','','viewer',1);
		INSERT INTO tenant_keys VALUES('b',1,1,randomblob(60),randomblob(60),'active',1,2);
		INSERT INTO tenant_members VALUES('u','b','b','admin',1);
		INSERT INTO tenant_role_mappings VALUES('b','b','ldap','group','g','Team','admin',1);
		INSERT INTO platform_verified_groups VALUES('u','ldap','group','g',1);
		INSERT INTO tenant_routes VALUES('agent_host',randomblob(32),'b',1);
		INSERT INTO tenant_networks VALUES('b','','heartbeat','192.0.2.0/24',1);
		INSERT INTO device_claims VALUES(randomblob(32),'b',1);
		INSERT INTO console_permits VALUES('b','bnd','crt','console.example.test','usr',1);
		INSERT INTO console_keys VALUES('b','fp','key',1,1);
		INSERT INTO listener_names VALUES('b','name.example.test',0,'allowed','[]','usr',1);
		INSERT INTO backup_sets VALUES('snapshot','complete',1,2);
		INSERT INTO backup_set_members VALUES('snapshot','b','b','success','example.vbackup',randomblob(32),2)`)
	refuse := func(query string, value any) {
		t.Helper()
		if _, err := db.SQL().ExecContext(t.Context(), query, value); err == nil || !strings.Contains(err.Error(), "CHECK constraint failed") {
			t.Errorf("%s (%T): expected CHECK failure, got %v", query, value, err)
		}
	}
	for _, field := range []string{
		"database_role.tenant_id", "database_role.platform_instance_id", "tenants.id", "tenants.name",
		"tenant_members.user_id", "tenant_members.target", "tenant_role_mappings.target", "tenant_role_mappings.value",
		"tenant_role_mappings.display_name", "platform_verified_groups.user_id", "platform_verified_groups.value",
		"tenant_networks.prefix", "backup_sets.id", "backup_set_members.target", "backup_set_members.archive",
	} {
		table, column, _ := strings.Cut(field, ".")
		for _, bad := range []any{"", " leading", "trailing ", []byte("blob")} {
			refuse("UPDATE "+table+" SET "+column+"=?", bad)
		}
	}
	refuse(`UPDATE database_role SET tenant_id=?`, "PLATFORM")
	for table, columns := range map[string]string{
		"tenants":                  "created_ms state_ms generation schema_version backup_retention_days",
		"tenant_keys":              "created_ms recovery_ms version wrapping_version",
		"tenant_members":           "created_ms",
		"tenant_role_mappings":     "created_ms",
		"platform_verified_groups": "verified_ms",
		"tenant_routes":            "created_ms",
		"tenant_networks":          "created_ms",
		"device_claims":            "created_ms",
		"console_permits":          "granted_ms",
		"console_keys":             "not_after_ms first_ms",
		"listener_names":           "changed_ms",
		"backup_sets":              "created_ms finished_ms",
		"backup_set_members":       "finished_ms",
	} {
		for _, column := range strings.Fields(columns) {
			for _, bad := range []any{"not an integer", 1.5} {
				refuse("UPDATE "+table+" SET "+column+"=?", bad)
			}
		}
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
