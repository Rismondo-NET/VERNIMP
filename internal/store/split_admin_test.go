package store

import (
	"context"
	"database/sql"
	"testing"
)

const (
	splitAdminInstallation = "inst_000000000000000000000001"
	splitAdminNamed        = "usr_00000000000000000000000a"
	splitAdminOther        = "usr_00000000000000000000000f"
)

func splitAdminDB(t *testing.T) *DB {
	t.Helper()
	db := open(t)
	// Reuse the random shape-only fixture. A second enabled administrator must
	// never make the named identity eligible by accident.
	migrationFixtures(t, db, `INSERT INTO instance VALUES(1,'`+splitAdminInstallation+`',1);`+splitUsersFixture+`;
		UPDATE users SET id='usr_00000000000000000000000'||id;
		UPDATE users SET role='admin' WHERE username='reader'`)
	return db
}

func checkNamedAdmin(t *testing.T, tx *sql.Tx, installation, admin string, want error) {
	t.Helper()
	ctx := t.Context()
	var before, after int64
	platformOK(t, tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before))
	if CheckSplitAdministrator(ctx, tx, installation, admin) != want {
		t.Fatal("unexpected administrator evidence result")
	}
	platformOK(t, tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&after))
	if before != after {
		t.Fatal("administrator check changed data")
	}
}

func TestCheckSplitAdministrator(t *testing.T) {
	ctx := t.Context()
	db := splitAdminDB(t)
	reader := splitUsersReader(t, db)
	platformOK(t, CheckSplitUsers(ctx, reader))
	checkNamedAdmin(t, reader, splitAdminInstallation, splitAdminNamed, nil)
	checkNamedAdmin(t, reader, splitAdminInstallation, splitAdminOther, nil)
	writer := inventoryTx(t, db.SQL())
	checkNamedAdmin(t, writer, splitAdminInstallation, splitAdminNamed, nil)
	_, err := writer.ExecContext(ctx, `UPDATE main.users SET disabled=1 WHERE id=?`, splitAdminNamed)
	platformOK(t, err)
	checkNamedAdmin(t, writer, splitAdminInstallation, splitAdminNamed, ErrConflict)
	checkNamedAdmin(t, writer, splitAdminInstallation, splitAdminOther, nil)
	checkNamedAdmin(t, reader, splitAdminInstallation, splitAdminNamed, nil)
	platformOK(t, writer.Commit())
	checkNamedAdmin(t, reader, splitAdminInstallation, splitAdminNamed, nil)
	fresh := splitUsersReader(t, db)
	platformOK(t, CheckSplitUsers(ctx, fresh))
	checkNamedAdmin(t, fresh, splitAdminInstallation, splitAdminNamed, ErrConflict)
	checkNamedAdmin(t, fresh, splitAdminInstallation, splitAdminOther, nil)
}

func TestCheckSplitAdministratorTransactions(t *testing.T) {
	ctx := t.Context()
	db := splitAdminDB(t)
	tx := inventoryTx(t, db.SQL())
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if CheckSplitAdministrator(ctx, nil, splitAdminInstallation, splitAdminNamed) != ErrConflict ||
		CheckSplitAdministrator(cancelled, tx, splitAdminInstallation, splitAdminNamed) != ErrConflict {
		t.Fatal("accepted nil transaction or cancelled context")
	}
	checkNamedAdmin(t, tx, splitAdminInstallation, splitAdminNamed, nil)
	platformOK(t, tx.Rollback())
	if CheckSplitAdministrator(ctx, tx, splitAdminInstallation, splitAdminNamed) != ErrConflict {
		t.Fatal("accepted finished transaction")
	}
}

func TestCheckSplitAdministratorMain(t *testing.T) {
	tx := inventoryTx(t, splitAdminDB(t).SQL())
	_, err := tx.ExecContext(t.Context(), `CREATE TEMP TABLE users(id);
		CREATE TEMP TABLE instance(instance_id); CREATE TEMP TABLE database_role(role);
		ATTACH ':memory:' AS other; CREATE TABLE other.users(id)`)
	platformOK(t, err)
	checkNamedAdmin(t, tx, splitAdminInstallation, splitAdminNamed, nil)
	_, err = tx.ExecContext(t.Context(), `UPDATE main.users SET disabled=1 WHERE username='admin'`)
	platformOK(t, err)
	checkNamedAdmin(t, tx, splitAdminInstallation, splitAdminNamed, ErrConflict)
}

func TestCheckSplitAdministratorRefusals(t *testing.T) {
	const account = `UPDATE users SET `
	const named = ` WHERE username='admin'`
	for _, tc := range []struct{ name, change string }{
		{"missing-instance", `DELETE FROM instance`},
		{"instance-type", `UPDATE instance SET instance_id=CAST(instance_id AS BLOB)`},
		{"two-instances", `PRAGMA ignore_check_constraints=ON; INSERT INTO instance VALUES(2,'other',1)`},
		{"missing-role", `DELETE FROM database_role`},
		{"platform", `UPDATE database_role SET role='platform'`},
		{"preparing", `UPDATE database_role SET role='platform',preparing=1`},
		{"tenant", `UPDATE database_role SET role='tenant',tenant_id='cell',platform_instance_id='fixture'`},
		{"second-role", `PRAGMA ignore_check_constraints=ON; INSERT INTO database_role(singleton,role) VALUES(2,'combined')`},
		{"linked", `PRAGMA ignore_check_constraints=ON; UPDATE database_role SET platform_instance_id='other'`},
		{"grant", `INSERT INTO tenant_members SELECT id,'platform',NULL,'admin',1 FROM users WHERE username='admin'`},
		{"missing-identity", `DELETE FROM users` + named},
		{"extra-field", `ALTER TABLE users ADD COLUMN future_flag INTEGER`},
		{"missing-field", `ALTER TABLE users RENAME COLUMN display_name TO future`},
		{"invalid-username", account + `username='invalid name'` + named},
		{"username-nul", account + `username=username||char(0)` + named},
		{"id-type", account + `id=CAST(id AS BLOB)` + named},
		{"role-type", `PRAGMA ignore_check_constraints=ON; ` + account + `role=CAST(role AS BLOB)` + named},
		{"operator", account + `role='operator'` + named},
		{"viewer", account + `role='viewer'` + named},
		{"disabled", account + `disabled=1` + named},
		{"bad-disabled", account + `disabled=2` + named},
		{"retired", account + `disabled=1,retired=1,password_hash=''` + named},
		{"team-admin", account + `team_only=1` + named},
		{"request-admin", account + `request_only=1` + named},
		{"directory", account + `idp_tenant='external',idp_subject='subject',password_hash=''` + named},
		{"tenant-only", account + `idp_tenant='external'` + named},
		{"subject-only", account + `idp_subject='external'` + named},
		{"directory-login", account + `idp_login='external'` + named},
		{"directory-verified", account + `directory_verified_ms=1` + named},
		{"invalid-time", account + `created_ms=1.5` + named},
		{"empty", account + `password_hash=''` + named},
		{"wrong-format", account + `password_hash='?'||substr(password_hash,2)` + named},
		{"short", account + `password_hash=substr(password_hash,1,length(password_hash)-1)` + named},
		{"long", account + `password_hash=password_hash||'a'` + named},
		{"separator", account + `password_hash=substr(password_hash,1,length(password_hash)-44)||'a'||substr(password_hash,-43)` + named},
		{"salt-alphabet", account + `password_hash=substr(password_hash,1,length(password_hash)-66)||'!'||substr(password_hash,-65)` + named},
		{"body-alphabet", account + `password_hash=substr(password_hash,1,length(password_hash)-1)||'='` + named},
		{"trailing-nul", account + `password_hash=password_hash||char(0)` + named},
		{"binary", account + `password_hash=CAST(password_hash AS BLOB)` + named},
		{"unsupported-other-user", account + `idp_login='external' WHERE username='locked'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := splitAdminDB(t)
			migrationFixtures(t, db, tc.change)
			checkNamedAdmin(t, splitUsersReader(t, db), splitAdminInstallation, splitAdminNamed, ErrConflict)
			checkNamedAdmin(t, inventoryTx(t, db.SQL()), splitAdminInstallation, splitAdminNamed, ErrConflict)
		})
	}
}

func TestCheckSplitAdministratorIDs(t *testing.T) {
	db := splitAdminDB(t)
	reader, writer := splitUsersReader(t, db), inventoryTx(t, db.SQL())
	for _, pair := range [][2]string{
		{"", splitAdminNamed}, {splitAdminInstallation, ""}, {splitAdminInstallation, "admin"},
		{"inst_000000000000000000000002", splitAdminNamed}, {splitAdminInstallation, "usr_000000000000000000000000"},
		{splitAdminInstallation, "usr_00000000000000000000000b"}, {splitAdminInstallation, "usr_00000000000000000000000c"},
		{splitAdminInstallation, "usr_00000000000000000000000d"}, {splitAdminInstallation, "usr_00000000000000000000000e"},
		{splitAdminInstallation, "usr_00000000000000000000000A"}, {splitAdminInstallation, splitAdminNamed + "\x00"},
		{splitAdminNamed, splitAdminInstallation},
	} {
		checkNamedAdmin(t, reader, pair[0], pair[1], ErrConflict)
		checkNamedAdmin(t, writer, pair[0], pair[1], ErrConflict)
	}
	// Even an exact match cannot legitimize noncanonical persisted IDs.
	_, err := writer.ExecContext(t.Context(), `UPDATE users SET id='a' WHERE username='admin'`)
	platformOK(t, err)
	checkNamedAdmin(t, writer, splitAdminInstallation, "a", ErrConflict)
	_, err = writer.ExecContext(t.Context(), `UPDATE instance SET instance_id='fixture'`)
	platformOK(t, err)
	checkNamedAdmin(t, writer, "fixture", splitAdminOther, ErrConflict)
}
