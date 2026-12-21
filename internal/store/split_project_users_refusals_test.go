package store

import (
	"context"
	"database/sql"
	"testing"
)

func refuseProjection(t *testing.T, tx, platform *sql.Tx) {
	t.Helper()
	before := transientChanges(t, tx)
	if projectFixture(t.Context(), tx, platform) != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("expected a neutral refusal before any write")
	}
}

func TestProjectSplitUsersTransactions(t *testing.T) {
	ctx := t.Context()
	source, target := projectPair(t)
	tx, platform := inventoryTx(t, source.SQL()), splitUsersReader(t, target)
	reader, writable := splitUsersReader(t, source), inventoryTx(t, target.SQL())
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	before := transientChanges(t, tx)
	if projectFixture(ctx, nil, platform) != ErrConflict || projectFixture(ctx, tx, nil) != ErrConflict ||
		projectFixture(ctx, tx, tx) != ErrConflict || projectFixture(ctx, platform, tx) != ErrConflict ||
		projectFixture(ctx, reader, platform) != ErrConflict || projectFixture(ctx, tx, writable) != ErrConflict ||
		projectFixture(cancelled, tx, platform) != ErrConflict {
		t.Fatal("accepted invalid transaction mode or context")
	}
	for _, ids := range [][3]string{
		{NewID("inst"), projectTenant, splitAdminNamed}, {splitAdminInstallation, NewID("tenant"), splitAdminNamed},
		{splitAdminInstallation, "default", splitAdminNamed}, {splitAdminInstallation, projectTenant, splitAdminOther},
		{splitAdminInstallation, projectTenant, "admin"},
	} {
		if ProjectSplitUsers(ctx, tx, platform, ids[0], ids[1], ids[2]) != ErrConflict {
			t.Fatal("accepted unmatched intent")
		}
	}
	platformOK(t, platform.Rollback())
	refuseProjection(t, tx, platform)
	if transientChanges(t, tx) != before {
		t.Fatal("invalid input caused changes")
	}
	platformOK(t, tx.Rollback())
	platform = splitUsersReader(t, target)
	if projectFixture(ctx, tx, platform) != ErrConflict {
		t.Fatal("accepted ended writer")
	}
	conn, err := source.SQL().Conn(ctx)
	platformOK(t, err)
	defer conn.Close()
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`)
	platformOK(t, err)
	tx, err = conn.BeginTx(ctx, nil)
	platformOK(t, err)
	defer tx.Rollback()
	refuseProjection(t, tx, platform)
	platformOK(t, tx.Rollback())
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=ON`)
	platformOK(t, err)
}

func TestProjectSplitUsersWriter(t *testing.T) {
	t.Parallel()
	copyPair := splitPairCopies(t, projectPair)
	const team = `INSERT INTO teams(id,name) VALUES('t','Fixture');`
	const trigger = `CREATE TRIGGER unexpected AFTER UPDATE OF password_hash ON main.users BEGIN SELECT 1; END`
	for _, tc := range []struct{ name, change string }{
		{"session", projectSession}, {"flow", splitAccessFlow}, {"bootstrap", projectBootstrap}, {"answer", projectAnswer},
		{"instance", `UPDATE instance SET instance_id='other'`},
		{"role", `UPDATE database_role SET role='platform',preparing=1`},
		{"grant", `INSERT INTO tenant_members SELECT id,'platform',NULL,'admin',1 FROM users WHERE username='admin'`},
		{"selected-admin-disabled", `UPDATE users SET disabled=1 WHERE username='admin'`},
		{"changed-verifier", `UPDATE users SET password_hash=(SELECT password_hash FROM users WHERE username='admin') WHERE username='locked'`},
		{"missing-verifier", `UPDATE users SET password_hash='' WHERE username='unused'`},
		{"directory", `UPDATE users SET idp_subject='directory' WHERE username='locked'`},
		{"ambiguous-role", `UPDATE users SET team_only=1 WHERE username='requester'`},
		{"orphan-principal", team + `INSERT INTO team_member_sources VALUES('t','local','absent','read')`},
		{"username-not-id", team + `INSERT INTO team_member_sources VALUES('t','local','admin','manage')`},
		{"directory-source", team + `INSERT INTO team_member_sources VALUES('t','ldap','group','manage')`},
		{"verified-group", `INSERT INTO verified_team_groups SELECT id,'entra','group' FROM users WHERE username='admin'`},
		{"deferred-fk", `PRAGMA defer_foreign_keys=ON; INSERT INTO team_ca_profiles VALUES('absent','missing')`},
		{"unknown-trigger", trigger},
		{"temp-trigger", `CREATE TEMP TRIGGER unexpected AFTER UPDATE ON main.users BEGIN SELECT 1; END`},
		{"missing-trigger", `DROP TRIGGER sessions_clear_renewal_on_user_change`},
		{"same-name-trigger", `DROP TRIGGER sessions_clear_renewal_on_user_change;
			CREATE TRIGGER sessions_clear_renewal_on_user_change AFTER UPDATE ON users BEGIN SELECT 1; END`},
		{"unknown-column", `ALTER TABLE users ADD COLUMN extra TEXT`},
		{"missing-evidence", `ALTER TABLE alert_clearances RENAME TO other_clearances`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, target := copyPair(t)
			platform := splitUsersReader(t, target)
			platformOK(t, CheckSplitAccess(t.Context(), splitUsersReader(t, source), platform, projectTenant, splitAdminNamed))
			tx := inventoryTx(t, source.SQL())
			_, err := tx.ExecContext(t.Context(), tc.change)
			platformOK(t, err)
			refuseProjection(t, tx, platform)
		})
	}
}

func TestProjectSplitUsersPlatform(t *testing.T) {
	t.Parallel()
	copyPair := splitPairCopies(t, projectPair)
	for _, tc := range []struct{ name, change string }{
		{"other-installation", `UPDATE instance SET instance_id='other'`},
		{"wrong-role", `UPDATE database_role SET role='combined',preparing=0`},
		{"active", `UPDATE database_role SET preparing=0`},
		{"generation", `UPDATE tenants SET generation=2`},
		{"root", `UPDATE tenant_members SET user_id='` + splitAdminOther + `' WHERE target='platform'`},
		{"extra-root", `INSERT INTO tenant_members VALUES('` + splitAdminOther + `','platform',NULL,'admin',2)`},
		{"disabled-membership", `DELETE FROM tenant_members WHERE user_id IN (SELECT id FROM users WHERE disabled=1)`},
		{"replacement", `UPDATE tenant_members SET user_id=(SELECT id FROM users WHERE retired=1) WHERE role='operator'`},
		{"scoped", `UPDATE tenant_members SET role='viewer' WHERE role='scoped'`},
		{"requester", `UPDATE tenant_members SET role='scoped' WHERE role='requester'`},
		{"both-roles", `UPDATE users SET role='admin' WHERE username='unused'; UPDATE tenant_members SET role='admin' WHERE role='viewer'`},
		{"missing-retired", `DELETE FROM users WHERE retired=1`},
		{"disabled", `UPDATE users SET disabled=0 WHERE username='locked'`},
		{"username", `UPDATE users SET username='renamed' WHERE username='unused'`},
		{"display-name", `UPDATE users SET display_name='changed' WHERE retired=1`},
		{"created", `UPDATE users SET created_ms=0 WHERE username='locked'`},
		{"directory", `UPDATE users SET directory_verified_ms=1 WHERE username='unused'`},
		{"verifier", `UPDATE users SET password_hash=(SELECT password_hash FROM users WHERE username='admin') WHERE username='unused'`},
		{"verifier-storage", `UPDATE users SET password_hash=CAST(password_hash AS BLOB) WHERE username='locked'`},
		{"team-without-members", `INSERT INTO teams(id,name) VALUES('t','Fixture')`},
		{"flow", splitAccessFlow}, {"answer", projectAnswer},
		{"extra-mapping", `INSERT INTO tenant_role_mappings VALUES('platform',NULL,'ldap','group','g','G','admin',1)`},
		{"missing-evidence", `ALTER TABLE certificate_requests RENAME TO other_requests`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, target := copyPair(t)
			migrationFixtures(t, target, tc.change)
			refuseProjection(t, inventoryTx(t, source.SQL()), splitUsersReader(t, target))
		})
	}
}

func TestProjectSplitUsersMainSnapshot(t *testing.T) {
	ctx := t.Context()
	source, target := projectPair(t)
	platform := splitUsersReader(t, target)
	platformOK(t, CheckSplitAccess(ctx, splitUsersReader(t, source), platform, projectTenant, splitAdminNamed))
	migrationFixtures(t, target, `UPDATE tenant_members SET role='operator' WHERE role='viewer'`)
	tx := inventoryTx(t, source.SQL())
	_, err := tx.ExecContext(ctx, `CREATE TEMP TABLE users(password_hash); INSERT INTO temp.users VALUES('untouched');
		CREATE TEMP TABLE sessions(id); CREATE TEMP TABLE teams(id); CREATE TEMP TABLE database_role(id);
		ATTACH DATABASE ':memory:' AS other; CREATE TABLE other.users(password_hash); INSERT INTO other.users VALUES('untouched')`)
	platformOK(t, err)
	refuseProjection(t, tx, splitUsersReader(t, target))
	platformOK(t, projectFixture(ctx, tx, platform))
	var clean bool
	platformOK(t, tx.QueryRowContext(ctx, `SELECT (SELECT password_hash FROM temp.users)='untouched'
		AND (SELECT password_hash FROM other.users)='untouched' AND NOT EXISTS(SELECT 1 FROM main.users WHERE password_hash<>'')`).Scan(&clean))
	if !clean {
		t.Fatal("projection did not use the pinned main databases")
	}
}
