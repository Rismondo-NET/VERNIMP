package store

import (
	"context"
	"database/sql"
	"testing"
)

func (f clearFixture) refuse(t *testing.T, tx, source, platform *sql.Tx) {
	t.Helper()
	before := transientChanges(t, tx)
	if ClearSplitPlatform(t.Context(), tx, source, platform, f.installation) != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("expected refusal without writes")
	}
}

func TestClearSplitPlatformTransactions(t *testing.T) {
	ctx := t.Context()
	f := newClearFixture(t, false)
	tx, platform := inventoryTx(t, f.db.SQL()), splitUsersReader(t, f.staged)
	f.refuse(t, tx, f.source, platform)
	platformOK(t, RewrapSplitSecrets(ctx, tx, f.installation, f.transferFixture.source, f.target))
	f.refuse(t, tx, f.source, platform)
	platformOK(t, DiscardSplitTransient(ctx, tx, f.installation))
	f.refuse(t, tx, f.source, platform)
	platformOK(t, ProjectSplitUsers(ctx, tx, platform, f.installation, projectTenant, splitAdminNamed))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	before := transientChanges(t, tx)
	if ClearSplitPlatform(ctx, nil, f.source, platform, f.installation) != ErrConflict ||
		ClearSplitPlatform(ctx, f.source, tx, platform, f.installation) != ErrConflict ||
		ClearSplitPlatform(cancelled, tx, f.source, platform, f.installation) != ErrConflict ||
		ClearSplitPlatform(ctx, tx, f.source, platform, NewID("inst")) != ErrConflict ||
		ClearSplitPlatform(ctx, tx, f.source, platform, "fixture") != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("accepted wrong writer, context or installation")
	}
	f.refuse(t, tx, nil, platform)
	f.refuse(t, tx, f.source, nil)
	f.refuse(t, tx, f.source, tx)
	f.refuse(t, tx, tx, platform)
	f.refuse(t, tx, f.source, f.source)
	f.refuse(t, tx, platform, f.source)
	f.refuse(t, tx, f.source, inventoryTx(t, f.staged.SQL()))
	other := newClearFixture(t, false)
	f.refuse(t, tx, inventoryTx(t, other.db.SQL()), platform)
	platformOK(t, platform.Rollback())
	f.refuse(t, tx, f.source, platform)
	platform = splitUsersReader(t, f.staged)
	platformOK(t, f.source.Rollback())
	f.refuse(t, tx, f.source, platform)
	platformOK(t, tx.Rollback())
	if ClearSplitPlatform(ctx, tx, splitUsersReader(t, f.db), platform, f.installation) != ErrConflict {
		t.Fatal("accepted closed writer")
	}
}

func TestClearSplitPlatformMissingTransfer(t *testing.T) {
	ctx := t.Context()
	f := newClearFixture(t, false)
	tx, platform := inventoryTx(t, f.db.SQL()), splitUsersReader(t, f.staged)
	platformOK(t, DiscardSplitTransient(ctx, tx, f.installation))
	platformOK(t, ProjectSplitUsers(ctx, tx, platform, f.installation, projectTenant, splitAdminNamed))
	f.refuse(t, tx, f.source, platform)
	platformOK(t, tx.Rollback())
	f.original(t)
}

// Pin a second, inconsistent snapshot, then restore the synthetic database
// before opening the writer. Only the choice of reader changes between calls.
func TestClearSplitPlatformSourceDrift(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, change, restore string }{
		{"flow", `UPDATE sign_in_flows SET credential_id='` + clearConsoleID + `'`, `UPDATE sign_in_flows SET credential_id=''`},
		{"completed-request", `UPDATE platform_updates SET request_ms=1`, `UPDATE platform_updates SET request_ms=2`},
		{"address", `UPDATE agent_console_address SET version=8`, clearAddressFixture},
		{"ca", `UPDATE internal_ca SET created_ms=created_ms+1`, `UPDATE internal_ca SET created_ms=created_ms-1`},
		{"ldap", clearLDAPFixture, `DELETE FROM ldap_sign_in`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newClearFixture(t, false)
			migrationFixtures(t, f.db, tc.change)
			drift := splitUsersReader(t, f.db)
			splitUsersCount(t, drift, 6)
			migrationFixtures(t, f.db, tc.restore)
			tx, platform := inventoryTx(t, f.db.SQL()), splitUsersReader(t, f.staged)
			f.prepare(t, tx, platform)
			f.refuse(t, tx, drift, platform)
			platformOK(t, ClearSplitPlatform(ctx, tx, f.source, platform, f.installation))
			platformOK(t, tx.Rollback())
			f.original(t)
		})
	}
}

func TestClearSplitPlatformTargetDrift(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, change string }{
		{"preparing", `UPDATE database_role SET preparing=0`},
		{"installation", `UPDATE instance SET instance_id='other'`},
		{"verifier", `UPDATE users SET password_hash=(SELECT password_hash FROM users WHERE username='reader') WHERE username='admin'`},
		{"membership", `DELETE FROM tenant_members WHERE target<>'platform'`},
		{"key-missing", `DELETE FROM tenant_keys`},
		{"generation", `UPDATE tenants SET generation=2`},
		{"registry-schema", `UPDATE tenants SET schema_version=1`},
		{"claim", `INSERT INTO device_claims VALUES(randomblob(32),'` + projectTenant + `',1)`},
		{"ldap", clearLDAPFixture},
		{"address", `UPDATE agent_console_address SET selected_url=server_url`},
		{"update-marker", `UPDATE platform_updates SET observed_request=''`},
		{"request", `UPDATE platform_updates SET request_action='install',request_id='update_a',request_version='1.0.1',request_ms=2`},
		{"ca", `UPDATE internal_ca SET cert_pem='new'`},
		{"hosts", `UPDATE console_certificate SET hosts='["fixture.invalid"]'`},
		{"box", `UPDATE secrets SET ciphertext=randomblob(length(ciphertext)) WHERE purpose='internal-ca-key'`},
		{"extra", splitAuthorityOther},
		{"probe", `UPDATE secrets SET id='` + transferProbe + `' WHERE purpose='kek-check'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newClearFixture(t, false)
			tx, platform := inventoryTx(t, f.db.SQL()), splitUsersReader(t, f.staged)
			f.prepare(t, tx, platform)
			migrationFixtures(t, f.staged, tc.change)
			f.refuse(t, tx, f.source, splitUsersReader(t, f.staged))
			// ProjectSplitUsers pinned the previous, still consistent platform.
			platformOK(t, ClearSplitPlatform(t.Context(), tx, f.source, platform, f.installation))
			platformOK(t, tx.Rollback())
		})
	}
}

// The public guard rejects unexpected triggers before any write. Inject faults
// after private preparation to exercise the individual predicates and counter.
func TestClearSplitPlatformPartialRollback(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, inject string
		changes      int64
	}{
		{"address", `UPDATE agent_console_address SET version=8`, 0},
		{"request", `UPDATE platform_updates SET request_ms=1`, 1},
		{"ca", `UPDATE internal_ca SET cert_pem='new'`, 2},
		{"hosts", `UPDATE console_certificate SET hosts='["fixture.invalid"]'`, 3},
		{"ca-box", `UPDATE secrets SET created_ms=created_ms+1 WHERE purpose='internal-ca-key'`, 4},
		{"console-box", `UPDATE secrets SET wrapped_dek=randomblob(60) WHERE purpose='console-key'`, 5},
		{"ignore", `CREATE TRIGGER fixture BEFORE DELETE ON internal_ca BEGIN SELECT RAISE(IGNORE); END`, 2},
		{"abort", `CREATE TRIGGER fixture BEFORE DELETE ON console_certificate BEGIN SELECT RAISE(ABORT,'fixture'); END`, 3},
		{"side-effect", `CREATE TRIGGER fixture AFTER DELETE ON internal_ca BEGIN UPDATE users SET display_name='changed' WHERE username='admin'; END`, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newClearFixture(t, false)
			tx, platform := inventoryTx(t, f.db.SQL()), splitUsersReader(t, f.staged)
			f.prepare(t, tx, platform)
			var rows splitClearRows
			defer rows.ca.clear()
			defer rows.console.clear()
			if !rows.prepare(ctx, tx, f.source, platform, f.installation) {
				t.Fatal("fixture preparation failed")
			}
			_, err := tx.ExecContext(ctx, tc.inject)
			platformOK(t, err)
			before := transientChanges(t, tx)
			if rows.remove(ctx, tx) || transientChanges(t, tx)-before != tc.changes {
				t.Fatal("fault not detected at the expected step")
			}
			platformOK(t, tx.Rollback())
			f.original(t)
		})
	}
}

func TestClearSplitPlatformReadback(t *testing.T) {
	ctx := t.Context()
	f := newClearFixture(t, true)
	tx, platform := inventoryTx(t, f.db.SQL()), splitUsersReader(t, f.staged)
	f.prepare(t, tx, platform)
	var rows splitClearRows
	defer rows.ca.clear()
	defer rows.console.clear()
	if !rows.prepare(ctx, tx, f.source, platform, f.installation) || !rows.remove(ctx, tx) ||
		!rows.cleared(ctx, tx, f.source, platform) {
		t.Fatal("incomplete fixture")
	}
	for _, tc := range []struct{ name, change string }{
		{"profile", clearLDAPFixture}, {"transient", projectAnswer},
		{"user", `UPDATE users SET display_name='changed' WHERE username='admin'`},
		{"missing", `DELETE FROM secrets WHERE purpose='dns-credential'`},
		{"replacement", `UPDATE secrets SET id='sec_eeeeeeeeeeeeeeeeeeeeeeee' WHERE purpose='kek-check'`},
		{"alias", `UPDATE ca_profiles SET account_key_secret_id='` + clearConsoleID + `' WHERE id='ca'`},
		{"metadata", `UPDATE secrets SET created_ms=created_ms+1 WHERE purpose='dns-credential'`},
		{"extra", splitAuthorityOther},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tx.ExecContext(ctx, `SAVEPOINT drift; `+tc.change)
			platformOK(t, err)
			if rows.cleared(ctx, tx, f.source, platform) {
				t.Fatal("accepted incorrect residual data")
			}
			_, err = tx.ExecContext(ctx, `ROLLBACK TO drift; RELEASE drift`)
			platformOK(t, err)
		})
	}
	platformOK(t, tx.Rollback())
	f.original(t)
}

const clearDirectoryFixture = `INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,updated_ms)
	VALUES(1,1,'','','all',1)`
const clearLDAPFixture = `INSERT INTO ldap_sign_in(id,version,config,session_minutes) VALUES(1,1,'{}',60)`

func TestClearSplitPlatformWriterDrift(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newClearFixture(t, true)
	tx, platform := inventoryTx(t, f.db.SQL()), splitUsersReader(t, f.staged)
	f.prepare(t, tx, platform)
	for _, tc := range []struct{ name, change string }{
		{"installation", `UPDATE instance SET instance_id='other'`},
		{"role", `UPDATE database_role SET role='platform',preparing=1`},
		{"session", projectSession}, {"flow", splitAccessFlow}, {"bootstrap", projectBootstrap}, {"answer", projectAnswer},
		{"directory", clearDirectoryFixture}, {"ldap", clearLDAPFixture},
		{"tenant", `INSERT INTO tenants(id,state,is_default,generation,schema_version,created_ms,state_ms) VALUES('gone','deleted',0,1,1,1,1)`},
		{"key", `INSERT INTO tenant_keys VALUES('t',1,1,randomblob(60),randomblob(60),'active',1,NULL)`},
		{"member", `INSERT INTO tenant_members VALUES('` + splitAdminNamed + `','platform',NULL,'admin',1)`},
		{"mapping", `INSERT INTO tenant_role_mappings VALUES('platform',NULL,'ldap','group','g','g','admin',1)`},
		{"group", `INSERT INTO platform_verified_groups VALUES('` + splitAdminNamed + `','ldap','group','g',1)`},
		{"route", `INSERT INTO tenant_routes VALUES('agent_host',randomblob(32),'t',1)`},
		{"network", `INSERT INTO tenant_networks VALUES('t','staging','device','192.0.2.0/24',1)`},
		{"claim", `INSERT INTO device_claims VALUES(randomblob(32),'t',1)`},
		{"backup", `INSERT INTO backup_sets VALUES('s','complete',1,1)`},
		{"backup-member", `INSERT INTO backup_set_members VALUES('s','platform',NULL,'pending',NULL,NULL,NULL)`},
		{"projected-user", `UPDATE users SET disabled=1 WHERE username='admin'`},
		{"user-reference", `INSERT INTO teams(id,name) VALUES('t','Fixture')`},
		{"address-missing", `DELETE FROM agent_console_address`},
		{"address-default", `UPDATE agent_console_address SET saved_default=''`},
		{"address-version", `UPDATE agent_console_address SET version=version+1`},
		{"address-storage", `UPDATE agent_console_address SET server_url=CAST(server_url AS BLOB)`},
		{"address-nul", `UPDATE agent_console_address SET selected_url=selected_url||char(0)`},
		{"updates-missing", `DELETE FROM platform_updates`},
		{"updates-revision", `UPDATE platform_updates SET policy_revision=lower(hex(randomblob(16)))`},
		{"updates-time", `UPDATE platform_updates SET request_ms=1`},
		{"updates-observed", `UPDATE platform_updates SET observed_request=''`},
		{"updates-resolution", `UPDATE platform_updates SET request_resolved_ms=1`},
		{"updates-proof", splitUpdateAudit + `(8,'test','update.check_intent','system','platform_updates','ok','{}','','fixture')`},
		{"updates-alert", `INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms)
			VALUES('a','release','r','fixture','open','fixture',1,1)`},
		{"ca-text", `UPDATE internal_ca SET cert_pem='different'`},
		{"ca-time", `UPDATE internal_ca SET created_ms=created_ms+1`},
		{"console-hosts", `UPDATE console_certificate SET hosts='["fixture.invalid"]'`},
		{"console-serial", `UPDATE console_certificate SET serial='02'`},
		{"console-missing", `DELETE FROM console_certificate; DELETE FROM secrets WHERE purpose='console-key'`},
		{"version-overflow", `UPDATE secrets SET key_version=4294967297 WHERE purpose='internal-ca-key'`},
		{"sealed-field", `UPDATE secrets SET wrapped_dek=randomblob(60) WHERE purpose='console-key'`},
		{"missing-probe", `DELETE FROM secrets WHERE purpose='kek-check'`},
		{"probe-version", `UPDATE secrets SET key_version=2 WHERE purpose='kek-check'`},
		{"tenant-metadata", `UPDATE secrets SET created_ms=created_ms+1 WHERE purpose='dns-credential'`},
		{"unclassified", splitAuthorityOther},
		{"non-fk-alias", `UPDATE ca_profiles SET account_key_secret_id=CAST('` + clearConsoleID + `' AS BLOB) WHERE id='ca'`},
		{"nested-alias", `UPDATE worker_operations SET operation='{"binding":{"kind":"pkcs12_unit","params":{"password_secret_id":"` + clearConsoleID + `"}}}'`},
		{"trigger", `CREATE TRIGGER unexpected AFTER DELETE ON platform_updates BEGIN SELECT 1; END`},
		{"trigger-empty", `CREATE TRIGGER unexpected AFTER DELETE ON backup_sets BEGIN SELECT 1; END`},
		{"trigger-secret", `CREATE TRIGGER unexpected AFTER DELETE ON secrets BEGIN SELECT 1; END`},
		{"trigger-temp", `CREATE TEMP TRIGGER unexpected AFTER DELETE ON main.internal_ca BEGIN SELECT 1; END`},
		{"trigger-user", `DROP TRIGGER sessions_clear_renewal_on_user_change`},
		{"unexpected-fk", `ALTER TABLE teams ADD COLUMN link TEXT REFERENCES internal_ca(id) ON DELETE CASCADE`},
		{"extra-column", `ALTER TABLE agent_console_address ADD COLUMN extra TEXT`},
		{"extra-table", `CREATE TABLE unknown_fixture(id)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tx.ExecContext(ctx, `SAVEPOINT drift; PRAGMA defer_foreign_keys=ON; `+tc.change)
			platformOK(t, err)
			f.refuse(t, tx, f.source, platform)
			_, err = tx.ExecContext(ctx, `ROLLBACK TO drift; RELEASE drift`)
			platformOK(t, err)
		})
	}
	// Same purpose, object, ID and authenticated source ring, but new boxes.
	_, err := tx.ExecContext(ctx, `SAVEPOINT changed_pair`)
	platformOK(t, err)
	sealTransferFixture(t, tx, clearConsoleID, f.transferFixture.source)
	f.refuse(t, tx, f.source, platform)
	_, err = tx.ExecContext(ctx, `ROLLBACK TO changed_pair; RELEASE changed_pair;
		CREATE TEMP TABLE internal_ca(id); CREATE TEMP TABLE console_certificate(id);
		CREATE TEMP TABLE platform_updates(one); CREATE TEMP TABLE agent_console_address(singleton);
		CREATE TEMP TABLE secrets(id); INSERT INTO temp.secrets VALUES('marker');
		ATTACH DATABASE ':memory:' AS other; CREATE TABLE other.secrets(id); INSERT INTO other.secrets VALUES('marker')`)
	platformOK(t, err)
	platformOK(t, ClearSplitPlatform(ctx, tx, f.source, platform, f.installation))
	var intact bool
	platformOK(t, tx.QueryRowContext(ctx, `SELECT (SELECT id FROM temp.secrets)='marker' AND (SELECT id FROM other.secrets)='marker'`).Scan(&intact))
	if !intact {
		t.Fatal("changed a shadow table")
	}
	platformOK(t, tx.Rollback())
	f.original(t)
}
