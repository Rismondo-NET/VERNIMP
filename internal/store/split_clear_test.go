package store

import (
	"database/sql"
	"errors"
	"testing"
)

type clearFixture struct {
	transferFixture
	staged *DB
	source *sql.Tx
}

const clearConsoleID = "sec_bbbbbbbbbbbbbbbbbbbbbbbb"
const clearAddressFixture = `UPDATE agent_console_address SET selected_url='https://one.invalid',
	server_url='https://two.invalid',saved_default='https://three.invalid',version=7;
	UPDATE server_settings SET revision=3,saved='{"tick_seconds":{"value":3,"start":0,"by":"","at_ms":1}}',reverted='{}';`

func newClearFixture(t *testing.T, mixed bool) clearFixture {
	t.Helper()
	return clearFixtureWithSeeds(t, mixed, clearAddressFixture, splitUpdateInstall+splitUpdateComplete+splitUpdateCheck)
}

func clearFixtureWithSeeds(t *testing.T, mixed bool, address, history string) clearFixture {
	t.Helper()
	ctx := t.Context()
	f := clearFixture{transferFixture: newTransferFixture(t, mixed, 1), staged: open(t)}
	if !mixed {
		migrationFixtures(t, f.db, splitAuthorityConsole)
		sealTransferFixture(t, f.db.SQL(), clearConsoleID, f.transferFixture.source)
		f.plan[clearConsoleID] = SplitSecretPlatformPair
	}
	migrationFixtures(t, f.db, splitUsersFixture+`;
		UPDATE users SET id='usr_00000000000000000000000'||id;
		UPDATE console_certificate SET hosts='[ "fixture.invalid" ]';`+projectSession+splitAccessFlow+projectBootstrap+projectAnswer+
		address+history)
	migrationFixtures(t, f.staged, `INSERT INTO instance VALUES(1,'`+f.installation+`',2);
		UPDATE database_role SET role='platform',preparing=1;
		INSERT INTO secrets VALUES('sec_eeeeeeeeeeeeeeeeeeeeeeee','kek-check','kek-check',1,randomblob(60),randomblob(65),1);`+address)
	sealTransferFixture(t, f.staged.SQL(), "sec_eeeeeeeeeeeeeeeeeeeeeeee", f.transferFixture.source)
	f.source = splitUsersReader(t, f.db)
	platformOK(t, f.staged.Tx(ctx, func(tx *sql.Tx) error {
		if err := StageSplitUsers(ctx, f.source, tx); err != nil {
			return err
		}
		if err := StageSplitAuthority(ctx, f.source, tx); err != nil {
			return err
		}
		return StageSplitUpdates(ctx, f.source, tx)
	}))
	migrationFixtures(t, f.staged, `INSERT INTO tenants(id,name,is_default,state,generation,schema_version,created_ms,state_ms)
		VALUES('`+projectTenant+`','Fixture',1,'active',1,(SELECT max(version) FROM schema_migrations),20,20);
		INSERT INTO tenant_keys(tenant_id,version,wrapping_version,wrapped_dek,ciphertext,state,created_ms)
		VALUES('`+projectTenant+`',1,1,randomblob(60),randomblob(60),'active',20);
		INSERT INTO tenant_members(user_id,target,tenant_id,role,created_ms)
		SELECT id,'`+projectTenant+`','`+projectTenant+`',CASE username WHEN 'scoped' THEN 'scoped'
			WHEN 'requester' THEN 'requester' ELSE role END,20 FROM users WHERE retired=0;
		INSERT INTO tenant_members VALUES('`+splitAdminNamed+`','platform',NULL,'admin',20)`)
	return f
}

func (f clearFixture) prepare(t *testing.T, tx, platform *sql.Tx) {
	t.Helper()
	ctx := t.Context()
	platformOK(t, RewrapSplitSecrets(ctx, tx, f.installation, f.transferFixture.source, f.target))
	platformOK(t, DiscardSplitTransient(ctx, tx, f.installation))
	platformOK(t, ProjectSplitUsers(ctx, tx, platform, f.installation, projectTenant, splitAdminNamed))
}

func (f clearFixture) original(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	fresh, staged := splitUsersReader(t, f.db), splitUsersReader(t, f.staged)
	platformOK(t, CheckSplitAccess(ctx, fresh, staged, projectTenant, splitAdminNamed))
	platformOK(t, CheckStagedSplitUpdates(ctx, fresh, staged))
	platformOK(t, CheckStagedSplitAuthority(ctx, fresh, staged))
	want, valid := readClearAddress(ctx, f.source)
	for _, reader := range []*sql.Tx{fresh, staged} {
		if got, ok := readClearAddress(ctx, reader); !valid || !ok || got != want {
			t.Fatal("original address not restored")
		}
	}
	var ok bool
	platformOK(t, fresh.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.sessions WHERE renewal_confirm=1)
		AND EXISTS(SELECT 1 FROM main.bootstrap) AND EXISTS(SELECT 1 FROM main.sign_in_flows)
		AND EXISTS(SELECT 1 FROM main.idempotent_answers) AND EXISTS(SELECT 1 FROM main.agent_console_address WHERE version=7)
		AND EXISTS(SELECT 1 FROM main.platform_updates WHERE request_action='install' AND request_ms=2)
		AND (SELECT count(*) FROM main.secrets)=? AND (SELECT count(*) FROM main.audit_log)=5`, len(f.plan)).Scan(&ok))
	if !ok {
		t.Fatal("original inventory or transient state not restored")
	}
	for id := range f.plan {
		f.checkRow(t, f.source, fresh, id, false)
	}
	platformOK(t, fresh.Rollback())
	platformOK(t, staged.Rollback())
}

func TestClearSplitPlatformDefaultSeeds(t *testing.T) {
	ctx := t.Context()
	f := clearFixtureWithSeeds(t, false, "", "")
	tx, platform := inventoryTx(t, f.db.SQL()), splitUsersReader(t, f.staged)
	f.prepare(t, tx, platform)
	before := transientChanges(t, tx)
	platformOK(t, ClearSplitPlatform(ctx, tx, f.source, platform, f.installation))
	var empty bool
	platformOK(t, tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM main.platform_updates)
		AND NOT EXISTS(SELECT 1 FROM main.agent_console_address) AND NOT EXISTS(SELECT 1 FROM main.server_settings)`).Scan(&empty))
	if !empty || transientChanges(t, tx)-before != 7 {
		t.Fatal("untouched defaults must also be removed")
	}
	platformOK(t, tx.Rollback())
	fresh := splitUsersReader(t, f.db)
	platformOK(t, CheckStagedSplitUpdates(ctx, fresh, platform))
	for _, reader := range []*sql.Tx{fresh, platform} {
		if address, ok := readClearAddress(ctx, reader); !ok || address != (splitClearAddress{}) {
			t.Fatal("default address not preserved outside writer")
		}
	}
}

func TestClearSplitPlatformRollback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mixed bool
	}{{"probe-only", false}, {"mixed", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newClearFixture(t, tc.mixed)
			platform := splitUsersReader(t, f.staged)
			writer, err := OpenExisting(ctx, f.db.Path())
			platformOK(t, err)
			defer writer.Close()
			late := errors.New("later caller step failed")
			err = writer.Tx(ctx, func(tx *sql.Tx) error {
				f.prepare(t, tx, platform)
				before := transientChanges(t, tx)
				platformOK(t, ClearSplitPlatform(ctx, tx, f.source, platform, f.installation))
				if transientChanges(t, tx)-before != 7 || ClearSplitPlatform(ctx, tx, f.source, platform, f.installation) != ErrConflict {
					t.Fatal("wrong number of changes or replay accepted")
				}
				for table, class := range tableClasses {
					if class == platformOnly {
						var n int
						platformOK(t, tx.QueryRowContext(ctx, `SELECT count(*) FROM main."`+table+`"`).Scan(&n))
						if n != 0 {
							t.Fatal("platform data remains")
						}
					}
				}
				var intact bool
				platformOK(t, tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM main.secrets)=?
					AND EXISTS(SELECT 1 FROM main.instance WHERE instance_id=?)
					AND EXISTS(SELECT 1 FROM main.database_role WHERE role='combined' AND preparing=0)
					AND (SELECT count(*) FROM main.audit_log)=5 AND (SELECT count(*) FROM main.users WHERE password_hash='')=6
					AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main'))`, len(f.plan)-2, f.installation).Scan(&intact))
				if !intact {
					t.Fatal("unexpected retained inventory")
				}
				for id, class := range f.plan {
					if class != SplitSecretPlatformPair {
						f.checkRow(t, f.source, tx, id, true)
					}
				}
				checkTransientRows(t, tx, false)
				f.original(t)
				return late
			})
			if err != late {
				t.Fatal("caller lost control of transaction")
			}
			f.original(t)
		})
	}
}
