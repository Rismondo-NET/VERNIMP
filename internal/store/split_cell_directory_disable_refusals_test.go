package store

import (
	"context"
	"database/sql"
	"testing"
)

func refuseCellDisable(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding) {
	t.Helper()
	before := transientChanges(t, tx)
	changed, err := DisableSplitCellDirectory(t.Context(), tx, b, cellTestDirectory)
	if changed || err != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("expected neutral disable refusal without writes")
	}
}

func TestDisableSplitCellDirectoryBinding(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding(TeamOnlyRole)
	db, peer := cellDirectoryFixture(t, b, false)
	tx := inventoryTx(t, db.SQL())
	for name, change := range map[string]func(*SplitCellDirectoryBinding){
		"platform":     func(c *SplitCellDirectoryBinding) { c.PlatformInstanceID = NewID("inst") },
		"cell":         func(c *SplitCellDirectoryBinding) { c.CellInstanceID = NewID("inst") },
		"tenant":       func(c *SplitCellDirectoryBinding) { c.TenantID = NewID("tenant") },
		"crossed":      func(c *SplitCellDirectoryBinding) { c.UserID = peer },
		"issuer":       func(c *SplitCellDirectoryBinding) { c.IDPTenant = directoryGroup },
		"subject":      func(c *SplitCellDirectoryBinding) { c.IDPSubject = directoryGroup },
		"absent":       func(c *SplitCellDirectoryBinding) { c.UserID, c.IDPSubject = NewID("usr"), directoryGroup },
		"source":       func(c *SplitCellDirectoryBinding) { c.Source = "local" },
		"missing-role": func(c *SplitCellDirectoryBinding) { c.UserRole = "" },
		"raw-role":     func(c *SplitCellDirectoryBinding) { c.UserRole = "viewer" },
		"wrong-flag":   func(c *SplitCellDirectoryBinding) { c.UserRole = RequestOnlyRole },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := b
			change(&wrong)
			refuseCellDisable(t, tx, wrong)
		})
	}
	refuse := func(ctx context.Context, tx *sql.Tx, source string) {
		t.Helper()
		if changed, err := DisableSplitCellDirectory(ctx, tx, b, source); changed || err != ErrConflict {
			t.Fatal("invalid context, writer or source accepted")
		}
	}
	before := transientChanges(t, tx)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(cancelled, tx, cellTestDirectory)
	refuse(nil, tx, cellTestDirectory)
	refuse(ctx, nil, cellTestDirectory)
	refuse(ctx, tx, "other")
	refuseCellDisable(t, splitUsersReader(t, db), b)
	if transientChanges(t, tx) != before {
		t.Fatal("invalid input changed the writer")
	}
	lookup := b
	lookup.UserRole = ""
	checkCellLookup(t, tx, lookup, SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: b.UserRole})
	platformOK(t, SetUserDirectoryFacts(ctx, tx, b.UserID, RequestOnlyRole, ""))
	refuseCellDisable(t, tx, b)
	current := b
	current.UserRole = RequestOnlyRole
	disableCellDirectory(t, tx, current, true)
	refuseCellDisable(t, tx, b)
	platformOK(t, tx.Rollback())
	refuse(ctx, tx, cellTestDirectory)
	checkCellDirectory(t, splitUsersReader(t, db), b, peer, false, 2)
}

func TestDisableSplitCellDirectoryTriggerTargets(t *testing.T) {
	const session = `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms)
		VALUES(hex(randomblob(32)),?,hex(randomblob(32)),1,2,1)`
	const settings = `INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,updated_ms,tested_subject)
		VALUES(1,1,?,'','all',1,?)`
	for _, tc := range []struct {
		name                          string
		ownSession, ownTest, disabled bool
	}{
		{"empty-confirmations", true, false, false},
		{"matched-test", false, true, false},
		{"unrelated", false, false, false},
		{"already-disabled", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, b := t.Context(), cellDirectoryBinding("admin")
			db, peer := cellDirectoryFixture(t, b, tc.disabled)
			tx := inventoryTx(t, db.SQL())
			owner, issuer := peer, directoryGroup
			if tc.ownSession {
				owner = b.UserID
			}
			if tc.ownTest {
				issuer = b.IDPTenant
			}
			_, err := tx.ExecContext(ctx, session, owner)
			platformOK(t, err)
			_, err = tx.ExecContext(ctx, settings, issuer, b.IDPSubject)
			platformOK(t, err)
			if !tc.disabled && (tc.ownTest || tc.ownSession) {
				refuseCellDisable(t, tx, b)
				checkCellDirectory(t, tx, b, peer, false, 2)
			} else {
				disableCellDirectory(t, tx, b, !tc.disabled)
			}
			if !inactiveCheck(ctx, tx, `SELECT EXISTS(SELECT 1 FROM sessions WHERE user_id=?)
				AND EXISTS(SELECT 1 FROM sign_in_settings WHERE tenant_id=? AND tested_subject=?)`, owner, issuer, b.IDPSubject) {
				t.Fatal("unexpected change to trigger targets")
			}
		})
	}
}

func TestDisableSplitCellDirectoryDrift(t *testing.T) {
	for name, setup := range map[string]string{
		"combined":        `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`,
		"preparing":       `UPDATE database_role SET role='platform',preparing=1,tenant_id=NULL,platform_instance_id=NULL`,
		"identity":        `DROP INDEX users_identity; UPDATE users SET idp_subject='` + directoryOther + `'`,
		"verifier":        `UPDATE users SET password_hash='inert'`,
		"source":          `UPDATE verified_team_groups SET source='ldap'`,
		"extra-column":    `ALTER TABLE users ADD COLUMN extra TEXT`,
		"missing-trigger": `DROP TRIGGER sessions_clear_renewal_on_user_change`,
		"replaced-trigger": `DROP TRIGGER sign_in_clear_test_on_disable;
			CREATE TRIGGER sign_in_clear_test_on_disable AFTER UPDATE ON users BEGIN SELECT 1; END`,
		"peer-write":       `CREATE TRIGGER extra AFTER UPDATE OF disabled ON users BEGIN UPDATE users SET disabled=1 WHERE id<>NEW.id; END`,
		"temp-trigger":     `CREATE TEMP TRIGGER extra AFTER UPDATE ON main.users BEGIN SELECT 1; END`,
		"temp-table":       `CREATE TEMP TABLE users(id)`,
		"pragma-shadow":    `CREATE TABLE pragma_table_xinfo(v)`,
		"dependent":        `CREATE TABLE dependent(v INTEGER REFERENCES users(disabled) ON UPDATE CASCADE)`,
		"settings-trigger": `CREATE TRIGGER extra AFTER UPDATE ON sign_in_settings BEGIN SELECT 1; END`,
		"missing-sessions": `DROP TABLE sessions`,
		"query-only":       `PRAGMA query_only=ON`,
	} {
		t.Run(name, func(t *testing.T) {
			b := cellDirectoryBinding("operator")
			db, _ := cellDirectoryFixture(t, b, false)
			tx := inventoryTx(t, db.SQL())
			_, err := tx.ExecContext(t.Context(), setup)
			platformOK(t, err)
			refuseCellDisable(t, tx, b)
		})
	}
}
