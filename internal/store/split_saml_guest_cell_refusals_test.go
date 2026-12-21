package store

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
)

func TestStageSplitSAMLGuestCellBinding(t *testing.T) {
	ctx, owner := t.Context(), cellDirectoryBinding("admin")
	db, peer := cellDirectoryFixture(t, owner, true)
	b := missingCellIdentity(owner)
	writer := inventoryTx(t, db.SQL())
	other := owner
	other.TenantID, other.CellInstanceID = NewID("tenant"), NewID("inst")
	second, _ := cellDirectoryFixture(t, other, false)
	refuseGuestCell(t, inventoryTx(t, second.SQL()), b)
	changes := map[string]func(*SplitCellDirectoryBinding){
		"platform":    func(c *SplitCellDirectoryBinding) { c.PlatformInstanceID = NewID("inst") },
		"tenant":      func(c *SplitCellDirectoryBinding) { c.TenantID = NewID("tenant") },
		"cell":        func(c *SplitCellDirectoryBinding) { c.CellInstanceID = NewID("inst") },
		"same":        func(c *SplitCellDirectoryBinding) { c.CellInstanceID = c.PlatformInstanceID },
		"malformed":   func(c *SplitCellDirectoryBinding) { c.UserID = "usr_bad" },
		"empty":       func(c *SplitCellDirectoryBinding) { c.IDPTenant = "" },
		"zero":        func(c *SplitCellDirectoryBinding) { c.IDPSubject = idfixture.UUID(0) },
		"source":      func(c *SplitCellDirectoryBinding) { c.Source = "local" },
		"ldap":        func(c *SplitCellDirectoryBinding) { c.Source, c.IDPTenant = LDAPIdentityTenant, LDAPIdentityTenant },
		"admin":       func(c *SplitCellDirectoryBinding) { c.UserRole = "admin" },
		"placeholder": func(c *SplitCellDirectoryBinding) { c.UserRole = RequestOnlyRole },
		"existing-id": func(c *SplitCellDirectoryBinding) { c.UserID = peer },
		"disabled":    func(c *SplitCellDirectoryBinding) { c.IDPSubject = owner.IDPSubject },
		"crossed":     func(c *SplitCellDirectoryBinding) { c.UserID, c.IDPSubject = peer, owner.IDPSubject },
	}
	for _, change := range changes {
		wrong := b
		change(&wrong)
		refuseGuestCell(t, writer, wrong)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	badInputs := func(tx *sql.Tx, op func(context.Context, *sql.Tx, SplitCellDirectoryBinding, string, time.Time) error) {
		t.Helper()
		before := transientChanges(t, tx)
		for _, at := range []time.Time{{}, T(-1), T(0), T(10).Add(time.Nanosecond)} {
			if op(ctx, tx, b, cellTestDirectory, at) != ErrConflict {
				t.Fatal("unexpected acceptance of invalid or inexact creation time")
			}
		}
		if op(nil, tx, b, cellTestDirectory, T(10)) != ErrConflict || op(cancelled, tx, b, cellTestDirectory, T(10)) != ErrConflict ||
			op(ctx, nil, b, cellTestDirectory, T(10)) != ErrConflict || op(ctx, tx, b, "other", T(10)) != ErrConflict || transientChanges(t, tx) != before {
			t.Fatal("expected refusal of invalid context, transaction or source")
		}
	}
	badInputs(writer, StageSplitSAMLGuestCell)
	stageGuestCell(t, writer, b)
	platformOK(t, writer.Commit())
	reader := splitUsersReader(t, db)
	badInputs(reader, CheckStagedSplitSAMLGuestCell)
	changes["user"] = func(c *SplitCellDirectoryBinding) { c.UserID = NewID("usr") }
	changes["issuer"] = func(c *SplitCellDirectoryBinding) { c.IDPTenant = directoryOther }
	changes["subject"] = func(c *SplitCellDirectoryBinding) { c.IDPSubject = directoryTenant }
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			wrong := b
			change(&wrong)
			checkGuestCell(t, reader, wrong, ErrConflict)
		})
	}
	if CheckStagedSplitSAMLGuestCell(ctx, reader, b, cellTestDirectory, T(11)) != ErrConflict {
		t.Fatal("accepted a different creation time")
	}
	checkGuestCell(t, reader, b, nil)
	platformOK(t, reader.Rollback())
	if StageSplitSAMLGuestCell(ctx, writer, b, cellTestDirectory, T(10)) != ErrConflict ||
		CheckStagedSplitSAMLGuestCell(ctx, reader, b, cellTestDirectory, T(10)) != ErrConflict {
		t.Fatal("accepted ended transaction")
	}
}

func TestStageSplitSAMLGuestCellRefusals(t *testing.T) {
	t.Parallel()
	owner := cellDirectoryBinding("operator")
	db, _ := cellDirectoryFixture(t, owner, false)
	b := missingCellIdentity(owner)
	image := takeSplitImage(t, inactiveFixture{}, db)
	for name, setup := range map[string]string{
		"combined":          `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`,
		"preparing":         `UPDATE database_role SET role='platform',preparing=1,tenant_id=NULL,platform_instance_id=NULL`,
		"retired-id":        `INSERT INTO users(id,username,password_hash,role,disabled,created_ms,retired) VALUES(?1,'old','','viewer',1,1,1)`,
		"detached-name":     `INSERT INTO users(id,username,password_hash,role,disabled,created_ms,retired) VALUES('past',?4,'','viewer',1,1,1)`,
		"blob-name":         `UPDATE users SET username=cast(?4 AS BLOB) WHERE username='fixture:first'`,
		"blob-pair":         `UPDATE users SET idp_subject=cast(?3 AS BLOB) WHERE username='fixture:first'`,
		"case-id":           `INSERT INTO users(id,username,password_hash,role,disabled,created_ms) VALUES(upper(?1),'old','','viewer',1,1)`,
		"local-team":        `INSERT INTO team_member_sources VALUES('read','local',cast(?1 AS BLOB),'read')`,
		"old-actor":         `UPDATE setup_guide SET updated_by=?1`,
		"tested":            `INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,updated_ms,tested_subject) VALUES(1,1,?2,'','all',1,?3)`,
		"confirmer":         `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms,objects) VALUES('a','standing','revoked','other',1,9,json_object('confirmedBy',?1))`,
		"unknown-reference": `CREATE TABLE extra(actor TEXT REFERENCES users(id))`,
		"trigger":           `CREATE TRIGGER extra AFTER INSERT ON users BEGIN UPDATE users SET disabled=0; END`,
		"missing-trigger":   `DROP TRIGGER sign_in_clear_test_on_disable`,
		"temp":              `CREATE TEMP TABLE users(id)`,
		"pragma-shadow":     `CREATE TABLE pragma_foreign_key_check(parent)`,
		"missing-index":     `DROP INDEX users_identity`,
		"layout":            `ALTER TABLE users ADD COLUMN extra TEXT`,
		"view":              `ALTER TABLE idempotent_answers RENAME TO saved; CREATE VIEW idempotent_answers AS SELECT * FROM saved WHERE 0`,
		"dirty":             `PRAGMA read_uncommitted=ON`,
		"deferred":          `PRAGMA defer_foreign_keys=ON`,
		"unchecked":         `PRAGMA ignore_check_constraints=ON`,
		"query-only":        `PRAGMA query_only=ON`,
	} {
		t.Run(name, func(t *testing.T) {
			copyDB := openStoreImage(t, image.data)
			tx := inventoryTx(t, copyDB.SQL())
			_, err := tx.ExecContext(t.Context(), setup, b.UserID, b.IDPTenant, b.IDPSubject, b.Source+":"+b.IDPTenant+":"+b.IDPSubject)
			platformOK(t, err)
			refuseGuestCell(t, tx, b)
			platformOK(t, tx.Rollback())
			checkCellAbsent(t, splitUsersReader(t, copyDB), b, nil)
		})
	}
	for _, orphan := range []bool{false, true} {
		copyDB := openStoreImage(t, image.data)
		copyDB.SQL().SetMaxOpenConns(1)
		migrationFixtures(t, copyDB, `PRAGMA foreign_keys=OFF`)
		if orphan {
			_, err := copyDB.SQL().ExecContext(t.Context(), `INSERT INTO mcp_tokens(id,token_hash,name,user_id,created_by,created_ms,revoked_ms)
				VALUES('m',randomblob(32),'fixture',?1,?2,1,2)`, owner.UserID, b.UserID)
			platformOK(t, err)
			migrationFixtures(t, copyDB, `PRAGMA foreign_keys=ON`)
		}
		refuseGuestCell(t, inventoryTx(t, copyDB.SQL()), b)
	}
}

func TestCheckStagedSplitSAMLGuestCellDrift(t *testing.T) {
	t.Parallel()
	owner := cellDirectoryBinding("operator")
	db, _ := cellMCPFixture(t, owner, false)
	b := missingCellIdentity(owner)
	writer := inventoryTx(t, db.SQL())
	stageGuestCell(t, writer, b)
	platformOK(t, writer.Commit())
	image := takeSplitImage(t, inactiveFixture{}, db)
	const guest = ` WHERE created_ms=10`
	const user = `(SELECT id FROM users` + guest + `)`
	const peer = ` WHERE username='fixture:second'`
	for name, change := range map[string]string{
		"cell":              `UPDATE instance SET instance_id='other'`,
		"link":              `UPDATE database_role SET tenant_id='other'`,
		"missing":           `DELETE FROM users` + guest,
		"enabled":           `UPDATE users SET disabled=0` + guest,
		"retired":           `UPDATE users SET retired=1` + guest,
		"raw-role":          `UPDATE users SET role='admin'` + guest,
		"viewer":            `UPDATE users SET request_only=0` + guest,
		"team":              `UPDATE users SET team_only=1` + guest,
		"name":              `UPDATE users SET username='other'` + guest,
		"ambiguous-name":    `UPDATE users SET username=cast((SELECT username FROM users` + guest + `) AS BLOB)` + peer,
		"ambiguous-subject": `UPDATE users SET idp_subject=cast('` + directoryGroup + `' AS BLOB)` + peer,
		"issuer":            `UPDATE users SET idp_tenant='` + directoryOther + `'` + guest,
		"created":           `UPDATE users SET created_ms=11` + guest,
		"created-blob":      `UPDATE users SET created_ms=cast('10' AS BLOB)` + guest,
		"password":          `UPDATE users SET password_hash='inert'` + guest,
		"login":             `UPDATE users SET idp_login='fixture'` + guest,
		"display":           `UPDATE users SET display_name='fixture'` + guest,
		"stamp-zero":        `UPDATE users SET directory_verified_ms=0` + guest,
		"cache":             `INSERT INTO verified_team_groups VALUES(` + user + `,'entra','` + directoryGroup + `')`,
		"local":             `INSERT INTO team_member_sources VALUES('read','local',` + user + `,'read')`,
		"static":            `INSERT INTO tenant_members(user_id,target,role,created_ms) VALUES(` + user + `,'platform','admin',1)`,
		"claims":            `INSERT INTO platform_verified_groups VALUES(` + user + `,'entra','group','fixture',1)`,
		"session":           `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms) VALUES(hex(randomblob(32)),` + user + `,hex(randomblob(32)),1,2,1)`,
		"flow":              splitAccessFlow + `UPDATE sign_in_flows SET user_id=` + user,
		"tested": `INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,updated_ms,tested_subject)
			SELECT 1,1,idp_tenant,'','all',1,idp_subject FROM users` + guest,
		"open":      `UPDATE mcp_tokens SET user_id=` + user + ` WHERE id='own'`,
		"revoked":   `UPDATE mcp_tokens SET user_id=` + user + ` WHERE id='manual'`,
		"creator":   `UPDATE mcp_tokens SET created_by=` + user + ` WHERE id='manual'`,
		"approval":  `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms) VALUES('a','standing','revoked',` + user + `,1,9)`,
		"confirmer": `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms,objects) VALUES('a','standing','revoked','other',1,9,json_object('confirmedBy',` + user + `))`,
		"extra-fk":  `CREATE TABLE extra(actor TEXT REFERENCES users(id)); INSERT INTO extra VALUES(` + user + `)`,
		"index":     `DROP INDEX users_identity`,
		"trigger":   `CREATE TRIGGER extra BEFORE INSERT ON users BEGIN SELECT 1; END`,
		"layout":    `ALTER TABLE team_member_sources ADD COLUMN extra TEXT`,
	} {
		t.Run(name, func(t *testing.T) {
			copyDB := openStoreImage(t, image.data)
			migrationFixtures(t, copyDB, `PRAGMA ignore_check_constraints=ON; `+change+`; PRAGMA ignore_check_constraints=OFF`)
			fresh := splitUsersReader(t, copyDB)
			checkGuestCell(t, fresh, b, ErrConflict)
			if name == "revoked" || name == "creator" || name == "confirmer" {
				stored := b
				stored.UserRole = RequestOnlyRole
				checkWithdrawal(t, fresh, stored, nil)
			}
		})
	}
	clean := openStoreImage(t, image.data)
	for name, setup := range map[string]string{
		"writable":  `PRAGMA query_only=OFF`,
		"dirty":     `PRAGMA read_uncommitted=ON`,
		"unchecked": `PRAGMA ignore_check_constraints=ON`,
		"deferred":  `PRAGMA defer_foreign_keys=ON`,
		"temp":      `PRAGMA query_only=OFF; CREATE TEMP TABLE users(id); PRAGMA query_only=ON`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := splitUsersReader(t, clean)
			checkGuestCell(t, tx, b, nil)
			_, err := tx.ExecContext(t.Context(), setup)
			platformOK(t, err)
			checkGuestCell(t, tx, b, ErrConflict)
		})
	}
}
