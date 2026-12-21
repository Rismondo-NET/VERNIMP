package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
)

func refuseCellDirectory(t *testing.T, tx *sql.Tx, b SplitCellDirectoryBinding, source string) {
	t.Helper()
	before := transientChanges(t, tx)
	n, err := RevokeSplitCellDirectory(t.Context(), tx, b, source)
	if err != ErrConflict || n != 0 || transientChanges(t, tx) != before {
		t.Fatal("expected neutral refusal without writes")
	}
}

func TestRevokeSplitCellDirectoryInputs(t *testing.T) {
	b := cellDirectoryBinding(TeamOnlyRole)
	db, other := cellDirectoryFixture(t, b, false)
	refuseCellDirectory(t, splitUsersReader(t, db), b, cellTestDirectory)
	tx := inventoryTx(t, db.SQL())
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	before := transientChanges(t, tx)
	for _, ctx := range []context.Context{nil, cancelled} {
		if n, err := RevokeSplitCellDirectory(ctx, tx, b, cellTestDirectory); n != 0 || err != ErrConflict || transientChanges(t, tx) != before {
			t.Fatal("unusable context accepted")
		}
	}
	for _, source := range []string{"", "local", LDAPIdentityTenant, " other", "other\x00", "other"} {
		refuseCellDirectory(t, tx, b, source)
	}
	for name, change := range map[string]func(*SplitCellDirectoryBinding){
		"platform":          func(c *SplitCellDirectoryBinding) { c.PlatformInstanceID = NewID("inst") },
		"tenant":            func(c *SplitCellDirectoryBinding) { c.TenantID = NewID("tenant") },
		"instance":          func(c *SplitCellDirectoryBinding) { c.CellInstanceID = NewID("inst") },
		"same-instance":     func(c *SplitCellDirectoryBinding) { c.CellInstanceID = c.PlatformInstanceID },
		"bad-tenant":        func(c *SplitCellDirectoryBinding) { c.TenantID = "platform" },
		"bad-id":            func(c *SplitCellDirectoryBinding) { c.UserID = "fixture:first" },
		"missing-id":        func(c *SplitCellDirectoryBinding) { c.UserID = NewID("usr") },
		"different-user":    func(c *SplitCellDirectoryBinding) { c.UserID = other },
		"missing-both":      func(c *SplitCellDirectoryBinding) { c.UserID, c.IDPSubject = NewID("usr"), directoryGroup },
		"other-issuer":      func(c *SplitCellDirectoryBinding) { c.IDPTenant = directoryGroup },
		"other-subject":     func(c *SplitCellDirectoryBinding) { c.IDPSubject = directoryGroup },
		"empty-subject":     func(c *SplitCellDirectoryBinding) { c.IDPSubject = "" },
		"wrong-source":      func(c *SplitCellDirectoryBinding) { c.Source = LDAPIdentityTenant },
		"local":             func(c *SplitCellDirectoryBinding) { c.Source = "local" },
		"wrong-ldap-source": func(c *SplitCellDirectoryBinding) { c.IDPTenant = LDAPIdentityTenant },
		"wrong-role":        func(c *SplitCellDirectoryBinding) { c.UserRole = "viewer" },
		"other-flag":        func(c *SplitCellDirectoryBinding) { c.UserRole = RequestOnlyRole },
		"unknown-role":      func(c *SplitCellDirectoryBinding) { c.UserRole = "unknown" },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := b
			change(&wrong)
			refuseCellDirectory(t, tx, wrong, cellTestDirectory)
		})
	}
	checkCellDirectory(t, tx, b, other, false, 2)
	platformOK(t, tx.Rollback())
	for _, unavailable := range []*sql.Tx{nil, tx} {
		if n, err := RevokeSplitCellDirectory(t.Context(), unavailable, b, cellTestDirectory); n != 0 || err != ErrConflict {
			t.Fatal("unavailable transaction accepted")
		}
	}
}

func TestRevokeSplitCellDirectoryEmpty(t *testing.T) {
	b := cellDirectoryBinding("viewer")
	db, other := cellDirectoryFixture(t, b, false)
	tx := inventoryTx(t, db.SQL())
	platformOK(t, ReplaceVerifiedTeamGroups(t.Context(), tx, b.UserID, b.Source, nil))
	revokeCellDirectory(t, tx, b, 0)
	wrong := b
	wrong.IDPSubject = directoryGroup
	refuseCellDirectory(t, tx, wrong, cellTestDirectory)
	_, err := tx.ExecContext(t.Context(), `CREATE TRIGGER inert AFTER DELETE ON verified_team_groups BEGIN SELECT 1; END`)
	platformOK(t, err)
	refuseCellDirectory(t, tx, b, cellTestDirectory)
	checkCellDirectory(t, tx, b, other, false, 0)
}

// Even matching stored values may not turn a login, malformed subject or a
// local account into an external identity suitable for a successful no-op.
func TestRevokeSplitCellDirectoryIdentityShapes(t *testing.T) {
	var subject [16]byte
	_, err := rand.Read(subject[:])
	platformOK(t, err)
	for _, tc := range []struct{ name, tenant, subject, source string }{
		{"local", "", "", "local"},
		{"no-issuer", "", directoryOther, cellTestDirectory},
		{"upper", directoryTenant, "A" + directoryOther[1:], cellTestDirectory},
		{"zero", directoryTenant, idfixture.UUID(0), cellTestDirectory},
		{"ldap-login", LDAPIdentityTenant, "fixture", LDAPIdentityTenant},
		{"ldap-zero", LDAPIdentityTenant, "00000000000000000000000000000000", LDAPIdentityTenant},
		{"ldap-upper", LDAPIdentityTenant, hex.EncodeToString(subject[:])[:31] + "F", LDAPIdentityTenant},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := cellDirectoryBinding("viewer")
			db, _ := cellDirectoryFixture(t, b, false)
			tx := inventoryTx(t, db.SQL())
			platformOK(t, ReplaceVerifiedTeamGroups(t.Context(), tx, b.UserID, b.Source, nil))
			b.IDPTenant, b.IDPSubject, b.Source = tc.tenant, tc.subject, tc.source
			_, err := tx.ExecContext(t.Context(), `UPDATE users SET idp_tenant=?,idp_subject=? WHERE id=?`, b.IDPTenant, b.IDPSubject, b.UserID)
			platformOK(t, err)
			refuseCellDirectory(t, tx, b, cellTestDirectory)
			b.UserRole = ""
			checkCellLookup(t, tx, b, SplitCellDirectoryProjection{})
		})
	}
}

func TestRevokeSplitCellDirectoryDrift(t *testing.T) {
	const first = ` WHERE username='fixture:first'`
	const replaceCache = `ALTER TABLE verified_team_groups RENAME TO old_cache; `
	const incoming = `CREATE TABLE dependent(u TEXT,s TEXT,p TEXT,FOREIGN KEY(u,s,p)
		REFERENCES VERIFIED_TEAM_GROUPS(user_id,source,principal) ON DELETE CASCADE)`
	for name, setup := range map[string]string{
		"combined":           `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`,
		"active-platform":    `UPDATE database_role SET role='platform',tenant_id=NULL,platform_instance_id=NULL`,
		"preparing-platform": `UPDATE database_role SET role='platform',preparing=1,tenant_id=NULL,platform_instance_id=NULL`,
		"preparing-tenant":   `UPDATE database_role SET preparing=1`,
		"role-missing":       `DELETE FROM database_role`,
		"role-duplicate":     `INSERT INTO database_role(singleton,role) VALUES(2,'combined')`,
		"instance-missing":   `DELETE FROM instance`,
		"instance-duplicate": `INSERT INTO instance VALUES(2,'other',2)`,
		"missing-user":       `DELETE FROM users` + first,
		"duplicate-pair":     `DROP INDEX users_identity; UPDATE users SET idp_subject='` + directoryOther + `'`,
		"verifier":           `UPDATE users SET password_hash='inert'` + first,
		"login":              `UPDATE users SET idp_login='fixture'` + first,
		"retired":            `UPDATE users SET disabled=1,retired=1` + first,
		"disabled":           `UPDATE users SET disabled=2` + first,
		"verification-type":  `UPDATE users SET directory_verified_ms=3.5` + first,
		"both-flags":         `UPDATE users SET request_only=1` + first,
		"fractional":         `UPDATE users SET team_only=0.5` + first,
		"role":               `UPDATE users SET role='admin'` + first,
		"mixed-cache":        `INSERT INTO verified_team_groups SELECT id,'ldap','cn=fixture' FROM users` + first,
		"wrong-provider":     `UPDATE verified_team_groups SET source='ldap'`,
		"blob-source":        `UPDATE verified_team_groups SET source=cast(source AS blob)`,
		"bad-principal":      `UPDATE verified_team_groups SET principal=principal||char(0)`,
		"blank-principal":    `UPDATE verified_team_groups SET principal=' ' WHERE principal='` + directoryGroup + `'`,
		"orphan":             `INSERT INTO verified_team_groups VALUES('absent','ldap','cn=previous')`,
		"extra-column":       `ALTER TABLE verified_team_groups ADD COLUMN extra TEXT`,
		"no-cache":           `DROP TABLE verified_team_groups`,
		"view":               replaceCache + `CREATE VIEW verified_team_groups AS SELECT * FROM old_cache`,
		"missing-fk":         replaceCache + `CREATE TABLE verified_team_groups AS SELECT * FROM old_cache`,
		"changed-fk": replaceCache + `CREATE TABLE verified_team_groups(user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
			source TEXT,principal TEXT,PRIMARY KEY(user_id,source,principal)); INSERT INTO verified_team_groups SELECT * FROM old_cache`,
		"incoming-empty":     incoming,
		"incoming-populated": incoming + `; INSERT INTO dependent SELECT * FROM verified_team_groups`,
		"inert-trigger":      `CREATE TRIGGER inert AFTER INSERT ON verified_team_groups BEGIN SELECT 1; END`,
		"pragma-shadow":      `CREATE TABLE pragma_foreign_key_list(v)`,
	} {
		t.Run(name, func(t *testing.T) {
			b := cellDirectoryBinding(TeamOnlyRole)
			db, _ := cellDirectoryFixture(t, b, false)
			// Only setup on the disposable fixture writer manufactures drift.
			migrationFixtures(t, db, `PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON; `+setup+`;
				PRAGMA ignore_check_constraints=OFF; PRAGMA foreign_keys=ON`)
			tx := inventoryTx(t, db.SQL())
			if !inactiveCheck(t.Context(), tx, `PRAGMA foreign_keys`) || inactiveCheck(t.Context(), tx, `PRAGMA ignore_check_constraints`) {
				t.Fatal("fixture connection not restored")
			}
			refuseCellDirectory(t, tx, b, cellTestDirectory)
			b.UserRole = ""
			checkCellLookup(t, tx, b, SplitCellDirectoryProjection{})
		})
	}
}
