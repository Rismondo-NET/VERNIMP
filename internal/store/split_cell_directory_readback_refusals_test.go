package store

import (
	"context"
	"database/sql"
	"testing"
)

func withdrawnCell(t *testing.T, b SplitCellDirectoryBinding) (*DB, string) {
	t.Helper()
	db, peer := cellMCPFixture(t, b, false)
	platformOK(t, db.Tx(t.Context(), func(tx *sql.Tx) error {
		withdrawForReadback(t, tx, b)
		return nil
	}))
	baseline := splitUsersReader(t, db)
	checkWithdrawal(t, baseline, b, nil)
	platformOK(t, baseline.Rollback())
	return db, peer
}

func TestCheckSplitCellDirectoryWithdrawalInputs(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding(TeamOnlyRole)
	db, peer := withdrawnCell(t, b)
	tx := splitUsersReader(t, db)
	for name, change := range map[string]func(*SplitCellDirectoryBinding){
		"platform":     func(c *SplitCellDirectoryBinding) { c.PlatformInstanceID = NewID("inst") },
		"cell":         func(c *SplitCellDirectoryBinding) { c.CellInstanceID = NewID("inst") },
		"tenant":       func(c *SplitCellDirectoryBinding) { c.TenantID = NewID("tenant") },
		"user":         func(c *SplitCellDirectoryBinding) { c.UserID = NewID("usr") },
		"crossed":      func(c *SplitCellDirectoryBinding) { c.UserID = peer },
		"issuer":       func(c *SplitCellDirectoryBinding) { c.IDPTenant = directoryGroup },
		"subject":      func(c *SplitCellDirectoryBinding) { c.IDPSubject = directoryGroup },
		"absent":       func(c *SplitCellDirectoryBinding) { c.UserID, c.IDPSubject = NewID("usr"), directoryGroup },
		"source":       func(c *SplitCellDirectoryBinding) { c.Source = LDAPIdentityTenant },
		"missing-role": func(c *SplitCellDirectoryBinding) { c.UserRole = "" },
		"raw-viewer":   func(c *SplitCellDirectoryBinding) { c.UserRole = "viewer" },
		"wrong-flag":   func(c *SplitCellDirectoryBinding) { c.UserRole = RequestOnlyRole },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := b
			change(&wrong)
			checkWithdrawal(t, tx, wrong, ErrConflict)
		})
	}
	refuse := func(ctx context.Context, q *sql.Tx, source string) {
		t.Helper()
		if CheckSplitCellDirectoryWithdrawal(ctx, q, b, source) != ErrConflict {
			t.Fatal("expected neutral readback refusal")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(nil, tx, cellTestDirectory)
	refuse(cancelled, tx, cellTestDirectory)
	refuse(ctx, nil, cellTestDirectory)
	refuse(ctx, tx, "other")
	checkWithdrawal(t, tx, b, nil)
	platformOK(t, tx.Rollback())
	refuse(ctx, tx, cellTestDirectory)
}

func TestCheckSplitCellDirectoryWithdrawalReader(t *testing.T) {
	b := cellDirectoryBinding("operator")
	db, _ := withdrawnCell(t, b)
	for name, setup := range map[string]string{
		"query-only-off": `PRAGMA query_only=OFF`,
		"ignored-checks": `PRAGMA ignore_check_constraints=ON`,
		"deferred":       `PRAGMA defer_foreign_keys=ON`,
		"uncommitted":    `PRAGMA read_uncommitted=ON`,
		"temp-shadow":    `PRAGMA query_only=OFF; CREATE TEMP TABLE users(id); PRAGMA query_only=ON`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := splitUsersReader(t, db)
			checkWithdrawal(t, tx, b, nil)
			_, err := tx.ExecContext(t.Context(), setup)
			platformOK(t, err)
			checkWithdrawal(t, tx, b, ErrConflict)
		})
	}
}

func TestCheckSplitCellDirectoryWithdrawalDrift(t *testing.T) {
	t.Parallel()
	for name, setup := range map[string]string{
		"combined":       `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`,
		"preparing":      `UPDATE database_role SET role='platform',preparing=1,tenant_id=NULL,platform_instance_id=NULL`,
		"enabled":        `UPDATE users SET disabled=0 WHERE username='fixture:first'`,
		"role":           `UPDATE users SET role='viewer' WHERE username='fixture:first'`,
		"retired":        `UPDATE users SET retired=1,idp_tenant='',idp_subject='' WHERE username='fixture:first'`,
		"verifier":       `UPDATE users SET password_hash='inert' WHERE username='fixture:first'`,
		"duplicate":      `DROP INDEX users_identity; UPDATE users SET idp_subject='` + directoryOther + `'`,
		"duplicate-blob": `UPDATE users SET idp_subject=cast('` + directoryOther + `' AS BLOB) WHERE username='fixture:second'`,
		"other-source":   `INSERT INTO verified_team_groups(user_id,source,principal) SELECT id,'ldap','cn=fixture' FROM users WHERE username='fixture:first'`,
		"pending":        `UPDATE mcp_tokens SET revoked_ms=NULL,revoked_reason='' WHERE id='own'`,
		"malformed-time": `UPDATE mcp_tokens SET revoked_ms='invalid' WHERE id='manual'`,
		"cache-column":   `ALTER TABLE verified_team_groups ADD COLUMN extra TEXT`,
		"mcp-view":       `ALTER TABLE mcp_tokens RENAME TO old_mcp; CREATE VIEW mcp_tokens AS SELECT * FROM old_mcp WHERE 0`,
		"mcp-trigger":    `CREATE TRIGGER extra AFTER UPDATE ON mcp_tokens BEGIN SELECT 1; END`,
		"cache-trigger":  `CREATE TRIGGER extra AFTER DELETE ON verified_team_groups BEGIN SELECT 1; END`,
		"user-trigger":   `DROP TRIGGER sign_in_clear_test_on_disable`,
		"pragma-shadow":  `CREATE TABLE pragma_foreign_key_check(v)`,
		"incoming":       `CREATE TABLE dependent(v TEXT REFERENCES mcp_tokens(id))`,
	} {
		t.Run(name, func(t *testing.T) {
			b := cellDirectoryBinding("operator")
			db, _ := withdrawnCell(t, b)
			_, err := db.SQL().ExecContext(t.Context(), setup)
			platformOK(t, err)
			checkWithdrawal(t, splitUsersReader(t, db), b, ErrConflict)
		})
	}
}
