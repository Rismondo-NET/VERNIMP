package store

import (
	"database/sql"
	"testing"
)

func TestCheckSplitSAMLCellReconcileSnapshots(t *testing.T) {
	ctx, b := t.Context(), cellDirectoryBinding("operator")
	db, _ := cleanSAMLCell(t, b)
	prior := splitUsersReader(t, db)
	checkSAMLCell(t, prior, b, SplitCellDirectoryPresent, nil)
	platformOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		return RecordDirectoryVerification(ctx, tx, b.UserID, T(15))
	}))
	// Only the new reader sees the committed verification stamp.
	checkSAMLCell(t, prior, b, SplitCellDirectoryPresent, nil)
	checkSAMLCell(t, splitUsersReader(t, db), b, SplitCellDirectoryPresent, ErrConflict)
	writer := inventoryTx(t, db.SQL())
	platformOK(t, ClearDirectoryVerification(ctx, writer, b.UserID))
	checkSAMLCell(t, writer, b, SplitCellDirectoryPresent, ErrConflict)
	_, err := writer.ExecContext(ctx, `PRAGMA query_only=ON`)
	platformOK(t, err)
	if !cellWithdrawalReader(ctx, writer) || !inactiveCheck(ctx, writer, splitSAMLCellClean, b.UserID, b.IDPTenant, b.IDPSubject) {
		t.Fatal("expected otherwise clean provisional projection")
	}
	checkSAMLCell(t, writer, b, SplitCellDirectoryPresent, ErrConflict)
	platformOK(t, writer.Rollback())
	checkSAMLCell(t, splitUsersReader(t, db), b, SplitCellDirectoryPresent, ErrConflict)
}

func TestCheckSplitSAMLCellReconcileReader(t *testing.T) {
	b := cellDirectoryBinding("viewer")
	db, _ := cleanSAMLCell(t, b)
	for name, setup := range map[string]string{
		"writable":    `PRAGMA query_only=OFF`,
		"uncommitted": `PRAGMA read_uncommitted=ON`,
		"deferred":    `PRAGMA defer_foreign_keys=ON`,
		"unchecked":   `PRAGMA ignore_check_constraints=ON`,
		"temporary":   `PRAGMA query_only=OFF; CREATE TEMP TABLE sessions(user_id); PRAGMA query_only=ON`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := splitUsersReader(t, db)
			checkSAMLCell(t, tx, b, SplitCellDirectoryPresent, nil)
			_, err := tx.ExecContext(t.Context(), setup)
			platformOK(t, err)
			checkSAMLCell(t, tx, b, SplitCellDirectoryPresent, ErrConflict)
		})
	}
}

func TestCheckSplitSAMLCellReconcileDrift(t *testing.T) {
	t.Parallel()
	b := cellDirectoryBinding("operator")
	db, _ := cleanSAMLCell(t, b)
	image := takeSplitImage(t, inactiveFixture{}, db)
	const first = ` WHERE username='fixture:first'`
	const user = `(SELECT id FROM users` + first + `)`
	const session = `INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms)
		VALUES(hex(randomblob(32)),` + user + `,hex(randomblob(32)),1,`
	for name, change := range map[string]string{
		"combined":        `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`,
		"disabled":        `UPDATE users SET disabled=1` + first,
		"detached":        `UPDATE users SET disabled=1,retired=1,idp_tenant='',idp_subject=''` + first,
		"credential":      `UPDATE users SET password_hash='inert'` + first,
		"directory-login": `UPDATE users SET idp_login='fixture'` + first,
		"display":         `UPDATE users SET display_name='fixture'` + first,
		"stamp-zero":      `UPDATE users SET directory_verified_ms=0` + first,
		"flag-drift":      `UPDATE users SET team_only=1` + first,
		"pair-index":      `DROP INDEX users_identity`,
		"ambiguous-pair":  `UPDATE users SET idp_subject=cast('` + directoryOther + `' AS BLOB) WHERE username='fixture:second'`,
		"mapped":          `INSERT INTO verified_team_groups SELECT ` + user + `,source,principal FROM verified_team_groups`,
		"unmapped":        `INSERT INTO verified_team_groups VALUES(` + user + `,'entra','` + directoryOther + `')`,
		"other-cache":     `INSERT INTO verified_team_groups VALUES(` + user + `,'ldap','fixture')`,
		"local-member":    `INSERT INTO team_member_sources VALUES('read','local',` + user + `,'read')`,
		"local-blob":      `INSERT INTO team_member_sources VALUES('read',cast('local' AS BLOB),cast(` + user + ` AS BLOB),'read')`,
		"verified":        `INSERT INTO platform_verified_groups VALUES(` + user + `,'entra','group','fixture',1)`,
		"static":          `INSERT INTO tenant_members(user_id,target,role,created_ms) VALUES(` + user + `,'platform','admin',1)`,
		"open":            `UPDATE mcp_tokens SET revoked_ms=NULL,revoked_reason='' WHERE id='own'`,
		"expired":         `UPDATE mcp_tokens SET revoked_ms=NULL,revoked_reason='' WHERE id='expired'`,
		"bad-revocation":  `UPDATE mcp_tokens SET revoked_ms='bad' WHERE id='manual'`,
		"session":         session + `100,1)`,
		"old-session":     session + `2,1)`,
		"flow":            splitAccessFlow + `UPDATE sign_in_flows SET user_id=` + user,
		"tested": `INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,updated_ms,tested_subject)
			SELECT 1,1,idp_tenant,'','all',1,idp_subject FROM users` + first,
		"team-view":     `ALTER TABLE team_member_sources RENAME TO old_sources; CREATE VIEW team_member_sources AS SELECT * FROM old_sources WHERE 0`,
		"claim-view":    `ALTER TABLE platform_verified_groups RENAME TO old_claims; CREATE VIEW platform_verified_groups AS SELECT * FROM old_claims WHERE 0`,
		"team-layout":   `ALTER TABLE team_member_sources ADD COLUMN extra TEXT`,
		"pragma-shadow": `CREATE TABLE pragma_table_xinfo(v)`,
	} {
		t.Run(name, func(t *testing.T) {
			copyDB := openStoreImage(t, image.data)
			migrationFixtures(t, copyDB, `PRAGMA ignore_check_constraints=ON; `+change+`; PRAGMA ignore_check_constraints=OFF`)
			fresh := splitUsersReader(t, copyDB)
			checkSAMLCell(t, fresh, b, SplitCellDirectoryPresent, ErrConflict)
			if name == "disabled" {
				checkWithdrawal(t, fresh, b, nil)
			}
		})
	}
	checkSAMLCell(t, splitUsersReader(t, openStoreImage(t, image.data)), b, SplitCellDirectoryPresent, nil)
}
