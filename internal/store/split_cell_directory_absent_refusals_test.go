package store

import "testing"

func TestCheckSplitCellDirectoryAbsentReferences(t *testing.T) {
	const peer = `(SELECT id FROM users WHERE username='fixture:second')`
	const approval = `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms,objects)
		VALUES('a','standing','revoked',` + peer + `,1,9,`
	for _, tc := range []struct {
		name, query string
		orphan      bool
	}{
		{"local-team", `INSERT INTO team_member_sources VALUES('read','local',cast(?1 AS BLOB),'read')`, false},
		{"actor", `INSERT INTO idempotent_answers(actor,route,key,request_hash,status,response,created_ms) VALUES(?1,'r','k','',200,'{}',1)`, false},
		{"confirmer", approval + `json_object('confirmedBy',?1))`, false},
		{"cache", `INSERT INTO verified_team_groups SELECT ?1,source,'fixture' FROM verified_team_groups LIMIT 1`, true},
		{"revoked-creator", `INSERT INTO mcp_tokens(id,token_hash,name,user_id,created_by,created_ms,revoked_ms)
			VALUES('m',randomblob(32),'fixture',` + peer + `,?1,1,2)`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, owner := t.Context(), cellDirectoryBinding("viewer")
			db, _ := cellDirectoryFixture(t, owner, false)
			db.SQL().SetMaxOpenConns(1)
			b := missingCellIdentity(owner)
			checkCellAbsent(t, splitUsersReader(t, db), b, nil)
			// Only synthetic fixture preparation can create a dangling FK.
			if tc.orphan {
				migrationFixtures(t, db, `PRAGMA foreign_keys=OFF`)
			}
			_, err := db.SQL().ExecContext(ctx, tc.query, b.UserID)
			platformOK(t, err)
			if tc.orphan {
				migrationFixtures(t, db, `PRAGMA foreign_keys=ON`)
			}
			writer := inventoryTx(t, db.SQL())
			if !inactiveCheck(ctx, writer, `PRAGMA foreign_keys`) || inactiveCheck(ctx, writer,
				`SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check WHERE parent='users')`) != tc.orphan {
				t.Fatal("unexpected fixture foreign key state")
			}
			checkCellLookup(t, writer, b, SplitCellDirectoryProjection{})
			platformOK(t, writer.Rollback())
			fresh := splitUsersReader(t, db)
			checkCellAbsent(t, fresh, b, ErrConflict)
			// An unrelated identity is clear unless a broken user FK makes
			// the entire cell inconsistent.
			var want error
			if tc.orphan {
				want = ErrConflict
			}
			checkCellAbsent(t, fresh, missingCellIdentity(owner), want)
		})
	}
}

func TestCheckSplitCellDirectoryAbsentSubject(t *testing.T) {
	ctx, owner := t.Context(), cellDirectoryBinding("viewer")
	db, _ := cellDirectoryFixture(t, owner, false)
	b := missingCellIdentity(owner)
	_, err := db.SQL().ExecContext(ctx, `INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,updated_ms,tested_subject)
		VALUES(1,1,?,'','all',1,?)`, directoryOther, b.IDPSubject)
	platformOK(t, err)
	checkCellAbsent(t, splitUsersReader(t, db), b, nil)
	_, err = db.SQL().ExecContext(ctx, `UPDATE sign_in_settings SET tenant_id=?`, b.IDPTenant)
	platformOK(t, err)
	checkCellAbsent(t, splitUsersReader(t, db), b, ErrConflict)
}

func TestCheckSplitCellDirectoryAbsentReader(t *testing.T) {
	ctx, owner := t.Context(), cellDirectoryBinding("viewer")
	db, _ := cellDirectoryFixture(t, owner, false)
	b := missingCellIdentity(owner)
	for name, setup := range map[string]string{
		"writable-mode": `PRAGMA query_only=OFF`,
		"uncommitted":   `PRAGMA read_uncommitted=ON`,
		"temp":          `PRAGMA query_only=OFF; CREATE TEMP TABLE users(id); PRAGMA query_only=ON`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := splitUsersReader(t, db)
			checkCellAbsent(t, tx, b, nil)
			_, err := tx.ExecContext(t.Context(), setup)
			platformOK(t, err)
			checkCellAbsent(t, tx, b, ErrConflict)
		})
	}
	_, err := db.SQL().ExecContext(ctx, `UPDATE setup_guide SET updated_by=?`, b.UserID)
	platformOK(t, err)
	checkCellAbsent(t, splitUsersReader(t, db), b, ErrConflict)
	writer := inventoryTx(t, db.SQL())
	_, err = writer.ExecContext(ctx, `UPDATE setup_guide SET updated_by=''`)
	platformOK(t, err)
	checkCellLookup(t, writer, b, SplitCellDirectoryProjection{State: SplitCellDirectoryAbsent})
	_, err = writer.ExecContext(ctx, `PRAGMA query_only=ON`)
	platformOK(t, err)
	if !inactiveCheck(ctx, writer, `PRAGMA query_only`) || !cellWithdrawalReader(ctx, writer) {
		t.Fatal("expected otherwise valid reader settings")
	}
	checkCellAbsent(t, writer, b, ErrConflict)
	platformOK(t, writer.Rollback())
	checkCellAbsent(t, splitUsersReader(t, db), b, ErrConflict)
}

func TestCheckSplitCellDirectoryAbsentDrift(t *testing.T) {
	for name, setup := range map[string]string{
		"combined":       `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`,
		"preparing":      `UPDATE database_role SET role='platform',preparing=1,tenant_id=NULL,platform_instance_id=NULL`,
		"pair-blob":      `UPDATE users SET idp_subject=cast('` + directoryGroup + `' AS BLOB) WHERE username='fixture:first'`,
		"reference-view": `ALTER TABLE idempotent_answers RENAME TO old_answers; CREATE VIEW idempotent_answers AS SELECT * FROM old_answers WHERE 0`,
		"ambiguous-confirmer": `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms,objects)
			SELECT 'a','standing','active',id,1,9,'{"confirmedBy":"one","confirmedBy":"two"}' FROM users LIMIT 1`,
		"json-shadow": `CREATE TABLE json_each(key,type,atom)`,
		"cache-ddl":   `ALTER TABLE verified_team_groups ADD COLUMN extra TEXT`,
		"trigger":     `DROP TRIGGER sign_in_clear_test_on_disable`,
	} {
		t.Run(name, func(t *testing.T) {
			owner := cellDirectoryBinding("viewer")
			db, _ := cellDirectoryFixture(t, owner, false)
			b := missingCellIdentity(owner)
			checkCellAbsent(t, splitUsersReader(t, db), b, nil)
			_, err := db.SQL().ExecContext(t.Context(), setup)
			platformOK(t, err)
			checkCellAbsent(t, splitUsersReader(t, db), b, ErrConflict)
		})
	}
}
