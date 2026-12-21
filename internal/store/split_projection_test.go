package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"testing"
)

// Never print identifiers, rows or fingerprints, even for synthetic fixtures.
func projectionDigest(t *testing.T, tx *sql.Tx, installation, admin string, want error) string {
	t.Helper()
	ctx := t.Context()
	var before, after int64
	platformOK(t, tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before))
	d, err := SplitAccessProjectionSHA256(ctx, tx, installation, admin)
	if err != want || (want != nil && d != "") || (want == nil && len(d) != 64) {
		t.Fatal("unexpected projection result")
	}
	platformOK(t, tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&after))
	if before != after {
		t.Fatal("projection modified the transaction")
	}
	return d
}

func TestSplitAccessProjectionSHA256V1(t *testing.T) {
	db := splitAdminDB(t)
	migrationFixtures(t, db, `DELETE FROM users WHERE username NOT IN ('admin','locked');
		UPDATE users SET display_name='Ä'||char(10)||'"<&>' WHERE username='admin';
		UPDATE users SET rowid=100 WHERE username='admin'`)
	// Independent byte vector: reverse rowid order, escaped delimiter, quotes,
	// default HTML escapes, UTF-8 and installation/administrator selection.
	const vector = `{"Rule":"local-single-platform-admin-v1","InstallationID":"inst_000000000000000000000001","AdminID":"usr_00000000000000000000000a","Users":2}
{"ID":"usr_00000000000000000000000a","Username":"admin","DisplayName":"Ä\n\"\u003c\u0026\u003e","CreatedMS":11,"Role":"admin","Disabled":0,"Retired":0,"TeamOnly":0,"RequestOnly":0}
{"ID":"usr_00000000000000000000000b","Username":"locked","DisplayName":"","CreatedMS":12,"Role":"operator","Disabled":1,"Retired":0,"TeamOnly":0,"RequestOnly":0}
`
	want := sha256.Sum256([]byte(vector))
	for _, tx := range []*sql.Tx{splitUsersReader(t, db), inventoryTx(t, db.SQL())} {
		if projectionDigest(t, tx, splitAdminInstallation, splitAdminNamed, nil) != hex.EncodeToString(want[:]) {
			t.Fatal("projection no longer matches the canonical v1 byte vector")
		}
	}
}

func TestSplitAccessProjectionSHA256Snapshots(t *testing.T) {
	ctx := t.Context()
	db := splitAdminDB(t)
	reader := splitUsersReader(t, db)
	before := projectionDigest(t, reader, splitAdminInstallation, splitAdminNamed, nil)
	if before == projectionDigest(t, reader, splitAdminInstallation, splitAdminOther, nil) {
		t.Fatal("did not bind the selected administrator")
	}
	writer := inventoryTx(t, db.SQL())
	_, err := writer.ExecContext(ctx, `CREATE TEMP TABLE users(id); CREATE TEMP TABLE instance(id);
		CREATE TEMP TABLE database_role(role); UPDATE main.users SET rowid=100-rowid`)
	platformOK(t, err)
	if before != projectionDigest(t, writer, splitAdminInstallation, splitAdminNamed, nil) {
		t.Fatal("shadow tables or physical ordering affected the digest")
	}
	_, err = writer.ExecContext(ctx, `UPDATE main.users SET disabled=1 WHERE username='reader'`)
	platformOK(t, err)
	after := projectionDigest(t, writer, splitAdminInstallation, splitAdminNamed, nil)
	if after == before {
		t.Fatal("writer missed an uncommitted change")
	}
	platformOK(t, writer.Commit())
	if before != projectionDigest(t, reader, splitAdminInstallation, splitAdminNamed, nil) ||
		after != projectionDigest(t, splitUsersReader(t, db), splitAdminInstallation, splitAdminNamed, nil) {
		t.Fatal("did not honor the caller's snapshot")
	}
}

func TestSplitAccessProjectionSHA256Changes(t *testing.T) {
	db := splitAdminDB(t)
	before := projectionDigest(t, splitUsersReader(t, db), splitAdminInstallation, splitAdminNamed, nil)
	for _, tc := range []struct{ name, change string }{
		{"id", `UPDATE users SET id='usr_000000000000000000000009' WHERE username='locked'`},
		{"login", `UPDATE users SET username='renamed' WHERE username='admin'`},
		{"display", `UPDATE users SET display_name='renamed' WHERE username='admin'`},
		{"time", `UPDATE users SET created_ms=created_ms+1 WHERE username='locked'`},
		{"role", `UPDATE users SET role='viewer' WHERE username='locked'`},
		{"disabled", `UPDATE users SET disabled=0 WHERE username='locked'`},
		{"retired", `UPDATE users SET retired=1,password_hash='' WHERE username='locked'`},
		{"retired-name", `UPDATE users SET display_name='new' WHERE retired=1`},
		{"team", `UPDATE users SET team_only=0 WHERE username='scoped'`},
		{"request", `UPDATE users SET request_only=0 WHERE username='requester'`},
		{"removed", `DELETE FROM users WHERE retired=1`},
		{"added", `INSERT INTO users(id,username,password_hash,role,created_ms,disabled,retired)
			VALUES('usr_000000000000000000000007','old','','viewer',1,1,1)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := inventoryTx(t, db.SQL())
			_, err := tx.ExecContext(t.Context(), tc.change)
			platformOK(t, err)
			if before == projectionDigest(t, tx, splitAdminInstallation, splitAdminNamed, nil) {
				t.Fatal("local projection change did not alter digest")
			}
		})
	}
	const other = "inst_000000000000000000000002"
	tx := inventoryTx(t, db.SQL())
	_, err := tx.ExecContext(t.Context(), `UPDATE instance SET instance_id=?`, other)
	platformOK(t, err)
	if before == projectionDigest(t, tx, other, splitAdminNamed, nil) {
		t.Fatal("did not bind the installation")
	}
}

func TestSplitAccessProjectionSHA256Exclusions(t *testing.T) {
	db := splitAdminDB(t)
	before := projectionDigest(t, splitUsersReader(t, db), splitAdminInstallation, splitAdminNamed, nil)
	// A second fixture has independently generated, shape-only records.
	other := splitAdminDB(t)
	if before != projectionDigest(t, splitUsersReader(t, other), splitAdminInstallation, splitAdminNamed, nil) {
		t.Fatal("independent verifier placeholders affected the digest")
	}
	migrationFixtures(t, db, `UPDATE users SET password_hash=substr(password_hash,1,length(password_hash)-1)||'+' WHERE retired=0;
		INSERT INTO bootstrap(id,token_hash,expires_ms) VALUES(1,hex(randomblob(32)),1);
		INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms)
		SELECT hex(randomblob(32)),id,hex(randomblob(32)),1,3,2 FROM users WHERE username='admin';`+splitAuthorityOther)
	if before != projectionDigest(t, inventoryTx(t, db.SQL()), splitAdminInstallation, splitAdminNamed, nil) {
		t.Fatal("non-projection fields affected the digest")
	}
}

func TestSplitAccessProjectionSHA256Ambiguous(t *testing.T) {
	// Simulate missing uniqueness constraints without changing shipped migrations.
	// Duplicate only non-admin records so the selected account remains eligible.
	const setup = `PRAGMA foreign_keys=OFF;
		CREATE TABLE fixture_users AS SELECT id,username,password_hash,role,disabled,created_ms,
			display_name,team_only,request_only,retired,idp_tenant,idp_subject,idp_login,directory_verified_ms FROM users;
		DROP TABLE users; ALTER TABLE fixture_users RENAME TO users;`
	for _, tc := range []struct{ name, change string }{
		{"duplicate-id", `UPDATE users SET id=(SELECT id FROM users WHERE username='locked') WHERE username='scoped'`},
		{"duplicate-login", `UPDATE users SET username='locked' WHERE username='scoped'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := splitAdminDB(t)
			migrationFixtures(t, db, setup+tc.change+`; PRAGMA foreign_keys=ON;`)
			tx := splitUsersReader(t, db)
			platformOK(t, CheckSplitAdministrator(t.Context(), tx, splitAdminInstallation, splitAdminNamed))
			projectionDigest(t, tx, splitAdminInstallation, splitAdminNamed, ErrConflict)
			projectionDigest(t, inventoryTx(t, db.SQL()), splitAdminInstallation, splitAdminNamed, ErrConflict)
		})
	}
}

func TestSplitAccessProjectionSHA256Refusals(t *testing.T) {
	ctx := t.Context()
	db := splitAdminDB(t)
	tx := splitUsersReader(t, db)
	projectionDigest(t, tx, "inst_000000000000000000000002", splitAdminNamed, ErrConflict)
	projectionDigest(t, tx, splitAdminInstallation, "usr_000000000000000000000000", ErrConflict)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if d, err := SplitAccessProjectionSHA256(cancelled, tx, splitAdminInstallation, splitAdminNamed); d != "" || err != ErrConflict {
		t.Fatal("accepted cancelled query")
	}
	platformOK(t, tx.Rollback())
	for _, invalid := range []*sql.Tx{nil, tx} {
		if d, err := SplitAccessProjectionSHA256(ctx, invalid, splitAdminInstallation, splitAdminNamed); d != "" || err != ErrConflict {
			t.Fatal("accepted invalid transaction")
		}
	}
	for _, tc := range []struct{ name, change string }{
		{"missing", `DELETE FROM users WHERE username='admin'`},
		{"disabled", `UPDATE users SET disabled=1 WHERE username='admin'`},
		{"not-local", `UPDATE users SET idp_login='external' WHERE username='locked'`},
		{"invalid-verifier", `UPDATE users SET password_hash='' WHERE username='locked'`},
		{"invalid-utf8", `UPDATE users SET display_name=CAST(x'ff' AS TEXT) WHERE username='reader'`},
		{"bad-id", `UPDATE users SET id='unknown' WHERE username='reader'`},
		{"ambiguous-flags", `UPDATE users SET request_only=1 WHERE team_only=1`},
		{"role-conflict", `UPDATE users SET team_only=1 WHERE username='locked'`},
		{"empty", `DELETE FROM users`},
		{"platform", `UPDATE database_role SET role='platform'`},
		{"missing-column", `ALTER TABLE users RENAME COLUMN display_name TO other`},
		{"missing-instance", `DELETE FROM instance`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := splitAdminDB(t)
			migrationFixtures(t, db, tc.change)
			projectionDigest(t, splitUsersReader(t, db), splitAdminInstallation, splitAdminNamed, ErrConflict)
			projectionDigest(t, inventoryTx(t, db.SQL()), splitAdminInstallation, splitAdminNamed, ErrConflict)
		})
	}
}
