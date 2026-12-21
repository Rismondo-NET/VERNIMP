package store

import (
	"context"
	"database/sql"
	"testing"
)

// Invented identifiers and inert placeholders, not certificates or envelopes.
const splitAuthorityCA = `INSERT INTO instance VALUES(1,'fixture',1);
	INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms)
	VALUES('sec_aaaaaaaaaaaaaaaaaaaaaaaa','internal-ca','internal-ca-key',1,zeroblob(0),zeroblob(0),1);
	INSERT INTO internal_ca VALUES(1,'fixture','fixture','sec_aaaaaaaaaaaaaaaaaaaaaaaa',1,10,2);`
const splitAuthorityConsole = `INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms)
	VALUES('sec_bbbbbbbbbbbbbbbbbbbbbbbb','console-certificate','console-key',2,zeroblob(0),zeroblob(0),3);
	INSERT INTO console_certificate VALUES(1,'[]','fixture','sec_bbbbbbbbbbbbbbbbbbbbbbbb','01','fixture',2,9,3);`
const splitAuthorityOther = `INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms)
	VALUES('sec_cccccccccccccccccccccccc','other','other-purpose',1,zeroblob(0),zeroblob(0),4);`

func splitAuthorityReader(t *testing.T, db *DB) *sql.Tx {
	t.Helper()
	ro, err := OpenReadOnly(t.Context(), db.Path())
	platformOK(t, err)
	t.Cleanup(func() { _ = ro.Close() })
	return inventoryTx(t, ro.SQL())
}

func TestReadSplitAuthority(t *testing.T) {
	ctx := t.Context()
	db := open(t)
	migrationFixtures(t, db, splitAuthorityCA+splitAuthorityOther+`
		UPDATE platform_updates SET token_id='sec_cccccccccccccccccccccccc';
		INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca','Fixture','','staging',1)`)
	first := splitAuthorityReader(t, db)
	want := SplitAuthority{InternalCASecretID: "sec_aaaaaaaaaaaaaaaaaaaaaaaa"}
	check := func(tx *sql.Tx, expected SplitAuthority) {
		t.Helper()
		got, err := ReadSplitAuthority(ctx, tx)
		if err != nil || got != expected {
			t.Fatal("unexpected authority inventory")
		}
	}
	check(first, want)
	migrationFixtures(t, db, splitAuthorityConsole)
	check(first, want)
	second := splitAuthorityReader(t, db)
	want.ConsoleSecretID = "sec_bbbbbbbbbbbbbbbbbbbbbbbb"
	check(second, want)
	migrationFixtures(t, db, `UPDATE console_certificate SET key_secret_id=''`)
	check(second, want)
	if got, err := ReadSplitAuthority(ctx, splitAuthorityReader(t, db)); err != ErrConflict || got != (SplitAuthority{}) {
		t.Fatal("accepted a broken reference or exposed a partial inventory")
	}
}

func TestReadSplitAuthorityBindingMetadata(t *testing.T) {
	ctx := t.Context()
	db := open(t)
	migrationFixtures(t, db, splitAuthorityCA+splitAuthorityConsole+splitAuthorityOther)
	const add = `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms)
		VALUES('j','preflight_binding','test','worker_host','h','succeeded',json_object('binding',?),1,1,1)`
	_, err := db.SQL().ExecContext(ctx, add, `{"params":{"password_secret_id":"sec_cccccccccccccccccccccccc"}}`)
	platformOK(t, err)
	_, err = ReadSplitAuthority(ctx, splitAuthorityReader(t, db))
	platformOK(t, err)
	for _, binding := range []string{`{"params":{"password_secret_id":"sec_aaaaaaaaaaaaaaaaaaaaaaaa"}}`, `not-json`} {
		_, err := db.SQL().ExecContext(ctx, `UPDATE jobs SET params=json_object('binding',?) WHERE id='j'`, binding)
		platformOK(t, err)
		if got, err := ReadSplitAuthority(ctx, splitAuthorityReader(t, db)); err != ErrConflict || got != (SplitAuthority{}) {
			t.Fatal("accepted ambiguous or unreadable binding metadata")
		}
	}
}

func TestReadSplitAuthorityRefusals(t *testing.T) {
	const base = splitAuthorityCA + splitAuthorityConsole
	for _, tc := range []struct{ name, setup string }{
		{"uninitialized", `INSERT INTO instance VALUES(1,'fixture',1)`},
		{"missing-instance", base + `DELETE FROM instance`},
		{"wrong-role", base + `UPDATE database_role SET role='platform',preparing=1`},
		{"missing-ca", base + `DELETE FROM internal_ca`},
		{"missing-ca-pair", base + `DELETE FROM internal_ca; DELETE FROM secrets WHERE purpose='internal-ca-key'`},
		{"missing-console", base + `DELETE FROM console_certificate`},
		{"dangling-ca", base + `DELETE FROM secrets WHERE purpose='internal-ca-key'`},
		{"dangling-console", base + `DELETE FROM secrets WHERE purpose='console-key'`},
		{"blank-ca", base + `UPDATE internal_ca SET key_secret_id=''`},
		{"blank-console", base + `UPDATE console_certificate SET key_secret_id=''`},
		{"shared-id", base + `UPDATE console_certificate SET key_secret_id=(SELECT key_secret_id FROM internal_ca)`},
		{"swapped", base + `UPDATE internal_ca SET key_secret_id='sec_bbbbbbbbbbbbbbbbbbbbbbbb';
			UPDATE console_certificate SET key_secret_id='sec_aaaaaaaaaaaaaaaaaaaaaaaa'`},
		{"wrong-object", base + `UPDATE secrets SET object_id='other' WHERE purpose='console-key'`},
		{"wrong-purpose", base + `UPDATE secrets SET purpose='other' WHERE object_id='internal-ca'`},
		{"duplicate-ca", base + splitAuthorityOther + `UPDATE secrets SET object_id='internal-ca',purpose='internal-ca-key' WHERE object_id='other'`},
		{"duplicate-console", base + splitAuthorityOther + `UPDATE secrets SET object_id='console-certificate',purpose='console-key' WHERE object_id='other'`},
		{"orphan-object", splitAuthorityCA + splitAuthorityOther + `UPDATE secrets SET object_id='console-certificate' WHERE object_id='other'`},
		{"orphan-purpose", splitAuthorityCA + splitAuthorityOther + `UPDATE secrets SET purpose='console-key' WHERE object_id='other'`},
		{"blob-alias", base + splitAuthorityOther + `UPDATE secrets SET id=CAST((SELECT key_secret_id FROM internal_ca) AS BLOB) WHERE object_id='other'`},
		{"malformed-id", base + `UPDATE secrets SET id='bad' WHERE object_id='internal-ca'; UPDATE internal_ca SET key_secret_id='bad'`},
		{"nul-id", base + `UPDATE secrets SET id=id||char(0) WHERE purpose='console-key'; UPDATE console_certificate SET key_secret_id=key_secret_id||char(0)`},
		{"zero-version", base + `UPDATE secrets SET key_version=0 WHERE purpose='console-key'`},
		{"overflow", base + `UPDATE secrets SET key_version=4294967297 WHERE purpose='internal-ca-key'`},
		{"extra-column", base + `ALTER TABLE internal_ca ADD COLUMN other_secret_id TEXT`},
		{"missing-column", base + `ALTER TABLE console_certificate RENAME COLUMN key_secret_id TO other`},
		{"missing-table", splitAuthorityCA + `ALTER TABLE console_certificate RENAME TO other`},
		{"second-console", base + `ALTER TABLE console_certificate RENAME TO old_console;
			CREATE TABLE console_certificate(id,hosts,cert_pem,key_secret_id,serial,fingerprint,not_before_ms,not_after_ms,issued_ms);
			INSERT INTO console_certificate(id,key_secret_id) VALUES(1,'sec_bbbbbbbbbbbbbbbbbbbbbbbb'),(2,'sec_bbbbbbbbbbbbbbbbbbbbbbbb')`},
		{"shared-update", base + `UPDATE platform_updates SET token_id=(SELECT key_secret_id FROM internal_ca)`},
		{"shared-profile", base + `INSERT INTO ca_profiles(id,name,directory_url,environment,account_key_secret_id,created_ms)
			VALUES('ca','Fixture','','staging',(SELECT key_secret_id FROM console_certificate),1)`},
		{"shared-flow", base + `INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,config_version,state,credential_id,created_ms,expires_ms)
			VALUES('flow',hex(randomblob(32)),hex(randomblob(32)),'sign_in',1,'pending',(SELECT key_secret_id FROM internal_ca),1,3)`},
		{"second-ca", base + `ALTER TABLE internal_ca RENAME TO old_ca;
			CREATE TABLE internal_ca(id,cert_pem,fingerprint,key_secret_id,not_before_ms,not_after_ms,created_ms);
			INSERT INTO internal_ca(id,key_secret_id) VALUES(1,'sec_aaaaaaaaaaaaaaaaaaaaaaaa'),(2,'sec_aaaaaaaaaaaaaaaaaaaaaaaa')`},
		{"missing-other-reference", base + `ALTER TABLE ldap_sign_in RENAME COLUMN bind_secret_id TO other`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := open(t)
			migrationFixtures(t, db, tc.setup)
			if got, err := ReadSplitAuthority(t.Context(), splitAuthorityReader(t, db)); err != ErrConflict || got != (SplitAuthority{}) {
				t.Fatal("expected sanitized refusal without partial inventory")
			}
		})
	}
}

func TestReadSplitAuthorityTransactions(t *testing.T) {
	ctx := t.Context()
	db := open(t)
	migrationFixtures(t, db, splitAuthorityCA)
	src := splitAuthorityReader(t, db)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuse := func(ctx context.Context, tx *sql.Tx) {
		t.Helper()
		if got, err := ReadSplitAuthority(ctx, tx); err != ErrConflict || got != (SplitAuthority{}) {
			t.Fatal("accepted invalid snapshot or returned partial data")
		}
	}
	refuse(ctx, nil)
	refuse(cancelled, src)
	refuse(ctx, inventoryTx(t, db.SQL()))
	platformOK(t, src.Rollback())
	refuse(ctx, src)
}

func TestSplitAuthorityReferenceCoverage(t *testing.T) {
	// Every SQL FK or conventional secret ID must be either an authority
	// reference or covered by the explicit other-owner check.
	seen := map[secretColumn]bool{{"internal_ca", "key_secret_id"}: true, {"console_certificate", "key_secret_id"}: true}
	for _, ref := range splitAuthorityOtherRefs() {
		key := secretColumn(ref)
		if seen[key] {
			t.Fatal("duplicate reference classification")
		}
		seen[key] = true
	}
	for _, col := range secretColumns(t) {
		if !seen[col] {
			t.Fatal("unclassified secret reference")
		}
		delete(seen, col)
	}
	if len(seen) != 1 || !seen[secretColumn{"sign_in_flows", "credential_id"}] {
		t.Fatal("unexpected reference inventory")
	}
}
