package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Measure the schema walk, not migration, opening the file or starting a reader.
func BenchmarkSplitSecretColumnsKnown(b *testing.B) {
	data, err := emptySchemaBytes()
	if err != nil {
		b.Fatal(err)
	}
	path := filepath.Join(b.TempDir(), "schema.db")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		b.Fatal(err)
	}
	ctx := b.Context()
	db, err := OpenReadOnly(ctx, path)
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	tx, err := db.SQL().BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Rollback()
	if !splitSecretColumnsKnown(ctx, tx) {
		b.Fatal("unexpected initial column inventory")
	}
	b.ReportAllocs()
	for b.Loop() {
		if !splitSecretColumnsKnown(ctx, tx) {
			b.Fatal("column inventory changed")
		}
	}
}

func TestSplitSecretColumnsKnown(t *testing.T) {
	db := open(t)
	for _, tc := range []struct {
		name, change string
		want         bool
	}{
		{"suffix", `ALTER TABLE versions ADD COLUMN future_SECRET_Id TEXT`, false},
		{"standalone", `ALTER TABLE versions ADD COLUMN SeCrEt_Id TEXT`, false},
		{"generated", `ALTER TABLE versions ADD COLUMN future_secret_id TEXT AS ('') VIRTUAL`, false},
		{"fk-only", `ALTER TABLE versions ADD COLUMN future TEXT REFERENCES SeCrEtS(id)`, false},
		{"same-column-other-table", `ALTER TABLE versions ADD COLUMN token_id TEXT REFERENCES secrets(id)`, false},
		{"renamed-fk", `ALTER TABLE platform_updates RENAME COLUMN token_id TO other`, false},
		// Isolate the non-conventional name: only the FK makes it a reference.
		{"missing-fk", `DROP TABLE platform_updates; CREATE TABLE platform_updates(token_id TEXT)`, false},
		{"repeated-fk", `DROP TABLE platform_updates; CREATE TABLE platform_updates(token_id TEXT,
			FOREIGN KEY(TOKEN_ID) REFERENCES SeCrEtS(id), FOREIGN KEY(token_id) REFERENCES secrets(id))`, true},
		{"mixed-case-fk", `DROP TABLE platform_updates; CREATE TABLE platform_updates(token_id TEXT,
			FOREIGN KEY(TOKEN_ID) REFERENCES SeCrEtS(id))`, true},
		{"missing-flow", `ALTER TABLE sign_in_flows RENAME COLUMN credential_id TO other`, false},
		{"renamed-case", `ALTER TABLE versions RENAME COLUMN key_secret_id TO KEY_SECRET_ID`, false},
		{"other-fk", `ALTER TABLE versions ADD COLUMN token_id TEXT REFERENCES users(id)`, true},
		{"temp-table", `CREATE TEMP TABLE versions(future_secret_id TEXT)`, true},
		{"temp-columns", `CREATE TEMP TABLE pragma_table_xinfo(v)`, false},
		{"temp-keys", `CREATE TEMP TABLE pragma_foreign_key_list(v)`, false},
		{"main-columns", `CREATE TABLE pragma_table_xinfo(v)`, false},
		{"main-keys", `CREATE TABLE pragma_foreign_key_list(v)`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			tx := inventoryTx(t, db.SQL())
			if !splitSecretColumnsKnown(ctx, tx) {
				t.Fatal("unexpected initial column inventory")
			}
			_, err := tx.ExecContext(ctx, `SAVEPOINT original`)
			platformOK(t, err)
			_, err = tx.ExecContext(ctx, tc.change)
			platformOK(t, err)
			if splitSecretColumnsKnown(ctx, tx) != tc.want {
				t.Fatal("unexpected column classification after schema change")
			}
			_, err = tx.ExecContext(ctx, `ROLLBACK TO original`)
			platformOK(t, err)
			if !splitSecretColumnsKnown(ctx, tx) {
				t.Fatal("did not observe restored schema")
			}
		})
	}
}

func TestSplitSecretColumnsKnownSnapshots(t *testing.T) {
	ctx := t.Context()
	db := open(t)
	prior := splitUsersReader(t, db)
	if !splitSecretColumnsKnown(ctx, prior) {
		t.Fatal("unexpected initial column inventory")
	}
	migrationFixtures(t, db, `ALTER TABLE versions ADD COLUMN extra TEXT REFERENCES secrets(id)`)
	fresh := splitUsersReader(t, db)
	if !splitSecretColumnsKnown(ctx, prior) || splitSecretColumnsKnown(ctx, fresh) {
		t.Fatal("column inventory did not follow the transaction snapshot")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if splitSecretColumnsKnown(cancelled, prior) {
		t.Fatal("accepted a cancelled read")
	}
	platformOK(t, prior.Rollback())
	if splitSecretColumnsKnown(ctx, prior) {
		t.Fatal("accepted an ended transaction")
	}
}
