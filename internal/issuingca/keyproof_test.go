package issuingca

import (
	"bytes"
	"crypto/x509/pkix"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// A snapshot is proved as the server would read it. An issuing key that a
// credential of a secret store names is refused, as signing with it would be.
// A snapshot from before secret stores is proved without that table.
func TestSnapshotKeyNamedByAStoreCredentialIsNotProved(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "snapshot.sqlite")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	v, err := vault.New(1, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	keys := &keystore.Keystore{Vault: v, Clock: clock.NewFake(clock.Real().Now())}
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewManualCSR(key, []string{"ca.example.test"}, pkix.Name{CommonName: "ca.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pki.MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Zero()
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := db.SQL().ExecContext(ctx, stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	id, err := keys.Put(ctx, db.SQL(), "ca_proof", keyPurpose, raw)
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca_proof','proof','','lab',0)`)
	exec(`INSERT INTO issuing_ca_profiles(ca_profile_id,kind,policy) VALUES('ca_proof','subordinate','{}')`)
	exec(`INSERT INTO issuing_ca_requests(ca_profile_id,generation,csr_der,key_secret_id,issuer_url,crl_url) VALUES('ca_proof',1,?,?,'','')`, csr, id)
	if err := ProveSnapshotKeys(ctx, db.SQL(), keys); err != nil {
		t.Fatalf("a usable key was refused: %v", err)
	}

	exec(`INSERT INTO secret_stores(id,name,kind,address,role_id,credential_secret_id,created_ms) VALUES('sst_test','store','openbao','https://store.example.test','role','sec_none',0)`)
	exec(`INSERT INTO secret_store_credentials(secret_id,store_id,mount,path,form,fields) VALUES(?,'sst_test','kv','ca','object','[]')`, id)
	if err := ProveSnapshotKeys(ctx, db.SQL(), keys); err == nil {
		t.Fatal("the snapshot was approved although the server cannot open this issuing key")
	}
	if unproven, err := UnprovenKeys(ctx, db.SQL(), keys); err != nil || unproven[id] != "ca_proof" {
		t.Fatalf("unproven keys: %v, %v", unproven, err)
	}

	exec(`DROP TABLE secret_store_credentials`)
	if err := ProveSnapshotKeys(ctx, db.SQL(), keys); err != nil {
		t.Fatalf("a snapshot from before secret stores was refused: %v", err)
	}
}
