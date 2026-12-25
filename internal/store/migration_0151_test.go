package store

import "testing"

func TestMigration0151SecretStores(t *testing.T) {
	t.Parallel()
	db := openReferenceAt(t, t.Context(), 146)
	defer db.Close()
	secret := `INSERT INTO secrets(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms) VALUES`
	migrationFixtures(t, db, secret+`('sec_typed','dns_1','dns-credential',1,x'01',x'01',0)`)
	platformOK(t, db.migrate(t.Context()))
	if _, err := GetStoreCredential(t.Context(), db.SQL(), "sec_typed"); err != ErrNotFound {
		t.Fatalf("a typed credential from before is in a store: %v", err)
	}
	platformOK(t, SaveSecretStore(t.Context(), db.SQL(), SecretStore{ID: "s", Name: "Bao", Kind: SecretStoreOpenBao, Address: "https://bao.example.test:8200", RoleID: "r", CredentialSecretID: "sec_x", Revision: 1, Created: T(5)}))
	if err := SaveSecretStore(t.Context(), db.SQL(), SecretStore{ID: "other", Name: "Bao", Kind: SecretStoreOpenBao, Revision: 1, Created: T(5)}); err != ErrConflict {
		t.Fatalf("a second store with the same name: %v", err)
	}
	place := StoreCredential{SecretID: "sec_typed", StoreID: "s", Mount: "secret", Path: "a", Form: StoreFormText, Fields: []StoreField{{"username", "user"}}}
	platformOK(t, PutStoreCredential(t.Context(), db.SQL(), place))
	place.StoreID = "gone"
	if err := PutStoreCredential(t.Context(), db.SQL(), place); err == nil {
		t.Fatal("a place in no store")
	}
	if _, err := db.SQL().ExecContext(t.Context(), `DELETE FROM secret_stores`); err == nil {
		t.Fatal("a store went while a credential names it")
	}
	migrationFixtures(t, db, `DELETE FROM secrets WHERE id='sec_typed'`)
	if _, err := GetStoreCredential(t.Context(), db.SQL(), "sec_typed"); err != ErrNotFound {
		t.Fatalf("the place outlived its credential: %v", err)
	}
}
