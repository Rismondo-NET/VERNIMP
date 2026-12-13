package keystore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestDeleteRequiresMatchingScopeAndCanRollBack(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "keys.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(1, kek)
	if err != nil {
		t.Fatal(err)
	}
	keys := &Keystore{Vault: v, Clock: clock.Real()}
	id, err := keys.Put(ctx, db.SQL(), "request", PurposeCertificateKey, vault.SecretString("test key"))
	if err != nil {
		t.Fatal(err)
	}

	for _, scope := range [][2]string{{"other-request", PurposeCertificateKey}, {"request", PurposeAccountKey}} {
		err := db.Tx(ctx, func(tx *sql.Tx) error { return keys.Delete(ctx, tx, id, scope[0], scope[1]) })
		if !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("delete with the wrong scope: %v", err)
		}
	}
	rollback := errors.New("simulate a failed audit append")
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		if err := keys.Delete(ctx, tx, id, "request", PurposeCertificateKey); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("delete and roll back: %v", err)
	}
	if _, err := store.GetSecret(ctx, db.SQL(), id); err != nil {
		t.Fatalf("rolled-back deletion removed the key: %v", err)
	}
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		return keys.Delete(ctx, tx, id, "request", PurposeCertificateKey)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetSecret(ctx, db.SQL(), id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("committed deletion left the key behind: %v", err)
	}
}
