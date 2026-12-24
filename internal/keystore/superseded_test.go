package keystore

import (
	"crypto/rand"
	"database/sql"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Replacing a credential clears what no longer opens, so the page that names a
// broken credential is also the page that settles it.
func TestDropSuperseded(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "keys.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	must(t, err)
	t.Cleanup(func() { _ = db.Close() })
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	v, err := vault.New(1, kek)
	must(t, err)
	keys := &Keystore{Vault: v, Clock: clock.Real()}
	put := func(object, purpose string) string {
		id, err := keys.Put(ctx, db.SQL(), object, purpose, vault.SecretString("sample"))
		must(t, err)
		return id
	}
	spoil := func(id string) {
		_, err := db.SQL().ExecContext(ctx, `UPDATE secrets SET ciphertext=zeroblob(64) WHERE id=?`, id)
		must(t, err)
	}
	drop := func(current, previous string) []string {
		must(t, db.Tx(ctx, func(tx *sql.Tx) error {
			return keys.DropSuperseded(ctx, tx, "dns_1", PurposeDNSCredential, current, previous)
		}))
		ids, err := store.SecretIDs(ctx, db.SQL(), "dns_1", PurposeDNSCredential)
		must(t, err)
		return ids
	}
	other, purpose := put("dns_2", PurposeDNSCredential), put("dns_1", PurposeDeviceToken)
	spoil(other)
	oldest, previous, current := put("dns_1", PurposeDNSCredential), put("dns_1", PurposeDNSCredential), put("dns_1", PurposeDNSCredential)
	if got := drop(current, previous); !slices.Equal(got, []string{previous, current}) {
		t.Fatalf("a run may still use %s: kept %v, dropped wrongly or kept %s", previous, got, oldest)
	}
	spoil(previous)
	if got := drop(current, previous); !slices.Equal(got, []string{current}) {
		t.Fatalf("an unreadable credential stayed: %v", got)
	}
	for _, id := range []string{other, purpose} {
		if _, err := store.GetSecret(ctx, db.SQL(), id); err != nil {
			t.Fatalf("a credential of something else went: %v", err)
		}
	}

	// Erasing keeps the row, and only an unreadable value goes.
	erase := func(id string) string {
		must(t, db.Tx(ctx, func(tx *sql.Tx) error { return keys.EraseUnreadable(ctx, tx, id, "dns_1", PurposeDNSCredential) }))
		value, err := keys.Get(ctx, db.SQL(), id, "dns_1", PurposeDNSCredential)
		must(t, err)
		defer value.Zero()
		return string(value.Reveal())
	}
	if erase(current) != "sample" {
		t.Fatal("a readable credential was erased")
	}
	spoil(current)
	if erase(current) == "sample" {
		t.Fatal("an unreadable credential came back")
	}
	if err := db.Tx(ctx, func(tx *sql.Tx) error { return keys.Erase(ctx, tx, current, "dns_2", PurposeDNSCredential) }); err != store.ErrNotFound {
		t.Fatalf("erased a credential of another object: %v", err)
	}
}
