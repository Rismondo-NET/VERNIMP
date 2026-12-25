package secretstore_test

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/secretstore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/baodouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const place = "secret/dns/example"

type lab struct {
	*testing.T
	bao    *baodouble.Server
	db     *store.DB
	keys   *keystore.Keystore
	reader *secretstore.Reader
	store  store.SecretStore

	revision int64
}

func (l *lab) ok(err error) {
	l.Helper()
	if err != nil {
		l.Fatal(err)
	}
}

func newLab(t *testing.T) *lab {
	t.Parallel()
	l := &lab{T: t, bao: baodouble.New(t)}
	path := filepath.Join(t.TempDir(), "keys.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(t.Context(), path)
	l.ok(err)
	t.Cleanup(func() { _ = db.Close() })
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	v, err := vault.New(1, kek)
	l.ok(err)
	l.db, l.keys = db, &keystore.Keystore{Vault: v, Clock: clock.Real()}
	reader := &secretstore.Reader{Keystore: l.keys, Guard: &netguard.Guard{LoopbackForTests: true}, Clock: clock.Real(),
		Policies: func() []netguard.Policy { return []netguard.Policy{{AllowLoopback: true}} }}
	l.keys.ReadStore, l.reader = reader.Read, reader
	l.store = store.SecretStore{ID: "sst_1", Name: "Bao", Kind: store.SecretStoreOpenBao, Address: l.bao.URL, TrustedRootsPEM: l.bao.RootsPEM(), RoleID: l.bao.RoleID, Revision: 1}
	l.store.CredentialSecretID, err = l.keys.Put(t.Context(), db.SQL(), l.store.ID, keystore.PurposeSecretStore, vault.SecretString(l.bao.SecretID))
	l.ok(err)
	l.save()
	return l
}

// save stores a change of the store.
func (l *lab) save() {
	l.Helper()
	l.revision++
	l.store.Revision = l.revision
	l.ok(store.SaveSecretStore(l.Context(), l.db.SQL(), l.store))
}

func (l *lab) point(typed, form string, fields ...store.StoreField) (id string) {
	l.Helper()
	id, err := l.keys.Put(l.Context(), l.db.SQL(), "dns_1", keystore.PurposeDNSCredential, vault.SecretString(typed))
	l.ok(err)
	mount, path, _ := strings.Cut(place, "/")
	l.ok(store.PutStoreCredential(l.Context(), l.db.SQL(), store.StoreCredential{SecretID: id, StoreID: l.store.ID, Mount: mount, Path: path, Form: form, Fields: fields}))
	return id
}

func (l *lab) read(id string) (string, error) {
	s, err := l.keys.Credential(l.Context(), l.db.SQL(), id, "dns_1", keystore.PurposeDNSCredential)
	return string(s.Reveal()), err
}

func TestCredentialIsReadAtEveryUse(t *testing.T) {
	l := newLab(t)
	l.bao.Set(place, map[string]any{"pw": "first\n", "number": 12345678901234567, "none": nil})
	id := l.point(`{"server":"ns.example.test"}`, store.StoreFormObject, store.StoreField{Name: "secret", From: "pw"}, store.StoreField{Name: "pin", From: "number"})
	check := func(want string) {
		t.Helper()
		got, err := l.read(id)
		l.ok(err)
		var m map[string]string
		l.ok(json.Unmarshal([]byte(got), &m))
		if m["server"] != "ns.example.test" || m["secret"] != want || m["pin"] != "12345678901234567" {
			t.Fatal(m)
		}
	}
	check("first")
	l.bao.Set(place, map[string]any{"pw": "second", "number": 12345678901234567})
	check("second")
	if n := l.bao.Reads(place); n != 2 {
		t.Fatalf("%d reads for two uses", n)
	}
	if n := l.bao.OpenTokens(); n != 0 {
		t.Fatalf("%d tokens were not revoked", n)
	}
	// Without the store nothing is handed out, and what only describes the
	// provider calls nobody.
	if _, err := l.keys.Get(t.Context(), l.db.SQL(), id, "dns_1", keystore.PurposeDNSCredential); err != keystore.ErrInStore {
		t.Fatal(err)
	}
	local, err := l.keys.Local(t.Context(), l.db.SQL(), id, "dns_1", keystore.PurposeDNSCredential)
	l.ok(err)
	if s := string(local.Reveal()); !strings.Contains(s, "ns.example.test") || strings.Contains(s, "second") || l.bao.Reads(place) != 2 {
		t.Fatal("the local credential is not local")
	}
	// Nothing from the store is in the database; its place goes with the row.
	c, err := store.GetStoreCredential(t.Context(), l.db.SQL(), id)
	l.ok(err)
	if c.RefusedVersion != "" || strings.Contains(fmt.Sprint(c), "second") {
		t.Fatalf("%+v", c)
	}
	l.ok(l.db.Tx(t.Context(), func(tx *sql.Tx) error { return store.DeleteSecret(t.Context(), tx, id) }))
	if _, err := store.GetStoreCredential(t.Context(), l.db.SQL(), id); err != store.ErrNotFound {
		t.Fatal(err)
	}
}

func TestPartsMakeOneText(t *testing.T) {
	l := newLab(t)
	l.bao.Set(place, map[string]any{"user": "svc", "pw": "a:b"})
	user, password := store.StoreField{Name: "username", From: "user"}, store.StoreField{Name: "password", From: "pw"}
	if got, err := l.read(l.point("", store.StoreFormText, user, password)); err != nil || got != "svc:a:b" {
		t.Fatal(got, err)
	}
	if _, err := l.read(l.point("", store.StoreFormText, password, user)); cause.Of(err).Code != cause.SecretStoreFieldColon {
		t.Fatal(err)
	}
}

func TestEveryFailureHasItsCause(t *testing.T) {
	l := newLab(t)
	good := l.store
	id := l.point(`{}`, store.StoreFormObject, store.StoreField{Name: "secret", From: "pw"})
	fill := func() { l.bao.Set(place, map[string]any{"pw": "invented-value"}) }
	status := func(path string, code int) func() {
		return func() {
			l.bao.Fail = func(w http.ResponseWriter, r *http.Request) bool {
				if !strings.Contains(r.URL.Path, path) {
					return false
				}
				w.Header().Set("Location", "https://elsewhere.example.test/")
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(code)
				_, _ = w.Write([]byte(baodouble.EchoedText))
				return true
			}
		}
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	l.ok(err)
	l.ok(closed.Close())
	for name, tc := range map[string]struct {
		break_ func()
		want   string
	}{
		"not running":       {func() { l.store.Address = "https://" + closed.Addr().String() }, cause.SecretStoreUnreachable},
		"sealed":            {status("login", 503), cause.SecretStoreUnreachable},
		"too many requests": {status("/data/", 429), cause.SecretStoreUnreachable},
		"other CA":          {func() { l.store.TrustedRootsPEM = "" }, cause.SecretStoreUntrusted},
		"blocked address":   {func() { l.store.Address = "https://169.254.169.254" }, cause.SecretStoreAddressRefused},
		"redirect":          {status("login", 307), cause.SecretStoreUnexpected},
		"other service":     {status("login", 200), cause.SecretStoreUnexpected},
		"wrong role":        {func() { l.store.RoleID = "other" }, cause.SecretStoreSignIn},
		"wrong namespace":   {func() { l.store.Namespace = "team" }, cause.SecretStoreLocked},
		"no right":          {func() { l.bao.Deny(place, true) }, cause.SecretStoreNoAccess},
		"deleted":           {func() { l.bao.Delete(place) }, cause.SecretStoreDeleted},
		"no field":          {func() { l.bao.Set(place, map[string]any{"password": "invented-value"}) }, cause.SecretStoreFieldMissing},
		"empty field":       {func() { l.bao.Set(place, map[string]any{"pw": ""}) }, cause.SecretStoreFieldMissing},
		"object":            {func() { l.bao.Set(place, map[string]any{"pw": map[string]any{"a": 1}}) }, cause.SecretStoreFieldMissing},
	} {
		l.store, l.bao.Fail = good, nil
		l.bao.Deny(place, false)
		fill()
		tc.break_()
		l.save()
		_, err := l.read(id)
		why := cause.Of(err)
		if why.Code != tc.want || !secretstore.Is(err) || remote.KindOf(err) != remote.Retryable {
			t.Errorf("%s: %v (%s)", name, err, why.Code)
			continue
		}
		e, _ := remote.As(err)
		if e.Host == "" || slices.Contains([]string{"sealed", "too many requests", "wrong role", "wrong namespace"}, name) != (e.RetryAfter > 0) {
			t.Errorf("%s: %+v", name, e)
		}
		said := err.Error() + cause.Sentence(why, false) + fmt.Sprint(why.Evidence)
		for _, never := range []string{baodouble.EchoedText, "invented-", "elsewhere"} {
			if strings.Contains(said, never) {
				t.Errorf("%s says %q: %s", name, never, said)
			}
		}
		if !strings.Contains(cause.Sentence(why, false), "Bao") {
			t.Errorf("%s does not name the store: %s", name, cause.Sentence(why, false))
		}
	}
	l.store, l.bao.Fail = good, nil
	l.save()
	missing := l.point(`{}`, store.StoreFormObject, store.StoreField{Name: "secret", From: "pw"})
	_, err = l.db.SQL().ExecContext(t.Context(), `UPDATE secret_store_credentials SET path='nowhere' WHERE secret_id=?`, missing)
	l.ok(err)
	if _, err := l.read(missing); cause.Of(err).Code != cause.SecretStoreMissing {
		t.Fatal(err)
	}
	if n := l.bao.OpenTokens(); n != 0 {
		t.Fatalf("%d tokens were not revoked", n)
	}
}

// VERNIMP alone never locks the role, also when the AppRole is entered as two
// stores. A person is told when it is locked.
func TestRefusedSignInsDoNotLockTheRole(t *testing.T) {
	l := newLab(t)
	l.bao.Set(place, map[string]any{"pw": "invented-value"})
	id := l.point(`{}`, store.StoreFormObject, store.StoreField{Name: "secret", From: "pw"})
	old := l.bao.SecretID
	l.bao.Refuse("invented-new-secret-id")
	l.store.ID, l.store.Name = "sst_2", "Bao again"
	var err error
	l.store.CredentialSecretID, err = l.keys.Put(t.Context(), l.db.SQL(), l.store.ID, keystore.PurposeSecretStore, vault.SecretString(old))
	l.ok(err)
	l.save()
	again := l.point(`{}`, store.StoreFormObject, store.StoreField{Name: "secret", From: "pw"})
	var all sync.WaitGroup
	for i := range 12 {
		id := []string{id, again}[i%2]
		all.Go(func() {
			if _, err := l.read(id); cause.Of(err).Code != cause.SecretStoreSignIn {
				t.Error(err)
			}
		})
	}
	all.Wait()
	if n := l.bao.SignIns(); n != 1 {
		t.Fatalf("%d sign-ins with a secret ID that was refused", n)
	}
	names := func(secretID string) error {
		_, err := l.reader.Names(t.Context(), l.store, vault.SecretString(secretID), "", "")
		return err
	}
	l.ok(names(l.bao.SecretID)) // a person asks at once; it says nothing about the old secret ID
	if _, err := l.read(id); cause.Of(err).Code != cause.SecretStoreSignIn || l.bao.SignIns() != 2 {
		t.Fatal(err, l.bao.SignIns())
	}
	for range 5 {
		if err := names(old); cause.Of(err).Code != cause.SecretStoreSignIn {
			t.Fatal(err)
		}
	}
	if err := names(l.bao.SecretID); cause.Of(err).Code != cause.SecretStoreLocked {
		t.Fatalf("the right secret ID at a locked role: %v", err)
	}
	l.bao.Unlock()
	l.ok(names(l.bao.SecretID))
}

func TestNamesWithoutValues(t *testing.T) {
	l := newLab(t)
	l.bao.Set(place, map[string]any{"b": "invented-value", "a": "", "bad\nname": "x"})
	reader := &secretstore.Reader{Guard: &netguard.Guard{LoopbackForTests: true}, Clock: clock.Real(), Policies: func() []netguard.Policy { return []netguard.Policy{{AllowLoopback: true}} }}
	names, err := reader.Names(t.Context(), l.store, vault.SecretString(l.bao.SecretID), "secret", "dns/example")
	if err != nil || !slices.Equal(names, []string{"a", "b"}) {
		t.Fatal(names, err)
	}
}

func TestCleanPath(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{" /secret/ ": "secret", "a/b c/d": "a/b c/d", "": "", "/": "", "a//b": "", "a/../b": "", ".": "", "a\nb": ""} {
		if got, ok := secretstore.CleanPath(in); got != want || ok != (want != "") {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
}
