package keystore

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func exec(t *testing.T, db *store.DB, query string, args ...any) {
	t.Helper()
	_, err := db.SQL().ExecContext(t.Context(), query, args...)
	must(t, err)
}

func generated(t *testing.T) vault.Secret {
	t.Helper()
	key, err := randomKey()
	must(t, err)
	t.Cleanup(key.Zero)
	return key
}

func installation(t *testing.T, version uint32, key vault.Secret) *Keystore {
	t.Helper()
	v, err := vault.New(version, key.Reveal())
	must(t, err)
	t.Cleanup(v.Zero)
	return &Keystore{Vault: v, Clock: clock.NewFake(store.T(10))}
}

type keyFixture struct {
	platform, cell         *store.DB
	platformPath, cellPath string
	root                   vault.Secret
	k                      *Keystore
}

func (f *keyFixture) restart(t *testing.T) {
	t.Helper()
	if f.platform != nil {
		must(t, f.cell.Close())
		must(t, f.platform.Close())
		f.k.Vault.Zero()
	}
	var err error
	f.platform, err = store.Open(t.Context(), f.platformPath)
	must(t, err)
	f.cell, err = store.Open(t.Context(), f.cellPath)
	must(t, err)
	f.k = installation(t, 1, f.root)
}

func fixture(t *testing.T) *keyFixture {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	f := &keyFixture{platformPath: filepath.Join(dir, "platform.db"), cellPath: filepath.Join(dir, "cell.db"), root: generated(t)}
	dbfixture.Seed(t, f.platformPath)
	dbfixture.Seed(t, f.cellPath)
	f.restart(t)
	t.Cleanup(func() { _ = f.cell.Close(); _ = f.platform.Close() })
	q := f.platform.SQL()
	must(t, store.CreateInstance(ctx, q, "instance", store.T(1)))
	combined := store.DatabaseRole{Role: "combined"}
	preparing := store.DatabaseRole{Role: "platform", Preparing: true}
	must(t, store.SetDatabaseRole(ctx, q, combined, preparing))
	for _, id := range []string{"a", "b"} {
		must(t, store.CreateTenant(ctx, q, store.Tenant{ID: id, Name: "sample-" + id, SchemaVersion: 102, Created: store.T(1)}))
		must(t, f.k.CreateTenantKey(ctx, f.platform, id))
	}
	must(t, store.SetDatabaseRole(ctx, q, preparing, store.DatabaseRole{Role: "platform"}))
	must(t, store.SetDatabaseRole(ctx, f.cell.SQL(), combined, store.DatabaseRole{Role: "tenant", TenantID: "a", PlatformInstanceID: "instance"}))
	return f
}

func (f *keyFixture) load(t *testing.T, id string) *vault.Vault {
	t.Helper()
	v, err := f.k.LoadTenantVault(t.Context(), f.platform, id)
	must(t, err)
	t.Cleanup(v.Zero)
	return v
}

func (f *keyFixture) sealed(t *testing.T, id string, version uint32) vault.Sealed {
	t.Helper()
	sl, err := store.GetSealedTenantKey(t.Context(), f.platform.SQL(), id, version)
	must(t, err)
	return sl
}

func sealSample(t *testing.T, v *vault.Vault) vault.Sealed {
	t.Helper()
	s := vault.SecretString("example value")
	defer s.Zero()
	sl, err := v.Seal("object", "purpose", s)
	must(t, err)
	return sl
}

func checkSample(t *testing.T, v *vault.Vault, sl vault.Sealed) {
	t.Helper()
	s, err := v.Open("object", "purpose", sl)
	must(t, err)
	defer s.Zero()
	if !bytes.Equal(s.Reveal(), []byte("example value")) {
		t.Fatal("sample changed")
	}
}

func TestTenantKeyIsolationAndAuthentication(t *testing.T) {
	ctx := t.Context()
	f := fixture(t)
	a, b := f.load(t, "a"), f.load(t, "b")
	sample := sealSample(t, a)
	checkSample(t, f.load(t, "a"), sample)
	mac := func(v *vault.Vault) []byte {
		sum, err := v.MAC("test", []byte("same input"))
		must(t, err)
		return sum
	}
	for _, other := range []*vault.Vault{b, f.k.Vault} {
		if bytes.Equal(mac(a), mac(other)) {
			t.Fatal("shared MAC across key domains")
		}
		if s, err := other.Open("object", "purpose", sample); !errors.Is(err, vault.ErrOpen) || !s.IsZero() {
			t.Fatal("foreign envelope opened")
		}
	}
	if err := f.k.CreateTenantKey(ctx, f.platform, "a"); !errors.Is(err, store.ErrConflict) {
		t.Fatal("replaced initial tenant key")
	}
	if v, err := f.k.LoadTenantVault(ctx, f.platform, "absent"); v != nil || !errors.Is(err, store.ErrNotFound) {
		t.Fatal("missing ring accepted")
	}
	refuse := func(k *Keystore) {
		t.Helper()
		if v, err := k.LoadTenantVault(ctx, f.platform, "a"); v != nil || !errors.Is(err, vault.ErrOpen) {
			t.Fatal("returned unauthenticated or partial ring")
		}
	}
	refuse(installation(t, 1, generated(t)))
	first, foreign := f.sealed(t, "a", 1), f.sealed(t, "b", 1)
	exec(t, f.platform, `UPDATE tenant_keys SET wrapped_dek=?,ciphertext=? WHERE tenant_id='a'`, foreign.WrappedDEK, foreign.Ciphertext)
	refuse(f.k) // same tenant-key version, same wrapping key, different tenant
	exec(t, f.platform, `UPDATE tenant_keys SET wrapped_dek=?,ciphertext=? WHERE tenant_id='a'`, first.WrappedDEK, first.Ciphertext)
	must(t, f.k.RotateTenantKey(ctx, f.platform, f.cell, "a", 2))
	original := f.sealed(t, "a", 2)
	altered := f.sealed(t, "a", 2)
	altered.Ciphertext[0] ^= 1
	for _, bad := range []vault.Sealed{first, altered} {
		exec(t, f.platform, `UPDATE tenant_keys SET wrapped_dek=?,ciphertext=? WHERE tenant_id='a' AND version=2`, bad.WrappedDEK, bad.Ciphertext)
		refuse(f.k)
	}
	exec(t, f.platform, `UPDATE tenant_keys SET wrapped_dek=?,ciphertext=? WHERE tenant_id='a' AND version=2`, original.WrappedDEK, original.Ciphertext)
	if _, err := f.platform.SQL().ExecContext(ctx, `UPDATE tenant_keys SET ciphertext=substr(ciphertext,1,59) WHERE tenant_id='a'`); err == nil {
		t.Fatal("truncated envelope stored")
	}
	// Test the reader independently of 0097's length constraint by corrupting
	// the test file on a pinned connection, then restoring checks before use.
	conn, err := f.platform.SQL().Conn(ctx)
	must(t, err)
	_, err = conn.ExecContext(ctx, `PRAGMA ignore_check_constraints=ON; UPDATE tenant_keys SET wrapped_dek=substr(wrapped_dek,1,10) WHERE tenant_id='a' AND version=1; PRAGMA ignore_check_constraints=OFF`)
	must(t, conn.Close())
	must(t, err)
	refuse(f.k)
}

func TestTenantKeyRequiresPlatform(t *testing.T) {
	ctx := t.Context()
	f := fixture(t)
	q := f.cell.SQL()
	// Give the wrong file a valid row to load and an eligible tenant to
	// provision, so missing metadata cannot mask a missing role check.
	for _, id := range []string{"a", "b"} {
		must(t, store.CreateTenant(ctx, q, store.Tenant{ID: id, Name: "sample-" + id, SchemaVersion: 102, Created: store.T(1)}))
	}
	must(t, store.CreateTenantKey(ctx, q, "a", 1, f.sealed(t, "a", 1), store.T(1)))
	role, err := store.GetDatabaseRole(ctx, q)
	must(t, err)
	for _, name := range []string{"tenant", "combined"} {
		if name == "combined" {
			must(t, store.SetDatabaseRole(ctx, q, role, store.DatabaseRole{Role: name}))
		}
		if err := f.k.CreateTenantKey(ctx, f.cell, "b"); err == nil {
			t.Fatalf("created a tenant key in a %s file", name)
		}
		if v, err := f.k.LoadTenantVault(ctx, f.cell, "a"); err == nil || v != nil {
			t.Fatalf("loaded a tenant key from a %s file", name)
		}
	}
}

func TestTenantRecovery(t *testing.T) {
	ctx := t.Context()
	f := fixture(t)
	first := sealSample(t, f.load(t, "a"))
	must(t, f.k.RotateTenantKey(ctx, f.platform, f.cell, "a", 2))
	second := sealSample(t, f.load(t, "a"))
	f.k.Clock = clock.NewFake(store.T(20))
	data, code, err := f.k.CreateRecoveryPackage(ctx, f.platform, "a")
	must(t, err)
	defer code.Zero()
	if code.Len() != vault.KeySize || bytes.Contains(data, code.Reveal()) {
		t.Fatal("invalid recovery code handling")
	}
	v, err := OpenRecoveryPackage("a", data, code)
	must(t, err)
	defer v.Zero()
	if v.CurrentVersion() != 2 {
		t.Fatal("incorrect recovered active version")
	}
	checkSample(t, v, first)
	checkSample(t, v, second)
	refuse := func(id string, data []byte, code vault.Secret) {
		t.Helper()
		if got, err := OpenRecoveryPackage(id, data, code); got != nil || !errors.Is(err, ErrRecovery) {
			t.Fatal("invalid recovery returned a ring or wrong error")
		}
	}
	refuse("b", data, code)
	refuse("a", data, generated(t))
	refuse("a", data, vault.Secret{})
	for _, i := range []int{len(recoveryHeader) - 2, len(recoveryHeader), len(data) - 1} {
		bad := bytes.Clone(data)
		bad[i] ^= 1
		refuse("a", bad, code)
	}
	for i := range len(data) {
		refuse("a", data[:i], code)
	}
	refuse("", data, code)
	refuse("a", append(bytes.Clone(data), 0), code)
	refuse("a", append(bytes.Clone(data), make([]byte, recordSize)...), code)
	for _, versions := range [][2]uint32{{0, 1}, {1, 1}, {2, 1}} {
		invalid, err := encodeRecovery("a", keySet{{versions[0], generated(t)}, {versions[1], generated(t)}}, code)
		must(t, err)
		refuse("a", invalid, code)
	}
	_, nextCode, err := f.k.CreateRecoveryPackage(ctx, f.platform, "a")
	must(t, err)
	defer nextCode.Zero()
	if bytes.Equal(code.Reveal(), nextCode.Reveal()) {
		t.Fatal("reused recovery code")
	}
	refuse("a", data, nextCode)
	// A failed second timestamp must roll back the first and release no code.
	f.k.Clock = clock.NewFake(store.T(30))
	exec(t, f.platform, `CREATE TRIGGER stop_recovery BEFORE UPDATE OF recovery_ms ON tenant_keys WHEN NEW.version=2 BEGIN SELECT RAISE(ABORT,'stop'); END`)
	if pkg, secret, err := f.k.CreateRecoveryPackage(ctx, f.platform, "a"); err == nil || pkg != nil || !secret.IsZero() {
		t.Fatal("failed export released output")
	}
	rows, err := store.ListTenantKeys(ctx, f.platform.SQL(), "a")
	must(t, err)
	if len(rows) != 2 || rows[0].LastRecovery != store.T(20) || rows[1].LastRecovery != store.T(20) {
		t.Fatal("partial recovery recording")
	}
	other, err := store.ListTenantKeys(ctx, f.platform.SQL(), "b")
	must(t, err)
	if len(other) != 1 || !other[0].LastRecovery.IsZero() {
		t.Fatal("another tenant recorded recovery")
	}
}

func TestTenantKeyLogRedaction(t *testing.T) {
	f := fixture(t)
	ctx := t.Context()
	v := f.load(t, "a")
	sl := f.sealed(t, "a", 1)
	key, err := f.k.Vault.Open(tenantObject("a", 1), tenantPurpose, sl)
	must(t, err)
	defer key.Zero()
	data, code, err := f.k.CreateRecoveryPackage(ctx, f.platform, "a")
	must(t, err)
	defer code.Zero()
	_, wrong := OpenRecoveryPackage("b", data, code)
	_, wrongRoot := installation(t, 1, generated(t)).LoadTenantVault(ctx, f.platform, "a")
	var buf bytes.Buffer
	logger := logging.New(&buf, slog.LevelInfo)
	w := audit.New(f.platform, f.k.Clock)
	for _, value := range []any{v, f.k, code} {
		logger.Info("guard", "value", value)
		err := w.Append(ctx, audit.Event{Actor: "system", Action: "guard", Detail: map[string]any{"value": value}})
		if !errors.Is(err, audit.ErrSecretInAudit) {
			t.Fatal("audit writer did not refuse a sensitive value")
		}
	}
	var count int
	must(t, f.platform.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log`).Scan(&count))
	if count != 0 {
		t.Fatal("rejected audit event persisted")
	}
	if strings.Count(buf.String(), "log record rejected") != 3 {
		t.Fatal("structured logger did not reject sensitive values")
	}
	fmt.Fprintf(&buf, "%v %#v %+v %v %v", v, *v, code, wrong, wrongRoot)
	for _, secret := range []vault.Secret{key, code, f.root} {
		for _, representation := range []string{string(secret.Reveal()), hex.EncodeToString(secret.Reveal()), fmt.Sprint(secret.Reveal())} {
			if strings.Contains(buf.String(), representation) || bytes.Contains(data, []byte(representation)) {
				t.Fatal("sensitive bytes in output")
			}
		}
	}
}

func TestTenantVaultTransaction(t *testing.T) {
	f := fixture(t)
	ctx := t.Context()
	must(t, store.CreateTenant(ctx, f.platform.SQL(), store.Tenant{ID: "fresh", Name: "Fresh", SchemaVersion: 102, Created: store.T(1)}))
	stop := errors.New("test rollback")
	create := func(tx *sql.Tx) error {
		v, err := f.k.CreateTenantVaultTx(ctx, tx, "fresh")
		if err != nil {
			return err
		}
		v.Zero()
		return nil
	}
	err := f.platform.Tx(ctx, func(tx *sql.Tx) error {
		if err := create(tx); err != nil {
			return err
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("rollback: %v", err)
	}
	keys, err := store.ListTenantKeys(ctx, f.platform.SQL(), "fresh")
	must(t, err)
	if len(keys) != 0 {
		t.Fatal("rolled back key persisted")
	}
	must(t, f.platform.Tx(ctx, create))
	f.restart(t)
	f.load(t, "fresh")
	if err := f.platform.Tx(ctx, create); err == nil {
		t.Fatal("replaced existing key")
	}
}
