package keystore

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type preparedKeyFixture struct {
	writer, reader *store.DB
	keys           *Keystore
	cell           vault.Secret
	sealed         vault.Sealed
	expected       [32]byte
}

func preparedDigest(t *testing.T, sealed vault.Sealed) [32]byte {
	t.Helper()
	body, err := json.Marshal(sealed)
	must(t, err)
	return sha256.Sum256(body)
}

func preparedKey(t *testing.T) *preparedKeyFixture {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "platform.db")
	dbfixture.Seed(t, path)
	writer, err := store.Open(ctx, path)
	must(t, err)
	t.Cleanup(func() { must(t, writer.Close()) })
	must(t, store.SetDatabaseRole(ctx, writer.SQL(), store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}))
	must(t, store.CreateTenant(ctx, writer.SQL(), store.Tenant{ID: "cell", Name: "Test cell", Default: true, SchemaVersion: 103, Created: store.T(1)}))
	// The installation wrapping version and the tenant key version are independent.
	keys, cell := installation(t, 7, generated(t)), generated(t)
	sealed, err := keys.Vault.Seal(tenantObject("cell", 1), tenantPurpose, cell)
	must(t, err)
	must(t, store.CreateTenantKey(ctx, writer.SQL(), "cell", 1, sealed, keys.Clock.Now()))
	reader, err := store.OpenReadOnly(ctx, path)
	must(t, err)
	t.Cleanup(func() { must(t, reader.Close()) })
	return &preparedKeyFixture{writer, reader, keys, cell, sealed, preparedDigest(t, sealed)}
}

func refusePreparedKey(t *testing.T, k *Keystore, tx *sql.Tx, id string, expected [32]byte) {
	t.Helper()
	ring, err := k.LoadPreparedTenantVault(t.Context(), tx, id, expected)
	if ring != nil {
		ring.Zero()
		t.Fatal("returned a ring without matching preparation evidence")
	}
	if err != vault.ErrOpen {
		t.Fatal("expected generic refusal")
	}
}

func (f *preparedKeyFixture) replace(t *testing.T, sl vault.Sealed) {
	t.Helper()
	exec(t, f.writer, `UPDATE tenant_keys SET wrapping_version=?,wrapped_dek=?,ciphertext=? WHERE tenant_id='cell'`, sl.KeyVersion, sl.WrappedDEK, sl.Ciphertext)
}

func TestLoadPreparedTenantVaultSnapshot(t *testing.T) {
	ctx := t.Context()
	f := preparedKey(t)
	original, err := vault.New(1, f.cell.Reveal())
	must(t, err)
	defer original.Zero()
	value := generated(t)
	sample, err := original.Seal("test-object", "test-purpose", value)
	must(t, err)
	next, err := f.keys.newEnvelope("cell", 1)
	must(t, err)
	nextDigest := preparedDigest(t, next)
	must(t, f.reader.Tx(ctx, func(tx *sql.Tx) error {
		// Pin the snapshot, then commit a different, valid cell key in the WAL.
		seen, err := store.GetSealedTenantKey(ctx, tx, "cell", 1)
		must(t, err)
		if preparedDigest(t, seen) != f.expected {
			t.Fatal("unexpected initial envelope")
		}
		f.replace(t, next)
		refusePreparedKey(t, f.keys, tx, "cell", nextDigest)
		ring, err := f.keys.LoadPreparedTenantVault(ctx, tx, "cell", f.expected)
		must(t, err)
		defer ring.Zero()
		got, err := ring.Open("test-object", "test-purpose", sample)
		defer got.Zero()
		if err != nil || ring.CurrentVersion() != 1 || !bytes.Equal(got.Reveal(), value.Reveal()) {
			t.Fatal("loader did not return the key from the pinned snapshot")
		}
		return nil
	}))
	must(t, f.reader.Tx(ctx, func(tx *sql.Tx) error {
		refusePreparedKey(t, f.keys, tx, "cell", f.expected)
		ring, err := f.keys.LoadPreparedTenantVault(ctx, tx, "cell", nextDigest)
		must(t, err)
		defer ring.Zero()
		got, err := ring.Open("test-object", "test-purpose", sample)
		defer got.Zero()
		if err != vault.ErrOpen {
			t.Fatal("replacement still opens original sample")
		}
		return nil
	}))
}

func TestLoadPreparedTenantVaultReplacedEnvelope(t *testing.T) {
	ctx := t.Context()
	f := preparedKey(t)
	// Even resealing the very same key for the same tenant and version changes
	// the commitment. Successful authentication alone is insufficient.
	next, err := f.keys.Vault.Seal(tenantObject("cell", 1), tenantPurpose, f.cell)
	must(t, err)
	f.replace(t, next)
	must(t, f.reader.Tx(ctx, func(tx *sql.Tx) error {
		refusePreparedKey(t, f.keys, tx, "cell", f.expected)
		current := preparedDigest(t, next)
		ring, err := f.keys.LoadPreparedTenantVault(ctx, tx, "cell", current)
		must(t, err)
		ring.Zero()
		for i := range current {
			bad := current
			bad[i] ^= 1
			refusePreparedKey(t, f.keys, tx, "cell", bad)
		}
		return nil
	}))
}

func TestLoadPreparedTenantVaultRequiresReader(t *testing.T) {
	ctx := t.Context()
	f := preparedKey(t)
	refusePreparedKey(t, f.keys, nil, "cell", f.expected)
	must(t, f.writer.Tx(ctx, func(tx *sql.Tx) error {
		refusePreparedKey(t, f.keys, tx, "cell", f.expected)
		return nil
	}))
	var closed *sql.Tx
	must(t, f.reader.Tx(ctx, func(tx *sql.Tx) error {
		closed = tx
		for _, k := range []*Keystore{nil, {}, installation(t, 7, generated(t))} {
			refusePreparedKey(t, k, tx, "cell", f.expected)
		}
		refusePreparedKey(t, f.keys, tx, "other", f.expected)
		refusePreparedKey(t, f.keys, tx, "", f.expected)
		refusePreparedKey(t, f.keys, tx, "cell", [32]byte{})
		return nil
	}))
	refusePreparedKey(t, f.keys, closed, "cell", f.expected)
}

func TestLoadPreparedTenantVaultInventory(t *testing.T) {
	for _, tc := range []struct{ name, change string }{
		{"active-platform", `UPDATE database_role SET preparing=0`},
		{"combined", `UPDATE database_role SET role='combined',preparing=0`},
		{"tenant", `UPDATE database_role SET role='tenant',preparing=0,tenant_id='cell',platform_instance_id='test'`},
		{"recovered", `UPDATE tenant_keys SET recovery_ms=created_ms`},
		{"retained", `UPDATE tenant_keys SET state='retained'`},
		{"wrong-version", `UPDATE tenant_keys SET version=2`},
		{"missing", `DELETE FROM tenant_keys`},
		{"extra-version", `INSERT INTO tenant_keys SELECT tenant_id,2,wrapping_version,wrapped_dek,ciphertext,'retained',created_ms,NULL FROM tenant_keys`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := preparedKey(t)
			exec(t, f.writer, tc.change)
			must(t, f.reader.Tx(t.Context(), func(tx *sql.Tx) error {
				refusePreparedKey(t, f.keys, tx, "cell", f.expected)
				return nil
			}))
		})
	}
	t.Run("other-tenant-key", func(t *testing.T) {
		ctx := t.Context()
		f := preparedKey(t)
		must(t, store.CreateTenant(ctx, f.writer.SQL(), store.Tenant{ID: "other", Name: "Other cell", SchemaVersion: 103, Created: store.T(1)}))
		must(t, f.keys.CreateTenantKey(ctx, f.writer, "other"))
		must(t, f.reader.Tx(ctx, func(tx *sql.Tx) error {
			refusePreparedKey(t, f.keys, tx, "cell", f.expected)
			return nil
		}))
	})
}

func TestLoadPreparedTenantVaultAuthentication(t *testing.T) {
	ctx := t.Context()
	f := preparedKey(t)
	foreign, err := f.keys.newEnvelope("other", 1)
	must(t, err)
	version, err := f.keys.newEnvelope("cell", 2)
	must(t, err)
	purpose, err := f.keys.Vault.Seal(tenantObject("cell", 1), "other-purpose", f.cell)
	must(t, err)
	broken := f.sealed
	broken.Ciphertext[0] ^= 1
	for _, bad := range []vault.Sealed{foreign, version, purpose, broken} {
		f.replace(t, bad)
		must(t, f.reader.Tx(ctx, func(tx *sql.Tx) error {
			// Give the exact digest so that only authentication can reject it.
			refusePreparedKey(t, f.keys, tx, "cell", preparedDigest(t, bad))
			return nil
		}))
	}
}
