package keystore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const tenantPurpose = "tenant-kek/v1"

// Encode the opaque ID so that neither separators nor NULs can change the
// binding. The installation key version is already in the vault's AAD.
func tenantObject(id string, version uint32) string {
	return fmt.Sprintf("%s:%d", hex.EncodeToString([]byte(id)), version)
}

func randomKey() (vault.Secret, error) {
	var b [vault.KeySize]byte
	defer clear(b[:])
	if _, err := rand.Read(b[:]); err != nil {
		return vault.Secret{}, errors.New("keystore: cannot generate key")
	}
	return vault.NewSecret(b[:]), nil
}

func (k *Keystore) newEnvelope(id string, version uint32) (vault.Sealed, error) {
	key, err := randomKey()
	if err != nil {
		return vault.Sealed{}, err
	}
	defer key.Zero()
	return k.Vault.Seal(tenantObject(id, version), tenantPurpose, key)
}

func checkPlatform(ctx context.Context, q store.Querier) error {
	r, err := store.GetDatabaseRole(ctx, q)
	if err != nil {
		return err
	}
	if r.Role != "platform" {
		return errors.New("keystore: expected platform database")
	}
	return nil
}

// CreateTenantKey provisions version 1. Use the installation keystore and
// the platform file (including during preparation), never the combined file.
func (k *Keystore) CreateTenantKey(ctx context.Context, platform *store.DB, id string) error {
	return platform.Tx(ctx, func(tx *sql.Tx) error {
		return k.createTenantKeyTx(ctx, tx, id)
	})
}

func (k *Keystore) createTenantKeyTx(ctx context.Context, tx *sql.Tx, id string) error {
	if err := checkPlatform(ctx, tx); err != nil {
		return err
	}
	sl, err := k.newEnvelope(id, 1)
	if err != nil {
		return err
	}
	return store.CreateTenantKey(ctx, tx, id, 1, sl, k.Clock.Now())
}

// CreateTenantVaultTx prepares a new cell under the registry transaction.
// The caller must discard the vault before leaving the transaction.
func (k *Keystore) CreateTenantVaultTx(ctx context.Context, tx *sql.Tx, id string) (*vault.Vault, error) {
	if err := k.createTenantKeyTx(ctx, tx, id); err != nil {
		return nil, err
	}
	keys, err := k.readKeys(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	defer keys.zero()
	return keys.build()
}

type tenantKey struct {
	version uint32
	key     vault.Secret
}

type keySet []tenantKey

func (keys keySet) zero() {
	for i := range keys {
		keys[i].key.Zero()
	}
}

// A set is nonempty and strictly increasing, active last. No caller sees a
// partially authenticated ring, even when only a retained key is corrupt.
func (keys keySet) build() (*vault.Vault, error) {
	active := keys[len(keys)-1]
	v, err := vault.New(active.version, active.key.Reveal())
	if err != nil {
		return nil, err
	}
	for _, older := range keys[:len(keys)-1] {
		if err := v.AddKey(older.version, older.key.Reveal()); err != nil {
			v.Zero()
			return nil, err
		}
	}
	return v, nil
}

func (k *Keystore) readKeys(ctx context.Context, tx *sql.Tx, id string) (keySet, error) {
	if err := checkPlatform(ctx, tx); err != nil {
		return nil, err
	}
	rows, err := store.ListTenantKeys(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, store.ErrNotFound
	}
	var keys keySet
	for i, row := range rows {
		want := "retained"
		if i == len(rows)-1 {
			want = "active"
		}
		if row.State != want || row.Version == 0 {
			keys.zero()
			return nil, errors.New("keystore: invalid tenant key history")
		}
		sl, err := store.GetSealedTenantKey(ctx, tx, id, row.Version)
		if err != nil {
			keys.zero()
			return nil, err
		}
		key, err := k.Vault.Open(tenantObject(id, row.Version), tenantPurpose, sl)
		if err != nil || key.Len() != vault.KeySize {
			key.Zero()
			keys.zero()
			return nil, fmt.Errorf("keystore: tenant key authentication failed: %w", vault.ErrOpen)
		}
		keys = append(keys, tenantKey{row.Version, key})
	}
	return keys, nil
}

// LoadTenantVault returns a new private ring. The caller owns its lifetime;
// never add installation keys or mutate the ring after publishing it.
func (k *Keystore) LoadTenantVault(ctx context.Context, platform *store.DB, id string) (*vault.Vault, error) {
	var keys keySet
	err := platform.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		keys, err = k.readKeys(ctx, tx, id)
		return err
	})
	defer keys.zero()
	if err != nil {
		return nil, err
	}
	return keys.build()
}
