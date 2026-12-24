// Package keystore stores secrets sealed by the vault. The object id and
// purpose are part of the associated data, so a row cannot be replayed for
// another object or purpose.
package keystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Purposes of stored secrets.
const (
	PurposeCertificateKey = "certificate-key"
	PurposeAccountKey     = "acme-account-key"
	PurposeDNSCredential  = "dns-credential"
	PurposeDeviceToken    = "device-token"
	// PurposeKEKCheck marks the one sealed value that exists to prove, at every
	// start, that the key-encryption key is the one the data was sealed with.
	PurposeKEKCheck = "kek-check"
)

// ErrWrongKEK is returned by CheckKEK when the configured key does not open
// what is stored.
var ErrWrongKEK = errors.New("keystore: the key-encryption key does not open the stored secrets; it is not the key they were sealed with")

const kekCheckObject = "kek-check"

// CheckKEK proves that the configured key-encryption key is the right one
// before anything is sealed or opened with it. The first start stores a known
// value; every later start opens it. A database that already holds secrets
// from before the check is tested by opening the oldest of them. Without the
// check a wrong key makes every job fail for good, and new secrets would be
// sealed under it with the same version number as the old ones.
func (k *Keystore) CheckKEK(ctx context.Context, db *store.DB) error {
	return db.Tx(ctx, func(tx *sql.Tx) error {
		row, err := store.FirstSecret(ctx, tx, PurposeKEKCheck)
		if errors.Is(err, store.ErrNotFound) {
			other, err := store.FirstSecret(ctx, tx, "")
			if err == nil {
				if _, err := k.Vault.Open(other.ObjectID, other.Purpose, other.Sealed); err != nil {
					return fmt.Errorf("%w: %v", ErrWrongKEK, err)
				}
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			_, err = k.Put(ctx, tx, kekCheckObject, PurposeKEKCheck, vault.SecretString("vernimp key check"))
			return err
		}
		if err != nil {
			return err
		}
		if _, err := k.Vault.Open(row.ObjectID, row.Purpose, row.Sealed); err != nil {
			return fmt.Errorf("%w: %v", ErrWrongKEK, err)
		}
		return nil
	})
}

// Keystore seals and opens stored secrets.
type Keystore struct {
	Vault *vault.Vault
	Clock clock.Clock
	// Hold, when set, is asked before the key of a certificate opens. It
	// refuses a key that the console of every tenant is served with, unless the
	// use in ctx is allowed (package keyuse).
	Hold func(ctx context.Context, q store.Querier, secretID string) error
}

// ErrHeld refuses the key of a certificate that serves the console.
var ErrHeld = cause.With(errors.New("the console of all tenants uses this key, only a platform administrator can take it out"), cause.PlatformAdminNeeded, nil)

// Put seals s for (objectID, purpose) and stores it through q.
func (k *Keystore) Put(ctx context.Context, q store.Querier, objectID, purpose string, s vault.Secret) (string, error) {
	sealed, err := k.Vault.Seal(objectID, purpose, s)
	if err != nil {
		return "", fmt.Errorf("keystore: seal: %w", err)
	}
	id := store.NewID("sec")
	if err := store.PutSecret(ctx, q, id, objectID, purpose, sealed, k.Clock.Now()); err != nil {
		return "", fmt.Errorf("keystore: store: %w", err)
	}
	return id, nil
}

// Get opens the secret id. The caller states which object and purpose it
// expects; a row belonging to anything else does not open.
func (k *Keystore) Get(ctx context.Context, q store.Querier, id, objectID, purpose string) (vault.Secret, error) {
	if purpose == PurposeCertificateKey && k.Hold != nil {
		if err := k.Hold(ctx, q, id); err != nil {
			return vault.Secret{}, err
		}
	}
	row, err := store.GetSecret(ctx, q, id)
	if err != nil {
		return vault.Secret{}, fmt.Errorf("keystore: load: %w", err)
	}
	return k.Vault.Open(objectID, purpose, row.Sealed)
}

// Delete removes a secret owned by the given object and purpose in the caller's transaction.
func (k *Keystore) Delete(ctx context.Context, tx *sql.Tx, id, objectID, purpose string) error {
	row, err := store.GetSecret(ctx, tx, id)
	if err != nil {
		return err
	}
	if row.ObjectID != objectID || row.Purpose != purpose {
		return store.ErrNotFound
	}
	return store.DeleteSecret(ctx, tx, id)
}
