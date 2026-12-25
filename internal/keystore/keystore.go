// Package keystore stores secrets sealed by the vault. The object id and
// purpose are part of the associated data, so a row cannot be replayed for
// another object or purpose.
package keystore

import (
	"context"
	"database/sql"
	"encoding/json"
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
	// PurposeSecretStore is the secret ID a secret store is signed in to with.
	PurposeSecretStore = "secret-store-sign-in"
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
	// ReadStore reads a credential that lives in a secret store and completes
	// what was typed beside it (package secretstore).
	ReadStore func(ctx context.Context, q store.Querier, place store.StoreCredential, typed vault.Secret) (vault.Secret, error)
}

// ErrInStore refuses to hand out the typed part of a credential as the whole.
var ErrInStore = errors.New("keystore: this credential is read from a secret store")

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
	if _, err := store.GetStoreCredential(ctx, q, id); err == nil {
		return vault.Secret{}, ErrInStore
	} else if !errors.Is(err, store.ErrNotFound) {
		return vault.Secret{}, fmt.Errorf("keystore: load: %w", err)
	}
	return k.Typed(ctx, q, id, objectID, purpose)
}

// Typed is what an administrator typed for a credential: all of it, or without
// the fields that are read from a secret store. It calls nobody.
func (k *Keystore) Typed(ctx context.Context, q store.Querier, id, objectID, purpose string) (vault.Secret, error) {
	row, err := store.GetSecret(ctx, q, id)
	if err != nil {
		return vault.Secret{}, fmt.Errorf("keystore: load: %w", err)
	}
	return k.Vault.Open(objectID, purpose, row.Sealed)
}

// Credential is the credential of a DNS provider or a connection, ready for a
// call: the typed one, or the one a secret store holds now. The second is never
// kept, so call it where the credential is used and never in a transaction.
func (k *Keystore) Credential(ctx context.Context, q store.Querier, id, objectID, purpose string) (vault.Secret, error) {
	place, err := store.GetStoreCredential(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) {
		return k.Get(ctx, q, id, objectID, purpose)
	}
	if err != nil {
		return vault.Secret{}, fmt.Errorf("keystore: load: %w", err)
	}
	if k.ReadStore == nil {
		return vault.Secret{}, ErrInStore
	}
	typed, err := k.Typed(ctx, q, id, objectID, purpose)
	if err != nil {
		return vault.Secret{}, err
	}
	defer typed.Zero()
	return k.ReadStore(ctx, q, place, typed)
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

// placeholder stands for a value that only a secret store knows. It is base64,
// because some credentials have to be.
const placeholder = "cGxhY2Vob2xkZXI="

// Local is Credential without a call to a secret store: a placeholder stands for
// every value that a store has. It describes a DNS provider or a connection
// (its zones, its servers, its destination) and is never sent.
func (k *Keystore) Local(ctx context.Context, q store.Querier, id, objectID, purpose string) (vault.Secret, error) {
	place, err := store.GetStoreCredential(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) {
		return k.Get(ctx, q, id, objectID, purpose)
	}
	if err != nil {
		return vault.Secret{}, fmt.Errorf("keystore: load: %w", err)
	}
	if place.Form != store.StoreFormObject {
		return vault.SecretString(placeholder), nil
	}
	typed, err := k.Typed(ctx, q, id, objectID, purpose)
	if err != nil {
		return vault.Secret{}, err
	}
	defer typed.Zero()
	whole := map[string]any{}
	if err := json.Unmarshal(typed.Reveal(), &whole); err != nil {
		return vault.Secret{}, errors.New("keystore: the typed part of the credential is not readable")
	}
	for _, f := range place.Fields {
		whole[f.Name] = placeholder
	}
	b, err := json.Marshal(whole)
	return vault.NewSecret(b), err
}
