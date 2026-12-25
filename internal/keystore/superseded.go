package keystore

import (
	"context"
	"crypto/rand"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// DropSuperseded deletes the earlier secrets of an object after current took
// their place. The one just replaced stays while it still opens: a run that has
// already read the profile may be about to use it, and the next replacement
// removes it.
func (k *Keystore) DropSuperseded(ctx context.Context, tx *sql.Tx, objectID, purpose, current, previous string) error {
	ids, err := store.SecretIDs(ctx, tx, objectID, purpose)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if id == current || id == previous && k.opens(ctx, tx, id, objectID, purpose) {
			continue
		}
		if err := store.DeleteSecret(ctx, tx, id); err != nil {
			return err
		}
	}
	return nil
}

// EraseUnreadable overwrites a secret that does not open and that nothing will
// ask for again. The row stays because records refer to it, and holds random
// data from then on.
func (k *Keystore) EraseUnreadable(ctx context.Context, tx *sql.Tx, id, objectID, purpose string) error {
	if k.opens(ctx, tx, id, objectID, purpose) {
		return nil
	}
	return k.Erase(ctx, tx, id, objectID, purpose)
}

// Erase does the same with a secret that may still open.
func (k *Keystore) Erase(ctx context.Context, tx *sql.Tx, id, objectID, purpose string) error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	noise := vault.NewSecret(raw)
	defer noise.Zero()
	sealed, err := k.Vault.Seal(objectID, purpose, noise)
	if err != nil {
		return err
	}
	return store.ReplaceSecret(ctx, tx, id, objectID, purpose, sealed)
}

func (k *Keystore) opens(ctx context.Context, tx *sql.Tx, id, objectID, purpose string) bool {
	value, err := k.Typed(ctx, tx, id, objectID, purpose)
	value.Zero()
	return err == nil
}
