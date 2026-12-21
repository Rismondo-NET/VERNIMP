package keystore

import (
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ProveKEK checks stored credentials without writing. It returns false for a
// database with no sealed secrets, where there is no proof to check yet.
func (k *Keystore) ProveKEK(ctx context.Context, q store.Querier) (bool, error) {
	row, err := store.FirstSecret(ctx, q, PurposeKEKCheck)
	if errors.Is(err, store.ErrNotFound) {
		row, err = store.FirstSecret(ctx, q, "")
	}
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	value, err := k.Vault.Open(row.ObjectID, row.Purpose, row.Sealed)
	value.Zero()
	if err != nil {
		return false, ErrWrongKEK
	}
	return true, nil
}
