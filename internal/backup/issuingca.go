package backup

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func proveIssuingCAKeys(ctx context.Context, snapshot string, v *vault.Vault) error {
	db, err := store.OpenSnapshot(ctx, snapshot)
	if err != nil {
		return fileError(err)
	}
	defer db.Close()
	if err := issuingca.ProveSnapshotKeys(ctx, db.SQL(), &keystore.Keystore{Vault: v}); err != nil {
		return wrap("restore_issuing_ca_key_unavailable", "an issuing CA key in the snapshot could not be verified against its certificate or CSR", err)
	}
	return nil
}
