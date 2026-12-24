package store

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// SecretIDs lists what is stored for one object and purpose, oldest first.
func SecretIDs(ctx context.Context, q Querier, objectID, purpose string) ([]string, error) {
	return texts(ctx, q, `SELECT id FROM secrets WHERE object_id=? AND purpose=? ORDER BY rowid`, objectID, purpose)
}

// ReplaceSecret overwrites the sealed value of an existing secret in place.
func ReplaceSecret(ctx context.Context, tx *sql.Tx, id, objectID, purpose string, sl vault.Sealed) error {
	result, err := tx.ExecContext(ctx, `UPDATE secrets SET key_version=?,wrapped_dek=?,ciphertext=? WHERE id=? AND object_id=? AND purpose=?`,
		sl.KeyVersion, sl.WrappedDEK, sl.Ciphertext, id, objectID, purpose)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrNotFound
	}
	return nil
}
