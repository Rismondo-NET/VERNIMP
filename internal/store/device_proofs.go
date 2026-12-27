package store

import (
	"context"
	"database/sql"
)

// LoseDeviceProofs ends every mark of a restored database. What happened in
// Intune since the backup is unknown, and the mark may have been replaced since.
// Older backups predate the marks.
func LoseDeviceProofs(ctx context.Context, tx *sql.Tx) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='scep_device_proofs')`).Scan(&exists); err != nil || !exists {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE scep_device_proofs SET lost='restored'`)
	return err
}
