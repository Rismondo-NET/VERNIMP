package store

import (
	"context"
	"database/sql"
)

// ResetRestoredDeviceAddresses invalidates pre-restore confirmations even
// when the archive had no active console grants. Older backups predate them.
func ResetRestoredDeviceAddresses(ctx context.Context, tx *sql.Tx) (int64, error) {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_address_policy')`).Scan(&exists); err != nil || !exists {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_address_policy SET revision=?,last_change='' WHERE singleton=1`, NewID("net")); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE device_addresses SET state='restore' WHERE state='allowed'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
