package backup

import (
	"context"
	"database/sql"
)

func cancelRestoredNotifications(ctx context.Context, tx *sql.Tx, at int64) error {
	// Old schema versions may not yet have notification tables. Restore does
	// not migrate them; the server will do that after authenticating the key.
	for _, stmt := range []struct {
		table, sql string
		args       []any
	}{
		{"notification_outbox", `UPDATE notification_outbox SET state='cancelled',next_ms=NULL,updated_ms=?,result=? WHERE state IN ('pending','sending','retrying','unknown')`, []any{at, `{"state":"cancelled","steps":[],"cause":{"code":"notification_cancelled_by_restore","severity":"info","summary":"The pending message was cancelled when this backup was restored."}}`}},
		{"notification_deferred_alerts", `DELETE FROM notification_deferred_alerts`, nil},
	} {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)`, stmt.table).Scan(&exists); err != nil {
			return err
		}
		if exists {
			if _, err := tx.ExecContext(ctx, stmt.sql, stmt.args...); err != nil {
				return err
			}
		}
	}
	return nil
}
