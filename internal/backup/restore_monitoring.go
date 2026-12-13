package backup

import (
	"context"
	"database/sql"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A restored token could have been revoked since the snapshot. An ordinary
// restore also leaves heartbeat pings off until the new host is reviewed.
func resetRestoredMonitoring(ctx context.Context, q *sql.Tx, aud *audit.Writer, actor string, now time.Time, disableHeartbeat bool) error {
	var present bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='metrics_access')`).Scan(&present); err != nil || !present {
		return err // older archives never had monitoring credentials
	}
	res, err := q.ExecContext(ctx, `UPDATE metrics_access SET token_hash=NULL,changed_ms=? WHERE id=1 AND token_hash IS NOT NULL`, store.Ms(now))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		if err := aud.AppendTx(ctx, q, audit.Event{Actor: actor, Action: "metrics.token_revoked", ObjectType: "system", ObjectID: "metrics"}); err != nil {
			return err
		}
	}
	if !disableHeartbeat {
		return nil
	}
	res, err = q.ExecContext(ctx, `UPDATE heartbeat_settings SET enabled=0,next_attempt_ms=0,last_attempt_ms=NULL,
        last_success_ms=NULL,result='',cause='',http_status=0 WHERE id=1
        AND (enabled=1 OR last_attempt_ms IS NOT NULL OR last_success_ms IS NOT NULL)`)
	if err != nil {
		return err
	}
	n, err = res.RowsAffected()
	if err != nil || n == 0 {
		return err
	}
	return aud.AppendTx(ctx, q, audit.Event{Actor: actor, Action: "heartbeat.reset_after_restore", ObjectType: "system", ObjectID: "heartbeat"})
}
