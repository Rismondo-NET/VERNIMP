package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const maintenanceBatch = 100

// The pending transition lives alongside the open alert, not in an immutable
// outbox payload. A close removes it by cascade; a send uses the latest cause.
func (s *Service) releaseDeferred(ctx context.Context, tx *sql.Tx, now time.Time) error {
	rows, err := tx.QueryContext(ctx, `SELECT d.object_type,d.object_id,d.condition,a.payload
  FROM notification_deferred_alerts d JOIN notification_alert_state a USING(object_type,object_id,condition)
  WHERE d.due_ms<=? ORDER BY d.due_ms,d.rowid LIMIT ?`, store.Ms(now), maintenanceBatch)
	if err != nil {
		return err
	}
	type pending struct{ kind, id, condition, payload string }
	items, err := listRows(rows, func(r rowScanner) (p pending, err error) {
		err = r.Scan(&p.kind, &p.id, &p.condition, &p.payload)
		return
	})
	if err != nil {
		return err
	}
	for _, p := range items {
		var m Message
		if err := json.Unmarshal([]byte(p.payload), &m); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM notification_deferred_alerts WHERE object_type=? AND object_id=? AND condition=?`, p.kind, p.id, p.condition); err != nil {
			return err
		}
		if m.Event == "" {
			continue
		}
		m.EventID = store.NewID("nevent")
		m.OccurredAt = now.UTC()
		if err := s.route(ctx, tx, m, &p.condition); err != nil {
			return err
		}
	}
	return nil
}

func pruneHistory(ctx context.Context, tx *sql.Tx, now time.Time) error {
	finished := store.Ms(now.Add(-90 * 24 * time.Hour))
	throttle := store.Ms(now.Add(-24 * time.Hour))
	// Old incomplete renewal projections are no longer useful once the version
	// has expired for 90 days. Bindings are removed by foreign key cascade.
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM notification_outbox WHERE rowid IN (SELECT rowid FROM notification_outbox WHERE state IN ('sent','cancelled') AND updated_ms<? ORDER BY updated_ms LIMIT ?)`, []any{finished, maintenanceBatch}},
		{`DELETE FROM notification_alert_throttle WHERE rowid IN (SELECT rowid FROM notification_alert_throttle WHERE last_ms<? ORDER BY last_ms LIMIT ?)`, []any{throttle, maintenanceBatch}},
		{`DELETE FROM notification_renewals WHERE rowid IN (SELECT n.rowid FROM notification_renewals n JOIN versions v ON v.id=n.version_id WHERE n.completed_ms<? OR (n.completed_ms IS NULL AND v.not_after_ms<?) LIMIT ?)`, []any{finished, finished, maintenanceBatch}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return err
		}
	}
	return nil
}
