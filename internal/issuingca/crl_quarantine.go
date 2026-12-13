package issuingca

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CheckRestoreCRLs warns during quarantine without opening an issuing key.
// The stored refresh time marks the start of the current list's overlap.
func (a *Authority) CheckRestoreCRLs(ctx context.Context, quarantined bool) error {
	q := a.DB.SQL()
	if !quarantined {
		rows, err := q.QueryContext(ctx, `SELECT object_id FROM alerts
			WHERE object_type='ca_profile' AND condition=? AND state='open'`, cause.CRLRestoreHold)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		errs := []error{rows.Err(), rows.Close()}
		for _, id := range ids {
			errs = append(errs, a.Audit.CloseAlert(ctx, q, "ca_profile", id, cause.CRLRestoreHold))
		}
		return errors.Join(errs...)
	}

	now := store.Ms(a.Clock.Now())
	rows, err := q.QueryContext(ctx, `SELECT ca_profile_id, MIN(crl_next_update_ms) FROM issuing_ca_generations
		WHERE (active=1 OR last_leaf_expiry_ms>?) AND crl_refresh_ms<=? GROUP BY ca_profile_id`, now, now)
	if err != nil {
		return err
	}
	type deadline struct {
		id   string
		next int64
	}
	var deadlines []deadline
	for rows.Next() {
		var row deadline
		if err := rows.Scan(&row.id, &row.next); err != nil {
			_ = rows.Close()
			return err
		}
		deadlines = append(deadlines, row)
	}
	errs := []error{rows.Err(), rows.Close()}
	for _, row := range deadlines {
		next := store.T(row.next).UTC().Format(time.RFC3339)
		message := fmt.Sprintf("Restore quarantine is holding CRL publication. Acknowledge the restore before the CRL expires at %s.", next)
		errs = append(errs, a.Audit.RaiseAlertWithEvidence(ctx, q, "ca_profile", row.id, cause.CRLRestoreHold,
			message, map[string]any{"nextUpdate": next}))
	}
	return errors.Join(errs...)
}
