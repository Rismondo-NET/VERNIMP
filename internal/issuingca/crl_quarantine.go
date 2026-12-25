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

	deadlines, err := store.IssuingCRLDeadlines(ctx, q, a.Clock.Now())
	if err != nil {
		return err
	}
	var errs []error
	for id, end := range deadlines {
		next := end.UTC().Format(time.RFC3339)
		message := fmt.Sprintf("Restore quarantine is holding CRL publication. Acknowledge the restore before the CRL expires at %s.", next)
		errs = append(errs, a.Audit.RaiseAlertWithEvidence(ctx, q, "ca_profile", id, cause.CRLRestoreHold,
			message, map[string]any{"nextUpdate": next}))
	}
	return errors.Join(errs...)
}
