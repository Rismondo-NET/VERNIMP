package audit

import (
	"context"
	"database/sql"
	"maps"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Alerts change state together with the audit row that says so: an alert that
// opens or closes is an event somebody may need to find later.

func (w *Writer) inTx(ctx context.Context, q store.Querier, run func(tx *sql.Tx) error) error {
	if tx, ok := q.(*sql.Tx); ok {
		return run(tx)
	}
	return w.db.Tx(ctx, run)
}

// RaiseAlert opens the alert, or updates it in place, and records an opening.
// q is the caller's transaction, or the database.
func (w *Writer) RaiseAlert(ctx context.Context, q store.Querier, objectType, objectID, condition, message string) error {
	return w.RaiseAlertWithEvidence(ctx, q, objectType, objectID, condition, message, nil)
}

// RaiseAlertWithEvidence also passes structured, non-secret facts to observers.
// Only the condition is stored in the audit row; alert text is not forwarded.
func (w *Writer) RaiseAlertWithEvidence(ctx context.Context, q store.Querier, objectType, objectID, condition, message string, evidence map[string]any) error {
	return w.raiseAlert(ctx, q, objectType, objectID, condition, message, evidence, store.RaiseAlert)
}

// RaiseAlertEpisode records the opening and subsequent changes of an alert
// whose occurrences count episodes, with the usual audit and notification events.
func (w *Writer) RaiseAlertEpisode(ctx context.Context, q store.Querier, objectType, objectID, condition, message string, evidence map[string]any) error {
	return w.raiseAlert(ctx, q, objectType, objectID, condition, message, evidence, store.RaiseAlertEpisode)
}

// AlertRefreshed marks an update that repeats a failure already reported.
const AlertRefreshed = "refreshed"

// RaiseIssuanceFailure is the only way an issuer reports a failed order. The
// facts of this job replace all facts stored with the alert, also when it opens
// again: another job, or another issuer, may have raised it before.
func (w *Writer) RaiseIssuanceFailure(ctx context.Context, q store.Querier, certificateID, jobID, message string, facts map[string]any) error {
	own := map[string]any{}
	maps.Copy(own, facts)
	own["orderJob"] = jobID
	return w.inTx(ctx, q, func(tx *sql.Tx) error {
		if err := w.RaiseAlertWithEvidence(ctx, tx, "certificate", certificateID, cause.IssuanceFailed, message, own); err != nil {
			return err
		}
		return store.SetAlertEvidence(ctx, tx, "certificate", certificateID, cause.IssuanceFailed, own)
	})
}

// RefreshIssuanceFailure updates only the text of this job's alert. A closed
// alert opens again and then knows only the job.
func (w *Writer) RefreshIssuanceFailure(ctx context.Context, q store.Querier, certificateID, jobID, message string) error {
	return w.inTx(ctx, q, func(tx *sql.Tx) error {
		facts, open, err := store.OpenAlertEvidence(ctx, tx, "certificate", certificateID, cause.IssuanceFailed)
		if err != nil {
			return err
		}
		if !open {
			return w.RaiseIssuanceFailure(ctx, tx, certificateID, jobID, message, nil)
		}
		if owner, _ := facts["orderJob"].(string); owner != "" && owner != jobID {
			return nil
		}
		detail := map[string]any{}
		maps.Copy(detail, facts)
		detail[AlertRefreshed] = true
		return w.RaiseAlertEpisode(ctx, tx, "certificate", certificateID, cause.IssuanceFailed, message, detail)
	})
}

func (w *Writer) raiseAlert(ctx context.Context, q store.Querier, objectType, objectID, condition, message string, evidence map[string]any,
	raise func(context.Context, store.Querier, string, string, string, string, time.Time) (bool, error)) error {
	return w.inTx(ctx, q, func(tx *sql.Tx) error {
		now := w.clk.Now()
		opened, err := raise(ctx, tx, objectType, objectID, condition, message, now)
		if err != nil {
			return err
		}
		e := Event{Actor: "system", Action: "alert.opened", ObjectType: objectType, ObjectID: objectID, Detail: map[string]any{"condition": condition}}
		if opened {
			if err := w.appendTx(ctx, tx, e, now); err != nil {
				return err
			}
		} else {
			e.Action = "alert.updated"
		}
		for key, value := range evidence {
			if key != "condition" {
				e.Detail[key] = value
			}
		}
		return w.observe(ctx, tx, e, now)
	})
}

// CloseAlert closes the alert if it is open, and records the closing.
func (w *Writer) CloseAlert(ctx context.Context, q store.Querier, objectType, objectID, condition string) error {
	return w.CloseAlertWithReason(ctx, q, objectType, objectID, condition, "")
}

// ObjectRemoved is the reason that CloseRemovedObject records.
const ObjectRemoved = "object removed"

// AlertReplaced is the reason to close an alert that another one replaces, such
// as "expires soon" once the certificate has ended. It is no resolution.
const AlertReplaced = "replaced by another alert"

// NotWatched is the reason to close an alert whose cause is still there: nobody
// watches it any more. It is no resolution either.
const NotWatched = "warnings turned off"

// CloseRemovedObject closes every open alert of an object that is being removed,
// and returns their conditions. Call it while the object still exists: a team
// rule finds its messages through it. The messages lead to the alerts instead of
// the page that goes, and the closed alerts keep the name.
func (w *Writer) CloseRemovedObject(ctx context.Context, tx *sql.Tx, objectType, objectID, name string) ([]string, error) {
	conditions, err := store.OpenObjectAlerts(ctx, tx, objectType, objectID)
	if err != nil {
		return nil, err
	}
	for _, condition := range conditions {
		if err := w.CloseAlertWithReason(ctx, tx, objectType, objectID, condition, ObjectRemoved); err != nil {
			return nil, err
		}
	}
	return conditions, store.NameRemovedObject(ctx, tx, objectType, objectID, name)
}

// CloseAlertWithReason includes the reason in the alert.closed audit event.
func (w *Writer) CloseAlertWithReason(ctx context.Context, q store.Querier, objectType, objectID, condition, reason string) error {
	// Mostly there is nothing to close. Outside a transaction that is found out
	// without the write lock.
	if _, ok := q.(*sql.Tx); !ok {
		if open, err := store.AlertOpen(ctx, q, objectType, objectID, condition); err != nil || !open {
			return err
		}
	}
	return w.inTx(ctx, q, func(tx *sql.Tx) error {
		closed, err := store.CloseAlert(ctx, tx, objectType, objectID, condition, w.clk.Now())
		if err != nil || !closed {
			return err
		}
		detail := map[string]any{"condition": condition}
		if reason != "" {
			detail["reason"] = reason
		}
		return w.AppendTx(ctx, tx, Event{Actor: "system", Action: "alert.closed", ObjectType: objectType, ObjectID: objectID, Detail: detail})
	})
}
