package discovery

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// stopSchedule runs in the same writer transaction as the removal. A job
// already inside a network call must finish first. Queued retries must never
// be dispatched after the schedule disappears, even from an older revision.
func (s *Service) stopSchedule(ctx context.Context, tx *sql.Tx, actor, kind, object, id string, conditions ...string) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,state FROM jobs WHERE kind=? AND subject_type=? AND subject_id=?
 AND state IN ('queued','running','needs_attention') ORDER BY rowid`, kind, object, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	var pending []string
	for rows.Next() {
		var job, state string
		if err := rows.Scan(&job, &state); err != nil {
			return err
		}
		if state == engine.JobRunning {
			return fmt.Errorf("%w: a check is running. Pause the schedule and wait for the check to stop before deleting it", store.ErrConflict)
		}
		pending = append(pending, job)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	const reason = "Discovery schedule deleted"
	for _, job := range pending {
		if err := s.Engine.CancelIn(ctx, tx, job, actor, reason); err != nil {
			return err
		}
	}
	for _, condition := range conditions {
		if err := s.Audit.CloseAlertWithReason(ctx, tx, object, id, condition, reason); err != nil {
			return err
		}
	}
	return nil
}

// DeleteScanJob removes only the definition. Scan results are attached
// to their original execution and remain available from Jobs.
func (s *Service) DeleteScanJob(ctx context.Context, actor, id string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		job, err := scanJob(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.stopSchedule(ctx, tx, actor, ScanKind, scanObject, id, cause.DiscoveryScanFailed); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM discovery_scan_jobs WHERE id=?", id); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "discovery.scan_job.deleted", ObjectType: scanObject, ObjectID: id, Detail: map[string]any{"name": job.Name}})
	})
}

// DeleteCTWatch drops the cursor and classifications specific to this
// watch. The source, sightings, polling history and acknowledgement audit
// events are independent. A new watch starts with a fresh review.
func (s *Service) DeleteCTWatch(ctx context.Context, actor, id string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		watch, err := ctWatch(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.stopSchedule(ctx, tx, actor, CTKind, ctWatchType, id, cause.DiscoveryCTPollFailed, cause.DiscoveryCTExternal); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM discovery_ct_cursors WHERE watch_id=?", id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM discovery_ct_watch_issuances WHERE watch_id=?", id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM discovery_ct_watches WHERE id=?", id); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "discovery.ct_watch.deleted", ObjectType: ctWatchType, ObjectID: id, Detail: map[string]any{"domain": watch.Domain, "sourceId": watch.SourceID}})
	})
}
