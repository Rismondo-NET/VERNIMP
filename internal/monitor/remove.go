package monitor

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
)

// ErrProbing refuses the removal during a check.
var ErrProbing = errors.New("a check of this endpoint is running. Wait a moment, then remove it again")

// Remove ends the monitoring of an endpoint. Its observations go with it and
// its alerts close. The alerts keep the name, which nothing else records.
func (s *Service) Remove(ctx context.Context, actor, id string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		e, err := getEndpoint(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.stopProbes(ctx, tx, actor, id); err != nil {
			return err
		}
		if _, err := s.Audit.CloseRemovedObject(ctx, tx, ObjectType, id, e.Name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM monitor_observations WHERE endpoint_id=?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM monitored_endpoints WHERE id=?`, id); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "monitor.endpoint.removed", ObjectType: ObjectType, ObjectID: id,
			Detail: map[string]any{"name": e.Name, "address": e.Address, "protocol": e.Protocol}})
	})
}

// stopProbes cancels the checks that wait. A check that is already calling the
// endpoint finishes first: it records what it saw.
func (s *Service) stopProbes(ctx context.Context, tx *sql.Tx, actor, id string) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,state FROM jobs WHERE kind=? AND subject_type=? AND subject_id=?
 AND state IN ('queued','running','needs_attention','failed') ORDER BY rowid`, Kind, ObjectType, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	var waiting []string
	for rows.Next() {
		var job, state string
		if err := rows.Scan(&job, &state); err != nil {
			return err
		}
		if state == engine.JobRunning {
			return ErrProbing
		}
		waiting = append(waiting, job)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, job := range waiting {
		if err := s.Engine.CancelIn(ctx, tx, job, actor, "endpoint removed"); err != nil {
			return err
		}
	}
	return nil
}
