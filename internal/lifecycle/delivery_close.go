package lifecycle

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// parkedJobs is what a finished delivery still holds open: its own job or its
// rollback, stopped for good. Unconfirmed names what those jobs never saw the
// result of; closing them records it and does not settle it.
type parkedJobs struct {
	ids         []string
	unconfirmed []string
}

// noOpenJob is the one blocker that needs nobody to do anything.
const noOpenJob = "it has already ended and no job of it is open"

// finished says that a delivery reached an end that its own job does not
// carry: a later delivery took over its places, or a rollback undid it. The
// job stays parked then, and a retry of it is refused or would start over.
func finished(d store.Deployment) bool {
	return d.Mode == "deploy" && (d.State == deploy.StateSuperseded || d.State == deploy.StateRolledBack)
}

// parkedBlocker says why the parked jobs of a finished delivery cannot be
// closed, or "" when they can.
func (s *Service) parkedBlocker(ctx context.Context, q store.Querier, d store.Deployment) (string, parkedJobs, error) {
	var out parkedJobs
	for _, id := range []string{d.JobID, d.RollbackJobID} {
		if id == "" {
			continue
		}
		job, err := engine.JobIn(ctx, q, id)
		if err != nil {
			return "", out, err
		}
		switch job.State {
		case engine.JobQueued, engine.JobRunning:
			return "work on it is still in progress", out, nil
		case engine.JobNeedsAttention:
			out.ids = append(out.ids, id)
		}
	}
	if len(out.ids) == 0 {
		return noOpenJob, out, nil
	}
	places, err := store.ListDeploymentBindings(ctx, q, d.ID)
	if err != nil {
		return "", out, err
	}
	for _, p := range places {
		if p.SupersededBy == "" && (p.State == store.BindWriting || p.State == store.BindRestoring) {
			return "the result at one of its places is not known and no later delivery has replaced it; deliver to that binding again first", out, nil
		}
	}
	jobs := store.JSONString(out.ids)
	var agent, apply bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM worker_operations WHERE (delivery_id=?1 OR job_id IN (SELECT value FROM json_each(?2)))
		AND (state IN ('offered','leased') OR (state='unknown' AND lease<>'' AND expires_ms>?3)))`, d.ID, jobs, store.Ms(s.Clock.Now())).Scan(&agent); err != nil {
		return "", out, err
	}
	if agent {
		return "an agent operation for it may still run; wait until the agent has reported or the operation has expired", out, nil
	}
	for _, id := range out.ids {
		open, err := deploy.HasOpenServiceApply(ctx, q, id)
		if err != nil {
			return "", out, err
		}
		apply = apply || open
	}
	if apply {
		return "a service restart for it is not settled; review the activation in its job first", out, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT 'step ' || name FROM steps WHERE job_id IN (SELECT value FROM json_each(?2)) AND state IN ('intended','unknown')
		UNION ALL SELECT 'agent operation ' || id FROM worker_operations
			WHERE (delivery_id=?1 OR job_id IN (SELECT value FROM json_each(?2))) AND state='unknown' AND lease<>''
		UNION ALL SELECT 'place ' || binding_id FROM deployment_bindings WHERE deployment_id=?1 AND state IN ('binding','restoring')`, d.ID, jobs)
	if err != nil {
		return "", out, err
	}
	defer rows.Close()
	for rows.Next() {
		var what string
		if err := rows.Scan(&what); err != nil {
			return "", out, err
		}
		out.unconfirmed = append(out.unconfirmed, what)
	}
	return "", out, rows.Err()
}

// closeParkedIn cancels the parked jobs of a finished delivery. The delivery,
// its places and its alert keep their state: closing only says that nobody
// will run these jobs again. The caller has checked parkedBlocker in tx.
func (s *Service) closeParkedIn(ctx context.Context, tx *sql.Tx, actor string, d store.Deployment, open parkedJobs) (RetiredDelivery, error) {
	out := RetiredDelivery{DeploymentID: d.ID, JobID: d.JobID, State: d.State}
	reason := "closed by an administrator: the delivery was rolled back"
	if d.State == deploy.StateSuperseded {
		reason = fmt.Sprintf("closed by an administrator: delivery %s replaced this one", d.SupersededBy)
	}
	if len(open.unconfirmed) > 0 {
		reason += ". The result of its last work was never confirmed"
	}
	for _, id := range open.ids {
		if err := s.Engine.CancelIn(ctx, tx, id, actor, reason); err != nil {
			return out, err
		}
	}
	detail := map[string]any{"consumer": d.ConsumerID, "certificate": d.CertificateID, "jobs": open.ids, "state": d.State, "reason": reason}
	if d.SupersededBy != "" {
		detail["supersededBy"] = d.SupersededBy
	}
	if len(open.unconfirmed) > 0 {
		detail["unconfirmed"] = open.unconfirmed
	}
	return out, s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "deployment.closed", ObjectType: "deployment", ObjectID: d.ID,
		Detail: audit.MCPDetail(ctx, detail)})
}
