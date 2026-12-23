package deploy

import (
	"context"
	"database/sql"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// ParamScheduled marks a delivery that the scheduler started or continues. It
// keeps to the maintenance window of the consumer. A person who starts or retries
// one decides about the time of that attempt only.
const ParamScheduled = "scheduled"

// startsInWindow is the value of ParamScheduled for a delivery that a person
// continues while the window is closed. It starts nothing before the window opens
// and is an ordinary scheduled delivery from then on.
const startsInWindow = "in_window"

const windowCheck = 5 * time.Minute

// SetScheduled records whether a delivery goes on for the scheduler or for a
// person who asked for it now.
func SetScheduled(ctx context.Context, q store.Querier, jobID string, on bool) error {
	set := `json_remove(params,?)`
	if on {
		set = `json_set(params,?,'true')`
	}
	_, err := q.ExecContext(ctx, `UPDATE jobs SET params=`+set+` WHERE id=?`, "$."+ParamScheduled, jobID)
	return err
}

// StartInWindow lets a delivery go on when the maintenance window opens.
func StartInWindow(ctx context.Context, q store.Querier, jobID string) error {
	_, err := q.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?,?) WHERE id=?`, "$."+ParamScheduled, startsInWindow, jobID)
	return err
}

// awaitWindow holds a delivery that StartInWindow continued.
func (d *Deployer) awaitWindow(ctx context.Context, job engine.Job, s subject) error {
	if job.Params[ParamScheduled] != startsInWindow {
		return nil
	}
	if err := d.windowWait(s, false); err != nil {
		return engine.Yielding(err)
	}
	job.Params[ParamScheduled] = "true"
	return SetScheduled(ctx, d.DB.SQL(), job.ID, true)
}

// goesOnLater takes the outcome of a step. A delivery that now waits for
// something outside this server is continued by the scheduler, also when a
// person started it.
func (d *Deployer) goesOnLater(ctx context.Context, job engine.Job, err error) error {
	if job.Params[ParamScheduled] != "" || !engine.Yields(err) {
		return err
	}
	if failed := SetScheduled(ctx, d.DB.SQL(), job.ID, true); failed != nil {
		return failed
	}
	return err
}

// BindWindow is asked before the host may take a bind, and says why the job has
// to wait. Only a service that can wait a long time before it is written, such as
// an AD FS farm, keeps to the window here: it was open when the delivery started
// and can be closed by now.
func (d *Deployer) BindWindow(ctx context.Context, tx *sql.Tx, jobID string, b workerchan.Binding) (wait, err error) {
	job, err := engine.JobIn(ctx, tx, jobID)
	if err != nil || job.Params[ParamScheduled] != "true" {
		return nil, err
	}
	dep, err := store.GetDeployment(ctx, tx, job.Params[ParamDeployment])
	if err != nil {
		return nil, err
	}
	s := subject{dep: dep}
	if s.consumer, err = store.GetConsumer(ctx, tx, dep.ConsumerID); err != nil {
		return nil, err
	}
	if s.adapter, err = d.Adapters.Get(s.consumer.Adapter); err != nil {
		return nil, err
	}
	return d.outsideWindow(job, s, store.DeploymentBinding{Kind: b.Kind}, true), nil
}

// outsideWindow is the wait for the maintenance window. asked says that the step
// already read something, so that it reads again when it goes on.
func (d *Deployer) outsideWindow(job engine.Job, s subject, p store.DeploymentBinding, asked bool) error {
	if job.Params[ParamScheduled] != "true" || !s.separable(p) {
		return nil
	}
	if err := d.windowWait(s, asked); err != nil {
		return &adapters.PlaceError{Err: engine.Yielding(err)}
	}
	return nil
}

func (d *Deployer) windowWait(s subject, asked bool) error {
	if d.DeliveryWindow == nil {
		return nil
	}
	now := d.Clock.Now()
	opens, short, closed := d.DeliveryWindow(s.consumer, now)
	if !closed {
		return nil
	}
	after, evidence := windowCheck, map[string]any{}
	if !opens.IsZero() {
		// The window can be changed meanwhile, so this does not sleep until it opens.
		after = min(after, opens.Sub(now))
		evidence["opensAt"] = opens.UTC().Format(time.RFC3339)
	}
	if short {
		evidence["windowTooShort"] = true
	}
	why := cause.Cause{Code: cause.DeliveryWindowClosed, Evidence: evidence}
	wait := &engine.Wait{After: after, Reason: cause.Sentence(why, false), Free: true, Fresh: asked}
	return cause.With(wait, why.Code, evidence)
}
