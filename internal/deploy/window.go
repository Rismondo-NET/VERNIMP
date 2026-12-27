package deploy

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// ParamScheduled marks a delivery that the scheduler started or continues. It
// keeps to the maintenance window and the blackout periods of the consumer. A
// person who starts or retries one decides about the time of that attempt only,
// and it has no mark.
const ParamScheduled = "scheduled"

const (
	// ForScheduler is asked when it starts and then goes on to its end, whatever
	// closes meanwhile.
	ForScheduler = "true"
	// StartsInWindow is for one that is continued and that has to wait until the
	// window is open and no period runs. It is asked at its next step, and is
	// ForScheduler from then on.
	StartsInWindow = "in_window"
)

const windowCheck = 5 * time.Minute

// SetScheduled marks a delivery, or takes the mark away with "".
func SetScheduled(ctx context.Context, q store.Querier, jobID, mark string) error {
	_, err := q.ExecContext(ctx, `UPDATE jobs SET params=json_patch(params,json_object(?,NULLIF(?,''))) WHERE id=?`, ParamScheduled, mark, jobID)
	return err
}

// ErrPlacesChanged refuses to start a delivery for places that nobody was shown.
var ErrPlacesChanged = errors.New("the places or their live addresses changed")

// Release starts a delivery that waits for its time, for a person who was shown
// its places. The plan checks them again. The engine has seen that the job is
// queued. Any other job, one that waits for something else, and a delivery that
// has started stay as they are, and released is false.
func Release(ctx context.Context, tx *sql.Tx, j engine.Job, reviewed []string) (released bool, err error) {
	if j.Kind != Kind || j.Params[ParamScheduled] == "" || j.CauseCode != cause.DeliveryWindowClosed {
		return false, nil
	}
	dep, started, err := hasStarted(ctx, tx, j)
	if err != nil || started {
		return false, err
	}
	bindings, err := store.ListBindings(ctx, tx, dep.ConsumerID, dep.CertificateID)
	if err != nil {
		return false, err
	}
	places, err := store.ListDeploymentBindings(ctx, tx, dep.ID)
	if err != nil {
		return false, err
	}
	pinned := map[string]string{}
	if checkBindingReview(j.Params[reviewedBindingsParam], bindings) != nil || !PinDeliveryBindings(pinned, bindings, reviewed) ||
		slices.ContainsFunc(places, func(p store.DeploymentBinding) bool { return !isPaired(p, bindings) }) {
		return false, ErrPlacesChanged
	}
	if _, err := tx.ExecContext(ctx, `UPDATE jobs SET params=json_patch(params,?) WHERE id=?`, store.JSONString(pinned), j.ID); err != nil {
		return false, err
	}
	return true, SetScheduled(ctx, tx, j.ID, "")
}

// hasStarted reads the delivery of a job, and whether it goes on to its end
// whatever closes meanwhile. A place that was separated goes on with the
// delivery it comes from.
func hasStarted(ctx context.Context, tx *sql.Tx, j engine.Job) (dep store.Deployment, started bool, err error) {
	dep, err = store.GetDeployment(ctx, tx, j.Params[ParamDeployment])
	if err != nil || j.Params[ParamScheduled] == StartsInWindow || dep.SeparatedFrom != "" {
		return dep, j.Params[ParamScheduled] != StartsInWindow, err
	}
	started, err = engine.Started(ctx, tx, j.ID)
	return dep, started, err
}

// Starts implements the engine's question before an intent. A delivery of the
// scheduler starts in the window and in no period.
func (d *Deployer) Starts(ctx context.Context, tx *sql.Tx, job engine.Job) (wait, err error) {
	if job.Params[ParamScheduled] == "" {
		return nil, nil
	}
	dep, started, err := hasStarted(ctx, tx, job)
	if err != nil || started {
		return nil, err
	}
	c, err := store.GetConsumer(ctx, tx, dep.ConsumerID)
	if err != nil {
		return nil, err
	}
	wait, err = d.windowWait(ctx, tx, c, dep.CertificateID, false, false)
	if err != nil {
		return nil, err
	}
	if wait != nil {
		return engine.Yielding(wait), nil
	}
	if job.Params[ParamScheduled] == ForScheduler {
		return nil, nil
	}
	job.Params[ParamScheduled] = ForScheduler
	return nil, SetScheduled(ctx, tx, job.ID, ForScheduler)
}

// goesOnLater takes the outcome of a step. A delivery that now waits for
// something outside this server is continued by the scheduler, also when a
// person started it.
func (d *Deployer) goesOnLater(ctx context.Context, job engine.Job, err error) error {
	if job.Params[ParamScheduled] != "" || !engine.Yields(err) {
		return err
	}
	if failed := SetScheduled(ctx, d.DB.SQL(), job.ID, ForScheduler); failed != nil {
		return failed
	}
	return err
}

// AgentWindow is asked before an agent may take an operation of a delivery, and
// says why the job has to wait. The first operation is the start for an agent
// that was away since the plan was asked for. After it only a service that can
// wait a long time before it is written, such as an AD FS farm, is held.
func (d *Deployer) AgentWindow(ctx context.Context, tx *sql.Tx, jobID string, o workerchan.Operation) (wait, err error) {
	job, err := engine.JobIn(ctx, tx, jobID)
	if err != nil || job.Params[ParamScheduled] == "" {
		return nil, err
	}
	var began bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE job_id=? AND lease<>'')
		OR EXISTS(SELECT 1 FROM deployment_bindings WHERE deployment_id=?)`, job.ID, job.Params[ParamDeployment]).Scan(&began); err != nil {
		return nil, err
	}
	if !began {
		job.Params[ParamScheduled] = StartsInWindow
	}
	if job.Params[ParamScheduled] == StartsInWindow {
		if wait, err = d.Starts(ctx, tx, job); err != nil || wait == nil {
			return nil, err
		}
		return wait, SetScheduled(ctx, tx, job.ID, StartsInWindow)
	}
	if o.Kind != workerchan.Bind {
		return nil, nil
	}
	s := subject{}
	if s.dep, err = store.GetDeployment(ctx, tx, job.Params[ParamDeployment]); err != nil {
		return nil, err
	}
	if s.consumer, err = store.GetConsumer(ctx, tx, s.dep.ConsumerID); err != nil {
		return nil, err
	}
	if s.adapter, err = d.Adapters.Get(s.consumer.Adapter); err != nil {
		return nil, err
	}
	return d.outsideWindow(ctx, tx, job, s, store.DeploymentBinding{Kind: o.Binding.Kind}, true), nil
}

// outsideWindow is the wait of one place of a delivery that has started. asked
// says that the step already read something, so that it reads again when it goes
// on.
func (d *Deployer) outsideWindow(ctx context.Context, q store.Querier, job engine.Job, s subject, p store.DeploymentBinding, asked bool) error {
	if job.Params[ParamScheduled] != ForScheduler || !s.separable(p) {
		return nil
	}
	wait, err := d.windowWait(ctx, q, s.consumer, s.dep.CertificateID, true, asked)
	if err != nil {
		return err
	}
	if wait != nil {
		return &adapters.PlaceError{Err: engine.Yielding(wait)}
	}
	return nil
}

// windowWait is the wait for the window that applies to the certificate on the
// consumer, nil when the delivery may start.
func (d *Deployer) windowWait(ctx context.Context, q store.Querier, c store.Consumer, certificateID string, started, asked bool) (error, error) {
	if d.DeliveryWindow == nil {
		return nil, nil
	}
	own, err := store.PairWindow(ctx, q, store.DeliveryPair{ConsumerID: c.ID, CertificateID: certificateID})
	if err != nil {
		return nil, err
	}
	now := d.Clock.Now()
	opens, short, closed := d.DeliveryWindow(c, own, now)
	if !closed {
		return nil, nil
	}
	evidence := map[string]any{}
	if short {
		evidence["windowTooShort"] = true
	}
	if started {
		evidence["started"] = true // a person can no longer let it start now
	}
	return waitUntil(opens, now, c.BlackoutAt(now, workerchan.LeaseDuration), evidence, asked), nil
}

func waitUntil(opens, now time.Time, period *store.Blackout, evidence map[string]any, asked bool) error {
	after := windowCheck
	if !opens.IsZero() {
		// The rules can be changed meanwhile, so this does not sleep until it opens.
		after = min(after, opens.Sub(now))
		evidence["opensAt"] = opens.UTC().Format(time.RFC3339)
	}
	if period != nil {
		evidence["blackout"] = period.Name
	}
	why := cause.Cause{Code: cause.DeliveryWindowClosed, Evidence: evidence}
	wait := &engine.Wait{After: after, Reason: cause.Sentence(why, false), Free: true, Fresh: asked}
	return cause.With(wait, why.Code, evidence)
}
