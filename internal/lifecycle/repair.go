package lifecycle

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A repair continues what one cause stopped, all of it in one decision. The jobs
// remember it in two parameters, so that anybody who opens the repair later sees
// what became of them.
const (
	// RepairParam names the object that was repaired, see RepairKey.
	RepairParam = "repair"
	// RepairStepParam is the step at which the job had stopped.
	RepairStepParam = "repair_step"
)

// Repair is what a person repaired: a DNS provider, a CA or a connection. Both
// are empty for one job that is only tried again.
type Repair struct {
	Type, ID string
	// Credential says that the work stopped at a refused credential.
	Credential bool
}

// RepairKey is the value of RepairParam.
func RepairKey(objectType, id string) string {
	if id == "" {
		return ""
	}
	return objectType + ":" + id
}

// StoppedWork is one order or delivery as it stands now, with all that decides
// what continuing it does.
type StoppedWork struct {
	Job        engine.Job
	Deployment store.Deployment
	Consumer   store.Consumer
	// Destinations are the bindings the delivery goes to, of all those that are
	// Paired. Planned says that it has a plan already. Missing says that one of
	// its destinations no longer exists.
	Destinations, Paired []store.Binding
	Planned, Missing     bool
	// Schedule is the time rule of the delivery.
	Schedule Schedule
}

// ReadStoppedWork reads it through q, with the time rule that applies now.
func ReadStoppedWork(ctx context.Context, q store.Querier, jobID string) (StoppedWork, error) {
	return StoppedWorkFrom(ctx, q, jobID, eachSchedule(ctx, q))
}

// StoppedWorkFrom is ReadStoppedWork for an answer about many. scheduleOf is
// what the reader has from Schedules.
func StoppedWorkFrom(ctx context.Context, q store.Querier, jobID string, scheduleOf ScheduleReader) (StoppedWork, error) {
	var w StoppedWork
	var err error
	if w.Job, err = engine.JobIn(ctx, q, jobID); err != nil || w.Job.Kind != deploy.Kind {
		return w, err
	}
	if w.Deployment, err = store.GetDeployment(ctx, q, w.Job.SubjectID); err != nil {
		return w, err
	}
	if w.Consumer, err = store.GetConsumer(ctx, q, w.Deployment.ConsumerID); err != nil {
		return w, err
	}
	if w.Schedule, err = scheduleOf(w.Consumer, w.Deployment.CertificateID); err != nil {
		return w, err
	}
	plan, err := store.ListDeploymentBindings(ctx, q, w.Deployment.ID)
	if err != nil {
		return w, err
	}
	var fixed []string
	for _, p := range plan {
		fixed = append(fixed, p.BindingID)
	}
	w.Planned = len(plan) > 0
	if targets := w.Job.Params[deploy.ParamDeliveryTargets]; !w.Planned && targets != "" {
		fixed = strings.Split(targets, ",")
	}
	w.Paired, err = store.ListBindings(ctx, q, w.Deployment.ConsumerID, w.Deployment.CertificateID)
	for _, b := range w.Paired {
		if len(fixed) == 0 || slices.Contains(fixed, b.ID) {
			w.Destinations = append(w.Destinations, b)
		}
	}
	w.Missing = len(fixed) > 0 && len(w.Destinations) != len(fixed)
	return w, err
}

// Review identifies exactly this attempt with exactly these destinations and
// the time at which they would get it. Work that went on, stopped again, got
// another destination or would start at another time has another one.
func (w StoppedWork) Review(now time.Time) string {
	opens, short, closed := OutsideDeliveryWindow(w.Schedule, now)
	sum := sha256.Sum256([]byte(store.JSONString([]any{w.Job.ID, w.Job.Attempt, w.Job.State, store.Ms(w.Job.Updated), w.Job.CauseCode, w.Planned, reviewTokens(w.Destinations),
		w.Consumer.Paused, closed, short, opens.Unix()})))
	return hex.EncodeToString(sum[:])
}

func reviewTokens(bindings []store.Binding) []string {
	out := []string{}
	for _, b := range bindings {
		out = append(out, deploy.BindingReview(b))
	}
	return out
}

// ReviewedBindings is what a retry has to name. Without a plan, the delivery
// checks everything that is paired.
func (w StoppedWork) ReviewedBindings() []string {
	if w.Planned {
		return []string{}
	}
	return reviewTokens(w.Paired)
}

// Stopped reports whether the job waits for a person.
func (w StoppedWork) Stopped() bool {
	return w.Job.State == engine.JobFailed || w.Job.State == engine.JobNeedsAttention
}

// RepairNeedsApproval reports whether work has to be approved before it
// continues. The transaction that starts it checks and spends the approval.
func (s *Service) RepairNeedsApproval(ctx context.Context, w StoppedWork) (bool, error) {
	if !w.Stopped() {
		return false, nil
	}
	_, need, err := s.WhatApproval(ctx, ApprovalQuestion{Action: approval.ActionRetry, JobID: w.Job.ID})
	if err != nil {
		return false, err
	}
	return need.Required != "none" && !need.Covered(), nil
}

// repairStep is the start of one job in the transaction of a repair. All that is
// read through the pool is read before it: a transaction that waits for another
// connection waits for the writers that wait for it.
type repairStep struct {
	start  func(tx *sql.Tx) (started bool, err error)
	closed bool // the maintenance window of the consumer is closed now
	// order is the transaction that starts the retry of an order, if that is
	// prepared in it too.
	order *sql.Tx
}

// ShownWork is one order or delivery that a person was shown and wants to
// continue, with its Review at that time.
type ShownWork struct{ JobID, Review string }

// ContinuedWork is what became of it. Without Started and without Err it was
// already going on. Err says why it was not started.
type ContinuedWork struct {
	JobID   string
	Started bool
	Err     error
}

func errShownChanged() error { return conflictf("it changed since it was shown. Look at it again") }

// ContinueRepair starts the shown work, all that is unchanged in one
// transaction. Each start is a retry with the rights, approvals and audit events
// of a single one, and one that is refused leaves the others alone. A request
// that is repeated or comes at the same time finds a later attempt and starts
// nothing. A connection has to answer before anything starts.
func (a Acting) ContinueRepair(ctx context.Context, r Repair, shown []ShownWork) ([]ContinuedWork, error) {
	s, out := a.s, make([]ContinuedWork, len(shown))
	left := len(shown) == 0 // without work the check itself is what was asked for
	refused := make([]error, len(shown))
	readable, args := authz.ReadableSubjects(ctx)
	for i, x := range shown {
		out[i].JobID = x.JobID
		var known bool
		if err := s.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE id=? AND kind IN (?,?) AND `+cmp.Or(readable, "1")+`)`,
			slices.Concat([]any{x.JobID, acme.Kind, deploy.Kind}, args)...).Scan(&known); err != nil {
			return nil, err
		}
		if !known {
			refused[i] = store.ErrNotFound
			continue
		}
		w, err := ReadStoppedWork(ctx, s.DB.SQL(), x.JobID)
		if err != nil {
			return nil, err
		}
		if w.Review(s.Clock.Now()) != x.Review {
			continue
		}
		left = true
		approve, err := s.RepairNeedsApproval(ctx, w)
		switch {
		case err != nil && explained(err):
			refused[i] = err
		case err != nil:
			return nil, err
		case approve:
			refused[i] = conflictf("it needs an approval of its own")
		}
	}
	// Without a refused credential, the test only spares the deliveries a system
	// that is still silent. Not everybody who may continue them may run it.
	if left && r.Type == "connection_profile" && (r.Credential || a.allowWork(ctx, authz.Manage) == nil) {
		if err := a.TestConnectionCertificate(ctx, r.ID); err != nil {
			return nil, err
		}
	}
	steps := make([]*repairStep, len(shown))
	for i, x := range shown {
		if refused[i] != nil {
			continue
		}
		var err error
		if steps[i], err = a.prepareShown(ctx, r, x); err != nil && !explained(err) {
			return nil, err
		}
		refused[i] = err
	}
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		for i, x := range shown {
			if out[i].Err = refused[i]; out[i].Err != nil {
				continue
			}
			var err error
			out[i].Err, err = startOne(ctx, tx, func() (err error) {
				out[i].Started, err = a.startShown(ctx, tx, r, x, steps[i])
				return err
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// startOne starts one of several jobs. refused is why it did not start, and undoes
// only this start. Any other error ends the transaction.
func startOne(ctx context.Context, tx *sql.Tx, start func() error) (refused, err error) {
	if _, err := tx.ExecContext(ctx, `SAVEPOINT repair_step`); err != nil {
		return nil, err
	}
	end := `RELEASE repair_step`
	if refused = start(); refused != nil {
		if !explained(refused) {
			return refused, refused
		}
		end = `ROLLBACK TO repair_step; RELEASE repair_step`
	}
	_, err = tx.ExecContext(ctx, end)
	return refused, err
}

// explained reports whether err says something about one piece of work, so that
// the others can still start.
func explained(err error) bool {
	return errors.Is(err, ErrConflict) || errors.Is(err, ErrInvalid) || errors.Is(err, authz.ErrRole) || errors.Is(err, store.ErrNotFound) ||
		errors.Is(err, approval.ErrRequired) || errors.Is(err, approval.ErrUnavailable) || causes.Of(err).Code == causes.HostInspectOnly || causes.Of(err).Code == causes.RollbackOutcomeUnknown
}

// prepareShown checks one retry as far as an ordinary one is checked before its
// transaction.
func (a Acting) prepareShown(ctx context.Context, r Repair, x ShownWork) (*repairStep, error) {
	w, err := ReadStoppedWork(ctx, a.s.DB.SQL(), x.JobID)
	if err != nil {
		return nil, err
	}
	if w.Review(a.s.Clock.Now()) != x.Review {
		return nil, errShownChanged()
	}
	step := &repairStep{}
	if !w.Stopped() {
		_, err = a.runJobNow(ctx, step, x.JobID, nil)
		return step, err
	}
	options := RetryOptions{repair: step}
	if w.Job.Kind == deploy.Kind {
		if !w.Planned {
			options.ReviewedBindings = w.ReviewedBindings()
		}
		if r.Credential && r.Type == "connection_profile" {
			options.RecoveryConnectionID = r.ID
		}
	}
	_, err = a.s.doRetry(ctx, a.who.ID, a.teamScope(), x.JobID, options)
	return step, err
}

func (a Acting) startShown(ctx context.Context, tx *sql.Tx, r Repair, x ShownWork, step *repairStep) (bool, error) {
	w, err := ReadStoppedWork(ctx, tx, x.JobID)
	if err != nil {
		return false, err
	}
	now := a.s.Clock.Now()
	if w.Review(now) != x.Review {
		return false, errShownChanged()
	}
	if w.Stopped() && w.Job.Kind == deploy.Kind {
		if w.Missing || len(w.Destinations) == 0 {
			return false, conflictf("a destination was removed. Review the bindings on the consumer")
		}
		opens, short, closed := OutsideDeliveryWindow(w.Schedule, now)
		if closed && (short || opens.IsZero()) {
			return false, conflictf("the maintenance window of %s has to be corrected first", w.Consumer.Name)
		}
		step.closed = closed
	}
	var at string
	if err := tx.QueryRowContext(ctx, `SELECT name FROM steps WHERE job_id=? AND state<>? ORDER BY seq LIMIT 1`, x.JobID, engine.StepDone).Scan(&at); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	started, err := step.start(tx)
	if err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?,?,?,?) WHERE id=?`,
		"$."+RepairParam, RepairKey(r.Type, r.ID), "$."+RepairStepParam, at, x.JobID)
	return started, err
}
