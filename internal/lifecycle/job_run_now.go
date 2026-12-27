package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// RunJobNow brings the next attempt of a waiting job forward. It asks for the
// role that a retry of the same job needs and changes nothing else: the job
// keeps its approval, and an open outcome is read back before anything repeats.
//
// With reviewed, the places that a person was shown, it starts a delivery that
// waits for its window or for the end of a period. If that no longer waits,
// nothing is changed, started is false and the job says what it does now.
func (a Acting) RunJobNow(ctx context.Context, jobID string, reviewed []string) (j engine.Job, started bool, err error) {
	var release func(context.Context, *sql.Tx, engine.Job) error
	if reviewed != nil {
		release = func(ctx context.Context, tx *sql.Tx, live engine.Job) error {
			released, err := deploy.Release(ctx, tx, live, reviewed)
			switch {
			case errors.Is(err, deploy.ErrPlacesChanged):
				return conflictf("%v. Reload the page and look at them again", err)
			case err != nil:
				return err
			case !released:
				return engine.ErrNotWaiting
			}
			held, err := a.s.deliveredNow(ctx, tx, a.who.ID, live.ID)
			if err == nil && !held {
				// The rule ended since. The job starts by itself at its next look.
				return engine.ErrNotWaiting
			}
			return err
		}
	}
	j, err = a.runJobNow(ctx, nil, jobID, release)
	if reviewed != nil && errors.Is(err, engine.ErrNotWaiting) {
		j, err = a.s.Engine.Job(ctx, jobID)
		return j, false, err
	}
	return j, err == nil, err
}

// runJobNow leaves the start to a repair, if there is one. release has the last
// word in the transaction, if there is one.
func (a Acting) runJobNow(ctx context.Context, repair *repairStep, jobID string, release func(context.Context, *sql.Tx, engine.Job) error) (engine.Job, error) {
	s, scope := a.s, a.teamScope()
	j, err := s.Engine.Job(ctx, jobID)
	if err != nil {
		return j, err
	}
	action := authz.RetryAction(j.Kind, j.Params["action"])
	if initializationJob(j) && !authz.Allow(scope.Global, action) {
		return j, authz.ErrRole
	}
	ctx, err = withTeamAuthorization(ctx, s.DB.SQL(), func(ctx context.Context, q store.Querier) (string, error) {
		if j.Kind == acme.Kind {
			return scope.AuthorizeCertificateOrder(ctx, q, action, j.SubjectID)
		}
		return scope.AuthorizeResources(ctx, q, action, authz.OwnedResource{Type: j.SubjectType, ID: j.SubjectID})
	})
	if err != nil {
		return j, err
	}
	if err := rootChangeStartsAtCA(j); err != nil {
		return j, err
	}
	if err := s.checkRestore(ctx); err != nil {
		return j, err
	}
	admit := func(ctx context.Context, tx *sql.Tx, live engine.Job) error {
		if err := recheckTeamAuthorization(ctx, tx); err != nil || release == nil {
			return err
		}
		return release(ctx, tx, live)
	}
	if repair != nil {
		repair.start = func(tx *sql.Tx) (bool, error) {
			started, err := s.Engine.RunNowIn(ctx, tx, jobID, a.who.ID, admit)
			if errors.Is(err, engine.ErrNotWaiting) {
				err = errShownChanged()
			}
			return started, err
		}
		return j, nil
	}
	out, err := s.Engine.RunNow(ctx, jobID, a.who.ID, admit)
	var paused *engine.HostPausedError
	if errors.Is(err, engine.ErrNotWaiting) || errors.As(err, &paused) {
		return out, fmt.Errorf("%w: %w", ErrConflict, err)
	}
	return out, err
}

// deliveredNow records that a person starts a delivery although the maintenance
// window or a period holds the system, and against which rule. Without such a
// rule it records nothing, and held is false.
func (s *Service) deliveredNow(ctx context.Context, tx *sql.Tx, actor, jobID string) (held bool, err error) {
	var consumer, certificate, mode string
	if err := tx.QueryRowContext(ctx, `SELECT d.consumer_id,d.certificate_id,d.mode FROM jobs j JOIN deployments d ON d.id=j.subject_id
		WHERE j.id=? AND j.subject_type='deployment'`, jobID).Scan(&consumer, &certificate, &mode); err != nil {
		return false, err
	}
	c, err := store.GetConsumer(ctx, tx, consumer)
	if err != nil {
		return false, err
	}
	rule, err := ScheduleIn(ctx, tx, c, certificate)
	if err != nil {
		return false, err
	}
	hold := ConsumerDeliveryHold(rule, s.Clock.Now())
	if !hold.Closed || mode == deploy.ModeImport {
		return false, nil
	}
	detail := map[string]any{"job": jobID, "certificate": certificate}
	if hold.Period != nil {
		detail["blackout"], detail["reason"] = hold.Period.Name, hold.Period.Reason
	}
	if !hold.Until.IsZero() {
		detail["heldUntil"] = hold.Until.UTC().Format(time.RFC3339)
	}
	return true, s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "consumer.delivered_now", ObjectType: "consumer", ObjectID: consumer, Detail: audit.MCPDetail(ctx, detail)})
}
