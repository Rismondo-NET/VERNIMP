package lifecycle

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// RunJobNow brings the next attempt of a waiting job forward. It asks for the
// role that a retry of the same job needs and changes nothing else: the job
// keeps its approval, and an open outcome is read back before anything repeats.
func (a Acting) RunJobNow(ctx context.Context, jobID string) (engine.Job, error) {
	return a.runJobNow(ctx, nil, jobID)
}

// runJobNow leaves the start to a repair, if there is one.
func (a Acting) runJobNow(ctx context.Context, repair *repairStep, jobID string) (engine.Job, error) {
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
	admit := func(ctx context.Context, tx *sql.Tx, _ engine.Job) error { return recheckTeamAuthorization(ctx, tx) }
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
		return out, conflictf("%v", err)
	}
	return out, err
}
