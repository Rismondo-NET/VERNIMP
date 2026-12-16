package lifecycle

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// RollbackDeployment targets the delivery the administrator opened, leaving
// any places taken over by later deliveries alone.
func (a Acting) RollbackDeployment(ctx context.Context, id string, review *RollbackReview) (store.Deployment, engine.Job, bool, error) {
	ctx, err := a.allowOwnedWork(ctx, authz.Rollback, owned("deployment", id))
	if err != nil {
		return store.Deployment{}, engine.Job{}, false, err
	}
	sc, consumer, dep, err := a.s.exactRollbackScope(ctx, approval.ActionRollback, id)
	if err != nil {
		return dep, engine.Job{}, false, err
	}
	if err := workerchan.CheckDeliveryMode(ctx, a.s.DB.SQL(), consumer.ConnectionProfileID); err != nil {
		return dep, engine.Job{}, false, err
	}
	return a.s.submitRollback(ctx, a.who.ID, consumer, dep, sc, "", review)
}

func (s *Service) exactRollbackScope(ctx context.Context, action, id string) (approval.Scope, store.Consumer, store.Deployment, error) {
	q := s.DB.SQL()
	dep, err := store.GetDeployment(ctx, q, id)
	var consumer store.Consumer
	if err != nil {
		return approval.Scope{}, consumer, dep, err
	}
	if dep.Mode != "deploy" || dep.JobID == "" || dep.State == deploy.StatePending || dep.State == deploy.StateRunning {
		return approval.Scope{}, consumer, dep, conflictf("delivery %s cannot be rolled back in state %s", dep.ID, dep.State)
	}
	consumer, err = store.GetConsumer(ctx, q, dep.ConsumerID)
	if err != nil {
		return approval.Scope{}, consumer, dep, err
	}
	cert, err := s.certificate(ctx, dep.CertificateID)
	if err != nil {
		return approval.Scope{}, consumer, dep, err
	}
	sc, err := s.deploymentRollbackScope(ctx, q, action, consumer, cert, dep)
	return sc, consumer, dep, err
}

// DeploymentRollbackAvailable reports whether there is an exact rollback the
// delivery view can offer. Admission still checks the current state and grant.
func (s *Service) DeploymentRollbackAvailable(ctx context.Context, dep store.Deployment) bool {
	if dep.Retired || dep.RollbackJobID != "" || (dep.State != deploy.StateNeedsAttention && dep.State != deploy.StateFailed && dep.State != deploy.StateSucceeded) {
		return false
	}
	_, _, _, err := s.exactRollbackScope(ctx, approval.ActionRollback, dep.ID)
	return err == nil
}
