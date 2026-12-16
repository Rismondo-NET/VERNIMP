package lifecycle

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func requestedBindings(bindings []store.Binding) []string {
	var ids []string
	for _, b := range bindings {
		if b.FirstDelivery == store.FirstDeliveryAutomatic {
			ids = append(ids, b.ID)
		}
	}
	return ids
}

// A new place can request the current version after it has already been
// delivered elsewhere on the consumer. Never repeat the older job or its
// places. Its failure or rollback still belongs to the operator.
func firstDeliveryKey(version, consumer string, ids []string) string {
	return "first:" + version + ":" + consumer + ":" + deploy.PlacesParam(ids)
}

// Re-read the set inside admission. Approval still covers the full pairing,
// including any held siblings. A scheduled plan can only narrow that set.
func prepareFirstDelivery(ctx context.Context, tx *sql.Tx, v store.Version, consumer, key string, scheduled bool, scope []string, params map[string]string) ([]string, error) {
	bindings, err := store.ListBindings(ctx, tx, consumer, v.CertificateID)
	if err != nil {
		return nil, err
	}
	var targets, release []string
	extra := scheduled && strings.HasPrefix(key, "first:")
	if extra {
		pending := requestedBindings(bindings)
		if len(pending) == 0 || firstDeliveryKey(v.ID, consumer, pending) != key {
			return nil, errAlreadyDelivered // another admission or a changed set
		}
	}
	for _, b := range bindings {
		if !slices.Contains(scope, b.ID) {
			return nil, conflictf("the bindings changed. Review the delivery again")
		}
		if scheduled && (b.FirstDelivery == store.FirstDeliveryHold || extra && b.FirstDelivery != store.FirstDeliveryAutomatic) {
			continue
		}
		targets = append(targets, b.ID)
		if b.FirstDelivery != "" {
			release = append(release, b.ID)
		}
	}
	if len(bindings) != len(scope) {
		return nil, conflictf("the bindings changed. Review the delivery again")
	}
	if len(targets) == 0 {
		if scheduled {
			return nil, errAlreadyDelivered
		}
		return nil, conflictf("the bindings changed. Review the delivery again")
	}
	// A later job can release new bindings before this job plans. Even an
	// ordinary manual delivery must stay within the set admitted here.
	params[deploy.ParamDeliveryTargets] = deploy.PlacesParam(targets)
	return release, nil
}

// Call only after a new job has passed admission, in the same transaction.
// Replaying an idempotency key cannot release a subsequently saved binding.
func releaseFirstDelivery(ctx context.Context, tx *sql.Tx, ids []string) error {
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `UPDATE bindings SET first_delivery='' WHERE id=? AND first_delivery<>''`, id); err != nil {
			return err
		}
	}
	return nil
}

// A fresh standing grant can explicitly authorize the changed pairing on
// retry of a combined reissue. Never broaden a saved plan or release holds.
func (s *Service) reissueRetryTargets(ctx context.Context, tx *sql.Tx, job engine.Job, scope approval.Scope, grant string) error {
	old, err := s.Approvals.Get(ctx, tx, job.ApprovalID)
	if err != nil || old.Action != approval.ActionReissueDeliver {
		return err
	}
	fresh, err := s.Approvals.Get(ctx, tx, grant)
	if err != nil || fresh.Kind != approval.Standing {
		return err
	}
	places, err := store.ListDeploymentBindings(ctx, tx, job.SubjectID)
	if err != nil || len(places) > 0 {
		return err
	}
	bindings, err := store.ListBindings(ctx, tx, scope.Consumer, scope.Certificate)
	if err != nil {
		return err
	}
	var targets []string
	for _, b := range bindings {
		if b.FirstDelivery != "" {
			continue
		}
		if !slices.Contains(scope.Bindings, b.ID) || !slices.Contains(fresh.BindingIDs, b.ID) {
			return conflictf("the bindings changed. Review the delivery again")
		}
		targets = append(targets, b.ID)
	}
	if len(targets) == 0 {
		return conflictf("no active binding remains for this delivery")
	}
	_, err = tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?,?) WHERE id=?`, "$."+deploy.ParamDeliveryTargets, deploy.PlacesParam(targets), job.ID)
	return err
}
