package lifecycle

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// deliveryPlanStep is the delivery job's first step. It reads the target and
// records the plan; it changes nothing (adapters.Adapter.Plan is read only).
const deliveryPlanStep = "plan"

// deliveryReads are what a delivery job can leave behind without changing the
// target: worker operations that only read the host, offered by its plan.
var deliveryReads = store.RetireReads{Kinds: []string{workerchan.Inventory, workerchan.ReadBinding}, PlanStep: deliveryPlanStep}

// RetiredDelivery is the outcome of retiring a delivery.
type RetiredDelivery struct {
	DeploymentID string `json:"deploymentId"`
	JobID        string `json:"jobId"`
	State        string `json:"state"`
	// AlertClosed is true when the consumer's delivery-failure alert for the
	// certificate was closed because nothing unresolved remains behind it.
	AlertClosed bool `json:"alertClosed"`
}

// RetireDelivery ends a stopped delivery that has nothing left to do: every
// place it planned was removed, and it never started to change the target.
// Its job is cancelled, its record and history stay, and nothing is sent to
// the target. A delivery that started to write, has an outcome that is not
// known, holds a worker operation or still has a paired place is refused.
func (a Acting) RetireDelivery(ctx context.Context, id string) (RetiredDelivery, error) {
	ctx, err := a.allowOwnedWork(ctx, authz.Manage, owned("deployment", id))
	if err != nil {
		return RetiredDelivery{}, err
	}
	var out RetiredDelivery
	err = a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		d, err := store.GetDeployment(ctx, tx, id)
		if err != nil {
			return err
		}
		why, facts, err := retireBlocker(ctx, tx, d)
		if err != nil {
			return err
		}
		if why != "" {
			return conflictf("delivery %s was not retired: %s", d.ID, why)
		}
		out, err = a.s.retireIn(ctx, tx, a.who.ID, d, facts, "retired by an administrator: no place of it is paired any more and it changed nothing")
		return err
	})
	return out, err
}

// DeliveryRetireAvailable reports whether the delivery view can offer to
// retire the delivery. The action checks everything again.
func (s *Service) DeliveryRetireAvailable(ctx context.Context, d store.Deployment) bool {
	why, _, err := retireBlocker(ctx, s.DB.SQL(), d)
	return err == nil && why == ""
}

// retireBlocker says why delivery d cannot be retired, or "" when it can,
// with the facts it decided on. Every condition is a fact read now; none is
// assumed from the state name.
func retireBlocker(ctx context.Context, q store.Querier, d store.Deployment) (string, store.DeliveryRetireFacts, error) {
	var f store.DeliveryRetireFacts
	if d.Mode != "deploy" || d.JobID == "" {
		return "only a delivery to places can be retired", f, nil
	}
	if d.State != deploy.StateNeedsAttention && d.State != deploy.StateFailed {
		return fmt.Sprintf("it is %s; only a stopped delivery can be retired", d.State), f, nil
	}
	job, err := engine.JobIn(ctx, q, d.JobID)
	if err != nil {
		return "", f, err
	}
	if job.State != engine.JobNeedsAttention && job.State != engine.JobFailed {
		return fmt.Sprintf("its job is %s", job.State), f, nil
	}
	if d.RollbackJobID != "" {
		return "a rollback was started for it; it is resolved in Deliveries", f, nil
	}
	if d.Stage != "issued" || d.ObjectName != "" {
		return "it already put the certificate on the target", f, nil
	}
	f, err = store.GetDeliveryRetireFacts(ctx, q, d, deliveryReads)
	if err != nil {
		return "", f, err
	}
	switch {
	case f.ChangedPlaces > 0:
		return "it started to change a place", f, nil
	case f.WorkerOperations > 0:
		return "a worker operation for it is offered, leased, has an unknown outcome or wrote to the host", f, nil
	case f.ServiceApplies > 0:
		return "it recorded a service apply", f, nil
	case f.PairedPlaces > 0:
		return "a place it planned is still paired; retry it, or remove that binding first", f, nil
	case f.Places == 0 && f.Pairings > 0:
		return "the certificate is still paired with the consumer and a retry would deliver to it", f, nil
	}
	first, err := engine.FirstStep(ctx, q, d.JobID)
	if err != nil {
		return "", f, err
	}
	if first != "" && first != deliveryPlanStep {
		return "its job does not start with a plan", f, nil
	}
	started, err := engine.StartedSteps(ctx, q, d.JobID, 1)
	if err != nil {
		return "", f, err
	}
	if len(started) > 0 {
		return fmt.Sprintf("its step %s started to act and may have changed the target", strings.Join(started, ", ")), f, nil
	}
	return "", f, nil
}

// retireIn cancels the delivery's job, ends the delivery as failed and
// settles the consumer's delivery-failure alert, all in tx. The caller has
// checked retireBlocker in the same transaction.
func (s *Service) retireIn(ctx context.Context, tx *sql.Tx, actor string, d store.Deployment, facts store.DeliveryRetireFacts, reason string) (RetiredDelivery, error) {
	out := RetiredDelivery{DeploymentID: d.ID, JobID: d.JobID, State: deploy.StateFailed}
	if err := s.Engine.CancelIn(ctx, tx, d.JobID, actor, reason); err != nil {
		return out, err
	}
	previous := d.State
	if d.State != deploy.StateFailed {
		d.State, d.Updated = deploy.StateFailed, s.Clock.Now()
		if err := store.UpdateDeployment(ctx, tx, d); err != nil {
			return out, err
		}
	}
	places, err := store.ListDeploymentBindings(ctx, tx, d.ID)
	if err != nil {
		return out, err
	}
	planned := []string{}
	for _, p := range places {
		planned = append(planned, p.BindingID)
	}
	condition := deploy.ConditionFailed + d.CertificateID
	message, unresolved, err := store.LatestUnresolvedDeliveryFailure(ctx, tx, d.ConsumerID, d.CertificateID)
	if err != nil {
		return out, err
	}
	if !unresolved {
		var open bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM alerts
			WHERE object_type='consumer' AND object_id=? AND condition=? AND state='open')`, d.ConsumerID, condition).Scan(&open); err != nil {
			return out, err
		}
		if open {
			if err := s.Audit.CloseAlertWithReason(ctx, tx, "consumer", d.ConsumerID, condition, "delivery "+d.ID+" was retired"); err != nil {
				return out, err
			}
			out.AlertClosed = true
		}
	} else if message != "" {
		var refresh bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM alerts
			WHERE object_type='consumer' AND object_id=? AND condition=? AND state='open' AND message<>?)`,
			d.ConsumerID, condition, message).Scan(&refresh); err != nil {
			return out, err
		}
		if refresh {
			if err := s.Audit.RaiseAlertEpisode(ctx, tx, "consumer", d.ConsumerID, condition, message, nil); err != nil {
				return out, err
			}
		}
	}
	detail := map[string]any{"consumer": d.ConsumerID, "certificate": d.CertificateID, "job": d.JobID,
		"previousState": previous, "plannedBindings": planned, "reason": reason, "alertClosed": out.AlertClosed}
	if facts.InvalidatedReads > 0 {
		// Reads its plan offered that no agent leased; they never ran.
		detail["invalidatedPlanReads"] = facts.InvalidatedReads
	}
	return out, s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "deployment.retired", ObjectType: "deployment", ObjectID: d.ID,
		Detail: audit.MCPDetail(ctx, detail)})
}

// retireAfterRemoval retires the stopped deliveries that the removal of
// binding left with nothing to do: ones that planned it, or that never
// planned and now have no pairing to plan. Anything else is left alone.
func (s *Service) retireAfterRemoval(ctx context.Context, tx *sql.Tx, actor string, consumerID, certificateID string, planned map[string]bool) ([]string, error) {
	candidates, err := store.RetirableDeliveries(ctx, tx, consumerID, certificateID)
	if err != nil {
		return nil, err
	}
	var retired []string
	for _, d := range candidates {
		places, err := store.ListDeploymentBindings(ctx, tx, d.ID)
		if err != nil {
			return nil, err
		}
		if !planned[d.ID] && len(places) > 0 {
			continue
		}
		why, facts, err := retireBlocker(ctx, tx, d)
		if err != nil {
			return nil, err
		}
		if why != "" {
			continue
		}
		if _, err := s.retireIn(ctx, tx, actor, d, facts, "its last place was removed before it changed anything"); err != nil {
			return nil, err
		}
		retired = append(retired, d.ID)
	}
	return retired, nil
}
