package lifecycle

import (
	"context"
	"database/sql"
	"errors"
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
// A delivery that a later one replaced, or that was rolled back, keeps its
// state; only the job it left parked is closed.
func (a Acting) RetireDelivery(ctx context.Context, id string) (RetiredDelivery, error) {
	ctx, err := a.allowOwnedWork(ctx, authz.Manage, owned("deployment", id))
	if err != nil {
		return RetiredDelivery{}, err
	}
	return a.closeDelivery(ctx, id, false)
}

// StopDelivery cancels just this attempt. Unlike automatic retirement on
// removal, this requires a global administrator and leaves all pairings alone.
func (a Acting) StopDelivery(ctx context.Context, id string) (RetiredDelivery, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return RetiredDelivery{}, err
	}
	return a.closeDelivery(ctx, id, true)
}

func (a Acting) closeDelivery(ctx context.Context, id string, stop bool) (RetiredDelivery, error) {
	var out RetiredDelivery
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := a.s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		d, err := store.GetDeployment(ctx, tx, id)
		if err != nil {
			return err
		}
		if !stop && finished(d) {
			why, open, err := a.s.parkedBlocker(ctx, tx, d)
			if err != nil {
				return err
			}
			if why != "" {
				return conflictf("delivery %s was not closed: %s", d.ID, why)
			}
			out, err = a.s.closeParkedIn(ctx, tx, a.who.ID, d, open)
			return err
		}
		why, facts, err := closureBlocker(ctx, tx, d, stop)
		if err != nil {
			return err
		}
		if why != "" {
			if stop {
				return conflictf("%s", why)
			}
			return conflictf("delivery %s was not retired: %s", d.ID, why)
		}
		reason := "retired by an administrator: no place of it is paired any more and it changed nothing"
		if stop {
			reason = "An administrator stopped this delivery before any write. Bindings were kept."
		}
		out, err = a.s.retireIn(ctx, tx, a.who.ID, d, facts, reason)
		return err
	})
	return out, err
}

// DeliveryRetireAvailable reports whether the delivery view can offer to
// retire the delivery. The action checks everything again. For a finished
// delivery whose job is still open but cannot be closed, why says what has to
// happen first.
func (s *Service) DeliveryRetireAvailable(ctx context.Context, d store.Deployment) (ok bool, why string) {
	if !finished(d) {
		why, _, err := retireBlocker(ctx, s.DB.SQL(), d)
		return err == nil && why == "", ""
	}
	why, _, err := s.parkedBlocker(ctx, s.DB.SQL(), d)
	switch {
	case err != nil:
		return false, "VERNIMP could not check whether this delivery can be closed. Reload the page to check again."
	case why == "":
		return true, ""
	case why == noOpenJob:
		return false, ""
	}
	return false, "This delivery cannot be closed yet: " + why + "."
}

// DeliveryFinished reports whether closing the delivery, not retiring it, is
// what could be left to do.
func DeliveryFinished(d store.Deployment) bool { return finished(d) }

// retireBlocker says why delivery d cannot be retired, or "" when it can,
// with the facts it decided on. Every condition is a fact read now; none is
// assumed from the state name.
func retireBlocker(ctx context.Context, q store.Querier, d store.Deployment) (string, store.DeliveryRetireFacts, error) {
	return closureBlocker(ctx, q, d, false)
}

// DeliveryStopReason is a read-only preview. State and evidence are checked
// again in the transaction that cancels the job.
func (s *Service) DeliveryStopReason(ctx context.Context, d store.Deployment) (string, error) {
	why, _, err := closureBlocker(ctx, s.DB.SQL(), d, true)
	return why, err
}

func closureBlocker(ctx context.Context, q store.Querier, d store.Deployment, stop bool) (string, store.DeliveryRetireFacts, error) {
	var f store.DeliveryRetireFacts
	if d.Mode != "deploy" || d.JobID == "" {
		if stop {
			return "Only delivery jobs with bindings can be stopped here. Open the job to review its progress.", f, nil
		}
		return "only a delivery to places can be retired", f, nil
	}
	if stop && d.Retired {
		return "This delivery already ended. Open its job to review the history.", f, nil
	}
	queued := stop && d.State == deploy.StatePending
	if !queued && d.State != deploy.StateNeedsAttention && d.State != deploy.StateFailed {
		if stop {
			if d.State == deploy.StateRunning || d.State == deploy.StateRollingBack {
				return "Work is in progress. Wait for it to finish, then review the job.", f, nil
			}
			return "This delivery has finished. Open the job to review its outcome.", f, nil
		}
		return fmt.Sprintf("it is %s; only a stopped delivery can be retired", d.State), f, nil
	}
	job, err := engine.JobIn(ctx, q, d.JobID)
	if stop && errors.Is(err, store.ErrNotFound) {
		return "The original job is missing. Ask an administrator to review delivery history.", f, nil
	}
	if err != nil {
		return "", f, err
	}
	if job.Kind == deploy.KindInitialize {
		return "First setup has its own recovery steps. Open the binding and check its setup.", f, nil
	}
	if job.Kind != deploy.Kind || job.SubjectType != "deployment" || job.SubjectID != d.ID {
		return "The job does not match this delivery. Ask an administrator to review the job history.", f, nil
	}
	// Dispatch claims a queued row only while it is still runnable. A claim
	// that wins the race makes the job running and prevents cancellation.
	if stop && ((queued && job.State != engine.JobQueued) || (!queued && job.State != d.State)) {
		return "The job is no longer waiting in this state. Reload the delivery and review the job.", f, nil
	}
	if !queued && job.State != engine.JobNeedsAttention && job.State != engine.JobFailed {
		return fmt.Sprintf("its job is %s", job.State), f, nil
	}
	if d.RollbackJobID != "" {
		if stop {
			return "Rollback has started. Open the rollback job and check its outcome.", f, nil
		}
		return "a rollback was started for it; it is resolved in Deliveries", f, nil
	}
	if d.Stage != "issued" || d.ObjectName != "" || !d.Staged.IsZero() || !d.Imported.IsZero() ||
		!d.LastBind.IsZero() || !d.Bound.IsZero() || !d.Verified.IsZero() {
		if stop {
			return "The target may have changed. Check the job and the live certificate before deciding whether to roll back.", f, nil
		}
		return "it already put the certificate on the target", f, nil
	}
	reads := deliveryReads
	if stop {
		// A never-leased offer must have the same complete evidence as
		// required for an update. A queued job has not invalidated its offers.
		reads.Confirm = func(o store.RetireOperation) bool {
			return o.DeliveryID == d.ID && o.JobID == d.JobID && !o.Artifact && !o.Password &&
				(o.State != "unknown" || !queued && planReadDigest.MatchString(o.CallKey))
		}
	}
	f, err = store.GetDeliveryRetireFacts(ctx, q, d, reads)
	if err != nil {
		return "", f, err
	}
	switch {
	case f.ChangedPlaces > 0:
		if stop {
			return "A binding may have changed. Check the live certificate and review rollback in this delivery.", f, nil
		}
		return "it started to change a place", f, nil
	case f.WorkerOperations > 0:
		if stop {
			return "An agent operation may still run or may have changed the host. Review the job and confirm the result on the host.", f, nil
		}
		return "a worker operation for it is offered, leased, has an unknown outcome or wrote to the host", f, nil
	case f.ServiceApplies > 0:
		if stop {
			return "Service activation was requested. Open the job and review activation on the host.", f, nil
		}
		return "it recorded a service apply", f, nil
	case !stop && f.PairedPlaces > 0:
		return "a place it planned is still paired; retry it, or remove that binding first", f, nil
	case !stop && f.Places == 0 && f.Pairings > 0:
		return "the certificate is still paired with the consumer and a retry would deliver to it", f, nil
	}
	if stop {
		var uncertain bool
		err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM steps WHERE job_id=?1
			AND (state IN ('intended','unknown') OR outcome='unknown' OR (seq=0 AND name<>?2)
				OR (name<>?2 AND state='succeeded')))
			OR EXISTS(SELECT 1 FROM journal WHERE job_id=?1 AND step<>?2
				AND event IN ('intent','reconcile','reconciled','recovered'))`, d.JobID, deliveryPlanStep).Scan(&uncertain)
		if err != nil {
			return "", f, err
		}
		if uncertain {
			return "A step may have run or its result is unknown. Open the job and confirm the outcome before taking further action.", f, nil
		}
	}
	first, err := engine.FirstStep(ctx, q, d.JobID)
	if err != nil {
		return "", f, err
	}
	if stop && first == "" && f.InvalidatedReads > 0 {
		return "An agent operation has no matching plan. Review the job and confirm the result on the host.", f, nil
	}
	if first != "" && first != deliveryPlanStep {
		return "its job does not start with a plan", f, nil
	}
	started, err := engine.StartedSteps(ctx, q, d.JobID, 1)
	if err != nil {
		return "", f, err
	}
	if len(started) > 0 {
		if stop {
			return "A step after planning started. Open the job and check what changed on the target.", f, nil
		}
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
	d.State, d.Updated = deploy.StateFailed, s.Clock.Now()
	if err := store.UpdateDeployment(ctx, tx, d); err != nil {
		return out, err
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
	if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "deployment.retired", ObjectType: "deployment", ObjectID: d.ID,
		Detail: audit.MCPDetail(ctx, detail)}); err != nil {
		return out, err
	}
	if facts.PairedPlaces == 0 {
		return out, nil
	}
	// Only now does retired_deliveries hide this plan. A newly current plan
	// may have missed an endpoint edit while this delivery was in front of it.
	consumer, err := store.GetConsumer(ctx, tx, d.ConsumerID)
	if err != nil {
		return out, err
	}
	adapter, err := s.Adapters.Get(consumer.Adapter)
	if err != nil {
		return out, err
	}
	var editable []string
	for _, kind := range adapter.Manifest().BindingKinds {
		if !kind.EndpointFromTarget && !kind.ReadBackOnly {
			editable = append(editable, kind.Kind)
		}
	}
	return out, store.RefreshExposedBindingEndpoints(ctx, tx, d.ID, editable)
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
