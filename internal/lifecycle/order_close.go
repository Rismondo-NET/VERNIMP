package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adcs"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// OrderClosure is what closing an order would do. Outcome is what the CA said
// when it was asked; closing names it again, so nobody closes an order on
// something that is no longer true.
type OrderClosure struct {
	JobID         string `json:"jobId"`
	CertificateID string `json:"certificateId"`
	// CertificateName is empty when the certificate is gone.
	CertificateName string `json:"certificateName,omitempty"`
	Outcome         string `json:"outcome"`
	// Detail says why an outcome is unknown.
	Detail string `json:"detail,omitempty"`
	// Closable is false while the CA or an agent still has to answer.
	Closable bool   `json:"closable"`
	Message  string `json:"message"`
	// Renewal is true when automatic renewal would order again.
	Renewal    bool              `json:"renewal"`
	DNSRecords []acme.LeftRecord `json:"dnsRecords"`
}

// orderOutcomeWords is what the job keeps as its reason after it was closed.
func orderOutcomeWords(outcome string) string {
	switch outcome {
	case acme.OutcomeNone:
		return "No certificate was issued for this order."
	case acme.OutcomeRefused:
		return "The CA ended this order without a certificate."
	case acme.OutcomeIssued:
		return "The CA issued a certificate for this order. VERNIMP did not collect it, and it stays valid until it expires or is revoked at the CA."
	case acme.OutcomeCollected:
		return "The certificate of this order was issued and is in the inventory."
	case acme.OutcomeUnknown:
		return "The CA did not confirm whether it issued a certificate for this order. If it did, that certificate stays valid until it expires or is revoked at the CA."
	}
	return ""
}

// ReviewOrderClosure reads the order back at the CA. It changes nothing.
func (a Acting) ReviewOrderClosure(ctx context.Context, jobID string) (OrderClosure, error) {
	_, _, out, release, err := a.orderClosure(ctx, jobID)
	if err != nil {
		return out, err
	}
	release()
	return out, nil
}

// CloseOrder ends an order that stopped, so that its certificate can be
// ordered again, changed or removed. The order is read back at the CA first,
// and outcome has to be what the CA says now. An order whose outcome is
// unknown is closed as exactly that and says so from then on. Nothing is sent
// to the CA. DNS records the order left are removed under the approval of the
// job, or a new one.
func (a Acting) CloseOrder(ctx context.Context, jobID, outcome string, pause bool) (OrderClosure, error) {
	ctx, j, out, release, err := a.orderClosure(ctx, jobID)
	if err != nil {
		return out, err
	}
	defer func() { release() }()
	s := a.s
	if !out.Closable {
		return out, conflictf("%s", out.Message)
	}
	if outcome != out.Outcome {
		return out, conflictf("the state of the order at the CA changed. Review it again before you close it")
	}
	scope, err := s.jobScope(ctx, j)
	if err != nil {
		return out, err
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		now, err := engine.JobIn(ctx, tx, j.ID)
		if err != nil {
			return err
		}
		if now.State != j.State || now.Attempt != j.Attempt || !now.Updated.Equal(j.Updated) {
			return conflictf("the job changed. Review the order again before you close it")
		}
		left, err := s.Issuer.LeftRecords(ctx, tx, j.ID)
		if err != nil {
			return err
		}
		if len(left) > 0 {
			// Removing them writes to the DNS provider after the job has ended.
			grant, err := s.admitRetry(ctx, tx, now, withWriters(scope, left), a.who.ID)
			if err != nil {
				return err
			}
			if grant != "" {
				if _, err := tx.ExecContext(ctx, `UPDATE jobs SET approval_id=? WHERE id=?`, grant, j.ID); err != nil {
					return err
				}
			}
		}
		if now.State == engine.JobCancelled || now.State == engine.JobSucceeded {
			return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "acme.order.records_removal", ObjectType: "certificate", ObjectID: j.SubjectID,
				Detail: map[string]any{"job": j.ID, "records": len(left)}})
		}
		if h, ok := s.issuers().forJob(j).(*adcs.Issuer); ok {
			err = h.CloseManaged(ctx, tx, now, a.who.ID, outcome, outcome == acme.OutcomeUnknown)
		} else {
			err = s.Issuer.CloseIn(ctx, tx, now, a.who.ID, outcome)
		}
		if errors.Is(err, adcs.ErrRequestMoved) {
			return conflictf("%v. Review the order again before you close it", err)
		} else if err != nil {
			return err
		}
		if outcome == acme.OutcomeCollected {
			err = s.Engine.CompleteIn(ctx, tx, j.ID, a.who.ID, "an administrator closed the order. Its certificate had been stored")
		} else {
			err = s.Engine.CancelIn(ctx, tx, j.ID, a.who.ID, "An administrator closed this order. "+orderOutcomeWords(outcome))
		}
		if err != nil {
			return err
		}
		// The order now holds the outcome a person accepted. Nothing reads its
		// steps back any more, so none may stay open and hold up a tenant.
		if _, err := tx.ExecContext(ctx, `UPDATE steps SET state=? WHERE job_id=? AND state IN ('intended','unknown','waiting','retry')`, engine.StepFailed, j.ID); err != nil {
			return err
		}
		// What stopped it, and how to repair that, is no longer the state of this job. The step keeps the error.
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET cause_code='',cause_evidence='{}' WHERE id=?`, j.ID); err != nil {
			return err
		}
		if pause && out.Renewal {
			if _, err := tx.ExecContext(ctx, `UPDATE certificates SET paused=1 WHERE id=?`, j.SubjectID); err != nil {
				return err
			}
			if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "certificate.paused_set", ObjectType: "certificate", ObjectID: j.SubjectID,
				Detail: map[string]any{"paused": true, "job": j.ID}}); err != nil {
				return err
			}
		}
		// Another stopped order keeps the alert of the certificate.
		jobs, err := s.Engine.JobsOfIn(ctx, tx, acme.Kind, j.SubjectID)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(jobs, func(other engine.Job) bool { return other.State == engine.JobNeedsAttention }) {
			return nil
		}
		conditions := []string{acme.ConditionIssuance}
		if h, ok := s.issuers().forJob(j).(issuerSubmission); ok {
			if known := h.RenewalFailureCondition(failedJob(j)); known != "" {
				conditions = append(conditions, known)
			}
		}
		for _, condition := range conditions {
			if err := s.Audit.CloseAlertWithReason(ctx, tx, "certificate", j.SubjectID, condition, "an administrator closed the order"); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	// The clean-up takes the same lock.
	release()
	release = func() {}
	if len(out.DNSRecords) > 0 {
		if err := s.Issuer.SweepJob(ctx, s.Engine, j.ID); err != nil {
			s.Log.Warn("the DNS records of a closed order were not all removed yet", "job", j.ID, "error", err.Error())
		}
	}
	if out.DNSRecords, err = s.Issuer.LeftRecords(ctx, s.DB.SQL(), j.ID); err != nil {
		return out, err
	}
	if out.Closable = false; j.State != engine.JobCancelled && j.State != engine.JobSucceeded {
		out.Message = orderOutcomeWords(outcome)
	}
	return out, nil
}

// withWriters adds the DNS profiles that wrote the records. The certificate
// may name others by now.
func withWriters(scope approval.Scope, left []acme.LeftRecord) approval.Scope {
	for _, r := range left {
		if !slices.Contains(scope.DNSProfiles, r.ProfileID) {
			scope.DNSProfiles = append(slices.Clone(scope.DNSProfiles), r.ProfileID)
		}
	}
	return scope
}

// orderClosure authorizes the request, holds the certificate so that no job of
// it runs, and reads the order back. The caller releases it.
func (a Acting) orderClosure(ctx context.Context, jobID string) (context.Context, engine.Job, OrderClosure, func(), error) {
	s, scope := a.s, a.teamScope()
	var out OrderClosure
	fail := func(j engine.Job, err error) (context.Context, engine.Job, OrderClosure, func(), error) {
		return ctx, j, out, nil, err
	}
	j, err := s.Engine.Job(ctx, jobID)
	if err != nil {
		return fail(j, err)
	}
	if j.Kind != acme.Kind {
		if !authz.Allow(scope.Global, authz.Manage) {
			return fail(j, authz.ErrRole)
		}
		return fail(j, conflictf("this job is not an order for a certificate"))
	}
	team, err := withTeamAuthorization(ctx, s.DB.SQL(), func(ctx context.Context, q store.Querier) (string, error) {
		return scope.AuthorizeCertificateOrder(ctx, q, authz.RetryAction(j.Kind, j.Params["action"]), j.SubjectID)
	})
	if err != nil {
		return fail(j, err)
	}
	ctx = team
	if err := s.checkRestore(ctx); err != nil {
		return fail(j, err)
	}
	release, ok := s.Engine.TryReadLock(j.LockKey)
	if !ok {
		return fail(j, conflictf("work on this certificate is in progress. Try again shortly"))
	}
	// The job can have moved on before it was held.
	if j, err = s.Engine.Job(ctx, jobID); err == nil {
		out, err = s.readOrderClosure(ctx, j)
	}
	if err != nil {
		release()
		return fail(j, err)
	}
	return ctx, j, out, release, nil
}

// orderCollected says whether the certificate of an order is stored.
func (s *Service) orderCollected(ctx context.Context, j engine.Job) (bool, error) {
	_, err := store.VersionOfIssueJob(ctx, s.DB.SQL(), j.ID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func (s *Service) readOrderClosure(ctx context.Context, j engine.Job) (OrderClosure, error) {
	out := OrderClosure{JobID: j.ID, CertificateID: j.SubjectID, Outcome: acme.OutcomeNone, Closable: true}
	cert, err := store.GetCertificate(ctx, s.DB.SQL(), j.SubjectID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return out, err
	}
	out.CertificateName = cert.Name
	missing := err
	switch j.State {
	case engine.JobQueued, engine.JobNeedsAttention, engine.JobFailed:
	case engine.JobRunning:
		return out, conflictf("the order is running. Try again shortly")
	default:
		left, err := s.Issuer.LeftRecords(ctx, s.DB.SQL(), j.ID)
		if err != nil {
			return out, err
		}
		if len(left) == 0 {
			return out, conflictf("this order has already ended")
		}
		// Only its records are left to remove.
		out.Outcome, out.DNSRecords, out.Message = acme.OutcomeEnded, left, "This order has ended. Its DNS records are still in place."
		if collected, err := s.orderCollected(ctx, j); err != nil {
			return out, err
		} else if collected {
			out.Outcome = acme.OutcomeCollected
			out.Message = orderOutcomeWords(out.Outcome) + " Its DNS records are still in place."
		}
		return out, nil
	}
	if approval.IsDeviceOrder(j) {
		return out, conflictf("this is the request of a SCEP or EST device. Use Close request… on the page of its certificate")
	}
	if missing != nil {
		return out, missing
	}
	out.Renewal = !cert.Paused && !cert.Archived
	if out.DNSRecords, err = s.Issuer.LeftRecords(ctx, s.DB.SQL(), j.ID); err != nil {
		return out, err
	}
	if collected, err := s.orderCollected(ctx, j); err != nil {
		return out, err
	} else if collected {
		out.Outcome, out.Renewal = acme.OutcomeCollected, false
		out.Message = orderOutcomeWords(out.Outcome)
		if len(out.DNSRecords) != 0 {
			out.Message += " Only the removal of its DNS records did not finish."
		}
		return out, nil
	}
	if _, ok := s.issuers().forJob(j).(*adcs.Issuer); ok {
		r, err := adcs.ManagedRequest(ctx, s.DB.SQL(), j)
		if err != nil {
			return out, err
		}
		if r.Answered {
			out.Outcome, out.Closable, out.Message = acme.OutcomeProcessing, false, "The Windows agent has an answer from the CA that was not read yet. Retry the job first."
			return out, nil
		}
		if r.Open {
			out.Outcome = acme.OutcomeUnknown
			out.Detail = "Only the request history of the CA shows what became of the request."
			if r.Request != 0 {
				out.Detail = fmt.Sprintf("The CA knows the request as ID %d and has not returned a result.", r.Request)
			}
		}
	} else {
		outcome, why, err := s.Issuer.ReadOutcome(ctx, j)
		if err != nil {
			return out, err
		}
		if out.Outcome = outcome; why != nil {
			out.Detail = why.Error()
		}
	}
	switch out.Outcome {
	case acme.OutcomeProcessing:
		out.Closable, out.Message = false, "The CA is still working on this order. Check again in a few minutes."
	case acme.OutcomeIssued:
		out.Message = "The CA issued a certificate for this order that VERNIMP has not collected. Retry the job to collect it. Close the order only if you do not need that certificate."
	case acme.OutcomeUnknown:
		out.Message = "The CA did not confirm whether it issued a certificate for this order. Retry the job first if the CA can be reached again."
	default:
		out.Message = orderOutcomeWords(out.Outcome)
	}
	return out, nil
}

// ClosableOrders names the orders among the jobs that a person can close: one
// that stopped or waits for its next attempt, and an ended one that left
// something at the CA or at a DNS provider.
func (s *Service) ClosableOrders(ctx context.Context, jobs []engine.Job) (map[string]bool, error) {
	out := map[string]bool{}
	var ended []string
	for _, j := range jobs {
		if j.Kind != acme.Kind || approval.IsDeviceOrder(j) {
			continue
		}
		switch j.State {
		case engine.JobNeedsAttention:
			out[j.ID] = true
		case engine.JobQueued:
			out[j.ID] = j.NextRun.After(s.Clock.Now())
		case engine.JobFailed, engine.JobCancelled, engine.JobSucceeded:
			ended = append(ended, j.ID)
		}
	}
	if len(ended) == 0 {
		return out, nil
	}
	left, err := acme.LeftOpen(ctx, s.DB.SQL(), ended)
	if err != nil {
		return nil, err
	}
	for _, id := range left {
		out[id] = true
	}
	return out, nil
}
