package adcs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var ErrRecoveryUnavailable = errors.New("AD CS recovery requires a parked request without a confirmed CA request ID")

// ErrAgentRevoked refuses a resubmission that no agent could ever receive.
var ErrAgentRevoked = errors.New("the Windows agent that has this request was revoked, and no other agent of this CA can take it now. Add another agent to this CA first, or start one that is offline")

const restoreCheckpoint = `(SELECT COALESCE(MAX(seq),0) FROM audit_log WHERE action='backup.restored')`

func (s *Issuer) RecoveryScope(ctx context.Context, q store.Querier, job engine.Job) (approval.Scope, error) {
	var scope approval.Scope
	if job.Kind != "issue" || job.SubjectType != "certificate" || (job.State != engine.JobNeedsAttention && job.State != engine.JobFailed) {
		return scope, ErrRecoveryUnavailable
	}
	r, err := requestOf(ctx, q, job.ID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !r.operatorID && (r.id != 0 || (r.state != "parked" && r.state != "unknown"))) {
		return scope, ErrRecoveryUnavailable
	}
	if err != nil {
		return scope, err
	}
	sub, err := s.subject(ctx, q, job)
	if err != nil {
		return scope, err
	}
	host := r.host
	if host == "" {
		host = sub.profile.HostIDs[0]
	}
	// A person who checked the CA's history may resubmit through another agent
	// once this one was revoked. The approval names the agent that gets it.
	if host, err = s.successor(ctx, q, sub, host); err != nil {
		return scope, err
	}
	return approval.ADCSResubmitScope(job.ID, job.SubjectID, sub.ca.ID, host), nil
}

// CheckResubmit refuses a resubmission to an agent that was revoked. A read-back
// does not need it: a person can enter the request ID at any time.
func (s *Issuer) CheckResubmit(ctx context.Context, q store.Querier, scope approval.Scope) error {
	gone, err := s.revoked(ctx, q, scope.WorkerHost)
	if err == nil && gone {
		err = ErrAgentRevoked
	}
	return err
}

// Recover records a read-back ID or one authorized submission of the saved CSR.
// It runs inside the transaction that resumes the original job.
func (s *Issuer) Recover(ctx context.Context, tx *sql.Tx, job engine.Job, actor string, requestID int32) error {
	scope, err := s.RecoveryScope(ctx, tx, job)
	if err != nil {
		return err
	}
	state, grant, decision := "unknown", "", "read_back"
	if requestID == 0 {
		if approval.IsDeviceOrder(job) {
			return ErrDeviceOnce
		}
		if err := s.CheckResubmit(ctx, tx, scope); err != nil {
			return err
		}
		grant, err = s.Approvals.Admit(ctx, tx, scope, actor, job.ID)
		if err != nil {
			return err
		}
		state, decision = "submitting", "resubmit"
	}
	_, err = tx.ExecContext(ctx, `UPDATE adcs_requests SET state=?,request_id=?,operator_request_id=?,poll=poll+1,resubmit_approval_id=?,host_id=?,disposition='',restore_audit_seq=`+restoreCheckpoint+` WHERE job_id=?`,
		state, requestID, requestID != 0, grant, scope.WorkerHost, job.ID)
	if err != nil {
		return err
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "adcs.request_recovery", ObjectType: "job", ObjectID: job.ID,
		Detail: map[string]any{"decision": decision, "request_id": requestID, "approval": grant, "certificate": job.SubjectID}})
}

// endResubmission gives an approved resubmission back to a person once its agent
// was revoked before it leased the request. The approval names this agent alone,
// so the request cannot move by itself. A leased request keeps its state: the
// agent may have called the CA.
func (s *Issuer) endResubmission(ctx context.Context, job engine.Job, r request) (ended bool, err error) {
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		offer, err := s.Transport.EnrollmentOffer(ctx, tx, job.ID, r.poll)
		if err != nil || (offer.Exists && !offer.Open) {
			return err
		}
		gone, err := s.revoked(ctx, tx, r.host)
		if err != nil || !gone {
			return err
		}
		if offer.Open {
			if err := s.Transport.WithdrawEnrollment(ctx, tx, job.ID, r.poll); err != nil {
				return err
			}
		}
		ended = true
		if err := s.updateRequest(ctx, tx, job.ID, r, "unknown", ""); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "adcs.request_recovery", ObjectType: "job", ObjectID: job.ID,
			Detail: map[string]any{"decision": "resubmit_ended", "cause": cause.HostRevoked, "worker_host": r.host, "approval": r.resubmitApproval, "certificate": job.SubjectID}})
	})
	return ended && err == nil, err
}

func (s *Issuer) ReplacementConflict(ctx context.Context, q store.Querier, jobID string) (string, error) {
	r, err := requestOf(ctx, q, jobID)
	if err != nil {
		return "", err
	}
	switch {
	case r.state == "submitting":
		return fmt.Sprintf("AD CS job %s still holds a certificate request. Resume that job to continue with its saved request.", jobID), nil
	case r.id != 0 && !r.operatorID:
		return fmt.Sprintf("AD CS job %s has unresolved CA request %d. Retry that job to read back the request before renewing.", jobID, r.id), nil
	default:
		return fmt.Sprintf("AD CS job %s has an unresolved request without a confirmed ID. On the certificate page, enter the ID from CA history or approve resubmitting the saved request.", jobID), nil
	}
}
