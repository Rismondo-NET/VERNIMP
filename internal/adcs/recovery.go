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

const restoreCheckpoint = approval.RestoreCheckpoint

func (s *Issuer) RecoveryScope(ctx context.Context, q store.Querier, job engine.Job) (approval.Scope, error) {
	var scope approval.Scope
	if job.Kind != "issue" || job.SubjectType != "certificate" || (job.State != engine.JobNeedsAttention && job.State != engine.JobFailed) {
		return scope, ErrRecoveryUnavailable
	}
	r, err := requestOf(ctx, q, job.ID)
	if err == nil && approval.IsDeviceOrder(job) {
		var restored bool
		if restored, err = restoredUnsent(ctx, q, job.ID); restored {
			r.state = "unknown"
		}
	}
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

// restoredUnsent says whether a request was still to be submitted when the
// backup was made that this server was restored from. The original server may
// have sent it since.
func restoredUnsent(ctx context.Context, q store.Querier, jobID string) (bool, error) {
	var restored bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM adcs_requests WHERE job_id=? AND state='submitting' AND restore_audit_seq<>`+restoreCheckpoint+`)`, jobID).Scan(&restored)
	return restored, err
}

// ErrOtherOrder refuses a CA request ID that another order already has.
var ErrOtherOrder = errors.New("this CA request ID belongs to another order in VERNIMP. Look for the request of this order in the history of the CA and enter its ID")

// otherOrder says whether the CA request or the certificate that a person points
// to belongs to another order. The key does not show that: a device can use one
// key for several requests.
func otherOrder(ctx context.Context, q store.Querier, jobID, config string, id int32, fingerprint string) (bool, error) {
	var other bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM adcs_requests r JOIN adcs_profiles p ON p.ca_profile_id=r.ca_profile_id
			WHERE r.job_id<>? AND r.request_id=? AND r.operator_request_id=0 AND p.ca_config=? COLLATE NOCASE)
		OR EXISTS(SELECT 1 FROM versions WHERE order_id<>? AND fingerprint=?)`, jobID, id, config, jobID, fingerprint).Scan(&other)
	return other, err
}

// Recover records a read-back ID or one authorized submission of the saved CSR.
// It runs inside the transaction that resumes the original job.
func (s *Issuer) Recover(ctx context.Context, tx *sql.Tx, job engine.Job, actor string, requestID int32) error {
	scope, err := s.RecoveryScope(ctx, tx, job)
	if err != nil {
		return err
	}
	if requestID != 0 {
		sub, err := s.subject(ctx, tx, job)
		if err != nil {
			return err
		}
		if other, err := otherOrder(ctx, tx, job.ID, sub.profile.CAConfig, requestID, ""); err != nil {
			return err
		} else if other {
			return ErrOtherOrder
		}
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
		return "The previous AD CS order still holds a certificate request. Resume that order to continue with its saved request.", nil
	case r.id != 0 && !r.operatorID:
		return fmt.Sprintf("The previous AD CS order has the unresolved CA request %d. Retry that order to read back the request before ordering another.", r.id), nil
	default:
		return "The previous AD CS order has an unresolved request without a confirmed ID. On the certificate page, enter the ID from CA history or approve resubmitting the saved request.", nil
	}
}
