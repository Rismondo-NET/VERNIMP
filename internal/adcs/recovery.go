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

// ErrOrderClosed refuses the retry of an order that can never give a certificate.
var ErrOrderClosed = errors.New("this AD CS order is finished and cannot be retried")

// ErrNameNotAllowed leaves a refused order refused.
var ErrNameNotAllowed = errors.New("the AD CS profile does not allow DNS name")

// ClosedOrders applies the same per-job decision to the console and retry
// admission. Only a managed order with an unambiguous pre-submit refusal can
// reopen. An older order can have sent its request later, so check the request
// history too. Leave outstanding requests open for read-back.
func ClosedOrders(ctx context.Context, q store.Querier, ids []string) (map[string]error, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	const newer = `EXISTS(SELECT 1 FROM jobs n WHERE n.kind=j.kind AND n.subject_type=j.subject_type AND n.subject_id=j.subject_id AND n.rowid>j.rowid)`
	// The refusing offer records the CA and template. An edit of the agent
	// list or name rules alone does not change either. Recording the refusal
	// advanced poll by one, ready for the next call.
	rows, err := q.QueryContext(ctx, `SELECT j.id, r.state IS 'refused' AND p.ca_profile_id IS NULL
		FROM jobs j LEFT JOIN adcs_requests r ON r.job_id=j.id
		LEFT JOIN worker_operations w ON r.state='refused' AND w.job_id=j.id AND json_extract(w.operation,'$.kind')='submit_csr'
			AND COALESCE(json_extract(w.operation,'$.enrollment.poll'),0)=r.poll-1
		LEFT JOIN adcs_profiles p ON p.ca_profile_id=r.ca_profile_id AND p.ca_config=json_extract(w.operation,'$.enrollment.ca_config')
			AND p.template=json_extract(w.operation,'$.enrollment.template')
		WHERE j.id IN (SELECT value FROM json_each(?)) AND (r.state IN ('denied','failed') OR (r.job_id IS NULL AND `+newer+`) OR (r.state='refused' AND (
			p.ca_profile_id IS NULL OR r.request_id<>0 OR r.operator_request_id<>0 OR r.resubmit_approval_id<>'' OR r.restore_audit_seq<>`+restoreCheckpoint+` OR json_extract(j.params,?) IS NOT NULL
			OR NOT EXISTS(SELECT 1 FROM certificates c WHERE c.id=j.subject_id
				AND r.ca_profile_id=COALESCE(json_extract(NULLIF(json_extract(j.params,?),''),'$.caProfileId'),c.ca_profile_id))
			OR `+newer+` OR `+otherOpen+`
			OR EXISTS(SELECT 1 FROM jobs a WHERE a.kind=j.kind AND a.subject_type=j.subject_type AND a.subject_id=j.subject_id AND a.id<>j.id AND a.state IN ('queued','running'))
			OR EXISTS(SELECT 1 FROM adcs_requests l JOIN jobs lj ON lj.id=l.job_id WHERE lj.subject_id=j.subject_id AND lj.id<>j.id AND (l.rowid>r.rowid OR l.submitted_ms>r.submitted_ms)))))`,
		store.JSONString(ids), "$."+approval.SCEPProfileParam, "$."+store.ChangeParam)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]error{}
	for rows.Next() {
		var id string
		var changed bool
		if err := rows.Scan(&id, &changed); err != nil {
			return nil, err
		}
		if changed {
			out[id] = fmt.Errorf("%w. The CA or template no longer matches the original request. Review the profile and start a new order", ErrOrderClosed)
		} else {
			out[id] = fmt.Errorf("%w. Order the certificate again. That sends a new request", ErrOrderClosed)
		}
	}
	return out, rows.Err()
}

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
