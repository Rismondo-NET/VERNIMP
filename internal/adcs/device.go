package adcs

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The request of a SCEP or EST device runs through the same steps as every
// other AD CS request. Three things differ: the CSR is the one of the device
// and there is no key, the enrollment profile decides about names and usages,
// and the CSR is submitted at most once, whoever asks for more.

// ErrDeviceOnce refuses the second submission of a request.
var ErrDeviceOnce = errors.New("the request of a device is sent to the CA only once. Enter its ID from the history of the CA, or close it if the CA has none. The device can then send a new request")

// ErrNotClosable refuses to close a request.
var ErrNotClosable = errors.New("only the request of a SCEP or EST device that stopped without a certificate can be closed")

// Devices is the registration authority that took the request.
type Devices interface {
	// DeviceOrder returns an approval.ErrUnavailable error if the profile does
	// not allow the order any more.
	DeviceOrder(ctx context.Context, q store.Querier, job engine.Job) (approval.DeviceOrder, error)
	// CheckDeviceCertificate says why the device must not get the certificate.
	// profileChanged is true only when the certificate matches the request and
	// usages, and the stored request itself no longer fits the profile.
	CheckDeviceCertificate(ctx context.Context, q store.Querier, job engine.Job, leaf *x509.Certificate) (why string, profileChanged bool, err error)
}

// checkDevice ends an order that the profile does not allow any more. A missing
// grant only parks it, which the approval gate does. After the submission the
// result is read in any case.
func (s *Issuer) checkDevice(ctx context.Context, job engine.Job) error {
	sent, err := approval.DeviceRequestSent(ctx, s.DB.SQL(), job.ID)
	if err != nil || sent {
		return err
	}
	devices, err := s.devices()
	if err != nil {
		return err
	}
	if _, err = devices.DeviceOrder(ctx, s.DB.SQL(), job); !errors.Is(err, approval.ErrUnavailable) {
		return err
	}
	return cause.With(remote.Errorf(remote.Terminal, "%s", cause.Sentence(cause.Cause{Code: cause.ADCSDeviceOrder}, false)), cause.ADCSDeviceOrder, nil)
}

func (s *Issuer) devices() (Devices, error) {
	if s.Devices != nil {
		if d := s.Devices(); d != nil {
			return d, nil
		}
	}
	return nil, errors.New("the SCEP and EST service is not available yet")
}

// Accept stores the request in the transaction that accepts the order. From
// then on the same CSR counts as repeated in every profile, and a backup that
// holds the order also holds what tells a restored server not to send it.
func (s *Issuer) Accept(ctx context.Context, tx *sql.Tx, job engine.Job) error {
	sub, err := s.subject(ctx, tx, job)
	if err != nil {
		return err
	}
	csr, err := store.CertificatePublicCSR(ctx, tx, sub.certificate.ID)
	if err != nil {
		return err
	}
	// The registration authority refuses a repeated request before it orders.
	// This is the last line of the same rule. prepareDevice ends the order.
	var repeated bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM adcs_requests WHERE csr_der=? AND state<>'refused')`, csr).Scan(&repeated); err != nil || repeated {
		return err
	}
	return s.record(ctx, tx, job, sub, "", csr)
}

// prepareDevice starts the time for the submission. The order can have waited
// for a grant since it was accepted.
func (s *Issuer) prepareDevice(ctx context.Context, job engine.Job, sub subject) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := noneOpen(ctx, tx, job); err != nil {
			return err
		}
		now := s.Clock.Now()
		res, err := tx.ExecContext(ctx, `UPDATE adcs_requests SET deadline_ms=?,submitted_ms=?,enrollment_revision=? WHERE job_id=?`,
			store.Ms(now.Add(window)), store.Ms(now), sub.profile.EnrollmentRevision, job.ID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 1 {
			return err
		}
		return cause.With(remote.Errorf(remote.Terminal, "%s", cause.Sentence(cause.Cause{Code: cause.ADCSDeviceRepeated}, false)), cause.ADCSDeviceRepeated, nil)
	})
}

func (s *Issuer) verifyDevice(ctx context.Context, job engine.Job, sub subject, r request, result workerchan.EnrollmentResult) (*x509.Certificate, []*x509.Certificate, error) {
	leaf, err := x509.ParseCertificate(result.Leaf)
	if err != nil {
		return nil, nil, unusable("AD CS returned an invalid leaf certificate", r)
	}
	devices, err := s.devices()
	if err != nil {
		return nil, nil, err
	}
	why, profileChanged, err := devices.CheckDeviceCertificate(ctx, s.DB.SQL(), job, leaf)
	if err != nil {
		return nil, nil, err
	}
	var chain []*x509.Certificate
	if why == "" || profileChanged { // the usages were checked above; an untrusted chain always stops the profile
		var chainWhy string
		chain, chainWhy = s.chain(sub, leaf, result, x509.ExtKeyUsageAny)
		if chainWhy != "" {
			why, profileChanged = chainWhy, false
		}
	}
	if why != "" {
		if profileChanged {
			return nil, nil, &engine.Parked{Code: cause.ADCSProfileChanged, Reason: why, Evidence: requestEvidence(r.id)}
		}
		return nil, nil, unusable(why, r)
	}
	return leaf, chain, nil
}

func deviceFailure(code, reason string, id int32) error {
	if code == cause.ADCSProfileChanged {
		if id != 0 {
			reason = fmt.Sprintf("The profile was changed while the CA worked on this request. Revoke the certificate at the CA (request %d). The device can ask again.", id)
		} else {
			reason = "The profile was changed while the CA worked on this request. Revoke the certificate at the CA. The device can ask again."
		}
		return cause.With(remote.Errorf(remote.Terminal, "%s", reason), code, requestEvidence(id))
	}
	if reason == "" {
		reason = cause.Sentence(cause.Cause{Code: code}, false)
	}
	reason = strings.TrimSuffix(reason, ".")
	switch {
	case id == 0:
		reason += "."
	case certificateIssued(code):
		reason = fmt.Sprintf("Revoke the certificate for CA request %d. It is still valid at the CA. %s. The device did not receive it and has to send a new request.", id, reason)
	default:
		reason = fmt.Sprintf("CA request %d. %s.", id, reason)
	}
	return cause.With(remote.Errorf(remote.Terminal, "%s", reason), code, requestEvidence(id))
}

// DeviceOutcome says how the AD CS request of a job ended that is failed,
// cancelled or parked: its state and disposition. An empty state means that
// nothing was recorded and nothing sent. A request that no agent took, or that
// the agent proved not to have sent, is ended here as 'refused'. No agent can
// take the request of such a job. open means that the CA may still have it or
// issue for it.
func DeviceOutcome(ctx context.Context, tx *sql.Tx, jobID string) (state, disposition string, open bool, err error) {
	r, err := requestOf(ctx, tx, jobID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	switch r.state {
	case "unknown", "pending", "parked":
		return r.state, r.disposition, true, nil
	case "submitting":
		if sent, err := approval.DeviceRequestSent(ctx, tx, jobID); err != nil || sent {
			return r.state, r.disposition, sent, err
		}
		_, err := tx.ExecContext(ctx, `UPDATE adcs_requests SET state='refused',disposition=? WHERE job_id=?`, cause.ADCSAgent, jobID)
		return "refused", cause.ADCSAgent, false, err
	}
	return r.state, r.disposition, false, nil
}

// DeviceEnded says whether a parked job has nothing left to wait for: its
// request ended without a certificate, or it was never sent and no longer may
// be. Any other parked job waits for a person.
func DeviceEnded(ctx context.Context, q store.Querier, job engine.Job) (bool, error) {
	which, err := closeCase(ctx, q, job)
	return which == closeEnded || which == CloseNotSent && (job.CauseCode == cause.ADCSDeviceOrder || job.CauseCode == cause.ADCSDeviceRepeated), err
}

// The cases in which an administrator can close the request of a device.
const (
	CloseNotSent = "not_sent"        // the CA never had it
	CloseKnown   = "request_known"   // the CA gave it an ID and has no result for it
	CloseUnknown = "outcome_unknown" // nobody knows whether the CA has it
	closeEnded   = "ended"           // it ended, and the registration authority takes that up by itself
)

// closeCase returns "" for a request that cannot be closed: one of another
// kind, one that is still running, and one with a certificate.
func closeCase(ctx context.Context, q store.Querier, job engine.Job) (string, error) {
	if !approval.IsDeviceOrder(job) || job.Kind != "issue" || (job.State != engine.JobNeedsAttention && job.State != engine.JobFailed) {
		return "", nil
	}
	r, err := requestOf(ctx, q, job.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return CloseNotSent, nil
	}
	if err != nil {
		return "", err
	}
	switch r.state {
	case "issued":
		return "", nil
	case "denied", "refused", "failed":
		return closeEnded, nil
	case "submitting":
		if sent, err := approval.DeviceRequestSent(ctx, q, job.ID); err != nil {
			return "", err
		} else if !sent {
			return CloseNotSent, nil
		}
	}
	// A retry of the job reads an answer that the agent gave after the job stopped.
	if answered, err := workerchan.EnrollmentAnswered(ctx, q, job.ID, r.poll); err != nil || answered {
		return "", err
	}
	if r.id != 0 && !r.operatorID {
		return CloseKnown, nil
	}
	return CloseUnknown, nil
}

// Status returns the newest AD CS request of a certificate. The order of a
// device can stop before anything is recorded for the CA. It is shown too,
// because an administrator can close it.
func Status(ctx context.Context, q store.Querier, certificateID string) (*store.ADCSStatus, error) {
	out, err := store.LatestADCSStatus(ctx, q, certificateID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	var id string
	e := q.QueryRowContext(ctx, `SELECT id FROM jobs WHERE subject_id=? AND kind='issue' AND state IN ('failed','needs_attention') AND json_extract(params,'$.`+approval.SCEPTemplateParam+`') IS NOT NULL
		ORDER BY created_ms DESC,rowid DESC LIMIT 1`, certificateID).Scan(&id)
	if errors.Is(e, sql.ErrNoRows) {
		return out, err
	}
	if e != nil {
		return nil, e
	}
	job, e := engine.JobIn(ctx, q, id)
	if e != nil {
		return nil, e
	}
	which, e := closeCase(ctx, q, job)
	if e != nil {
		return nil, e
	}
	switch {
	case which == "" || which == closeEnded:
	case out != nil && out.JobID == job.ID:
		out.CloseCase = which
		if which == CloseNotSent {
			out.State = CloseNotSent
		} else if restored, e := restoredUnsent(ctx, q, job.ID); e != nil {
			return nil, e
		} else if restored {
			out.State, out.CanRecover = "unknown", true
		}
	default:
		out, err = &store.ADCSStatus{State: "not_sent", JobID: job.ID, Device: true, CloseCase: which}, nil
	}
	return out, err
}

// Close ends the request of a device for which the CA has issued nothing that
// VERNIMP knows of. Nothing is sent again. The device is refused and has to
// send a new request.
func (s *Issuer) Close(ctx context.Context, tx *sql.Tx, job engine.Job, actor string) error {
	which, err := closeCase(ctx, tx, job)
	if err != nil {
		return err
	}
	now, state := store.Ms(s.Clock.Now()), "failed"
	switch which {
	case "":
		return ErrNotClosable
	case closeEnded:
		return nil
	case CloseNotSent:
		state = "refused" // so that this CSR counts as never sent
		if _, err := requestOf(ctx, tx, job.ID); errors.Is(err, sql.ErrNoRows) {
			sub, err := s.subject(ctx, tx, job)
			if err != nil {
				return err
			}
			csr, err := store.CertificatePublicCSR(ctx, tx, job.SubjectID)
			if err != nil {
				return err
			}
			if err := s.record(ctx, tx, job, sub, "", csr); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
	}
	// An ID that a person entered never proved to belong to the request.
	if _, err := tx.ExecContext(ctx, `UPDATE adcs_requests SET state=?,request_id=CASE operator_request_id WHEN 0 THEN request_id ELSE 0 END,operator_request_id=0,disposition=?,checked_ms=? WHERE job_id=?`,
		state, cause.ADCSDeviceClosed, now, job.ID); err != nil {
		return err
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "adcs.request_recovery", ObjectType: "job", ObjectID: job.ID,
		Detail: map[string]any{"decision": "close", "case": which, "certificate": job.SubjectID}})
}
