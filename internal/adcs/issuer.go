package adcs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/keyuse"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const (
	window            = 24 * time.Hour
	conditionIssuance = "issuance_failed"
	clientAuthRemedy  = "Enable Allow client authentication on the AD CS profile if this usage is required, or remove Client Authentication from the template."
)

var confirmedFailureCauses = []string{cause.ADCSCAError, cause.ADCSIssuedOutOfBand, cause.ADCSRevoked, cause.ADCSInvalidCertificate, cause.ADCSProfileChanged}

type Transport interface {
	Enroll(context.Context, string, workerchan.Operation) (workerchan.EnrollmentResult, error)
	EnrollmentBlock(ctx context.Context, q store.Querier, hostID, environment string) (string, error)
	DeviceEnrollmentBlock(ctx context.Context, q store.Querier, hostID string, csr []byte) (string, error)
	EnrollmentOffer(ctx context.Context, q store.Querier, jobID string, poll int) (workerchan.EnrollmentOffer, error)
	WithdrawEnrollment(ctx context.Context, tx *sql.Tx, jobID string, poll int) error
}

type KeyStore interface {
	Put(context.Context, store.Querier, string, string, vault.Secret) (string, error)
	Get(context.Context, store.Querier, string, string, string) (vault.Secret, error)
	Delete(context.Context, *sql.Tx, string, string, string) error
}

type Issuer struct {
	DB           *store.DB
	Clock        clock.Clock
	Keys         KeyStore
	Transport    Transport
	Audit        *audit.Writer
	Approvals    *approval.Service
	Environments authz.Environments
	Devices      func() Devices // nil until SCEP and EST are available
}

type subject struct {
	certificate store.Certificate
	ca          store.CAProfile
	profile     store.ADCSProfile
	device      bool   // the request of a SCEP or EST device
	csr         []byte // of a device
}

func (s *Issuer) subject(ctx context.Context, q store.Querier, job engine.Job) (subject, error) {
	var sub subject
	var err error
	if sub.certificate, err = store.CertificateForJob(ctx, q, job.SubjectID, job.ID); err != nil {
		return sub, err
	}
	var retired *store.RetiredError
	if sub.ca, err = store.CAForWork(ctx, q, sub.certificate.CAProfileID); errors.As(err, &retired) {
		return sub, remote.New(remote.Terminal, "refused", retired)
	} else if err != nil {
		return sub, err
	}
	sub.profile, err = store.GetADCSProfile(ctx, q, sub.ca.ID)
	if sub.device = approval.IsDeviceOrder(job); sub.device {
		sub.profile.Template = job.Params[approval.SCEPTemplateParam]
		var missing error
		if sub.csr, missing = store.CertificatePublicCSR(ctx, q, sub.certificate.ID); missing != nil && !errors.Is(missing, store.ErrNotFound) {
			err = errors.Join(err, missing)
		}
	}
	return sub, err
}

func (s *Issuer) Gate(ctx context.Context, job engine.Job, _ string) error {
	sub, err := s.subject(ctx, s.DB.SQL(), job)
	if err != nil {
		return err
	}
	if err := s.Environments.CheckCAProfile(ctx, s.DB.SQL(), sub.ca); err != nil {
		return &engine.Parked{Code: cause.ADCSProfileEnvironment, Reason: err.Error()}
	}
	if sub.device {
		if err := s.checkDevice(ctx, job); err != nil {
			return err
		}
	}
	r, err := requestOf(ctx, s.DB.SQL(), job.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err := s.Approvals.Gate(ctx, job, approval.Scope{Certificate: sub.certificate.ID, CAProfile: sub.ca.ID, WorkerHost: r.host}); err != nil {
		return err
	}
	if s.Transport == nil {
		return &engine.Parked{Code: cause.ADCSAgent, Reason: "the worker listener is disabled"}
	}
	if sub.device { // checked against the SCEP or EST profile instead
		return nil
	}
	if name := sub.refusedName(); name != "" {
		return cause.With(remote.Errorf(remote.Terminal, "the AD CS profile does not allow DNS name %s", name), cause.ADCSNamePolicy, nil)
	}
	return nil
}

// refusedName is the first name of the certificate that the profile does not
// allow now, or none.
func (sub subject) refusedName() string {
	for _, name := range sub.certificate.Names {
		if !Profile(sub.profile).Allows(name) {
			return name
		}
	}
	return ""
}

func (s *Issuer) Steps(engine.Job) []engine.Step {
	return []engine.Step{
		{Name: "prepare_csr", Do: s.prepare},
		{Name: "enroll_csr", Do: s.enroll, Reconcile: func(ctx context.Context, job engine.Job) (bool, error) {
			err := s.enroll(ctx, job)
			return err == nil, err
		}},
	}
}

type request struct {
	state, keyID, disposition string
	resubmitApproval          string
	host                      string
	passed                    map[string]passed
	restoreSeq                int64
	operatorID                bool
	csr                       []byte
	id                        int32
	poll                      int
	deadline                  time.Time
}

func requestOf(ctx context.Context, q store.Querier, jobID string) (request, error) {
	var r request
	var deadline int64
	var passedAgents string
	err := q.QueryRowContext(ctx, `SELECT state,key_secret_id,csr_der,request_id,poll,deadline_ms,disposition,resubmit_approval_id,restore_audit_seq,operator_request_id,COALESCE(host_id,''),passed_agents
		FROM adcs_requests WHERE job_id=?`, jobID).Scan(&r.state, &r.keyID, &r.csr, &r.id, &r.poll, &deadline, &r.disposition, &r.resubmitApproval, &r.restoreSeq, &r.operatorID, &r.host, &passedAgents)
	if err != nil {
		return r, err
	}
	r.deadline = store.T(deadline)
	return r, json.Unmarshal([]byte(passedAgents), &r.passed)
}

func (s *Issuer) prepare(ctx context.Context, job engine.Job) error {
	sub, err := s.subject(ctx, s.DB.SQL(), job)
	if err != nil {
		return err
	}
	if sub.device {
		return s.prepareDevice(ctx, job, sub)
	}
	if _, err := requestOf(ctx, s.DB.SQL(), job.ID); !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	custody, err := store.CertificateKeyCustody(ctx, s.DB.SQL(), sub.certificate.ID)
	if err != nil {
		return err
	}
	if custody.ConnectionID != "" { // the computer has the key and made this request for the job
		csr, err := store.CertificateRequestForOrder(ctx, s.DB.SQL(), sub.certificate.ID, job.ID)
		if err != nil {
			return err
		}
		return s.DB.Tx(ctx, func(tx *sql.Tx) error {
			if err := noneOpen(ctx, tx, job); err != nil {
				return err
			}
			return s.record(ctx, tx, job, sub, "", csr)
		})
	}
	key, err := pki.GenerateKey(pki.KeyPolicy(sub.certificate.KeyPolicy))
	if err != nil {
		return err
	}
	csr, err := pki.NewCSR(key, sub.certificate.Names)
	if err != nil {
		return err
	}
	sealed, err := pki.MarshalPKCS8(key)
	if err != nil {
		return err
	}
	defer sealed.Zero()
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := noneOpen(ctx, tx, job); err != nil {
			return err
		}
		keyID, err := s.Keys.Put(ctx, tx, job.ID, keystore.PurposeCertificateKey, sealed)
		if err != nil {
			return err
		}
		return s.record(ctx, tx, job, sub, keyID, csr)
	})
}

// Another order for j's certificate may already have reached the CA, or
// may still be submitted. Its age does not decide which order owns the CSR.
const otherOpen = `EXISTS(SELECT 1 FROM adcs_requests o JOIN jobs oj ON oj.id=o.job_id
	WHERE oj.subject_id=j.subject_id AND oj.id<>j.id AND o.state IN ('submitting','unknown','pending','parked'))`

func noneOpen(ctx context.Context, tx *sql.Tx, job engine.Job) error {
	var unresolved bool
	err := tx.QueryRowContext(ctx, `SELECT `+otherOpen+` FROM jobs j WHERE j.id=?`, job.ID).Scan(&unresolved)
	if err != nil {
		return err
	}
	if unresolved {
		return &engine.Parked{Code: cause.ADCSUnknown, Reason: "complete the earlier AD CS request before starting another"}
	}
	return nil
}

// record stores the intent before anything is submitted.
func (s *Issuer) record(ctx context.Context, tx *sql.Tx, job engine.Job, sub subject, keyID string, csr []byte) error {
	now := s.Clock.Now()
	_, err := tx.ExecContext(ctx, `INSERT INTO adcs_requests(job_id,ca_profile_id,key_secret_id,csr_der,state,deadline_ms,submitted_ms,enrollment_revision,restore_audit_seq)
		VALUES(?,?,?,?,'submitting',?,?,?,`+restoreCheckpoint+`)`,
		job.ID, sub.ca.ID, keyID, csr, store.Ms(now.Add(window)), store.Ms(now), sub.profile.EnrollmentRevision)
	return err
}

func (s *Issuer) enroll(ctx context.Context, job engine.Job) error {
	r, err := requestOf(ctx, s.DB.SQL(), job.ID)
	if err != nil {
		return err
	}
	switch r.state {
	case "issued":
		return nil
	case "failed":
		return confirmedFailure(job, r.disposition, "", r.id)
	case "denied", "refused":
		return terminal(r.state, r.disposition, r.id)
	}
	if r.state == "submitting" {
		// A backup can predate a lease. Its empty token is not proof that
		// the original instance never used this CSR after the snapshot.
		var checkpoint int64
		if err := s.DB.SQL().QueryRowContext(ctx, `SELECT `+restoreCheckpoint).Scan(&checkpoint); err != nil {
			return err
		}
		if checkpoint != r.restoreSeq {
			if err := s.update(ctx, job.ID, r, "unknown", ""); err != nil {
				return err
			}
			r.state = "unknown"
			r.poll++
		}
	}

	sub, err := s.subject(ctx, s.DB.SQL(), job)
	if err != nil {
		return err
	}
	if r.state == "submitting" && r.resubmitApproval != "" {
		if ended, err := s.endResubmission(ctx, job, r); err != nil {
			return err
		} else if ended {
			r.state = "unknown"
			return parked(r)
		}
	}
	if !s.Clock.Now().Before(r.deadline) {
		// The agent can have answered in time while this server was down.
		if answered, err := workerchan.EnrollmentAnswered(ctx, s.DB.SQL(), job.ID, r.poll); err != nil {
			return err
		} else if !answered {
			return parked(r)
		}
	}
	e := &workerchan.EnrollmentOperation{CAConfig: sub.profile.CAConfig, Template: sub.profile.Template, Intent: job.ID, Poll: r.poll}
	if r.state == "submitting" && r.resubmitApproval == "" {
		if r, err = s.route(ctx, job, sub, r); err != nil {
			return err
		}
	}
	if r.host == "" {
		// A backup from before the first offer does not say which agent got
		// the request afterwards. A person can enter the request ID.
		r.host = sub.profile.HostIDs[0]
		if err := s.saveAgent(ctx, s.DB.SQL(), job.ID, r); err != nil {
			return err
		}
	}
	if r.state != "submitting" && r.id != 0 {
		if r, err = s.readElsewhere(ctx, job, sub, r); err != nil {
			return err
		}
	}
	op := workerchan.Operation{Kind: workerchan.SubmitCSR, Enrollment: e}
	if r.state == "submitting" {
		e.CSR = r.csr
		e.Resubmit = r.resubmitApproval != ""
		e.Device = sub.device
	} else {
		op.Kind = workerchan.RetrieveRequest
		e.RequestID = r.id
	}

	result, err := s.Transport.Enroll(ctx, r.host, op)
	if err != nil {
		if failure, ok := remote.As(err); !ok || failure.Kind != remote.Unknown {
			return err
		}
		result = workerchan.EnrollmentResult{State: "unknown", RequestID: r.id}
	}
	if r.id != 0 && result.RequestID != r.id {
		return &engine.Parked{Code: cause.ADCSUnknown, Reason: "the agent returned a different AD CS request ID"}
	}
	if result.RequestID != 0 {
		r.id = result.RequestID
	}
	confirmed := r.id > 0 && !r.operatorID
	switch result.State {
	case "not_leased", "not_submitted":
		if op.Kind == workerchan.SubmitCSR && !e.Resubmit {
			why := passed{Code: cause.ADCSAgent}
			if result.State == "not_submitted" {
				why.Code = result.Disposition
			}
			moves, err := s.notSubmitted(ctx, job, sub, r, why)
			if err != nil {
				return err
			}
			if moves {
				return movesOn(why.Code)
			}
		} else if err := s.update(ctx, job.ID, r, r.state, r.disposition); err != nil {
			return err
		} else if e.Resubmit {
			r.poll++
			if ended, err := s.endResubmission(ctx, job, r); err != nil {
				return err
			} else if ended {
				r.state = "unknown"
				return parked(r)
			}
		}
		code, reason := cause.ADCSAgent, "The Windows agent did not lease this operation. Waiting to offer it again."
		if result.State == "not_submitted" {
			code, reason = result.Disposition, "The Windows agent confirmed that AD CS did not receive the request. Waiting to offer it again."
		}
		return cause.With(&engine.Wait{After: min(pollDelay(job.ID, r.poll), max(0, r.deadline.Sub(s.Clock.Now()))), Free: true, Reason: reason}, code, requestEvidence(r.id))
	case "parked":
		if confirmed {
			reason := ""
			if result.Disposition == cause.ADCSInvalidCertificate {
				reason = workerchan.ForeignKeyIdentifier // the only reason why the agent withholds one
			}
			return s.failConfirmed(ctx, job, r, result.Disposition, reason)
		}
		if err := s.update(ctx, job.ID, r, "parked", result.Disposition); err != nil {
			return err
		}
		r.state, r.disposition = "parked", result.Disposition
		return parked(r)
	case "issued":
		if r.operatorID {
			// The other order can have got this ID or certificate since a person entered the ID.
			leaf := ""
			if cert, err := x509.ParseCertificate(result.Leaf); err == nil {
				leaf = pki.Fingerprint(cert)
			}
			other, err := otherOrder(ctx, s.DB.SQL(), job.ID, sub.profile.CAConfig, r.id, leaf)
			if err != nil {
				return err
			}
			if other {
				if err := s.update(ctx, job.ID, r, "unknown", cause.ADCSInvalidCertificate); err != nil {
					return err
				}
				return unusable("The certificate of the entered CA request ID belongs to another order in VERNIMP. Enter the ID of this order", r)
			}
		}
		if err := s.saveVersion(ctx, job, sub, r, result); err != nil {
			var bad *engine.Parked
			if !errors.As(err, &bad) {
				return err
			}
			if !confirmed && sub.device && sameKey(r.csr, result.Leaf) {
				// Only the CA could have issued for the key of the device, so the
				// entered ID is the one of its request.
				if _, err := s.DB.SQL().ExecContext(ctx, `UPDATE adcs_requests SET operator_request_id=0 WHERE job_id=?`, job.ID); err != nil {
					return err
				}
				confirmed = true
			}
			if confirmed {
				return s.failConfirmed(ctx, job, r, bad.Code, bad.Reason)
			}
			if err := s.update(ctx, job.ID, r, "unknown", cause.ADCSInvalidCertificate); err != nil {
				return err
			}
			return bad
		}
		return nil
	case "denied", "refused":
		if result.State == "denied" && r.operatorID {
			// A denial has no certificate with which to match our CSR. A
			// mistyped request ID must not resolve the original submission.
			if err := s.update(ctx, job.ID, r, "unknown", cause.ADCSCandidateDenied); err != nil {
				return err
			}
			return &engine.Parked{Code: cause.ADCSCandidateDenied, Reason: cause.Sentence(cause.Cause{Code: cause.ADCSCandidateDenied}, false), Evidence: requestEvidence(r.id)}
		}
		// A refused read-back never resolves the original submit.
		if result.State == "refused" && (op.Kind == workerchan.RetrieveRequest || e.Resubmit) {
			state, disposition := r.state, r.disposition
			if e.Resubmit {
				state, disposition = "unknown", result.Disposition
			}
			if err := s.update(ctx, job.ID, r, state, disposition); err != nil {
				return err
			}
			return &engine.Parked{Code: result.Disposition, Reason: "The Windows agent refused enrollment. The original AD CS request is unresolved.", Evidence: requestEvidence(r.id)}
		}
		if result.State == "refused" {
			// The agent refuses before it calls the CA, so another may try.
			agents, err := s.approvedAgents(ctx, s.DB.SQL(), job, sub, r.host)
			if err != nil {
				return err
			}
			r.passed[r.host] = passed{Code: result.Disposition, Refused: true}
			all, rest, err := s.refusedByAll(ctx, s.DB.SQL(), sub, r, agents)
			if err != nil {
				return err
			}
			if !all {
				moves, err := s.notSubmitted(ctx, job, sub, r, r.passed[r.host])
				if err != nil {
					return err
				}
				if moves {
					return movesOn(result.Disposition)
				}
				return cause.With(&engine.Wait{After: min(pollDelay(job.ID, r.poll), max(0, r.deadline.Sub(s.Clock.Now()))), Free: true,
					Reason: "A Windows agent refused the request. Waiting for another agent of this CA."}, result.Disposition, nil)
			}
			if err := s.update(ctx, job.ID, r, result.State, result.Disposition); err != nil {
				return err
			}
			return refusedAgent(result.Disposition, unapproved(rest))
		}
		if err := s.update(ctx, job.ID, r, result.State, result.Disposition); err != nil {
			return err
		}
		return terminal(result.State, result.Disposition, r.id)
	case "pending", "unknown":
		if err := s.update(ctx, job.ID, r, result.State, result.Disposition); err != nil {
			return err
		}
		r.state = result.State
		delay := pollDelay(job.ID, r.poll)
		return cause.With(&engine.Wait{After: min(delay, max(0, r.deadline.Sub(s.Clock.Now()))), Reason: parked(r).Reason, Free: true}, parked(r).Code, requestEvidence(r.id))
	default:
		return &engine.Parked{Code: cause.ADCSUnknown, Reason: "the enrollment response did not contain a valid disposition"}
	}
}

func sameKey(csr, leaf []byte) bool {
	request, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return false
	}
	cert, err := x509.ParseCertificate(leaf)
	return err == nil && bytes.Equal(request.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo)
}

func movesOn(code string) error {
	return cause.With(&engine.Wait{After: time.Second, Free: true, Reason: "The request was not submitted. The next Windows agent of this CA takes it."}, code, nil)
}

func pollDelay(id string, poll int) time.Duration {
	base := min(12*time.Minute, time.Minute<<min(poll, 4))
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%d", id, poll)))
	fraction := float64(binary.BigEndian.Uint32(sum[:4])) / float64(1<<32)
	return base + time.Duration(float64(base)*fraction/4)
}

func (s *Issuer) update(ctx context.Context, jobID string, r request, state, message string) error {
	return s.updateRequest(ctx, s.DB.SQL(), jobID, r, state, message)
}

func (s *Issuer) updateRequest(ctx context.Context, q store.Querier, jobID string, r request, state, message string) error {
	// Each read-back gets a new call key and keeps the original polling deadline.
	_, err := q.ExecContext(ctx, `UPDATE adcs_requests SET state=?,request_id=?,poll=poll+1,key_secret_id=?,
		checked_ms=?,disposition=?,resubmit_approval_id=CASE WHEN ?='submitting' THEN resubmit_approval_id ELSE '' END WHERE job_id=?`,
		state, r.id, r.keyID, store.Ms(s.Clock.Now()), message, state, jobID)
	return err
}

func certificateIssued(code string) bool {
	return code == cause.ADCSInvalidCertificate || code == cause.ADCSIssuedOutOfBand || code == cause.ADCSProfileChanged
}

func (s *Issuer) failConfirmed(ctx context.Context, job engine.Job, r request, code, reason string) error {
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if certificateIssued(code) && r.keyID != "" {
			if err := s.Keys.Delete(ctx, tx, r.keyID, job.ID, keystore.PurposeCertificateKey); err != nil {
				return err
			}
			r.keyID = ""
			if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "adcs.key_deleted", ObjectType: "certificate",
				ObjectID: job.SubjectID, Detail: map[string]any{"job_id": job.ID, "request_id": r.id, "cause": code}}); err != nil {
				return err
			}
		}
		return s.updateRequest(ctx, tx, job.ID, r, "failed", code)
	})
	if err != nil {
		return err
	}
	return confirmedFailure(job, code, reason, r.id)
}

func requestEvidence(id int32) map[string]any {
	if id == 0 {
		return nil
	}
	return map[string]any{"request_id": id}
}

func confirmedFailure(job engine.Job, code, reason string, id int32) error {
	if approval.IsDeviceOrder(job) {
		return deviceFailure(code, reason, id)
	}
	if reason == "" {
		reason = cause.Sentence(cause.Cause{Code: code}, false)
		if code == cause.ADCSInvalidCertificate {
			reason += " Review the template and its certificate usages. " + clientAuthRemedy
		}
	}
	if certificateIssued(code) {
		reason = fmt.Sprintf("%s. Revoke the certificate for CA request %d. It is still valid at the CA. Find it under Issued Certificates in Certification Authority. VERNIMP does not revoke it. Update the AD CS profile to resume automatic renewal, or use Force renew to start one new request.",
			strings.TrimSuffix(reason, "."), id)
	} else {
		reason = fmt.Sprintf("CA request %d. %s", id, reason)
	}
	return cause.With(remote.Errorf(remote.Terminal, "%s", reason), code, requestEvidence(id))
}

func refusedAgent(code, more string) error {
	return cause.With(remote.Errorf(remote.Terminal, "the Windows agent refused enrollment (%s)%s", code, more), code, nil)
}

func terminal(state, message string, id int32) error {
	if state == "refused" {
		return refusedAgent(message, "")
	}
	// The CA disposition is externally supplied data. It is returned only
	// with certificate status, never attached to an error, audit or alert.
	return cause.With(remote.Errorf(remote.Terminal, "AD CS denied the request"), cause.ADCSDenied, requestEvidence(id))
}

func parked(r request) *engine.Parked {
	if r.state == "parked" {
		return &engine.Parked{Code: r.disposition, Reason: cause.Sentence(cause.Cause{Code: r.disposition}, false), Evidence: requestEvidence(r.id)}
	}
	if r.state == "pending" {
		return &engine.Parked{Code: cause.ADCSPending, Reason: "waiting for approval at the AD CS CA", Evidence: requestEvidence(r.id)}
	}
	if r.state == "submitting" {
		return &engine.Parked{Code: cause.ADCSAgent, Reason: "waiting for the Windows enrollment agent", Evidence: requestEvidence(r.id)}
	}
	why := "The AD CS outcome is unknown. Read back the existing request."
	if r.id == 0 {
		why = "The AD CS outcome and request ID are unknown. Find the ID in CA history or approve resubmitting the existing request."
	}
	return &engine.Parked{Code: cause.ADCSUnknown, Reason: why, Evidence: requestEvidence(r.id)}
}

func (s *Issuer) saveVersion(ctx context.Context, job engine.Job, sub subject, r request, result workerchan.EnrollmentResult) error {
	verify := s.verify
	if approval.IsDeviceOrder(job) {
		verify = s.verifyDevice
	}
	leaf, chain, err := verify(ctx, job, sub, r, result)
	if err != nil {
		return err
	}
	v := store.Version{
		ID: store.NewID("ver"), CertificateID: sub.certificate.ID, OrderID: job.ID,
		LeafPEM: string(pki.EncodeCertificatesPEM(leaf)), ChainPEM: string(pki.EncodeCertificatesPEM(chain...)),
		KeySecretID: r.keyID, Fingerprint: pki.Fingerprint(leaf), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
		Serial: leaf.SerialNumber.Text(16), Created: s.Clock.Now(),
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.CreateVersion(ctx, tx, v); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE adcs_requests SET state='issued',request_id=?,checked_ms=?,disposition='',resubmit_approval_id='',operator_request_id=0 WHERE job_id=?`, r.id, store.Ms(v.Created), job.ID); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "version.issued", ObjectType: "certificate", ObjectID: v.CertificateID,
			Detail: map[string]any{"version": v.ID, "fingerprint": v.Fingerprint, "not_after": v.NotAfter.UTC().Format(time.RFC3339), "request_id": r.id}})
	})
}

func (s *Issuer) verify(ctx context.Context, job engine.Job, sub subject, r request, result workerchan.EnrollmentResult) (*x509.Certificate, []*x509.Certificate, error) {
	bad := func(why string) (*x509.Certificate, []*x509.Certificate, error) { return nil, nil, unusable(why, r) }
	leaf, err := x509.ParseCertificate(result.Leaf)
	if err != nil || leaf.IsCA {
		return bad("AD CS returned an invalid leaf certificate")
	}
	csr, err := x509.ParseCertificateRequest(r.csr)
	if err != nil {
		return nil, nil, err
	}
	// Match the key and all identities before storing a deliverable version.
	names := slices.Clone(leaf.DNSNames)
	for i, name := range names {
		names[i] = dnsName(name)
	}
	requested := slices.Clone(csr.DNSNames)
	for i, name := range requested {
		requested[i] = dnsName(name)
	}
	slices.Sort(names)
	slices.Sort(requested)
	if !dnsSANOnly(leaf.Extensions) || !slices.Equal(names, requested) || slices.ContainsFunc(leaf.Subject.Names, func(attr pkix.AttributeTypeAndValue) bool {
		if !attr.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}) {
			return false
		}
		cn, ok := attr.Value.(string)
		return !ok || !slices.Contains(requested, dnsName(cn))
	}) {
		return bad("AD CS returned identities different from the CSR")
	}
	public := csr.PublicKey
	if r.keyID != "" {
		sealed, err := s.Keys.Get(keyuse.Here(ctx), s.DB.SQL(), r.keyID, job.ID, keystore.PurposeCertificateKey)
		if err != nil {
			return nil, nil, err
		}
		defer sealed.Zero()
		key, err := pki.ParsePKCS8(sealed)
		if err != nil {
			return nil, nil, err
		}
		public = key.Public()
	}
	if pki.PublicKeyMatchesCertificate(public, leaf) != nil {
		return bad("AD CS returned a certificate for a different key")
	}
	if !slices.ContainsFunc(leaf.Extensions, func(ext pkix.Extension) bool { return ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) }) {
		return bad("AD CS returned a certificate without a Key Usage extension. Add TLS key usage to the template.")
	}
	if leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment|x509.KeyUsageKeyAgreement) == 0 ||
		leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return bad("AD CS returned unsuitable key usage. Check that the template specifies TLS key usage without certificate or CRL signing.")
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || len(leaf.UnknownExtKeyUsage) != 0 ||
		slices.ContainsFunc(leaf.ExtKeyUsage, func(usage x509.ExtKeyUsage) bool {
			return usage != x509.ExtKeyUsageServerAuth && usage != x509.ExtKeyUsageClientAuth
		}) {
		return bad("AD CS returned unexpected extended key usage. Set Server Authentication on the template and remove other uses except approved Client Authentication.")
	}
	if !sub.profile.AllowClientAuth && slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return bad("The template adds Client Authentication. " + clientAuthRemedy)
	}
	chain, why := s.chain(sub, leaf, result, x509.ExtKeyUsageServerAuth)
	if why != "" {
		return bad(why)
	}
	return leaf, chain, nil
}

func unusable(why string, r request) error {
	return &engine.Parked{Code: cause.ADCSInvalidCertificate, Reason: why, Evidence: requestEvidence(r.id)}
}

// chain returns the intermediate certificates up to a trust anchor of the
// profile, or why there is no valid chain.
func (s *Issuer) chain(sub subject, leaf *x509.Certificate, result workerchan.EnrollmentResult, usage x509.ExtKeyUsage) ([]*x509.Certificate, string) {
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(sub.ca.IssuerRootsPEM)) {
		return nil, "the AD CS profile has no usable trust anchor"
	}
	var returned []*x509.Certificate
	for _, der := range result.Chain {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, "AD CS returned a malformed certificate chain"
		}
		intermediates.AddCert(cert)
		returned = append(returned, cert)
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: s.Clock.Now(), KeyUsages: []x509.ExtKeyUsage{usage}}
	chains, err := leaf.Verify(opts)
	if err != nil || len(chains[0]) < 2 {
		return nil, chainFailure(leaf, returned, opts, sub.ca.IssuerRootsPEM, err)
	}
	return chains[0][1 : len(chains[0])-1], ""
}

// Go exposes only selected GeneralName variants on x509.Certificate. Inspect
// the raw SAN extension to reject variants such as otherName and directoryName.
func dnsSANOnly(extensions []pkix.Extension) bool {
	for _, ext := range extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var names []asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &names)
		return err == nil && len(rest) == 0 && len(names) != 0 && !slices.ContainsFunc(names, func(n asn1.RawValue) bool {
			return n.Class != asn1.ClassContextSpecific || n.Tag != 2 || n.IsCompound
		})
	}
	return false
}

func (s *Issuer) Finished(ctx context.Context, job engine.Job, step string, err error) error {
	if job.State == engine.JobSucceeded {
		return s.DB.Tx(ctx, func(tx *sql.Tx) error {
			for _, code := range confirmedFailureCauses {
				if err := s.Audit.CloseAlert(ctx, tx, "certificate", job.SubjectID, code); err != nil {
					return err
				}
			}
			return s.Audit.CloseAlert(ctx, tx, "certificate", job.SubjectID, conditionIssuance)
		})
	}
	if job.CauseCode == cause.ApprovalMissing && job.Params["action"] == approval.ActionRenew {
		return nil
	}
	if condition := s.RenewalFailureCondition(job); condition != "" {
		return s.DB.Tx(ctx, func(tx *sql.Tx) error {
			if err := s.Audit.CloseAlert(ctx, tx, "certificate", job.SubjectID, conditionIssuance); err != nil {
				return err
			}
			message := err.Error()
			if failure, ok := remote.As(err); ok {
				message = failure.Msg
			}
			return s.Audit.RaiseAlertWithEvidence(ctx, tx, "certificate", job.SubjectID, condition, message, job.CauseEvidence)
		})
	}
	return s.Audit.RaiseAlert(ctx, s.DB.SQL(), "certificate", job.SubjectID, conditionIssuance, fmt.Sprintf("step %s: %v", step, err))
}

// RenewalFailureCondition returns the existing alert to update at the attempt limit.
func (*Issuer) RenewalFailureCondition(job engine.Job) string {
	if job.State == engine.JobFailed && slices.Contains(confirmedFailureCauses, job.CauseCode) {
		return job.CauseCode
	}
	return ""
}

// BlocksAutomaticReplacement stops new scheduled requests if the CA already
// issued an unusable certificate with the current profile settings. A later
// issued version or enrollment revision clears the stop. The certificate of a
// change that failed says nothing about the unchanged one.
func (s *Issuer) BlocksAutomaticReplacement(ctx context.Context, certificateID string) (bool, error) {
	var blocked bool
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT r.state='failed' AND r.enrollment_revision=p.enrollment_revision
		FROM adcs_requests r JOIN jobs j ON j.id=r.job_id
		JOIN certificates c ON c.id=j.subject_id AND c.ca_profile_id=r.ca_profile_id
		JOIN adcs_profiles p ON p.ca_profile_id=r.ca_profile_id
		WHERE c.id=? AND (r.state='issued' OR (r.state='failed' AND r.disposition IN (?,?) AND json_extract(j.params,?) IS NULL))
		ORDER BY r.rowid DESC LIMIT 1`, certificateID, cause.ADCSInvalidCertificate, cause.ADCSIssuedOutOfBand, "$."+store.ChangeParam).Scan(&blocked)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return blocked, err
}

func (s *Issuer) Rejected(context.Context, engine.Job, string, *remote.Error) error { return nil }

func (s *Issuer) Retrying(ctx context.Context, tx *sql.Tx, job engine.Job) ([]string, error) {
	closed, err := ClosedOrders(ctx, tx, []string{job.ID})
	if err != nil {
		return nil, err
	}
	if reason := closed[job.ID]; reason != nil {
		return nil, reason
	}
	r, err := requestOf(ctx, tx, job.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var fresh []string
	if r.state == "refused" {
		// Once opened again, the request would hold up the correction of the
		// profile that it needs.
		sub, err := s.subject(ctx, tx, job)
		if err != nil {
			return nil, err
		}
		if name := sub.refusedName(); name != "" {
			return nil, fmt.Errorf("%w %s. Correct the profile, then retry", ErrNameNotAllowed, name)
		}
		// The agent refused before it called the CA. The same CSR goes out for
		// the first time, under the call key that the refusal moved on to. Its
		// step starts again, because its outcome was never unknown.
		fresh = []string{"enroll_csr"}
		_, err = tx.ExecContext(ctx, `UPDATE adcs_requests SET state='submitting',disposition='',
			enrollment_revision=(SELECT enrollment_revision FROM adcs_profiles WHERE ca_profile_id=adcs_requests.ca_profile_id) WHERE job_id=?`, job.ID)
		if err != nil {
			return nil, err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE adcs_requests SET deadline_ms=?,passed_agents='{}' WHERE job_id=?`, store.Ms(s.Clock.Now().Add(window)), job.ID)
	return fresh, err
}

// SubmissionUnresolved keeps replacement jobs from bypassing a parked request.
func (*Issuer) SubmissionUnresolved(ctx context.Context, q store.Querier, jobID string) (bool, error) {
	var live bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM adcs_requests WHERE job_id=? AND state IN ('submitting','unknown','pending','parked'))`, jobID).Scan(&live)
	return live, err
}

// SubmissionOutcomeOpen reports a request that the CA may have received and
// whose result is not known. One that no agent has taken yet is not open.
func (*Issuer) SubmissionOutcomeOpen(ctx context.Context, q store.Querier, jobID string) (bool, error) {
	var open bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM adcs_requests WHERE job_id=? AND state IN ('unknown','pending','parked'))`, jobID).Scan(&open)
	return open, err
}

// StopsAutomaticRetry identifies outcomes that require a CA decision or a person.
func (*Issuer) StopsAutomaticRetry(job engine.Job) bool {
	if slices.Contains(confirmedFailureCauses, job.CauseCode) {
		return job.State != engine.JobFailed
	}
	switch job.CauseCode {
	case cause.ADCSPending, cause.ADCSUnknown, cause.ADCSDenied, cause.ADCSNamePolicy, cause.ADCSCandidateDenied:
		return true
	}
	return false
}

func (s *Issuer) RenewalPeriod(ctx context.Context, q store.Querier, caProfileID string) (time.Duration, error) {
	profile, err := store.GetADCSProfile(ctx, q, caProfileID)
	return time.Duration(profile.RenewalDays) * 24 * time.Hour, err
}
