package lifecycle

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// portalAction derives approval scope from the current objects. The request's
// submitted environments and version references are never an approval grant.
func (s *Service) portalAction(ctx context.Context, q store.Querier, req store.CertificateRequest) (approval.Scope, bool, error) {
	c, err := store.GetCertificate(ctx, q, req.Input.CertificateID)
	if err != nil {
		return approval.Scope{}, false, err
	}
	if c.OwnerTeamID != req.TeamID || (req.Input.KeyPolicy != "" && !samePortalCertificate(c, req)) {
		return approval.Scope{}, false, conflictf("the certificate or its owner changed; submit a new request")
	}
	sc := issueScope(approval.ActionForceRenew, c)
	if req.Kind == store.RequestRevoke {
		sc, _, err = s.issuingRevocationScope(ctx, q, c.CAProfileID, req.Input.VersionID)
		if err != nil {
			return sc, false, err
		}
	}
	need, err := s.Approvals.Need(ctx, q, sc)
	if err != nil || need.Production || req.Kind == store.RequestRevoke {
		return sc, need.Production, err
	}
	bindings, err := store.ListCertificateBindings(ctx, q, c.ID)
	if err != nil {
		return sc, false, err
	}
	for _, b := range bindings {
		consumer, err := store.GetConsumer(ctx, q, b.ConsumerID)
		if err != nil {
			return sc, false, err
		}
		delivery := approval.Scope{Action: approval.ActionDeliver, Certificate: c.ID, CAProfile: c.CAProfileID,
			Consumer: consumer.ID, Connection: consumer.ConnectionProfileID, Bindings: []string{b.ID}}
		need, err := s.Approvals.Need(ctx, q, delivery)
		if err != nil || need.Production {
			return sc, need.Production, err
		}
	}
	return sc, false, nil
}

func (s *Service) approvePortalAction(ctx context.Context, tx *sql.Tx, scope authz.Scope, req *store.CertificateRequest) error {
	if req.Kind == store.RequestNew {
		if !req.Production {
			return nil
		}
		c, err := store.GetCertificate(ctx, tx, req.Input.CertificateID)
		if err != nil {
			return err
		}
		if !samePortalCertificate(c, *req) {
			return authz.ErrRole
		}
		return s.recordPortalGrant(ctx, tx, req, issueScope(approval.ActionIssue, c))
	}
	sc, production, err := s.portalAction(ctx, tx, *req)
	if err != nil {
		return err
	}
	if production != req.Production {
		return conflictf("the production scope changed; submit a new request")
	}
	if !production {
		_, err := s.authorizePortalAction(ctx, tx, scope, *req)
		return err
	}
	return s.recordPortalGrant(ctx, tx, req, sc)
}

func (s *Service) recordPortalGrant(ctx context.Context, tx *sql.Tx, req *store.CertificateRequest, sc approval.Scope) error {
	if s.PortalGrants == nil {
		return conflictf("production review is unavailable until approval recording is connected")
	}
	need, err := s.Approvals.Need(ctx, tx, sc)
	if err != nil {
		return err
	}
	grant, err := s.PortalGrants.CreateSingleUseIn(ctx, tx, req.ReviewerID, req.ID, approval.CreateInput{
		Kind: approval.SingleUse, Action: sc.Action, Objects: need.Named, PolicyVersion: req.PolicyVersion, Reason: "Certificate request " + req.ID,
	})
	req.ApprovalID = grant.ID
	return err
}

func (s *Service) authorizePortalAction(ctx context.Context, q store.Querier, scope authz.Scope, req store.CertificateRequest) (string, error) {
	team, err := scope.ReviewRequest(req)
	if err != nil {
		return "", err
	}
	if err := s.checkRequestInput(ctx, q, req); err != nil {
		return "", err
	}
	if req.Kind == store.RequestNew {
		c, err := store.GetCertificate(ctx, q, req.Input.CertificateID)
		if err == nil && !samePortalCertificate(c, req) {
			return "", authz.ErrRole
		}
		if req.Production && (err != nil || req.ApprovalID == "") {
			return "", authz.ErrRole
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
		return team, nil
	}
	_, production, err := s.portalAction(ctx, q, req)
	if err != nil {
		return "", err
	}
	if production != req.Production {
		return "", authz.ErrRole
	}
	if req.Kind == store.RequestRenew {
		return scope.AuthorizeCertificateOrder(ctx, q, authz.ForceRenew, req.Input.CertificateID)
	}
	return team, nil
}

func (s *Service) scheduleRequestPortal(ctx context.Context) error {
	requests, err := store.RunningCertificateRequests(ctx, s.DB.SQL())
	if err != nil {
		return err
	}
	var problems []error
	for _, req := range requests {
		if err := s.advanceCertificateRequest(ctx, req); err != nil {
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
}

func (s *Service) advanceCertificateRequest(ctx context.Context, req store.CertificateRequest) error {
	if req.State == store.RequestApproved {
		return s.setPortalState(ctx, req, store.RequestRunning, "")
	}
	if req.JobID != "" {
		return s.checkPortalJob(ctx, req)
	}
	// Check both accounts again in the admission transaction, including when
	// the review used a global role instead of a team grant.
	recheck := teamAuthorization(func(ctx context.Context, q store.Querier) (string, error) {
		u, err := store.GetUser(ctx, q, req.ReviewerID)
		if err != nil {
			return "", err
		}
		if u.Disabled || req.RequesterID == u.ID {
			return "", authz.ErrRole
		}
		grants, err := store.TeamGrants(ctx, q, u)
		if err != nil {
			return "", err
		}
		scope := authz.Scope{Global: authz.Role(u.Role), Teams: grants}
		team, err := s.authorizePortalAction(ctx, q, scope, req)
		if err == nil && team != req.ActingTeamID {
			return "", authz.ErrRole
		}
		return team, err
	})
	if _, err := recheck(ctx, s.DB.SQL()); err != nil {
		if errors.Is(err, authz.ErrRole) || errors.Is(err, authz.ErrTeamCertificatePolicy) || errors.Is(err, store.ErrNotFound) || errors.Is(err, ErrConflict) {
			return s.setPortalState(ctx, req, store.RequestFailed, "The reviewer no longer has access to this action or its scope changed.")
		}
		return err
	}
	ctx = context.WithValue(audit.WithActingTeam(ctx, req.ActingTeamID), teamAuthorizationKey{}, recheck)
	if req.Production {
		if req.ApprovalID == "" {
			return s.setPortalState(ctx, req, store.RequestFailed, "The production request has no approval.")
		}
		ctx = approval.WithPortalGrant(ctx, req.ID, req.ApprovalID)
	}
	ctx = context.WithValue(ctx, portalIssueKey{}, req)
	switch req.Kind {
	case store.RequestNew:
		job, err := s.startPortalCertificate(ctx, req)
		if err != nil {
			return s.failPortalAction(ctx, req, err)
		}
		return s.linkPortalJob(ctx, req, job)
	case store.RequestRenew:
		job, _, err := s.doForceRenew(ctx, req.ReviewerID, req.Input.CertificateID, req.ID, ReissueChoice{}, nil)
		if err != nil {
			return s.failPortalAction(ctx, req, err)
		}
		return s.linkPortalJob(ctx, req, job)
	case store.RequestRevoke:
		_, err := s.doRevokeIssuingVersion(ctx, req.ReviewerID, req.Input.CAProfileID, req.Input.VersionID, 0)
		if err != nil {
			return s.failPortalAction(ctx, req, err)
		}
		if req.Production {
			// A repeated revocation can report success when the version was
			// revoked by someone else. Never claim that result for this request.
			a, err := s.Approvals.Get(ctx, s.DB.SQL(), req.ApprovalID)
			if err != nil {
				return err
			}
			if a.State != approval.StateUsed || a.UsedBy != "version:"+req.Input.VersionID {
				return s.setPortalState(ctx, req, store.RequestFailed, "The version was revoked outside this request.")
			}
		}
		return s.setPortalState(ctx, req, store.RequestDone, "")
	default:
		return s.setPortalState(ctx, req, store.RequestFailed, "The request type is not supported.")
	}
}

// On restart, the engine can return an existing job for the certificate.
// Only the job admitted by this request belongs to it.
func (s *Service) linkPortalJob(ctx context.Context, req store.CertificateRequest, job engine.Job) error {
	if req.Production && job.ApprovalID != req.ApprovalID {
		return s.setPortalState(ctx, req, store.RequestFailed, "A different approval started the existing issuance.")
	}
	saved, err := store.GetCertificateRequest(ctx, s.DB.SQL(), req.ID)
	if err != nil {
		return err
	}
	if saved.JobID != job.ID || job.ID == "" {
		return s.setPortalState(ctx, req, store.RequestFailed, "The issuance belongs to a different action. Review the certificate.")
	}
	return nil
}

func (s *Service) portalCertificateInput(ctx context.Context, req store.CertificateRequest) (CertificateInput, error) {
	in := CertificateInput{
		Name: req.Input.CertificateName, Names: req.Input.Names, Environment: req.Environment, OwnerTeamID: req.TeamID,
		CAProfileID: req.Input.CAProfileID, DNSProfileIDs: req.Input.DNSProfileIDs, KeyPolicy: req.Input.KeyPolicy, TemplateID: req.Input.TemplateID, TemplateVersionID: req.Input.TemplateVersionID, externalID: req.Input.CertificateID,
	}
	csr, err := store.RequestCSR(ctx, s.DB.SQL(), req.ID)
	if err != nil {
		return in, err
	}
	if req.Input.ConsumerID != "" {
		if len(csr) > 0 {
			return in, invalid("a managed certificate cannot use an external signing request")
		}
		return in, nil
	}
	_, policy, err := pki.CSRPublicKey(csr)
	if err != nil {
		return in, invalid("the request has no usable CSR")
	}
	in.externalCSR, in.KeyPolicy = csr, string(policy)
	return in, nil
}

// The production grant names an existing certificate. Plan outside the
// transaction, then publish the record only as part of the approval decision.
func (s *Service) preparePortalReview(ctx context.Context, req store.CertificateRequest, actor string) (func(*sql.Tx) error, error) {
	in, err := s.portalCertificateInput(ctx, req)
	if err != nil {
		return nil, err
	}
	var save func(*sql.Tx) error
	_, err = s.prepareCertificate(ctx, actor, "", in, func(ctx context.Context, actor, kind, id string, detail map[string]any, insert func(*sql.Tx) error) error {
		save = func(tx *sql.Tx) error {
			if err := insert(tx); err != nil {
				return err
			}
			return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: kind + ".created", ObjectType: kind, ObjectID: id, Detail: detail})
		}
		return nil
	})
	return save, err
}

func (s *Service) startPortalCertificate(ctx context.Context, req store.CertificateRequest) (engine.Job, error) {
	var job engine.Job
	ctx = audit.WithActingTeam(ctx, req.ActingTeamID)
	q := s.DB.SQL()
	in, err := s.portalCertificateInput(ctx, req)
	if err != nil {
		return job, err
	}
	cert, err := store.GetCertificate(ctx, q, req.Input.CertificateID)
	if !req.Production && errors.Is(err, store.ErrNotFound) {
		cert, err = s.doCreateCertificate(ctx, req.ReviewerID, req.ActingTeamID, in)
	}
	if err != nil {
		return job, err
	}
	stored, err := store.CertificatePublicCSR(ctx, q, cert.ID)
	if !samePortalCertificate(cert, req) || (req.Input.ConsumerID == "" && (err != nil || !bytes.Equal(stored, in.externalCSR))) || (req.Input.ConsumerID != "" && !errors.Is(err, store.ErrNotFound)) {
		return job, conflictf("the certificate no longer matches the original request")
	}
	jobs, err := s.issueJobs(ctx, cert.ID)
	if err != nil {
		return job, err
	}
	if len(jobs) > 0 {
		return job, conflictf("the certificate already has an issuance outside this request")
	}
	job, _, err = s.doIssue(ctx, req.ReviewerID, cert.ID)
	return job, err
}

func (s *Service) failPortalAction(ctx context.Context, req store.CertificateRequest, err error) error {
	if errors.Is(err, ErrConflict) { // the key can have been reported after the request was sent
		if leaked, err := store.LeakedRequest(ctx, s.DB.SQL(), req.Input.CertificateID); err != nil {
			return err
		} else if leaked {
			return s.setPortalState(ctx, req, store.RequestFailed, cause.KeyLeakedReason())
		}
	}
	if cause.Of(err).Code == cause.CANamesNotAllowed {
		return s.setPortalState(ctx, req, store.RequestFailed, "The certificate authority no longer allows a requested name. Ask a reviewer to check the allowed names of this CA.")
	}
	if errors.Is(err, authz.ErrRole) || errors.Is(err, ErrInvalid) || errors.Is(err, ErrConflict) || errors.Is(err, store.ErrNotFound) {
		return s.setPortalState(ctx, req, store.RequestFailed, "The requested action could not start. Ask a reviewer to check the certificate and its current state.")
	}
	var needsApproval *approval.RequiredError
	if errors.As(err, &needsApproval) {
		return s.setPortalState(ctx, req, store.RequestFailed, "The action does not have a usable production approval.")
	}
	return err
}

func (s *Service) checkPortalJob(ctx context.Context, req store.CertificateRequest) error {
	job, err := s.Engine.Job(ctx, req.JobID)
	if err != nil {
		return err
	}
	switch job.State {
	case engine.JobSucceeded:
		_, csrErr := store.CertificatePublicCSR(ctx, s.DB.SQL(), req.Input.CertificateID)
		if csrErr != nil && !errors.Is(csrErr, store.ErrNotFound) {
			return csrErr
		}
		if csrErr == nil || req.Input.ConsumerID != "" {
			version, err := store.PortalVersionByJob(ctx, s.DB.SQL(), req.JobID)
			if err != nil {
				return err
			}
			externalKey := csrErr == nil
			if version.CertificateID != req.Input.CertificateID || (version.KeySecretID == "") != externalKey || (externalKey && req.Input.ConsumerID != "") {
				if req.State == store.RequestFailed {
					return nil
				}
				return s.setPortalState(ctx, req, store.RequestFailed, "The issued certificate could not be matched to the request.")
			}
			req.ResultVersionID = version.ID
		}
		return s.setPortalState(ctx, req, store.RequestDone, "")
	case engine.JobQueued, engine.JobRunning:
		if req.State == store.RequestFailed {
			return s.setPortalState(ctx, req, store.RequestRunning, "")
		}
	case engine.JobFailed, engine.JobCancelled, engine.JobNeedsAttention:
		message := "The lifecycle job did not finish. Ask a reviewer to check the job."
		if job.CauseCode != "" {
			message = cause.Sentence(cause.Cause{Code: job.CauseCode}, false)
		}
		return s.setPortalState(ctx, req, store.RequestFailed, message)
	}
	return nil
}

func (s *Service) setPortalState(ctx context.Context, req store.CertificateRequest, state, reason string) error {
	previous := req.State
	req.State, req.Reason, req.Updated = state, reason, s.Clock.Now()
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if req.Production && req.ApprovalID != "" && (state == store.RequestDone || state == store.RequestFailed) {
			if err := s.Approvals.ClosePortalGrant(ctx, tx, req); err != nil {
				return err
			}
		}
		if err := store.UpdateCertificateRequest(ctx, tx, req, previous); err != nil {
			return err
		}
		return s.auditRequest(ctx, tx, req, "system", state)
	})
}
