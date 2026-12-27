package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type PortalSubmission struct {
	Type              string   `json:"type"`
	TeamID            string   `json:"teamId"`
	Name              string   `json:"name"`
	Names             []string `json:"names"`
	CAProfileID       string   `json:"caProfileId"`
	ConsumerID        string   `json:"consumerId"`
	CertificateID     string   `json:"certificateId"`
	Environment       string   `json:"environment"`
	CSRPEM            string   `json:"csrPem"`
	TemplateID        string   `json:"templateId"`
	TemplateVersionID string   `json:"templateVersionId"`
}

// PortalGrantRecorder is supplied by the production approval service. It must
// validate, record and audit an exact single-use approval in the caller's transaction.
type PortalGrantRecorder interface {
	CreateSingleUseIn(context.Context, *sql.Tx, string, string, approval.CreateInput) (approval.Approval, error)
}

func (a Acting) SubmitCertificateRequest(ctx context.Context, in PortalSubmission) (store.CertificateRequest, error) {
	if err := a.allow(authz.Requests); err != nil {
		return store.CertificateRequest{}, err
	}
	req := store.CertificateRequest{ID: store.NewID("req"), RequesterID: a.who.ID, TeamID: in.TeamID, Kind: in.Type,
		State: store.RequestSubmitted, Environment: in.Environment, Created: a.s.Clock.Now()}
	req.Updated = req.Created
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		policy, err := a.s.effectiveRequestPolicy(ctx, tx)
		if err != nil {
			return err
		}
		if policy.Disabled {
			return authz.ErrRole
		}
		requester, err := store.GetUser(ctx, tx, req.RequesterID)
		if err != nil {
			return err
		}
		if requester.Disabled || !authz.Allow(authz.Role(requester.Role), authz.Requests) {
			return authz.ErrRole
		}
		grants, err := store.TeamGrants(ctx, tx, requester)
		if err != nil {
			return err
		}
		submitter := a.s.As(Actor{ID: requester.ID, Role: authz.Role(requester.Role), Teams: grants})
		count, err := store.CountOpenRequests(ctx, tx, req.RequesterID)
		if err != nil {
			return err
		}
		if count >= 20 {
			return conflictf("you have 20 open requests; wait for one to close before submitting another")
		}
		switch req.Kind {
		case store.RequestNew:
			if err := submitter.prepareNewRequest(ctx, tx, &req, in); err != nil {
				return err
			}
		case store.RequestRenew, store.RequestRevoke:
			if err := submitter.prepareExistingRequest(ctx, tx, &req, in.CertificateID); err != nil {
				return err
			}
		default:
			return invalid("select a request type")
		}
		req.RequesterName = requester.Name()
		req.RequesterHasTeamGrant = submitter.teamScope().HasTeamGrant(req.TeamID)
		reviewer := policy.reviewer(req)
		req.Input.Preauthorized = reviewer != ""
		if err := store.InsertCertificateRequest(ctx, tx, req); err != nil {
			return err
		}
		if err := a.s.auditRequest(ctx, tx, req, req.RequesterID, store.RequestSubmitted); err != nil || reviewer == "" {
			return err
		}
		return a.s.applyRequestPolicy(ctx, tx, &req, reviewer)
	})
	return req, err
}

func (a Acting) prepareNewRequest(ctx context.Context, tx *sql.Tx, req *store.CertificateRequest, in PortalSubmission) error {
	actingTeam, err := a.teamScope().AuthorizeRequestTeam(req.TeamID)
	if err != nil {
		return err
	}
	req.ActingTeamID = actingTeam
	names, err := certificateNames(in.Names)
	if err != nil {
		return err
	}
	team, err := store.GetTeam(ctx, tx, req.TeamID)
	if err != nil {
		return err
	}
	if err := authz.CheckTeamNames(team, names); err != nil {
		return invalid("%v", err)
	}
	if req.Environment == "" {
		req.Environment = store.EnvStaging
	}
	if err := checkEnvironment(req.Environment); err != nil {
		return err
	}
	if err := authz.CheckTeamProfiles(ctx, tx, req.TeamID, in.CAProfileID, nil); err != nil {
		return invalid("%v", err)
	}
	profile, err := store.GetCAProfile(ctx, tx, in.CAProfileID)
	if err != nil {
		return err
	}
	if profile.Source == store.CASourceADCS {
		return invalid("the AD CS agent does not accept a requester-supplied CSR. Use the managed certificate flow")
	}
	if profile.Source == store.CASourceManual {
		return invalid("select a CA that supports the request portal")
	}
	if profile.Environment != req.Environment {
		return invalid("select a certificate authority for the requested environment")
	}
	var dnsIDs []string
	if profile.Source == store.CASourceACME {
		available, err := store.TeamProfileAccess(ctx, tx, req.TeamID)
		if err != nil {
			return err
		}
		for _, id := range available.DNS {
			profile, err := store.GetDNSProfile(ctx, tx, id)
			if err != nil {
				return err
			}
			if profile.Environment == req.Environment {
				dnsIDs = append(dnsIDs, id)
			}
		}
		if len(dnsIDs) == 0 || len(dnsIDs) > maxDNSProfiles {
			return invalid("the team needs between 1 and %d DNS profiles in this environment", maxDNSProfiles)
		}
	}
	if in.Name == "" {
		in.Name = names[0]
	}
	if err := checkName(in.Name); err != nil {
		return err
	}
	if err := a.s.checkIssuerNames(ctx, tx, profile, store.Certificate{Names: names}); err != nil {
		return err
	}
	slices.Sort(dnsIDs)
	req.Input = store.RequestInput{
		CertificateID: "crt_" + strings.TrimPrefix(req.ID, "req_"), CertificateName: in.Name,
		Names: names, CAProfileID: profile.ID, DNSProfileIDs: dnsIDs, ConsumerID: in.ConsumerID,
	}
	if in.ConsumerID != "" {
		if in.CSRPEM != "" {
			return invalid("choose self-installation for a certificate signing request")
		}
		consumer, err := store.GetConsumer(ctx, tx, in.ConsumerID)
		if err != nil {
			return err
		}
		if consumer.OwnerTeamID != req.TeamID {
			return store.ErrNotFound
		}
		if err := authz.CheckTeamConnection(ctx, tx, req.TeamID, consumer.ConnectionProfileID); err != nil {
			return err
		}
		connection, err := store.GetConnectionProfile(ctx, tx, consumer.ConnectionProfileID)
		if err != nil {
			return err
		}
		if consumer.Environment != req.Environment || connection.Environment != req.Environment {
			return invalid("choose a consumer and connection in the certificate environment")
		}
		req.Input.ConsumerName, req.Input.ConnectionID = consumer.Name, consumer.ConnectionProfileID
		req.Input.KeyPolicy = string(pki.RSA3072)
		if in.TemplateID != "" || in.TemplateVersionID != "" {
			t, err := store.GetCertificateTemplate(ctx, tx, profile.ID, in.TemplateID)
			if err != nil || t.Disabled || len(t.KeyPolicies) == 0 || t.VersionID != in.TemplateVersionID {
				return invalid("choose a current enabled template from this CA")
			}
			req.Input.TemplateID, req.Input.TemplateVersionID, req.Input.KeyPolicy = t.ID, t.VersionID, string(t.KeyPolicies[0])
			c := store.Certificate{CAProfileID: profile.ID, KeyPolicy: req.Input.KeyPolicy}
			if err := certificateIdentity(CertificateInput{Names: names, TemplateID: t.ID, TemplateVersionID: t.VersionID}, profile, &c); err != nil {
				return err
			}
			if err := checkCertificateIdentity(ctx, tx, profile, &c, false); err != nil {
				return err
			}
		}
	} else {
		if in.TemplateID != "" || in.TemplateVersionID != "" {
			return invalid("a managed template needs a consumer")
		}
		req.CSR, err = pki.RequestCSR([]byte(in.CSRPEM), names)
		if err != nil {
			return invalid("%v", err)
		}
		public, policy, err := pki.CSRPublicKey(req.CSR)
		if err != nil {
			return invalid("the request has no usable CSR")
		}
		if leaked, err := store.PublicKeyLeaked(ctx, tx, public); err != nil {
			return err
		} else if leaked {
			return invalid("%s", cause.KeyLeakedReason())
		}
		req.Input.KeyPolicy = string(policy)
	}
	req.Production = req.Environment == store.EnvProduction
	return nil
}

func (a Acting) prepareExistingRequest(ctx context.Context, tx *sql.Tx, req *store.CertificateRequest, certID string) error {
	c, err := store.GetCertificate(ctx, tx, certID)
	if err != nil {
		return err
	}
	actingTeam, err := a.teamScope().AuthorizeRequestTeam(c.OwnerTeamID)
	if c.Archived || c.OwnerTeamID == "" || errors.Is(err, authz.ErrTeamGrantRequired) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	req.ActingTeamID = actingTeam
	team, err := store.GetTeam(ctx, tx, c.OwnerTeamID)
	if err != nil {
		return err
	}
	if err := authz.CheckTeamNames(team, c.Names); err != nil {
		return invalid("%v", err)
	}
	req.TeamID, req.Environment = c.OwnerTeamID, c.Environment
	if req.Kind == store.RequestRenew { // it uses the same CSR
		if leaked, err := store.LeakedRequest(ctx, tx, c.ID); err != nil {
			return err
		} else if leaked {
			return invalid("%s", cause.KeyLeakedReason())
		}
		ca, err := store.GetCAProfile(ctx, tx, c.CAProfileID)
		if err != nil {
			return err
		}
		if err := a.s.checkIssuerNames(ctx, tx, ca, c); err != nil {
			return err
		}
	}
	req.Input = store.RequestInput{CertificateID: c.ID, CertificateName: c.Name, Names: c.Names, CAProfileID: c.CAProfileID, DNSProfileIDs: c.DNSProfileIDs, TemplateID: c.TemplateID, TemplateVersionID: c.TemplateVersionID, KeyPolicy: c.KeyPolicy}
	if req.Kind == store.RequestRevoke {
		v, err := store.LatestVersion(ctx, tx, c.ID)
		if errors.Is(err, store.ErrNotFound) {
			return invalid("the certificate has no version to revoke")
		}
		if err != nil {
			return err
		}
		eligible, err := portalRevocable(ctx, tx, c, v, a.s.Clock.Now())
		if err != nil {
			return err
		}
		if !eligible {
			return invalid("choose a current, unrevoked version issued by a VERNIMP CA")
		}
		req.Input.VersionID = v.ID
	}
	_, req.Production, err = a.s.portalAction(ctx, tx, *req)
	return err
}

func (a Acting) CertificateRequests(ctx context.Context) ([]store.CertificateRequest, error) {
	if err := a.allow(authz.Requests); err != nil {
		return nil, err
	}
	return store.ListCertificateRequests(ctx, a.s.DB.SQL(), a.who.ID, a.teamScope().RequestReviewTeams(), authz.Allow(a.who.Role, authz.Manage))
}

// WaitingRequests counts the requests of people and of devices that wait for a
// decision this person may take.
func (a Acting) WaitingRequests(ctx context.Context) (int, error) {
	if err := a.allow(authz.Requests); err != nil {
		return 0, err
	}
	waiting, err := store.CountRequestsToReview(ctx, a.s.DB.SQL(), a.who.ID, a.teamScope().RequestReviewTeams(), authz.Allow(a.who.Role, authz.Manage))
	if err != nil {
		return 0, err
	}
	devices := 0
	if a.allow(authz.Manage) == nil {
		if err := a.s.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM device_requests r JOIN worker_hosts h ON h.id=r.host_id
			WHERE h.deleted_ms IS NULL AND r.decision IS NULL`).Scan(&devices); err != nil {
			return 0, err
		}
	}
	return waiting + devices, nil
}

// RecentCertificateRequests returns the newest of the same requests for search,
// without their CSR and progress.
func (a Acting) RecentCertificateRequests(ctx context.Context) ([]store.RequestSummary, error) {
	if err := a.allow(authz.Requests); err != nil {
		return nil, err
	}
	return store.RecentCertificateRequests(ctx, a.s.DB.SQL(), a.who.ID, a.teamScope().RequestReviewTeams(), authz.Allow(a.who.Role, authz.Manage))
}

func (a Acting) CertificateRequest(ctx context.Context, id string) (store.CertificateRequest, error) {
	if err := a.allow(authz.Requests); err != nil {
		return store.CertificateRequest{}, err
	}
	req, err := store.GetCertificateRequest(ctx, a.s.DB.SQL(), id)
	if err == nil && !a.teamScope().ReadRequest(req, a.who.ID) {
		err = store.ErrNotFound
	}
	return req, err
}

func (a Acting) ReviewCertificateRequest(ctx context.Context, id string, approve bool, reason string, confirmed bool, policyVersion string) (store.CertificateRequest, error) {
	if err := a.allow(authz.Requests); err != nil {
		return store.CertificateRequest{}, err
	}
	s := a.s
	var req store.CertificateRequest
	var save func(*sql.Tx) error
	if approve {
		pending, err := a.CertificateRequest(ctx, id)
		if err != nil {
			return req, err
		}
		if pending.Kind == store.RequestNew && pending.Production {
			if pending.RequesterID == a.who.ID || !confirmed || s.PortalGrants == nil || !authz.Allow(a.who.Role, authz.Manage) {
				return req, authz.ErrRole
			}
			if pending.State != store.RequestSubmitted {
				return req, conflictf("this request already has a decision")
			}
			if err := s.checkRequestInput(ctx, s.DB.SQL(), pending); err != nil {
				return req, err
			}
			save, err = s.preparePortalReview(ctx, pending, a.who.ID)
			if err != nil {
				return req, err
			}
		}
	}
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		req, err = store.GetCertificateRequest(ctx, tx, id)
		if err != nil {
			return err
		}
		reviewer, err := store.GetUser(ctx, tx, a.who.ID)
		if err != nil {
			return err
		}
		if reviewer.Disabled {
			return authz.ErrRole
		}
		grants, err := store.TeamGrants(ctx, tx, reviewer)
		if err != nil {
			return err
		}
		scope := authz.Scope{Global: authz.Role(reviewer.Role), Teams: grants}
		team, err := scope.ReviewRequest(req)
		if err != nil {
			if req.RequesterID != reviewer.ID {
				return store.ErrNotFound
			}
			return err
		}
		if approve && req.RequesterID == reviewer.ID {
			return authz.ErrRole
		}
		if req.State != store.RequestSubmitted {
			return conflictf("this request already has a decision")
		}
		req.ReviewerID, req.ActingTeamID, req.PolicyVersion = reviewer.ID, team, policyVersion
		if approve {
			if err := approval.CheckConfirmation(ctx, tx); err != nil {
				return err
			}
			if req.Production && s.PortalGrants != nil && !confirmed {
				return authz.ErrRole
			}
			if err := s.checkRequestInput(ctx, tx, req); err != nil {
				return err
			}
			// The CA can allow fewer names since the request: refuse before an
			// approval is spent. The order asks the same question again.
			if req.Kind == store.RequestRenew {
				if err := s.checkOrderNames(ctx, tx, req.Input.CertificateID, ""); err != nil {
					return err
				}
			}
			if req.Kind == store.RequestNew && req.Production {
				if save == nil {
					return authz.ErrRole
				}
				if err := save(tx); err != nil {
					return err
				}
			}
			if err := s.approvePortalAction(ctx, tx, scope, &req); err != nil {
				return err
			}
			req.State = store.RequestApproved
		} else {
			req.Reason = strings.TrimSpace(reason)
			if req.Reason == "" || len(req.Reason) > 1000 || strings.ContainsFunc(req.Reason, unicode.IsControl) {
				return invalid("enter a rejection reason of up to 1000 bytes")
			}
			req.State = store.RequestRejected
		}
		req.Updated = s.Clock.Now()
		if err := store.UpdateCertificateRequest(ctx, tx, req, store.RequestSubmitted); err != nil {
			return err
		}
		return s.auditRequest(ctx, tx, req, req.ReviewerID, req.State)
	})
	return req, err
}

func (s *Service) auditRequest(ctx context.Context, tx *sql.Tx, req store.CertificateRequest, actor, action string) error {
	return s.Audit.AppendTx(audit.WithActingTeam(ctx, req.ActingTeamID), tx, audit.Event{Actor: actor,
		Action: "request." + action, ObjectType: "request", ObjectID: req.ID,
		Detail: map[string]any{"kind": req.Kind, "teamId": req.TeamID, "requesterId": req.RequesterID, "requesterName": req.RequesterName, "reviewerId": req.ReviewerID,
			"certificateId": req.Input.CertificateID, "approvalId": req.ApprovalID, "jobId": req.JobID, "reason": req.Reason}})
}
