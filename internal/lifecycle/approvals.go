package lifecycle

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/monitor"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// ApprovalQuestion asks what approval an action would need. The IDs say which
// objects it is about; which of them a given action needs follows from the
// action.
type ApprovalQuestion struct {
	Action                                                    string
	CertificateID, ConsumerID, BindingID, ConnectionID, DNSID string
	JobID, WorkerHostID, DeploymentID                         string
	// AdoptionEnvironment is the environment an administrator chose for an
	// unassigned adoption request. It is the one environment a caller states,
	// and only for a host whose network belongs to no environment.
	AdoptionEnvironment string
	// WindowsRoles is the new list of Windows service roles of the host, for a
	// role change. Without it the question is about allowing delivery.
	WindowsRoles              string
	AgentVersion, AgentSHA256 string
	MCPPreview                bool
	CAProfileID               string
	ACMEProfileID             string
	ACMEAccountID             string
	SCEPProfileID             string
	VersionID                 string
	RevocationReason          *int
	CAFingerprint             string
	TemplateAssignment        TemplateAssignment
	SignedCA                  *issuingca.SignedCertificate
	CAPolicy                  *CAPolicyInput // the change of what a CA may issue
	// BindingKind and BindingParams are the place a pairing would create.
	BindingKind   string
	BindingParams map[string]string
	// FirstDelivery says that the new place also gets its first delivery.
	FirstDelivery bool
	// The new device of a replacement, as its check showed it.
	Device, DeviceKey string
	DeviceRoots       []string
	// TrustRoot and WorkerHostIDs are the root certificate and the computers.
	TrustRoot     string
	WorkerHostIDs []string
	// GrantDays is how long an enrollment grant is to last. Zero is the default.
	GrantDays int
}

// grantScope adds how long the enrollment grant is to last.
func (q ApprovalQuestion) grantScope(sc approval.Scope, err error) (approval.Scope, error) {
	if err == nil {
		sc.EnrollmentDays, err = approval.EnrollmentDays(q.GrantDays)
	}
	return sc, err
}

// ScopeOf builds the scope of an action from the objects it is about, reading
// what the objects themselves say: the caller never states an environment.
func (s *Service) ScopeOf(ctx context.Context, q ApprovalQuestion) (approval.Scope, error) {
	sc, _, err := s.scopeAndRetryJob(ctx, q)
	return sc, err
}

// Keep the job used to resolve the scope for the retry window check.
func (s *Service) scopeAndRetryJob(ctx context.Context, q ApprovalQuestion) (approval.Scope, engine.Job, error) {
	if q.Action != approval.ActionRetry {
		sc, err := s.actionScope(ctx, q)
		return sc, engine.Job{}, err
	}
	j, err := s.Engine.Job(ctx, q.JobID)
	if errors.Is(err, store.ErrNotFound) {
		return approval.Scope{}, j, invalid("unknown job")
	}
	if err != nil {
		return approval.Scope{}, j, err
	}
	if initializationJob(j) {
		return approval.Scope{}, j, invalid("the first setup of a binding resumes only under the approval it was started with; no retry approval can be given for it")
	}
	if err := rootChangeStartsAtCA(j); err != nil {
		return approval.Scope{}, j, err
	}
	sc, err := s.jobScope(ctx, j)
	if err == nil && j.Kind == acme.Kind {
		left, err := s.Issuer.LeftRecords(ctx, s.DB.SQL(), j.ID)
		if err != nil {
			return approval.Scope{}, j, err
		}
		sc = withWriters(sc, left)
	}
	// A delayed removal still requires the exact receipt and version.
	if j.Kind != deploy.KindRetire {
		sc.Action, sc.Job, sc.JobAction = approval.ActionRetry, j.ID, j.Params["action"]
	}
	return sc, j, err
}

func (s *Service) actionScope(ctx context.Context, q ApprovalQuestion) (approval.Scope, error) {
	if q.Action == approval.ActionRetireImport {
		return deploy.RetirementScope(ctx, s.DB.SQL(), q.DeploymentID)
	}
	if q.Action == approval.ActionConfirmUploadNotApplied {
		if q.BindingID == "" || q.MCPPreview || approval.IsMCP(ctx) {
			return approval.Scope{}, invalid("name a binding and confirm the upload from the console")
		}
		_, scope, err := s.Deployer.UploadResolutionScope(ctx, s.DB.SQL(), q.DeploymentID, q.BindingID)
		return scope, uploadResolutionConflict(err)
	}
	if q.Action == approval.ActionACMERevoke {
		if q.MCPPreview || approval.IsMCP(ctx) {
			return approval.Scope{}, invalid("review ACME revocations in the console")
		}
		target, err := s.acmeRevocationTarget(ctx, s.DB.SQL(), q)
		return target.scope, err
	}
	if q.Action == approval.ActionCertificateDelete {
		if q.MCPPreview || approval.IsMCP(ctx) {
			return approval.Scope{}, invalid("review the deletion of a certificate in the console")
		}
		c, err := store.GetCertificate(ctx, s.DB.SQL(), q.CertificateID)
		if errors.Is(err, store.ErrNotFound) {
			return approval.Scope{}, invalid("unknown certificate")
		}
		if err != nil {
			return approval.Scope{}, err
		}
		if c.Deleted {
			return approval.Scope{}, errDeleted()
		}
		return s.certificateDeletionScope(ctx, s.DB.SQL(), c)
	}
	if q.Action == approval.ActionExpiredKeyErase {
		if q.MCPPreview || approval.IsMCP(ctx) {
			return approval.Scope{}, invalid("review the erasure of expired private keys in the console")
		}
		return s.expiredKeyScope(ctx, s.DB.SQL(), q.CertificateID)
	}
	if q.Action == approval.ActionExportKey {
		sc, err := s.Monitor.ExportScope(ctx, s.DB.SQL(), q.CertificateID, q.VersionID)
		if errors.Is(err, monitor.ErrInvalid) {
			err = invalid("%s", strings.TrimPrefix(err.Error(), monitor.ErrInvalid.Error()+": "))
		}
		return sc, err
	}
	var sc approval.Scope
	if q.Action == approval.ActionTemplateAssign {
		sc, _, err := templateAssignmentScope(ctx, s.DB.SQL(), q.CAProfileID, q.TemplateAssignment)
		return sc, err
	}
	if q.Action == approval.ActionTrustRoot || q.Action == approval.ActionUntrustRoot {
		if q.MCPPreview || approval.IsMCP(ctx) {
			return sc, invalid("change the trusted roots of a computer in the console")
		}
		sc, _, err := rootTrustScope(ctx, s.DB.SQL(), s.Clock.Now(), q.CAProfileID, q.Action, q.TrustRoot, q.WorkerHostIDs)
		return sc, err
	}
	if q.Action == approval.ActionCARetire {
		if q.MCPPreview || approval.IsMCP(ctx) {
			return sc, invalid("retire a CA in the console")
		}
		return s.retirementPreview(ctx, s.DB.SQL(), q.CAProfileID)
	}
	if q.Action == approval.ActionCAPolicyChange {
		return s.caPolicyPreview(ctx, q)
	}
	if q.Action == approval.ActionCATemplateLogon {
		return templateLogonScope(ctx, s.DB.SQL(), q.CAProfileID)
	}
	if q.Action == approval.ActionACMERenewGrant {
		if s.Enrollment == nil {
			return sc, store.ErrNotFound
		}
		if q.MCPPreview || approval.IsMCP(ctx) {
			return sc, invalid("renew enrollment grants from a console session")
		}
		return q.grantScope(s.Enrollment.GrantRenewalScope(ctx, q.ACMEProfileID, q.ACMEAccountID))
	}
	if q.Action == approval.ActionACMEActivate || q.Action == approval.ActionACMEEAB {
		if s.Enrollment == nil {
			return sc, store.ErrNotFound
		}
		return q.grantScope(s.Enrollment.ProfileApprovalScope(ctx, s.DB.SQL(), q.Action, q.ACMEProfileID))
	}
	if q.Action == approval.ActionSCEPGrant {
		if s.SCEP == nil {
			return sc, store.ErrNotFound
		}
		if q.MCPPreview || approval.IsMCP(ctx) {
			return sc, invalid("approve a SCEP or EST enrollment grant from a console session")
		}
		return q.grantScope(s.SCEP.GrantScope(ctx, s.DB.SQL(), q.SCEPProfileID))
	}
	if q.Action == approval.ActionImportExisting {
		c, err := store.GetCertificate(ctx, s.DB.SQL(), q.CertificateID)
		if errors.Is(err, store.ErrNotFound) {
			return sc, invalid("unknown certificate")
		}
		return importExistingScope(c), err
	}
	if !slices.Contains([]string{approval.ActionIssue, approval.ActionForceRenew, approval.ActionRenew, approval.ActionDeliver,
		approval.ActionRollback, approval.ActionRollbackCompensating, approval.ActionImportOnly, approval.ActionPair, approval.ActionFirstDelivery, approval.ActionPinChange,
		approval.ActionDNSTest, approval.ActionCredentialReplace, approval.ActionDeviceReplace, approval.ActionConfirmWorker, approval.ActionEnableWorkerDelivery,
		approval.ActionAgentUpdate, approval.ActionCAActivate, approval.ActionCARevoke, approval.ActionADCSResubmit}, q.Action) {
		return sc, invalid("action is not one the gate knows")
	}
	db := s.DB.SQL()
	certificate := func(id string) (store.Certificate, error) {
		c, err := store.GetCertificate(ctx, db, id)
		if errors.Is(err, store.ErrNotFound) {
			return c, invalid("unknown certificate")
		}
		return c, err
	}
	consumer := func(id string) (store.Consumer, error) {
		c, err := store.GetConsumer(ctx, db, id)
		if errors.Is(err, store.ErrNotFound) {
			return c, invalid("unknown consumer")
		}
		return c, err
	}
	switch q.Action {
	case approval.ActionADCSResubmit:
		return s.adcsRecoveryScope(ctx, q.JobID)
	case approval.ActionCARevoke:
		scope, _, err := s.issuingRevocationScope(ctx, db, q.CAProfileID, q.VersionID)
		return scope, err
	case approval.ActionCAActivate:
		return s.activationPreview(ctx, db, q)
	case approval.ActionAgentUpdate:
		return s.workerAgentUpdateApproval(ctx, q)
	case approval.ActionConfirmWorker:
		h, err := workerchan.GetHost(ctx, db, q.WorkerHostID)
		if err != nil {
			return sc, err
		}
		// The preview refuses as the confirmation would, with the reason.
		stored := h
		if h, err = s.adoptionPlace(h, q.AdoptionEnvironment); err != nil {
			return sc, err
		}
		if h.Unassigned {
			if err := checkEnvironment(q.AdoptionEnvironment); err != nil {
				return sc, invalid("choose the environment for the host requesting adoption from an unassigned network")
			}
			h.Environment = q.AdoptionEnvironment
		} else if q.AdoptionEnvironment != "" && !stored.Unassigned {
			return sc, invalid("only a host requesting adoption from an unassigned network takes an environment")
		}
		// The same scope the confirmation itself is admitted under. It stores
		// the environment of the address first; the preview only says it.
		sc = WorkerConfirmScope(h)
		if !h.Unassigned && (stored.Unassigned || stored.Environment != h.Environment) {
			sc.NetworkEnvironment = h.Environment
		}
		return sc, nil
	case approval.ActionEnableWorkerDelivery:
		h, err := workerchan.GetHost(ctx, db, q.WorkerHostID)
		if err != nil {
			return sc, err
		}
		return enableWorkerScope(ctx, db, h, q.WindowsRoles)
	case approval.ActionIssue, approval.ActionForceRenew, approval.ActionRenew:
		c, err := certificate(q.CertificateID)
		if err != nil {
			return sc, err
		}
		sc = issueScope(q.Action, c)
		if q.Action == approval.ActionRenew {
			sc.Job = q.JobID
		}
		return sc, nil
	case approval.ActionDeliver, approval.ActionImportOnly, approval.ActionPair, approval.ActionFirstDelivery:
		c, err := certificate(q.CertificateID)
		if err != nil {
			return sc, err
		}
		if q.Action == approval.ActionPair {
			if err := allowPairing(ctx, db, c.ID); err != nil {
				return sc, err
			}
		}
		cn, err := consumer(q.ConsumerID)
		if err != nil {
			return sc, err
		}
		if q.Action == approval.ActionFirstDelivery {
			return s.firstDeliveryScope(ctx, db, c, cn)
		}
		sc, err = s.deliveryScope(ctx, db, q.Action, c, cn)
		if err == nil && q.Action != approval.ActionPair {
			return s.Approvals.ManualDeliveryScope(ctx, db, sc, q.VersionID)
		}
		if q.Action == approval.ActionPair {
			if q.BindingID != "" {
				b, err := consumerBinding(ctx, db, cn.ID, q.BindingID)
				if err != nil {
					return sc, err
				}
				v, err := store.LatestVersion(ctx, db, c.ID)
				if err != nil {
					return sc, err
				}
				if v.ID != q.VersionID || b.CertificateID == c.ID {
					return sc, conflictf("review the certificate switch again")
				}
				return s.switchScope(ctx, db, b, c, v.ID)
			}
			if q.BindingKind == "" {
				return sc, invalid("name the kind of the binding (and its parameters): an approval to pair pays for that place only")
			}
			sc.PairKind, sc.PairParams = q.BindingKind, q.BindingParams
			sc.Bindings = nil
			if a, aerr := s.Adapters.Get(cn.Adapter); aerr == nil {
				sc.ForcePair = a.Manifest().Capabilities.ReceivesPrivateKey
			}
			if err == nil && sc.ForcePair {
				err = checkKeyReaches(ctx, db, c.ID, cn.ConnectionProfileID, q.BindingKind)
			}
			if err == nil {
				err = s.workerPairScope(ctx, &sc)
			}
			if err == nil && q.FirstDelivery {
				err = s.withFirstDelivery(ctx, db, c, &sc)
			}
		}
		return sc, err
	case approval.ActionRollback, approval.ActionRollbackCompensating:
		if q.DeploymentID != "" {
			sc, _, _, err := s.exactRollbackScope(ctx, q.Action, q.DeploymentID)
			return sc, err
		}
		cn, err := consumer(q.ConsumerID)
		if err != nil {
			return sc, err
		}
		sc, _, err = s.rollbackScope(ctx, db, q.Action, cn, q.BindingID)
		if errors.Is(err, store.ErrNotFound) {
			return sc, invalid("unknown binding of this consumer")
		}
		return sc, err
	case approval.ActionPinChange, approval.ActionCredentialReplace, approval.ActionDeviceReplace:
		p, err := store.GetConnectionProfile(ctx, db, q.ConnectionID)
		if errors.Is(err, store.ErrNotFound) {
			return sc, invalid("unknown connection profile")
		}
		if err != nil {
			return sc, err
		}
		if q.Action == approval.ActionDeviceReplace {
			if q.Device == "" || q.DeviceKey == "" || q.MCPPreview || approval.IsMCP(ctx) {
				return sc, invalid("check the new device in the console and name it with its key")
			}
			return s.deviceReplaceScope(ctx, db, p, q.Device, q.DeviceKey, q.DeviceRoots)
		}
		return s.connectionChangeScope(ctx, db, q.Action, p)
	case approval.ActionDNSTest:
		p, err := store.GetDNSProfile(ctx, db, q.DNSID)
		if errors.Is(err, store.ErrNotFound) {
			return sc, invalid("unknown DNS profile")
		}
		return approval.Scope{Action: q.Action, DNSProfiles: []string{p.ID}}, err
	}
	return sc, invalid("action is not one the gate knows")
}

// WhatApproval says what approval the action would need and whether one covers
// it now. It changes nothing.
func (s *Service) WhatApproval(ctx context.Context, q ApprovalQuestion) (approval.Scope, approval.Need, error) {
	sc, job, err := s.scopeAndRetryJob(ctx, q)
	if err != nil {
		return sc, approval.Need{}, err
	}
	sc.MCPPreview = q.MCPPreview
	db := s.DB.SQL()
	n, err := s.Approvals.Need(ctx, db, sc)
	// A combined reissue and delivery has its own recovery rules.
	delivery := job.Kind == deploy.Kind && job.Params[approval.ReissueDeliveryParam] != approval.ReissueAfter
	if err != nil || (!delivery && job.Kind != deploy.KindRetire) || sc.MCPPreview || approval.IsMCP(ctx) || n.Required == "none" {
		return sc, n, err
	}
	// As in admitRetry, the job's spent grant takes precedence. If it no
	// longer covers the retry, Need has already checked for a new grant.
	original := sc
	if delivery {
		original.Action, original.JobAction, original.Job = sc.JobAction, "", ""
	}
	id, err := s.Approvals.CheckRetry(ctx, db, job, original)
	var parked *engine.Parked
	if errors.As(err, &parked) {
		return sc, n, nil
	}
	if err != nil || id == "" {
		return sc, n, err
	}
	a, err := s.Approvals.Get(ctx, db, id)
	if err != nil {
		return sc, n, err
	}
	if a.Kind != approval.SingleUse || a.State != approval.StateUsed {
		return sc, n, nil
	}
	n.Covering = &a
	work := "removal"
	if delivery {
		work = "job"
	}
	n.Message = "Single-use approval " + a.ID + " covers retries of this " + work + " until " + a.Used.Add(approval.RetryWindow).UTC().Format(time.RFC3339) + "."
	return sc, n, nil
}

// doCreateApproval gives an approval after the caller confirmed the action.
func (s *Service) doCreateApproval(ctx context.Context, actor string, in approval.CreateInput) (approval.Approval, error) {
	in.Reason = strings.TrimSpace(in.Reason)
	return s.Approvals.Create(ctx, actor, in)
}

// doRevokeApproval ends an approval.
func (s *Service) doRevokeApproval(ctx context.Context, actor, id string) error {
	return s.Approvals.Revoke(ctx, actor, id)
}

// ApprovalTTL turns minutes into a lifetime.
func ApprovalTTL(minutes int) time.Duration { return time.Duration(minutes) * time.Minute }

// connectionChangeScope covers the profile and every consumer that uses it.
func (s *Service) connectionChangeScope(ctx context.Context, q store.Querier, action string, p store.ConnectionProfile) (approval.Scope, error) {
	sc := approval.Scope{Action: action, Connection: p.ID}
	all, err := store.ListConsumers(ctx, q)
	if err != nil {
		return sc, err
	}
	for _, c := range all {
		if c.ConnectionProfileID == p.ID {
			sc.Consumers = append(sc.Consumers, c.ID)
		}
	}
	return sc, nil
}
