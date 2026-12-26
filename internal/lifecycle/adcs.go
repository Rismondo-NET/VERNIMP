package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adcs"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type ADCSProfileInput struct {
	Name           string `json:"name"`
	Environment    string `json:"environment"`
	IssuerRootsPEM string `json:"issuerRootsPem"`
	// HostID is one agent, as clients before several agents send it.
	HostID string `json:"hostId"`
	store.ADCSProfile
}

type ADCSRecoveryInput struct {
	Decision  string `json:"decision"`
	RequestID *int32 `json:"requestId,omitempty"`
}

func (a Acting) RecoverADCSRequest(ctx context.Context, jobID string, in ADCSRecoveryInput) (engine.Job, error) {
	var none engine.Job
	if err := a.allow(authz.ForceRenew); err != nil {
		return none, err
	}
	var requestID int32
	switch {
	case in.Decision == "read_back" && in.RequestID != nil && *in.RequestID > 0:
		requestID = *in.RequestID
	case (in.Decision == "resubmit" || in.Decision == "close") && in.RequestID == nil:
	default:
		return none, invalid("enter a positive AD CS request ID for read-back, or choose resubmission. The request of a SCEP or EST device can only be read back or closed")
	}
	if err := a.s.checkRestore(ctx); err != nil {
		return none, err
	}
	j, err := a.s.Engine.Job(ctx, jobID)
	if err != nil {
		return none, err
	}
	h, ok := a.s.issuers().forJob(j).(*adcs.Issuer)
	if !ok {
		return none, conflictf("this job does not use a Windows enrollment agent")
	}
	if in.Decision == "close" {
		return a.closeADCSRequest(ctx, h, j)
	}
	scope, err := a.s.jobScope(ctx, j)
	if err != nil {
		return none, err
	}
	out, err := a.s.Engine.RetryWith(ctx, j.ID, a.who.ID, func(ctx context.Context, tx *sql.Tx, job engine.Job) (string, error) {
		if err := h.Recover(ctx, tx, job, a.who.ID, requestID); err != nil {
			return "", err
		}
		if err := takeReissuePlace(ctx, tx, job); err != nil {
			return "", err
		}
		return a.s.admitRetry(ctx, tx, job, scope, a.who.ID)
	})
	if errors.Is(err, adcs.ErrDeviceOnce) || errors.Is(err, adcs.ErrOtherOrder) {
		return out, conflictf("%v", err)
	}
	if errors.Is(err, adcs.ErrRecoveryUnavailable) || errors.Is(err, adcs.ErrOrderClosed) || errors.Is(err, engine.ErrNotRetryable) {
		return out, conflictf("%v", adcs.ErrRecoveryUnavailable)
	}
	if errors.Is(err, adcs.ErrAgentRevoked) {
		return out, conflictf("%v", err)
	}
	var parked *engine.Parked
	if errors.As(err, &parked) {
		return out, conflictf("%s", parked.Reason)
	}
	return out, err
}

// closeADCSRequest ends the request of a device that stopped without a
// certificate. The registration authority then refuses the device, which can
// ask again.
func (a Acting) closeADCSRequest(ctx context.Context, h *adcs.Issuer, j engine.Job) (engine.Job, error) {
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		job, err := engine.JobIn(ctx, tx, j.ID)
		if err != nil {
			return err
		}
		if err := h.Close(ctx, tx, job, a.who.ID); err != nil {
			return err
		}
		return a.s.Engine.CancelIn(ctx, tx, job.ID, a.who.ID, "an administrator closed the request of the device")
	})
	if errors.Is(err, adcs.ErrNotClosable) {
		return j, conflictf("%v", err)
	}
	if err != nil {
		return j, err
	}
	return a.s.Engine.Job(ctx, j.ID)
}

func (s *Service) adcsRecoveryScope(ctx context.Context, jobID string) (approval.Scope, error) {
	j, err := s.Engine.Job(ctx, jobID)
	if err != nil {
		return approval.Scope{}, err
	}
	h, ok := s.issuers().forJob(j).(*adcs.Issuer)
	if !ok {
		return approval.Scope{}, conflictf("this job does not use a Windows enrollment agent")
	}
	if approval.IsDeviceOrder(j) {
		return approval.Scope{}, conflictf("%v", adcs.ErrDeviceOnce)
	}
	scope, err := h.RecoveryScope(ctx, s.DB.SQL(), j)
	if err == nil {
		err = h.CheckResubmit(ctx, s.DB.SQL(), scope)
	}
	if errors.Is(err, adcs.ErrRecoveryUnavailable) || errors.Is(err, adcs.ErrAgentRevoked) {
		return scope, conflictf("%v", err)
	}
	return scope, err
}

// ADCSDirectoryView is what an agent last read from Active Directory.
type ADCSDirectoryView struct {
	// Supported is false for an agent that cannot read the directory. The CA
	// and the template are then typed.
	Supported bool `json:"supported"`
	// Permission is what the agent reports about certificate requests.
	Permission string          `json:"permission,omitempty"`
	JobID      string          `json:"jobId,omitempty"`
	ReadAt     *time.Time      `json:"readAt,omitempty"`
	Directory  *adcs.Directory `json:"directory,omitempty"`
}

// ReadADCSDirectory queues a read of the CAs and templates that an agent can
// see. It changes nothing.
func (a Acting) ReadADCSDirectory(ctx context.Context, hostID, requestKey string) (engine.Job, bool, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return engine.Job{}, false, err
	}
	if a.s.Workers == nil {
		return engine.Job{}, false, workerchan.ErrUnavailable
	}
	j, created, err := a.s.Workers.SubmitDirectoryRead(ctx, a.s.Engine, hostID, a.who.ID, requestKey)
	if errors.Is(err, workerchan.ErrDirectoryUnsupported) {
		err = conflictf("%v", err)
	} else if errors.Is(err, workerchan.ErrConflict) {
		err = conflictf("detection needs an active Windows agent with a valid identity")
	}
	return j, created, err
}

func (a Acting) ADCSDirectory(ctx context.Context, hostID string) (ADCSDirectoryView, error) {
	var out ADCSDirectoryView
	if err := a.allow(authz.Manage); err != nil {
		return out, err
	}
	h, err := workerchan.GetHost(ctx, a.s.DB.SQL(), hostID)
	if err != nil {
		return out, err
	}
	out.Permission, out.Supported = h.ADCSPermission, h.ADCSPermission != ""
	job, at, raw, err := workerchan.Directory(ctx, a.s.DB.SQL(), hostID)
	if err != nil || raw == nil {
		return out, err
	}
	directory := adcs.ReadDirectory(h.Label(), *raw, h.ADCSPermission == workerchan.ADCSPermissionFile, a.s.Clock.Now())
	for i := range directory.Authorities {
		if ca := &directory.Authorities[i]; ca.RootsPEM != "" {
			if ca.Environment, err = a.s.Environments.IssuingCAEnvironment(ctx, a.s.DB.SQL(), ca.RootsPEM); err != nil {
				return out, err
			}
		}
	}
	at = at.UTC()
	out.JobID, out.ReadAt, out.Directory = job, &at, &directory
	return out, nil
}

// SaveADCSProfile creates or edits the profile without contacting its CA.
func (a Acting) SaveADCSProfile(ctx context.Context, id string, in ADCSProfileInput) (string, error) {
	if err := a.allow(authz.Manage); err != nil {
		return "", err
	}
	if in.Environment == "" {
		in.Environment = store.EnvStaging
	}
	if in.HostID != "" {
		if len(in.HostIDs) != 0 {
			return "", invalid("send either hostIds or hostId")
		}
		in.HostIDs = []string{in.HostID}
	}
	if err := errors.Join(checkName(in.Name), checkEnvironment(in.Environment), adcs.Validate(&in.ADCSProfile)); err != nil {
		return "", invalid("%v", err)
	}
	roots, err := pki.ParseCertificatesPEM([]byte(in.IssuerRootsPEM))
	if err != nil || len(roots) > 8 {
		return "", invalid("supply one to eight PEM trust anchors for the AD CS CA")
	}
	for _, root := range roots {
		if !root.IsCA || root.CheckSignatureFrom(root) != nil {
			return "", invalid("each AD CS trust anchor must be a self-signed CA certificate")
		}
	}
	create := id == ""
	if create {
		id = store.NewID("ca")
	}
	next := store.CAProfile{ID: id, Name: in.Name, Source: store.CASourceADCS, Environment: in.Environment,
		IssuerRootsPEM: string(pki.EncodeCertificatesPEM(roots...)), Created: a.s.Clock.Now()}
	err = a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		present, err := store.ADCSAgents(ctx, tx, id)
		if err != nil {
			return err
		}
		if in.HostID != "" && len(present) > 1 {
			return conflictf("this profile uses several agents. Send all of them as hostIds")
		}
		for _, host := range in.HostIDs {
			h, err := workerchan.GetHost(ctx, tx, host)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			// An agent that is already in the list may be offline or suspended
			// now. That must not block changes to the others.
			if err != nil || (!slices.Contains(present, host) && !h.ReadyForDelivery("windows", a.s.Clock.Now())) {
				return invalid("select active Windows agents in Deliver mode after their first check-in")
			}
			if in.Environment != store.EnvProduction && h.Environment != in.Environment {
				return invalid("each agent must belong to the same non-production environment as the CA")
			}
		}
		if err := a.s.Environments.CheckCAProfile(ctx, tx, next); err != nil {
			if errors.Is(err, authz.ErrEnvironment) {
				env, err := a.s.Environments.IssuingCAEnvironment(ctx, tx, next.IssuerRootsPEM)
				if err != nil {
					return err
				}
				return refusal(invalid, causes.CAEnvironmentRequired, map[string]any{"environment": env})
			}
			return invalid("%v", err)
		}
		var rootsChanged bool
		in.ADCSProfile.HostID = in.HostIDs[0]
		if create {
			if err := profileNameTaken(ctx, tx, "ca_profile", next.Name, store.CreateCAProfile(ctx, tx, next)); err != nil {
				return err
			}
		} else {
			rootsChanged, err = updateADCSProfile(ctx, tx, next, &in.ADCSProfile)
			if err != nil {
				return err
			}
		}
		if err := store.PutADCSProfile(ctx, tx, id, in.ADCSProfile, rootsChanged); err != nil {
			return err
		}
		action := "ca_profile.updated"
		if create {
			action = "ca_profile.created"
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: action, ObjectType: "ca_profile", ObjectID: id,
			Detail: map[string]any{"name": in.Name, "source": store.CASourceADCS, "environment": in.Environment, "worker_hosts": in.HostIDs}})
	})
	if store.IsUnique(err) || errors.Is(err, store.ErrConflict) {
		return "", conflictf("a certificate authority already has this name")
	}
	return id, err
}

func updateADCSProfile(ctx context.Context, tx *sql.Tx, next store.CAProfile, settings *store.ADCSProfile) (bool, error) {
	prev, err := store.GetCAProfile(ctx, tx, next.ID)
	if err != nil {
		return false, err
	}
	if prev.Source != store.CASourceADCS {
		return false, invalid("this CA profile does not use a Windows agent")
	}
	if err := refuseRetired(prev.Name, prev.Retired); err != nil {
		return false, err
	}
	before, err := store.GetADCSProfile(ctx, tx, next.ID)
	if err != nil {
		return false, err
	}
	for _, host := range before.HostIDs {
		if slices.Contains(settings.HostIDs, host) {
			continue
		}
		// Only this agent can say what became of a request it received.
		var open bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM adcs_requests WHERE ca_profile_id=? AND host_id=?
			AND state IN ('submitting','unknown','pending','parked'))`, next.ID, host).Scan(&open); err != nil {
			return false, err
		}
		if open {
			h, err := workerchan.GetHost(ctx, tx, host)
			if err != nil {
				return false, err
			}
			return false, conflictf("agent %s holds an open certificate request of this CA. Finish that request before removing the agent", h.Label())
		}
	}
	var used, issuing bool
	err = tx.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM certificates WHERE ca_profile_id=?1),
		EXISTS(SELECT 1 FROM jobs j JOIN certificates c ON c.id=j.subject_id
			LEFT JOIN adcs_requests r ON r.job_id=j.id
			WHERE (c.ca_profile_id=?1 OR instr(j.params,?1)>0) AND j.subject_type='certificate' AND j.kind='issue'
			AND (j.state IN ('queued','running') OR r.state IN ('submitting','unknown','pending','parked')
			     OR (j.state='needs_attention' AND r.job_id IS NULL)))`,
		next.ID).Scan(&used, &issuing)
	if err != nil {
		return false, err
	}
	// Other agents do not change what the CA signs, and a running request
	// already belongs to one of them.
	onlyAgents := !slices.Equal(before.HostIDs, settings.HostIDs) && prev.Name == next.Name && prev.Environment == next.Environment && prev.IssuerRootsPEM == next.IssuerRootsPEM && sameADCSSettings(before, *settings)
	if issuing && !onlyAgents {
		return false, conflictf("finish the active or parked issuance before editing this profile")
	}
	if used {
		// Approvals that name no agent cover the one chosen with the CA.
		settings.HostID = before.HostID
	}
	if used && (prev.Environment != next.Environment ||
		before.CAConfig != settings.CAConfig || before.Template != settings.Template) {
		return false, conflictf("create a separate AD CS profile to change the CA, template or environment of a profile used by certificates")
	}
	_, err = tx.ExecContext(ctx, `UPDATE ca_profiles SET name=?,environment=?,issuer_roots_pem=? WHERE id=?`,
		next.Name, next.Environment, next.IssuerRootsPEM, next.ID)
	return prev.IssuerRootsPEM != next.IssuerRootsPEM, err
}

// sameADCSSettings compares everything but the agents.
func sameADCSSettings(a, b store.ADCSProfile) bool {
	return a.CAConfig == b.CAConfig && a.Template == b.Template && a.RenewalDays == b.RenewalDays && a.AllowClientAuth == b.AllowClientAuth &&
		slices.Equal(a.AllowedNames, b.AllowedNames) && slices.Equal(a.AllowedSuffixes, b.AllowedSuffixes)
}

// EnrollmentAgent names a Windows agent for a person who reviews an approval.
type EnrollmentAgent struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// nameStandingAgents gives an approval that is going to be written the agents
// the CA has now, and says who they are.
func nameStandingAgents(ctx context.Context, q store.Querier, grant *approval.Approval, caProfileID string) ([]EnrollmentAgent, error) {
	if err := grant.NameAgents(ctx, q, caProfileID); err != nil {
		return nil, err
	}
	return enrollmentAgentNames(ctx, q, grant.EnrollmentAgents())
}

func enrollmentAgentNames(ctx context.Context, q store.Querier, ids []string) ([]EnrollmentAgent, error) {
	var out []EnrollmentAgent
	for _, id := range ids {
		h, err := workerchan.GetHost(ctx, q, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		out = append(out, EnrollmentAgent{ID: id, Name: h.Label()})
	}
	return out, nil
}
