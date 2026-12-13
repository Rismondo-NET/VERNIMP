package lifecycle

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/adcs"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type ADCSProfileInput struct {
	Name           string `json:"name"`
	Environment    string `json:"environment"`
	IssuerRootsPEM string `json:"issuerRootsPem"`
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
	case in.Decision == "resubmit" && in.RequestID == nil:
	default:
		return none, invalid("enter a positive AD CS request ID for read-back, or choose resubmission")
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
	scope, err := a.s.jobScope(ctx, j)
	if err != nil {
		return none, err
	}
	out, err := a.s.Engine.RetryWith(ctx, j.ID, a.who.ID, func(ctx context.Context, tx *sql.Tx, job engine.Job) (string, error) {
		if err := h.Recover(ctx, tx, job, a.who.ID, requestID); err != nil {
			return "", err
		}
		return a.s.admitRetry(ctx, tx, job, scope, a.who.ID)
	})
	if errors.Is(err, adcs.ErrRecoveryUnavailable) || errors.Is(err, engine.ErrNotRetryable) {
		return out, conflictf("%v", adcs.ErrRecoveryUnavailable)
	}
	var parked *engine.Parked
	if errors.As(err, &parked) {
		return out, conflictf("%s", parked.Reason)
	}
	return out, err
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
	scope, err := h.RecoveryScope(ctx, s.DB.SQL(), j)
	if errors.Is(err, adcs.ErrRecoveryUnavailable) {
		return scope, conflictf("%v", err)
	}
	return scope, err
}

// SaveADCSProfile creates or edits the profile without contacting its CA.
func (a Acting) SaveADCSProfile(ctx context.Context, id string, in ADCSProfileInput) (string, error) {
	if err := a.allow(authz.Manage); err != nil {
		return "", err
	}
	if in.Environment == "" {
		in.Environment = store.EnvStaging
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
		h, err := workerchan.GetHost(ctx, tx, in.HostID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !h.ReadyForDelivery("windows", a.s.Clock.Now())) {
			return invalid("select an active Windows agent in Deliver mode after its first check-in")
		}
		if err != nil {
			return err
		}
		if in.Environment != store.EnvProduction && h.Environment != in.Environment {
			return invalid("the enrolled agent must belong to the same non-production environment as the CA")
		}
		if err := a.s.Environments.CheckCAProfile(ctx, tx, next); err != nil {
			return invalid("%v", err)
		}
		var rootsChanged bool
		if create {
			if err := store.CreateCAProfile(ctx, tx, next); err != nil {
				return err
			}
		} else {
			rootsChanged, err = updateADCSProfile(ctx, tx, next, in.ADCSProfile)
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
			Detail: map[string]any{"name": in.Name, "source": store.CASourceADCS, "environment": in.Environment, "worker_host": in.HostID}})
	})
	if store.IsUnique(err) || errors.Is(err, store.ErrConflict) {
		return "", conflictf("a certificate authority already has this name")
	}
	return id, err
}

func updateADCSProfile(ctx context.Context, tx *sql.Tx, next store.CAProfile, settings store.ADCSProfile) (bool, error) {
	prev, err := store.GetCAProfile(ctx, tx, next.ID)
	if err != nil {
		return false, err
	}
	if prev.Source != store.CASourceADCS {
		return false, invalid("this CA profile does not use a Windows agent")
	}
	before, err := store.GetADCSProfile(ctx, tx, next.ID)
	if err != nil {
		return false, err
	}
	var used, issuing bool
	err = tx.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM certificates WHERE ca_profile_id=?),
		EXISTS(SELECT 1 FROM jobs j JOIN certificates c ON c.id=j.subject_id
			LEFT JOIN adcs_requests r ON r.job_id=j.id
			WHERE c.ca_profile_id=? AND j.subject_type='certificate' AND j.kind='issue'
			AND (j.state IN ('queued','running') OR r.state IN ('submitting','unknown','pending','parked')
			     OR (j.state='needs_attention' AND r.job_id IS NULL)))`,
		next.ID, next.ID).Scan(&used, &issuing)
	if err != nil {
		return false, err
	}
	if issuing {
		return false, conflictf("finish the active or parked issuance before editing this profile")
	}
	if used && (prev.Environment != next.Environment || before.HostID != settings.HostID ||
		before.CAConfig != settings.CAConfig || before.Template != settings.Template) {
		return false, conflictf("create a separate AD CS profile to change the CA, template, agent or environment of a profile used by certificates")
	}
	_, err = tx.ExecContext(ctx, `UPDATE ca_profiles SET name=?,environment=?,issuer_roots_pem=? WHERE id=?`,
		next.Name, next.Environment, next.IssuerRootsPEM, next.ID)
	return prev.IssuerRootsPEM != next.IssuerRootsPEM, err
}
