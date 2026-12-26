package lifecycle

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (a Acting) PrepareIssuingRootActivation(ctx context.Context, id string, in issuingca.Renewal) (approval.CAActivation, error) {
	var out approval.CAActivation
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return out, err
	}
	s := a.s
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), id)
	if err != nil {
		return out, err
	}
	kind, err := store.IssuingCAKind(ctx, s.DB.SQL(), id)
	if err != nil {
		return out, err
	}
	if kind != store.IssuingRoot || ca.Environment != store.EnvProduction || in.Fingerprint != "" {
		return out, invalid("prepare activation for a production root and choose the renewal settings before approval")
	}
	var prepared issuingca.PreparedCAKey
	if !in.ReuseKey {
		p, err := s.IssuingCA.Policy(ctx, id)
		if err != nil {
			return out, err
		}
		prepared, err = s.IssuingCA.PrepareCAKey(p.KeyPolicy)
		if err != nil {
			return out, err
		}
	}
	err = s.issuingCATx(ctx, id, func(tx *sql.Tx) error {
		var err error
		out, err = s.IssuingCA.PrepareRootActivation(ctx, tx, id, in, prepared)
		return err
	})
	return out, rootActivationError(err)
}

func rootActivationError(err error) error {
	switch {
	case errors.Is(err, issuingca.ErrRenewalPolicy):
		return invalid("%v", err)
	case errors.Is(err, issuingca.ErrActivationDraft), errors.Is(err, issuingca.ErrRenewalConflict), errors.Is(err, issuingca.ErrDraftMayHaveBeenActive),
		errors.Is(err, issuingca.ErrPublicationInUse):
		return conflictf("%v", err)
	default:
		return err
	}
}

func (a Acting) activateReviewedRoot(ctx context.Context, tx *sql.Tx, id string, in issuingca.Renewal) error {
	s := a.s
	admit := func(target approval.CAActivation) error {
		scope := issuingCAActivationScope(id)
		scope.CAActivation = target
		_, err := s.Approvals.Admit(ctx, tx, scope, a.who.ID, "ca_profile:"+id)
		return err
	}
	if err := s.IssuingCA.ActivatePreparedRoot(ctx, tx, id, in, admit); err != nil {
		return err
	}
	return s.recordIssuingActivation(ctx, tx, a.who.ID, id, map[string]any{"reuse_key": in.ReuseKey})
}

func (s *Service) activationPreview(ctx context.Context, q store.Querier, question ApprovalQuestion) (approval.Scope, error) {
	id := question.CAProfileID
	scope := issuingCAActivationScope(id)
	if err := checkProfilesInUse(ctx, q, id, nil); err != nil {
		return scope, err
	}
	kind, err := store.IssuingCAKind(ctx, q, id)
	if err != nil {
		return scope, err
	}
	if kind == store.IssuingSubordinate {
		scope.RequireSingleUse = true
		if question.SignedCA == nil {
			return scope, invalid("supply the signed certificate and parent chain to review activation")
		}
		scope.CAActivation, err = issuingca.SignedActivationPreview(ctx, q, id, *question.SignedCA)
		if errors.Is(err, issuingca.ErrSignedCertificate) {
			err = invalid("%v", err)
		}
		if errors.Is(err, issuingca.ErrNoRequest) {
			err = conflictf("%v", err)
		}
		return scope, err
	}
	ca, err := store.GetCAProfile(ctx, q, id)
	if err != nil || ca.Environment != store.EnvProduction {
		return scope, err
	}
	scope.CAActivation, err = issuingca.RootActivationPreview(ctx, q, id, question.CAFingerprint)
	return scope, rootActivationError(err)
}
