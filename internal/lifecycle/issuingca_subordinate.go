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

func (a Acting) CreateIssuingSubordinate(ctx context.Context, in IssuingCAInput) (string, error) {
	return a.createIssuingCA(ctx, in, store.IssuingSubordinate)
}

func (a Acting) IssuingCACSR(ctx context.Context, id string) ([]byte, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, err
	}
	return a.s.IssuingCA.CSR(ctx, id)
}

func (a Acting) PutIssuingCACertificate(ctx context.Context, id string, in issuingca.SignedCertificate) (IssuingCA, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return IssuingCA{}, err
	}
	s := a.s
	err := s.issuingCATx(ctx, id, func(tx *sql.Tx) error {
		admit := func(target approval.CAActivation) error {
			scope := issuingCAActivationScope(id)
			scope.RequireSingleUse = true
			scope.CAActivation = target
			_, err := s.Approvals.Admit(ctx, tx, scope, a.who.ID, "ca_profile:"+id)
			return err
		}
		changed, err := s.IssuingCA.PutSignedCertificate(ctx, tx, id, in, admit)
		if err != nil || !changed {
			return err
		}
		return s.recordIssuingActivation(ctx, tx, a.who.ID, id, nil)
	})
	switch {
	case errors.Is(err, issuingca.ErrSignedCertificate):
		return IssuingCA{}, invalid("%v", err)
	case errors.Is(err, issuingca.ErrAlreadyActive), errors.Is(err, issuingca.ErrSubordinateOnly), errors.Is(err, issuingca.ErrNoRequest),
		errors.Is(err, issuingca.ErrPreviouslyActive), errors.Is(err, issuingca.ErrPublicationInUse):
		return IssuingCA{}, conflictf("%v", err)
	case err != nil:
		return IssuingCA{}, err
	default:
		return s.issuingCAInfo(ctx, id)
	}
}
