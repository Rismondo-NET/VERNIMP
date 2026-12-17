package lifecycle

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (a Acting) CachedCAA(ctx context.Context, id string) (acme.CAAObservation, error) {
	if _, err := a.allowOwned(ctx, authz.Read, owned("certificate", id)); err != nil {
		return acme.CAAObservation{}, err
	}
	return a.s.Issuer.CachedCAA(ctx, id)
}

func (a Acting) RefreshCAA(ctx context.Context, id string) (acme.CAAObservation, error) {
	ctx, err := a.allowOwned(ctx, authz.Deploy, owned("certificate", id))
	if err != nil {
		return acme.CAAObservation{}, err
	}
	cert, err := store.GetCertificate(ctx, a.s.DB.SQL(), id)
	if err != nil {
		return acme.CAAObservation{}, err
	}
	if cert.Deleted {
		return acme.CAAObservation{}, errDeleted()
	}
	ca, err := store.GetCAProfile(ctx, a.s.DB.SQL(), cert.CAProfileID)
	if err != nil {
		return acme.CAAObservation{}, err
	}
	return a.s.Issuer.RefreshCAA(ctx, cert, ca)
}

func (a Acting) CheckCAA(ctx context.Context, names []string, caID string) ([]dnscheck.CAAResult, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, err
	}
	var ca store.CAProfile
	if caID != "" {
		var err error
		ca, err = store.GetCAProfile(ctx, a.s.DB.SQL(), caID)
		if err != nil {
			return nil, err
		}
	}
	return a.s.Issuer.CheckCAA(ctx, names, ca), nil
}
