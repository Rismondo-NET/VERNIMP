package approval

import (
	"context"
	"errors"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ManualDeliveryScope adds trust evidence to the same approval scope used by
// previews, admission, and the gate before outbound work.
func (s *Service) ManualDeliveryScope(ctx context.Context, q store.Querier, sc Scope, versionID string) (Scope, error) {
	if sc.Action == ActionDeliver {
		// A consumer-wide grant from before a switch must never pay for
		// delivery to its new destination, even after the initial hold ends.
		switches, err := store.BindingSwitches(ctx, q, sc.Consumer, sc.Certificate)
		if err != nil {
			return sc, err
		}
		sc.SwitchedBindings = nil
		for id := range switches {
			sc.SwitchedBindings = append(sc.SwitchedBindings, id)
		}
		slices.Sort(sc.SwitchedBindings)
	}
	ca, err := store.GetCAProfile(ctx, q, sc.CAProfile)
	if err != nil || ca.Source != store.CASourceManual {
		return sc, err
	}
	var v store.Version
	if versionID == "" {
		v, err = store.LatestVersion(ctx, q, sc.Certificate)
		if errors.Is(err, store.ErrNotFound) {
			return sc, nil // a preview can precede the first signed version
		}
	} else {
		v, err = store.GetVersion(ctx, q, versionID)
	}
	if err != nil {
		return sc, err
	}
	if v.CertificateID != sc.Certificate {
		return sc, store.ErrNotFound
	}
	cert, err := store.GetCertificate(ctx, q, sc.Certificate)
	if err != nil {
		return sc, err
	}
	env, err := s.Environments.ManualVersionEnvironment(ctx, q, v)
	if err != nil {
		return sc, err
	}
	sc.CAProduction = sc.CAProduction || env != cert.Environment
	trust, err := store.GetManualVersionTrust(ctx, q, v.ID)
	if err != nil {
		return sc, err
	}
	trusted := env == cert.Environment && (trust.ChainTrust == store.ManualTrustSystem || trust.ChainTrust == store.ManualTrustEnvironment)
	sc.RequireSingleUse = sc.RequireSingleUse || (!trusted && !trust.UntrustedAcknowledged)
	return sc, nil
}
