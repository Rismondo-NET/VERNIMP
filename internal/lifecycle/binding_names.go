package lifecycle

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// checkPlaceCertificate refuses a pairing with a place that cannot use the
// certificate's key or names.
func checkPlaceCertificate(adapter adapters.Adapter, place adapters.Binding, cert store.Certificate) error {
	if err := checkPlaceCertificateKey(adapter, place, cert); err != nil {
		return err
	}
	return checkPlaceCertificateNames(adapter, place, cert)
}

// PlaceForKeyCheck supplies saved facts to a place that needs them. Both
// reviews and the console use it without contacting the receiving system.
func PlaceForKeyCheck(ctx context.Context, q store.Querier, adapter adapters.Adapter, b store.Binding) (adapters.Binding, error) {
	place := adapters.Binding{Kind: b.Kind, Params: b.Params}
	kind, _ := adapter.Manifest().KindAt(b.Kind, b.Params)
	if kind.KeepsKey == "" {
		return place, nil
	}
	key, err := store.BindingKeyInUse(ctx, q, b)
	place.CurrentKey = key
	return place, err
}

// Check saved pairings while a person can still choose another key.
// A place that cannot use a renewal must not stop it for other places.
func (s *Service) checkBoundKeys(ctx context.Context, q store.Querier, c store.Certificate) error {
	bindings, err := store.ListCertificateBindings(ctx, q, c.ID)
	if err != nil {
		return err
	}
	for _, b := range bindings {
		consumer, err := store.GetConsumer(ctx, q, b.ConsumerID)
		if err != nil {
			return err
		}
		adapter, err := s.Adapters.Get(consumer.Adapter)
		if err != nil {
			return err
		}
		place, err := PlaceForKeyCheck(ctx, q, adapter, b)
		if err != nil {
			return err
		}
		if err := checkPlaceCertificateKey(adapter, place, c); err != nil {
			if authz.VisibleOwner(ctx, consumer.OwnerTeamID) {
				return fmt.Errorf("%w Check the pairing on %s", err, consumer.Name)
			}
			return err
		}
	}
	return nil
}

func checkPlaceCertificateKey(adapter adapters.Adapter, place adapters.Binding, cert store.Certificate) error {
	checker, ok := adapter.(adapters.PlaceKeyCheck)
	if !ok {
		return nil
	}
	if err := checker.CheckPlaceKey(place, pki.KeyPolicy(cert.KeyPolicy)); err != nil {
		why := causes.Of(err)
		problem := invalid("This key cannot be used for %s. %s", adapters.KindName(adapter.Manifest(), place.Kind), cmp.Or(causes.Sentence(why, false), err.Error()))
		return causes.With(problem, why.Code, why.Evidence)
	}
	return nil
}

// checkPlaceCertificateNames refuses a pairing when the adapter says the
// certificate's DNS names cannot serve the place. The names are the ones every
// version of the certificate is issued for; a certificate without names proves
// nothing here, and its leaf is checked again before delivery.
func checkPlaceCertificateNames(adapter adapters.Adapter, place adapters.Binding, cert store.Certificate) error {
	checker, ok := adapter.(adapters.PlaceNameCheck)
	if !ok || len(cert.Names) == 0 {
		return nil
	}
	if err := checker.CheckPlaceNames(place, "", slices.Clone(cert.Names)); err != nil {
		why := causes.Of(err)
		return causes.With(invalid("%v", err), why.Code, why.Evidence)
	}
	return nil
}
