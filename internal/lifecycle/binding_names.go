package lifecycle

import (
	"cmp"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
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

func checkPlaceCertificateKey(adapter adapters.Adapter, place adapters.Binding, cert store.Certificate) error {
	checker, ok := adapter.(adapters.PlaceKeyCheck)
	if !ok {
		return nil
	}
	if err := checker.CheckPlaceKey(place, pki.KeyPolicy(cert.KeyPolicy)); err != nil {
		why := causes.Of(err)
		return causes.With(invalid("%s", cmp.Or(causes.Sentence(why, false), err.Error())), why.Code, why.Evidence)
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
