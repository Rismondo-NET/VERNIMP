package lifecycle

import (
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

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
