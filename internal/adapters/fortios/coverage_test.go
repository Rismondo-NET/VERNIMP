package fortios

import (
	"net/http"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
)

func TestInventoryReviewDoesNotOfferAmbiguousEntries(t *testing.T) {
	const one = `{"name":"branch","cert":"old"}`
	for _, row := range []string{
		`{"name":"branch"}`, `{"name":"branch","cert":""}`, `{"name":"branch","cert":"other"}`,
	} {
		for _, data := range []string{"[" + row + "," + one + "]", "[" + one + "," + row + "]"} {
			read := coverageRead{saml: data, profiles: `[{"name":"profile","server-cert":[{"name":"old"},{}]}]`}
			tg := adapters.Target{BaseURL: "https://device.invalid", HTTP: &http.Client{Transport: read}}
			inv, err := New().Inventory(t.Context(), tg)
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{KindSAMLCert + "?entry=branch", KindInspectionCert + "?entry=profile"} {
				if !inv.Review.PartialSelectors || !inv.Review.UnsupportedKeys[key] || !slices.Contains(inv.Bindings[key], "old") {
					t.Fatalf("lost or actionable ambiguous selection %s for %s", key, data)
				}
			}
		}
	}
}
