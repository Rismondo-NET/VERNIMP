package f5

import (
	"slices"
	"testing"
)

func TestF5InventoryNamesTheCertificate(t *testing.T) {
	a, _, tg, b := target(t)
	inv, err := a.Inventory(t.Context(), tg)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range inv.Objects {
		if slices.Contains(inv.Bindings[b.Key()], o.Name) && len(o.DNSNames) != 0 {
			return
		}
	}
	t.Fatalf("the certificate at %s has no DNS names: %+v", b.Key(), inv)
}
