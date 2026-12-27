package customer

import (
	"database/sql"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// F211: after the handover the next owner adds an address to the place, and
// after the clock went back its first check has a time inside the former
// delivery. What the former team reads stays as it was, CSV included, and the
// delivery's own proof still counts.
func TestFormerDeliveryKeepsItsAddresses(t *testing.T) {
	for _, role := range []string{"combined", "tenant"} {
		for _, test := range []struct {
			name, stage, result string
			own                 bool
		}{
			{"seen", "verified", "live", true},
			{"nothing seen", "bound", "unconfirmed", false},
		} {
			t.Run(role+"/"+test.name, func(t *testing.T) {
				f := teamHistory(t, role, "team_a")
				f.consumer("dev", "team_a")
				v := f.recordedIssue("app", at(1, 1, 0), day(12, 29, 1))
				state := at(1, 10, 0)
				d := f.put("place", "app", v, at(1, 9, 0), shopName)
				if test.own {
					f.saw(d, v, state.Add(-10*time.Millisecond))
				}
				f.receipt(state, "deployment.state", "deployment", d.id, map[string]any{"to": "succeeded", "stage": test.stage})
				f.move("app", "team_a", "team_b", at(1, 10, 10))
				before := f.november(ScopeTeam, "en")
				if len(before.Deliveries) != 1 || before.Deliveries[0].Result != test.result {
					t.Fatalf("before the change: %+v", before.Deliveries)
				}
				want := outputs(t, before)

				// The next owner adds an address, as the console does.
				added := store.Endpoint{Host: "192.0.2.2", Port: 443, SNI: shopName}
				after := append(append([]store.Endpoint{}, d.endpoints...), added)
				f.tx(func(tx *sql.Tx) error {
					if err := store.SetBindingEndpoints(t.Context(), tx, d.binding, after); err != nil {
						return err
					}
					return store.SetDeploymentBindingEndpoints(t.Context(), tx, d.id, d.binding, after, false)
				})
				f.receipt(at(2, 1, 0), "binding.endpoints_changed", "binding", d.binding, map[string]any{"consumer": "dev", "before": d.endpoints, "after": after})
				want.compare(t, outputs(t, f.november(ScopeTeam, "en")))

				// Its first check of the new address, dated inside the former delivery.
				next := d
				next.endpoints = []store.Endpoint{added}
				f.clk.StepBack(40 * 24 * time.Hour)
				f.saw(next, v, state.Add(-5*time.Minute))
				want.compare(t, outputs(t, f.november(ScopeTeam, "en")))
			})
		}
	}
}
