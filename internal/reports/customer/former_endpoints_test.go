package customer

import (
	"database/sql"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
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

// M3, M4: a former team's delivery is judged by its addresses at the handover.
// Its own correction before counts; a change by the next owner does not, also
// when the place is removed afterwards. Where the server named an address and
// did not record the plan before, the result is unconfirmed, never the next
// owner's.
func TestFormerDeliveryAddressesAtTheHandover(t *testing.T) {
	right := []store.Endpoint{{Host: "192.0.2.1", Port: 443, SNI: shopName}}
	other := []store.Endpoint{{Host: "192.0.2.3", Port: 443, SNI: shopName}}
	setup := func(t *testing.T) (facts, delivery, string) {
		f := teamHistory(t, "combined", "team_a")
		f.consumer("dev", "team_a")
		v := f.recordedIssue("app", at(1, 1, 0), day(12, 29, 1))
		return f, f.put("place", "app", v, at(1, 9, 0), shopName), v
	}
	replan := func(f facts, d delivery, actor string, when time.Time, binding, plan []store.Endpoint, detail map[string]any) {
		f.clk.Set(when)
		f.tx(func(tx *sql.Tx) error {
			if err := store.SetBindingEndpoints(t.Context(), tx, d.binding, binding); err != nil {
				return err
			}
			if err := store.SetDeploymentBindingEndpoints(t.Context(), tx, d.id, d.binding, plan, false); err != nil {
				return err
			}
			return f.audit.AppendTx(t.Context(), tx, audit.Event{Actor: actor, Action: "binding.endpoints_changed", ObjectType: "binding", ObjectID: d.binding, Detail: detail})
		})
	}
	result := func(t *testing.T, f facts, want string) {
		t.Helper()
		if r := f.november(ScopeTeam, "en"); len(r.Deliveries) != 1 || r.Deliveries[0].Result != want {
			t.Fatalf("want %s: %+v", want, r.Deliveries)
		}
	}
	t.Run("own correction", func(t *testing.T) {
		f, d, v := setup(t)
		wrong := []store.Endpoint{{Host: "192.0.2.9", Port: 443, SNI: shopName}}
		f.exec(`UPDATE deployment_bindings SET endpoints=? WHERE deployment_id=?`, store.JSONString(wrong), d.id)
		f.receipt(at(1, 10, 0), "deployment.state", "deployment", d.id, map[string]any{"to": "succeeded", "stage": "bound"})
		replan(f, d, "test", at(1, 10, 2), right, right, map[string]any{"consumer": "dev", "before": wrong, "after": right})
		f.saw(d, v, at(1, 10, 3))
		f.receipt(at(1, 10, 3), "binding.probed", "binding", d.binding, f.probeDetail(d, v))
		result(t, f, "live")
		f.move("app", "team_a", "team_b", at(1, 10, 10))
		result(t, f, "live")
	})
	handedOver := func(t *testing.T) (facts, delivery) {
		f, d, v := setup(t)
		f.saw(d, v, at(1, 10, 0).Add(-10*time.Millisecond))
		f.receipt(at(1, 10, 0), "deployment.state", "deployment", d.id, map[string]any{"to": "succeeded", "stage": "verified"})
		f.move("app", "team_a", "team_b", at(1, 10, 10))
		result(t, f, "live")
		return f, d
	}
	t.Run("changed, then removed", func(t *testing.T) {
		f, d := handedOver(t)
		replan(f, d, "test", at(2, 1, 0), other, other, map[string]any{"consumer": "dev", "before": right, "after": other})
		f.tx(func(tx *sql.Tx) error { return store.DeleteBinding(t.Context(), tx, d.binding) })
		result(t, f, "live")
	})
	t.Run("named by the server", func(t *testing.T) {
		f, d := handedOver(t)
		replan(f, d, "system", at(2, 1, 0), other, other, map[string]any{"consumer": "dev", "before": []store.Endpoint{}, "after": other, "plan": right})
		result(t, f, "live")
	})
	t.Run("named by the server, plan not recorded", func(t *testing.T) {
		f, d := handedOver(t)
		replan(f, d, "system", at(2, 1, 0), other, other, map[string]any{"consumer": "dev", "before": []store.Endpoint{}, "after": other})
		result(t, f, "unconfirmed")
	})
}
