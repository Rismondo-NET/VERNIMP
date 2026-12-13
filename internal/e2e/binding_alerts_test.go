package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestRemovedBindingStopsContributingToLiveAlerts(t *testing.T) {
	for _, mode := range []string{"single", "peer", "upgrade"} {
		t.Run(mode, func(t *testing.T) {
			w, c, admin, auth := twoPlaces(t)
			path := "/api/v1/consumers/" + w.consumerID
			c.must(202, "POST", path+"/deploy", map[string]any{"bindingId": admin})
			w.drive()
			w.expect(w.deployment(), "state", "succeeded")
			// Both places share the same consumer and certificate. Their failed
			// observations remain in history even after one is unpaired.
			w.setEndpoints(auth, endpoint{1, "auth.lab.example.test"})
			w.expect(w.probeBinding(auth), "verified", false)
			w.expect(w.alertFor("not_serving"), "state", "open")
			if mode == "peer" {
				w.setEndpoints(admin, endpoint{2, "fw.lab.example.test"})
				w.expect(w.probeBinding(admin), "verified", false)
			}
			dep := w.deployment()["id"].(string)
			before, err := store.ListObservations(w.ctx, w.app.DB.SQL(), dep)
			if err != nil || len(before) == 0 {
				t.Fatal("missing probe history", err)
			}
			writes := len(w.dev.Writes())
			if mode == "upgrade" {
				// Older versions removed the pairing but left the alert open.
				if err := store.DeleteBinding(w.ctx, w.app.DB.SQL(), auth); err != nil {
					t.Fatal(err)
				}
				w.restart()
			} else {
				c.must(204, "DELETE", path+"/bindings/"+auth, nil)
			}
			if mode == "peer" {
				alert := w.alertFor("not_serving")
				w.expect(alert, "state", "open")
				ev := w.expectCause(alert["cause"], "endpoint_not_observable", "error")
				if ev["bindingId"] != admin || strings.Contains(alert["message"].(string), w.dev.Host+":1 ") {
					t.Fatalf("removed endpoint still shown: %v", alert)
				}
				// A later delivery may report a more specific cause for the
				// remaining service. Startup must not turn it into a new alert.
				const message = "The service is still serving the previous certificate."
				condition := alert["condition"].(string)
				if err := w.app.Audit.RaiseAlertEpisode(w.ctx, w.app.DB.SQL(), "consumer", w.consumerID, condition, message, nil); err != nil {
					t.Fatal(err)
				}
				token, _ := clearState(c, w.consumerID, condition)
				c.must(204, "POST", alertsClear, map[string]any{"tokens": []string{token}})
				w.restart()
				c = w.admin()
				w.expect(w.alertFor("not_serving"), "message", message)
				if current, cleared := clearState(c, w.consumerID, condition); !cleared || current != token {
					t.Fatal("startup changed a surviving alert")
				}
				c.must(204, "DELETE", path+"/bindings/"+admin, nil)
			}
			w.expect(w.alertFor("not_serving"), "state", "closed")
			if err := w.app.Deployer.SettleAlerts(w.ctx, dep, true); err != nil {
				t.Fatal(err)
			}
			w.expect(w.alertFor("not_serving"), "state", "closed")
			after, err := store.ListObservations(w.ctx, w.app.DB.SQL(), dep)
			if err != nil || len(before) != len(after) || len(w.dev.Writes()) != writes {
				t.Fatal("reconciliation changed the device or observation history", err)
			}
		})
	}
}
