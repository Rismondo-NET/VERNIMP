package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/packetfence"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// firstDelivery adds a place that no live check can see.
func (w *world) firstDelivery(c *client, kind, choice string, params map[string]string) string {
	w.t.Helper()
	w.approvePair(c, w.certID, w.consumerID, kind, params)
	body := map[string]any{"kind": kind, "certificateId": w.certID, "firstDelivery": choice}
	if params != nil {
		body["params"] = params
	}
	return id(w, c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", body))
}

// waitsFor checks the lists and both pages: one state everywhere, and at the
// place who starts its first delivery.
func (w *world) waitsFor(step, binding, by, level, code string) {
	w.t.Helper()
	c := w.admin()
	item := func(list []map[string]any, id string) map[string]any {
		w.t.Helper()
		for _, v := range list {
			if v["id"] == id || v["bindingId"] == id {
				return v
			}
		}
		w.t.Fatalf("%s: %s is not in %v", step, id, list)
		return nil
	}
	certificate := c.must(200, "GET", "/api/v1/certificates/"+w.certID, nil)
	inList := item(objects(c.must(200, "GET", "/api/v1/certificates", nil)["certificates"]), w.certID)
	systemID := item(objects(certificate["places"]), binding)["system"].(map[string]any)["id"].(string)
	systemInList := item(objects(c.must(200, "GET", "/api/v1/systems", nil)["systems"]), systemID)
	system := c.must(200, "GET", "/api/v1/systems/"+systemID, nil)
	for where, v := range map[string]map[string]any{"list of certificates": inList, "certificate": certificate, "list of systems": systemInList, "system": system} {
		if status, _ := v["status"].(map[string]any); status["level"] != level || status["code"] != code {
			w.t.Errorf("%s: %s shows %v, want %s %s", step, where, status, level, code)
		}
	}
	for where, v := range map[string]map[string]any{"certificate": certificate, "system": system} {
		if p := item(objects(v["places"]), binding); p["nextBy"] != by || p["installed"] != "undelivered" {
			w.t.Errorf("%s: the %s says %v by %v, want by %s", step, where, p["installed"], p["nextBy"], by)
		}
	}
	// What stopped is repaired. The rest a person delivers.
	next := inList["next"].(map[string]any)
	if repair := level == "red" && next["kind"] == "repair"; (next["deliver"] == true || repair) != (by == "person") {
		w.t.Errorf("%s: the list of certificates offers %v", step, next)
	}
	if status := systemInList["status"].(map[string]any); status["code"] == "undelivered" {
		if p, _ := systemInList["place"].(map[string]any); p["bindingId"] != binding {
			w.t.Errorf("%s: the list of systems names %v, not the place that waits", step, systemInList["place"])
		}
	} else if systemInList["incident"] == nil {
		w.t.Errorf("%s: the list of systems does not say what waits", step)
	}
}

func TestTheListsSayWhoStartsTheFirstDelivery(t *testing.T) {
	saml := map[string]string{fortios.ParamEntry: fortiosdouble.SAMLEntry}
	for choice, want := range map[string][2]string{"hold": {"person", "amber"}, "automatic": {"vernimp", "grey"}} {
		t.Run(choice, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			c := w.issue()
			w.drive()
			held := w.firstDelivery(c, fortios.KindSAMLCert, choice, saml)
			w.waitsFor("alone", held, want[0], want[1], "undelivered")
			if choice == "automatic" {
				return
			}
			w.bindKindWith(c, fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
			scheduleRenewal(w)
			w.drive()
			w.expect(w.deployment(), "state", "succeeded")
			w.waitsFor("beside a place that is right", held, "person", "amber", "undelivered")
		})
	}
}

// requestedEarlier adds a place the way versions before 0.1.43 left it: its
// first delivery was requested, and nobody was asked what it needs.
func (w *world) requestedEarlier(c *client, kind string, params map[string]string) string {
	w.t.Helper()
	place := w.firstDelivery(c, kind, "hold", params)
	w.exec(`UPDATE bindings SET first_delivery='automatic' WHERE id=?`, place)
	return place
}

// A first delivery that was to start by itself and waits for an approval or for
// the agreement to a loss never starts without a person.
func TestAFirstDeliveryThatWaitsForAPersonSaysSo(t *testing.T) {
	t.Run("approval", func(t *testing.T) {
		w := productionWorld(t, options{noBinding: true})
		w.ca.DisableARI()
		issueForApprovalParking(w)
		place := w.requestedEarlier(w.admin(), fortios.KindSAMLCert, map[string]string{fortios.ParamEntry: fortiosdouble.SAMLEntry})
		scheduleRenewal(w)
		w.expect(consumerAlert(w, "approval_missing"), "state", "open")
		w.waitsFor("no approval", place, "person", "amber", "act")
	})
	t.Run("agreement", func(t *testing.T) {
		w, c, d := packetFenceFixture(t, "lab")
		place := w.requestedEarlier(c, packetfence.KindRADIUS, nil)
		scheduleRenewal(w)
		w.drive()
		if got := w.deploymentFor(w.consumerID); got.FailureCode != "lossy_rollback_acknowledgement_required" || len(d.Writes()) != 0 {
			t.Fatalf("the delivery did not stop for the agreement: %+v\n%s", got, w.jobs())
		}
		w.waitsFor("no agreement", place, "person", "red", "failed")
	})
}
