package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
)

// A delivery changes every binding of the consumer and certificate together,
// so the preview of one binding lists all of them, the asked-for one first.
// Observed on the production FortiGate (2026-12-10): the preview of the
// auth-cert binding listed only that change while the delivery changed four.
func TestThePreviewListsEveryBindingTheDeliveryChanges(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	c := w.admin()
	c.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": true})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	if w.versionCount() != 1 || w.hasDeployment() {
		t.Fatalf("want one version and no delivery to the paused consumer\n%s", w.jobs())
	}
	var auth string
	for _, b := range objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"]) {
		if b["kind"] == fortios.KindAuthCert {
			auth = b["id"].(string)
		}
	}
	p := c.must(200, "POST", "/api/v1/consumers/"+w.consumerID+"/preview", map[string]any{"bindingId": auth})
	changes := objects(p["changes"])
	if len(changes) != 2 || changes[0]["what"] != fortios.KindAuthCert || changes[1]["what"] != fortios.KindAdminServerCert {
		t.Fatalf("preview changes: %v", changes)
	}
	notes := strings.Join(stringsOf(p["notes"]), "\n")
	if !strings.Contains(notes, "all 2 bindings") {
		t.Fatalf("preview does not say the bindings change together: %s", notes)
	}
	if ch, _ := p["change"].(map[string]any); ch == nil || ch["what"] != fortios.KindAuthCert {
		t.Fatalf("change is not the asked-for binding's: %v", p["change"])
	}
}

// Review v0.1.4 F1: a binding that already selects the version has no change of
// its own, and the preview must not offer another binding's change in its place.
func TestThePreviewOfABindingThatAlreadyHasTheVersionHasNoChangeOfItsOwn(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	c := w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	c.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": true})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	var admin string
	for _, b := range objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"]) {
		if b["kind"] == fortios.KindAdminServerCert {
			admin = b["id"].(string)
		}
	}
	p := c.must(200, "POST", "/api/v1/consumers/"+w.consumerID+"/preview", map[string]any{"bindingId": admin})
	if p["change"] != nil {
		t.Fatalf("a binding that already selects the version shows a change: %v", p["change"])
	}
	if changes := objects(p["changes"]); len(changes) != 1 || changes[0]["what"] != fortios.KindAuthCert {
		t.Fatalf("the other binding's change is not listed: %v", changes)
	}
}
