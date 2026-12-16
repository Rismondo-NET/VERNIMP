package e2e_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
)

func TestPreviewReviewsRemainingUsesBeforeAndAfterDelivery(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{})
	w.issue()
	w.drive()
	first := w.dev.Bound()
	w.dev.AddSAMLEntry("branch office", first)
	w.dev.AddSAMLEntry("unsupported/entry", first)
	w.dev.AddUnmanagedReference(first, "vpn.ipsec", "phase1-interface", "certificate", "test-tunnel")
	w.renew()
	preview := func(c *client) map[string]any {
		t.Helper()
		before := len(w.dev.Writes())
		p := c.must(200, "POST", "/api/v1/consumers/"+w.consumerID+"/preview", map[string]any{"bindingId": w.bindingID})
		if len(w.dev.Writes()) != before {
			t.Fatal("preview changed the device")
		}
		return p
	}
	check := func(replaced bool) {
		t.Helper()
		p := preview(w.admin())
		coverage, ok := p["coverage"].(map[string]any)
		uses := objects(coverage["objects"])
		// The usage report omits the admin listener from the first object
		// until the listener switches and its reference count drops.
		report := "read"
		if replaced {
			report = "incomplete"
		}
		if !ok || len(uses) != 1 || uses[0]["object"] != first || uses[0]["replaced"] != replaced || uses[0]["report"] != report ||
			coverage["truncated"] != false || coverage["partialSelectors"] != false {
			t.Fatalf("unexpected coverage %v", coverage)
		}
		if got := fmt.Sprint(uses[0]["bindings"]); got != "["+fortios.KindSAMLCert+"?entry=branch+office]" {
			t.Fatalf("should only suggest the supported SAML entry: %s", got)
		}
		rows := objects(uses[0]["uses"])
		if replaced {
			if len(rows) != 2 || rows[0]["state"] != "replaced" || rows[0]["key"] != fortios.KindAdminServerCert ||
				rows[0]["consumerId"] != w.consumerID || rows[0]["bindingId"] != w.bindingID {
				t.Fatalf("missing planned replacement %v", rows)
			}
			rows = rows[1:]
		}
		if len(rows) != 1 || rows[0]["state"] != "unpaired" || rows[0]["key"] != fortios.KindSAMLCert+"?entry=branch+office" ||
			rows[0]["bindingId"] != nil || rows[0]["consumerId"] != nil {
			t.Fatalf("unexpected binding suggestion %v", rows)
		}
		other := fmt.Sprint(uses[0]["other"])
		if !strings.Contains(other, "unsupported%2Fentry") || !strings.Contains(other, "test-tunnel") || strings.Contains(other, fortios.KindAdminServerCert) {
			t.Fatalf("unexplained references %s", other)
		}
	}
	check(true)
	operator := w.user("operator")
	if p := preview(operator); p["coverage"] != nil || strings.Contains(fmt.Sprint(p), "branch+office") {
		t.Fatal("device-wide coverage was exposed outside administrator preview")
	}
	w.drive()
	if w.dev.Bound() == first || w.dev.SAMLCert("branch office") != first {
		t.Fatal("renewal must change only the configured admin listener")
	}
	check(false)

	// A second consumer can own the same place on this connection. The
	// original delivery must link to the owner instead of proposing a pair.
	c := w.admin()
	other := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "branch", "adapter": fortios.Type, "connectionProfileId": w.connID, "environment": "lab"}))
	params := map[string]string{fortios.ParamEntry: "branch office"}
	w.approvePair(c, w.certID, other, fortios.KindSAMLCert, params)
	paired := id(w, c.must(201, "POST", "/api/v1/consumers/"+other+"/bindings", map[string]any{
		"certificateId": w.certID, "kind": fortios.KindSAMLCert, "params": params, "endpoints": []any{}}))
	result := preview(c)["coverage"].(map[string]any)
	rows := objects(objects(result["objects"])[0]["uses"])
	if len(rows) != 1 || rows[0]["state"] != "paired" || rows[0]["bindingId"] != paired || rows[0]["consumerId"] != other {
		t.Fatalf("wrong owner on shared connection %v", rows)
	}
	if p := preview(operator); p["coverage"] != nil || strings.Contains(fmt.Sprint(p), paired) {
		t.Fatal("operator saw another consumer's binding")
	}
}
