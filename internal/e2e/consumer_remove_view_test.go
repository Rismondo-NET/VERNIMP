package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
)

// removal reads the remove action of one consumer's detail.
func (w *world) removal(c *client) map[string]any {
	w.t.Helper()
	actions, _ := c.must(200, "GET", "/api/v1/consumers/"+w.consumerID, nil)["actions"].(map[string]any)
	remove, _ := actions["remove"].(map[string]any)
	if remove == nil {
		w.t.Fatalf("the consumer detail has no remove action: %v", actions)
	}
	return remove
}

// The detail of a consumer says whether it can be removed and what holds it,
// as counts, before anyone tries; DELETE still decides.
func TestConsumerDetailShowsRemovalEligibility(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	admin := w.admin()

	held := w.removal(admin)
	if held["allowed"] != false || !strings.Contains(str(held["reason"]), "1 binding") {
		t.Fatalf("removal of a paired consumer: %v", held)
	}
	for _, role := range []string{"viewer", "operator"} {
		if r := w.removal(w.user(role)); r["allowed"] != false || r["reason"] != "Only an administrator can remove a consumer." {
			t.Fatalf("%s sees removal %v", role, r)
		}
	}
	// A list that reuses the consumer detail does not check every row.
	cert := admin.must(200, "GET", "/api/v1/certificates/"+w.certID+"?include=destinations", nil)
	for _, d := range objects(cert["destinations"]) {
		if _, present := d["actions"].(map[string]any)["remove"]; present {
			t.Fatalf("certificate destinations carry a removal check: %v", d["actions"])
		}
	}

	admin.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	if r := w.removal(admin); r["allowed"] != true {
		t.Fatalf("removal of an unused consumer: %v", r)
	}
	admin.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID, nil)
}

func TestConsumerDetailShowsDeliveryHistoryKeepsIt(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	admin := w.admin()
	admin.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	r := w.removal(admin)
	reason := str(r["reason"])
	if r["allowed"] != false || !strings.Contains(reason, "recorded deliver") || !strings.Contains(reason, "pause it instead") || strings.Contains(reason, "binding") {
		t.Fatalf("removal with delivery history: %v", r)
	}
	w.consumerRemovalRefused(admin, "a delivery to it is recorded")
}

// A standing approval stores its scope, not a list of objects. The consumer
// detail stays readable with one present, and still answers about removal.
func TestConsumerDetailReadableWithAStandingApproval(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	admin := w.admin()
	w.standing(admin, 60, "renew")
	// The count is read, not given up on: the binding is what holds it.
	if r := w.removal(admin); r["allowed"] != false || !strings.Contains(str(r["reason"]), "1 binding") {
		t.Fatalf("removal with a binding and a standing approval: %v", r)
	}
}

// A consumer nothing uses can be removed while an unrelated standing approval
// is active: its scope record is no list of objects and names no consumer, so
// neither the detail nor DELETE may fail on it. An active approval that does
// name the consumer still holds it.
func TestUnusedConsumerRemovableBesideAnUnrelatedStandingApproval(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	admin := w.admin()
	w.standing(admin, 60, "renew")
	admin.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)

	// An active single-use approval naming the consumer holds it, in the
	// detail and on DELETE, beside the standing one.
	named := w.singleUse(admin, approval.ActionPair, [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumerID})
	if r := w.removal(admin); r["allowed"] != false || !strings.Contains(str(r["reason"]), "1 active approval") {
		t.Fatalf("removal with an approval naming the consumer: %v", r)
	}
	w.consumerRemovalRefused(admin, "an active approval names it")
	admin.must(200, "POST", "/api/v1/approvals/"+id(w, named)+"/revoke", w.approvalRevokeBody(id(w, named)))

	if r := w.removal(admin); r["allowed"] != true || str(r["reason"]) != "" {
		t.Fatalf("removal of an unused consumer beside a standing approval: %v", r)
	}
	admin.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID, nil)
	admin.must(404, "GET", "/api/v1/consumers/"+w.consumerID, nil)
	// The standing approval is untouched by the removal.
	for _, a := range objects(admin.must(200, "GET", "/api/v1/approvals", nil)["approvals"]) {
		if a["kind"] == "standing" && a["state"] == "revoked" {
			t.Fatalf("removing the consumer revoked the standing approval: %v", a)
		}
	}
}
