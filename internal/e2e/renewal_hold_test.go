package e2e_test

import (
	"strings"
	"testing"
)

// While an order, a delivery or a roll back of a certificate is open, Renew now
// is off with its reason, and the server refuses the renewal for the same one.
func TestRenewNowWaitsForOpenWork(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	page := "/api/v1/certificates/" + w.certID
	consumer := "/api/v1/consumers/" + w.consumerID
	scope := [][2]string{{"certificate", w.certID}, {"consumer", w.consumerID}}
	binding := map[string]any{"bindingId": w.bindingID}
	open := func() {
		t.Helper()
		w.expect(w.get(page)["actions"].(map[string]any)["forceRenew"].(map[string]any), "allowed", true)
	}
	held := func(body any, reason string) {
		t.Helper()
		actions := w.get(page)["actions"].(map[string]any)
		renew := actions["forceRenew"].(map[string]any)
		w.expect(renew, "allowed", false)
		w.expect(renew, "reason", reason)
		w.expect(actions["retryOrder"].(map[string]any), "allowed", true)
		if said := str(c.must(409, "POST", page+"/force-renew", body)["error"]); !strings.HasSuffix(said, ": "+reason) {
			t.Errorf("the server says %q, the button %q", said, reason)
		}
	}

	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", page+"/issue", nil)
	w.drive()
	open()
	w.singleUse(c, "deliver", scope...)
	c.must(202, "POST", consumer+"/deploy", binding)
	preview := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "reissue_deliver", "certificateId": w.certID})
	grant := w.approve(c, map[string]any{"kind": "single_use", "action": "reissue_deliver", "objects": preview["named"]})
	renewal := map[string]any{"delivery": "after_reissue", "approvalId": grant["id"]}
	held(renewal, "Version 1 is being delivered. Renew when that has ended, or stop the delivery first.")
	w.drive()
	w.expect(w.deployment(), "stage", "verified")

	// The refused renewal has not used up the approval.
	open()
	c.must(202, "POST", page+"/force-renew", renewal)
	held(nil, "An order is already in progress.")
	w.drive()
	w.expect(w.deployment(), "versionNumber", float64(2))
	w.expect(w.deployment(), "stage", "verified")

	open()
	back := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "rollback", "consumerId": w.consumerID, "bindingId": w.bindingID})
	w.singleUse(c, "rollback", refsOf(back["named"])...)
	c.must(202, "POST", consumer+"/rollback", binding)
	held(nil, "Version 2 is being rolled back. Renew when that has ended.")
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	open()
}
