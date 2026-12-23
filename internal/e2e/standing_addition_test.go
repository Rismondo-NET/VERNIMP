package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
)

func TestStandingAdditionPreservesRenewalWithoutExtendingDelivery(t *testing.T) {
	w := productionWorld(t, options{})
	w.ca.DisableARI()
	c := w.admin()
	grant := w.standing(c, 0, "renew", "deliver", "retry")
	grantID := id(w, grant)
	issueForApprovalParking(w)
	old := w.standingScopeHash(c, w.certID)
	added := w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})

	w.expect(w.approvals(c)[grantID], "state", "active")
	p := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "standing", "certificateId": w.certID})
	prev := p["previous"].(map[string]any)
	w.expect(prev, "id", grantID)
	w.expect(prev, "scopeChanged", false)
	if ids := prev["bindingIds"].([]any); len(ids) != 1 || ids[0] != w.bindingID || len(objects(p["bindings"])) != 2 {
		t.Fatal("preview must distinguish the approved selection from all available bindings")
	}
	c.must(409, "POST", approvals, map[string]any{"kind": "standing", "certificateId": w.certID,
		"scopeHash": old, "bindingIds": []string{w.bindingID}, "actions": []string{"renew"}, "password": adminPassword})
	// Delivery plans include every binding on the same consumer, even when
	// the operator starts from the original one.
	for _, binding := range []string{w.bindingID, added} {
		w.refusedFor(c, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": binding, "versionNumber": 1}, "deliver")
	}
	at, cert := renewalAt(w)
	w.expect(cert, "approvalGap", "deliver")
	w.clk.Set(at.Add(-time.Hour))
	scheduleRenewal(w)
	a := renewalAlert(w, "approval_due")
	if a == nil || !strings.Contains(a["message"].(string), "authentication portal") || strings.Count(a["message"].(string), "delivery to") != 1 {
		t.Fatalf("the forecast should name only the new binding: %v", a)
	}
	w.clk.Set(at)
	scheduleRenewal(w)
	w.expect(w.jobsOfKind("issue")[0], "approvalId", grantID)
	// Stop at the next delivery decision. Pebble uses wall time, so the new
	// leaf can already be due for renewal on our advanced test clock.
	if err := w.driveUntil(func() bool { return w.versionCount() == 2 }); err != nil {
		t.Fatal(err)
	}
	scheduleRenewal(w)
	if len(w.jobsOfKind("deploy")) != 1 || consumerAlert(w, "approval_missing")["state"] != "open" {
		t.Fatalf("renewal should issue without delivering to the enlarged group\n%s", w.jobs())
	}
}

func TestStandingAdditionPreservesOriginalScopeAndHoldsAfterRemoval(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	grantID := id(w, w.standing(c, 60, "renew", "deliver"))
	add := func() string {
		return w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	}
	added := add()
	c.must(200, "POST", approvals+"/"+grantID+"/confirm", map[string]any{"removeEndDate": true, "password": adminPassword})
	if n := w.count(`SELECT COUNT(*) FROM audit_log l JOIN approvals a ON a.id=l.object_id
		WHERE l.action='approval.pairing_excluded' AND l.object_id=? AND json_extract(l.detail,'$.excluded_binding')=?
		AND json_extract(l.detail,'$.previous_scope')=json_extract(a.objects,'$.scope')
		AND json_extract(l.detail,'$.pairing_check')=json_extract(a.objects,'$.pairingCheck')`, grantID, added); n != 1 {
		t.Fatalf("expected one audit record preserving original and current pairing checksums, got %d", n)
	}
	w.expect(w.approvals(c)[grantID], "state", "active")
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+added, nil)
	w.expect(w.approvals(c)[grantID], "state", "scope_changed")
	add()
	w.expect(w.approvals(c)[grantID], "state", "scope_changed")
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.pairing_excluded' AND object_id=?`, grantID); n != 1 {
		t.Fatal("a later addition must not refresh an already mismatched grant")
	}
}

func TestStandingAdditionRequiresAnExactPriorSnapshot(t *testing.T) {
	for _, tt := range []struct{ name, mutation, expected string }{
		{"identity changed", `UPDATE certificates SET name='changed'`, "scope_changed"},
		{"legacy grant", `UPDATE approvals SET objects='[]' WHERE kind='standing'`, "active"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := productionWorld(t, options{})
			c := w.admin()
			grantID := id(w, w.standing(c, 60, "renew", "deliver"))
			w.exec(tt.mutation)
			w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
			w.expect(w.approvals(c)[grantID], "state", tt.expected)
			if w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.pairing_excluded' AND object_id=?`, grantID) != 0 {
				t.Fatal("a pre-existing scope change or missing snapshot must not be accepted by pairing")
			}
			if tt.name == "legacy grant" && w.count(`SELECT COUNT(*) FROM approvals WHERE id=? AND objects='[]'`, grantID) != 1 {
				t.Fatal("legacy approval was rewritten without confirmation")
			}
		})
	}
}

func TestStandingAdditionKeepsOriginalSnapshotAcrossRepeatedPairings(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	grant := w.standingFor(c, 60, nil, "renew")
	grantID := id(w, grant)
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	current := w.approvals(c)[grantID]
	w.expect(current, "expiresAt", grant["expiresAt"])
	w.expect(current, "state", "active")
	if w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.pairing_excluded' AND object_id=?`, grantID) != 2 {
		t.Fatal("expected an audit record for each addition")
	}
	w.exec(`UPDATE approvals SET objects=json_set(objects,'$.scope','changed') WHERE id=?`, grantID)
	w.expect(w.approvals(c)[grantID], "state", "scope_changed")
}

func TestStandingAdditionRollsBackPairingIfAuditFails(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	grant := id(w, w.standing(c, 60, "renew", "deliver"))
	pair := id(w, w.approvePair(c, w.certID, w.consumerID, fortios.KindAuthCert, nil))
	w.exec(`CREATE TRIGGER refuse_pairing_audit BEFORE INSERT ON audit_log WHEN NEW.action='approval.pairing_excluded'
		BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
	request := map[string]any{"certificateId": w.certID, "kind": fortios.KindAuthCert,
		"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.AuthPort, "sni": "auth.lab.example.test"}}}
	c.must(500, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", request)
	list := w.approvals(c)
	w.expect(list[grant], "state", "active")
	w.expect(list[pair], "state", "active")
	if w.count(`SELECT COUNT(*) FROM bindings WHERE certificate_id=?`, w.certID) != 1 {
		t.Fatal("unaudited binding survived failed pairing")
	}
}
