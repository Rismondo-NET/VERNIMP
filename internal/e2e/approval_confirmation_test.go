package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func typedName(name string) map[string]string { return map[string]string{"typedName": name} }

func (w *world) approvalRevokeBody(id string) map[string]string {
	w.t.Helper()
	a := w.approvals(w.admin())[id]
	name, ok := a["revokeName"].(string)
	if !ok || name == "" {
		w.t.Fatalf("approval %s has no revocation name", id)
	}
	return typedName(name)
}

func (w *world) revocationBody(v store.Version, reason int) map[string]any {
	w.t.Helper()
	c, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), v.CertificateID)
	if err != nil {
		w.t.Fatal(err)
	}
	return map[string]any{"versionId": v.ID, "reasonCode": reason, "typedName": c.Name}
}

func TestStandingReplacementNeedsAConfirmedReview(t *testing.T) {
	for _, scenario := range []string{"dated approval", "disabled approver", "demoted approver"} {
		t.Run(scenario, func(t *testing.T) {
			w := productionWorld(t, options{noBinding: true})
			c := w.admin()
			request := map[string]any{"kind": "standing", "certificateId": w.certID, "scopeHash": w.standingScopeHash(c, w.certID), "actions": []string{"renew"}}
			var previous string
			if scenario == "dated approval" {
				previous = id(w, w.standingFor(c, 60, nil, "renew"))
			} else {
				other := w.user("admin")
				previous = id(w, other.must(201, "POST", approvals, with(request, "password", userPassword)))
				beforeChange := with(request, "scopeHash", w.standingScopeHash(c, w.certID))
				path := users + "/" + w.userID("admin-user")
				if scenario == "demoted approver" {
					c.must(200, "POST", path+"/role", confirmed(map[string]any{"role": "operator"}))
				} else {
					c.must(200, "POST", path+"/disable", confirmed(nil))
				}
				c.must(409, "POST", approvals, beforeChange)
				w.singleUse(c, "force_renew", [2]string{"certificate", w.certID})
			}
			// A preview taken before the prior grant existed cannot replace it.
			c.must(409, "POST", approvals, request)
			preview := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "standing", "certificateId": w.certID})
			if scenario != "dated approval" {
				w.expect(preview["previous"].(map[string]any), "approverDisabled", true)
			}
			request["scopeHash"] = preview["scopeHash"]
			w.askAgain("always")
			c.must(400, "POST", approvals, request)
			w.expect(w.approvals(c)[previous], "state", "active")
			w.askAgain("1h")
			replacement := c.must(201, "POST", approvals, request)
			w.expect(replacement, "expiresAt", nil)
			w.expect(w.approvals(c)[previous], "supersededBy", replacement["id"])
			if w.approverAlerts()[previous] != nil {
				t.Fatal("replacement left the prior grant's alert open")
			}
			if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.created' AND object_id=?
				AND json_extract(detail,'$.authentication')='password' AND json_extract(detail,'$.authentication_reused')=1`, id(w, replacement)); n != 1 {
				t.Fatal("the replacement approval does not say how it was confirmed")
			}
		})
	}
}

func TestStandingCreationRefusesChangedPreviewScope(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	previewRequest := map[string]any{"action": "standing", "certificateId": w.certID}
	before := c.must(200, "POST", approvals+"/preview", previewRequest)
	w.bind(nil)
	c.must(400, "POST", approvals, map[string]any{"kind": "standing", "certificateId": w.certID, "actions": []string{"renew"}, "password": adminPassword})
	request := map[string]any{"kind": "standing", "certificateId": w.certID, "actions": []string{"renew", "deliver"},
		"scopeHash": before["scopeHash"], "password": adminPassword}
	c.must(409, "POST", approvals, request)
	for _, grant := range w.approvals(c) {
		if grant["kind"] == "standing" {
			t.Fatal("the stale preview created a standing approval")
		}
	}
	after := c.must(200, "POST", approvals+"/preview", previewRequest)
	if after["scopeHash"] == nil || after["scopeHash"] == before["scopeHash"] {
		t.Fatal("the new binding did not change the previewed scope")
	}
	request["scopeHash"] = after["scopeHash"]
	request["bindingIds"] = []string{w.bindingID}
	c.must(201, "POST", approvals, request)
}
