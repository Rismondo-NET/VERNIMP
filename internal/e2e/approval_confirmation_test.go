package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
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

func TestLocalApprovalWindowAllowsMultipleApprovalsInOneSessionForTenMinutes(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	makeApproval := map[string]any{"kind": "single_use", "action": "force_renew", "objects": []map[string]string{{"type": "certificate", "id": w.certID}}}
	c.must(400, "POST", approvals, makeApproval)
	first := c.must(201, "POST", approvals, with(makeApproval, "password", adminPassword))
	w.clk.Advance(9 * time.Minute)
	second := c.must(201, "POST", approvals, with(makeApproval, "action", "issue"))
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.created' AND object_id=? AND json_extract(detail,'$.authentication')='password' AND json_extract(detail,'$.authentication_reused')=0`, id(w, first)); n != 1 {
		t.Fatal("the first approval lacks its fresh password audit evidence")
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.created' AND object_id=? AND json_extract(detail,'$.authentication')='password' AND json_extract(detail,'$.authentication_reused')=1 AND json_type(detail,'$.authenticated_ms')='integer'`, id(w, second)); n != 1 {
		t.Fatal("the second approval lacks its reused confirmation audit evidence")
	}
	other := w.newClient()
	other.signIn("admin", adminPassword)
	other.must(400, "POST", approvals, makeApproval)
	w.clk.Advance(time.Minute)
	c.must(400, "POST", approvals, makeApproval)

	c.must(201, "POST", approvals, with(makeApproval, "password", adminPassword))
	grant := w.standingFor(c, 60, nil, "renew")
	path := approvals + "/" + id(w, grant) + "/confirm"
	c.must(400, "POST", path, map[string]any{"removeEndDate": true})
	c.must(200, "POST", path, map[string]any{"removeEndDate": true, "password": adminPassword})
	c.must(204, "DELETE", "/api/v1/session", nil)
	c.signIn("admin", adminPassword)
	c.must(400, "POST", approvals, makeApproval)
}

func TestNonApprovalConfirmationDoesNotOpenApprovalWindow(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	other := w.user("admin")
	grant := id(w, other.must(201, "POST", approvals, map[string]any{
		"kind": "standing", "certificateId": w.certID, "scopeHash": w.standingScopeHash(other, w.certID), "actions": []string{"renew"}, "password": userPassword,
	}))
	c.must(200, "POST", users+"/"+w.userID("admin-user")+"/disable", confirmed(nil))
	if c.must(200, "GET", "/api/v1/session", nil)["recentConfirmation"] != nil {
		t.Fatal("an administrative confirmation opened the approval window")
	}
	makeApproval := map[string]any{"kind": "single_use", "action": "force_renew", "objects": []map[string]string{{"type": "certificate", "id": w.certID}}}
	c.must(400, "POST", approvals, makeApproval)
	c.must(201, "POST", approvals, with(makeApproval, "password", adminPassword))
	path := approvals + "/" + grant + "/confirm"
	c.must(400, "POST", path, map[string]any{})
	c.must(200, "POST", path, map[string]string{"password": adminPassword})
}

func TestStandingReplacementRequiresFreshAuthentication(t *testing.T) {
	for _, scenario := range []string{"dated approval", "disabled approver", "demoted approver"} {
		t.Run(scenario, func(t *testing.T) {
			w := productionWorld(t, options{noBinding: true})
			c := w.newClient()
			session := c.must(200, "POST", "/api/v1/session", map[string]any{
				"username": "admin", "password": adminPassword, "renewalConfirm": true})
			c.csrf = session["csrfToken"].(string)
			w.expect(session, "renewalConfirm", true)
			request := map[string]any{"kind": "standing", "certificateId": w.certID, "scopeHash": w.standingScopeHash(c, w.certID), "actions": []string{"renew"}}
			var previous string
			guard := map[string]any{}
			if scenario == "dated approval" {
				previous = id(w, w.standingFor(c, 60, nil, "renew"))
				guard["removeEndDate"] = true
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
				c.must(409, "POST", approvals, with(beforeChange, "confirmWithSession", true))
				w.singleUse(c, "force_renew", [2]string{"certificate", w.certID})
			}
			if c.must(200, "GET", "/api/v1/session", nil)["recentConfirmation"] == nil {
				t.Fatal("the test requires an active confirmation window")
			}
			c.must(400, "POST", approvals+"/"+previous+"/confirm", guard)
			// A preview taken before the prior grant existed cannot replace it.
			c.must(409, "POST", approvals, request)
			preview := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "standing", "certificateId": w.certID})
			if scenario != "dated approval" {
				w.expect(preview["previous"].(map[string]any), "approverDisabled", true)
			}
			request["scopeHash"] = preview["scopeHash"]
			c.must(400, "POST", approvals, request)
			c.must(400, "POST", approvals, with(request, "confirmWithSession", true))
			w.expect(w.approvals(c)[previous], "state", "active")
			replacement := c.must(201, "POST", approvals, with(request, "password", adminPassword))
			w.expect(replacement, "expiresAt", nil)
			w.expect(w.approvals(c)[previous], "supersededBy", replacement["id"])
			if w.approverAlerts()[previous] != nil {
				t.Fatal("replacement left the prior grant's alert open")
			}
			if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.created' AND object_id=?
				AND json_extract(detail,'$.authentication')='password' AND json_extract(detail,'$.authentication_reused')=0`, id(w, replacement)); n != 1 {
				t.Fatal("the replacement approval did not record fresh authentication")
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

func TestRoleChangeClearsRecentConfirmationAndTypedNameRulesAreShared(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	makeApproval := map[string]any{"kind": "single_use", "action": "force_renew", "objects": []map[string]string{{"type": "certificate", "id": w.certID}}}
	a := c.must(201, "POST", approvals, with(makeApproval, "password", adminPassword))
	rules := c.must(200, "GET", "/api/v1/session", nil)["confirmationRules"].(map[string]any)
	w.expect(rules["revoke"].(map[string]any), "typedName", true)
	w.expect(rules["export_key"].(map[string]any), "fresh", true)
	w.expect(rules["remove_end_date"].(map[string]any), "typedName", false)
	path := approvals + "/" + id(w, a) + "/revoke"
	c.must(400, "POST", path, nil)
	c.must(400, "POST", path, typedName("wrong approval"))
	c.must(400, "POST", path, typedName(id(w, a)))
	cert, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	w.expect(a, "revokeName", cert.Name)
	c.must(200, "POST", path, typedName(cert.Name))
	for _, role := range []string{"operator", "admin"} {
		if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE users SET role=? WHERE id=?`, role, w.userID("admin")); err != nil {
			t.Fatal(err)
		}
	}
	c.must(400, "POST", approvals, makeApproval)
}

func TestDirectoryWindowUsesItsSessionAndCannotBeTransferredToABearerToken(t *testing.T) {
	w, d, c, body := approvalWorld(t)
	c.must(400, "POST", approvals, body)
	id, _ := confirm(w, d, c, approvals+"/reauth", body, entradouble.Admin)
	c.must(201, "POST", approvals, with(body, "reauthId", id))
	// The Microsoft reauthentication is single-use. The subsequent session
	// window is a separate proof with a ten-minute lifetime.
	w.clk.Advance(9 * time.Minute)
	c.must(201, "POST", approvals, body)
	proof := c.must(200, "GET", "/api/v1/session", nil)["recentConfirmation"].(map[string]any)
	w.expect(proof, "method", "directory")
	other, _ := w.directorySignIn(d, entradouble.Admin)
	other.must(400, "POST", approvals, body)
	local := w.admin()
	setMCP(local, true)
	token, _ := createMCPToken(t, local, map[string]any{})
	if status, _ := w.newClient().do("POST", approvals, body, map[string]string{"Authorization": "Bearer " + token}); status != 401 {
		t.Fatalf("bearer token received HTTP %d on the console approval route", status)
	}
	w.clk.Advance(time.Minute)
	c.must(400, "POST", approvals, body)
}
