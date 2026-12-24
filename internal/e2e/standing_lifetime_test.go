package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

func TestStandingApprovalCoversRenewalAYearLaterUntilScopeChanges(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	grant := w.standingFor(c, 0, nil, "renew")
	w.expect(grant, "expiresAt", nil)
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	w.clk.Advance(366 * 24 * time.Hour)
	c = w.admin()
	w.expect(w.approvals(c)[id(w, grant)], "state", "active")
	_, cert := renewalAt(w)
	w.expect(cert, "approvalNeededBy", nil)
	scheduleRenewal(w)
	job := w.jobsOfKind("issue")[0]
	w.expect(job, "approvalId", grant["id"])

	added := w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	_, cert = renewalAt(w)
	if cert["approvalNeededBy"] == nil {
		t.Fatal("delivery to the new binding must still require approval")
	}
	w.expect(cert, "approvalGap", "deliver")
	w.expect(w.approvals(c)[id(w, grant)], "state", "active")
	scheduleRenewal(w)
	if alert := renewalAlert(w, "approval_missing"); alert == nil || !strings.Contains(alert["message"].(string), added) {
		t.Fatal("the missing delivery approval did not identify the new binding")
	}
}

func TestStandingApprovalRemoveEndDateRequiresAnAdministratorAndAuditsTheChange(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	admin := w.admin()
	grant := w.standingFor(admin, 60, nil, "renew")
	grantID := id(w, grant)
	// An approval stored before scope snapshots was only a list of references.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE approvals SET objects='[]' WHERE id=?`, grantID); err != nil {
		t.Fatal(err)
	}
	path := approvals + "/" + grantID + "/confirm"
	change := map[string]any{"removeEndDate": true}
	w.askAgain("always")
	needsConfirmation(t, admin.must(400, "POST", path, change))
	w.user("operator").must(403, "POST", path, with(change, "password", userPassword))
	setMCP(admin, true)
	token, _ := createMCPToken(t, admin, map[string]any{})
	if status, _ := w.newClient().do("POST", path, with(change, "password", adminPassword), map[string]string{"Authorization": "Bearer " + token}); status != 401 {
		t.Fatalf("bearer token received HTTP %d on the console route", status)
	}
	reply := mcpResult(t, admin, token, "tools/call", map[string]any{"name": "confirm_standing_approval", "arguments": map[string]any{"id": grantID}})
	if reply.Error == nil || reply.Error.Code != -32602 {
		t.Fatal("MCP exposed the standing approval confirmation")
	}
	before := w.approvals(admin)[grantID]
	w.expect(before, "expiresAt", grant["expiresAt"])

	// The sign-in counts for this as well, and the record says so.
	w.askAgain("1h")
	updated := admin.must(200, "POST", path, change)
	w.expect(updated, "expiresAt", nil)
	w.expect(updated, "id", grantID)
	w.expect(updated, "createdAt", before["createdAt"])
	w.expect(updated, "certificateId", w.certID)
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.reconfirmed' AND object_id=? AND json_type(detail,'$.old_expires_ms')='integer' AND json_type(detail,'$.new_expires_ms')='null' AND json_extract(detail,'$.authentication_reused')=1`, grantID); n != 1 {
		t.Fatalf("got %d audit records with the end-date change", n)
	}
	admin.must(400, "POST", path, with(change, "password", adminPassword))
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.reconfirmed' AND object_id=?`, grantID); n != 1 {
		t.Fatalf("got %d confirmation audit records for one change", n)
	}
	mcpCert, refused := mcpTool(t, admin, token, "get_certificate", map[string]any{"id": w.certID})
	if refused {
		t.Fatalf("get_certificate was refused: %v", mcpCert)
	}
	mcpGrant := mcpCert["plan"].(map[string]any)["standingApproval"].(map[string]any)
	w.expect(mcpGrant, "id", grantID)
	w.expect(mcpGrant, "expiresAt", nil)
	w.expect(mcpGrant, "ends", "No end date")
}

func TestStandingApprovalAcceptsAnOptionalFutureDateBeyondNinetyDays(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	change := map[string]any{"kind": "standing", "certificateId": w.certID, "scopeHash": w.standingScopeHash(c, w.certID), "actions": []string{"renew"}, "password": adminPassword}
	c.must(400, "POST", approvals, with(change, "expiresAt", w.clk.Now().Add(-time.Hour).Format(time.RFC3339)))
	end := w.clk.Now().AddDate(3, 0, 0).UTC().Format(time.RFC3339)
	grant := c.must(201, "POST", approvals, with(change, "expiresAt", end))
	w.expect(grant, "expiresAt", end)
}

func TestDirectoryConfirmationOfAStandingApprovalIsBoundToTheChange(t *testing.T) {
	w, d, c, _ := approvalWorld(t)
	first := w.standingFor(w.admin(), 60, nil, "renew")
	path := approvals + "/" + id(w, first) + "/confirm"
	change := map[string]any{"removeEndDate": true}
	proof, _ := confirm(w, d, c, path+"/reauth", change, entradouble.Admin)
	c.must(403, "POST", approvals, map[string]any{"kind": "standing", "certificateId": w.certID, "scopeHash": w.standingScopeHash(c, w.certID), "actions": []string{"renew"}, "reauthId": proof})
	updated := c.must(200, "POST", path, with(change, "reauthId", proof))
	w.expect(updated, "expiresAt", nil)
}

func TestStandingApprovalDisabledApproverCanBeReconfirmed(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	other := w.user("admin")
	otherID := w.userID("admin-user")
	grant := other.must(201, "POST", approvals, map[string]any{"kind": "standing", "certificateId": w.certID, "scopeHash": w.standingScopeHash(other, w.certID), "actions": []string{"renew"}, "password": userPassword})
	grantID := id(w, grant)
	admin := w.admin()
	admin.must(200, "POST", users+"/"+otherID+"/disable", confirmed(nil))
	first := w.approverAlerts()[grantID]
	if first == nil || !strings.Contains(first["message"].(string), "Re-confirm") {
		t.Fatalf("missing re-confirmation alert: %v", first)
	}
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE alerts SET message='old message' WHERE id=?`, first["id"]); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(time.Minute)
	if err := w.app.Service.Approvals.Sweep(w.ctx); err != nil {
		t.Fatal(err)
	}
	updated := w.approverAlerts()[grantID]
	if updated["id"] != first["id"] || updated["occurrences"] != first["occurrences"] || updated["updatedAt"] == first["updatedAt"] || updated["message"] != first["message"] {
		t.Fatalf("the alert did not update in place: %v -> %v", first, updated)
	}
	view := admin.must(200, "POST", approvals+"/"+grantID+"/confirm", map[string]any{"password": adminPassword})
	w.expect(view, "state", "active")
	w.expect(view, "expiresAt", nil)
	w.expect(view, "createdBy", otherID)
	if len(w.approverAlerts()) != 0 {
		t.Fatal("the disabled approver alert is still open")
	}
}
