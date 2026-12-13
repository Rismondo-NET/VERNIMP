package e2e_test

import (
	"fmt"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
)

func setMCPModes(c *client, fields map[string]any) map[string]any {
	c.w.t.Helper()
	return c.must(200, "PUT", mcpSettingsPath, confirmed(fields))
}

func TestMCPApprovalModeDefaultsAndEnvironment(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	setMCP(admin, true)
	token, tokenID := createMCPToken(t, admin, map[string]any{})
	client := w.newClient()
	call := func(cert string) (map[string]any, bool) {
		t.Helper()
		return mcpTool(t, client, token, "renew_certificate", map[string]any{"certificateId": cert})
	}
	refuse := func(cert string) {
		t.Helper()
		out, failed := call(cert)
		if !failed || out["code"] != "approval_required" || out["approvalMode"] != "approval_required" || out["approvalUrl"] == nil {
			t.Fatal("renewal should require a console approval and return its review link")
		}
	}
	refuse(w.certID)
	preview := admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "force_renew", "certificateId": w.certID, "mcpPreview": true})
	if preview["production"] != false || preview["required"] != "single_use" {
		t.Fatal("the console could not preview the lab grant")
	}
	settings := admin.must(200, "GET", mcpSettingsPath, nil)
	if settings["labApprovalRequired"] != true || settings["productionApprovalRequired"] != true {
		t.Fatal("both approval switches should default to on")
	}
	admin.must(403, "PUT", mcpSettingsPath, map[string]any{"labApprovalRequired": false, "ownPassword": "wrong"})
	w.user("operator").must(403, "PUT", mcpSettingsPath, confirmed(map[string]any{"labApprovalRequired": false}))
	refuse(w.certID)
	settings = setMCPModes(admin, map[string]any{"labApprovalRequired": false})
	if settings["labApprovalRequired"] != false || settings["productionApprovalRequired"] != true || settings["enabled"] != true {
		t.Fatal("changing the lab switch also changed another setting")
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='mcp.settings_changed'
		AND json_extract(detail,'$.old.labApprovalRequired')=1 AND json_extract(detail,'$.new.labApprovalRequired')=0`); n != 1 {
		t.Fatal("the setting change did not audit the old and new values")
	}
	prod := admin.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "production approval policy fixture", "names": []string{"policy.example.test"},
		"caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "production", "keyPolicy": "ecdsa-p256",
	})
	refuse(id(w, prod))
	out, failed := call(w.certID)
	if failed {
		t.Fatalf("lab renewal failed with code %v", out["code"])
	}
	checkAutoMCPApproval(t, w, out, tokenID, "force_renew", "certificate", w.certID)
	if blocked, denied := call(w.certID); !denied || blocked["code"] != "conflict" ||
		w.count(`SELECT COUNT(*) FROM approvals WHERE auto=1`) != 1 {
		t.Fatal("a blocked renewal committed an unused automatic grant")
	}
}

func TestMCPStandingAppliesOnlyToScheduledWork(t *testing.T) {
	w := productionWorld(t, options{})
	admin := w.admin()
	w.singleUse(admin, "issue", [2]string{"certificate", w.certID})
	grant := w.standing(admin, 60, "deliver", "retry")
	w.issue()
	w.drive()
	scheduled := w.deployment()["jobId"].(string)
	if w.get("/api/v1/jobs/" + scheduled)["approvalId"] != grant["id"] {
		t.Fatal("scheduled delivery did not use its standing approval")
	}
	token, _ := createMCPToken(t, w.user("operator"), map[string]any{})
	client := w.newClient()
	for _, required := range []bool{true, false} {
		setMCPModes(admin, map[string]any{"enabled": true, "productionApprovalRequired": required})
		_, before := w.outbound()
		out, failed := mcpTool(t, client, token, "deliver", map[string]any{
			"consumerId": w.consumerID, "certificateId": w.certID, "idempotencyKey": fmt.Sprintf("standing-%t", required),
		})
		if !failed || out["code"] != "approval_required" || out["approvalUrl"] == nil {
			t.Fatalf("the standing approval covered an MCP delivery with production approval required = %t", required)
		}
		w.drive()
		if _, after := w.outbound(); after != before {
			t.Fatal("a refused MCP delivery contacted the target")
		}
	}
	if n := w.count(`SELECT COUNT(*) FROM approvals WHERE auto=1`); n != 0 {
		t.Error("an operator call created an automatic approval")
	}
}

func checkAutoMCPApproval(t *testing.T, w *world, out map[string]any, tokenID, action, objectType, objectID string) {
	t.Helper()
	grantID, _ := out["approvalId"].(string)
	if out["approvalMode"] != "approved_automatically" || grantID == "" || out["jobId"] == nil {
		t.Fatal("the successful operation did not identify its automatic approval")
	}
	grant := w.approvals(w.admin())[grantID]
	if grant["auto"] != true || grant["via"] != "mcp" || grant["kind"] != "single_use" || grant["state"] != "used" ||
		grant["usedBy"] != out["jobId"] || grant["createdBy"] != w.userID("admin") || grant["action"] != action {
		t.Fatal("the automatic approval did not bind the actor and action to one spent grant")
	}
	objects := objects(grant["objects"])
	if len(objects) == 0 || objects[0]["type"] != objectType || objects[0]["id"] != objectID {
		t.Fatal("the automatic approval omitted the action's object")
	}
	for _, event := range []string{"approval.created", "approval.used"} {
		if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action=? AND object_id=? AND actor=?
			AND json_extract(detail,'$.auto')=1 AND json_extract(detail,'$.via')='mcp' AND json_extract(detail,'$.token_id')=?`,
			event, grantID, w.userID("admin"), tokenID); n != 1 {
			t.Errorf("%s did not record the MCP grant and its provenance", event)
		}
	}
}

func TestMCPProductionAutomaticApproval(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	admin := w.admin()
	consumerID := w.consumerID
	binding := w.bindKind(fortios.KindAuthCert, nil, nil)
	w.singleUse(admin, "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	setMCPModes(admin, map[string]any{"enabled": true, "productionApprovalRequired": false})
	adminToken, tokenID := createMCPToken(t, admin, map[string]any{})
	operatorToken, _ := createMCPToken(t, w.user("operator"), map[string]any{})
	args := map[string]any{"consumerId": consumerID, "certificateId": w.certID, "bindingId": binding, "idempotencyKey": "auto-deliver"}
	out, failed := mcpTool(t, w.newClient(), operatorToken, "deliver", args)
	if !failed || out["code"] != "approval_required" || out["approvalUrl"] == nil {
		t.Fatal("an operator token was allowed to grant its own approval")
	}
	if n := w.count(`SELECT COUNT(*) FROM approvals WHERE auto=1`); n != 0 {
		t.Fatal("a refused operator call created an automatic approval")
	}
	out, failed = mcpTool(t, w.newClient(), adminToken, "deliver", args)
	if failed {
		t.Fatalf("production delivery failed with code %v", out["code"])
	}
	checkAutoMCPApproval(t, w, out, tokenID, "deliver", "certificate", w.certID)
	grant := w.approvals(admin)[out["approvalId"].(string)]
	if refs := objects(grant["objects"]); len(refs) != 2 || refs[1]["type"] != "consumer" || refs[1]["id"] != consumerID {
		t.Fatal("the automatic grant has a different scope from the console delivery")
	}
	again, failed := mcpTool(t, w.newClient(), adminToken, "deliver", args)
	if failed || again["jobId"] != out["jobId"] || again["approvalId"] != out["approvalId"] || again["approvalMode"] != "approved_automatically" ||
		w.count(`SELECT COUNT(*) FROM approvals WHERE auto=1`) != 1 {
		t.Fatal("replaying a delivery duplicated its approval or job")
	}
}
