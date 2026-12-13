package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCertificateTemplateSourcePolicy(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Server-only lab CA", "environment": "lab",
	}))
	const certPath = "/api/v1/certificates"
	path := func(ca string) string { return "/api/v1/ca-profiles/" + ca + "/templates" }

	web := map[string]any{"name": "Policy test", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"},
		"keyUsages": []string{"digital_signature"}, "extendedKeyUsages": []string{"server_auth"}, "acmeProfile": "default"}
	admin.must(400, "POST", path(caID), web)
	delete(web, "acmeProfile")
	web["keyUsages"] = []string{"key_encipherment"}
	web["keyPolicies"] = []string{"rsa-3072"}
	admin.must(400, "POST", path(caID), web)
	web["keyUsages"] = []string{"digital_signature", "key_encipherment"}
	admin.must(400, "POST", path(caID), web)

	acme := map[string]any{"name": "ACME policy", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"}}
	admin.must(400, "POST", path(w.caID), acme)
	acme["acmeProfile"] = "default"
	acme["sanTypes"] = []string{"dns", "ip"}
	admin.must(400, "POST", path(w.caID), acme)

	input := map[string]any{"name": "CA defaults identity", "caProfileId": caID, "environment": "lab",
		"templateId": "default", "sans": []map[string]string{{"type": "ip", "value": "192.0.2.10"}},
		"subject": map[string]string{"organization": "User supplied"}}
	refused := admin.must(400, "POST", certPath, input)
	w.expect(refused["cause"].(map[string]any)["evidence"].(map[string]any), "reason", "subject_forbidden")
	delete(input, "subject")
	admin.must(201, "POST", certPath, input)

	// Represent a configured AD CS profile without starting its issuer.
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE ca_profiles SET source=? WHERE id=?`, store.CASourceADCS, w.caID)
	backupOK(t, err)
	input["caProfileId"] = w.caID
	input["sans"] = []map[string]string{{"type": "dns", "value": "host.example.test"}}
	refused = admin.must(400, "POST", certPath, input)
	w.expect(refused, "error", "invalid request: this CA source uses its existing certificate name settings")
}

func TestCertificateTemplateAssignmentsRequireExactProductionApproval(t *testing.T) {
	w := productionWorld(t, options{})
	admin := w.admin()
	tplPath := "/api/v1/ca-profiles/" + w.caID + "/templates"
	assignPath := "/api/v1/ca-profiles/" + w.caID + "/template-assignments"
	body := map[string]any{"name": "Application certificates", "acmeProfile": "default", "keyPolicies": []string{"ecdsa-p256", "rsa-3072"},
		"sanTypes": []string{"dns"}, "allowWildcard": true}
	tpl := id(w, admin.must(201, "POST", tplPath, body))
	v1 := admin.must(200, "GET", tplPath+"/"+tpl, nil)["versionId"].(string)
	create := func(name, environment string, version string, status int) map[string]any {
		t.Helper()
		return admin.must(status, "POST", "/api/v1/certificates", map[string]any{
			"name": name, "caProfileId": w.caID, "dnsProfileId": w.dnsID, "templateId": tpl, "templateVersionId": version,
			"environment": environment, "keyPolicy": "ecdsa-p256", "names": []string{"app.example.test"},
		})
	}
	staging := id(w, create("Staging application", "staging", v1, 201))
	production := id(w, create("Production application", "production", v1, 201))
	certPath := "/api/v1/certificates/" + w.certID

	// Move the existing production certificate off its implicit default.
	fromDefault := map[string]any{"certificateIds": []string{w.certID}, "templateId": tpl, "templateVersionId": v1}
	w.singleUse(admin, approval.ActionTemplateAssign, [2]string{"ca_profile", w.caID}, [2]string{"certificate", w.certID}, [2]string{approval.TemplateVersionType, v1})
	admin.must(204, "POST", assignPath, fromDefault)
	w.expect(admin.must(200, "GET", certPath, nil), "templateVersionId", v1)
	standing := w.standing(admin, 60, approval.ActionRenew)
	standingScope := w.standingScopeHash(admin, w.certID)
	renew := func() map[string]any {
		return admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{
			"action": approval.ActionRenew, "certificateId": w.certID,
		})
	}
	w.expect(renew(), "coveredBy", standing["id"])
	body["expectedVersionId"] = v1
	updated := admin.must(200, "PUT", tplPath+"/"+tpl, body)
	v2 := updated["versionId"].(string)
	create("Stale selection", "staging", v1, 409)
	if w.standingScopeHash(admin, w.certID) != standingScope {
		t.Fatal("saving a new template version changed the certificate’s standing scope")
	}
	w.expect(renew(), "coveredBy", standing["id"])
	w.expect(updated, "outdatedCount", float64(3))

	assign := map[string]any{"certificateIds": []string{w.certID, production}, "templateId": tpl, "templateVersionId": v2}
	ca, first, second := [2]string{"ca_profile", w.caID}, [2]string{"certificate", w.certID}, [2]string{"certificate", production}
	version := [2]string{approval.TemplateVersionType, v2}
	w.singleUse(admin, approval.ActionTemplateAssign, ca, first, second, [2]string{approval.TemplateVersionType, v1})
	w.singleUse(admin, approval.ActionTemplateAssign, ca, first, version)
	w.refusedFor(admin, "POST", assignPath, assign, "certificate")
	w.expect(admin.must(200, "GET", certPath, nil), "templateVersionId", v1)
	w.expect(admin.must(200, "GET", "/api/v1/certificates/"+production, nil), "templateVersionId", v1)

	grant := w.singleUse(admin, approval.ActionTemplateAssign, ca, first, second, version)
	admin.must(204, "POST", assignPath, assign)
	w.expect(w.approvals(admin)[grant["id"].(string)], "state", "used")
	w.expect(admin.must(200, "GET", certPath, nil), "templateVersionId", v2)
	w.expect(admin.must(200, "GET", "/api/v1/certificates/"+production, nil), "templateVersionId", v2)
	if got := renew(); got["coveredBy"] == standing["id"] {
		t.Fatalf("old standing approval covers different template version: %v", got)
	}
	if w.standingScopeHash(admin, w.certID) == standingScope {
		t.Fatal("the standing scope did not change when the certificate was re-pinned")
	}
	w.expect(w.approvals(admin)[standing["id"].(string)], "state", "scope_changed")
	admin.must(409, "POST", "/api/v1/approvals", map[string]any{
		"kind": "standing", "certificateId": w.certID, "scopeHash": standingScope,
		"actions": []string{approval.ActionRenew}, "password": adminPassword,
	})
	admin.must(204, "POST", assignPath, map[string]any{"certificateIds": []string{staging}, "templateId": tpl, "templateVersionId": v2})
	admin.must(204, "POST", assignPath, map[string]any{"certificateIds": []string{staging}, "templateId": "default"})
	w.expect(admin.must(200, "GET", "/api/v1/certificates/"+staging, nil), "templateId", "default")
	// A queued order stays on the pin for which it was submitted.
	admin.must(202, "POST", "/api/v1/certificates/"+staging+"/issue", nil)
	admin.must(409, "POST", assignPath, map[string]any{"certificateIds": []string{staging}, "templateId": tpl, "templateVersionId": v2})
	admin.must(409, "DELETE", tplPath+"/"+tpl, nil)
	if w.ca.Requests("") != 0 {
		t.Fatalf("changing a template reached the ACME CA")
	}
}

func TestCertificateTemplateLogonOptInRequiresProductionApproval(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Production CA policy test", "environment": "production", "ekuTemplate": "tls_both",
		"issuerUrl": "http://ca.example.test/issuer.crt", "crlUrl": "http://ca.example.test/issuer.crl",
	}))
	path := issuingCAsPath + "/" + caID + "/template-logon"
	w.refusedFor(admin, "POST", path, nil, "CA profile")
	grant := w.singleUse(admin, approval.ActionCATemplateLogon, [2]string{"ca_profile", caID})
	admin.must(204, "POST", path, nil)
	w.expect(w.approvals(admin)[grant["id"].(string)], "state", "used")
	for _, row := range objects(admin.must(200, "GET", "/api/v1/ca-profiles/"+caID+"/templates", nil)["templates"]) {
		if row["name"] == "Domain controller" {
			return
		}
	}
	t.Fatal("an eligible root CA did not get a Domain controller template after opt-in")
}

func TestCertificateTemplateStandingPreviewUsesPinnedVersion(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Lab CA for renewal preview", "environment": "lab", "leafValidityDays": 21,
	}))
	templatePath := "/api/v1/ca-profiles/" + caID + "/templates"
	tpl := id(w, admin.must(201, "POST", templatePath, map[string]any{
		"name": "Renewal preview", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"},
		"keyUsages": []string{"digital_signature"}, "extendedKeyUsages": []string{"server_auth"},
	}))
	version := admin.must(200, "GET", templatePath+"/"+tpl, nil)["versionId"].(string)
	path := "/api/v1/certificates"
	crt := id(w, admin.must(201, "POST", path, map[string]any{
		"name": "Certificate for renewal preview", "caProfileId": caID, "templateId": tpl,
		"environment": "production", "keyPolicy": "ecdsa-p256", "names": []string{"renew.example.test"},
	}))
	w.singleUse(admin, approval.ActionIssue, [2]string{"certificate", crt}, [2]string{approval.TemplateVersionType, version})
	admin.must(202, "POST", path+"/"+crt+"/issue", nil)
	w.drive()
	preview := admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{
		"action": "standing", "certificateId": crt,
	})
	w.expect(preview, "coversNextRenewal", true)
	w.expect(preview, "templateName", "Renewal preview")
	w.expect(preview, "templateVersion", float64(1))
}
