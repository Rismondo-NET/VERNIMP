package e2e_test

import (
	"encoding/pem"
	"testing"

	"github.com/go-acme/lego/v4/certcrypto"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestACMESConsoleRolesAndOneTimeEAB(t *testing.T) {
	w := newWorld(t)
	w.app.API.Enrollment = w.app.Service.EnableEnrollment(w.srv.URL, nil, 0)
	admin := w.admin()
	viewer := w.user("viewer")
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "ACME Console Lab CA", "environment": "lab",
		"issuerUrl": "http://pki.example.test/enrollment.crt", "crlUrl": "http://pki.example.test/enrollment.crl",
	}))
	path := "/api/v1/acme-profiles"
	body := map[string]any{"name": "Lab enrollment", "caId": ca, "identifiers": []string{"*.example.test"}, "validityDays": 30,
		"keyTypes": []string{"ecdsa-p256"}, "challenges": []string{"dns-01"}, "accountOrdersPerHour": 10,
		"profileOrdersPerHour": 100, "accountFailuresPerHour": 5, "profileFailuresPerHour": 25}
	viewer.must(403, "POST", path, body)
	profile := admin.must(201, "POST", path, body)
	directory := profile["directory"].(string)
	resp, err := w.srv.Client().Get(directory)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Replay-Nonce") == "" {
		t.Fatalf("public directory status %d, nonce present %v", resp.StatusCode, resp.Header.Get("Replay-Nonce") != "")
	}
	resource := path + "/" + profile["id"].(string)
	viewer.must(200, "GET", resource+"/accounts", nil)
	viewer.must(200, "GET", resource+"/orders", nil)
	viewer.must(403, "GET", resource+"/eab", nil)
	viewer.must(403, "POST", resource+"/eab", map[string]any{"label": "denied"})
	key := admin.must(201, "POST", resource+"/eab", map[string]any{"label": "Test EAB"})
	if secret, ok := key["hmacKey"].(string); !ok || len(secret) != 43 {
		t.Fatal("the creation response did not contain one base64url HMAC value")
	}
	metadata := objects(admin.must(200, "GET", resource+"/eab", nil)["keys"])
	if len(metadata) != 1 {
		t.Fatalf("expected one EAB key, got %d", len(metadata))
	}
	if _, ok := metadata[0]["hmacKey"]; ok {
		t.Fatal("EAB list revealed a HMAC value")
	}
	admin.must(204, "DELETE", resource+"/eab/"+key["id"].(string), nil)
	metadata = objects(admin.must(200, "GET", resource+"/eab", nil)["keys"])
	if metadata[0]["revoked"] != true {
		t.Fatal("EAB key remains active")
	}
}

func TestACMESProductionCSRApprovalNamesThePreparedRequest(t *testing.T) {
	w := newWorld(t)
	w.app.API.Enrollment = w.app.Service.EnableEnrollment(w.srv.URL, nil, 0)
	admin := w.admin()
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Test production enrollment CA", "environment": "production", "allowedNamePatterns": []string{"node.lab.example.test"},
		"issuerUrl": "http://pki.example.test/manual.crt", "crlUrl": "http://pki.example.test/manual.crl",
	}))
	input, _ := approveRootActivation(w, admin, caID, map[string]any{})
	admin.must(200, "POST", issuingCAsPath+"/"+caID+"/activate", input)
	requestPath := "/api/v1/csr-requests"
	prepare := func(name string) map[string]any {
		t.Helper()
		return map[string]any{"caId": caID, "validityDays": 10, "pem": acmesCSRPem(t, name)}
	}
	admin.must(400, "POST", requestPath, prepare("outside.lab.example.test"))
	body := prepare("node.lab.example.test")
	viewer := w.user("viewer")
	viewer.must(403, "POST", requestPath, body)
	prepared := admin.must(201, "POST", requestPath, body)
	first := prepared["certificateId"].(string)
	second := admin.must(201, "POST", requestPath, prepare("node.lab.example.test"))["certificateId"].(string)
	detail := requestPath + "/" + first
	certPath := "/api/v1/certificates/" + first
	viewer.must(200, "GET", detail, nil)
	viewer.must(403, "POST", detail+"/sign", nil)
	admin.must(403, "POST", detail+"/sign", nil)
	admin.must(409, "POST", certPath+"/issue", nil)
	admin.must(409, "PUT", certPath+"/paused", map[string]any{"paused": false})
	admin.must(409, "PUT", certPath+"/archived", map[string]any{"archived": true, "confirmName": admin.must(200, "GET", certPath, nil)["name"]})
	w.approve(admin, map[string]any{"kind": "single_use", "action": "issue", "reason": "approve the reviewed CSR",
		"objects": []map[string]any{{"type": "certificate", "id": first}}})
	admin.must(403, "POST", requestPath+"/"+second+"/sign", nil)
	result := admin.must(200, "POST", detail+"/sign", nil)
	version := result["versionId"].(string)
	w.expect(admin.must(200, "POST", detail+"/sign", nil), "versionId", version)
	stored, err := store.GetVersion(w.ctx, w.app.DB.SQL(), version)
	if err != nil || stored.KeySecretID != "" {
		t.Fatalf("issued version must have no stored key: %v", err)
	}
	w.expect(viewer.must(200, "GET", certPath, nil), "source", "csr")
	report := objects(viewer.must(200, "GET", "/api/v1/reports/certificates?format=json", nil)["certificates"])
	found := false
	for _, row := range report {
		if row["id"] == first {
			w.expect(row, "source", "csr")
			found = true
		}
	}
	if !found {
		t.Fatal("signed CSR missing from the JSON report")
	}
	for _, fmt := range []string{"pem", "der"} {
		viewer.must(200, "GET", detail+"/certificate/"+fmt, nil)
	}
	viewer.must(400, "GET", detail+"/certificate/invalid", nil)
	renewalApproval := w.singleUse(admin, "issue", [2]string{"certificate", second})
	renewed := admin.must(200, "POST", requestPath+"/"+second+"/sign", nil)
	w.expect(renewed, "certificateId", first)
	var requestID, approvalID string
	if err := w.app.DB.SQL().QueryRow(`SELECT json_extract(detail,'$.csr_request'),json_extract(detail,'$.approval')
		FROM audit_log WHERE action='version.issued' AND object_id=? AND json_extract(detail,'$.version')=?`,
		first, renewed["versionId"]).Scan(&requestID, &approvalID); err != nil {
		t.Fatal(err)
	}
	if requestID != second || approvalID != renewalApproval["id"] {
		t.Fatalf("grouped signing audit names request %s and approval %s", requestID, approvalID)
	}
}

func acmesCSRPem(t *testing.T, name string) string {
	t.Helper()
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: acmesMustStapleCSR(t, name)}))
}

func acmesMustStapleCSR(t *testing.T, name string) []byte {
	t.Helper()
	csr, err := certcrypto.CreateCSR(acmesRouteKey(t), certcrypto.CSROptions{Domain: name, SAN: []string{name}, MustStaple: true})
	if err != nil {
		t.Fatal(err)
	}
	return csr
}
