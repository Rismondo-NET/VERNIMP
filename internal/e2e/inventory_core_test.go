package e2e_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func exerciseCoreEndpoints(t *testing.T, w *world) *client {
	// Exercise the real session, confirmation and API contract without
	// asking the host installer to stop this test server.
	w.app.API.TenantConversion = func(ctx context.Context, user store.User, token, source, name string, password vault.Secret) httpapi.ConversionCheck {
		refuse := func(code string) httpapi.ConversionCheck {
			return httpapi.ConversionCheck{Blockers: []httpapi.ConversionBlocker{{Code: code, Title: "Sample title.", Action: "Sample action."}}}.Done()
		}
		if user.Username != "admin" || token == "" || source == "" {
			return refuse("administrator_required")
		}
		if name == "" {
			others, _, err := w.app.Auth.OtherConversionSessions(ctx, user, token)
			if err != nil {
				return refuse("busy")
			}
			if len(others) > 0 {
				return refuse("other_sessions")
			}
			return httpapi.ConversionCheck{}.Done()
		}
		if name != "Amber" || !bytes.Equal(password.Reveal(), []byte(adminPassword)) {
			return refuse("sign_in_again")
		}
		return httpapi.ConversionCheck{Reason: httpapi.ConversionAccepted}
	}
	other := w.admin()
	c := w.admin()
	const conversion = "/api/v1/tenant-conversion"
	review := c.must(200, "GET", conversion, nil)
	if review["reason"] != "other_sessions" {
		t.Fatal("missing other session")
	}
	c.must(204, "POST", conversion+"/sign-out-others", map[string]any{"revision": review["revision"], "ownPassword": adminPassword})
	other.must(401, "GET", "/api/v1/session", nil)
	if c.must(200, "GET", conversion, nil)["ready"] != true {
		t.Fatal("tenant conversion check refused")
	}
	if c.must(202, "POST", conversion, map[string]any{"name": "Amber", "password": adminPassword, "acknowledged": true})["state"] != "accepted" {
		t.Fatal("tenant conversion request not accepted")
	}
	health := c.must(200, "GET", "/api/v1/health", nil)
	if fp, _ := health["internalCaFingerprint"].(string); len(fp) != 64 || fp != w.app.CA.Fingerprint() {
		t.Errorf("health does not report the internal CA fingerprint: %v", health)
	}
	// The CA certificate is public: no session is needed, and it is the CA's
	// certificate, not a key.
	anon := w.newClient()
	req, err := http.NewRequestWithContext(w.ctx, "GET", w.srv.URL+"/api/v1/internal-ca", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := anon.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	pemBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(pemBody, w.app.CA.CertificatePEM()) || strings.Contains(string(pemBody), "PRIVATE") {
		t.Errorf("GET /api/v1/internal-ca: %d %q", resp.StatusCode, pemBody)
	}
	anon.must(200, "GET", "/api/v1/internal-ca", nil)
	c.must(200, "GET", "/api/v1/session", nil)
	w.configure(options{})
	c = w.admin()
	if err := w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "certificate", w.certID, "expiring", "Near expiry"); err != nil {
		t.Fatal(err)
	}
	token, _ := clearState(c, w.certID, "expiring")
	c.must(204, "POST", alertsClear, map[string]any{"tokens": []string{token}})
	if err := w.app.Audit.CloseAlert(w.ctx, w.app.DB.SQL(), "certificate", w.certID, "expiring"); err != nil {
		t.Fatal(err)
	}
	c.must(201, "POST", "/api/v1/users", confirmed(map[string]any{"username": "second", "password": userPassword, "role": "viewer"}))
	c.must(409, "POST", "/api/v1/users", confirmed(map[string]any{"username": "second", "password": userPassword, "role": "viewer"}))
	c.must(200, "GET", "/api/v1/users", nil)
	for _, p := range []string{"ca-profiles", "dns-profiles", "connection-profiles", "adapters", "certificates", "consumers"} {
		c.must(200, "GET", "/api/v1/"+p, nil)
	}
	c.must(204, "POST", "/api/v1/ca-profiles/"+w.caID+"/reset", nil)
	c.must(204, "PUT", "/api/v1/dns-profiles/"+w.dnsID+"/credential", map[string]any{
		"credential": map[string]any{"management_url": w.ca.ManagementURL, "dns_address": w.ca.DNSAddress}})
	c.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]any{"paused": false})
	c.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": false})
	// A certificate that was never issued and a binding never delivered.
	c.must(200, "GET", "/api/v1/certificates/"+w.certID, nil)
	c.must(200, "GET", "/api/v1/consumers/"+w.consumerID, nil)

	w.dev.SetFaults(fortiosdouble.Faults{Status: 401})
	w.issue()
	w.drive()
	c = w.admin()
	dep := w.deployment()
	jobID, depID := dep["jobId"].(string), dep["id"].(string)
	c = w.admin()
	c.must(204, "PUT", "/api/v1/connection-profiles/"+w.connID+"/credential", map[string]any{"token": w.dev.Token})
	c.must(202, "POST", "/api/v1/jobs/"+jobID+"/retry", nil)
	w.drive()
	w.dev.SetFaults(fortiosdouble.Faults{})
	c = w.admin()
	c.must(204, "PUT", "/api/v1/connection-profiles/"+w.connID+"/credential", map[string]any{"token": w.dev.Token})
	preview := c.must(200, "POST", "/api/v1/consumers/"+w.consumerID+"/preview", map[string]any{"bindingId": w.bindingID})
	if len(objects(preview["changes"])) != 1 {
		t.Errorf("preview: %v", preview)
	}
	if w.dev.Calls(fortiosdouble.CallImport) != 0 {
		t.Error("a preview wrote to the device")
	}
	c.must(202, "POST", "/api/v1/deployments/"+depID+"/retry", nil)
	w.drive()
	c = w.admin()
	c.must(409, "POST", "/api/v1/deployments/"+depID+"/retry", nil)
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	c.must(409, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 9})
	w.drive()
	w.setEndpoints(w.bindingID, endpoint{w.dev.Port, "fw.lab.example.test"}, endpoint{w.dev.ServicePort, "vpn.lab.example.test"})
	w.probeBinding(w.bindingID)
	c = w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	c = w.admin()
	c.must(200, "GET", "/api/v1/policy", nil)
	c.must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": true, "renewalAttempts": 5, "renewalSpacingMinutes": 720})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/import", map[string]any{"certificateId": w.certID, "versionNumber": 1})
	w.drive()
	c = w.admin()
	job := c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingID})
	c.must(202, "POST", "/api/v1/deployments/"+job["deploymentId"].(string)+"/rollback", nil)
	w.drive()
	c = w.admin()
	for _, p := range []string{"certificates", "certificates/" + w.certID, "consumers", "consumers/" + w.consumerID,
		"deployments", "deployments/" + depID, "jobs", "jobs/" + jobID, "alerts", "audit", "audit/verify", "console/names"} {
		c.must(200, "GET", "/api/v1/"+p, nil)
	}
	return c
}
