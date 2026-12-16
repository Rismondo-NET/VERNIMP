package e2e_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

func TestDeviceIdentityCheckStopsAfterOneRead(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	c := w.admin()
	base := "/api/v1/connection-profiles/" + w.connID
	path := base + "/test-connection"
	w.user("viewer").must(403, "POST", path, nil)
	func() {
		release, ok := w.app.Engine.TryReadLock(deploy.LockKey(w.connection()))
		if !ok {
			t.Fatal("idle device busy")
		}
		defer release()
		c.must(409, "POST", path, nil)
	}()
	if w.dev.Calls("") != 0 {
		t.Fatal("a refused test contacted the device")
	}
	c.must(204, "PUT", base+"/credential", map[string]any{"token": store.NewID("invalid")})
	w.expectCause(c.must(502, "POST", path, nil)["cause"], "credential_rejected", "warning")
	c.must(409, "POST", path, nil)
	if w.dev.Calls("") != 1 || w.connection().Status != store.StatusCredentialRejected {
		t.Fatal("a rejected token must stop further contact")
	}
	c.must(204, "PUT", base+"/credential", map[string]any{"token": w.dev.Token})
	c.must(204, "POST", path, nil)
	if w.connection().DeviceIdentity == "" || w.dev.Calls("") != 2 || w.dev.Calls(fortiosdouble.CallImport) != 0 || w.hasDeployment() {
		t.Fatalf("expected identity only, got %v", w.dev.CallsList())
	}
	for _, action := range []string{"connection_profile.credential_tested.intent", "connection_profile.credential_tested"} {
		if w.auditActions()[action] != 2 {
			t.Fatalf("missing audit for %s", action)
		}
	}
	w.dev.SetFaults(fortiosdouble.Faults{Status: 429, RetryAfter: "600"})
	w.expectCause(c.must(502, "POST", path, nil)["cause"], "device_rate_limited", "warning")
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.expectCause(c.must(502, "POST", path, nil)["cause"], "device_rate_limited", "warning")
	if w.dev.Calls("") != 3 {
		t.Fatal("the test ignored the device pause")
	}
}

func TestReplacedDeviceCredentialOffersTargetedRetry(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	w.renew()
	w.dev.SetFaults(fortiosdouble.Faults{Status: 401})
	w.drive()
	d := w.deployment()
	w.expect(d, "versionNumber", float64(2))
	stoppedCalls := w.dev.Calls("")
	c := w.admin()
	base := "/api/v1/connection-profiles"
	retry := "/api/v1/deployments/" + d["id"].(string) + "/retry"
	connection := func(client *client) map[string]any {
		t.Helper()
		for _, p := range objects(client.must(200, "GET", base, nil)["connectionProfiles"]) {
			if p["id"] == w.connID {
				return p
			}
		}
		t.Fatal("connection not found")
		return nil
	}
	if connection(c)["stoppedDeliveries"] != nil {
		t.Fatal("recovery offered before replacement")
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	c.must(204, "PUT", base+"/"+w.connID+"/credential", map[string]any{"token": w.dev.Token})
	w.drive()
	if w.dev.Calls("") != stoppedCalls || connection(w.user("viewer"))["stoppedDeliveries"] != nil {
		t.Fatal("automatic contact or an administrator suggestion exposed to viewers")
	}
	list := objects(connection(c)["stoppedDeliveries"])
	if len(list) != 1 || list[0]["id"] != d["id"] || list[0]["versionId"] != d["versionId"] || list[0]["jobId"] != d["jobId"] {
		t.Fatalf("wrong recovery suggestions %v", list)
	}
	consumer := w.get("/api/v1/consumers/" + w.consumerID)
	for _, cause := range []any{consumer["attentionCause"], w.deployment()["failure"], w.alertFor("deploy_failed")["cause"], w.job(d["jobId"].(string))["cause"]} {
		if w.expectCause(cause, "credential_rejected", "error")["credentialReplaced"] != true || strings.Contains(cause.(map[string]any)["summary"].(string), "until") {
			t.Fatal("obsolete replacement guidance")
		}
	}
	body := map[string]any{"recoveryConnectionId": w.connID}
	c.must(409, "POST", retry, body)
	body["reviewedBindings"] = []string{strings.Repeat("0", 64)}
	c.must(409, "POST", retry, body)
	body["reviewedBindings"] = []string{objects(consumer["bindings"])[0]["reviewToken"].(string)}
	body["recoveryConnectionId"] = "another"
	c.must(409, "POST", retry, body)
	body["recoveryConnectionId"] = w.connID
	w.user("operator").must(403, "POST", retry, body)
	c.must(204, "POST", base+"/"+w.connID+"/test-connection", nil)
	if w.dev.Calls("") != stoppedCalls+1 || w.deployment()["state"] != "needs_attention" {
		t.Fatal("testing the replacement must not resume a delivery")
	}
	c.must(202, "POST", retry, body)
	if connection(c)["stoppedDeliveries"] != nil {
		t.Fatal("duplicate retry offered")
	}
	w.drive()
	resumed := w.deployment()
	w.expect(resumed, "stage", "verified")
	for _, field := range []string{"id", "jobId", "versionId"} {
		w.expect(resumed, field, d[field])
	}
	if w.versionCount() != 2 || w.dev.Calls(fortiosdouble.CallImport) != 2 || w.auditActions()["connection_profile.delivery_resumed"] != 1 {
		t.Fatal("retry must retain the version and record one recovery")
	}
	for _, name := range []string{"deploy_failed", "credential_rejected"} {
		if slices.Contains(w.openAlerts(), name) {
			t.Fatalf("open alert %s", name)
		}
	}
}
