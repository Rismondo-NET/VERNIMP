package e2e_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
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
	w.drive()
	if w.dev.Calls("") != 1 || w.connection().Status != store.StatusCredentialRejected {
		t.Fatal("a rejected token must stop further contact")
	}
	// Only an administrator's test sends it again, once, and a second refusal
	// leaves the connection as it was.
	w.user("operator").must(403, "POST", path, nil)
	w.expectCause(c.must(502, "POST", path, nil)["cause"], "credential_rejected", "warning")
	if w.dev.Calls("") != 2 || w.connection().Status != store.StatusCredentialRejected || !slices.Contains(w.openAlerts(), "credential_rejected") {
		t.Fatal("a second refusal must keep the connection rejected")
	}
	c.must(204, "PUT", base+"/credential", map[string]any{"token": w.dev.Token})
	c.must(204, "POST", path, nil)
	if w.connection().DeviceIdentity == "" || w.dev.Calls("") != 3 || w.dev.Calls(fortiosdouble.CallImport) != 0 || w.hasDeployment() {
		t.Fatalf("expected identity only, got %v", w.dev.CallsList())
	}
	for _, action := range []string{"connection_profile.credential_tested.intent", "connection_profile.credential_tested"} {
		if w.auditActions()[action] != 3 {
			t.Fatalf("missing audit for %s", action)
		}
	}
	w.dev.SetFaults(fortiosdouble.Faults{Status: 429, RetryAfter: "600"})
	w.expectCause(c.must(502, "POST", path, nil)["cause"], "device_rate_limited", "warning")
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.expectCause(c.must(502, "POST", path, nil)["cause"], "device_rate_limited", "warning")
	if w.dev.Calls("") != 4 {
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

// The system refused the credential for a reason that is solved now: the same
// credential works again after one test, and the deliveries can resume.
func TestStoredCredentialWorksAgainAfterATest(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.renew()
	w.dev.SetFaults(fortiosdouble.Faults{Status: 401})
	w.drive()
	c := w.admin()
	base := "/api/v1/connection-profiles"
	path := base + "/" + w.connID + "/test-connection"
	stopped := func() []map[string]any {
		t.Helper()
		for _, p := range objects(c.must(200, "GET", base, nil)["connectionProfiles"]) {
			if p["id"] == w.connID {
				return objects(p["stoppedDeliveries"])
			}
		}
		t.Fatal("connection not found")
		return nil
	}
	failure := w.deployment()["failure"].(map[string]any)
	evidence := failure["evidence"].(map[string]any)
	if w.connection().Status != store.StatusCredentialRejected || evidence["connectionProfileId"] != w.connID || evidence["credentialReplaced"] != nil {
		t.Fatalf("the failure must name its connection: %v", failure)
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	calls := w.dev.Calls("")
	secret := w.connection().AuthSecretID
	c.must(204, "POST", path, nil)
	if p := w.connection(); w.dev.Calls("") != calls+1 || p.Status != store.StatusOK || p.StatusDetail != "" || p.AuthSecretID != secret {
		t.Fatalf("one call must settle it: %d calls, %+v", w.dev.Calls("")-calls, p.Status)
	}
	if slices.Contains(w.openAlerts(), "credential_rejected") {
		t.Fatal("the alert stays open")
	}
	w.drive()
	d := w.deployment()
	if d["state"] != "needs_attention" && d["state"] != "failed" {
		t.Fatalf("a delivery resumed by itself: %v", d["state"])
	}
	if list := stopped(); len(list) != 1 || list[0]["id"] != d["id"] {
		t.Fatalf("stopped deliveries: %v", list)
	}
	token := objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"])[0]["reviewToken"].(string)
	c.must(202, "POST", "/api/v1/deployments/"+d["id"].(string)+"/retry", map[string]any{"recoveryConnectionId": w.connID, "reviewedBindings": []string{token}})
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	if len(stopped()) != 0 || w.versionCount() != 2 {
		t.Fatal("the retry must finish the same version")
	}
}

// One rejected credential stops every delivery of the connection. They are
// offered oldest first, because a delivery does not continue while a newer one
// of the same consumer runs: in this order all of them can continue at once.
func TestStoppedDeliveriesAreOfferedInTheOrderInWhichTheyCanContinue(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	c := w.admin()
	first := w.certID
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "lab sign-in", "names": []string{"signin.lab.example.test"},
		"caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab", "keyPolicy": "ecdsa-p256"}))
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "signin.lab.example.test"}})
	second := w.certID
	w.issue()
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	w.dev.SetFaults(fortiosdouble.Faults{Status: 401})
	for _, certificate := range []string{first, second} {
		c.must(202, "POST", "/api/v1/certificates/"+certificate+"/force-renew", nil)
		w.drive()
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	c.must(204, "POST", "/api/v1/connection-profiles/"+w.connID+"/test-connection", nil)
	w.drive()
	var stopped []map[string]any
	for _, p := range objects(c.must(200, "GET", "/api/v1/connection-profiles", nil)["connectionProfiles"]) {
		if p["id"] == w.connID {
			stopped = objects(p["stoppedDeliveries"])
		}
	}
	if len(stopped) != 2 || stopped[0]["certificateName"] == "lab sign-in" || stopped[1]["certificateName"] != "lab sign-in" {
		t.Fatalf("stopped deliveries: %v", stopped)
	}
	for _, d := range stopped {
		var tokens []string
		for _, b := range objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"]) {
			if b["certificateName"] == d["certificateName"] {
				tokens = append(tokens, b["reviewToken"].(string))
			}
		}
		c.must(202, "POST", "/api/v1/deployments/"+d["id"].(string)+"/retry", map[string]any{"recoveryConnectionId": w.connID, "reviewedBindings": tokens})
	}
	w.drive()
	for _, d := range objects(w.get("/api/v1/deployments")["deployments"]) {
		if d["state"] != "succeeded" {
			t.Errorf("%s version %v: %v", d["certificateName"], d["versionNumber"], d["state"])
		}
	}
}
