package e2e_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

func TestReportRevokedLeafAndReplacement(t *testing.T) {
	w, caID, leaf := boundIssuingLeaf(t)
	w.drive()
	token, err := w.app.Service.Metrics.Rotate(w.ctx, "test-admin")
	backupOK(t, err)
	defer token.Zero()
	check := func(state string, active, revoked int) {
		t.Helper()
		viewer := w.user("viewer")
		w.expect(viewer.must(200, "GET", "/api/v1/certificates/"+w.certID, nil), "state", state)
		found := false
		for _, row := range objects(viewer.must(200, "GET", "/api/v1/reports/certificates", nil)["certificates"]) {
			if row["id"] == w.certID {
				w.expect(row, "state", state)
				found = true
			}
		}
		if !found {
			t.Fatal("current leaf absent from inventory")
		}
		req := httptest.NewRequestWithContext(w.ctx, http.MethodGet, "/metrics", nil)
		req.Header.Set("Authorization", "Bearer "+string(token.Reveal()))
		rec := httptest.NewRecorder()
		w.app.Service.Metrics.ServeHTTP(rec, req)
		for label, count := range map[string]int{"active": active, "revoked": revoked} {
			line := fmt.Sprintf("vernimp_certificates{state=%q} %d\n", label, count)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), line) {
				t.Errorf("scrape returned HTTP %d, wanted %s", rec.Code, line)
			}
		}
	}
	check("valid", 1, 0)
	revokeDeliveryLeaf(w, caID, leaf)
	check("revoked", 0, 1)
	w.clk.Advance(time.Hour)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	check("valid", 1, 0)
}

func TestReportExpiryDigestIncludesScopedFailedFirstIssue(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	admin := w.admin()
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	channel := id(w, admin.must(201, "POST", channelPath, webhookInput("First issue", h, "")))
	for _, rule := range objects(admin.must(200, "GET", rulePath, nil)["rules"]) {
		admin.must(204, "DELETE", rulePath+"/"+rule["id"].(string), nil)
	}
	rule := admin.must(201, "POST", rulePath, map[string]any{
		"name": "Daily expiry", "events": []string{"expiry_digest"}, "channel_ids": []string{channel}, "delivery": "summary",
		"certificate_ids": []string{w.certID}, "schedule": map[string]any{"frequency": "daily", "time_zone": "UTC", "hour": 9},
	})
	for _, cert := range []string{w.certID, m14AddCertificate(w, "Other certificate", "other.lab.example.test")} {
		backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "certificate", cert, "issuance_failed", "First order failed"))
	}
	due, err := time.Parse(time.RFC3339, rule["next_at"].(string))
	backupOK(t, err)
	w.clk.Set(due)
	notifyTick(w)
	msg := m14Digest(t, h, 0)
	if len(msg.Expired)+len(msg.UpcomingExpiries) != 0 || len(msg.RenewalAttention) != 1 || msg.RenewalAttention[0].Object.ID != w.certID {
		t.Fatal("expected only the selected first issuance failure and no expiry")
	}
	backupOK(t, w.app.Audit.CloseAlert(w.ctx, w.app.DB.SQL(), "certificate", w.certID, "issuance_failed"))
	w.clk.Advance(24 * time.Hour)
	notifyTick(w)
	if len(h.Requests()) != 1 {
		t.Fatal("closed or unscoped alert triggered another digest")
	}
}

func TestReportVerificationRequiresLatestEvidenceForEachEndpoint(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	viewer := w.user("viewer")
	check := func(verified, failed, missing float64) {
		t.Helper()
		cert := viewer.must(200, "GET", "/api/v1/certificates/"+w.certID, nil)
		report := objects(viewer.must(200, "GET", "/api/v1/reports/certificates", nil)["certificates"])[0]
		w.expect(cert, "verifiedBindings", verified)
		w.expect(cert, "failedBindings", failed)
		w.expect(cert, "notVerifiedBindings", missing)
		w.expect(report, "bindings_verified", verified)
		w.expect(report, "bindings_failed", failed)
		w.expect(report, "bindings_not_verified", missing)
	}
	check(1, 0, 0)
	q := w.app.DB.SQL()
	dep := id(w, w.deployment())
	places, err := store.ListDeploymentBindings(w.ctx, q, dep)
	backupOK(t, err)
	ep := places[0].Endpoints[0]
	ep.SNI = "another.lab.example.test"
	endpoints := append(places[0].Endpoints, ep)
	backupOK(t, store.SetBindingEndpoints(w.ctx, q, w.bindingID, endpoints))
	backupOK(t, store.SetDeploymentBindingEndpoints(w.ctx, q, dep, w.bindingID, endpoints, false))
	check(0, 0, 1)
	probe := func(purpose string, match bool) {
		t.Helper()
		served := places[0].ConfiguredFP
		if !match {
			served = strings.Repeat("a", 64)
		}
		backupOK(t, store.CreateObservation(w.ctx, q, store.Observation{
			ID: store.NewID("obs"), DeploymentID: dep, BindingID: w.bindingID, Host: ep.Host, Port: ep.Port, SNI: ep.SNI,
			Checked: w.clk.Now(), Purpose: purpose, FingerprintMatch: match, ChainResult: "trusted",
			Expected: places[0].ConfiguredFP, ServedLeafFP: served, NameMatch: true,
		}))
	}
	// Only the check by the server makes the changed place verified again.
	w.admin().must(200, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID+"/probe", nil)
	check(1, 0, 0)
	probe("deploy", false)
	check(0, 1, 0)
	probe("deploy", true)
	check(1, 0, 0)
	probe("rollback", true)
	check(0, 0, 1)
	probe("deploy", true)
	check(1, 0, 0)
	w.clk.Advance(time.Minute)
	backupOK(t, store.SetDeploymentBindingConfigured(w.ctx, q, dep, places[0].Key, places[0].ConfiguredFP, w.clk.Now()))
	check(0, 0, 1)
}
