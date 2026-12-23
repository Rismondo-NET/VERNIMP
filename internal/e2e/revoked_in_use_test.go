package e2e_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func (w *world) revokedInUse() (open bool) {
	w.t.Helper()
	return slices.Contains(w.openAlerts(), "revoked_in_use")
}

func TestARevokedCertificateInUseIsReportedUntilAnotherOneIsSeen(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	path, body := acmeRevokeRequest(w)
	if w.revokedInUse() {
		t.Fatal("reported before the revocation")
	}
	w.admin().must(200, "POST", path, body)
	w.drive()
	alert := w.alertFor("revoked_in_use")
	w.expect(alert, "state", "open")
	w.expect(alert, "severity", "error")
	w.expect(alert, "objectType", "certificate")
	if m, _ := alert["message"].(string); !strings.Contains(m, "Version 1 is revoked and still in use at 1 binding.") || strings.Contains(m, "lab fw") {
		t.Errorf("message: %q", m)
	}
	use := objects(w.bindingView(w.consumerID, w.bindingID)["revokedInUse"])
	if len(use) != 1 || use[0]["version"] != float64(1) || use[0]["live"] != true || use[0]["seenAt"] == nil {
		t.Errorf("binding: %v", use)
	}

	// Neither time nor a restart closes it, and a failed replacement does not either.
	w.restart()
	w.wait(3 * time.Hour)
	w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	w.drive()
	if !w.revokedInUse() {
		t.Fatal("closed although the rollback put the revoked certificate back")
	}

	w.dev.SetFaults(fortiosdouble.Faults{})
	w.wait(3 * time.Hour)
	w.expect(w.deployment(), "stage", "verified")
	w.drive()
	if w.revokedInUse() {
		t.Error("still open after another version was seen")
	}
	if v := w.bindingView(w.consumerID, w.bindingID)["revokedInUse"]; v != nil {
		t.Errorf("binding: %v", v)
	}
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}

func TestAnUnconfirmedRevocationIsNotReportedAsRevoked(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	path, body := acmeRevokeRequest(w)
	w.ca.Inject(pebbletest.Fault{Path: "/revoke-cert", Mode: pebbletest.RespondUnavailable})
	if got := w.admin().must(200, "POST", path, body); got["state"] == "revoked" {
		t.Fatalf("setup: %v", got)
	}
	w.drive()
	if w.revokedInUse() || w.bindingView(w.consumerID, w.bindingID)["revokedInUse"] != nil {
		t.Error("an unconfirmed revocation is shown as revoked")
	}
}

func TestARevokedVersionNobodyUsesIsNotReported(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	path, body := acmeRevokeRequest(w)
	w.admin().must(200, "POST", path, body)
	w.drive()
	if w.revokedInUse() {
		t.Error("reported without a binding")
	}
}

// The first version is ordered after the pairing and delivered without another
// step. In production the delivery waits for its approval and says so.
func TestIssueAndDeliverAsksOnlyForTheMissingApproval(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	w.approvePair(c, w.certID, w.consumerID, fortios.KindAdminServerCert, nil)
	w.bindingID = id(w, c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{
		"kind": fortios.KindAdminServerCert, "certificateId": w.certID, "firstDelivery": "automatic",
		"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.Port, "sni": "fw.lab.example.test"}},
	}))
	if v := w.bindingView(w.consumerID, w.bindingID)["approvalNeeded"]; v != nil {
		t.Errorf("no version yet: %v", v)
	}
	w.markLegacyConsumerProduction(w.consumerID)
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	if w.hasDeployment() || len(w.dev.Writes()) != 0 {
		t.Fatal("delivered without an approval")
	}
	w.expect(w.bindingView(w.consumerID, w.bindingID), "approvalNeeded", true)
	w.standing(c, 60, "renew", "deliver")
	if v := w.bindingView(w.consumerID, w.bindingID)["approvalNeeded"]; v != nil {
		t.Errorf("approved: %v", v)
	}
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	if n := w.versionCount(); n != 1 {
		t.Errorf("versions: %d", n)
	}
}

// A leaked key is replaced only if the new version has another one.
func TestAReissueHasANewKeyAndTheCertificatePageShowsIt(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.clk.Advance(time.Hour)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	versions := objects(w.get("/api/v1/certificates/" + w.certID)["versions"])
	if len(versions) != 2 {
		t.Fatalf("versions: %d", len(versions))
	}
	first, _ := versions[0]["keyFingerprint"].(string)
	second, _ := versions[1]["keyFingerprint"].(string)
	if len(first) != 64 || len(second) != 64 || first == second {
		t.Errorf("key fingerprints %q and %q", first, second)
	}
}
