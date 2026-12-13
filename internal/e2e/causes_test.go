package e2e_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// expectCause checks a cause object as the API shows it: the stable code, the
// severity, one sentence, and evidence that is an object.
func (w *world) expectCause(got any, code, severity string) map[string]any {
	w.t.Helper()
	c, _ := got.(map[string]any)
	if c == nil {
		w.t.Errorf("no cause, want %s", code)
		return map[string]any{}
	}
	if c["code"] != code || c["severity"] != severity {
		w.t.Errorf("cause %v / %v, want %s / %s (%v)", c["code"], c["severity"], code, severity, c)
	}
	if s, _ := c["summary"].(string); s == "" || strings.Contains(s, "step ") {
		w.t.Errorf("the summary must be one sentence in plain words, got %q", s)
	}
	ev, ok := c["evidence"].(map[string]any)
	if !ok {
		w.t.Errorf("evidence is not an object: %v", c)
	}
	return ev
}

// alertFor is the alert whose condition is, or starts with, the given one.
func (w *world) alertFor(condition string) map[string]any {
	w.t.Helper()
	for _, a := range objects(w.get("/api/v1/alerts")["alerts"]) {
		if c, _ := a["condition"].(string); c == condition || strings.HasPrefix(c, condition+":") {
			return a
		}
	}
	w.t.Fatalf("no alert %q", condition)
	return nil
}

// D13/14. A delivery that failed verification, was put back and whose putting
// back was proved by a probe is a warning in words, with the two fingerprints and
// the endpoint as evidence; the free text stays.
func TestFailedAndRolledBackVerifiedDeliveryIsAWarningWithEvidence(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	w.issue()
	w.drive()

	dep := w.deployment()
	w.expect(dep, "state", "rolled_back")
	ev := w.expectCause(dep["failure"], "served_other_certificate", "warning")
	if ev["expectedFingerprint"] != dep["versionFingerprint"] {
		t.Errorf("expected %v, the delivered version is %v", ev["expectedFingerprint"], dep["versionFingerprint"])
	}
	if got, _ := ev["servedFingerprint"].(string); got == "" || got == ev["expectedFingerprint"] {
		t.Errorf("served %q", got)
	}
	if got, _ := ev["endpoint"].(string); !strings.HasSuffix(got, ":"+strconv.Itoa(w.dev.AuthPort)) {
		t.Errorf("endpoint %q, want the authentication portal", got)
	}
	if list, _ := ev["endpoints"].([]any); len(list) != 1 {
		t.Errorf("endpoints: %v", ev["endpoints"])
	}
	if dep["error"] == "" || dep["cause"] == "" {
		t.Errorf("the free text is kept: %v", dep)
	}

	alert := w.alertFor("deploy_failed")
	w.expect(alert, "severity", "warning")
	w.expect(alert, "title", "Delivery failed and was rolled back")
	w.expectCause(alert["cause"], "served_other_certificate", "warning")
	if alert["message"] == "" {
		t.Error("the alert's message is kept")
	}
	// The consumer still asks for a look, in the same words.
	w.expectCause(w.get("/api/v1/consumers/" + w.consumerID)["attentionCause"], "served_other_certificate", "warning")
}

// A rollback whose restore could not be proved by a probe is an error: the state
// is not proven.
func TestRolledBackButUnprovedDeliveryStaysAnError(t *testing.T) {
	w := newWorld(t)
	w.fourBindings()
	w.issue()
	w.drive()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingIDOf(fortios.KindAdminServerCert)})
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "rolled_back")
	w.expectCause(dep["failure"], "rolled_back_by_administrator", "error")
	// It leaves something to look at, and says what.
	alert := w.alertFor("deploy_failed")
	w.expect(alert, "state", "open")
	w.expectCause(alert["cause"], "rolled_back_by_administrator", "error")
}

// What an administrator asked for is not a failure: the rollback of a verified
// delivery, itself verified everywhere, leaves no alert and no attention.
func TestAdministratorRollbackLeavesNothingToLookAt(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.deployedTwice()
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingIDOf(fortios.KindAuthCert)})
	w.drive()

	dep := w.deployment()
	w.expect(dep, "state", "rolled_back")
	w.expectCause(dep["failure"], "rolled_back_by_administrator", "info")
	for _, a := range objects(w.get("/api/v1/alerts")["alerts"]) {
		if a["state"] == "open" && a["objectType"] != "system" {
			t.Errorf("an object alert is open after a rollback an administrator asked for: %v", a)
		}
	}
	if got := w.get("/api/v1/consumers/" + w.consumerID); got["attention"] != nil || got["attentionCause"] != nil {
		t.Errorf("the consumer asks for attention: %v / %v", got["attention"], got["attentionCause"])
	}
}

// A rollback that itself failed is an error whose evidence names both failures.
func TestFailedRollbackCauseNamesTheDeliveryAndTheRollback(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal, FailBindsAfter: 1})
	w.issue()
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	ev := w.expectCause(dep["failure"], "rollback_failed", "error")
	if ev["deliveryCode"] != "served_other_certificate" || ev["rollbackCode"] == nil || ev["rollbackCode"] == "" {
		t.Errorf("evidence: %v", ev)
	}
}
