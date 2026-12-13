package e2e_test

import (
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/redfish"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/redfishdouble"
)

func redfishBinding(profile string) adapters.Binding {
	params := map[string]string{redfish.ParamManager: redfishdouble.Manager}
	if profile != "" {
		params[redfish.OptionDevice] = profile
	}
	return adapters.Binding{Kind: redfish.KindHTTPS, Params: params}
}

func TestRedfishDeliveryResumeAndRollback(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	d := redfishdouble.Start(t, w.clk, true)
	a := redfish.New()
	const host = "bmc.lab.example.test"
	pairM21CertificateDevice(w, a, host, d.Port, d.FactoryPin(), d.Credential, redfishBinding("dmtf-reset"))
	d.SetFaults(redfishdouble.Faults{LoseReplaceReply: true, LoseResetReply: true, Downtime: 25 * time.Second})
	m21Deliver(w, 1, true)
	w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
		return kind == "deploy" && step == "apply" && point == engine.BeforeOutcome
	}
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("the delivery did not stop after the BMC reset: %v\n%s", err, w.jobs())
	}
	w.restart()
	installM21Adapter(w, a, host)
	w.drive()
	first := w.fingerprint()
	m21AssertVerified(w, first)
	if d.Outages() == 0 {
		t.Fatal("delivery did not read back during the simulated reboot")
	}
	if _, writes, resets := d.Counts(); writes != 1 || resets != 1 {
		t.Fatalf("Redfish write was repeated: %d replacements, %d resets", writes, resets)
	}
	bindings := objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"])
	if len(bindings) != 1 || bindings[0]["params"].(map[string]any)[redfish.OptionDevice] != "dmtf-reset" {
		t.Fatal("the selected Redfish profile was not saved on the binding")
	}
	d.SetFaults(redfishdouble.Faults{})
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	m21Deliver(w, 2, false)
	w.drive()
	m21AssertVerified(w, w.fingerprint())
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingID})
	w.drive()
	if _, writes, resets := d.Counts(); d.Served() != first || writes != 3 || resets != 3 {
		t.Fatalf("Redfish did not restore the vault-held keypair, writes=%d resets=%d\n%s", writes, resets, w.jobs())
	}
	m21AssertNoSecrets(w, d.Credential, d.KeyMarkers())
}

func TestRedfishProductionGateAndIdentityChange(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	w.singleUse(w.admin(), "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	d := redfishdouble.Start(t, w.clk, false)
	pairM21CertificateDevice(w, redfish.New(), "bmc.lab.example.test", d.Port, d.FactoryPin(), d.Credential, redfishBinding("dmtf"))
	before, _, _ := d.Counts()
	w.refusedFor(w.admin(), "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID}, "deliver")
	if after, writes, resets := d.Counts(); after != before || writes != 0 || resets != 0 {
		t.Fatal("the Redfish device was contacted before delivery approval")
	}
	path := "/api/v1/connection-profiles/" + w.connID + "/inventory"
	w.admin().must(200, "POST", path, nil)
	d.SetFaults(redfishdouble.Faults{WrongIdentity: true})
	bad := w.admin().must(502, "POST", path, nil)
	w.expectCause(bad["cause"], "device_identity_changed", "warning")
}

func TestRedfishPartialApplyParksWithoutRepeating(t *testing.T) {
	for _, decision := range []string{"restart_again", "confirm_restarted"} {
		t.Run(decision, func(t *testing.T) {
			testRedfishResetDecision(t, decision)
		})
	}
}

func testRedfishResetDecision(t *testing.T, decision string) {
	t.Helper()
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	d := redfishdouble.Start(t, w.clk, true)
	pairM21CertificateDevice(w, redfish.New(), "bmc.lab.example.test", d.Port, d.FactoryPin(), d.Credential, redfishBinding("dmtf-reset"))
	original := d.Served()
	d.SetFaults(redfishdouble.Faults{KeepServingOld: true, LoseResetReply: true})
	m21Deliver(w, 1, true)
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	if _, writes, resets := d.Counts(); writes != 1 || resets != 1 || dep.State != "needs_attention" ||
		dep.FailureCode != "service_apply_unknown" || dep.FailureEvidence["observeOnly"] == true || d.Served() != original {
		t.Fatalf("Redfish did not park a partially applied certificate, writes=%d resets=%d\n%s", writes, resets, w.jobs())
	}
	intent := dep.FailureEvidence["applyIntent"]
	path := "/api/v1/jobs/" + dep.JobID + "/retry"
	c := w.admin()
	c.must(409, "POST", path, nil)
	c.must(409, "POST", path, map[string]any{"applyIntent": intent, "applyResolution": "check_again"})
	wantResets := 1
	if decision == "restart_again" {
		d.SetFaults(redfishdouble.Faults{Downtime: 25 * time.Second})
		wantResets++
	} else {
		d.Activate()
	}
	beforeRetry, _ := d.CertificateReads()
	c.must(202, "POST", path, map[string]any{"applyIntent": intent, "applyResolution": decision})
	w.drive()
	m21AssertVerified(w, w.fingerprint())
	if _, writes, resets := d.Counts(); writes != 1 || resets != wantResets {
		t.Fatalf("%s wrote %d replacements and %d resets", decision, writes, resets)
	}
	if _, reads := d.CertificateReads(); wantResets == 2 && (len(reads) != 2 || reads[1] <= beforeRetry) {
		t.Fatalf("restart was not preceded by a certificate resource read: %v", reads)
	}
	if w.auditActions()["deployment.service_apply_resolved"] != 1 {
		t.Fatal("the service decision was not audited")
	}
}

func TestRedfishDefaultDeliveryWithLostReplaceAndLossyRollback(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	d := redfishdouble.Start(t, w.clk, false)
	pairM21CertificateDevice(w, redfish.New(), "bmc.lab.example.test", d.Port, d.FactoryPin(), d.Credential, redfishBinding(""))
	d.SetFaults(redfishdouble.Faults{LoseReplaceReply: true, Downtime: 25 * time.Second})
	m21Deliver(w, 1, true)
	w.drive()
	fp := w.fingerprint()
	m21AssertVerified(w, fp)
	if _, writes, resets := d.Counts(); writes != 1 || resets != 0 || d.Outages() == 0 {
		t.Fatalf("default Redfish delivery did not reconcile the lost replace: %d writes, %d resets, %d outage reads",
			writes, resets, d.Outages())
	}
	if w.auditActions()["deployment.lossy_rollback_acknowledged"] != 1 {
		t.Fatal("the acknowledgement that the previous key was unavailable was not audited")
	}
	c := w.admin()
	job := c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingID})
	w.drive()
	failure := w.get("/api/v1/jobs/" + job["jobId"].(string))
	w.expectCause(failure["cause"], "rollback_version_key_unavailable", "error")
	if _, writes, resets := d.Counts(); writes != 1 || resets != 0 || d.Served() != fp {
		t.Fatal("rollback without a retained key changed the device")
	}
	m21AssertNoSecrets(w, d.Credential, d.KeyMarkers())
}
