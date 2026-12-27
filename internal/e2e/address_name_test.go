package e2e_test

import (
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/truenasdouble"
)

// namedWorld is a system that VERNIMP reaches by its IP address and that has
// the certificate for its name.
func namedWorld(t *testing.T) (*world, *truenasdouble.Double) {
	t.Helper()
	w, d := trueNASWorld(t, "truenas", false)
	c := w.admin()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w, c, 1))
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	return w, d
}

func (w *world) checkedAs() (string, bool) {
	w.t.Helper()
	obs, err := store.ListObservations(w.ctx, w.app.DB.SQL(), w.deploymentFor(w.consumerID).ID)
	backupOK(w.t, err)
	last := obs[len(obs)-1]
	return last.SNI, last.NameMatch
}

// probeNow lets the next planned live check run.
func (w *world) probeNow() {
	w.t.Helper()
	w.clk.Advance(6*time.Hour + time.Minute)
	backupOK(w.t, w.app.Service.Schedule(w.ctx))
	w.drive()
}

func TestSystemAddedByItsAddressIsCheckedByName(t *testing.T) {
	w, d := namedWorld(t)
	want := func(step string) {
		t.Helper()
		if name, ok := w.checkedAs(); name != "lab.example.test" || !ok || slices.Contains(w.openAlerts(), "name_mismatch") {
			t.Fatalf("%s: checked as %q, match %v, alerts %v", step, name, ok, w.openAlerts())
		}
	}
	want("after the delivery")

	// A renewal keeps the name, also when the certificate names another one first.
	w.exec(`UPDATE certificates SET names='["other.lab.example.test","lab.example.test"]' WHERE id=?`, w.certID)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	c := w.admin()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w, c, 2))
	w.drive()
	if d.CurrentFingerprint() != w.fingerprint() {
		t.Fatalf("the renewal was not delivered\n%s", w.jobs())
	}
	want("after the renewal")

	// A certificate without the name is a real error, and stays one.
	w.exec(`UPDATE certificates SET names='["other.lab.example.test"]' WHERE id=?`, w.certID)
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w, c, 3))
	w.drive()
	w.probeNow()
	if name, ok := w.checkedAs(); name != "lab.example.test" || ok || !slices.Contains(w.openAlerts(), "name_mismatch") {
		t.Fatalf("checked as %q, match %v, alerts %v", name, ok, w.openAlerts())
	}
}

// Before this rule the address itself was checked. The alert of such a place
// closes with its next live check, and another certificate still raises one.
func TestOldAlertAboutTheAddressCloses(t *testing.T) {
	w, _ := namedWorld(t)
	dep := w.deploymentFor(w.consumerID)
	w.exec(`UPDATE bindings SET endpoints='[]'`)
	w.exec(`UPDATE deployment_bindings SET endpoints=json_set(endpoints,'$[0].sni','127.0.0.1')`)
	w.exec(`UPDATE observations SET sni='127.0.0.1',name_match=0`)
	backupOK(t, w.app.Deployer.SettleAlerts(w.ctx, dep.ID, true))
	if !slices.Contains(w.openAlerts(), "name_mismatch") {
		t.Fatal("the old state has no alert")
	}
	w.probeNow()
	if name, ok := w.checkedAs(); name != "lab.example.test" || !ok || slices.Contains(w.openAlerts(), "name_mismatch") {
		t.Fatalf("checked as %q, match %v, alerts %v", name, ok, w.openAlerts())
	}
	if got := w.deploymentFor(w.consumerID); got.State != deploy.StateSucceeded || got.Stage != "verified" {
		t.Fatalf("the delivery became %s/%s", got.State, got.Stage)
	}
	if n := w.count(`SELECT count(*) FROM audit_log WHERE action='binding.endpoints_changed'`); n != 1 {
		t.Fatalf("%d records of the change", n)
	}
	// M4: a former team's report reads what the delivery had, not the place's [].
	if n := w.count(`SELECT count(*) FROM audit_log WHERE action='binding.endpoints_changed' AND actor='system' AND detail->>'$.plan[0].sni'='127.0.0.1'`); n != 1 {
		t.Fatal("the change does not record the delivery's plan")
	}
	w.probeNow()
	if n := w.count(`SELECT count(*) FROM audit_log WHERE action='binding.endpoints_changed'`); n != 1 {
		t.Fatalf("%d records after another check", n)
	}
	w.exec(`UPDATE versions SET fingerprint='another'`) // what the device serves is not this version
	w.probeNow()
	if !slices.Contains(w.openAlerts(), "not_serving") {
		t.Fatalf("another certificate raised no alert: %v", w.openAlerts())
	}
}

// The name is the one entered for this system, not the first of a certificate
// that serves others too.
func TestSetupSavesTheEnteredName(t *testing.T) {
	w, _ := trueNASWorld(t, "truenas", false)
	c := w.admin()
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	setup, _ := w.draftSetup(c, map[string]any{"places": []map[string]any{{"kind": "web_ui"}}, "certificateId": w.certID, "names": []string{"nas.lab.example.test"}, "unattended": true})
	w.runSetup(c, setup)
	w.drive()
	if name, ok := w.checkedAs(); name != "nas.lab.example.test" || !ok {
		t.Fatalf("checked as %q, match %v\n%s", name, ok, w.jobs())
	}
	w.expect(w.get(setups+"/"+setup), "state", "finished")
}
