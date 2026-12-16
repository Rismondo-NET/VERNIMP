package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

func TestFirstDeliveryEmptyUpgradeSetStaysEmpty(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	w.bind(nil)
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID})
	// Reproduce a job pinned to an empty set at upgrade, now with a
	// binding on this consumer. An empty set cannot mean "all".
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE jobs SET params=json_set(params,'$.delivery_targets','') WHERE kind='deploy'`); err != nil {
		t.Fatal(err)
	}
	w.drive()
	d := w.deployment()
	if (d["state"] != "failed" && d["state"] != "needs_attention") || len(objects(d["bindings"])) > 0 || len(w.dev.Writes()) != 0 {
		t.Fatal("empty upgrade set admitted a later destination")
	}
}

func TestFirstDeliveryDoesNotExpandAQueuedManualPlan(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	w.bind(nil)
	base := "/api/v1/consumers/" + w.consumerID
	c := w.admin()
	c.must(202, "POST", base+"/deploy", map[string]any{"bindingId": w.bindingID})
	first := w.deployment()["id"]
	w.approvePair(c, w.certID, w.consumerID, fortios.KindAuthCert, nil)
	later := id(w, c.must(201, "POST", base+"/bindings", map[string]any{
		"kind": fortios.KindAuthCert, "certificateId": w.certID, "firstDelivery": "automatic",
		"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.AuthPort, "sni": "auth.lab.example.test"}},
	}))
	scheduleRenewal(w)
	if len(w.jobsOfKind("deploy")) != 2 {
		t.Fatal("expected two admissions before planning")
	}
	w.restart()
	w.drive()
	all := objects(w.get("/api/v1/deployments")["deployments"])
	if len(all) != 2 {
		t.Fatal("unexpected number of deliveries")
	}
	for _, d := range all {
		w.expect(d, "state", "succeeded")
		want := later
		if d["id"] == first {
			want = w.bindingID
		}
		if places := objects(d["bindings"]); len(places) != 1 || places[0]["bindingId"] != want {
			t.Fatal("each admitted job must plan only its own binding")
		}
	}
	if w.dev.Calls(fortiosdouble.CallAnyBind) != 2 || w.dev.Calls(fortiosdouble.CallBind) != 1 || w.versionCount() != 1 {
		t.Fatal("expected one selection per listener and no reissue")
	}
	// The two places share a device lock and can be checked on separate
	// passes. Each must still have its own current delivery after restart.
	w.restart()
	w.clk.Advance(6 * time.Hour)
	since := w.clk.Now().UnixMilli()
	for range 2 {
		backupOK(t, w.app.Service.Schedule(w.ctx))
		w.clk.Advance(time.Minute)
	}
	for binding, listeners := range map[string]int{w.bindingID: 2, later: 1} {
		var count int
		backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM observations
			WHERE binding_id=? AND checked_ms>=? AND fingerprint_match=1 AND purpose='deploy'`, binding, since).Scan(&count))
		if count != listeners {
			t.Errorf("expected %d managed rechecks for %s, got %d", listeners, binding, count)
		}
	}
	// A healthy sibling on another delivery must not close a live alert.
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.Service})
	w.expect(w.probeBinding(w.bindingID), "verified", false)
	w.expect(w.alertFor("not_serving"), "state", "open")
	w.expect(w.probeBinding(later), "verified", true)
	w.expect(w.alertFor("not_serving"), "state", "open")
	w.dev.SetFaults(fortiosdouble.Faults{LeafOnly: true})
	w.expect(w.probeBinding(w.bindingID), "verified", true)
	w.expect(w.alertFor("not_serving"), "state", "closed")
	w.expect(w.alertFor("chain_problem"), "state", "open")
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.expect(w.probeBinding(later), "verified", true)
	w.expect(w.alertFor("chain_problem"), "state", "open")
	w.expect(w.probeBinding(w.bindingID), "verified", true)
	w.expect(w.alertFor("chain_problem"), "state", "closed")
	if w.dev.Calls(fortiosdouble.CallAnyBind) != 2 || w.versionCount() != 1 {
		t.Fatal("rechecking the listeners triggered another delivery or issuance")
	}
}

func TestFirstDeliveryHoldOnDeviceDouble(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	base := "/api/v1/consumers/" + w.consumerID
	pair := func(kind, choice, name string, port int) string {
		t.Helper()
		c := w.admin()
		w.approvePair(c, w.certID, w.consumerID, kind, nil)
		return id(w, c.must(201, "POST", base+"/bindings", map[string]any{
			"kind": kind, "certificateId": w.certID, "firstDelivery": choice,
			"endpoints": []map[string]any{{"host": w.dev.Host, "port": port, "sni": name}},
		}))
	}
	held := pair(fortios.KindAdminServerCert, "hold", "fw.lab.example.test", w.dev.Port)
	w.drive()
	w.restart()
	w.admin().must(200, "POST", base+"/preview", map[string]any{"bindingId": held})
	for range 3 {
		w.drive()
	}
	if w.hasDeployment() || len(w.dev.Writes()) != 0 {
		t.Fatal("save only or preview reached the device write path")
	}
	auto := pair(fortios.KindAuthCert, "automatic", "auth.lab.example.test", w.dev.AuthPort)
	scheduleRenewal(w)
	jobs := w.jobsOfKind("deploy")
	if len(jobs) != 1 {
		t.Fatalf("wanted one delivery job, got %d", len(jobs))
	}
	bindings := objects(w.get(base)["bindings"])
	if len(bindings) != 2 {
		t.Fatal("expected the held and the requested binding")
	}
	for _, b := range bindings {
		if b["id"] == held && (b["firstDelivery"] != "hold" || b["deployment"] != nil) {
			t.Fatal("hold was bypassed by another delivery")
		}
		if b["id"] == auto {
			d, ok := b["deployment"].(map[string]any)
			if !ok || d["jobId"] != jobs[0]["id"] {
				t.Fatal("automatic binding did not show its queued job")
			}
		}
	}
	w.drive()
	d := w.deployment()
	w.expect(d, "state", "succeeded")
	if places := objects(d["bindings"]); len(places) != 1 || places[0]["bindingId"] != auto || w.dev.Calls(fortiosdouble.CallAnyBind) != 1 ||
		w.dev.Calls(fortiosdouble.CallBind) != 0 || w.probe(w.dev.AuthPort).ServedLeafFingerprint != w.fingerprint() ||
		w.probe(w.dev.Port).ServedLeafFingerprint != w.dev.FactoryFingerprint() {
		t.Fatal("scheduled job wrote outside its chosen service")
	}
	w.admin().must(202, "POST", base+"/deploy", map[string]any{"bindingId": held})
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	if w.dev.Calls(fortiosdouble.CallAnyBind) != 2 || w.dev.Calls(fortiosdouble.CallBind) != 1 ||
		w.probe(w.dev.Port).ServedLeafFingerprint != w.fingerprint() || w.versionCount() != 1 {
		t.Fatal("explicit delivery did not change just the remaining service")
	}
}
