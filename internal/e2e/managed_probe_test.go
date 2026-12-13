package e2e_test

import (
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/graphdouble"
)

func TestManagedProbeRecoversAppProxyAfterMissedWindow(t *testing.T) {
	w, c, d, _, consumer := entraDeliveryFixture(t, graphdouble.Options{}, 0)
	// Withhold the loopback address, keeping the fixed test network in force.
	host := d.Apps[0].Host
	address := d.Endpoints[host]
	delete(d.Endpoints, host)
	submitEntraDelivery(w, c, consumer)
	driveEntraJobs(w)
	before := w.deploymentFor(consumer)
	if before.State != deploy.StateSucceeded || before.Stage != "bound" || !slices.Contains(w.openAlerts(), "not_serving") {
		t.Fatalf("missing endpoint did not leave a bound delivery with an alert: %s", w.jobs())
	}
	d.Endpoints[host] = address
	jobs := w.jobCount()
	attempts, uploads, tokens, lists := d.Counts()
	w.clk.Advance(29 * time.Minute)
	backupOK(t, w.app.Service.Schedule(w.ctx))
	if w.deploymentFor(consumer).Stage != "bound" {
		t.Fatal("automatic recheck ran too soon")
	}
	w.clk.Advance(time.Minute)
	backupOK(t, w.app.Service.Schedule(w.ctx))
	after := w.deploymentFor(consumer)
	if after.ID != before.ID || after.Stage != "verified" || after.FailureCode != "" || slices.Contains(w.openAlerts(), "not_serving") {
		t.Fatalf("same delivery was not verified after endpoint recovery: %s %s", after.Stage, after.FailureCode)
	}
	if a, u, tok, l := d.Counts(); a != attempts || u != uploads || tok != tokens || lists != l || jobs != w.jobCount() {
		t.Fatal("rechecking the served certificate must not submit jobs or call Graph")
	}
	obs, err := store.ListObservations(w.ctx, w.app.DB.SQL(), after.ID)
	backupOK(t, err)
	last := obs[len(obs)-1]
	if last.Host != host || last.SNI != host || last.Port != 443 || !last.FingerprintMatch || !last.NameMatch || last.ChainResult != "trusted" {
		t.Fatalf("incorrect public endpoint or TLS result: %+v", last)
	}
}

func TestManagedProbeRespectsHoldsAndRechecksMismatch(t *testing.T) {
	w := newWorld(t)
	w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.issue()
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	checks := func() int {
		t.Helper()
		o, err := store.ListObservations(w.ctx, w.app.DB.SQL(), dep.ID)
		backupOK(t, err)
		return len(o)
	}
	initial := checks()
	run := func(want int) {
		t.Helper()
		backupOK(t, w.app.Service.Schedule(w.ctx))
		if got := checks(); got != want {
			t.Fatalf("want %d observations, got %d", want, got)
		}
	}
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	w.clk.Advance(5*time.Hour + 59*time.Minute)
	w.restart()
	run(initial)
	w.clk.Advance(time.Minute)
	job, err := w.app.Engine.Job(w.ctx, dep.JobID)
	backupOK(t, err)
	release, ok := w.app.Engine.TryReadLock(job.LockKey)
	if !ok {
		t.Fatal("test could not reserve device lock")
	}
	run(initial)
	release()
	for _, path := range []string{"/api/v1/certificates/" + w.certID, "/api/v1/consumers/" + w.consumerID} {
		w.admin().must(204, "PUT", path+"/paused", map[string]bool{"paused": true})
		w.clk.Advance(time.Minute)
		run(initial)
		w.admin().must(204, "PUT", path+"/paused", map[string]bool{"paused": false})
	}
	backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "system", "restore", backup.ConditionRestored, "restored"))
	w.clk.Advance(time.Minute)
	run(initial)
	w.admin().must(204, "POST", "/api/v1/restore/acknowledge", map[string]bool{"inventoryReviewed": true})
	run(initial + 1)
	if !slices.Contains(w.openAlerts(), "not_serving") {
		t.Fatal("the recheck did not report the wrong served fingerprint")
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.clk.Advance(30 * time.Minute)
	run(initial + 2)
	if slices.Contains(w.openAlerts(), "not_serving") {
		t.Fatal("the recheck did not close the mismatch alert")
	}
}

func TestManagedProbeWarnsOnServedExpiryAndRetiresTheAlert(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.issue()
	w.drive()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	w.clk.Set(v.NotAfter.Add(-10 * 24 * time.Hour))
	backupOK(t, w.app.Service.Schedule(w.ctx))
	if !slices.Contains(w.openAlerts(), "live_expiring") {
		t.Fatal("expected a separate warning for the observed expiring leaf")
	}
	w.setEndpoints(binding)
	if slices.Contains(w.openAlerts(), "live_expiring") {
		t.Fatal("removing verification left an orphan expiry alert")
	}
	w.clk.Advance(6 * time.Hour)
	before := len(w.dev.CallsList())
	backupOK(t, w.app.Service.Schedule(w.ctx))
	if len(w.dev.CallsList()) != before || slices.Contains(w.openAlerts(), "live_expiring") {
		t.Fatal("a binding without endpoints should no longer be checked")
	}
}

func TestManagedProbePreservesIndependentChainResult(t *testing.T) {
	w := newWorld(t)
	w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.issue()
	w.drive()
	w.dev.SetFaults(fortiosdouble.Faults{LeafOnly: true})
	w.clk.Advance(6 * time.Hour)
	backupOK(t, w.app.Service.Schedule(w.ctx))
	if alerts := w.openAlerts(); !slices.Contains(alerts, "chain_problem") || slices.Contains(alerts, "not_serving") {
		t.Fatalf("chain and fingerprint results should remain separate: %v", alerts)
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.clk.Advance(30 * time.Minute)
	backupOK(t, w.app.Service.Schedule(w.ctx))
	if slices.Contains(w.openAlerts(), "chain_problem") {
		t.Fatal("a complete chain did not close the chain warning")
	}
}
