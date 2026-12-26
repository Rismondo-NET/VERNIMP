package e2e_test

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// Hold a delivery inside the engine, after it has taken a worker slot and
// its device lock. Four more deliveries must finish with only one slot free.
func TestLifecycleRecoveryFleet(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true})
	c := w.admin()
	ca := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Fleet issuer", "environment": "lab", "leafValidityDays": 30}))
	var ports []int
	for i := range 5 {
		device := w.dev
		if i != 0 {
			device = fortiosdouble.Start(t)
		}
		name := fmt.Sprintf("portal-%d.lab.example.test", i)
		conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": name, "adapter": fortios.Type,
			"environment": "lab", "host": device.Host, "port": device.Port, "allowLoopback": true,
			"pins": []string{device.FactoryPin()}, "token": device.Token}))
		w.consumerID = id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{
			"name": name, "adapter": fortios.Type, "connectionProfileId": conn, "environment": "lab"}))
		w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": name, "environment": "lab",
			"names": []string{name}, "keyPolicy": "ecdsa-p256", "caProfileId": ca, "renewBeforeDays": 10}))
		w.bindKindWith(c, fortios.KindAuthCert, nil, []endpoint{{device.AuthPort, name}})
		c.must(202, "POST", certificatesURL+w.certID+"/issue", nil)
		ports = append(ports, device.AuthPort)
	}
	w.drive()
	due, _ := renewalAt(w)
	w.clk.Set(due.Add(time.Minute))
	c = w.admin()
	scheduleRenewal(w)
	jobs := w.jobsOfKind("issue")
	if len(jobs) != 2*len(ports) {
		t.Fatalf("expected all five renewals in one pass, got %d issue jobs", len(jobs))
	}
	verified := func(version float64) int {
		t.Helper()
		n := 0
		for _, d := range objects(c.must(200, "GET", "/api/v1/deployments", nil)["deployments"]) {
			if d["versionNumber"] == version && d["stage"] == "verified" && d["state"] == "succeeded" {
				n++
			}
		}
		return n
	}
	if verified(1) != len(ports) {
		t.Fatal("not every device started on the first version")
	}
	first := map[int]string{}
	for _, port := range ports {
		first[port] = w.probe(port).ServedLeafFingerprint
		if first[port] == "" {
			t.Fatal("missing initial leaf")
		}
	}
	var held atomic.Bool
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer func() {
		unblock()
		w.app.Engine.Wait()
	}()
	w.app.Engine.Concurrency = 2
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		if kind == "deploy" && step == "plan" && at == engine.AfterIntent && held.CompareAndSwap(false, true) {
			<-release
		}
		return false
	}
	backupOK(t, w.driveUntil(func() bool { return held.Load() && verified(2) == len(ports)-1 }))
	old := 0
	for _, port := range ports {
		if got := w.probe(port).ServedLeafFingerprint; got == "" {
			t.Fatal("listener stopped answering")
		} else if got == first[port] {
			old++
		}
	}
	if old != 1 {
		t.Fatalf("%d listeners still serve the first version while one is blocked", old)
	}
	unblock()
	w.app.Engine.Wait()
	w.drive()
	if verified(2) != len(ports) || w.versionCount() != 2*len(ports) || len(w.jobsOfKind("issue")) != len(jobs) {
		t.Fatalf("release repeated an order or left a listener unverified\n%s", w.jobs())
	}
}
