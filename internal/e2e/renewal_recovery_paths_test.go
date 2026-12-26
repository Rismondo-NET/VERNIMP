package e2e_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// Leave the first version on the wire and the next order due but not yet queued.
func dueOnDevice(w *world) {
	w.t.Helper()
	w.issue()
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	at, _ := renewalAt(w)
	w.clk.Set(at)
}

func restartAtUnknown(w *world, step string) {
	w.t.Helper()
	err := w.driveUntil(func() bool {
		var unknown bool
		err := w.app.DB.SQL().QueryRowContext(w.ctx, "SELECT EXISTS(SELECT 1 FROM steps WHERE name=? AND state=?)", step, engine.StepUnknown).Scan(&unknown)
		if err != nil {
			w.t.Fatal(err)
		}
		return unknown
	})
	if err != nil {
		w.t.Fatal(err)
	}
	w.restart()
	scheduleRenewal(w)
}

func checkRenewalCalls(w *world, orders int) {
	w.t.Helper()
	if o, f, v := w.ca.Requests(pebbletest.PathNewOrder), w.ca.Requests(pebbletest.PathFinalize), w.versionCount(); o != orders || f != 2 || v != 2 {
		w.t.Fatalf("orders, finalizations, versions = %d, %d, %d, want %d, 2, 2\n%s", o, f, v, orders, w.jobs())
	}
}

func TestRenewalPathLostOrder(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	dueOnDevice(w)
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.DropAfterServing})
	restartAtUnknown(w, "order")
	w.drive()
	// Without the URL the second order must expire unused. Only its
	// replacement may be finalized, under the same scheduled job.
	ca, err := store.GetCAProfile(w.ctx, w.app.DB.SQL(), w.caID)
	if err != nil {
		t.Fatal(err)
	}
	if ca.AbandonedOrders != 1 || renewalJobs(w) != 2 {
		t.Fatalf("abandoned orders = %d, issue jobs = %d, want 1 and 2", ca.AbandonedOrders, renewalJobs(w))
	}
	checkRenewalCalls(w, 3)
	w.expect(deliveryOf(w, w.consumerID), "stage", "verified")
}

func TestRenewalPathLostFinalize(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	dueOnDevice(w)
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathFinalize, Mode: pebbletest.DropAfterServing})
	restartAtUnknown(w, "finalize")
	if w.versionCount() != 1 || w.ca.Requests(pebbletest.PathFinalize) != 2 {
		t.Fatal("expected a submitted renewal without a downloaded version")
	}
	w.drive()
	checkRenewalCalls(w, 2)
	if got := w.probe(w.dev.Port).ServedLeafFingerprint; got != w.fingerprint() {
		t.Fatalf("listener serves %s after collecting the renewal, want %s", got, w.fingerprint())
	}
}

func TestRenewalPathLostBind(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	dueOnDevice(w)
	w.dev.SetFaults(fortiosdouble.Faults{DropAfterApply: true})
	restartAtUnknown(w, "bind_control")
	w.dev.SetFaults(fortiosdouble.Faults{})
	if w.dev.ServedFingerprint() != w.fingerprint() || w.renewalsCompleted() != 0 {
		t.Fatal("expected the new selection on the device but no completed renewal")
	}
	w.drive()
	if imports, binds := w.dev.Calls(fortiosdouble.CallImport), w.dev.Calls(fortiosdouble.CallBind); imports != 2 || binds != 2 {
		t.Fatalf("imports = %d, binds = %d, want one of each per version", imports, binds)
	}
	checkRenewalCalls(w, 2)
	w.expect(deliveryOf(w, w.consumerID), "stage", "verified")
	w.expect(w.endpointOn(deliveryOf(w, w.consumerID), w.dev.Port), "configuredFingerprint", w.fingerprint())
	if w.renewalsCompleted() != 1 {
		t.Fatal("renewal not completed after read-back and verification")
	}
}

func TestRenewalPathChangedListener(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.setPolicy(false)
	dueOnDevice(w)
	// Between selection and verification, the service starts presenting
	// another leaf. Management still presents the correct renewal.
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		return kind == "deploy" && step == "verify_control" && at == engine.AfterIntent
	}
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("expected interruption before the control probe, got %v", err)
	}
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.Service})
	foreign := w.probe(w.dev.ServicePort).ServedLeafFingerprint
	if foreign == "" || foreign == w.fingerprint() || w.probe(w.dev.Port).ServedLeafFingerprint != w.fingerprint() {
		t.Fatal("expected only the service listener to present a different leaf")
	}
	w.restart()
	w.drive()
	d := deliveryOf(w, w.consumerID)
	w.expect(d, "stage", "bound")
	w.expect(d, "state", "needs_attention")
	w.expect(d, "verifiedAt", nil)
	w.expect(w.endpointOn(d, w.dev.ServicePort), "servedFingerprint", foreign)
	if w.renewalsCompleted() != 0 || !slices.Contains(w.openAlerts(), "not_serving") {
		t.Fatal("wrong listener certificate must block completion and raise an alert")
	}
}

func TestRenewalPathBlackoutAtExpiry(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	dueOnDevice(w)
	first := renewalVersion(w)
	w.clk.Set(first.NotAfter.Add(-6 * time.Hour))
	w.saveBlackout(24 * time.Hour)
	writes := len(w.dev.Writes())
	w.drive()
	checkRenewalCalls(w, 2)
	if len(w.dev.Writes()) != writes || w.probe(w.dev.Port).ServedLeafFingerprint != first.Fingerprint || w.renewalsCompleted() != 0 {
		t.Fatal("the blackout must hold delivery and completion while the old leaf is served")
	}
	if !slices.Contains(w.openAlerts(), "delivery_window_expiry") {
		t.Fatalf("no warning that the served leaf expires during the blackout: %v", w.openAlerts())
	}
	w.endBlackout()
	w.drive()
	checkRenewalCalls(w, 2)
	if slices.Contains(w.openAlerts(), "delivery_window_expiry") || w.probe(w.dev.Port).ServedLeafFingerprint != w.fingerprint() {
		t.Fatal("opening the window did not deliver the renewal and retire the warning")
	}
}

func TestRenewalPathPartialSuccess(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.setPolicy(false)
	peer := fortiosdouble.Start(t)
	c := w.admin()
	conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "peer", "adapter": fortios.Type,
		"host": peer.Host, "port": peer.Port, "environment": "lab", "pins": []string{peer.FactoryPin()}, "token": peer.Token, "allowLoopback": true}))
	consumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "peer", "adapter": fortios.Type,
		"connectionProfileId": conn, "environment": "lab"}))
	w.approvePair(c, w.certID, consumer, fortios.KindAdminServerCert, nil)
	c.must(201, "POST", "/api/v1/consumers/"+consumer+"/bindings", map[string]any{"certificateId": w.certID, "kind": fortios.KindAdminServerCert,
		"endpoints": []map[string]any{{"host": peer.Host, "port": peer.Port, "sni": "fw.lab.example.test"}}})
	dueOnDevice(w)
	first := w.fingerprint()
	w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
	w.drive()
	w.expect(deliveryOf(w, consumer), "stage", "verified")
	failed := deliveryOf(w, w.consumerID)
	w.expect(failed, "state", "needs_attention")
	if w.probe(w.dev.Port).ServedLeafFingerprint != first || w.renewalsCompleted() != 0 {
		t.Fatal("one verified destination completed the renewal while another still served the old leaf")
	}
	w.restart()
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.admin().must(202, "POST", "/api/v1/jobs/"+failed["jobId"].(string)+"/retry", nil)
	w.drive()
	checkRenewalCalls(w, 2)
	if w.renewalsCompleted() != 1 || peer.Calls(fortiosdouble.CallBind) != 2 || w.probe(w.dev.Port).ServedLeafFingerprint != w.fingerprint() {
		t.Fatal("retry must complete the original renewal without rewriting the healthy destination")
	}
}
