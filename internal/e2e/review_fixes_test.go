package e2e_test

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// Finding 1 of the second review. A connection that is verified by trusted
// roots has no pin to remember; the key the management listener had before the
// change was nevertheless needed to restore it, and its absence left the
// listener on the new certificate with a place marked "restoring" although
// nothing had been written.
func TestRollbackOfTheManagementBindingOnARootsOnlyProfile(t *testing.T) {
	w := newWorld(t)
	w.configure(options{rootsOnly: true})
	if pins := w.connection().Pins; len(pins) != 0 {
		t.Fatalf("the fixture must have no pin: %v", pins)
	}
	// The second endpoint of the binding serves something else once the
	// management certificate is selected, so verification fails.
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.Service})
	factory := w.dev.FactoryFingerprint()
	w.issue()
	w.drive()

	dep := w.deployment()
	w.expect(dep, "state", "rolled_back")
	w.expect(w.places(dep)[fortios.KindAdminServerCert], "state", "restored")
	if admin, _, _, _ := w.dev.Selected(); admin != fortiosdouble.FactoryName {
		t.Errorf("the management binding selects %q after the rollback", admin)
	}
	if got := w.probe(w.dev.Port); got.ServedLeafFingerprint != factory {
		t.Errorf("the management listener serves %s, want the previous certificate %s", got.ServedLeafFingerprint, factory)
	}
	// The server can still reach the device: the key it serves again is accepted.
	if pins := w.connection().Pins; !slices.Equal(pins, []string{w.dev.FactoryPin()}) {
		t.Errorf("pins after the rollback: %v", pins)
	}
	// And a restored place is never reported as verified by the delivery.
	w.expect(w.get("/api/v1/certificates/"+w.certID), "verifiedBindings", float64(0))
}

// The same profile, delivered without a fault: the management key moves to the
// new certificate and the profile names it as a pin afterwards.
func TestDeliveryOnARootsOnlyProfileRecordsTheNewManagementKey(t *testing.T) {
	w := newWorld(t)
	w.configure(options{rootsOnly: true})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	if pins := w.connection().Pins; len(pins) != 1 || pins[0] == w.dev.FactoryPin() {
		t.Errorf("pins after the delivery: %v", pins)
	}
}

// Findings 3 and 12. An expiry the device does not report is never read as "not
// expired": the restore is refused, nothing is written, and the place is not
// marked "restoring" for a write that did not happen.
func TestRestoreIsRefusedWhenTheExpiryOfThePreviousCertificateIsUnknown(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal, UnknownExpiry: true})
	w.issue()
	w.drive()

	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	if msg, _ := dep["error"].(string); !strings.Contains(msg, "not known when the previous certificate") {
		t.Errorf("error: %q", msg)
	}
	w.expect(w.places(dep)[fortios.KindAuthCert], "state", "bound")
	if _, auth, _, _ := w.dev.Selected(); auth == fortiosdouble.FactoryName {
		t.Errorf("the previous certificate was restored although its expiry is unknown")
	}
	if n := w.dev.Calls(fortiosdouble.CallAnyBind); n != 1 {
		t.Errorf("binds written: %d, want only the delivery's own", n)
	}
}

// When the previous certificate is one of our own versions, its end of validity
// is known from our record even if the device does not report it.
func TestExpiryOfAPreviousVersionComesFromOurOwnRecord(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.dev.SetFaults(fortiosdouble.Faults{UnknownExpiry: true})
	first := w.deployedTwice()
	bindingID := w.bindingIDOf(fortios.KindAuthCert)
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": bindingID})
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	if got := w.probe(w.dev.AuthPort); got.ServedLeafFingerprint != first {
		t.Errorf("the auth portal serves %s, want the first version %s", got.ServedLeafFingerprint, first)
	}
}

// Finding 2. Two consumers on one device share one lock: their deliveries never
// run at the same time, and the same place on the device cannot be paired twice.
func TestConsumersOnOneDeviceShareOneLockAndOnePlace(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}, {w.dev.ServicePort, "vpn.lab.example.test"}})

	c := w.admin()
	second := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "lab fw too", "adapter": fortios.Type,
		"connectionProfileId": w.connID, "environment": "lab"}))
	// The place is taken, whoever asks.
	status, out := c.do("POST", "/api/v1/consumers/"+second+"/bindings", map[string]any{"certificateId": w.certID, "kind": fortios.KindAdminServerCert,
		"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.Port, "sni": "fw.lab.example.test"}}}, nil)
	if status != 409 || !strings.Contains(out["error"].(string), "already paired") {
		t.Fatalf("a second pairing of the same place: %d %v", status, out)
	}
	// A different place is fine.
	w.approvePair(c, w.certID, second, fortios.KindAuthCert, nil)
	c.must(201, "POST", "/api/v1/consumers/"+second+"/bindings", map[string]any{"certificateId": w.certID, "kind": fortios.KindAuthCert,
		"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.AuthPort, "sni": "auth.lab.example.test"}}})

	w.issue()
	if err := w.driveUntil(func() bool { return w.versionCount() > 0 }); err != nil {
		t.Fatal(err)
	}
	w.app.Engine.Wait()
	// The issuance above ran one job at a time. With several at once, a pass of
	// the loop that drives it could already have queued and started a delivery
	// before this test counts them (seen under the race detector in CI).
	w.app.Engine.Concurrency = 4
	if err := w.app.Service.Schedule(w.ctx); err != nil {
		t.Fatal(err)
	}
	active, err := w.app.Engine.Active(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	locks := map[string]int{}
	for _, j := range active {
		if j.Kind == deploy.Kind {
			locks[j.LockKey]++
		}
	}
	conn, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), w.connID)
	if err != nil {
		t.Fatal(err)
	}
	if len(locks) != 1 || locks[deploy.LockKey(conn)] != 2 {
		t.Fatalf("two deliveries to one device must share the device's lock: %v", locks)
	}
	// Both are due, the engine may run four jobs, and still only one starts.
	started, err := w.app.Engine.Tick(w.ctx)
	if err != nil || started != 1 {
		t.Fatalf("started %d deliveries to one device at once (err %v)", started, err)
	}
	w.app.Engine.Wait()
	w.drive()
	for _, d := range objects(w.get("/api/v1/deployments")["deployments"]) {
		w.expect(d, "state", "succeeded")
	}
	// One consistent set of pins afterwards: the new management key and nothing stale.
	if pins := w.connection().Pins; len(pins) != 1 || pins[0] == w.dev.FactoryPin() {
		t.Errorf("pins: %v", pins)
	}
}

// Finding 6: a renewal whose finalise reached the CA is resumed, not replaced.
// The parked job is retried after the spacing, reads the order back and
// downloads the certificate; a second order would issue a second certificate.
func TestRenewalWithFinalisedOrderResumesTheSameOrder(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.setRenewalPolicy(5, 120)
	w.issue()
	w.drive()
	first := w.fingerprint()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	orders, finals := w.ca.Requests(pebbletest.PathNewOrder), w.ca.Requests(pebbletest.PathFinalize)

	// The finalise is sent and its answer is lost, then the download fails until
	// the job parks.
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathFinalize, Mode: pebbletest.DropAfterServing})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondUnavailable, Times: engine.DefaultPolicy.MaxAttempts})
	w.clk.Set(v.NotAfter.AddDate(0, 0, -10))
	w.drive()
	jobs := objects(w.get("/api/v1/jobs")["jobs"])
	if jobs[0]["state"] != "needs_attention" {
		t.Fatalf("the renewal job is %v, want needs_attention\n%s", jobs[0]["state"], w.jobs())
	}
	if w.fingerprint() != first {
		t.Fatal("a new version appeared before the download")
	}
	// A person cannot replace it with a new order either.
	w.admin().must(409, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)

	w.ca.ClearFaults()
	w.clk.Advance(3 * time.Hour)
	parked := jobs[0]["id"].(string)
	// The new certificate is still inside the renewal window of the shifted
	// clock, so stop when the parked job itself has finished.
	if err := w.driveUntil(func() bool {
		j, err := w.app.Engine.Job(w.ctx, parked)
		return err == nil && j.State == "succeeded"
	}); err != nil {
		t.Fatal(err)
	}
	if w.fingerprint() == first {
		t.Fatalf("the renewal was not completed\n%s", w.jobs())
	}
	if o, f := w.ca.Requests(pebbletest.PathNewOrder)-orders, w.ca.Requests(pebbletest.PathFinalize)-finals; o != 1 || f != 1 {
		t.Errorf("orders %d, finalise %d for the renewal, want 1 and 1", o, f)
	}
	if n := w.versionCount(); n != 2 {
		t.Errorf("versions: %d, want 2", n)
	}
}

// Finding 8: the anchor check must not pass when the evidence is gone, and must
// not alarm over the partial last line a crash can leave.
func TestAnchorFileMissingOrUnreadableRaisesTheAlert(t *testing.T) {
	anchor := func(w *world) string { return w.cfg.Database + ".audit-anchor" }
	prepare := func(t *testing.T) *world {
		w := newWorld(t)
		w.configure(options{})
		w.issue()
		w.drive()
		w.close() // stores the head
		return w
	}
	t.Run("deleted file", func(t *testing.T) {
		w := prepare(t)
		if err := os.Remove(anchor(w)); err != nil {
			t.Fatal(err)
		}
		w.open()
		if got := w.openAlerts(); !slices.Contains(got, "audit_chain") {
			t.Errorf("open alerts: %v", got)
		}
	})
	t.Run("only garbage", func(t *testing.T) {
		w := prepare(t)
		if err := os.WriteFile(anchor(w), []byte("garbage"+string(rune(10))), 0o600); err != nil {
			t.Fatal(err)
		}
		w.open()
		if got := w.openAlerts(); !slices.Contains(got, "audit_chain") {
			t.Errorf("open alerts: %v", got)
		}
	})
	t.Run("partial last line after a crash", func(t *testing.T) {
		w := prepare(t)
		f, err := os.OpenFile(anchor(w), os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString("99999 3f2a"); err != nil { // no newline, a hash cut short
			t.Fatal(err)
		}
		f.Close()
		w.open()
		if got := w.openAlerts(); slices.Contains(got, "audit_chain") {
			t.Errorf("a partial last line raised an alert: %v", got)
		}
	})
	t.Run("a fresh installation has nothing to compare and says nothing", func(t *testing.T) {
		w := newWorld(t)
		w.configure(options{})
		if got := w.openAlerts(); slices.Contains(got, "audit_chain") {
			t.Errorf("open alerts: %v", got)
		}
	})
}

// Finding 7: a rollback that restores a place nothing can be probed for does
// not claim it checked it.
func TestRollbackNamesThePlacesItCouldNotVerify(t *testing.T) {
	w := newWorld(t)
	w.fourBindings()
	w.issue()
	w.drive()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	w.expect(w.deployment(), "stage", "bound")
	c := w.admin()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingIDOf(fortios.KindAdminServerCert)})
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "rolled_back")
	places := w.places(dep)
	w.expect(places[fortios.KindInspectionCert], "state", "restored")
	w.expect(places[fortios.KindInspectionCert], "restoredUnverified", true)
	w.expect(places[fortios.KindSAMLCert], "restoredUnverified", true)
	for _, kind := range []string{fortios.KindAdminServerCert, fortios.KindAuthCert} {
		w.expect(places[kind], "restoredUnverified", false)
	}
	msg, _ := dep["error"].(string)
	if !strings.Contains(msg, "not verified") || !strings.Contains(msg, fortios.KindInspectionCert) {
		t.Errorf("the deployment says %q", msg)
	}
}
