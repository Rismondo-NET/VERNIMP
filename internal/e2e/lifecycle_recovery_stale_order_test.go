package e2e_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func TestLifecycleRecoveryStaleOrder(t *testing.T) {
	w := newWorld(t)
	w.bindingID = w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	dueOnDevice(w)
	_, archive := w.copyBackup()
	w.drive()
	checkRenewalCalls(w, 2)
	live := w.probe(w.dev.AuthPort).ServedLeafFingerprint
	if live != w.fingerprint() {
		t.Fatal("the second version never reached the listener")
	}
	w.restoreFrom(archive)
	p := "/api/v1/consumers/" + w.consumerID
	w.admin().must(200, "POST", p+"/preview", map[string]any{"bindingId": w.bindingID})
	releaseRecovery(w)
	w.drive()
	if w.ca.Requests(pebbletest.PathNewOrder) != 2 || w.ca.Requests(pebbletest.PathFinalize) != 2 || w.versionCount() != 1 || w.probe(w.dev.AuthPort).ServedLeafFingerprint != live {
		t.Fatal("ordered while the restored system was paused")
	}
	limit, view := renewalAt(w)
	if !limit.After(w.clk.Now()) || !limit.Before(renewalVersion(w).NotAfter) || !strings.Contains(fmt.Sprint(view["renewalAfterRestore"]), "lab fw") {
		t.Fatalf("unbounded wait or no explanation %v", limit)
	}
	w.clk.Set(limit.Add(time.Minute))
	w.drive()
	if w.versionCount() != 2 || w.ca.Requests(pebbletest.PathFinalize) != 3 {
		t.Fatal("a system left paused prevented renewal at the deadline")
	}
}

func restoredIssuer(t *testing.T) *world {
	t.Helper()
	w := newWorldWith(t, worldOptions{noCA: true})
	c := w.admin()
	ca := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Restore issuer", "environment": "lab", "leafValidityDays": 30}))
	w.caID = ca
	name := "auth.lab.example.test"
	conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": name, "adapter": fortios.Type, "environment": "lab", "host": w.dev.Host, "port": w.dev.Port, "allowLoopback": true, "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token}))
	w.consumerID = id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": name, "adapter": fortios.Type, "connectionProfileId": conn, "environment": "lab"}))
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": name, "environment": "lab", "names": []string{name}, "keyPolicy": "ecdsa-p256", "caProfileId": ca, "renewBeforeDays": 10}))
	w.bindingID = w.bindKindWith(c, fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, name}})
	dueOnDevice(w)
	return w
}

func resumeRestoredSystem(w *world, id string) {
	w.t.Helper()
	w.admin().must(204, "PUT", "/api/v1/consumers/"+id+"/paused", map[string]bool{"paused": false})
}

func TestLifecycleRecoveryNoPauseNeeded(t *testing.T) {
	t.Run("no system", func(t *testing.T) {
		w := newWorld(t)
		w.configure(options{noBinding: true})
		w.issue()
		w.drive()
		at, _ := renewalAt(w)
		w.clk.Set(at)
		_, archive := w.copyBackup()
		w.restoreFrom(archive)
		releaseRecovery(w)
		w.drive()
		checkRenewalCalls(w, 2)
	})
	for _, action := range []string{"revoked", "leaked"} {
		t.Run(action, func(t *testing.T) {
			w := restoredIssuer(t)
			original := renewalVersion(w)
			_, archive := w.copyBackup()
			w.restoreFrom(archive)
			w.admin().must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true, "revocationsReconciled": true})
			if action == "revoked" {
				revokeDeliveryLeaf(w, w.caID, original)
			} else {
				w.reportLeak(w.versionViews()[0])
			}
			w.drive()
			if w.versionCount() != 2 || w.probe(w.dev.AuthPort).ServedLeafFingerprint != original.Fingerprint {
				t.Fatalf("needed a fresh version with delivery still paused\n%s", w.jobs())
			}
		})
	}
}

func TestLifecycleRecoveryResume(t *testing.T) {
	for _, action := range []string{"resume", "resume queued", "renew now", "renew now queued"} {
		t.Run(action, func(t *testing.T) {
			w := restoredIssuer(t)
			archived := renewalVersion(w)
			if strings.HasSuffix(action, "queued") {
				scheduleRenewal(w)
				if w.count("SELECT count(*) FROM jobs WHERE state='queued' AND kind='issue'") != 1 {
					t.Fatal("wanted a renewal in the archive")
				}
			}
			_, archive := w.copyBackup()
			w.drive()
			live := w.probe(w.dev.AuthPort).ServedLeafFingerprint
			if live == archived.Fingerprint || live != w.fingerprint() {
				t.Fatal("missing out-of-archive delivery")
			}
			w.restoreFrom(archive)
			w.admin().must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true, "revocationsReconciled": true})
			w.probeBinding(w.bindingID)
			w.restart()
			w.drive()
			if w.versionCount() != 1 || w.probe(w.dev.AuthPort).ServedLeafFingerprint != live {
				t.Fatal("a live check or restart released the hold")
			}
			before := len(w.dev.Writes())
			binds := w.dev.Calls(fortiosdouble.CallAnyBind)
			if strings.HasPrefix(action, "renew now") {
				w.admin().must(202, "POST", certificatesURL+w.certID+"/force-renew", nil)
				w.drive()
				if w.versionCount() != 2 || len(w.dev.Writes()) != before {
					t.Fatal("a manual order must proceed without resuming delivery")
				}
				if _, view := renewalAt(w); view["renewalAfterRestore"] != nil {
					t.Fatal("a fresh version still waits on the restore")
				}
			}
			resumeRestoredSystem(w, w.consumerID)
			w.drive()
			next := renewalVersion(w)
			if w.dev.Calls(fortiosdouble.CallAnyBind) != binds+1 || w.versionCount() != 2 || next.Fingerprint == live || next.Fingerprint == archived.Fingerprint || w.probe(w.dev.AuthPort).ServedLeafFingerprint != next.Fingerprint {
				t.Fatalf("expected one new version delivered on resume\n%s", w.jobs())
			}
			if w.count("SELECT count(*) FROM audit_log WHERE action='version.issued' AND seq>(SELECT max(seq) FROM audit_log WHERE action='backup.restored')") != 1 {
				t.Fatal("not exactly one new issuance")
			}
		})
	}
}

func TestLifecycleRecoveryEarlyReplacement(t *testing.T) {
	w := newWorld(t)
	w.bindingID = w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.issue()
	w.drive()
	v := renewalVersion(w)
	_, archive := w.copyBackup()
	w.restoreFrom(archive)
	releaseRecovery(w)
	if _, view := renewalAt(w); view["renewalAfterRestore"] == nil {
		t.Fatal("expected a restore hold")
	}
	w.clk.Advance(6 * time.Hour)
	setARIWindow(w, v, w.clk.Now().Add(-2*time.Hour), w.clk.Now().Add(-time.Hour))
	w.drive()
	checkRenewalCalls(w, 2)
	if w.probe(w.dev.AuthPort).ServedLeafFingerprint != v.Fingerprint {
		t.Fatal("the CA request must not release a paused system")
	}
}

func TestLifecycleRecoverySeveralSystems(t *testing.T) {
	w := newWorld(t)
	w.bindingID = w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	first := w.consumerID
	add := func(name string) string {
		t.Helper()
		d := fortiosdouble.Start(t)
		c := w.admin()
		conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": name, "adapter": fortios.Type, "environment": "lab", "host": d.Host, "port": d.Port, "allowLoopback": true, "pins": []string{d.FactoryPin()}, "token": d.Token}))
		w.consumerID = id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": name, "adapter": fortios.Type, "connectionProfileId": conn, "environment": "lab"}))
		w.bindKindWith(c, fortios.KindAuthCert, nil, nil)
		return w.consumerID
	}
	second := add("Second system")
	manual := add("Already paused")
	pause := func(id string) {
		w.admin().must(204, "PUT", "/api/v1/consumers/"+id+"/paused", map[string]bool{"paused": true})
	}
	pause(manual)
	w.consumerID = first
	dueOnDevice(w)
	_, archive := w.copyBackup()
	w.restoreFrom(archive)
	releaseRecovery(w)
	resumeRestoredSystem(w, first)
	pause(first) // a later manual pause is not the pause imposed by restore
	w.restart()
	w.drive()
	due, view := renewalAt(w)
	note := fmt.Sprint(view["renewalAfterRestore"])
	if w.versionCount() != 1 || !strings.Contains(note, "Second system") || !strings.Contains(note, due.UTC().Format(time.RFC3339)) || strings.Contains(note, "Already paused") || strings.Contains(note, "lab fw") {
		t.Fatalf("the second system alone should hold renewal: %s", note)
	}
	resumeRestoredSystem(w, second)
	w.drive()
	checkRenewalCalls(w, 2)
}

// A failed signing pass consumes the same retry budget before and after a
// restore. The next attempt must succeed before the archived expiry.
func TestLifecycleRecoveryRestoredOutage(t *testing.T) {
	for _, restore := range []bool{false, true} {
		t.Run(fmt.Sprintf("restore=%v", restore), func(t *testing.T) {
			w := restoredIssuer(t)
			original := renewalVersion(w)
			w.setRenewalPolicy(3, 60)
			if restore {
				_, archive := w.copyBackup()
				w.drive()
				w.restoreFrom(archive)
				w.admin().must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true, "revocationsReconciled": true})
				w.probeBinding(w.bindingID)
				resumeRestoredSystem(w, w.consumerID)
			}
			due, _ := renewalAt(w)
			_, err := w.app.DB.SQL().Exec(`CREATE TRIGGER signing_outage BEFORE INSERT ON versions BEGIN SELECT RAISE(ABORT,'signing outage'); END`)
			backupOK(t, err)
			w.clk.Set(due.Add(time.Minute))
			for w.clk.Now().Before(due.Add(72 * time.Hour)) {
				_, err = w.step()
				if err != nil && !strings.Contains(err.Error(), "signing outage") {
					t.Fatal(err)
				}
				w.clk.Advance(30 * time.Minute)
			}
			// A later attempt can already be in progress. Count exhausted
			// signing jobs instead of sampling one transient parking state.
			if w.versionCount() != 1 || w.count("SELECT count(*) FROM steps WHERE name='sign' AND attempts>=?", w.app.Engine.Policy.MaxAttempts) < 3 {
				t.Fatalf("the outage did not reach the renewal limit\n%s", w.jobs())
			}
			_, err = w.app.DB.SQL().Exec("DROP TRIGGER signing_outage")
			backupOK(t, err)
			for w.versionCount() == 1 && w.clk.Now().Before(original.NotAfter.Add(-time.Hour)) {
				_, err = w.step()
				backupOK(t, err)
				w.clk.Advance(30 * time.Minute)
			}
			if w.versionCount() != 2 || !w.clk.Now().Before(original.NotAfter) {
				t.Fatalf("did not recover by expiry\n%s", w.jobs())
			}
		})
	}
}
