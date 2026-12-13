package e2e_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

func twoPlaces(t *testing.T) (*world, *client, string, string) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	var admin, auth string
	for _, b := range objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"]) {
		switch b["kind"] {
		case fortios.KindAdminServerCert:
			admin = b["id"].(string)
		case fortios.KindAuthCert:
			auth = b["id"].(string)
		}
	}
	c := w.admin()
	c.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": true})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	c.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": false})
	return w, c, admin, auth
}

func listed(w *world, bindingID string) bool {
	for _, b := range objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"]) {
		if b["id"] == bindingID {
			return true
		}
	}
	return false
}

// Removing a pairing writes nothing to the device; a delivery that has not
// planned yet, or only planned the place, leaves it alone afterwards.
func TestRemovingABindingEndsThePairingWithoutTouchingTheDevice(t *testing.T) {
	w, c, admin, auth := twoPlaces(t)
	_, authBefore, _, _ := w.dev.Selected()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": admin})
	w.user("operator").must(403, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+auth, nil)
	writes := len(w.dev.Writes())
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+auth, nil)
	if len(w.dev.Writes()) != writes {
		t.Fatalf("removing a binding wrote to the device: %v", w.dev.Writes()[writes:])
	}
	c.must(404, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+auth, nil)
	if listed(w, auth) {
		t.Fatal("removed binding still listed")
	}
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	if _, got, _, _ := w.dev.Selected(); got != authBefore {
		t.Fatalf("the removed place was written: %q -> %q", authBefore, got)
	}
	if w.probe(w.dev.Port).ServedLeafFingerprint != w.fingerprint() {
		t.Fatalf("the remaining place does not serve the version\n%s", w.jobs())
	}
}

// A place an unfinished delivery started to write is that delivery's: removal
// is refused until it is rolled back; a place it only planned is dropped from it.
func TestRemovingABindingAParkedDeliveryWroteNeedsTheRollbackFirst(t *testing.T) {
	w, c, admin, auth := twoPlaces(t)
	c.must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": false, "renewalAttempts": 3, "renewalSpacingMinutes": 120, "approvalNoticeDays": 7})
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		return kind == "deploy" && step == "bind" && at == engine.BeforeOutcome
	}
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": admin})
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("want lost bind outcome, got %v", err)
	}
	w.app.Engine.Crash = nil
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusCredentialRejected, "credential refused"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusOK, ""); err != nil {
		t.Fatal(err)
	}
	if st := w.deployment()["state"]; st != "needs_attention" {
		t.Fatalf("want a parked delivery, got %v\n%s", st, w.jobs())
	}
	refused := c.must(409, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+auth, nil)
	if msg, _ := refused["error"].(string); !strings.Contains(msg, "in Deliveries") {
		t.Fatalf("refusal does not say what to do: %v", refused)
	}
	// The management place was only planned (its phase comes last): dropped.
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+admin, nil)
	w.dev.SetFaults(fortiosdouble.Faults{})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": auth})
	w.drive()
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+auth, nil)
	if listed(w, auth) || listed(w, admin) {
		t.Fatal("removed bindings still listed")
	}
	// Review B F1: retrying the rolled-back delivery must not write the
	// removed place again.
	_, authBefore, _, _ := w.dev.Selected()
	writes := len(w.dev.Writes())
	dep := w.deployment()
	refused = c.must(409, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
	if msg, _ := refused["error"].(string); !strings.Contains(msg, "was removed or paired again") {
		t.Fatalf("retry refusal does not name the removed binding: %v", refused)
	}
	w.drive()
	if len(w.dev.Writes()) != writes {
		t.Fatalf("a retry after removal wrote to the device: %v", w.dev.Writes()[writes:])
	}
	if _, got, _, _ := w.dev.Selected(); got != authBefore {
		t.Fatalf("the removed place was written: %q -> %q", authBefore, got)
	}
}

// Re-check of F1: the compensating rollback restores only the place it wrote;
// the management place stays planned in the delivery's copy of a rolled_back
// delivery. Its binding removed, a retry is refused and writes nothing.
func TestARetryAfterRollbackDoesNotWriteARemovedPlannedPlace(t *testing.T) {
	w, c, admin, _ := twoPlaces(t)
	// A confirmed bind followed by a failed probe permits compensation.
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": admin})
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	adminBefore, _, _, _ := w.dev.Selected()
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+admin, nil)
	w.dev.SetFaults(fortiosdouble.Faults{})
	writes := len(w.dev.Writes())
	dep := w.deployment()
	c.must(409, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
	w.drive()
	if len(w.dev.Writes()) != writes {
		t.Fatalf("a retry after removal wrote to the device: %v", w.dev.Writes()[writes:])
	}
	if got, _, _, _ := w.dev.Selected(); got != adminBefore {
		t.Fatalf("the removed (planned) place was written by the retry: %q -> %q\n%s", adminBefore, got, w.jobs())
	}
}

// A place paired again after removal has a new binding id: the old delivery's
// retry is refused on both retry routes.
func TestARetryAfterRemovingAndPairingAgainIsRefused(t *testing.T) {
	w, c, admin, auth := twoPlaces(t)
	c.must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": false, "renewalAttempts": 3, "renewalSpacingMinutes": 120, "approvalNoticeDays": 7})
	w.dev.SetFaults(fortiosdouble.Faults{BindFailsOn: "user/setting"})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": admin})
	w.drive()
	w.dev.SetFaults(fortiosdouble.Faults{})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": auth})
	w.drive()
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+auth, nil)
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	if listed(w, auth) {
		t.Fatal("the old binding id came back")
	}
	dep := w.deployment()
	writes := len(w.dev.Writes())
	c.must(409, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
	c.must(409, "POST", "/api/v1/jobs/"+dep["jobId"].(string)+"/retry", nil)
	w.drive()
	if len(w.dev.Writes()) != writes {
		t.Fatalf("wrote: %v", w.dev.Writes()[writes:])
	}
}

// Without removal, a retry after rollback still binds every place again.
func TestARetryAfterRollbackWithoutRemovalRebinds(t *testing.T) {
	w, c, admin, _ := twoPlaces(t)
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": admin})
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	w.dev.SetFaults(fortiosdouble.Faults{})
	c.must(202, "POST", "/api/v1/deployments/"+w.deployment()["id"].(string)+"/retry", nil)
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	if w.probe(w.dev.AuthPort).ServedLeafFingerprint != w.fingerprint() || w.probe(w.dev.Port).ServedLeafFingerprint != w.fingerprint() {
		t.Fatalf("not rebound\n%s", w.jobs())
	}
}

func TestRemovingABindingAfterFailedVerificationChecksWhetherDeliveryChangedIt(t *testing.T) {
	for _, redeploy := range []bool{true, false} {
		name := "changed"
		if redeploy {
			name = "same version"
		}
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			binding := w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
			w.setPolicy(false)
			w.issue()
			c := w.admin()
			if redeploy {
				w.drive()
				w.expect(w.deployment(), "stage", "verified")
				w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
				c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": binding, "versionNumber": 1})
			} else {
				w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
			}
			w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
				if kind == "deploy" && step == "verify" && at == engine.BeforeOutcome {
					if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusCredentialRejected, "credential refused"); err != nil {
						t.Errorf("refuse next verify attempt: %v", err)
					}
				}
				return false
			}
			w.drive()
			w.app.Engine.Crash = nil
			dep := w.deployment()
			w.expect(dep, "state", "failed")
			if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusOK, ""); err != nil {
				t.Fatal(err)
			}
			w.dev.SetFaults(fortiosdouble.Faults{})
			path := "/api/v1/consumers/" + w.consumerID + "/bindings/" + binding
			if !redeploy {
				c.must(409, "DELETE", path, nil)
				c.must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/rollback", nil)
				w.drive()
				w.expect(w.deployment(), "state", "rolled_back")
			}
			writes := len(w.dev.Writes())
			c.must(204, "DELETE", path, nil)
			if listed(w, binding) || len(w.dev.Writes()) != writes {
				t.Fatal("removal left the pairing in place or wrote to the device")
			}
		})
	}
}
