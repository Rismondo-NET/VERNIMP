package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// A scheduled renewal with two separate consumers, one of whose targets is
// briefly broken. The CA is asked for exactly one new version; the healthy
// consumer receives and verifies it on its own; the broken one recovers once the
// target is back, without another order, and no delivery alert stays open.
//
// "brief": the target is back within the delivery's own retry window, so the
// delivery must recover unattended. "parked": the outage outlasts the window,
// the delivery parks with an alert, and the operator's retry delivers the same
// version.
func TestScheduledRenewalTwoConsumersOneTemporarilyFailing(t *testing.T) {
	for _, mode := range []string{"brief", "parked"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{endpoints: []endpoint{{w.dev.Port, "fw.lab.example.test"}}})

			healthy := fortiosdouble.Start(t)
			c := w.admin()
			conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "second fw", "adapter": fortios.Type,
				"host": healthy.Host, "port": healthy.Port, "environment": "lab", "pins": []string{healthy.FactoryPin()}, "token": healthy.Token, "allowLoopback": true}))
			healthyConsumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "second fw", "adapter": fortios.Type,
				"connectionProfileId": conn, "environment": "lab"}))
			w.approvePair(c, w.certID, healthyConsumer, fortios.KindAdminServerCert, nil)
			c.must(201, "POST", "/api/v1/consumers/"+healthyConsumer+"/bindings", map[string]any{"certificateId": w.certID, "kind": fortios.KindAdminServerCert,
				"endpoints": []map[string]any{{"host": healthy.Host, "port": healthy.Port, "sni": "fw.lab.example.test"}}})

			w.issue()
			w.drive()
			first := w.fingerprint()
			if w.versionCount() != 1 || w.dev.ServedFingerprint() != first || healthy.ServedFingerprint() != first {
				t.Fatalf("initial delivery did not reach both consumers\n%s", w.jobs())
			}
			orders, finals := w.ca.Requests(pebbletest.PathNewOrder), w.ca.Requests(pebbletest.PathFinalize)

			// A paused destination can still serve the correct version. The
			// overview needs both facts to predict the next delivery.
			for _, paused := range []bool{true, false} {
				c.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]bool{"paused": paused})
				cert := w.get("/api/v1/certificates/" + w.certID)
				w.expect(cert, "verifiedBindings", float64(2))
				w.expect(cert, "pausedBindings", map[bool]float64{true: 1, false: 0}[paused])
			}

			// The renewal falls due; the first consumer's target refuses every bind.
			at, _ := renewalAt(w)
			w.clk.Set(at)
			w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
			scheduleRenewal(w)

			if mode == "brief" {
				// Run until the failing delivery of the new version has met the
				// outage and waits to try again, then bring the target back.
				if err := w.driveUntil(func() bool { return w.versionCount() == 2 && failedBindAttempts(w, w.consumerID) > 0 }); err != nil {
					t.Fatal(err)
				}
				dep := deliveryOf(w, w.consumerID)
				if dep == nil || dep["state"] == "needs_attention" || dep["state"] == "failed" {
					t.Fatalf("the delivery gave up on the first failure: %v\n%s", dep, w.jobs())
				}
				if got := w.probe(w.dev.Port).ServedLeafFingerprint; got != first {
					t.Fatalf("during retry the failing listener served %s, want the prior leaf %s", got, first)
				}
				if openFailureAlert(w, w.consumerID) != nil {
					t.Fatal("a temporary failure raised a parked-delivery alert before retry")
				}
				w.dev.SetFaults(fortiosdouble.Faults{})
				w.drive()
			} else {
				w.drive()
				renewed := w.fingerprint()
				if healthy.ServedFingerprint() != renewed {
					t.Fatalf("the healthy consumer was held back by the failing one\n%s", w.jobs())
				}
				if w.dev.ServedFingerprint() != first {
					t.Fatal("the failing target changed what it serves")
				}
				states := deliveryStates(w, renewed)
				if states[healthyConsumer] != "verified/succeeded" || states[w.consumerID] == "verified/succeeded" {
					t.Fatalf("states during the outage: %v\n%s", states, w.jobs())
				}
				if openFailureAlert(w, w.consumerID) == nil {
					t.Fatalf("no open delivery alert for the parked consumer: %v", objects(w.get("/api/v1/alerts")["alerts"]))
				}
				if openFailureAlert(w, healthyConsumer) != nil {
					t.Fatal("the healthy consumer has an open delivery alert")
				}
				parked, _ := deliveryOf(w, w.consumerID)["jobId"].(string)
				w.dev.SetFaults(fortiosdouble.Faults{})
				w.admin().must(202, "POST", "/api/v1/jobs/"+parked+"/retry", nil)
				w.drive()
			}

			if w.versionCount() != 2 {
				t.Fatalf("scheduled renewal made %d versions, want 2\n%s", w.versionCount(), w.jobs())
			}
			renewed := w.fingerprint()
			if renewed == first {
				t.Fatal("renewal did not produce a new certificate")
			}
			states := deliveryStates(w, renewed)
			if states[w.consumerID] != "verified/succeeded" || states[healthyConsumer] != "verified/succeeded" {
				t.Fatalf("states after recovery: %v\n%s", states, w.jobs())
			}
			if got := w.probe(w.dev.Port).ServedLeafFingerprint; got != renewed {
				t.Errorf("recovered consumer serves %s on the wire, want %s", got, renewed)
			}
			if got := w.probe(healthy.Port).ServedLeafFingerprint; got != renewed {
				t.Errorf("healthy consumer serves %s, want %s", got, renewed)
			}
			if o, f := w.ca.Requests(pebbletest.PathNewOrder)-orders, w.ca.Requests(pebbletest.PathFinalize)-finals; o != 1 || f != 1 {
				t.Fatalf("recovery reissued: %d new orders and %d finalizations, want 1 and 1", o, f)
			}
			for _, consumer := range []string{w.consumerID, healthyConsumer} {
				if a := openFailureAlert(w, consumer); a != nil {
					t.Errorf("delivery alert still open after recovery: %v", a)
				}
			}
		})
	}
}

// deliveryOf selects the current version even if older deliveries appear first.
func deliveryOf(w *world, consumer string) map[string]any {
	w.t.Helper()
	current := w.fingerprint()
	for _, d := range objects(w.get("/api/v1/deployments")["deployments"]) {
		if d["consumerId"] == consumer && d["versionFingerprint"] == current {
			return d
		}
	}
	return nil
}

// failedBindAttempts counts the failed attempts of the unfinished bind steps of
// the consumer's newest delivery job.
func failedBindAttempts(w *world, consumer string) int {
	w.t.Helper()
	dep := deliveryOf(w, consumer)
	if dep == nil {
		return 0
	}
	job, _ := dep["jobId"].(string)
	steps, err := w.app.Engine.Steps(w.ctx, job)
	if err != nil {
		w.t.Fatal(err)
	}
	n := 0
	for _, s := range steps {
		if strings.Contains(s.Name, "bind") && s.Error != "" && s.State != engine.StepDone {
			n += s.Attempts
		}
	}
	return n
}

// deliveryStates maps consumer to "stage/state" of its newest delivery of the
// version with this fingerprint.
func deliveryStates(w *world, fingerprint string) map[string]string {
	w.t.Helper()
	out := map[string]string{}
	for _, d := range objects(w.get("/api/v1/deployments")["deployments"]) {
		if d["versionFingerprint"] != fingerprint {
			continue
		}
		consumer, _ := d["consumerId"].(string)
		if _, seen := out[consumer]; seen {
			continue // newest first
		}
		out[consumer] = d["stage"].(string) + "/" + d["state"].(string)
	}
	return out
}

func openFailureAlert(w *world, consumer string) map[string]any {
	w.t.Helper()
	for _, a := range objects(w.get("/api/v1/alerts")["alerts"]) {
		if a["objectId"] == consumer && a["state"] == "open" && a["condition"] == "deploy_failed:"+w.certID {
			return a
		}
	}
	return nil
}
