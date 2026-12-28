package e2e_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/cloudflaredouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func recoveryAlert(w *world, object, condition string) string {
	w.t.Helper()
	var ids []string
	for _, a := range objects(w.get("/api/v1/alerts")["alerts"]) {
		if a["state"] == "open" && a["objectId"] == object && a["condition"] == condition {
			ids = append(ids, id(w, a))
		}
	}
	if len(ids) != 1 {
		w.t.Fatalf("want one open %s, got %d: %v\n%s", condition, len(ids), w.openAlerts(), w.jobs())
	}
	return ids[0]
}

// Inspect the saved step through the same job detail as the console.
func recoveryStep(w *world, job, name string) map[string]any {
	w.t.Helper()
	for _, step := range objects(w.job(job)["steps"]) {
		if step["name"] == name {
			return step
		}
	}
	w.t.Fatalf("missing step %s\n%s", name, w.jobs())
	return nil
}

// Each failed renewal gets its own step budget. At expiry the scheduler
// must leave the same alert and the same job for a person to retry.
func TestLifecycleRecoveryOutage(t *testing.T) {
	for _, name := range []string{"DNS", "download"} {
		t.Run(name, func(t *testing.T) {
			w, provider := cloudflareWorld(t)
			w.setRenewalPolicy(2, 120)
			w.issued()
			first := renewalVersion(w)
			// The outage only counts when the CA asks for a new DNS validation.
			w.ca.ExpireAuthorizations(t, first.Serial)
			due, _ := renewalAt(w)
			w.clk.Set(due.Add(-time.Hour))
			calls := func() int { return w.cf.Calls("") }
			step := "authorize"
			wantOrders := 3
			if name == "DNS" {
				w.cf.SetFaults(cloudflaredouble.Faults{Status: 503})
			} else {
				calls = func() int { return w.ca.Requests(pebbletest.PathCertificate) }
				step = "download"
				wantOrders = 2
				w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondUnavailable, Times: 100})
			}
			start := calls()
			w.drive()
			if calls() != start {
				t.Fatal("tried before the renewal window")
			}
			w.clk.Set(due)
			w.drive()
			firstPass := calls() - start
			if firstPass != w.app.Engine.Policy.MaxAttempts {
				t.Fatalf("first attempt made %d calls", firstPass)
			}
			// A later cleanup job may list DNS records too. Count failed
			// attempts on the renewal step separately from those requests.
			initial := id(w, w.jobsOfKind("issue")[0])
			w.expect(recoveryStep(w, initial, step), "attempts", float64(firstPass))
			alert := recoveryAlert(w, w.certID, "issuance_failed")
			if name == "DNS" {
				reason := w.job(initial)["cause"].(map[string]any)
				evidence := w.expectCause(reason, "dns_provider_unreachable", "error")
				if evidence["dnsProfileId"] != provider || !strings.Contains(reason["summary"].(string), "cloudflare lab") {
					t.Fatal("wrong DNS provider in the recovery instructions")
				}
			}
			w.clk.Advance(119 * time.Minute)
			w.drive()
			if calls()-start != firstPass {
				t.Fatal("retry inside the minimum spacing")
			}
			w.clk.Advance(32 * time.Minute)
			w.drive()
			job := w.jobsOfKind("issue")[0]
			w.expect(recoveryStep(w, id(w, job), step), "attempts", float64(firstPass))
			if name == "download" && (id(w, job) != initial || calls()-start != 2*firstPass) {
				t.Fatal("download did not resume the same order within its retry budget")
			}
			if w.ca.Requests(pebbletest.PathNewOrder) != wantOrders || calls()-start < 2*firstPass ||
				recoveryAlert(w, w.certID, "issuance_failed") != alert {
				t.Fatalf("second attempt missing or duplicated the incident\n%s", w.jobs())
			}
			w.clk.Set(first.NotAfter.Add(time.Hour))
			w.drive()
			w.cf.SetFaults(cloudflaredouble.Faults{})
			w.ca.ClearFaults()
			w.clk.Advance(32 * time.Hour)
			w.drive()
			parked := w.jobsOfKind("issue")[0]
			w.expect(parked, "state", "needs_attention")
			if id(w, parked) != id(w, job) || w.ca.Requests(pebbletest.PathNewOrder) != wantOrders ||
				w.fingerprint() != first.Fingerprint || recoveryAlert(w, w.certID, "issuance_failed") != alert ||
				!strings.Contains(renewalAlert(w, "issuance_failed")["message"].(string), "expired") {
				t.Fatalf("work or alert changed after expiry\n%s", w.jobs())
			}
			w.admin().must(202, "POST", "/api/v1/jobs/"+id(w, job)+"/retry", nil)
			backupOK(t, w.driveUntil(func() bool { return w.versionCount() == 2 }))
			w.expect(w.job(id(w, job)), "state", "succeeded")
			checkRenewalCalls(w, wantOrders)
			if w.fingerprint() == first.Fingerprint || renewalAlert(w, "issuance_failed") != nil || w.cf.Records() != 0 {
				t.Fatalf("retry failed to collect one replacement and clear the incident\n%s", w.jobs())
			}
		})
	}
}

func TestLifecycleRecoveryDevice(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.setPolicy(false)
	c := w.admin()
	ca := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Fixture issuer", "environment": "lab", "leafValidityDays": 12}))
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Portal", "environment": "lab",
		"names": []string{"fw.lab.example.test", "vpn.lab.example.test"}, "keyPolicy": "ecdsa-p256", "caProfileId": ca, "renewBeforeDays": 4}))
	w.bind(nil)
	w.issue()
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	first := renewalVersion(w)
	due, _ := renewalAt(w)
	w.dev.SetFaults(fortiosdouble.Faults{Status: 503})
	w.clk.Set(due)
	before := w.dev.Calls("")
	w.drive()
	d := w.deployment()
	w.expect(d, "state", "needs_attention")
	limit := w.app.Engine.Policy.MaxAttempts
	if got := w.dev.Calls("") - before; got != limit {
		t.Fatalf("first delivery made %d calls, want %d", got, limit)
	}
	alert := recoveryAlert(w, w.consumerID, "deploy_failed:"+w.certID)
	// Follow each retry time displayed by the console. Keep returning 503
	// through the first unsuccessful delivery past the old leaf's expiry.
	for attempts := 0; ; attempts++ {
		r := w.redelivery()
		w.expect(r, "attempts", float64(attempts))
		w.expect(r, "state", "scheduled")
		raw, _ := r["nextAttemptAt"].(string)
		next, err := time.Parse(time.RFC3339, raw)
		backupOK(t, err)
		minimum := 24 * time.Hour
		switch attempts {
		case 0:
			minimum = time.Hour
		case 1:
			minimum = 6 * time.Hour
		}
		if wait := next.Sub(w.clk.Now()); wait < minimum-time.Second || wait > minimum+minimum/4+time.Second {
			t.Fatalf("retry %d is %s away, want %s plus jitter", attempts+1, wait, minimum)
		}
		returnNow := !w.clk.Now().Before(first.NotAfter)
		w.clk.Set(next.Add(-time.Minute))
		w.drive()
		if w.dev.Calls("")-before != (attempts+1)*limit || recoveryAlert(w, w.consumerID, "deploy_failed:"+w.certID) != alert {
			t.Fatalf("unexpected request or alert before retry %d", attempts+1)
		}
		if w.probe(w.dev.Port).ServedLeafFingerprint != first.Fingerprint || w.renewalsCompleted() != 0 {
			t.Fatal("outage completed delivery")
		}
		if returnNow {
			w.dev.SetFaults(fortiosdouble.Faults{})
		}
		w.clk.Set(next.Add(time.Minute))
		w.drive()
		if returnNow {
			break
		}
	}
	if w.deployment()["jobId"] != d["jobId"] || slices.Contains(w.openAlerts(), "deploy_failed") {
		t.Fatal("automatic recovery did not close the original delivery incident")
	}
	w.expect(w.deployment(), "stage", "verified")
	if w.probe(w.dev.Port).ServedLeafFingerprint != w.fingerprint() || w.versionCount() != 2 || w.renewalsCompleted() != 1 {
		t.Fatalf("did not recover pending delivery\n%s", w.jobs())
	}
}
