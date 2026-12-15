package e2e_test

import (
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func (w *world) connection() store.ConnectionProfile {
	w.t.Helper()
	c, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), w.connID)
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

func TestImportAcceptedButOldCertificateStillServed(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.setPolicy(false) // without the automatic rollback the state stays where it stopped
	factory := w.dev.ServedFingerprint()
	w.dev.SetFaults(fortiosdouble.Faults{StaleListeners: true})
	w.issue()
	w.drive()

	if w.dev.ServedFingerprint() != factory {
		t.Fatal("the double was supposed to keep serving the old certificate")
	}
	dep := w.deployment()
	w.expect(dep, "stage", "bound")
	w.expect(dep, "state", "needs_attention")
	w.expect(dep, "verifiedAt", nil)
	e := w.endpointOn(dep, w.dev.ServicePort)
	w.expect(e, "fingerprintMatch", false)
	w.expect(e, "servedFingerprint", factory)
	// No held version has the default leaf. Its names must come from the
	// actual TLS exchange, not SNI or the newly imported version.
	names := e["servedNames"].(map[string]any)
	w.expect(names, "commonName", "127.0.0.1")
	if got := names["dnsNames"].([]any); len(got) != 1 || got[0] != "fortigate.factory.test" {
		t.Fatal("wrong DNS names for the mismatching leaf")
	}
	held := objects(w.get("/api/v1/certificates/" + w.certID)["versions"])[0]
	if got := held["leafNames"].(map[string]any)["dnsNames"].([]any); len(got) == 0 || got[0] == "fortigate.factory.test" {
		t.Fatal("the intended leaf must keep its own DNS names")
	}
	// One alert per condition, however often the check was repeated.
	if got := w.openAlerts(); !slices.Equal(got, []string{"backup_stale", "deploy_failed", "not_serving"}) {
		t.Errorf("open alerts: %v", got)
	}
	for _, a := range objects(w.get("/api/v1/alerts")["alerts"]) {
		if a["title"] == "Endpoint does not serve the certificate" && a["occurrences"].(float64) < 2 {
			t.Errorf("the alert was not updated in place: %v", a)
		}
	}
	// The management listener never switched, so the old pin must remain.
	if pins := w.connection().Pins; !slices.Contains(pins, w.dev.FactoryPin()) || len(pins) != 2 {
		t.Errorf("pins: %v", pins)
	}
	if n := w.dev.Calls(fortiosdouble.CallImport); n != 1 {
		t.Errorf("imports: %d", n)
	}
	w.expect(w.get("/api/v1/certificates/"+w.certID), "verifiedBindings", float64(0))
}

func TestMissingIntermediateAndUncoveredNameAreSeparateFacts(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bind([]endpoint{{w.dev.Port, "fw.lab.example.test"}, {w.dev.ServicePort, "outside.example.test"}})
	w.dev.SetFaults(fortiosdouble.Faults{LeafOnly: true})
	w.issue()
	w.drive()

	fp := w.fingerprint()
	dep := w.deployment()
	w.expect(dep, "stage", "verified") // the intended leaf is served
	mgmt, service := w.endpointOn(dep, w.dev.Port), w.endpointOn(dep, w.dev.ServicePort)
	for _, e := range []map[string]any{mgmt, service} {
		w.expect(e, "servedFingerprint", fp)
		w.expect(e, "fingerprintMatch", true)
		w.expect(e, "chainResult", "incomplete")
	}
	w.expect(mgmt, "nameMatch", true)
	w.expect(service, "nameMatch", false)
	if got := w.openAlerts(); !slices.Equal(got, []string{"backup_stale", "chain_problem", "name_mismatch"}) {
		t.Errorf("open alerts: %v", got)
	}
}

func TestWrongSNIAnswerIsNotVerified(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.dev.SetFaults(fortiosdouble.Faults{DifferentSNI: true})
	w.issue()
	w.drive()

	dep := w.deployment()
	w.expect(dep, "stage", "bound")
	w.expect(dep, "verifiedAt", nil)
	mgmt, service := w.endpointOn(dep, w.dev.Port), w.endpointOn(dep, w.dev.ServicePort)
	w.expect(mgmt, "fingerprintMatch", true)
	w.expect(mgmt, "chainResult", "trusted")
	w.expect(service, "fingerprintMatch", false)
	w.expect(service, "chainResult", "untrusted")
	w.expect(service, "nameMatch", false)
}

func TestRejectedCredentialStopsAllCalls(t *testing.T) {
	for _, status := range []int{401, 403} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{})
			w.dev.SetFaults(fortiosdouble.Faults{Status: status})
			w.issue()
			w.drive()

			if n := w.dev.Calls(""); n != 1 {
				t.Fatalf("calls after the first rejection: %v", w.dev.CallsList())
			}
			// The step is terminal; the job waits for an operator.
			rejected := w.deployment()
			w.expect(rejected, "state", "needs_attention")
			steps, err := w.app.Engine.Steps(w.ctx, rejected["jobId"].(string))
			if err != nil || len(steps) == 0 || steps[0].State != engine.StepFailed {
				t.Errorf("first step: %+v (%v)", steps, err)
			}
			if c := w.connection(); c.Status != store.StatusCredentialRejected {
				t.Errorf("connection status %q", c.Status)
			}
			// Neither time, nor a redeploy, a retry or a preview reaches it again.
			w.clk.Advance(48 * time.Hour)
			w.drive()
			c := w.admin()
			c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
			w.drive()
			c = w.admin()
			c.must(502, "POST", "/api/v1/consumers/"+w.consumerID+"/preview", map[string]any{"bindingId": w.bindingID})
			dep := w.deployment()
			c.must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
			w.drive()
			if n := w.dev.Calls(""); n != 1 {
				t.Fatalf("the endpoint was called again: %v", w.dev.CallsList())
			}
			if got := w.openAlerts(); !slices.Contains(got, store.StatusCredentialRejected) {
				t.Errorf("open alerts: %v", got)
			}
			w.expectCause(rejected["failure"], "credential_rejected", "error")
			for _, j := range objects(w.get("/api/v1/jobs")["jobs"]) {
				if j["id"] == rejected["jobId"] {
					w.expectCause(j["cause"], "credential_rejected", "error")
				}
			}
			w.expectCause(w.get("/api/v1/consumers/" + w.consumerID)["attentionCause"], "credential_rejected", "error")
			w.expectCause(w.alertFor(store.StatusCredentialRejected)["cause"], "credential_rejected", "error")

			// Replacing the token is what makes it callable again.
			w.dev.SetFaults(fortiosdouble.Faults{})
			c = w.admin()
			c.must(204, "PUT", "/api/v1/connection-profiles/"+w.connID+"/credential", map[string]any{"token": w.dev.Token})
			c.must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
			w.drive()
			w.expect(w.deployment(), "stage", "verified")
		})
	}
}

func TestRateLimitPausesUntilRetryAfter(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.dev.SetFaults(fortiosdouble.Faults{Status: 429, RetryAfter: "600"})
	w.issue()
	if err := w.driveUntil(func() bool { return w.dev.Calls("") > 0 }); err != nil {
		t.Fatal(err)
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	until, err := w.app.Engine.PausedUntil(w.ctx, w.dev.Address())
	if err != nil || until.Sub(w.clk.Now()) != 600*time.Second {
		t.Fatalf("paused until %v (%v), now %v", until, err, w.clk.Now())
	}
	runNow := func() {
		for range 3 {
			if _, err := w.step(); err != nil {
				t.Fatal(err)
			}
		}
	}
	runNow()
	w.clk.Advance(599 * time.Second)
	runNow()
	if n := w.dev.Calls(""); n != 1 {
		t.Fatalf("the host was called during its pause: %v", w.dev.CallsList())
	}
	w.clk.Advance(2 * time.Second)
	runNow()
	if n := w.dev.Calls(""); n < 2 {
		t.Fatal("delivery did not resume after Retry-After")
	}
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
}

func TestBindFailureLeavesThePreviousCertificateServed(t *testing.T) {
	t.Run("automatic rollback off", func(t *testing.T) {
		w := newWorld(t)
		w.configure(options{})
		w.setPolicy(false)
		factory := w.dev.ServedFingerprint()
		w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
		w.issue()
		w.drive()

		if got := w.probe(w.dev.Port); got.ServedLeafFingerprint != factory {
			t.Fatalf("the management listener does not present the previous certificate: %+v", got)
		}
		dep := w.deployment()
		w.expect(dep, "stage", "imported")
		w.expect(dep, "state", "needs_attention")
		w.expectCause(dep["failure"], "change_observed_incomplete", "error")
		previous, _ := dep["previousBinding"].(map[string]any)
		w.expect(previous, fortios.KindAdminServerCert, fortiosdouble.FactoryName)
		if n := w.dev.Calls(fortiosdouble.CallImport); n != 1 {
			t.Errorf("imports: %d", n)
		}
		if n := w.dev.Calls(fortiosdouble.CallBind); n < 2 || n > engine.DefaultPolicy.MaxAttempts+1 {
			t.Errorf("bind attempts are not bounded: %d", n)
		}
		// The old key must still be accepted, or the server has locked itself out.
		if !slices.Contains(w.connection().Pins, w.dev.FactoryPin()) {
			t.Errorf("pins: %v", w.connection().Pins)
		}
		// An operator retry after the cause is gone completes without a new import.
		w.dev.SetFaults(fortiosdouble.Faults{})
		w.admin().must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
		w.drive()
		w.expect(w.deployment(), "stage", "verified")
		if n := w.dev.Calls(fortiosdouble.CallImport); n != 1 {
			t.Errorf("imports after retry: %d", n)
		}
	})
	t.Run("automatic rollback on", func(t *testing.T) {
		w := newWorld(t)
		w.configure(options{})
		factory := w.dev.ServedFingerprint()
		w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
		w.issue()
		w.drive()

		if got := w.probe(w.dev.Port); got.ServedLeafFingerprint != factory {
			t.Fatalf("the management listener does not present the previous certificate: %+v", got)
		}
		dep := w.deployment()
		w.expect(dep, "state", "rolled_back")
		if dep["cause"] == nil || dep["cause"] == "" {
			t.Errorf("a rolled-back delivery names its cause: %v", dep)
		}
		if got := w.openAlerts(); !slices.Equal(got, []string{"backup_stale", "deploy_failed"}) {
			t.Errorf("open alerts: %v", got)
		}
		w.expect(w.get("/api/v1/audit/verify"), "ok", true)
	})
}

func TestConnectionDroppedAfterTheAdminCertificateChange(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.dev.SetFaults(fortiosdouble.Faults{DropAfterApply: true})
	w.issue()
	w.drive()

	dep := w.deployment()
	w.expect(dep, "stage", "verified")
	w.expect(dep, "state", "succeeded")
	if n := w.dev.Calls(fortiosdouble.CallBind); n != 1 {
		t.Errorf("binding changes: %d, want 1 (read back instead of repeating)", n)
	}
	if n := w.dev.Calls(fortiosdouble.CallImport); n != 1 {
		t.Errorf("imports: %d, want 1", n)
	}
	steps, err := w.app.Engine.Steps(w.ctx, dep["jobId"].(string))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		if s.Name == "bind" && s.State != engine.StepDone {
			t.Errorf("bind step: %s %s", s.State, s.Error)
		}
	}
	pins := w.connection().Pins
	if len(pins) != 1 || pins[0] == w.dev.FactoryPin() {
		t.Errorf("the pin was not replaced: %v", pins)
	}
}

func TestNameCollisionWithAnotherCertificateIsTerminal(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	name := fortios.ObjectName(w.fingerprint())
	w.dev.AddForeignObject(t, name)
	w.bind(nil)
	w.drive()

	dep := w.deployment()
	w.expect(dep, "state", "failed")
	if msg, _ := dep["error"].(string); msg == "" {
		t.Error("no cause recorded")
	}
	if w.dev.Calls(fortiosdouble.CallImport) != 0 || w.dev.Calls(fortiosdouble.CallBind) != 0 {
		t.Errorf("the device was written: %v", w.dev.CallsList())
	}
	if w.dev.Bound() != fortiosdouble.FactoryName {
		t.Errorf("bound %s", w.dev.Bound())
	}
}

// TestCrashBetweenIntentAndOutcomeAtEveryStep abandons the process at every
// step of issuance and delivery, reopens the database and carries on.
func TestCrashBetweenIntentAndOutcomeAtEveryStep(t *testing.T) {
	cases := map[string][]engine.CrashPoint{
		"after the intent":   {engine.AfterIntent},
		"before the outcome": {engine.BeforeOutcome},
		"both":               {engine.AfterIntent, engine.BeforeOutcome},
	}
	for name, points := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{})
			w.issue()
			crashed := map[string]bool{}
			hook := func(kind, step string, at engine.CrashPoint) bool {
				key := kind + "/" + step + "/" + string(at)
				if !slices.Contains(points, at) || crashed[key] {
					return false
				}
				crashed[key] = true
				return true
			}
			for {
				w.app.Engine.Crash = hook
				err := w.driveUntil(nil)
				if err == nil {
					break
				}
				if !errors.Is(err, engine.ErrCrashed) {
					t.Fatal(err)
				}
				w.restart()
			}
			// 7 issue steps and 8 delivery steps.
			want := 15 * len(points)
			if len(points) == 2 {
				// This test selects only the management binding, so the first bind
				// phase has nothing to write: after a crash at its intent the
				// reconciliation settles it without a call, and there is no
				// outcome to crash before.
				want--
				if crashed["deploy/bind/before-outcome"] {
					t.Error("the empty bind phase made a call")
				}
			}
			if len(crashed) != want {
				t.Errorf("crashed %d times, want %d: %v", len(crashed), want, crashed)
			}
			if n := w.ca.Requests(pebbletest.PathFinalize); n != 1 {
				t.Errorf("finalise requests at the CA: %d, want 1", n)
			}
			if n := w.dev.Calls(fortiosdouble.CallImport); n != 1 {
				t.Errorf("imports: %d, want 1", n)
			}
			if n := w.dev.Calls(fortiosdouble.CallBind); n != 1 {
				t.Errorf("binding changes: %d, want 1", n)
			}
			dep := w.deployment()
			w.expect(dep, "stage", "verified")
			w.expect(dep, "state", "succeeded")
			w.expect(w.get("/api/v1/certificates/"+w.certID), "currentVersion", float64(1))
			if left := w.ca.TXT("_acme-challenge.lab.example.test."); len(left) != 0 {
				t.Errorf("challenge records left behind: %v", left)
			}
			w.expect(w.get("/api/v1/audit/verify"), "ok", true)
		})
	}
}

func TestLostNewOrderAnswerAbandonsTheOrder(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.DropAfterServing})
	w.issue()
	w.drive()

	w.expect(w.deployment(), "stage", "verified")
	ca, err := store.GetCAProfile(w.ctx, w.app.DB.SQL(), w.caID)
	if err != nil {
		t.Fatal(err)
	}
	if ca.AbandonedOrders != 1 {
		t.Errorf("abandoned orders: %d, want 1", ca.AbandonedOrders)
	}
	if n := w.ca.Requests(pebbletest.PathFinalize); n != 1 {
		t.Errorf("finalise requests: %d, want 1", n)
	}
}

// Whatever state the step record is in, the order step resolves its own
// unanswered order the way the design says, instead of failing for good on "one
// open order per certificate".
func TestOrderStepResolvesItsOwnUnansweredOrder(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.DropAfterServing})
	w.issue()
	if err := w.driveUntil(func() bool {
		var n int
		if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM steps WHERE name='order' AND state='unknown'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}); err != nil {
		t.Fatal(err)
	}
	// The record no longer says that the outcome is open.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE steps SET state='retry' WHERE name='order'`); err != nil {
		t.Fatal(err)
	}
	w.drive()

	w.expect(w.deployment(), "stage", "verified")
	ca, err := store.GetCAProfile(w.ctx, w.app.DB.SQL(), w.caID)
	if err != nil {
		t.Fatal(err)
	}
	if ca.AbandonedOrders != 1 {
		t.Errorf("abandoned orders: %d, want 1", ca.AbandonedOrders)
	}
}

func TestLostFinaliseAnswerIsReadBackNotRepeated(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathFinalize, Mode: pebbletest.DropAfterServing})
	w.issue()
	w.drive()

	w.expect(w.deployment(), "stage", "verified")
	if n := w.ca.Requests(pebbletest.PathFinalize); n != 1 {
		t.Errorf("finalise requests: %d, want 1", n)
	}
	if n := w.ca.Requests(pebbletest.PathNewOrder); n != 1 {
		t.Errorf("orders: %d, want 1", n)
	}
}

func TestCARateLimitWaitsForRetryAfter(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondRateLimited, RetryAfter: "300"})
	w.issue()
	if err := w.driveUntil(func() bool { return w.ca.Requests(pebbletest.PathNewOrder) > 0 }); err != nil {
		t.Fatal(err)
	}
	before := w.ca.Requests("")
	w.clk.Advance(299 * time.Second)
	for range 3 {
		if _, err := w.step(); err != nil {
			t.Fatal(err)
		}
	}
	if after := w.ca.Requests(""); after != before {
		t.Fatalf("%d requests to the CA during its pause", after-before)
	}
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
}

// A 429 whose problem type is not the rate-limit one still has its Retry-After.
func TestUntypedTooManyRequestsKeepsItsRetryAfter(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondTooManyUntyped, RetryAfter: "600"})
	w.issue()
	if err := w.driveUntil(func() bool { return w.ca.Requests(pebbletest.PathNewOrder) > 0 }); err != nil {
		t.Fatal(err)
	}
	before := w.ca.Requests("")
	w.clk.Advance(599 * time.Second)
	for range 3 {
		if _, err := w.step(); err != nil {
			t.Fatal(err)
		}
	}
	if after := w.ca.Requests(""); after != before {
		t.Fatalf("%d requests to the CA during the Retry-After of its 429", after-before)
	}
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
}

// Each delivery is its own job: a consumer that rejects us or fails does not
// hold back the others, with jobs running side by side.
func TestOneFailingConsumerDoesNotHoldBackAnother(t *testing.T) {
	w := newWorld(t)
	w.app.Engine.Concurrency = engine.New(nil, nil, nil, nil).Concurrency // the shipped default
	w.configure(options{})
	w.setPolicy(false)
	healthy := fortiosdouble.Start(t)
	c := w.admin()
	conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "second fw", "adapter": fortios.Type,
		"host": healthy.Host, "port": healthy.Port, "environment": "lab", "pins": []string{healthy.FactoryPin()}, "token": healthy.Token, "allowLoopback": true}))
	consumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "second fw", "adapter": fortios.Type,
		"connectionProfileId": conn, "environment": "lab"}))
	w.approvePair(c, w.certID, consumer, fortios.KindAdminServerCert, nil)
	c.must(201, "POST", "/api/v1/consumers/"+consumer+"/bindings", map[string]any{"certificateId": w.certID, "kind": fortios.KindAdminServerCert,
		"endpoints": []map[string]any{{"host": healthy.Host, "port": healthy.ServicePort, "sni": "vpn.lab.example.test"}}})

	w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
	w.issue()
	w.drive()

	states := map[string]string{}
	for _, d := range objects(w.get("/api/v1/deployments")["deployments"]) {
		states[d["consumerId"].(string)] = d["stage"].(string) + "/" + d["state"].(string)
		if d["consumerId"] == w.consumerID && !strings.Contains(d["error"].(string), "still selects the previous certificate") {
			t.Errorf("want the final observed selection, got %v", d["error"])
		}
	}
	if states[consumer] != "verified/succeeded" || states[w.consumerID] != "imported/needs_attention" {
		t.Errorf("states: %v (healthy %s, failing %s)\n%s", states, consumer, w.consumerID, w.jobs())
	}
	if healthy.ServedFingerprint() != w.fingerprint() {
		t.Error("the healthy consumer does not serve the certificate")
	}
}

// Product rule: retry never reissues. A certificate that was finalised but could
// not be fetched is fetched by the retry, from the same order.
func TestRetryOfAParkedIssueJobDoesNotReissue(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondUnavailable, Times: engine.DefaultPolicy.MaxAttempts})
	w.issue()
	w.drive()

	jobs := objects(w.get("/api/v1/jobs")["jobs"])
	if len(jobs) != 1 || jobs[0]["state"] != "needs_attention" {
		t.Fatalf("jobs: %v\n%s", jobs, w.jobs())
	}
	if got := w.openAlerts(); !slices.Equal(got, []string{"issuance_failed"}) {
		t.Errorf("open alerts: %v", got)
	}
	// The scheduler does not order again behind the operator's back.
	w.clk.Advance(48 * time.Hour)
	w.drive()
	// Retrying an issue job can start a new order when no finalise was ever
	// sent, so it needs the permission to issue; an operator does not have it.
	w.user("operator").must(403, "POST", "/api/v1/jobs/"+jobs[0]["id"].(string)+"/retry", nil)
	w.user("viewer").must(403, "POST", "/api/v1/jobs/"+jobs[0]["id"].(string)+"/retry", nil)
	if n := w.ca.Requests(pebbletest.PathNewOrder); n != 1 {
		t.Errorf("orders after the refused retries: %d", n)
	}
	c := w.admin()
	c.must(409, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	c.must(202, "POST", "/api/v1/jobs/"+jobs[0]["id"].(string)+"/retry", nil)
	w.drive()

	w.expect(w.deployment(), "stage", "verified")
	if o, f := w.ca.Requests(pebbletest.PathNewOrder), w.ca.Requests(pebbletest.PathFinalize); o != 1 || f != 1 {
		t.Errorf("orders %d, finalise %d, want 1 and 1", o, f)
	}
	if got := w.openAlerts(); !slices.Equal(got, []string{"backup_stale"}) {
		t.Errorf("open alerts after recovery: %v", got)
	}
}

// A refusal that does not say which host refused is nobody's fault in
// particular: neither the CA profile nor the DNS profile is marked as rejected.
func TestRefusalFromAnUnnamedHostBlamesNoProfile(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	jobs, err := w.app.Engine.Jobs(w.ctx)
	if err != nil || len(jobs) == 0 {
		t.Fatalf("jobs: %v %v", jobs, err)
	}
	if err := w.app.Issuer.Rejected(w.ctx, jobs[0], "order", &remote.Error{Kind: remote.Unauthorized, Msg: "refused"}); err != nil {
		t.Fatal(err)
	}
	for path, key := range map[string]string{"ca-profiles": "caProfiles", "dns-profiles": "dnsProfiles"} {
		for _, p := range objects(w.get("/api/v1/" + path)[key]) {
			if p["status"] != "ok" {
				t.Errorf("%s %v marked %v", path, p["name"], p["status"])
			}
		}
	}
	// A refusal from the CA's own host still marks the CA profile.
	u, _ := url.Parse(w.ca.DirectoryURL)
	if err := w.app.Issuer.Rejected(w.ctx, jobs[0], "order", &remote.Error{Kind: remote.Unauthorized, Host: u.Host, Msg: "refused"}); err != nil {
		t.Fatal(err)
	}
	marked := false
	for _, p := range objects(w.get("/api/v1/ca-profiles")["caProfiles"]) {
		marked = marked || p["status"] != "ok"
	}
	if !marked {
		t.Error("the CA's own refusal did not mark its profile")
	}
}

// A consumer paused for a long time keeps its delivery waiting; the waiting is
// not a failure and does not use up the polls that bound real waits.
func TestLongPauseDoesNotParkTheDelivery(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.admin().must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": true})
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	// The redelivery waits on the pause for much longer than the 300 polls a
	// bounded wait would be given.
	for range 400 {
		w.clk.Advance(time.Minute)
		if _, err := w.step(); err != nil {
			t.Fatal(err)
		}
	}
	jobs := objects(w.get("/api/v1/jobs")["jobs"]) // newest first
	if jobs[0]["kind"] != "deploy" || (jobs[0]["state"] != "queued" && jobs[0]["state"] != "running") {
		t.Fatalf("the redelivery is %v after a long pause: %v", jobs[0]["state"], jobs[0])
	}
	w.admin().must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": false})
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
}

// The pin handover replaces the pin of the management key that was replaced,
// and nothing else: a further pin an operator configured stays.
func TestPinHandoverKeepsAnOperatorsOtherPins(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	const spare = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
	pins := append(slices.Clone(w.connection().Pins), spare)
	if err := store.SetConnectionPins(w.ctx, w.app.DB.SQL(), w.connID, pins); err != nil {
		t.Fatal(err)
	}
	w.issue()
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	got := w.connection().Pins
	if !slices.Contains(got, spare) {
		t.Errorf("the operator's pin was dropped: %v", got)
	}
	if slices.Contains(got, w.dev.FactoryPin()) {
		t.Errorf("the replaced key is still pinned: %v", got)
	}
	if len(got) != 2 {
		t.Errorf("pins: %v", got)
	}
}

func TestFinalReadBackFailureParksAmbiguousBind(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.app.Engine.Policy.MaxAttempts = 2
	w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
	tries, readBaseline := 0, 0
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		if kind == "deploy" && step == "bind_control" && at == engine.BeforeOutcome {
			tries++
			if tries == 2 {
				readBaseline = w.dev.Calls("GET ")
				w.dev.SetFaults(fortiosdouble.Faults{Status: 500})
			}
		}
		return false
	}
	w.issue()
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	w.expectCause(dep["failure"], "delivery_outcome_unknown", "error")
	if tries != 2 || w.dev.Calls("GET ") <= readBaseline || len(w.jobsOfKind("rollback")) != 0 {
		t.Fatalf("want a failed final read and no rollback, writes=%d additional reads=%d", tries, w.dev.Calls("GET ")-readBaseline)
	}
}
