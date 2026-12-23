package e2e_test

import (
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// redeliverySettings changes the two settings and leaves the rest of the policy.
func (w *world) redeliverySettings(on bool, attempts int) {
	w.t.Helper()
	w.admin().must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": true, "renewalAttempts": 5, "renewalSpacingMinutes": 720,
		"redelivery": on, "redeliveryAttempts": attempts})
}

// rolledBack issues, lets the selection fail and returns after the rollback.
func (w *world) rolledBack() {
	w.t.Helper()
	w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
}

func (w *world) redelivery() map[string]any {
	w.t.Helper()
	r, _ := w.bindingView(w.consumerID, w.bindingID)["redelivery"].(map[string]any)
	return r
}

func (w *world) deliveries() int {
	w.t.Helper()
	return len(objects(w.get("/api/v1/deployments")["deployments"]))
}

// wait lets time pass in steps of an hour, with the scheduler running.
func (w *world) wait(d time.Duration) {
	w.t.Helper()
	for end := w.clk.Now().Add(d); w.clk.Now().Before(end); {
		w.clk.Advance(time.Hour)
		w.drive()
	}
}

func TestARolledBackDeliveryIsRepeatedAutomatically(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	factory := w.dev.ServedFingerprint()
	w.rolledBack()

	r := w.redelivery()
	w.expect(r, "state", "scheduled")
	w.expect(r, "restored", true)
	w.expect(r, "attempts", float64(0))
	w.expect(r, "limit", float64(10))
	w.expect(r, "servedFingerprint", factory)
	if r["servedUntil"] == nil {
		t.Errorf("the end of the served certificate is missing: %v", r)
	}
	next, err := time.Parse(time.RFC3339, r["nextAttemptAt"].(string))
	if wait := next.Sub(w.clk.Now()); err != nil || wait <= 0 || wait > 2*time.Hour {
		t.Fatalf("next attempt in %s: %v", wait, err)
	}
	alert := w.alertFor("deploy_failed")
	w.expect(alert, "severity", "warning")
	shown, _ := alert["cause"].(map[string]any)["evidence"].(map[string]any)["redelivery"].(map[string]any)
	w.expect(shown, "state", "scheduled")
	w.expect(shown, "nextAttemptAt", r["nextAttemptAt"])
	w.expect(shown, "servedUntil", r["servedUntil"])
	// Everything that says what happens next has the same time.
	row := func() map[string]any { return objects(w.get("/api/v1/incidents")["incidents"])[0] }
	w.expect(row(), "nextAttemptAt", r["nextAttemptAt"])
	// The alert follows a changed setting at once, not at the next scheduler pass.
	w.redeliverySettings(false, 10)
	alert = w.alertFor("deploy_failed")
	w.expect(alert, "severity", "error")
	w.expect(alert["cause"].(map[string]any)["evidence"].(map[string]any)["redelivery"].(map[string]any), "state", "off")
	w.expect(row(), "nextAttemptAt", nil)
	w.redeliverySettings(true, 10)

	// Neither another pass nor a restart starts it early.
	w.dev.SetFaults(fortiosdouble.Faults{})
	writes := len(w.dev.Writes())
	w.drive()
	w.restart()
	w.drive()
	if got := len(w.dev.Writes()); got != writes || w.deliveries() != 1 {
		t.Fatalf("an attempt ran early: %d writes, %d deliveries", got-writes, w.deliveries())
	}
	w.expect(w.redelivery(), "nextAttemptAt", r["nextAttemptAt"])

	w.clk.Set(next)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	if n := w.deliveries(); n != 2 {
		t.Errorf("deliveries: %d", n)
	}
	if n := w.versionCount(); n != 1 {
		t.Errorf("a repeated delivery reissued: %d versions", n)
	}
	if got := w.probe(w.dev.Port); got.ServedLeafFingerprint != w.fingerprint() {
		t.Errorf("served: %+v", got)
	}
	if got := w.openAlerts(); slices.Contains(got, "deploy_failed") {
		t.Errorf("open alerts: %v", got)
	}
	if r := w.redelivery(); r != nil {
		t.Errorf("a verified delivery has nothing to follow: %v", r)
	}
	w.wait(30 * time.Hour)
	if n := w.deliveries(); n != 2 {
		t.Errorf("deliveries after success: %d", n)
	}
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}

func TestRepeatedDeliveryEndsAtTheLimitAndNamesTheNextStep(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.redeliverySettings(true, 2)
	w.rolledBack()
	w.wait(12 * time.Hour)

	w.expect(w.redelivery(), "state", "exhausted")
	w.expect(w.redelivery(), "attempts", float64(2))
	w.expect(w.alertFor("deploy_failed"), "severity", "error")
	if n := w.deliveries(); n != 3 {
		t.Fatalf("deliveries: %d", n)
	}
	w.restart()
	w.wait(48 * time.Hour)
	if n := w.deliveries(); n != 3 {
		t.Fatalf("deliveries past the limit: %d", n)
	}
	// A person's attempt neither counts nor starts a new series.
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	w.drive()
	w.wait(30 * time.Hour)
	w.expect(w.redelivery(), "state", "exhausted")
	if n := w.deliveries(); n != 4 {
		t.Fatalf("deliveries after a person's attempt: %d", n)
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
}

func TestRepeatedDeliveryIsHeldBack(t *testing.T) {
	for name, tt := range map[string]struct {
		hold          func(*world)
		state, reason string
		release       func(*world) // nil: only a person goes on
	}{
		"turned off": {func(w *world) { w.redeliverySettings(false, 10) }, "off", "", func(w *world) { w.redeliverySettings(true, 10) }},
		"certificate paused": {func(w *world) { w.exec(`UPDATE certificates SET paused=1 WHERE id=?`, w.certID) }, "held", "paused",
			func(w *world) { w.exec(`UPDATE certificates SET paused=0 WHERE id=?`, w.certID) }},
		"consumer paused": {func(w *world) { w.exec(`UPDATE consumers SET paused=1 WHERE id=?`, w.consumerID) }, "held", "paused",
			func(w *world) { w.exec(`UPDATE consumers SET paused=0 WHERE id=?`, w.consumerID) }},
		"credential rejected": {func(w *world) {
			w.exec(`UPDATE connection_profiles SET status='credential_rejected' WHERE id=?`, w.connID)
		}, "held", "credential", func(w *world) { w.exec(`UPDATE connection_profiles SET status='ok' WHERE id=?`, w.connID) }},
		"outcome unknown": {func(w *world) { w.exec(`UPDATE deployment_bindings SET state='binding'`) }, "held", "unsettled",
			func(w *world) { w.exec(`UPDATE deployment_bindings SET state='restored'`) }},
		"rolled back before the update": {func(w *world) { w.exec(`UPDATE jobs SET params=json_remove(params,'$.redelivery')`) }, "stopped", "not_automatic", nil},
		"rolled back by an administrator": {func(w *world) {
			w.exec(`UPDATE deployments SET failure_code='rolled_back_by_administrator'`)
		}, "stopped", "rolled_back_by_administrator", nil},
		"another device answered": {func(w *world) {
			w.exec(`UPDATE deployments SET failure_code='device_identity_changed'`)
		}, "stopped", "cause", nil},
		"approval missing": {func(w *world) { w.markLegacyConsumerProduction(w.consumerID) }, "held", "approval", nil},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{})
			w.rolledBack()
			w.dev.SetFaults(fortiosdouble.Faults{})
			tt.hold(w)
			writes := len(w.dev.Writes())
			w.restart()
			w.wait(30 * time.Hour)
			r := w.redelivery()
			w.expect(r, "state", tt.state)
			if reason, _ := r["reason"].(string); reason != tt.reason {
				t.Errorf("reason %q, want %q", reason, tt.reason)
			}
			if r["note"] == "" {
				t.Error("the state is not explained")
			}
			if got := len(w.dev.Writes()); got != writes || w.deliveries() != 1 {
				t.Fatalf("%d writes, %d deliveries while held", got-writes, w.deliveries())
			}
			if tt.release == nil {
				return
			}
			tt.release(w)
			w.drive()
			w.expect(w.deployment(), "stage", "verified")
			if n := w.deliveries(); n != 2 {
				t.Errorf("deliveries: %d", n)
			}
		})
	}
}

func TestRepeatedDeliveryDoesNotReplaceAChangeMadeOutside(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	w.bindingID = w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.rolledBack()
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.dev.AddForeignObject(t, "someone-else")
	w.dev.SetAuthSelection("someone-else")
	writes := len(w.dev.Writes())
	w.wait(30 * time.Hour)

	if _, auth, _, _ := w.dev.Selected(); auth != "someone-else" {
		t.Fatalf("the change was replaced by %q", auth)
	}
	if got := len(w.dev.Writes()); got != writes {
		t.Errorf("%d writes", got-writes)
	}
	w.expectCause(w.deployment()["failure"], "served_changed_outside", "error")
	w.expect(w.redelivery(), "state", "stopped")
	w.expect(w.redelivery(), "reason", "changed_outside")
	if n := w.deliveries(); n != 2 {
		t.Errorf("deliveries: %d", n)
	}
	// A person who looked at it can deliver.
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
}

func TestANewerVersionEndsTheRepetitionOfAnOlderOne(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.rolledBack()
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.renew()
	w.drive()
	w.wait(30 * time.Hour)
	if n := w.deliveries(); n != 2 {
		t.Errorf("deliveries: %d", n)
	}
	if got := w.probe(w.dev.Port); got.ServedLeafFingerprint != w.fingerprint() {
		t.Errorf("served: %+v", got)
	}
}

func TestADeliveryThatMetNoAnswerIsResumed(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.dev.SetFaults(fortiosdouble.Faults{Status: 503})
	w.issue()
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	w.expect(w.redelivery(), "state", "scheduled")
	if n := len(w.dev.Writes()); n != 0 {
		t.Fatalf("%d writes", n)
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.restart()
	w.wait(3 * time.Hour)
	w.expect(w.deployment(), "id", dep["id"])
	w.expect(w.deployment(), "stage", "verified")
	if n := w.deliveries(); n != 1 {
		t.Errorf("deliveries: %d", n)
	}
}

// oneDelivery is an approval for one delivery of the certificate to the consumer.
func (w *world) oneDelivery() {
	w.t.Helper()
	w.singleUse(w.admin(), "deliver", [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumerID})
}

// The repeated delivery waits for its approval and starts by itself when one
// arrives. A single-use approval pays for one attempt.
func TestARepeatedDeliveryContinuesWhenItsApprovalArrives(t *testing.T) {
	for name, grant := range map[string]func(*world){
		"standing":   func(w *world) { w.standing(w.admin(), 600, "renew", "deliver") },
		"single use": (*world).oneDelivery,
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{})
			w.rolledBack()
			w.markLegacyConsumerProduction(w.consumerID)
			w.dev.SetFaults(fortiosdouble.Faults{})
			w.wait(3 * time.Hour)
			w.expect(w.redelivery(), "state", "held")
			w.expect(w.redelivery(), "reason", "approval")
			if !slices.Contains(w.openAlerts(), "approval_missing") || w.deliveries() != 1 {
				t.Fatalf("alerts %v, %d deliveries", w.openAlerts(), w.deliveries())
			}
			grant(w)
			w.expect(w.redelivery(), "state", "scheduled")
			w.drive()
			w.expect(w.deployment(), "stage", "verified")
			if w.deliveries() != 2 || slices.Contains(w.openAlerts(), "approval_missing") {
				t.Errorf("alerts %v, %d deliveries", w.openAlerts(), w.deliveries())
			}
		})
	}
}

func TestARepeatedDeliveryDoesNotUseASpentApproval(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.markLegacyConsumerProduction(w.consumerID)
	w.oneDelivery()
	w.rolledBack()
	w.wait(3 * time.Hour)
	w.expect(w.redelivery(), "reason", "approval")
	w.oneDelivery() // pays for the next attempt, which fails as well
	w.drive()
	w.expect(w.redelivery(), "reason", "approval")
	w.expect(w.redelivery(), "attempts", float64(1))
	if n := w.deliveries(); n != 2 {
		t.Fatalf("deliveries: %d", n)
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.wait(30 * time.Hour)
	if n := w.deliveries(); n != 2 {
		t.Fatalf("deliveries on a spent approval: %d", n)
	}
	w.oneDelivery()
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
}

// A person may retry a stopped delivery on its spent approval for 24 hours. The
// scheduler never does, before or after that.
func TestAStoppedDeliveryIsNotContinuedOnASpentApproval(t *testing.T) {
	stopped := func(t *testing.T) *world {
		w := newWorld(t)
		w.configure(options{})
		w.markLegacyConsumerProduction(w.consumerID)
		w.oneDelivery()
		w.dev.SetFaults(fortiosdouble.Faults{Status: 503})
		w.issue()
		w.drive()
		w.expect(w.deployment(), "state", "needs_attention")
		w.dev.SetFaults(fortiosdouble.Faults{})
		return w
	}
	for name, wait := range map[string]time.Duration{"within 24 hours": 5 * time.Hour, "after 24 hours": 30 * time.Hour} {
		for grant, give := range map[string]func(*world){
			"standing": func(w *world) { w.standing(w.admin(), 600, "renew", "deliver") }, "fresh": (*world).oneDelivery,
		} {
			t.Run(name+"/"+grant, func(t *testing.T) {
				w := stopped(t)
				w.wait(wait)
				w.expect(w.deployment(), "state", "needs_attention")
				w.expect(w.redelivery(), "state", "held")
				w.expect(w.redelivery(), "reason", "approval")
				if n := len(w.dev.Writes()); n != 0 {
					t.Fatalf("%d writes on a spent approval", n)
				}
				give(w)
				w.drive()
				w.expect(w.deployment(), "stage", "verified")
				if n := w.deliveries(); n != 1 {
					t.Errorf("deliveries: %d", n)
				}
			})
		}
	}
	t.Run("a person within 24 hours", func(t *testing.T) {
		w := stopped(t)
		w.wait(5 * time.Hour)
		job, _ := w.deployment()["jobId"].(string)
		w.admin().must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
		w.drive()
		w.expect(w.deployment(), "stage", "verified")
	})
}

// A host that was switched to inspection holds the repeated delivery, says so
// and gets it once delivery is allowed again.
func TestARepeatedDeliveryContinuesWhenTheHostAllowsDelivery(t *testing.T) {
	w := workerSetupBinding(t, false, adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Test Site", "ip": "*", "port": "443", "hostname": ""}})
	w.issue()
	w.run(func() bool { return w.dep().State == "succeeded" })
	first := w.dep().ID
	w.worker.Faults.StaleTLS = true
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.run(func() bool { return w.dep().ID != first && w.dep().State == "rolled_back" })
	w.worker.Faults.StaleTLS = false
	failed := w.dep().ID
	mode := func(m string) {
		w.admin().must(200, "POST", "/api/v1/hosts/"+w.worker.ID+"/mode", map[string]string{"mode": m})
	}
	mode("inspect")
	w.clk.Advance(3 * time.Hour)
	for range 20 {
		if _, err := w.step(); err != nil {
			t.Fatal(err)
		}
		backupOK(t, w.worker.Once(w.ctx))
		w.clk.Advance(time.Minute)
	}
	r, _ := w.bindingView(w.consumer, w.binding)["redelivery"].(map[string]any)
	w.expect(r, "state", "held")
	w.expect(r, "reason", "inspect_only")
	if w.dep().ID != failed || !slices.Contains(w.openAlerts(), "host_inspect_only") {
		t.Fatalf("delivery %s, alerts %v", w.dep().ID, w.openAlerts())
	}
	mode("deliver")
	w.run(func() bool { return w.dep().ID != failed && w.dep().State == "succeeded" })
	if slices.Contains(w.openAlerts(), "host_inspect_only") {
		t.Errorf("alerts: %v", w.openAlerts())
	}
}
