package e2e_test

import (
	"crypto/tls"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// lookedAt returns every check of the portal binding, oldest first, whichever
// delivery it is recorded with.
func (w *world) lookedAt(binding string) []store.Observation {
	w.t.Helper()
	deliveries, err := store.ListDeployments(w.ctx, w.app.DB.SQL(), w.consumerID)
	backupOK(w.t, err)
	var out []store.Observation
	for _, d := range deliveries {
		seen, err := store.ListObservations(w.ctx, w.app.DB.SQL(), d.ID)
		backupOK(w.t, err)
		out = append(out, seen...)
	}
	out = slices.DeleteFunc(out, func(o store.Observation) bool { return o.BindingID != binding })
	slices.SortStableFunc(out, func(a, b store.Observation) int { return a.Checked.Compare(b.Checked) })
	return out
}

// pass lets time go by a minute at a time, with the scheduler and no jobs.
func (w *world) pass(d time.Duration) {
	w.t.Helper()
	for range int(d / time.Minute) {
		w.clk.Advance(time.Minute)
		backupOK(w.t, w.app.Service.Schedule(w.ctx))
	}
}

// fingerprint is that of the newest version.
func (w *world) newestFingerprint() string {
	w.t.Helper()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(w.t, err)
	return v.Fingerprint
}

func (w *world) placeSeen(binding string) any {
	w.t.Helper()
	for _, p := range objects(w.get("/api/v1/certificates/" + w.certID)["places"]) {
		if p["bindingId"] == binding {
			return p["seen"]
		}
	}
	return nil
}

// stoppedPortal delivers a first version, then lets the delivery of a second
// one stop because the portal does not take it.
func stoppedPortal(t *testing.T, faults fortiosdouble.Faults) (w *world, binding, before string) {
	w = newWorld(t)
	binding = w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.redeliverySettings(false, 3)
	w.setPolicy(false)
	w.issue()
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	before = w.newestFingerprint()
	w.dev.SetFaults(faults)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	w.expect(w.deployment(), "state", "needs_attention")
	if w.newestFingerprint() == before {
		t.Fatal("no second version")
	}
	return w, binding, before
}

func TestAFailedDeliveryIsCheckedAgainAndShowsTheEarlierVersion(t *testing.T) {
	w, binding, before := stoppedPortal(t, fortiosdouble.Faults{BindFails: true})
	dep, jobs, checks := w.deploymentFor(w.consumerID), w.jobCount(), len(w.lookedAt(binding))
	calls := len(w.dev.CallsList())
	w.pass(4 * time.Minute)
	if len(w.lookedAt(binding)) != checks {
		t.Fatal("checked at once after the failure")
	}
	w.pass(3 * time.Minute)
	seen := w.lookedAt(binding)
	if len(seen) != checks+1 {
		t.Fatalf("%d checks a few minutes after the failure, want 1", len(seen)-checks)
	}
	if last := seen[len(seen)-1]; last.ServedLeafFP != before || last.FingerprintMatch || last.Error != "" {
		t.Fatalf("the earlier version is not recorded: %+v", last)
	}
	w.expect(map[string]any{"seen": w.placeSeen(binding)}, "seen", "old")
	w.pass(24*time.Hour - 7*time.Minute)
	seen = w.lookedAt(binding)[checks:]
	if len(seen) < 6 || len(seen) > 14 {
		t.Fatalf("%d checks on the first day", len(seen))
	}
	if first, last := seen[1].Checked.Sub(seen[0].Checked), seen[len(seen)-1].Checked.Sub(seen[len(seen)-2].Checked); first > 10*time.Minute || last < 4*time.Hour || last > 6*time.Hour {
		t.Fatalf("the waits do not grow: first %s, last %s", first, last)
	}
	after := w.deploymentFor(w.consumerID)
	if !reflect.DeepEqual(after, dep) || w.jobCount() != jobs || len(w.dev.CallsList()) != calls {
		t.Fatal("a check changed the delivery, submitted a job or called the device")
	}
	if slices.Contains(w.openAlerts(), "live_stale") {
		t.Fatal("the address is called unchecked although it is checked")
	}
}

func TestTheWantedVersionAfterAFailureIsAFactOfTheAddressOnly(t *testing.T) {
	w, binding, _ := stoppedPortal(t, fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	before := w.deploymentFor(w.consumerID)
	places := w.places(w.deployment())
	if alerts := w.openAlerts(); !slices.Contains(alerts, "not_serving") || !slices.Contains(alerts, "deploy_failed") {
		t.Fatalf("open alerts: %v", alerts)
	}
	w.pass(7 * time.Minute)
	w.expect(map[string]any{"seen": w.placeSeen(binding)}, "seen", "other")
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.pass(20 * time.Minute)
	seen := w.lookedAt(binding)
	if last := seen[len(seen)-1]; last.ServedLeafFP != w.newestFingerprint() || !last.FingerprintMatch {
		t.Fatalf("the restored address was not seen: %+v", last)
	}
	w.expect(map[string]any{"seen": w.placeSeen(binding)}, "seen", "right")
	if after := w.deploymentFor(w.consumerID); !reflect.DeepEqual(after, before) || after.Stage == "verified" {
		t.Fatalf("a check changed the outcome of a failed delivery: %+v", after)
	}
	for kind, p := range w.places(w.deployment()) {
		w.expect(p, "state", places[kind]["state"])
	}
	if alerts := w.openAlerts(); slices.Contains(alerts, "not_serving") || !slices.Contains(alerts, "deploy_failed") {
		t.Fatalf("open alerts: %v", alerts)
	}
	// The retry is as free as before and proves the delivery itself.
	w.admin().must(202, "POST", "/api/v1/deployments/"+before.ID+"/retry", nil)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
}

func TestNoAnswerAfterAFailureStaysUnknown(t *testing.T) {
	w, binding, before := stoppedPortal(t, fortiosdouble.Faults{BindFails: true})
	w.pass(7 * time.Minute)
	w.expect(map[string]any{"seen": w.placeSeen(binding)}, "seen", "old")
	w.setEndpoints(binding, endpoint{closedPort(t), "auth.lab.example.test"})
	w.pass(7 * time.Minute)
	seen := w.lookedAt(binding)
	if last := seen[len(seen)-1]; last.Error == "" || last.ServedLeafFP != "" || last.FingerprintMatch {
		t.Fatalf("no answer was recorded as something else: %+v", last)
	}
	if got := w.placeSeen(binding); got != "never" {
		t.Fatalf("a new address without an answer is %v", got)
	}
	// It turns right, or old, without a person.
	w.setEndpoints(binding, endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.pass(time.Hour)
	seen = w.lookedAt(binding)
	if last := seen[len(seen)-1]; last.ServedLeafFP != before || last.Error != "" {
		t.Fatalf("the address was not checked again: %+v", last)
	}
}

func TestACancelledDeliveryDoesNotEndTheChecks(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.issue()
	w.drive()
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": binding})
	pending := w.deploymentFor(w.consumerID)
	backupOK(t, w.app.Engine.Cancel(w.ctx, pending.JobID, "system", "test"))
	checks := len(w.lookedAt(binding))
	w.pass(7 * time.Minute)
	seen := w.lookedAt(binding)
	if len(seen) != checks+1 || seen[len(seen)-1].ServedLeafFP != w.newestFingerprint() {
		t.Fatalf("%d checks after the cancelled delivery", len(seen)-checks)
	}
	if after := w.deploymentFor(w.consumerID); !reflect.DeepEqual(after, pending) {
		t.Fatal("a check changed the cancelled delivery")
	}
	w.expect(map[string]any{"seen": w.placeSeen(binding)}, "seen", "right")
}

func TestATakenBackDeliveryIsCheckedAgain(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	w.issue()
	w.drive()
	before := w.deploymentFor(w.consumerID)
	if before.State != "rolled_back" {
		t.Fatalf("state %s", before.State)
	}
	plan := w.bindingView(w.consumerID, binding)["redelivery"]
	checks := len(w.lookedAt(binding))
	w.pass(7 * time.Minute)
	seen := w.lookedAt(binding)
	if len(seen) != checks+1 || seen[len(seen)-1].ServedLeafFP != w.dev.FactoryFingerprint() {
		t.Fatalf("%d checks after the delivery was taken back", len(seen)-checks)
	}
	if !reflect.DeepEqual(w.deploymentFor(w.consumerID), before) {
		t.Fatal("a check changed the delivery that was taken back")
	}
	if got := w.bindingView(w.consumerID, binding)["redelivery"]; plan == nil || !reflect.DeepEqual(got, plan) {
		t.Fatalf("a check changed the next attempt: %v, before %v", got, plan)
	}
}

func TestARemovedBindingIsNotChecked(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.redeliverySettings(false, 1)
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	before := len(w.lookedAt(binding))
	w.pass(7 * time.Minute)
	checks := len(w.lookedAt(binding))
	if checks == before {
		t.Fatal("not checked while the binding was there")
	}
	w.admin().must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+binding, nil)
	w.pass(6 * time.Hour)
	if got := len(w.lookedAt(binding)); got != checks {
		t.Fatalf("%d checks of a removed binding", got-checks)
	}
}

// While an agent is away its job waits, and the address is still checked. When
// it is back it works alone. What a check happened to see around that time
// proves nothing, and the next one comes soon after the job.
func TestAnAgentThatComesBackWorksAloneAndIsCheckedSoonAfter(t *testing.T) {
	binding := adapters.Binding{Kind: "rdgw", Params: map[string]string{}}
	w := workerSetupBinding(t, false, binding)
	w.consumerID = w.consumer
	serve := func() (fingerprint string) {
		t.Helper()
		made, err := w.app.CA.IssueServer([]string{"127.0.0.1"}, w.clk.Now(), 30*24*time.Hour)
		backupOK(t, err)
		pair, err := tls.X509KeyPair(made.CertPEM, made.Key.Reveal())
		made.Key.Zero()
		backupOK(t, err)
		w.worker.Seed(binding, pair)
		return pki.Fingerprint(pair.Leaf)
	}
	offers := func(state string) int {
		return w.count(`SELECT count(*) FROM worker_operations WHERE job_id='` + w.dep().JobID + `' AND state='` + state + `'`)
	}
	schedule := func() {
		t.Helper()
		w.clk.Advance(time.Minute)
		backupOK(t, w.app.Service.Schedule(w.ctx))
	}
	w.worker.Faults = workerdouble.Faults{NeverPoll: true}
	w.issue()
	w.run(func() bool { return w.dep().ID != "" && offers("offered") == 1 })
	w.clk.Advance(7 * time.Hour)

	// The agent takes the operation: nobody looks while it may be at work.
	l, status, err := func() (workerdouble.Lease, int, error) {
		w.worker.Faults.NeverPoll = false
		return w.worker.Poll(w.ctx)
	}()
	wantWorkerStatus(t, 200, status, err)
	schedule()
	if offers("leased") != 1 || len(w.lookedAt(w.binding)) != 0 {
		t.Fatalf("%d checks while the agent holds operation %s", len(w.lookedAt(w.binding)), l.ID)
	}

	// Gone again: its lease ends, the job still waits, and the address is checked.
	before := w.dep()
	passing := serve()
	w.clk.Advance(workerchan.LeaseDuration)
	schedule()
	seen := w.lookedAt(w.binding)
	if len(seen) != 1 || seen[0].ServedLeafFP != passing || seen[0].FingerprintMatch {
		t.Fatalf("checks while the job waits: %+v", seen)
	}
	if after := w.dep(); !reflect.DeepEqual(after, before) || w.ended() {
		t.Fatalf("a passing reading changed the delivery: %+v", after)
	}

	// The job ends without a change. Minutes later the reading is corrected.
	lasting := serve()
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.Bind, RefuseReason: "binding_service_changed"}
	w.run(w.ended)
	if d := w.dep(); d.State == "succeeded" {
		t.Fatalf("the refused delivery is %s", d.State)
	}
	w.pass(7 * time.Minute)
	seen = w.lookedAt(w.binding)
	if last := seen[len(seen)-1]; last.ServedLeafFP != lasting || last.Purpose != "deploy" {
		t.Fatalf("the passing reading was not corrected: %+v", last)
	}
}
