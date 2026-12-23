package e2e_test

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/cloudflaredouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

const repairsURL = "/api/v1/repairs"

// brokenPart is what a repair is about.
type brokenPart struct{ kind, objectType, id string }

func (b brokenPart) query(more ...string) string {
	q := url.Values{"kind": {b.kind}, "type": {b.objectType}, "id": {b.id}}
	for i := 0; i < len(more); i += 2 {
		q.Add(more[i], more[i+1])
	}
	return repairsURL + "?" + q.Encode()
}

func (b brokenPart) shown(items ...map[string]any) map[string]any {
	list := []map[string]any{}
	for _, item := range items {
		list = append(list, map[string]any{"jobId": item["jobId"], "review": item["review"]})
	}
	return map[string]any{"kind": b.kind, "type": b.objectType, "id": b.id, "items": list}
}

func (w *world) stoppedFor(b brokenPart, more ...string) []map[string]any {
	w.t.Helper()
	return objects(w.get(b.query(more...))["items"])
}

// theJob is what the server says about one job, whatever it belongs to.
func (w *world) theJob(id any) map[string]any {
	w.t.Helper()
	items := objects(w.get(repairsURL + "?jobId=" + id.(string))["items"])
	if len(items) != 1 {
		w.t.Fatalf("job %v: %v", id, items)
	}
	return items[0]
}

func startedOf(out map[string]any) (n int) {
	for _, item := range objects(out["items"]) {
		if item["started"] == true {
			n++
		}
	}
	return n
}

// refusedDelivery has a delivery of version 2 that stopped because the device
// refused the credential. The device accepts it again.
func refusedDelivery(t *testing.T) (*world, brokenPart) {
	t.Helper()
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.renew()
	w.dev.SetFaults(fortiosdouble.Faults{Status: 401})
	w.drive()
	w.dev.SetFaults(fortiosdouble.Faults{})
	return w, brokenPart{"credential", "connection_profile", w.connID}
}

func TestRepairContinuesWhatWasShown(t *testing.T) { exerciseRepair(t) }

func exerciseRepair(t *testing.T) *world {
	t.Helper()
	w, broken := refusedDelivery(t)
	admin := w.admin()
	// More jobs than any list of the console has.
	w.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<600)
		INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) SELECT 'newer-'||i,'issue','newer-'||i,'certificate',?,'succeeded',0,0,0 FROM n`, w.certID)
	items := objects(w.user("viewer").must(200, "GET", broken.query(), nil)["items"])
	if len(items) != 1 {
		t.Fatalf("stopped: %v", items)
	}
	first := items[0]
	for field, want := range map[string]any{"kind": "delivery", "state": "stopped", "affected": true, "canContinue": true, "windowOpensAt": nil} {
		w.expect(first, field, want)
	}
	if len(objects(first["destinations"])) != 1 || len(objects(first["places"])) != 2 {
		t.Fatalf("destinations %v, places %v", first["destinations"], first["places"])
	}
	w.user("viewer").must(403, "POST", repairsURL, broken.shown(first))
	w.user("operator").must(403, "POST", repairsURL, broken.shown(first))
	admin.must(400, "POST", repairsURL, map[string]any{"items": []any{}})
	admin.must(400, "GET", repairsURL+"?type=dns_profile", nil)

	// The place was changed after the person looked. One that was added is no part
	// of this delivery and stays so.
	added := w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "fw.lab.example.test"}})
	if now := w.stoppedFor(broken)[0]; len(objects(now["destinations"])) != 1 || now["review"] != first["review"] {
		t.Fatalf("a place that this delivery leaves out: %v", now)
	}
	w.setEndpoints(w.bindingID, endpoint{w.dev.Port, "fw.lab.example.test"})
	calls := w.dev.Calls(fortiosdouble.CallImport)
	out := admin.must(200, "POST", repairsURL, broken.shown(first))
	if startedOf(out) != 0 || !strings.Contains(fmt.Sprint(out), "changed since it was shown") || w.jobState(first["jobId"].(string)) != "needs_attention" {
		t.Fatalf("a destination that was not shown: %v", out)
	}
	now := w.stoppedFor(broken)[0]
	if places := objects(now["destinations"]); len(places) != 1 || len(objects(places[0]["endpoints"])) != 1 || now["review"] == first["review"] {
		t.Fatalf("the change is not shown: %v", now)
	}

	// Two people at once, and one of them again.
	attempts := func() int { return w.count(`SELECT attempt FROM jobs WHERE id=?`, first["jobId"]) }
	attempt := attempts()
	var wait sync.WaitGroup
	answers := make([]map[string]any, 2)
	for i := range answers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, answers[i] = admin.do("POST", repairsURL, broken.shown(now), nil)
		}()
	}
	wait.Wait()
	if n := startedOf(answers[0]) + startedOf(answers[1]); n != 1 {
		t.Fatalf("started %d times: %v", n, answers)
	}
	if again := admin.must(200, "POST", repairsURL, broken.shown(now)); startedOf(again) != 0 {
		t.Fatalf("repeated: %v", again)
	}
	if got := attempts(); got != attempt+1 || w.count(`SELECT COUNT(*) FROM audit_log WHERE action='job.retried'`) != 1 || w.dev.Calls(fortiosdouble.CallImport) != calls {
		t.Fatalf("attempt %d after %d, %d recorded", got, attempt, w.count(`SELECT COUNT(*) FROM audit_log WHERE action='job.retried'`))
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='connection_profile.delivery_resumed'`); n != 1 {
		t.Fatalf("the recovery was recorded %d times", n)
	}
	w.expect(w.stoppedFor(broken)[0], "state", "running")
	since := w.clk.Now().UTC().Format(time.RFC3339)
	w.drive()
	if rest := w.stoppedFor(broken); len(rest) != 0 {
		t.Fatalf("nothing stopped any more: %v", rest)
	}
	for _, item := range [][]map[string]any{w.stoppedFor(broken, "since", since), {w.theJob(first["jobId"])}} {
		if len(item) != 1 || item[0]["state"] != "live" || len(objects(item[0]["places"])) != 1 {
			t.Fatalf("after it: %v", item)
		}
	}
	if w.count(`SELECT COUNT(*) FROM deployment_bindings WHERE binding_id=? AND deployment_id=?`, added, w.theJob(first["jobId"])["deliveryId"]) != 0 {
		t.Fatal("it was delivered to a place that was not shown")
	}
	return w
}

// A delivery without fixed places takes those that exist when it starts, as
// older ones do. Then a place that was added makes it different work.
func TestRepairOfADeliveryWithoutFixedPlaces(t *testing.T) {
	w, broken := refusedDelivery(t)
	first := w.stoppedFor(broken)[0]
	w.exec(`UPDATE jobs SET params=json_remove(params,'$.delivery_targets') WHERE id=?`, first["jobId"])
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "fw.lab.example.test"}})
	calls := w.dev.Calls(fortiosdouble.CallImport)
	if out := w.admin().must(200, "POST", repairsURL, broken.shown(first)); startedOf(out) != 0 || w.dev.Calls(fortiosdouble.CallImport) != calls {
		t.Fatalf("started with a place that was not shown: %v", out)
	}
	now := w.stoppedFor(broken)[0]
	if len(objects(now["destinations"])) != 2 || startedOf(w.admin().must(200, "POST", repairsURL, broken.shown(now))) != 1 {
		t.Fatalf("with both: %v", now)
	}
	w.drive()
	if got := w.theJob(first["jobId"]); got["state"] != "live" || len(objects(got["places"])) != 3 {
		t.Fatalf("after it: %v", got)
	}
}

// Only the newest check of every place says that it works again.
func TestRepairIsNotLiveOnAnOldCheck(t *testing.T) {
	w, broken := refusedDelivery(t)
	item := w.stoppedFor(broken)[0]
	w.admin().must(200, "POST", repairsURL, broken.shown(item))
	w.drive()
	w.expect(w.theJob(item["jobId"]), "state", "live")
	// One of two addresses was not looked at any more.
	w.clk.Advance(25 * time.Hour)
	got := w.theJob(item["jobId"])
	w.expect(got, "state", "done")
	w.expect(got, "reason", "not_seen")
	for _, p := range objects(got["places"]) {
		if p["seen"] == "right" || p["checkedAt"] == nil {
			t.Errorf("a check of yesterday counts: %v", p)
		}
		if at, err := time.Parse(time.RFC3339, fmt.Sprint(p["nextCheckAt"])); err != nil || at.Before(w.clk.Now().Add(-time.Second)) {
			t.Errorf("when does VERNIMP look again? %v", p)
		}
	}
	w.admin().must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": true})
	for _, p := range objects(w.theJob(item["jobId"])["places"]) {
		w.expect(p, "nextCheckAt", nil) // nobody looks while it is paused
	}
}

// A service that its host holds goes on in a delivery of its own. The first one
// is finished then, the work is not.
func TestRepairCountsTheServiceThatIsHeld(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.worker.Hold(heldService)
	w.issue()
	w.wantParts("succeeded", "needs_attention")
	root, part := w.part("rdgw"), w.part(heldService.Kind)
	order := w.ids(`SELECT id FROM jobs WHERE kind='issue'`)[0]
	for _, id := range []string{root.JobID, order} {
		got := w.theJob(id)
		w.expect(got, "state", "waiting")
		w.expect(got, "reason", "held")
		w.expect(got, "deliveryId", part.ID)
		if got["at"] == nil {
			t.Errorf("when does it go on? %v", got)
		}
	}
	w.worker.ReleaseHolds()
	w.steps(7, 5*time.Minute)
	w.run(func() bool { return w.part(heldService.Kind).State == "succeeded" })
	if got := w.theJob(root.JobID); got["state"] == "waiting" || got["deliveryId"] != root.ID {
		t.Fatalf("after it: %v", got)
	}
}

// A delivery of its own that a person closed never brings the version there.
func TestRepairDoesNotCountAClosedDelivery(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.worker.Hold(heldService)
	w.issue()
	w.wantParts("succeeded", "needs_attention")
	root, part := w.part("rdgw"), w.part(heldService.Kind)
	order := w.ids(`SELECT id FROM jobs WHERE kind='issue'`)[0]
	w.admin().must(200, "POST", "/api/v1/deployments/"+part.ID+"/stop", nil)
	for _, id := range []string{root.JobID, order} {
		got := w.theJob(id)
		w.expect(got, "state", "stopped")
		w.expect(got, "reason", "not_delivered")
		w.expect(got, "deliveryId", part.ID)
		w.expect(got, "canContinue", false)
	}
	w.expect(w.theJob(part.JobID), "state", "ended")
}

// A repair keeps to the maintenance window, unlike a retry on the delivery, and
// so does one that had to be approved first. The server is restarted while the
// delivery waits, and the device gets the certificate exactly once.
func TestRepairWaitsForTheMaintenanceWindow(t *testing.T) {
	for _, approved := range []bool{false, true} {
		t.Run(fmt.Sprintf("approved=%t", approved), func(t *testing.T) {
			w, broken := refusedDelivery(t)
			opens := w.windowIn(3 * time.Hour)
			if approved {
				w.exec(`UPDATE consumers SET environment='production' WHERE id=?`, w.consumerID)
			}
			item := w.stoppedFor(broken)[0]
			w.expect(item, "windowOpensAt", opens.Format(time.RFC3339))
			w.expect(item, "canContinue", !approved)
			if approved {
				w.expect(item, "state", "approval")
				w.singleUse(w.admin(), "retry", [2]string{"job", item["jobId"].(string)})
			}
			calls := w.dev.Calls(fortiosdouble.CallImport)
			if out := w.continueOnOneConnection(broken, item); startedOf(out) != 1 {
				t.Fatal(out)
			}
			waits := func() {
				t.Helper()
				for range 5 {
					_, err := w.step()
					backupOK(t, err)
					w.clk.Advance(10 * time.Minute)
				}
				got := w.stoppedFor(broken)
				if len(got) != 1 || got[0]["state"] != "waiting" || got[0]["reason"] != "window" || got[0]["at"] != opens.Format(time.RFC3339) || w.dev.Calls(fortiosdouble.CallImport) != calls {
					t.Fatalf("before the window: %v, %d writes", got, w.dev.Calls(fortiosdouble.CallImport)-calls)
				}
			}
			waits()
			w.restart()
			waits()
			w.drive()
			if n := w.dev.Calls(fortiosdouble.CallImport) - calls; n != 1 || w.clk.Now().Before(opens) || w.theJob(item["jobId"])["state"] != "live" {
				t.Fatalf("%d writes in the window: %v\n%s", n, w.theJob(item["jobId"]), w.jobs())
			}
		})
	}
}

// windowIn closes the maintenance window until then.
func (w *world) windowIn(d time.Duration) time.Time {
	w.t.Helper()
	opens := w.clk.Now().UTC().Truncate(time.Hour).Add(d)
	w.admin().must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/delivery-window", map[string]any{"current": "off", "days": "daily",
		"startUtc": opens.Format("15:04"), "endUtc": opens.Add(time.Hour).Format("15:04")})
	return opens
}

// Another time is another decision: what was to start at once does not wait
// for a window that nobody was shown.
func TestRepairShowsAnotherTimeFirst(t *testing.T) {
	w, broken := refusedDelivery(t)
	item := w.stoppedFor(broken)[0]
	w.expect(item, "windowOpensAt", nil)
	w.windowIn(3 * time.Hour)
	if out := w.admin().must(200, "POST", repairsURL, broken.shown(item)); startedOf(out) != 0 || !strings.Contains(fmt.Sprint(out), "changed since it was shown") {
		t.Fatalf("started at another time: %v", out)
	}
	if out := w.admin().must(200, "POST", repairsURL, broken.shown(w.stoppedFor(broken)[0])); startedOf(out) != 1 {
		t.Fatalf("with the window that was shown: %v", out)
	}
}

// Started says that this request did it. What was due already goes on without it.
func TestRepairStartedOnlyWhatStillWaited(t *testing.T) {
	w, broken := refusedDelivery(t)
	id := w.stoppedFor(broken)[0]["jobId"]
	w.exec(`UPDATE jobs SET state='queued',next_run_ms=? WHERE id=?`, store.Ms(w.clk.Now().Add(time.Hour)), id)
	item := w.stoppedFor(broken)[0]
	w.clk.Advance(2 * time.Hour)
	out := w.admin().must(200, "POST", repairsURL, broken.shown(item))
	if got := objects(out["items"])[0]; got["started"] != false || got["error"] != nil || w.count(`SELECT COUNT(*) FROM audit_log WHERE action='job.brought_forward'`) != 0 {
		t.Fatalf("it was due before: %v", out)
	}
}

// Every place of the plan has to be seen. One without a check is named.
func TestRepairIsNotLiveWithoutEveryPlannedPlace(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	auth := w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "fw.lab.example.test"}})
	w.issue()
	w.drive()
	d := w.deployment()
	w.expect(w.theJob(d["jobId"]), "state", "live")
	w.admin().must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+auth, nil)
	got := w.theJob(d["jobId"])
	w.expect(got, "state", "done")
	w.expect(got, "reason", "not_seen")
	i := slices.IndexFunc(objects(got["places"]), func(p map[string]any) bool { return p["bindingId"] == auth })
	if i < 0 {
		t.Fatalf("the place that was not seen is not named: %v", got["places"])
	}
	place := objects(got["places"])[i]
	if place["seen"] != "never" || place["endpoint"] == nil || place["nextCheckAt"] != nil || place["system"].(map[string]any)["name"] == "" {
		t.Fatalf("the place that was not seen: %v", place)
	}
}

// What stopped for another reason at the same connection is another repair.
func TestRepairKeepsCausesApart(t *testing.T) {
	w, broken := refusedDelivery(t)
	item := w.stoppedFor(broken)[0]
	w.exec(`UPDATE jobs SET cause_code='device_unreachable' WHERE id=?`, item["jobId"])
	if got := w.stoppedFor(broken); len(got) != 0 {
		t.Fatalf("not stopped for its credential: %v", got)
	}
	if got := w.stoppedFor(brokenPart{"silent", broken.objectType, broken.id}); len(got) != 1 {
		t.Fatalf("stopped because it was silent: %v", got)
	}
	if out := w.admin().must(200, "POST", repairsURL, broken.shown(item)); startedOf(out) != 0 {
		t.Fatalf("started for another cause: %v", out)
	}

	// Continued by this repair and stopped for another reason since: it is
	// listed, but there is nothing here that would continue it.
	w.exec(`UPDATE jobs SET cause_code='credential_rejected' WHERE id=?`, item["jobId"])
	since := w.clk.Now().UTC().Format(time.RFC3339)
	if out := w.admin().must(200, "POST", repairsURL, broken.shown(w.stoppedFor(broken)[0])); startedOf(out) != 1 {
		t.Fatal(out)
	}
	w.exec(`UPDATE jobs SET state='needs_attention',cause_code='device_unreachable',last_error='no answer' WHERE id=?`, item["jobId"])
	got := w.stoppedFor(broken, "since", since)
	if len(got) != 1 {
		t.Fatalf("what became of it: %v", got)
	}
	w.expect(got[0], "state", "stopped")
	w.expect(got[0], "affected", false)
	w.expect(got[0], "canContinue", false)
	w.expect(w.theJob(item["jobId"]), "canContinue", true)
}

// Production stays with its approval.
func TestRepairDoesNotReplaceAnApproval(t *testing.T) {
	w, broken := refusedDelivery(t)
	w.exec(`UPDATE consumers SET environment='production' WHERE id=?`, w.consumerID)
	item := w.stoppedFor(broken)[0]
	w.expect(item, "state", "approval")
	w.expect(item, "canContinue", false)
	calls := w.dev.Calls(fortiosdouble.CallImport)
	if out := w.admin().must(200, "POST", repairsURL, broken.shown(item)); startedOf(out) != 0 || !strings.Contains(fmt.Sprint(out), "approval") {
		t.Fatal(out)
	}
	w.drive()
	if w.jobState(item["jobId"].(string)) != "needs_attention" || w.dev.Calls(fortiosdouble.CallImport) != calls {
		t.Fatal("it was delivered without an approval")
	}
}

// Work that ends in another way ends the wait for it.
func TestRepairSaysThatWorkEnded(t *testing.T) {
	w, _ := refusedDelivery(t)
	stopped := w.deployment()["jobId"]
	w.admin().must(204, "POST", "/api/v1/connection-profiles/"+w.connID+"/test-connection", nil)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	got := w.theJob(stopped)
	w.expect(got, "state", "ended")
	w.expect(got, "reason", "replaced")
	w.expect(got, "canContinue", false)

	d := dnsWorld(t)
	d.mirror()
	p := d.cfDNS("lab", "cf.example.test")
	d.serveZones("cf.example.test")
	d.mustCert("shop", []string{"shop.cf.example.test"}, p)
	d.cf.SetFaults(cloudflaredouble.Faults{Status: 401})
	job, path := d.stoppedOrder(d.admin())
	if got := d.stoppedFor(brokenPart{"credential", "dns_profile", p}); len(got) != 1 || got[0]["jobId"] != job {
		t.Fatalf("stopped: %v", got)
	}
	d.cf.SetFaults(cloudflaredouble.Faults{})
	review := d.admin().must(200, "POST", path+"/close/review", nil)
	d.admin().must(200, "POST", path+"/close", map[string]any{"outcome": review["outcome"]})
	got = d.theJob(job)
	d.expect(got, "state", "ended")
	d.expect(got, "reason", "closed")
}

// Many orders wait for one DNS credential, and the new one is wrong as well.
// Nobody watches: there is no browser in this test after the one request.
func TestRepairSparesTheProviderOfAWrongCredential(t *testing.T) {
	const orders = 6
	w := dnsWorld(t)
	w.mirror()
	p := w.cfDNS("lab", "cf.example.test")
	w.serveZones("cf.example.test")
	w.app.Engine.Concurrency = orders
	w.cf.SetFaults(cloudflaredouble.Faults{Status: 401})
	for i := range orders {
		name := fmt.Sprintf("shop%d", i)
		w.mustCert(name, []string{name + ".cf.example.test"}, p)
		w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	}
	w.drive()
	broken := brokenPart{"credential", "dns_profile", p}
	credential := func(token string) {
		w.admin().must(204, "PUT", "/api/v1/dns-profiles/"+p+"/credential", map[string]any{"credential": map[string]any{"api_token": token}})
	}
	w.cf.SetFaults(cloudflaredouble.Faults{Slow: 200 * time.Millisecond}) // so that the orders meet there
	items := w.stoppedFor(broken)
	if len(items) != orders {
		t.Fatalf("%d of %d stopped\n%s", len(items), orders, w.jobs())
	}
	credential("wrong-again")
	calls := w.cf.Calls("")
	if n := startedOf(w.admin().must(200, "POST", repairsURL, broken.shown(items...))); n != orders {
		t.Fatalf("%d started", n)
	}
	w.drive()
	if n := w.cf.Calls("") - calls; n != 1 {
		t.Errorf("the provider was asked %d times with a credential it had refused", n)
	}
	items = w.stoppedFor(broken)
	if len(items) != orders || slices.ContainsFunc(items, func(x map[string]any) bool { return x["affected"] != true || x["state"] != "stopped" }) {
		t.Fatalf("refused again: %v", items)
	}
	w.cf.SetFaults(cloudflaredouble.Faults{})
	credential(cloudflaredouble.Token)
	if n := startedOf(w.continueOnOneConnection(broken, items...)); n != orders {
		t.Fatalf("%d started", n)
	}
	since := w.clk.Now().UTC().Format(time.RFC3339)
	w.drive()
	items = w.stoppedFor(broken, "since", since)
	if w.versionCount() != orders || len(items) != orders || slices.ContainsFunc(items, func(x map[string]any) bool {
		return x["state"] != "done" || x["reason"] != "unused" || x["passed"] != true
	}) {
		t.Fatalf("%d versions, %v\n%s", w.versionCount(), items, w.jobs())
	}
}

// continueOnOneConnection leaves the server a single connection. A start that
// reads through the pool while it holds the write lock waits for the writers
// that wait for that lock, and here for ever.
func (w *world) continueOnOneConnection(b brokenPart, items ...map[string]any) map[string]any {
	w.t.Helper()
	admin, pool := w.admin(), w.app.DB.SQL()
	pool.SetMaxOpenConns(1)
	defer pool.SetMaxOpenConns(4)
	done := make(chan map[string]any, 1)
	go func() {
		_, out := admin.do("POST", repairsURL, b.shown(items...), nil)
		done <- out
	}()
	ctx, cancel := clock.WithTimeout(w.t.Context(), 20*time.Second)
	defer cancel()
	select {
	case out := <-done:
		return out
	case <-ctx.Done():
		w.t.Error("the start waits for a second connection")
		pool.SetMaxOpenConns(4)
		w.count(`SELECT 1`) // its connection goes to the one that waits
		return <-done
	}
}

func TestRepairStartsOnOneConnection(t *testing.T) {
	w, broken := refusedDelivery(t)
	item := w.stoppedFor(broken)[0]
	if out := w.continueOnOneConnection(broken, item); startedOf(out) != 1 {
		t.Errorf("a delivery that stopped: %v", out)
	}
	w, broken = refusedDelivery(t)
	w.exec(`UPDATE jobs SET state='queued',next_run_ms=? WHERE id=?`, store.Ms(w.clk.Now().Add(time.Hour)), w.stoppedFor(broken)[0]["jobId"])
	if out := w.continueOnOneConnection(broken, w.stoppedFor(broken)[0]); startedOf(out) != 1 {
		t.Errorf("one that waits: %v", out)
	}
}

// A person of one team gets the same answer for work of another team as for none.
func TestRepairOfAnotherTeam(t *testing.T) {
	w, broken := refusedDelivery(t)
	item := w.stoppedFor(broken)[0]
	user := w.user("scoped")
	w.admin().must(201, "POST", "/api/v1/teams", map[string]any{"name": "Operations",
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}}})
	if got := objects(user.must(200, "GET", repairsURL+"?jobId="+item["jobId"].(string), nil)["items"]); len(got) != 0 {
		t.Fatalf("shown: %v", got)
	}
	if got := objects(user.must(200, "GET", broken.query(), nil)["items"]); len(got) != 0 {
		t.Fatalf("shown: %v", got)
	}
	body := func(id string) map[string]any {
		return map[string]any{"items": []any{map[string]any{"jobId": id, "review": item["review"]}}}
	}
	theirs, none := user.must(200, "POST", repairsURL, body(item["jobId"].(string))), user.must(200, "POST", repairsURL, body(store.NewID("job")))
	if startedOf(theirs) != 0 || objects(theirs["items"])[0]["error"] != objects(none["items"])[0]["error"] {
		t.Fatalf("%v and %v", theirs, none)
	}
}
