package e2e_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// sharedConsumer is a consumer from before the services that can hold a change
// got consumers of their own: RD Gateway and the services in one.
func sharedConsumer(t *testing.T, services ...adapters.Binding) *workerDelivery {
	t.Helper()
	w := workerSetup(t, false)
	other, body := w.serviceConsumer(services[0], "1.1.43")
	w.worker.HeldBindings = true
	w.pairService(other, services[0], body)
	_, err := w.app.DB.SQL().ExecContext(w.ctx, "UPDATE bindings SET consumer_id=? WHERE consumer_id=?", w.consumer, other)
	backupOK(t, err)
	return w
}

// part is the delivery that the place of this kind belongs to now.
func (w *workerDelivery) part(kind string) store.Deployment {
	w.t.Helper()
	all, err := store.ListDeployments(w.ctx, w.app.DB.SQL(), w.consumer)
	backupOK(w.t, err)
	for _, d := range all {
		if d.SupersededBy != "" {
			continue
		}
		places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), d.ID)
		backupOK(w.t, err)
		for _, p := range places {
			if p.Kind == kind {
				return d
			}
		}
		j := w.jobOf(d)
		var got string
		_ = w.app.DB.SQL().QueryRowContext(w.ctx, "SELECT kind FROM bindings WHERE id=?", j.Params["delivery_targets"]).Scan(&got)
		if got == kind {
			return d
		}
	}
	return store.Deployment{}
}

func (w *workerDelivery) jobOf(d store.Deployment) engine.Job {
	w.t.Helper()
	if d.JobID == "" {
		return engine.Job{}
	}
	j, err := w.app.Engine.Job(w.ctx, d.JobID)
	backupOK(w.t, err)
	return j
}

var heldService = adapters.Binding{Kind: workerchan.ManagementServiceBinding, Params: map[string]string{}}

func (w *workerDelivery) wantParts(rdgw, service string) {
	w.t.Helper()
	w.run(func() bool {
		a, b := w.part("rdgw"), w.part(heldService.Kind)
		return a.State == rdgw && b.State == service
	})
	if a, b := w.part("rdgw"), w.part(heldService.Kind); a.ID == b.ID {
		w.t.Fatal("both services are in one delivery")
	}
}

// The service holds a change when the delivery is planned. RD Gateway gets the
// certificate, the service parks with its own cause and goes on when it is free.
func TestHeldServicesPlan(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.worker.Hold(heldService)
	w.issue()
	w.wantParts("succeeded", "needs_attention")
	d := w.part(heldService.Kind)
	if d.SeparatedFrom != w.part("rdgw").ID || d.FailureCode != "binding_service_changed" || !d.Verified.IsZero() || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("from %q, cause %s, verified %v, writes %v", d.SeparatedFrom, d.FailureCode, d.Verified, w.worker.Writes)
	}
	var place map[string]any
	for _, a := range objects(w.get("/api/v1/alerts")["alerts"]) {
		if a["objectId"] == w.consumer && a["place"] != nil {
			place, _ = a["place"].(map[string]any)
		}
	}
	if place["deliveryId"] != d.ID || place["kind"] != heldService.Kind || place["hostname"] != "agent.lab.example.test" {
		t.Fatalf("the alert names %v", place)
	}
	w.worker.ReleaseHolds()
	w.admin().must(202, "POST", "/api/v1/jobs/"+d.JobID+"/retry", nil)
	w.wantParts("succeeded", "succeeded")
	if w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatalf("writes %v", w.worker.Writes)
	}
}

// An agent that does not know the field refuses the whole inventory, and the
// delivery waits for the service as before.
func TestHeldServicesOlderAgent(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.worker.HeldBindings = false
	w.worker.Hold(heldService)
	w.issue()
	w.run(w.ended)
	all, err := store.ListDeployments(w.ctx, w.app.DB.SQL(), w.consumer)
	backupOK(t, err)
	if len(all) != 1 || all[0].State != "needs_attention" || all[0].FailureCode != "binding_service_changed" || w.worker.Writes[workerchan.Bind] != 0 {
		t.Fatalf("%d deliveries, %s %s, writes %v", len(all), all[0].State, all[0].FailureCode, w.worker.Writes)
	}
}

// The host refuses the write of the service. It is asked once, RD Gateway is
// delivered, and only a person asks again.
func TestHeldServicesWriteRefused(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.worker.Faults.Only, w.worker.Faults.Refuse, w.worker.Faults.RefuseReason = heldService.Kind, workerchan.Bind, "binding_service_dependents"
	w.issue()
	w.wantParts("succeeded", "needs_attention")
	asked := w.serviceBinds()
	if d := w.part(heldService.Kind); w.worker.Writes[workerchan.Bind] != 1 || d.RollbackJobID != "" || w.part("rdgw").RollbackJobID != "" {
		t.Fatalf("writes %v, cause %s %v", w.worker.Writes, d.FailureCode, d.FailureEvidence)
	}
	for range 40 {
		_, err := w.step()
		backupOK(t, err)
		backupOK(t, w.worker.Once(w.ctx))
	}
	if n := w.serviceBinds(); n != asked || asked != 1 {
		t.Fatalf("the service was asked %d times, then %d", asked, n)
	}
	w.worker.Faults.Refuse = ""
	w.admin().must(202, "POST", "/api/v1/jobs/"+w.part(heldService.Kind).JobID+"/retry", nil)
	w.wantParts("succeeded", "succeeded")
	if w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatalf("writes %v", w.worker.Writes)
	}
}

// serviceBinds counts the binds of the service that were leased.
func (w *workerDelivery) serviceBinds() int {
	w.t.Helper()
	var n int
	backupOK(w.t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM worker_operations WHERE json_extract(operation,'$.kind')='bind'
		AND json_extract(operation,'$.binding.kind')=? AND state<>'queued'`, heldService.Kind).Scan(&n))
	return n
}

// The write happened, its report is lost, and the service then holds. Its outcome
// stays unknown, and it is not written again when it can be read.
func TestHeldServicesUnknownOutcome(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.worker.Faults.Only, w.worker.Faults.DropReport = heldService.Kind, workerchan.Bind
	w.issue()
	w.run(func() bool { return w.serviceBinds() == 1 })
	backupOK(t, w.worker.Once(w.ctx))
	w.worker.Faults.DropReport = ""
	w.worker.Hold(heldService)
	w.wantParts("succeeded", "needs_attention")
	d := w.part(heldService.Kind)
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), d.ID)
	backupOK(t, err)
	if len(places) != 1 || places[0].State != store.BindWriting || !d.Bound.IsZero() || !d.Verified.IsZero() {
		t.Fatalf("place %+v, bound %v, verified %v", places, d.Bound, d.Verified)
	}
	written := w.worker.Writes[workerchan.Bind]
	w.worker.ReleaseHolds()
	w.admin().must(202, "POST", "/api/v1/jobs/"+d.JobID+"/retry", nil)
	w.wantParts("succeeded", "succeeded")
	if w.worker.Writes[workerchan.Bind] != written || written != 2 {
		t.Fatalf("writes %d, then %v", written, w.worker.Writes)
	}
}

// A newer version takes the place of a waiting one. The older never overwrites it.
func TestHeldServicesNewerVersion(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.worker.Hold(heldService)
	w.issue()
	w.wantParts("succeeded", "needs_attention")
	old := w.part(heldService.Kind)
	w.worker.ReleaseHolds()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.run(func() bool {
		d := w.part(heldService.Kind)
		return d.ID != old.ID && d.State == "succeeded" && w.part("rdgw").State == "succeeded"
	})
	was, err := store.GetDeployment(w.ctx, w.app.DB.SQL(), old.ID)
	backupOK(t, err)
	if was.SupersededBy == "" || w.worker.Writes[workerchan.Bind] != 3 {
		t.Fatalf("superseded by %q, writes %v", was.SupersededBy, w.worker.Writes)
	}
	out := w.admin().must(409, "POST", "/api/v1/jobs/"+old.JobID+"/retry", nil)
	if text, _ := out["error"].(string); !strings.Contains(text, "superseded") {
		t.Fatalf("retry of the older one: %v", out)
	}
}

// An operator rolls the delivery back. Only RD Gateway had changed.
func TestHeldServicesRollback(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.worker.Hold(heldService)
	w.issue()
	w.wantParts("succeeded", "needs_attention")
	w.admin().must(202, "POST", "/api/v1/deployments/"+w.part("rdgw").ID+"/rollback", nil)
	w.wantParts("rolled_back", "needs_attention")
}

// The service holds a change when a delivery with both is rolled back. RD Gateway
// gets its previous certificate, the service keeps the new one and says so.
func TestHeldServicesRollbackHeld(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		t.Run(map[bool]string{false: "unreadable", true: "write_refused"}[refuse], func(t *testing.T) {
			w := sharedConsumer(t, heldService)
			w.issue()
			w.run(func() bool { return w.dep().State == "succeeded" })
			d := w.dep()
			written := w.worker.Writes[workerchan.Bind]
			if refuse {
				w.worker.Faults.Only, w.worker.Faults.Refuse, w.worker.Faults.RefuseReason = heldService.Kind, workerchan.Bind, "binding_service_dependents"
			} else {
				w.worker.Hold(heldService)
			}
			w.admin().must(202, "POST", "/api/v1/deployments/"+d.ID+"/rollback", nil)
			w.run(func() bool { return w.dep().State == "needs_attention" })
			places := func() map[string]string {
				all, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), d.ID)
				backupOK(t, err)
				state := map[string]string{}
				for _, p := range all {
					state[p.Kind] = p.State
				}
				return state
			}
			state := places()
			if state["rdgw"] != store.BindRestored || state[heldService.Kind] == store.BindRestored || w.worker.Writes[workerchan.Bind] != written+1 {
				t.Fatalf("places %v, writes %v, cause %s", state, w.worker.Writes, w.dep().FailureCode)
			}
			w.worker.ReleaseHolds()
			w.worker.Faults.Refuse = ""
			w.admin().must(202, "POST", "/api/v1/jobs/"+w.dep().RollbackJobID+"/retry", nil)
			// The double has one listener for all services, so only the selection is compared.
			w.run(func() bool { return places()[heldService.Kind] == store.BindRestored })
			if w.worker.Writes[workerchan.Bind] != written+2 {
				t.Fatalf("writes %v", w.worker.Writes)
			}
		})
	}
}

// Removing the binding of the waiting service ends its delivery. The one it comes
// from stays as it is.
func TestHeldServicesClose(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.worker.Hold(heldService)
	w.issue()
	w.wantParts("succeeded", "needs_attention")
	d := w.part(heldService.Kind)
	c := w.admin()
	c.must(409, "POST", "/api/v1/deployments/"+d.ID+"/retire", nil)
	var binding string
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, "SELECT id FROM bindings WHERE kind=?", heldService.Kind).Scan(&binding))
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumer+"/bindings/"+binding, nil)
	was, err := store.GetDeployment(w.ctx, w.app.DB.SQL(), d.ID)
	backupOK(t, err)
	if got := w.part("rdgw").State; got != "succeeded" || was.State != "failed" {
		t.Fatalf("the delivery is %s, the waiting part %s", got, was.State)
	}
	var open int
	backupOK(t, w.app.DB.SQL().QueryRow("SELECT COUNT(*) FROM alerts WHERE state='open' AND condition LIKE 'deploy_failed:%'").Scan(&open))
	if open != 0 {
		t.Fatalf("%d open alerts", open)
	}
}

// Nothing was written for a service that the host held at planning, so its
// delivery can be stopped. The other services keep the certificate.
func TestHeldServicesStop(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.worker.Hold(heldService)
	w.issue()
	w.wantParts("succeeded", "needs_attention")
	d := w.part(heldService.Kind)
	w.admin().must(200, "POST", "/api/v1/deployments/"+d.ID+"/stop", nil)
	w.worker.ReleaseHolds()
	for range 40 {
		_, err := w.step()
		backupOK(t, err)
		backupOK(t, w.worker.Once(w.ctx))
	}
	was, err := store.GetDeployment(w.ctx, w.app.DB.SQL(), d.ID)
	backupOK(t, err)
	if got := w.part("rdgw"); got.State != "succeeded" || was.State != "failed" || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("the delivery is %s, the stopped part %s, writes %v", got.State, was.State, w.worker.Writes)
	}
}

// The waiting certificate is revoked. The service never gets it.
func TestHeldServicesRevoked(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.worker.Hold(heldService)
	w.issue()
	w.wantParts("succeeded", "needs_attention")
	d := w.part(heldService.Kind)
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms)
		SELECT id,fingerprint,1,'revoked',? FROM versions WHERE id=?`, store.Ms(w.clk.Now()), d.VersionID)
	backupOK(t, err)
	w.worker.ReleaseHolds()
	status, _ := w.admin().do("POST", "/api/v1/jobs/"+d.JobID+"/retry", nil, nil)
	for range 30 {
		_, err := w.step()
		backupOK(t, err)
		backupOK(t, w.worker.Once(w.ctx))
	}
	if w.worker.Writes[workerchan.Bind] != 1 || w.part(heldService.Kind).State == "succeeded" {
		t.Fatalf("retry %d, writes %v, state %s", status, w.worker.Writes, w.part(heldService.Kind).State)
	}
}

var farmService = adapters.Binding{Kind: workerchan.FederationBinding, Params: map[string]string{"nodes": "agent.lab.example.test,fs2.lab.example.test"}}

// AD FS waits for another server of the farm. RD Gateway in the same consumer is
// delivered, and AD FS goes on by itself when the server is ready.
func TestHeldServicesFarmWaits(t *testing.T) {
	w := sharedConsumer(t, farmService)
	w.worker.FarmWaits = "fs2.lab.example.test"
	w.issue()
	w.run(func() bool {
		return w.part("rdgw").State == "succeeded" && w.jobOf(w.part(farmService.Kind)).CauseCode == "binding_adfs_node_not_ready"
	})
	if d := w.part(farmService.Kind); w.jobOf(d).State != engine.JobQueued || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("job %s, writes %v", w.jobOf(d).State, w.worker.Writes)
	}
	w.worker.FarmWaits = ""
	w.run(func() bool { return w.part(farmService.Kind).State == "succeeded" })
	if w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatalf("writes %v", w.worker.Writes)
	}
}

// A delivery that waits for the farm gives its place in the queue of the host
// back: two later deliveries to another service pass it. In the service itself the
// newer version replaces the older one.
func TestHeldServicesWaitLetsOthersPass(t *testing.T) {
	w := workerSetup(t, false)
	other, body := w.serviceConsumer(farmService, "1.1.43")
	w.pairService(other, farmService, body)
	w.worker.FarmWaits = "fs2.lab.example.test"
	w.issue()
	waiting := func() bool { return w.consumerJob(other).CauseCode == "binding_adfs_node_not_ready" }
	w.run(func() bool { return waiting() && w.dep().State == "succeeded" })
	first, held := w.dep().ID, w.consumerJob(other).ID
	// Renew now is held while the farm waits. The renewal of the schedule is not.
	w.clk.Advance(6 * time.Hour)
	setARIWindow(w.world, renewalVersion(w.world), w.clk.Now().Add(-2*time.Hour), w.clk.Now().Add(-time.Hour))
	start := w.clk.Now()
	w.run(func() bool { return w.dep().ID != first && w.dep().State == "succeeded" })
	if took := w.clk.Now().Sub(start); took > 3*time.Minute || w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatalf("the later delivery took %s, writes %v", took, w.worker.Writes)
	}
	old, err := w.app.Engine.Job(w.ctx, held)
	backupOK(t, err)
	if j := w.consumerJob(other); j.ID == held || j.State != engine.JobQueued || old.State != engine.JobQueued || old.CauseCode != "binding_adfs_node_not_ready" {
		t.Fatalf("both deliveries should wait: the newer %s is %s, the older %s %s", j.ID, j.State, old.State, old.CauseCode)
	}
	w.worker.FarmWaits = ""
	w.run(func() bool { return w.consumerJob(other).State == engine.JobSucceeded })
	if w.worker.Writes[workerchan.Bind] > 4 {
		t.Fatalf("writes %v", w.worker.Writes)
	}
}

func (w *workerDelivery) steps(n int, pause time.Duration) {
	w.t.Helper()
	for range n {
		_, err := w.step()
		backupOK(w.t, err)
		backupOK(w.t, w.worker.Once(w.ctx))
		w.clk.Advance(pause)
	}
}

// Nobody has to press a button when the cause is gone. The switch in the policy
// turns that off, and then only a person continues.
func TestHeldServicesContinue(t *testing.T) {
	w := sharedConsumer(t, heldService)
	policy := func(on bool) {
		c := w.admin()
		p := c.must(200, "GET", "/api/v1/policy", nil)
		p["continueHeld"] = on
		delete(p, "renewalSharePercent")
		c.must(204, "PUT", "/api/v1/policy", p)
	}
	policy(false)
	w.worker.Hold(heldService)
	w.issue()
	w.wantParts("succeeded", "needs_attention")
	w.worker.ReleaseHolds()
	w.steps(12, 5*time.Minute)
	if got := w.part(heldService.Kind).State; got != "needs_attention" {
		t.Fatalf("switched off, the delivery is %s", got)
	}
	w.worker.Hold(heldService)
	policy(true)
	w.run(func() bool {
		j := w.jobOf(w.part(heldService.Kind))
		return j.Attempt == 1 && j.State == engine.JobNeedsAttention
	})
	if j := w.jobOf(w.part(heldService.Kind)); j.State != engine.JobNeedsAttention || j.Attempt != 1 || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("still held: job %s, attempt %d, writes %v", j.State, j.Attempt, w.worker.Writes)
	}
	w.worker.ReleaseHolds()
	w.steps(7, 5*time.Minute)
	w.run(func() bool { return w.part(heldService.Kind).State == "succeeded" })
	if got := w.part(heldService.Kind).State; w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatalf("the service is free, the delivery is %s, writes %v", got, w.worker.Writes)
	}
}

// The farm is ready only after the maintenance window closed. The delivery waits
// for the next window and says so.
func TestHeldServicesMaintenanceWindow(t *testing.T) {
	w := workerSetup(t, false)
	other, body := w.serviceConsumer(farmService, "1.1.43")
	w.pairService(other, farmService, body)
	at := w.clk.Now().UTC()
	opens, closes := at.Add(-time.Hour).Format("15:04"), at.Add(10*time.Minute).Format("15:04")
	_, err := w.app.DB.SQL().ExecContext(w.ctx, "UPDATE consumers SET config=json_set(config,'$.deliveryWindow',json_object('days','daily','startUtc',?,'endUtc',?)) WHERE id=?", opens, closes, other)
	backupOK(t, err)
	w.worker.FarmWaits = "fs2.lab.example.test"
	w.issue()
	w.run(func() bool {
		return w.consumerJob(other).CauseCode == "binding_adfs_node_not_ready" && w.dep().State == "succeeded"
	})
	w.clk.Advance(15 * time.Minute)
	w.worker.FarmWaits = ""
	w.run(func() bool { return w.consumerJob(other).CauseCode == "delivery_window_closed" })
	w.steps(20, 30*time.Minute)
	j := w.consumerJob(other)
	next, _ := j.CauseEvidence["opensAt"].(string)
	if j.State != engine.JobQueued || j.CauseCode != "delivery_window_closed" || next == "" || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("job %s, cause %s, opens %q, writes %v", j.State, j.CauseCode, next, w.worker.Writes)
	}
	open, err := time.Parse(time.RFC3339, next)
	backupOK(t, err)
	w.clk.Advance(open.Sub(w.clk.Now()) + time.Minute)
	w.run(func() bool { return w.consumerJob(other).State == engine.JobSucceeded })
	if j := w.consumerJob(other); w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatalf("in the next window: job %s, cause %s, writes %v", j.State, j.CauseCode, w.worker.Writes)
	}
}

// window gives a consumer a maintenance window that is open now and closes soon.
func (w *workerDelivery) window(consumer string) {
	w.t.Helper()
	at := w.clk.Now().UTC()
	_, err := w.app.DB.SQL().ExecContext(w.ctx, "UPDATE consumers SET config=json_set(config,'$.deliveryWindow',json_object('days','daily','startUtc',?,'endUtc',?)) WHERE id=?",
		at.Add(-time.Hour).Format("15:04"), at.Add(10*time.Minute).Format("15:04"), consumer)
	backupOK(w.t, err)
}

// A click counts for its own attempt. What the server continues later waits for
// the maintenance window and says when it opens.
func TestHeldServicesClickCountsOnce(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.window(w.consumer)
	w.worker.Hold(heldService)
	w.issue()
	w.wantParts("succeeded", "needs_attention")
	w.clk.Advance(20 * time.Minute)
	job := w.part(heldService.Kind).JobID
	w.admin().must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	w.run(func() bool {
		j := w.jobOf(w.part(heldService.Kind))
		return j.Attempt == 1 && j.State == engine.JobNeedsAttention
	})
	w.worker.ReleaseHolds()
	w.steps(20, 30*time.Minute)
	d := w.part(heldService.Kind)
	if d.State != "needs_attention" || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("outside the window: %s, writes %v", d.State, w.worker.Writes)
	}
	failure, _ := w.get("/api/v1/deployments/" + d.ID)["failure"].(map[string]any)
	evidence, _ := failure["evidence"].(map[string]any)
	at, _ := evidence["opensAt"].(string)
	opens, err := time.Parse(time.RFC3339, at)
	if err != nil || !opens.After(w.clk.Now()) {
		t.Fatalf("the delivery does not say when the window opens: %v", failure)
	}
	w.clk.Advance(opens.Sub(w.clk.Now()) + time.Minute)
	w.run(func() bool { return w.part(heldService.Kind).State == "succeeded" })
	if w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatalf("in the window: writes %v", w.worker.Writes)
	}
}

// offered lets the server go on with the held service until it offers the change
// to the agent, ten minutes before the maintenance window closes.
func offered(t *testing.T, click bool) *workerDelivery {
	w := sharedConsumer(t, heldService)
	w.worker.Hold(heldService)
	w.issue()
	w.wantParts("succeeded", "needs_attention")
	w.worker.ReleaseHolds()
	w.clk.Advance(20 * time.Minute)
	w.window(w.consumer)
	if click {
		w.admin().must(202, "POST", "/api/v1/jobs/"+w.part(heldService.Kind).JobID+"/retry", nil)
	}
	for range 100 {
		_, err := w.step()
		backupOK(t, err)
		var waits bool
		backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE state='offered' AND json_extract(operation,'$.kind')='bind')`).Scan(&waits))
		if waits {
			return w
		}
		backupOK(t, w.worker.Once(w.ctx))
		w.clk.Advance(2 * time.Second)
	}
	t.Fatal("no change was offered")
	return nil
}

// The agent comes for a change that was offered in the window. It gets it only if
// the whole lease fits into the window, or if a person asked for this attempt.
func TestHeldServicesAgentComesLate(t *testing.T) {
	for name, after := range map[string]time.Duration{"window closed": 11 * time.Minute, "lease would cross the end": 9 * time.Minute} {
		for _, engineFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, server first %t", name, engineFirst), func(t *testing.T) {
				w := offered(t, false)
				w.clk.Advance(after)
				if engineFirst {
					_, err := w.step()
					backupOK(t, err)
				}
				backupOK(t, w.worker.Once(w.ctx))
				if w.worker.Writes[workerchan.Bind] != 1 {
					t.Fatalf("outside the window: writes %v", w.worker.Writes)
				}
				w.run(func() bool { return w.jobOf(w.part(heldService.Kind)).CauseCode == "delivery_window_closed" })
				places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), w.part(heldService.Kind).ID)
				backupOK(t, err)
				if places[0].State != store.BindPlanned {
					t.Fatalf("nothing was written, the place is %s", places[0].State)
				}
				w.steps(20, 30*time.Minute)
				j := w.jobOf(w.part(heldService.Kind))
				if j.State != engine.JobQueued || w.worker.Writes[workerchan.Bind] != 1 {
					t.Fatalf("job %s, writes %v", j.State, w.worker.Writes)
				}
				opens, err := time.Parse(time.RFC3339, j.CauseEvidence["opensAt"].(string))
				backupOK(t, err)
				w.clk.Advance(opens.Sub(w.clk.Now()) + time.Minute)
				w.run(func() bool { return w.part(heldService.Kind).State == "succeeded" })
				if w.worker.Writes[workerchan.Bind] != 2 {
					t.Fatalf("in the window: writes %v", w.worker.Writes)
				}
			})
		}
	}
	t.Run("a person asked", func(t *testing.T) {
		w := offered(t, true)
		w.clk.Advance(11 * time.Minute)
		backupOK(t, w.worker.Once(w.ctx))
		if w.worker.Writes[workerchan.Bind] != 2 {
			t.Fatalf("writes %v", w.worker.Writes)
		}
	})
	// What was written in the window is not called unchanged after it.
	t.Run("written before the end", func(t *testing.T) {
		w := offered(t, false)
		w.clk.Advance(5 * time.Minute)
		backupOK(t, w.worker.Once(w.ctx))
		w.clk.Advance(6 * time.Minute)
		w.run(func() bool {
			if code := w.jobOf(w.part(heldService.Kind)).CauseCode; code == "delivery_window_closed" {
				t.Fatal("the finished change waits for the window")
			}
			return w.part(heldService.Kind).State == "succeeded"
		})
		if w.worker.Writes[workerchan.Bind] != 2 {
			t.Fatalf("writes %v", w.worker.Writes)
		}
	})
}

// A window of one minute was saved before there was a minimum. The delivery does
// not promise an opening that never helps, and goes on when the window is longer.
func TestHeldServicesWindowThatNeverFits(t *testing.T) {
	w := offered(t, false)
	at := w.clk.Now().UTC().Truncate(time.Minute).Add(time.Hour)
	clock := func(d time.Duration) string { return at.Add(d).Format("15:04") }
	_, err := w.app.DB.SQL().ExecContext(w.ctx, "UPDATE consumers SET config=json_set(config,'$.deliveryWindow',json_object('days','daily','startUtc',?,'endUtc',?)) WHERE id=?", clock(0), clock(time.Minute), w.consumer)
	backupOK(t, err)
	backupOK(t, w.worker.Once(w.ctx))
	for range 3 { // through three openings
		w.clk.Advance(at.Sub(w.clk.Now()))
		w.steps(20, 5*time.Second)
		at = at.Add(24 * time.Hour)
	}
	d := w.part(heldService.Kind)
	j := w.jobOf(d)
	if j.State != engine.JobQueued || j.CauseEvidence["windowTooShort"] != true || j.CauseEvidence["opensAt"] != nil || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("job %s, evidence %v, writes %v", j.State, j.CauseEvidence, w.worker.Writes)
	}
	if raw := fmt.Sprint(w.get("/api/v1/jobs/" + d.JobID)); !strings.Contains(raw, "The maintenance window is shorter than 15 minutes, so this change does not fit. Make it longer.") {
		t.Fatalf("the job does not say it: %s", raw)
	}
	path := "/api/v1/consumers/" + w.consumer + "/delivery-window"
	longer := map[string]any{"current": "daily " + clock(0) + "-" + clock(time.Minute), "days": "daily", "startUtc": clock(0), "endUtc": clock(14 * time.Minute)}
	w.admin().must(400, "PUT", path, longer)
	longer["endUtc"] = clock(15 * time.Minute)
	w.admin().must(204, "PUT", path, longer)
	w.clk.Advance(at.Sub(w.clk.Now()))
	w.run(func() bool { return w.part(heldService.Kind).State == "succeeded" })
	if w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatalf("in the longer window: writes %v", w.worker.Writes)
	}
}

// A rollback puts back what a scheduled delivery changed. It never waits.
func TestHeldServicesRollbackOutsideTheWindow(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.issue()
	w.run(func() bool { return w.dep().State == "succeeded" })
	w.window(w.consumer)
	w.clk.Advance(11 * time.Minute)
	written := w.worker.Writes[workerchan.Bind]
	w.admin().must(202, "POST", "/api/v1/deployments/"+w.dep().ID+"/rollback", nil)
	w.run(func() bool { return w.worker.Writes[workerchan.Bind] == written+2 })
}

// Somebody clicks outside the window and the farm is not ready. The write that
// the wait leads to later is not theirs any more.
func TestHeldServicesClickThatWaits(t *testing.T) {
	w := workerSetup(t, false)
	other, body := w.serviceConsumer(farmService, "1.1.43")
	w.pairService(other, farmService, body)
	w.window(other)
	w.worker.Hold(farmService)
	w.issue()
	w.run(func() bool {
		return w.consumerJob(other).State == engine.JobNeedsAttention && w.dep().State == "succeeded"
	})
	w.clk.Advance(20 * time.Minute)
	w.worker.ReleaseHolds()
	w.worker.FarmWaits = "fs2.lab.example.test"
	w.admin().must(202, "POST", "/api/v1/jobs/"+w.consumerJob(other).ID+"/retry", nil)
	w.run(func() bool { return w.consumerJob(other).CauseCode == "binding_adfs_node_not_ready" })
	w.worker.FarmWaits = ""
	w.steps(20, 30*time.Minute)
	if j := w.consumerJob(other); j.CauseCode != "delivery_window_closed" || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("outside the window: job %s, cause %s, writes %v", j.State, j.CauseCode, w.worker.Writes)
	}
}

// A held delivery that cannot be continued for a reason nobody expected does not
// fail the pass, which would stop the heartbeat. It goes on when it can.
func TestHeldServicesFailureStaysAlone(t *testing.T) {
	w := sharedConsumer(t, heldService)
	w.worker.Hold(heldService)
	w.issue()
	w.wantParts("succeeded", "needs_attention")
	exec := func(query string) {
		_, err := w.app.DB.SQL().ExecContext(w.ctx, query)
		backupOK(t, err)
	}
	exec(`CREATE TRIGGER broken BEFORE UPDATE ON jobs WHEN old.id='` + w.part(heldService.Kind).JobID + `' BEGIN SELECT RAISE(ABORT,'broken'); END`)
	w.worker.ReleaseHolds()
	w.steps(6, 20*time.Minute) // a pass that fails ends the test
	if d := w.part(heldService.Kind); d.State != "needs_attention" {
		t.Fatalf("the delivery is %s", d.State)
	}
	exec(`DROP TRIGGER broken`)
	w.wantParts("succeeded", "succeeded")
}

// The approval ends while the host holds the service. That stops this delivery
// with the ordinary cause and nothing else.
func TestHeldServicesApprovalEnds(t *testing.T) {
	for name, end := range map[string]func(*workerDelivery, string) string{
		"standing, revoked": func(w *workerDelivery, _ string) string {
			grant := id(w.world, w.standingFor(w.admin(), 60, []string{w.binding}, approval.ActionDeliver))
			w.admin().must(200, "POST", "/api/v1/approvals/"+grant+"/revoke", w.approvalRevokeBody(grant))
			return grant
		},
		"standing, expired": func(w *workerDelivery, _ string) string {
			return id(w.world, w.standingFor(w.admin(), 5, []string{w.binding}, approval.ActionDeliver))
		},
		"single use, spent long ago": func(w *workerDelivery, job string) string {
			grant := id(w.world, w.singleUse(w.admin(), approval.ActionDeliver, [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumer}))
			_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE approvals SET state='used',used_by=?,used_ms=? WHERE id=?`, job, store.Ms(w.clk.Now().Add(-30*time.Hour)), grant)
			backupOK(w.t, err)
			return grant
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := sharedConsumer(t, heldService)
			w.worker.Hold(heldService)
			w.issue()
			w.wantParts("succeeded", "needs_attention")
			job := w.part(heldService.Kind).JobID
			_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE consumers SET environment='production'`)
			backupOK(t, err)
			_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE jobs SET approval_id=? WHERE id=?`, end(w, job), job)
			backupOK(t, err)
			w.worker.ReleaseHolds()
			w.steps(60, 5*time.Minute) // a pass that fails ends the test
			d, j := w.part(heldService.Kind), w.jobOf(w.part(heldService.Kind))
			if j.State != engine.JobNeedsAttention || j.CauseCode != "approval_missing" || d.State != "needs_attention" || d.FailureCode != "approval_missing" || w.worker.Writes[workerchan.Bind] != 1 {
				t.Fatalf("job %s %s, delivery %s %s, writes %v", j.State, j.CauseCode, d.State, d.FailureCode, w.worker.Writes)
			}
			alert := 0
			for _, a := range objects(w.get("/api/v1/alerts")["alerts"]) {
				if cause, _ := a["cause"].(map[string]any); a["objectId"] == w.consumer && a["state"] == "open" && cause["code"] == "approval_missing" {
					alert++
				}
			}
			if alert != 1 {
				t.Fatalf("%d alerts name the missing approval", alert)
			}
		})
	}
}
