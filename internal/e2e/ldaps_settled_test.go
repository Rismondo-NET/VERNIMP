package e2e_test

import (
	"encoding/json"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// countKind counts the leases of one kind the host received since from.
func countKind(w *workerDelivery, from int, kind string) int {
	n := 0
	for _, k := range w.worker.Trace[from:] {
		if k == kind {
			n++
		}
	}
	return n
}

// wantNoWrites fails when the host received any write.
func wantNoWrites(t *testing.T, w *workerDelivery) {
	t.Helper()
	for kind, n := range w.worker.Writes {
		if n != 0 {
			t.Fatalf("the host received %d %s writes: %v", n, kind, w.worker.Writes)
		}
	}
	for _, kind := range w.worker.Trace {
		switch kind {
		case workerchan.ImportPFX, workerchan.Bind, workerchan.RemoveOld:
			t.Fatalf("the host was offered %s: %v", kind, w.worker.Trace)
		}
	}
}

// openAlerts counts the open alerts about deliveries (consumers and hosts);
// the system's own reminders, such as a missing backup, are not counted.
func openAlerts(w *workerDelivery) (int, string) {
	var open int
	var condition string
	backupOK(w.t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*), COALESCE(MAX(condition),'') FROM alerts
		WHERE state='open' AND object_type IN ('consumer','worker_host')`).Scan(&open, &condition))
	return open, condition
}

// An agent that finds the NTDS Personal store empty while planning answers
// the same until a person changes the controller. The delivery reads once,
// parks with that reason and one alert, and the host receives no write: not
// the import that carries the key, not a bind. A retry reads once more and
// stops at the same place.
func TestLDAPSEmptyStoreParksAfterOneReadWithoutWrites(t *testing.T) {
	w := workerSetupBinding(t, false, ldapsFor("agent.lab.example.test"))
	w.worker.Faults.Refuse = workerchan.Inventory
	w.worker.Faults.RefuseReason = "binding_ldaps_store_empty"
	from := len(w.worker.Trace)
	w.issue()
	w.run(w.ended)

	d := w.dep()
	j, err := w.app.Engine.Job(w.ctx, d.JobID)
	backupOK(t, err)
	if j.State != engine.JobNeedsAttention || j.CauseCode != "binding_ldaps_store_empty" {
		t.Fatalf("delivery state %s, cause %s", j.State, j.CauseCode)
	}
	if n := countKind(w, from, workerchan.Inventory); n != 1 {
		t.Fatalf("%d inventory reads, want exactly one: %v", n, w.worker.Trace[from:])
	}
	wantNoWrites(t, w)
	if open, condition := openAlerts(w); open != 1 {
		t.Fatalf("%d open alerts (%q), want one", open, condition)
	}
	// The console shows the reason on the delivery.
	view := w.get("/api/v1/deployments/" + d.ID)
	if view["state"] != engine.JobNeedsAttention {
		t.Fatalf("deployment view: %v", view)
	}
	w.expectCause(view["failure"], "binding_ldaps_store_empty", "error")

	// No plan was saved. The old agent cannot check setup, and neither
	// retry route can silently accept a changed list of destinations.
	retry := "/api/v1/deployments/" + d.ID + "/retry"
	operator := w.user("operator")
	review := func() map[string]any {
		var tokens []string
		for _, b := range objects(w.get("/api/v1/consumers/" + w.consumer)["bindings"]) {
			tokens = append(tokens, str(b["reviewToken"]))
		}
		return map[string]any{"reviewedBindings": tokens}
	}
	one := review()
	operator.must(409, "POST", retry, one)
	w.worker.PayloadVersion = "1.1.31"
	_, status, err := w.worker.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	operator.must(409, "POST", "/api/v1/jobs/"+d.JobID+"/retry", nil)
	operator.must(409, "POST", retry, nil)
	add := func() {
		backupOK(t, store.CreateBinding(w.ctx, w.app.DB.SQL(), store.Binding{ID: "bnd_extra", ConsumerID: w.consumer,
			ConnectionProfileID: w.connection, CertificateID: w.certID, Kind: heldIIS.Kind, Params: heldIIS.Params, Created: w.clk.Now()}))
	}
	add()
	operator.must(409, "POST", retry, one)
	two := review()
	backupOK(t, store.DeleteBinding(w.ctx, w.app.DB.SQL(), "bnd_extra"))
	operator.must(409, "POST", retry, two)
	operator.must(202, "POST", retry, one)
	// Admission succeeded. A later pairing before the planner runs
	// must park the same job without any inventory read or write.
	add()
	from = len(w.worker.Trace)
	w.run(w.ended)
	if stopped := w.dep(); stopped.ID != d.ID || stopped.FailureCode != cause.BindingReviewChanged || len(w.worker.Trace) != from {
		t.Fatalf("changed scope reached the agent or was not parked: %s %s", stopped.State, stopped.FailureCode)
	}
	wantNoWrites(t, w)
	operator.must(409, "POST", retry, one)
	backupOK(t, store.DeleteBinding(w.ctx, w.app.DB.SQL(), "bnd_extra"))
	from = len(w.worker.Trace)
	operator.must(202, "POST", retry, review())
	w.run(w.ended)
	if n := countKind(w, from, workerchan.Inventory); n != 1 {
		t.Fatalf("a retry read %d times, want once: %v", n, w.worker.Trace[from:])
	}
	wantNoWrites(t, w)
	if open, _ := openAlerts(w); open != 1 {
		t.Fatalf("a retry opened another alert: %d", open)
	}
}

// One certificate delivered to an IIS site and to LDAPS on the same host. A
// stored LDAPS binding that names another controller (an older release let an
// operator type any name) parks the whole delivery before any write: the IIS
// site is not changed either, and one alert covers it.
func TestMismatchedLDAPSBindingParksEveryPlaceOfTheDelivery(t *testing.T) {
	iis := adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Default Web Site", "ip": "*", "port": "443", "hostname": "agent.lab.example.test"}}
	w := workerSetupBinding(t, false, iis)
	c := w.admin()
	own := ldapsFor("agent.lab.example.test")
	p := approval.PairRef(own.Kind, own.Params)
	w.singleUse(c, approval.ActionPair, [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumer},
		[2]string{p.Type, p.ID}, [2]string{"worker_host", w.worker.ID})
	created := c.must(201, "POST", "/api/v1/consumers/"+w.consumer+"/bindings",
		map[string]any{"certificateId": w.certID, "kind": own.Kind, "params": own.Params, "endpoints": []any{}})
	ldapsID := id(w.world, created)
	stored, err := json.Marshal(map[string]string{"dc_fqdn": "dc02.lab.example.test"})
	backupOK(t, err)
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE bindings SET params=? WHERE id=?`, string(stored), ldapsID)
	backupOK(t, err)

	w.issue()
	w.run(w.ended)
	d := w.dep()
	j, err := w.app.Engine.Job(w.ctx, d.JobID)
	backupOK(t, err)
	if j.State != engine.JobNeedsAttention || j.CauseCode != "binding_ldaps_host_mismatch" {
		t.Fatalf("delivery state %s, cause %s", j.State, j.CauseCode)
	}
	wantNoWrites(t, w)
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), d.ID)
	backupOK(t, err)
	for _, place := range places {
		if place.State == store.BindWriting || place.ConfiguredFP == d.ObjectName {
			t.Fatalf("a place of the parked delivery was changed: %+v", place)
		}
	}
	if open, condition := openAlerts(w); open != 1 {
		t.Fatalf("%d open alerts (%q), want one for the delivery", open, condition)
	}
	// Both pairings are shown; only the LDAPS one carries the problem.
	for _, b := range objects(w.get("/api/v1/consumers/" + w.consumer)["bindings"]) {
		if b["id"] == ldapsID {
			w.expectCause(b["placeProblem"], "binding_ldaps_host_mismatch", "error")
		} else if b["placeProblem"] != nil {
			t.Fatalf("the IIS pairing shows a problem: %v", b["placeProblem"])
		}
	}
}

func TestLDAPSInspectionReleasesHostForPreflight(t *testing.T) {
	l := ldapsInitSetup(t)
	c := l.admin()
	l.worker.Faults.Refuse = workerchan.ReadBinding
	l.worker.Faults.RefuseReason = "binding_ldaps_store_empty"
	from := len(l.worker.Trace)
	inspect := str(c.must(202, "POST", "/api/v1/hosts/"+l.worker.ID+"/inspect", nil)["jobId"])
	l.run(func() bool { return countKind(l.workerDelivery, from, workerchan.Inventory) > 0 })
	out := c.must(202, "POST", l.path+"/preflights", map[string]any{"versionId": l.version.ID})
	if out["status"] != "waiting" || out["waitStage"] != "queued" {
		t.Fatalf("queued preflight showed status %v stage %v", out["status"], out["waitStage"])
	}
	job := str(out["jobId"])
	l.run(func() bool { return settled(l.jobState(job)) })
	v := c.must(200, "GET", l.path+"/preflights/"+job, nil)
	if _, ok := v["waitStage"]; ok {
		t.Fatal("completed preflight still waiting")
	}
	if n := countKind(l.workerDelivery, from, workerchan.ReadBinding); n != 1 {
		t.Fatalf("inspection repeated %d times before preflight, want one read", n)
	}
	j, err := l.app.Engine.Job(l.ctx, inspect)
	backupOK(t, err)
	if j.State != engine.JobNeedsAttention || j.CauseCode != "binding_ldaps_store_empty" {
		t.Fatalf("inspection %s cause %s", j.State, j.CauseCode)
	}
	if v["status"] != "observed" || countKind(l.workerDelivery, from, workerchan.PreflightBinding) != 1 {
		t.Fatal("preflight did not finish once")
	}
	wantNoWrites(t, l.workerDelivery)
}
