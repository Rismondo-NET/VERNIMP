package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestWorkerInspectionIsIndependentOfDelivery(t *testing.T) {
	w := workerInspectSetup(t, true, adapters.Binding{Kind: "rdgw", Params: map[string]string{}})
	path := "/api/v1/hosts/" + w.worker.ID
	admin, operator, viewer := w.admin(), w.user("operator"), w.user("viewer")
	w.expect(viewer.must(200, "GET", path, nil), "mode", "inspect")
	w.expect(viewer.must(200, "GET", path+"/inventory", nil), "inventory", nil)
	viewer.must(403, "POST", path+"/inspect", nil)
	viewer.must(403, "POST", path+"/mode", map[string]string{"mode": "inspect"})
	operator.must(403, "POST", path+"/mode", map[string]string{"mode": "deliver"})
	admin.must(403, "POST", path+"/mode", map[string]string{"mode": "deliver"})
	w.singleUse(admin, approval.ActionConfirmWorker, [2]string{"worker_host", w.worker.ID})
	admin.must(403, "POST", path+"/mode", map[string]string{"mode": "deliver"})
	preview := admin.must(200, "POST", "/api/v1/approvals/preview", map[string]string{"action": approval.ActionEnableWorkerDelivery, "workerHostId": w.worker.ID})
	w.expect(preview, "required", "single_use")
	refs := objects(preview["named"])
	if len(refs) != 1 || refs[0]["type"] != "worker_host" || refs[0]["id"] != w.worker.ID {
		t.Fatalf("enable approval does not name exactly this worker: %v", refs)
	}
	w.worker.Faults.RepeatReport = true
	j := operator.must(202, "POST", path+"/inspect", nil)["jobId"].(string)
	w.restart()
	w.worker.URL = workerServer(t, w.world).URL
	w.run(func() bool {
		job, err := w.app.Engine.Job(w.ctx, j)
		backupOK(t, err)
		return job.State == engine.JobSucceeded
	})
	out := viewer.must(200, "GET", path+"/inventory", nil)
	inv := out["inventory"].(map[string]any)
	w.expect(inv, "job_id", j)
	job := viewer.must(200, "GET", "/api/v1/jobs/"+j, nil)
	w.expect(job, "kind", "inspect_host")
	w.expect(job, "subjectType", "worker_host")
	w.expect(job, "subjectId", w.worker.ID)
	w.expect(job, "state", "succeeded")
	if len(objects(inv["result"].(map[string]any)["certificates"])) != 1 {
		t.Fatalf("expected configured host leaf in inventory: %v", out)
	}
	bindings := objects(out["bindings"])
	if len(bindings) != 1 || len(bindings[0]["result"].(map[string]any)["fingerprint"].(string)) != 64 {
		t.Fatalf("expected one reported selection: %v", out)
	}
	var observations, deliveries, writes int
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM worker_observations WHERE host_id=?`, w.worker.ID).Scan(&observations))
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM worker_operations WHERE delivery_id IS NOT NULL OR artifact_digest IS NOT NULL OR password_secret_id IS NOT NULL`).Scan(&writes))
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM deployments`).Scan(&deliveries))
	if observations != 2 || writes != 0 || deliveries != 0 || w.ca.Requests(pebbletest.PathNewOrder) != 0 {
		t.Fatalf("unexpected effects: observations=%d delivery ops=%d deployments=%d orders=%d", observations, writes, deliveries, w.ca.Requests(pebbletest.PathNewOrder))
	}
	admin = w.admin()
	grant := w.singleUse(admin, approval.ActionEnableWorkerDelivery, [2]string{"worker_host", w.worker.ID})
	w.expect(admin.must(200, "POST", path+"/mode", map[string]string{"mode": "deliver"}), "mode", "deliver")
	w.expect(w.approvals(admin)[grant["id"].(string)], "state", "used")
	second := viewer.must(200, "GET", path, nil)["observations"].(map[string]any)
	w.expect(second["inventory"].(map[string]any), "job_id", j)
	w.user("operator").must(202, "POST", path+"/inspect", nil)
	w.expect(w.user("operator").must(200, "POST", path+"/mode", map[string]string{"mode": "inspect"}), "mode", "inspect")
	admin.must(403, "POST", path+"/mode", map[string]string{"mode": "deliver"})
}

func TestWorkerDeliveryPreviewUsesInspection(t *testing.T) {
	w := workerInspectSetup(t, false, heldIIS)
	w.issue()
	w.drive()
	admin := w.admin()
	host := "/api/v1/hosts/" + w.worker.ID
	preview := "/api/v1/consumers/" + w.consumer + "/preview"
	body := map[string]any{"bindingId": w.binding, "versionNumber": 1}
	inspect := func() {
		t.Helper()
		j := admin.must(202, "POST", host+"/inspect", nil)["jobId"].(string)
		w.run(func() bool {
			job, err := w.app.Engine.Job(w.ctx, j)
			backupOK(t, err)
			return job.State == engine.JobSucceeded
		})
	}
	inspect()
	inspected := admin.must(200, "GET", host+"/inventory", nil)
	inv := inspected["inventory"].(map[string]any)
	binding := objects(inspected["bindings"])[0]["result"].(map[string]any)
	viewer := w.user("viewer")
	if _, included := viewer.must(200, "GET", host, nil)["certificateMatches"]; included {
		t.Fatal("ordinary host read included the optional adoption lookup")
	}
	review := func() map[string]any {
		t.Helper()
		return viewer.must(200, "GET", host+"?include=certificate_matches", nil)["certificateMatches"].(map[string]any)
	}
	if len(review()) != 0 {
		t.Fatal("uninstalled managed leaf matched by name")
	}
	admin.must(200, "POST", host+"/mode", map[string]string{"mode": "deliver"})
	counts := func() [2]int {
		t.Helper()
		var counts [2]int
		backupOK(t, w.app.DB.SQL().QueryRow(`SELECT (SELECT COUNT(*) FROM worker_operations), (SELECT COUNT(*) FROM deployments)`).Scan(&counts[0], &counts[1]))
		return counts
	}
	before := counts()
	view := admin.must(200, "POST", preview, body)
	w.expect(view, "observedAt", inv["observed_at"])
	w.expect(view, "objectExists", false)
	w.expect(view, "objectName", w.fingerprint())
	change := view["change"].(map[string]any)
	w.expect(change, "from", binding["fingerprint"])
	w.expect(change, "to", w.fingerprint())
	if after := counts(); before != after {
		t.Fatalf("preview changed the operation and deployment counts: %v → %v", before, after)
	}
	if w.dep().ID == "" {
		admin.must(202, "POST", "/api/v1/consumers/"+w.consumer+"/redeploy", body)
	}
	w.run(w.ended)
	if dep := w.dep(); dep.State != "succeeded" {
		t.Fatalf("delivery after preview: %s\n%s", dep.State, w.jobs())
	}
	inspect()
	before = counts()
	matches := review()
	if len(matches) != 1 {
		t.Fatalf("expected one installed fingerprint, got %d", len(matches))
	}
	owners := matches[w.fingerprint()].([]any)
	if len(owners) != 1 || owners[0] != w.certID {
		t.Fatal("the inspection did not identify its managed certificate")
	}
	record := viewer.must(200, "GET", "/api/v1/certificates/"+w.certID+"?include=destinations", nil)
	destinations := objects(record["destinations"])
	if len(destinations) != 1 || destinations[0]["id"] != w.consumer || len(objects(destinations[0]["bindings"])) != 1 {
		t.Fatal("missing destination for the installed certificate")
	}
	w.expect(objects(record["versions"])[0], "fingerprint", w.fingerprint())
	if counts() != before {
		t.Fatal("reading certificate matches scheduled work")
	}
	alreadySelected := admin.must(200, "POST", preview, body)
	w.expect(alreadySelected, "objectExists", true)
	w.expect(alreadySelected, "change", nil)
	if len(objects(alreadySelected["changes"])) != 0 {
		t.Fatalf("the selected version has a preview change: %v", alreadySelected)
	}

	// Inventory from a newer inspection must not be joined to an older
	// binding report while the newer one is still waiting for that read.
	admin.must(202, "POST", host+"/inspect", nil)
	w.run(func() bool { return w.worker.Last.Operation.Kind == workerchan.Inventory })
	result := admin.must(409, "POST", preview, body)
	if !strings.Contains(result["error"].(string), "inspect the host") {
		t.Fatalf("preview with an incomplete inspection: %v", result)
	}
}

func TestWorkerDeliveryPreviewRequiresInspection(t *testing.T) {
	w := workerInspectSetup(t, false, heldIIS)
	w.issue()
	w.drive()
	w.admin().must(200, "POST", "/api/v1/hosts/"+w.worker.ID+"/mode", map[string]string{"mode": "deliver"})
	result := w.admin().must(409, "POST", "/api/v1/consumers/"+w.consumer+"/preview", map[string]any{"bindingId": w.binding, "versionNumber": 1})
	if !strings.Contains(result["error"].(string), "inspect the host") {
		t.Fatalf("preview without inspection: %v", result)
	}
}

func TestInspectModeRefusesDeliveryBeforeOfferingWork(t *testing.T) {
	w := workerInspectSetup(t, false, adapters.Binding{Kind: "rdgw", Params: map[string]string{}})
	w.issue()
	w.drive()
	orders := w.ca.Requests(pebbletest.PathNewOrder)
	body := map[string]any{"bindingId": w.binding, "versionNumber": 1}
	res := w.user("operator").must(409, "POST", "/api/v1/consumers/"+w.consumer+"/redeploy", body)
	w.expect(res["cause"].(map[string]any), "code", cause.HostInspectOnly)
	if !strings.Contains(res["error"].(string), "inspect-only mode") || w.dep().ID != "" || w.ca.Requests(pebbletest.PathNewOrder) != orders {
		t.Fatalf("delivery not refused at admission: %v", res)
	}
	_, status, err := w.worker.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
}

func TestChangingToInspectInvalidatesWriteAndReadsBack(t *testing.T) {
	w := workerSetup(t, false)
	w.worker.Faults.DropLease = workerchan.ImportPFX
	w.issue()
	w.run(func() bool { return w.worker.Last.Operation.Kind == workerchan.ImportPFX })
	lease := w.worker.Last
	path := "/api/v1/hosts/" + w.worker.ID
	w.user("operator").must(200, "POST", path+"/mode", map[string]string{"mode": "inspect"})
	status, _, err := w.worker.Fetch(w.ctx, lease)
	wantWorkerStatus(t, 409, status, err)
	status, err = w.worker.Report(w.ctx, lease, struct{}{}, "ok")
	wantWorkerStatus(t, 409, status, err)
	assertWorkerLeaseErased(t, w, lease.ID, "unknown")
	w.run(func() bool { return w.dep().State == engine.JobNeedsAttention })
	if w.dep().FailureCode != cause.HostInspectOnly || w.dep().RollbackJobID != "" {
		t.Fatalf("downgrade did not park cleanly: %+v", w.dep())
	}
	retry := "/api/v1/jobs/" + w.dep().JobID + "/retry"
	w.user("operator").must(409, "POST", retry, nil)
	if w.dep().State != engine.JobNeedsAttention {
		t.Fatalf("refused retry changed deployment state: %s", w.dep().State)
	}
	w.admin().must(200, "POST", path+"/mode", map[string]string{"mode": "deliver"})
	w.admin().must(202, "POST", retry, nil)
	w.worker.Faults.DropLease = ""
	w.worker.Last.Operation.Kind = ""
	w.clk.Advance(workerchan.LeaseDuration)
	w.run(func() bool { return w.worker.Last.Operation.Kind != "" })
	if w.worker.Last.Operation.Kind != workerchan.Inventory {
		t.Fatalf("first operation after retry = %s, want inventory read-back", w.worker.Last.Operation.Kind)
	}
}

func TestWorkerSharedIISReportPreventsBind(t *testing.T) {
	binding := adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Default Web Site", "ip": "*", "port": "443", "hostname": "agent.lab.example.test"}}
	for _, kind := range []string{workerchan.Inventory, workerchan.ReadBinding} {
		t.Run(kind, func(t *testing.T) {
			w := workerSetupBinding(t, false, binding)
			w.worker.Faults.DropLease = kind
			w.issue()
			w.run(func() bool { return w.worker.Last.Operation.Kind == kind })
			l := w.worker.Last
			result, err := w.worker.Apply(w.ctx, l)
			backupOK(t, err)
			if kind == workerchan.Inventory {
				inv := result.(workerchan.InventoryResult)
				if len(inv.Bindings) != 1 {
					t.Fatalf("plan inventory did not request the IIS selector: %+v", inv.Bindings)
				}
				inv.Bindings[0].Shared = true
				result = inv
			} else {
				read := result.(workerchan.ReadResult)
				read.Shared = true
				result = read
			}
			status, err := w.worker.Report(w.ctx, l, result, "ok")
			wantWorkerStatus(t, 204, status, err)
			w.run(func() bool { return w.dep().State == engine.JobNeedsAttention })
			if w.dep().FailureCode != cause.WorkerBindingShared || w.worker.Writes[workerchan.Bind] != 0 || w.dep().RollbackJobID != "" {
				t.Fatalf("shared binding was not safely refused: %+v, writes %v", w.dep(), w.worker.Writes)
			}
		})
	}
}

func TestWorkerRevokedAfterBindDoesNotCompensate(t *testing.T) {
	w := workerSetupBinding(t, false, adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Default Web Site", "ip": "*", "port": "443", "hostname": "agent.lab.example.test"}})
	w.worker.Faults.StaleTLS = true
	w.issue()
	w.run(func() bool {
		dep := w.dep()
		if dep.ID == "" {
			return false
		}
		places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
		backupOK(t, err)
		return len(places) == 1 && places[0].State == store.BindBound
	})
	w.admin().must(204, "POST", "/api/v1/hosts/"+w.worker.ID+"/revoke", typedName(w.worker.Name))
	w.worker.Faults.NeverPoll = true
	w.clk.Advance(time.Minute)
	w.run(func() bool {
		j, err := w.app.Engine.Job(w.ctx, w.dep().JobID)
		backupOK(t, err)
		return j.State == engine.JobNeedsAttention
	})
	dep := w.dep()
	var rollbackJobs int
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM jobs WHERE kind='rollback' AND subject_id=?`, dep.ID).Scan(&rollbackJobs))
	if dep.FailureCode != cause.HostRevoked || dep.RollbackJobID != "" || rollbackJobs != 0 || dep.State != engine.JobNeedsAttention {
		t.Fatalf("host-unavailable delivery: state=%s cause=%s rollback=%s (%d jobs)", dep.State, dep.FailureCode, dep.RollbackJobID, rollbackJobs)
	}
}
