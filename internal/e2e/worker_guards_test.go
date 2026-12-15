package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The inspect-only mode is enforced in layers that each refuse on their own
// (review of M5-S2, finding 6). The mode is flipped in the database by a trigger
// at a chosen moment, without the invalidation that the mode endpoint does, so
// that only the layer under test can refuse.

func workerOperations(w *workerDelivery, where string) int {
	w.t.Helper()
	var n int
	backupOK(w.t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM worker_operations WHERE `+where).Scan(&n))
	return n
}

func flipToInspect(w *workerDelivery, name, trigger string) {
	w.t.Helper()
	if _, err := w.app.DB.SQL().Exec(`CREATE TRIGGER ` + name + ` ` + trigger + ` BEGIN UPDATE worker_hosts SET mode='inspect'; END`); err != nil {
		w.t.Fatal(err)
	}
}

// Call refuses a write on its own: the gate of the step had passed when the
// host was switched, so only the check inside Call stands between the engine's
// intent to import and an offered import.
func TestInspectModeIsRefusedByCallWhenTheGatePassed(t *testing.T) {
	w := workerSetup(t, false)
	flipToInspect(w, "flip_after_gate", `AFTER INSERT ON journal WHEN NEW.step='import' AND NEW.event='intent'`)
	w.issue()
	w.run(func() bool { return w.dep().State == engine.JobNeedsAttention })
	if got := w.dep().FailureCode; got != cause.HostInspectOnly {
		t.Fatalf("failure %q, want %s", got, cause.HostInspectOnly)
	}
	if n := workerOperations(w, `json_extract(operation,'$.kind')='import_pfx'`); n != 0 {
		t.Fatalf("%d import operations were offered to a host in inspect mode", n)
	}
}

// The deploy gate refuses on its own: the host is switched as the job starts,
// without invalidation, and nothing at all may be asked of it, not even the
// read-only inventory that Call alone would allow.
func TestInspectModeIsRefusedByTheDeployGateBeforeAnyCall(t *testing.T) {
	w := workerSetup(t, false)
	flipToInspect(w, "flip_when_running", `AFTER UPDATE ON jobs WHEN NEW.kind='deploy' AND NEW.state='running'`)
	w.issue()
	w.run(func() bool { return w.dep().State == engine.JobNeedsAttention })
	if got := w.dep().FailureCode; got != cause.HostInspectOnly {
		t.Fatalf("failure %q, want %s", got, cause.HostInspectOnly)
	}
	if n := workerOperations(w, `1=1`); n != 0 {
		t.Fatalf("%d operations were offered to a host in inspect mode: the gate did not park the job first", n)
	}
}

// A rollback asked for on an inspect host is refused before anything else is
// looked at, also where the same rollback was admitted earlier (it would
// otherwise return that job) and before an approval is asked for.
func TestManualRollbackOnAnInspectHostIsRefusedFirst(t *testing.T) {
	w := workerSetup(t, false)
	w.issue()
	w.run(func() bool { return w.dep().State == "succeeded" })
	first := w.dep()
	c := w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.run(func() bool { return w.dep().ID != first.ID && w.dep().State == "succeeded" })
	body := map[string]any{"bindingId": w.binding}
	job := c.must(202, "POST", "/api/v1/consumers/"+w.consumer+"/rollback", body)["jobId"].(string)
	w.user("operator").must(200, "POST", "/api/v1/hosts/"+w.worker.ID+"/mode", map[string]string{"mode": "inspect"})
	res := c.must(409, "POST", "/api/v1/consumers/"+w.consumer+"/rollback", body)
	w.expect(res["cause"].(map[string]any), "code", cause.HostInspectOnly)
	var state string
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT state FROM jobs WHERE id=?`, job).Scan(&state))
	if state == "succeeded" {
		t.Fatalf("setup: the earlier rollback job %s finished", job)
	}
}

// Only an administrator enables delivery, also where no approval is asked for
// (a lab host): the operator who may switch it off may not switch it on.
func TestOnlyAnAdministratorEnablesDelivery(t *testing.T) {
	w := workerInspectSetup(t, false, adapters.Binding{Kind: "rdgw", Params: map[string]string{}})
	path := "/api/v1/hosts/" + w.worker.ID + "/mode"
	w.user("operator").must(403, "POST", "/api/v1/hosts/"+w.worker.ID+"/windows-roles", map[string]string{"roles": "ldaps", "previous": "", "report": "local:-"})
	w.user("operator").must(403, "POST", path, map[string]string{"mode": "deliver"})
	w.user("viewer").must(403, "POST", path, map[string]string{"mode": "deliver"})
	if mode := hostMode(w); mode != "inspect" {
		t.Fatalf("host mode %s after refused requests", mode)
	}
	w.expect(w.admin().must(200, "POST", path, map[string]string{"mode": "deliver"}), "mode", "deliver")
}

// A delivery that was parked because the host is in inspect mode after the bind
// is not compensated: the compensating rollback would be refused by the same
// mode, and the state is for a person to read back, not for a second write.
func TestInspectSwitchAfterBindDoesNotCompensate(t *testing.T) {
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
	w.user("operator").must(200, "POST", "/api/v1/hosts/"+w.worker.ID+"/mode", map[string]string{"mode": "inspect"})
	w.run(func() bool {
		j, err := w.app.Engine.Job(w.ctx, w.dep().JobID)
		backupOK(t, err)
		return j.State == engine.JobNeedsAttention
	})
	dep := w.dep()
	var rollbackJobs int
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM jobs WHERE kind='rollback' AND subject_id=?`, dep.ID).Scan(&rollbackJobs))
	if dep.FailureCode != cause.HostInspectOnly || dep.RollbackJobID != "" || rollbackJobs != 0 || dep.State != engine.JobNeedsAttention {
		t.Fatalf("inspect-parked delivery after bind: state=%s cause=%s rollback=%s (%d jobs)", dep.State, dep.FailureCode, dep.RollbackJobID, rollbackJobs)
	}
}

// Sharing first reported after the bind (the read-back that follows it) parks
// the delivery without a compensating rollback: the same rollback would write
// to an endpoint that other bindings share.
func TestSharedBindingReportedAfterBindDoesNotCompensate(t *testing.T) {
	w := workerSetupBinding(t, false, adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Default Web Site", "ip": "*", "port": "443", "hostname": "agent.lab.example.test"}})
	w.worker.Faults.DropLease = workerchan.ReadBinding
	w.issue()
	for read := 0; read < 2; read++ { // the read before the bind, then the one after it
		w.worker.Last.Operation.Kind = ""
		w.run(func() bool { return w.worker.Last.Operation.Kind == workerchan.ReadBinding })
		l := w.worker.Last
		result, err := w.worker.Apply(w.ctx, l)
		backupOK(t, err)
		if read == 1 {
			r := result.(workerchan.ReadResult)
			r.Shared = true
			result = r
			if w.worker.Writes[workerchan.Bind] != 1 {
				t.Fatalf("the second read-back did not follow the bind: writes %v", w.worker.Writes)
			}
		}
		status, err := w.worker.Report(w.ctx, l, result, "ok")
		wantWorkerStatus(t, 204, status, err)
	}
	w.run(func() bool { return w.dep().State == engine.JobNeedsAttention })
	dep := w.dep()
	var rollbackJobs int
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM jobs WHERE kind='rollback' AND subject_id=?`, dep.ID).Scan(&rollbackJobs))
	if dep.FailureCode != cause.WorkerBindingShared || dep.RollbackJobID != "" || rollbackJobs != 0 {
		t.Fatalf("shared binding reported after the bind: cause=%s rollback=%s (%d jobs)", dep.FailureCode, dep.RollbackJobID, rollbackJobs)
	}
}
