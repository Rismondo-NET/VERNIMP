package e2e_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/retention"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const deliveryOpen = "A delivery of it is not finished."

func (w *world) keptFor(version string) string {
	w.t.Helper()
	uses, err := retention.ReadUses(w.ctx, w.app.DB.SQL(), w.clk.Now())
	backupOK(w.t, err)
	return uses.Of(version, "")
}

// replacedDelivery is a delivery that stopped while it wrote a binding and was
// then replaced by a later one that succeeded.
func replacedDelivery(t *testing.T) (*workerDelivery, store.Deployment, store.Deployment) {
	t.Helper()
	w := workerSetupBinding(t, false, heldIIS)
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.Bind, RefuseReason: "binding_http_sys_foreign_owner"}
	w.issue()
	w.run(w.ended)
	old := w.dep()
	w.worker.Faults = workerdouble.Faults{}
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumer+"/deploy", map[string]string{"bindingId": w.binding})
	w.run(func() bool { return w.dep().ID != old.ID && w.ended() })
	later := w.dep()
	if later.State != "succeeded" {
		t.Fatalf("later delivery = %s\n%s", later.State, w.jobs())
	}
	d := w.get("/api/v1/deployments/" + old.ID)
	w.expect(d, "state", "superseded")
	if j := w.job(old.JobID); j["state"] != "needs_attention" {
		t.Fatalf("fixture: the replaced delivery's job is %v", j["state"])
	}
	return w, old, later
}

func (w *world) retireOffered(c *client, id string) bool {
	w.t.Helper()
	actions, _ := c.must(200, "GET", "/api/v1/deployments/"+id, nil)["actions"].(map[string]any)
	retire, _ := actions["retire"].(map[string]any)
	return retire["allowed"] == true
}

// Before the fix the job of a replaced delivery stayed parked for good: retry,
// stop and retire all answered 409, and it kept every version it named.
func TestAReplacedDeliveryCanBeClosed(t *testing.T) {
	w, old, later := replacedDelivery(t)
	c := w.admin()
	path := "/api/v1/deployments/" + old.ID
	c.must(409, "POST", path+"/retry", nil)
	c.must(409, "POST", path+"/stop", nil)
	if got := w.keptFor(old.VersionID); got != deliveryOpen {
		t.Fatalf("the open job holds the version for %q", got)
	}
	w.user("operator").must(403, "POST", path+"/retire", nil)
	if !w.retireOffered(c, old.ID) {
		t.Fatal("closing is not offered")
	}
	out := c.must(200, "POST", path+"/retire", nil)
	w.expect(out, "state", "superseded")
	w.expect(out, "jobId", old.JobID)
	j := w.job(old.JobID)
	w.expect(j, "state", "cancelled")
	if reason := str(j["error"]); !strings.Contains(reason, later.ID) {
		t.Fatalf("the closed job does not say what replaced it: %q", reason)
	}
	d := c.must(200, "GET", path, nil)
	w.expect(d, "state", "superseded")
	w.expect(d, "supersededBy", later.ID)
	w.expect(objects(d["bindings"])[0], "state", "binding")
	if d["retired"] == true {
		t.Fatal("a delivery that wrote is shown as retired before it changed anything")
	}
	if n := w.auditActions()["deployment.closed"]; n != 1 {
		t.Fatalf("%d deployment.closed events", n)
	}
	var unconfirmed string
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT json_extract(detail,'$.unconfirmed') FROM audit_log WHERE action='deployment.closed' AND object_id=?`, old.ID).Scan(&unconfirmed))
	if !strings.Contains(unconfirmed, "place "+w.binding) {
		t.Fatalf("the history does not name the place whose result was never confirmed: %s", unconfirmed)
	}
	if got := w.keptFor(old.VersionID); got == deliveryOpen {
		t.Fatal("the closed delivery still holds the version")
	}
	c.must(409, "POST", path+"/retire", nil)
	c.must(409, "POST", "/api/v1/jobs/"+old.JobID+"/retry", nil)
	if retire := c.must(200, "GET", path, nil)["actions"].(map[string]any)["retire"].(map[string]any); retire["allowed"] == true || retire["reason"] != nil {
		t.Fatalf("closing is mentioned again: %v", retire)
	}
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}

// Closing is refused while something of the delivery may still act on the
// target, and says so.
func TestAReplacedDeliveryStaysOpenWhileItsWorkMayStillRun(t *testing.T) {
	w, old, _ := replacedDelivery(t)
	c := w.admin()
	path := "/api/v1/deployments/" + old.ID
	soon := store.Ms(w.clk.Now()) + 60_000
	operation := func(state, lease string, expires int64) string {
		return fmt.Sprintf(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms)
			VALUES('late','late','%s','%s','%s','%s','{}',1,'%s',%d)`, w.worker.ID, old.JobID, old.ID, state, lease, expires)
	}
	const noOperation = `DELETE FROM worker_operations WHERE id='late'`
	for _, tc := range []struct{ name, add, remove, want string }{
		{"offered", operation("offered", "", 0), noOperation, "may still run"},
		{"leased", operation("leased", "held", soon), noOperation, "may still run"},
		{"lost lease", operation("unknown", "held", soon), noOperation, "may still run"},
		{"service restart", `INSERT INTO service_apply_journal(intent_id,job_id,binding_id,selection,state,intended_ms) VALUES('late','` + old.JobID + `','` + w.binding + `','s','intended',1)`,
			`DELETE FROM service_apply_journal WHERE intent_id='late'`, "service restart"},
		{"running job", `UPDATE jobs SET state='running' WHERE id='` + old.JobID + `'`, `UPDATE jobs SET state='needs_attention' WHERE id='` + old.JobID + `'`, "in progress"},
		{"uncovered place", `UPDATE deployment_bindings SET superseded_by='' WHERE deployment_id='` + old.ID + `'`,
			`UPDATE deployment_bindings SET superseded_by='x' WHERE deployment_id='` + old.ID + `'`, "is not known"},
	} {
		w.exec(tc.add)
		if w.retireOffered(c, old.ID) {
			t.Errorf("%s: closing is offered", tc.name)
		}
		// The pages say what has to happen first, to people who cannot close it too.
		for _, who := range []*client{c, w.user("viewer")} {
			actions, _ := who.must(200, "GET", path, nil)["actions"].(map[string]any)
			retire, _ := actions["retire"].(map[string]any)
			if reason := str(retire["reason"]); !strings.HasPrefix(reason, "This delivery cannot be closed yet: ") || !strings.Contains(reason, tc.want) {
				t.Errorf("%s: the page says %q", tc.name, reason)
			}
		}
		if msg := str(c.must(409, "POST", path+"/retire", nil)["error"]); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: refused with %q", tc.name, msg)
		}
		w.exec(tc.remove)
	}
	if n := w.auditActions()["deployment.closed"]; n != 0 {
		t.Fatalf("%d deployment.closed events", n)
	}
	c.must(200, "POST", path+"/retire", nil)
}

// Closing does not settle a result nobody saw: without a later delivery that
// succeeded, the version stays, with that reason.
func TestClosingKeepsAnUnknownResult(t *testing.T) {
	w, old, later := replacedDelivery(t)
	w.exec(`UPDATE steps SET state='unknown' WHERE job_id=? AND name='bind'`, old.JobID)
	w.exec(`UPDATE deployments SET state='rolled_back' WHERE id=?`, later.ID)
	w.admin().must(200, "POST", "/api/v1/deployments/"+old.ID+"/retire", nil)
	if got := w.keptFor(old.VersionID); !strings.Contains(got, "result of a delivery step is unknown") {
		t.Fatalf("the version is kept for %q", got)
	}
	var detail string
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT detail FROM audit_log WHERE action='deployment.closed' AND object_id=?`, old.ID).Scan(&detail))
	if !strings.Contains(detail, "step bind") || !strings.Contains(detail, "never confirmed") {
		t.Fatalf("history: %s", detail)
	}
}

// A delivery that stopped and was rolled back leaves its own job parked too.
func TestARolledBackDeliveryCanBeClosed(t *testing.T) {
	w, c, _, auth := twoPlaces(t)
	w.setPolicy(false)
	w.dev.SetFaults(fortiosdouble.Faults{BindFailsOn: "system/global"})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]string{"bindingId": auth})
	w.drive()
	old := w.deployment()
	w.expect(old, "state", "needs_attention")
	w.dev.SetFaults(fortiosdouble.Faults{})
	path := "/api/v1/deployments/" + old["id"].(string)
	c = w.admin()
	c.must(202, "POST", path+"/rollback", nil)
	w.drive()
	c = w.admin()
	w.expect(c.must(200, "GET", path, nil), "state", "rolled_back")
	w.expect(w.job(old["jobId"].(string)), "state", "needs_attention")
	writes := len(w.dev.Writes())
	w.expect(c.must(200, "POST", path+"/retire", nil), "state", "rolled_back")
	w.expect(w.job(old["jobId"].(string)), "state", "cancelled")
	w.expect(c.must(200, "GET", path, nil), "state", "rolled_back")
	w.drive()
	if len(w.dev.Writes()) != writes {
		t.Fatal("closing wrote to the device")
	}
	if got := w.keptFor(old["versionId"].(string)); got == deliveryOpen {
		t.Fatal("the closed delivery still holds the version")
	}
}
