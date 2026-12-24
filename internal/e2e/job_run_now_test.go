package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// "Try now" moves the time of the next attempt and nothing else.
func TestWaitingJobIsBroughtForward(t *testing.T) { exerciseRunNow(t) }

func exerciseRunNow(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	job := admin.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)["jobId"].(string)
	path := "/api/v1/jobs/" + job
	later := w.clk.Now().Add(6 * time.Hour)
	if _, err := w.app.DB.SQL().ExecContext(t.Context(), `UPDATE jobs SET next_run_ms=? WHERE id=?`, store.Ms(later), job); err != nil {
		t.Fatal(err)
	}
	tick := func() {
		t.Helper()
		if err := w.app.Engine.RunDue(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	tick()
	if w.count(`SELECT COUNT(*) FROM steps WHERE job_id=? AND state<>'pending'`, job) != 0 {
		t.Fatal("the job did not wait")
	}
	w.user("viewer").must(403, "POST", path+"/run-now", nil)
	w.user("operator").must(403, "POST", path+"/run-now", nil) // only an administrator could order it
	w.user("scoped").must(403, "POST", path+"/run-now", nil)
	admin.must(404, "POST", "/api/v1/jobs/job_missing/run-now", nil)
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='job.brought_forward'`); n != 0 {
		t.Fatal("a refused request was recorded as done")
	}
	admin.must(202, "POST", path+"/run-now", nil)
	tick()
	if w.count(`SELECT COUNT(*) FROM steps WHERE job_id=? AND state<>'pending'`, job) == 0 {
		t.Fatal("the job did not go ahead")
	}
	w.drive()
	if w.versionCount() != 1 {
		t.Fatal("the job did not finish")
	}
	admin.must(409, "POST", path+"/run-now", nil)
	return w
}
