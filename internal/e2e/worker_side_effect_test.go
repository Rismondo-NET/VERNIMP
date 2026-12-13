package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

var heldIIS = adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Test Site", "ip": "*", "port": "443", "hostname": ""}}

func (w *workerDelivery) ended() bool {
	s := w.dep().State
	return s == engine.JobNeedsAttention || s == "succeeded" || s == "rolled_back" || s == "failed"
}

func (w *workerDelivery) retry() {
	w.t.Helper()
	w.user("operator").must(202, "POST", "/api/v1/deployments/"+w.dep().ID+"/retry", nil)
}

func (w *workerDelivery) binds() int {
	n := 0
	for _, kind := range w.worker.Trace {
		if kind == workerchan.Bind {
			n++
		}
	}
	return n
}

// parkedAsWritten asserts what an operator sees: the delivery waits, says the
// certificate was written, is not recorded as bound, and raised one alert.
func (w *workerDelivery) parkedAsWritten() store.Deployment {
	w.t.Helper()
	d := w.dep()
	if d.State != engine.JobNeedsAttention || d.FailureCode != cause.WorkerBindSideEffect || d.Stage == "bound" || d.Stage == "verified" ||
		!d.Bound.IsZero() || !d.Verified.IsZero() || d.RollbackJobID != "" {
		w.t.Fatalf("state=%s stage=%s failure=%q rollback=%q evidence=%v", d.State, d.Stage, d.FailureCode, d.RollbackJobID, d.FailureEvidence)
	}
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), d.ID)
	backupOK(w.t, err)
	if len(places) != 1 || places[0].State != store.BindWriting || places[0].ConfiguredFP != d.ObjectName {
		w.t.Fatalf("the binding is not recorded as written and unproved: %+v", places)
	}
	var open int
	var condition string
	backupOK(w.t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*), COALESCE(MAX(condition),'') FROM alerts WHERE state='open' AND object_type IN ('consumer','worker_host')`).Scan(&open, &condition))
	if open != 1 || !strings.HasPrefix(condition, "deploy_failed:") {
		w.t.Fatalf("%d open alerts, %q", open, condition)
	}
	return d
}

// A bind the host wrote and then reported failed, for a side effect or a check
// after the write, is not a delivery: the read-back shows the new certificate,
// and the delivery still waits for a person.
func TestWorkerFailedReportAfterTheWriteNeverCountsAsBound(t *testing.T) {
	w := workerSetup(t, false)
	w.worker.Faults.FailAfterWrite = workerchan.Bind
	w.issue()
	w.run(w.ended)
	w.parkedAsWritten()
	if w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("%d bind writes", w.worker.Writes[workerchan.Bind])
	}
}

func TestWorkerFailedBindCarriesTheHostsReason(t *testing.T) {
	w := workerSetupBinding(t, false, heldIIS)
	w.worker.Faults.FailAfterWrite = workerchan.Bind
	w.worker.Faults.Reason, w.worker.Faults.Also, w.worker.Faults.Hold = "binding_http_sys_other_changed", "binding_iis_other_changed", true
	w.issue()
	w.run(w.ended)
	d := w.parkedAsWritten()
	if d.FailureEvidence["hostReason"] != "binding_http_sys_other_changed" || d.FailureEvidence["held"] != true || d.FailureEvidence["binding"] != heldIIS.Key() {
		t.Fatalf("evidence: %v", d.FailureEvidence)
	}
	sentence := cause.Sentence(cause.Cause{Code: d.FailureCode, Evidence: d.FailureEvidence}, false)
	for _, part := range []string{"was written", "binding_http_sys_other_changed", "binding_iis_other_changed", "holds further IIS writes"} {
		if !strings.Contains(sentence, part) {
			t.Errorf("sentence lacks %q: %s", part, sentence)
		}
	}
}

// Retrying a delivery the host holds asks the host again rather than trusting the
// selection, and it is refused until the host's administrator releases the hold.
func TestWorkerRetryCannotVerifyAHeldBinding(t *testing.T) {
	w := workerSetupBinding(t, false, heldIIS)
	w.worker.Faults.FailAfterWrite = workerchan.Bind
	w.worker.Faults.Reason, w.worker.Faults.Hold = "binding_http_sys_other_unverified", true
	w.issue()
	w.run(w.ended)
	w.parkedAsWritten()
	w.worker.Faults = workerdouble.Faults{}
	for range 2 {
		asked := w.binds()
		w.retry()
		w.run(w.ended)
		d := w.parkedAsWritten()
		if d.FailureEvidence["hostReason"] != "binding_iis_write_held" || d.FailureEvidence["held"] != true {
			t.Fatalf("evidence: %v", d.FailureEvidence)
		}
		if w.binds() != asked+1 || w.worker.Writes[workerchan.Bind] != 1 {
			t.Fatalf("the host was asked %d times and wrote %d times", w.binds()-asked, w.worker.Writes[workerchan.Bind])
		}
	}
	w.worker.ReleaseHolds()
	w.retry()
	w.run(w.ended)
	if d := w.dep(); d.State != "succeeded" || d.Stage != "verified" || d.FailureCode != "" || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("after the release: state=%s stage=%s failure=%q writes=%d", d.State, d.Stage, d.FailureCode, w.worker.Writes[workerchan.Bind])
	}
}

// A report that never arrives hides what the host found. The selection is read
// back, and the host is asked again before the delivery counts as bound.
func TestWorkerLostBindReportAsksTheHostAgain(t *testing.T) {
	for _, held := range []bool{true, false} {
		t.Run(map[bool]string{true: "held", false: "not held"}[held], func(t *testing.T) {
			w := workerSetupBinding(t, false, heldIIS)
			w.worker.Faults.DropReport = workerchan.Bind
			if held {
				w.worker.Faults.FailAfterWrite, w.worker.Faults.Reason, w.worker.Faults.Hold = workerchan.Bind, "binding_http_sys_other_changed", true
			}
			w.issue()
			w.run(func() bool { return w.worker.Writes[workerchan.Bind] == 1 })
			w.worker.Faults = workerdouble.Faults{}
			w.run(w.ended)
			if held {
				w.parkedAsWritten()
			} else if d := w.dep(); d.State != "succeeded" || d.Stage != "verified" {
				t.Fatalf("state=%s stage=%s failure=%q", d.State, d.Stage, d.FailureCode)
			}
			if w.binds() != 2 || w.worker.Writes[workerchan.Bind] != 1 {
				t.Fatalf("binds=%d writes=%d", w.binds(), w.worker.Writes[workerchan.Bind])
			}
		})
	}
}

// A new delivery to a binding the host holds writes nothing and says why.
func TestWorkerHeldBindingRefusesANewDelivery(t *testing.T) {
	w := workerSetupBinding(t, false, heldIIS)
	w.worker.Hold(heldIIS)
	w.issue()
	w.run(w.ended)
	d := w.dep()
	if d.State != engine.JobNeedsAttention || d.FailureCode != cause.WorkerRefusedByHost || d.FailureEvidence["hostReason"] != "binding_iis_write_held" ||
		d.FailureEvidence["held"] != true || w.worker.Writes[workerchan.Bind] != 0 {
		t.Fatalf("state=%s failure=%q evidence=%v writes=%d", d.State, d.FailureCode, d.FailureEvidence, w.worker.Writes[workerchan.Bind])
	}
}

// A restore that is written and then reported failed does not end as rolled back.
func TestWorkerFailedRestoreAfterTheWriteIsNotRolledBack(t *testing.T) {
	w := workerSetupBinding(t, false, heldIIS)
	w.issue()
	w.run(w.ended)
	if w.dep().State != "succeeded" {
		t.Fatalf("delivery: %s", w.dep().State)
	}
	w.worker.Faults.FailAfterWrite, w.worker.Faults.Reason = workerchan.Bind, "binding_iis_other_changed"
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumer+"/rollback", map[string]any{"bindingId": w.binding})
	w.run(func() bool { s := w.dep().State; return s == engine.JobNeedsAttention || s == "rolled_back" })
	d := w.dep()
	if d.State != engine.JobNeedsAttention || d.FailureCode != cause.WorkerBindSideEffect || d.FailureEvidence["restore"] != true ||
		d.FailureEvidence["hostReason"] != "binding_iis_other_changed" || w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatalf("state=%s failure=%q evidence=%v writes=%d", d.State, d.FailureCode, d.FailureEvidence, w.worker.Writes[workerchan.Bind])
	}
}

func TestWorkerRollbackReadBackRecordsEmptySelection(t *testing.T) {
	for _, tt := range []struct {
		name, state, cause string
		faults             workerdouble.Faults
		cleared            bool
	}{
		{name: "reported success", state: "rolled_back", cleared: true},
		{name: "reported failure after clear", state: engine.JobNeedsAttention, cause: cause.WorkerBindSideEffect,
			faults: workerdouble.Faults{FailAfterWrite: workerchan.Bind, Reason: "binding_iis_other_changed"}, cleared: true},
		{name: "unreadable selection", state: engine.JobNeedsAttention, cause: cause.RollbackFailed,
			faults: workerdouble.Faults{Refuse: workerchan.ReadBinding}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := workerSetupBinding(t, false, heldIIS)
			w.worker.ClearSelection(heldIIS)
			w.issue()
			w.run(w.ended)
			first := w.dep()
			if first.State != "succeeded" {
				t.Fatalf("initial delivery: %s\n%s", first.State, w.jobs())
			}
			path := "/api/v1/deployments/" + first.ID
			assertReadBack := func(fp string) string {
				t.Helper()
				view := w.get(path)
				e := objects(view["endpoints"])[0]
				w.expect(e, "configuredFingerprint", fp)
				at, ok := e["configuredReadAt"].(string)
				if !ok || at == "" {
					t.Fatalf("missing configured read time: %v", e)
				}
				place := objects(view["bindings"])[0]
				if fp == "" {
					w.expect(place, "configuredFingerprint", "")
					w.expect(place, "configuredReadAt", at)
				} else if place["configuredFingerprint"] != nil || place["configuredReadAt"] != nil {
					t.Fatalf("the selected fingerprint should be reported on the endpoint: %v", place)
				}
				return at
			}
			before := assertReadBack(first.ObjectName)
			w.worker.Faults = tt.faults
			w.admin().must(202, "POST", path+"/rollback", nil)
			w.run(w.restoreEnded)
			after := w.dep()
			if after.State != tt.state || (tt.cause != "" && after.FailureCode != tt.cause) {
				t.Fatalf("rollback: %s, cause %q\n%s", after.State, after.FailureCode, w.jobs())
			}
			if tt.cleared {
				if at := assertReadBack(""); at <= before || w.binds() != 2 {
					t.Fatalf("clear was not read back after writing: before %s, after %s, binds %d", before, at, w.binds())
				}
			} else if at := assertReadBack(first.ObjectName); at != before || w.binds() != 1 {
				t.Fatalf("unreadable selection changed the evidence: before %s, after %s, binds %d", before, at, w.binds())
			}
		})
	}
}

// restoring delivers, then starts a manual rollback whose bind report is lost.
func restoring(t *testing.T, held bool) *workerDelivery {
	t.Helper()
	w := workerSetupBinding(t, false, heldIIS)
	w.issue()
	w.run(w.ended)
	if w.dep().State != "succeeded" {
		t.Fatalf("delivery: %s", w.dep().State)
	}
	w.worker.Faults.DropReport = workerchan.Bind
	if held {
		w.worker.Faults.FailAfterWrite, w.worker.Faults.Reason, w.worker.Faults.Hold = workerchan.Bind, "binding_iis_other_changed", true
	}
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumer+"/rollback", map[string]any{"bindingId": w.binding})
	w.run(func() bool { return w.worker.Writes[workerchan.Bind] == 2 })
	w.worker.Faults = workerdouble.Faults{}
	return w
}

func (w *workerDelivery) restoreEnded() bool {
	s := w.dep().State
	return s == engine.JobNeedsAttention || s == "rolled_back" || s == "failed"
}

// A restore whose report never arrives is asked about again before it counts as
// rolled back, and the asking writes nothing.
func TestWorkerLostRestoreReportAsksTheHostAgain(t *testing.T) {
	for _, held := range []bool{true, false} {
		t.Run(map[bool]string{true: "held", false: "not held"}[held], func(t *testing.T) {
			w := restoring(t, held)
			w.run(w.restoreEnded)
			d := w.dep()
			if held {
				if d.State != engine.JobNeedsAttention || d.FailureCode != cause.WorkerBindSideEffect || d.FailureEvidence["restore"] != true ||
					d.FailureEvidence["hostReason"] != "binding_iis_write_held" {
					t.Fatalf("state=%s failure=%q evidence=%v", d.State, d.FailureCode, d.FailureEvidence)
				}
			} else if d.State != "rolled_back" {
				t.Fatalf("state=%s failure=%q", d.State, d.FailureCode)
			}
			if w.binds() != 3 || w.worker.Writes[workerchan.Bind] != 2 {
				t.Fatalf("binds=%d writes=%d", w.binds(), w.worker.Writes[workerchan.Bind])
			}
		})
	}
}

func (w *workerDelivery) retryRollback() {
	w.t.Helper()
	w.admin().must(202, "POST", "/api/v1/jobs/"+w.dep().RollbackJobID+"/retry", nil)
}

// A new operator attempt asks a held host again, and again after the release.
func TestWorkerRetriedRestoreAsksTheHostAgain(t *testing.T) {
	w := restoring(t, true)
	w.run(w.restoreEnded)
	asked := w.binds()
	w.retryRollback()
	w.run(w.restoreEnded)
	if d := w.dep(); d.State != engine.JobNeedsAttention || d.FailureEvidence["hostReason"] != "binding_iis_write_held" || w.binds() != asked+1 {
		t.Fatalf("state=%s evidence=%v binds=%d", d.State, d.FailureEvidence, w.binds()-asked)
	}
	w.worker.ReleaseHolds()
	w.retryRollback()
	w.run(w.restoreEnded)
	if d := w.dep(); d.State != "rolled_back" || w.binds() != asked+2 || w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatalf("state=%s failure=%q binds=%d writes=%d", d.State, d.FailureCode, w.binds()-asked, w.worker.Writes[workerchan.Bind])
	}
}

// The previous certificate's end of validity also stops the asking again: one
// that has expired since is not confirmed as restored.
func TestWorkerRetriedRestoreOfAnExpiredCertificateIsNotAskedAgain(t *testing.T) {
	w := restoring(t, true)
	w.run(w.restoreEnded)
	w.worker.ReleaseHolds()
	_, err := w.app.DB.SQL().Exec(`UPDATE deployment_bindings SET replaces_not_after_ms=? WHERE deployment_id=?`, w.clk.Now().Add(-time.Hour).UnixMilli(), w.dep().ID)
	backupOK(t, err)
	asked := w.binds()
	w.retryRollback()
	w.run(w.restoreEnded)
	if d := w.dep(); d.State != engine.JobNeedsAttention || w.binds() != asked || w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatalf("state=%s failure=%q evidence=%v binds=%d", d.State, d.FailureCode, d.FailureEvidence, w.binds()-asked)
	}
}
