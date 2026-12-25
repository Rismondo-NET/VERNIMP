package e2e_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// stored is everything a failed report's words could have reached.
func (w *workerDelivery) stored() string {
	w.t.Helper()
	var all strings.Builder
	for _, query := range []string{
		`SELECT result FROM worker_operations`,
		`SELECT detail FROM audit_log`,
		`SELECT cause_evidence || ' ' || last_error FROM jobs`,
		`SELECT message FROM alerts`,
	} {
		rows, err := w.app.DB.SQL().Query(query)
		backupOK(w.t, err)
		for rows.Next() {
			var s []byte
			backupOK(w.t, rows.Scan(&s))
			all.Write(s)
			all.WriteByte('\n')
		}
		backupOK(w.t, rows.Err())
		rows.Close()
	}
	return all.String()
}

// A host that refuses for a reason it names is shown with what was refused and
// what to do, for a bind and for an import.
func TestWorkerRefusalSaysWhatAndWhatNext(t *testing.T) {
	for _, tc := range []struct {
		kind, reason, detail string
		says                 []string
	}{
		{workerchan.Bind, "binding_http_sys_rdgw_unconfigured", "", []string{"RD Gateway is installed but not configured", "RD Gateway place"}},
		{workerchan.Bind, "binding_http_sys_foreign_owner", "portal.example.net:443", []string{"another application", "portal.example.net:443", "netsh http show sslcert"}},
		{workerchan.ImportPFX, "import_exchange_leaf", "", []string{"without its private key", "Remove it from the store"}},
		{workerchan.Bind, "linux_first_certificate_is_ca", "", []string{"is a CA", "Put the certificate of the service first in the file"}},
		{workerchan.Bind, "linux_previous_files_not_restorable", "", []string{"could not put the current files back, so it changed nothing", "mode 0600, 0640, 0400 or 0440"}},
		{workerchan.ImportPFX, "import_leaf_foreign_key", "", []string{"already installed with a key", "remove it on the computer"}},
		{workerchan.ImportPFX, "worker_read_only", "", []string{"read-only", "-EnableDelivery"}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			w := workerSetup(t, false)
			w.worker.Faults.Refuse, w.worker.Faults.RefuseReason, w.worker.Faults.RefuseDetail = tc.kind, tc.reason, tc.detail
			w.issue()
			w.run(w.ended)
			d := w.dep()
			if d.State != engine.JobNeedsAttention || d.FailureCode != cause.WorkerRefusedByHost || d.FailureEvidence["hostReason"] != tc.reason {
				t.Fatalf("state=%s failure=%q evidence=%v", d.State, d.FailureCode, d.FailureEvidence)
			}
			if tc.detail != "" && d.FailureEvidence["hostDetail"] != tc.detail {
				t.Fatalf("evidence: %v", d.FailureEvidence)
			}
			sentence := cause.Sentence(cause.Cause{Code: d.FailureCode, Evidence: d.FailureEvidence}, false)
			for _, part := range append(tc.says, tc.reason, "The computer refused the change") {
				if !strings.Contains(sentence, part) {
					t.Errorf("sentence lacks %q: %s", part, sentence)
				}
			}
			// The job an operator opens carries the same cause.
			job := w.user("operator").must(200, "GET", "/api/v1/jobs/"+d.JobID, nil)
			raw, err := json.Marshal(job)
			backupOK(t, err)
			if body := string(raw); !strings.Contains(body, cause.WorkerRefusedByHost) || !strings.Contains(body, tc.says[0]) {
				t.Errorf("job: %s", body)
			}
		})
	}
}

// A reason the server has no name for, and a detail that is not what its reason
// allows, are never repeated anywhere; the delivery says what it always said.
func TestWorkerUnknownReasonIsNeverEchoed(t *testing.T) {
	for _, tc := range []struct{ reason, detail, stored string }{
		{"SECRET host text", "SECRET:443", "unknown"},
		{"binding_failed", "SECRET path", "binding_failed"},
	} {
		w := workerSetup(t, false)
		w.worker.Faults.Refuse, w.worker.Faults.RefuseReason, w.worker.Faults.RefuseDetail = workerchan.Bind, tc.reason, tc.detail
		w.issue()
		w.run(w.ended)
		d := w.dep()
		if d.State != engine.JobNeedsAttention || d.FailureCode != cause.WorkerBindRefused || d.FailureEvidence["hostReason"] != tc.stored || d.FailureEvidence["hostDetail"] != nil {
			t.Fatalf("state=%s failure=%q evidence=%v", d.State, d.FailureCode, d.FailureEvidence)
		}
		if all := w.stored(); strings.Contains(all, "SECRET") {
			t.Fatalf("what the host sent was kept: %s", all)
		}
	}
}

func TestWorkerJobRetryWithoutServiceApplyDecision(t *testing.T) {
	for _, retry := range []struct {
		name   string
		body   any
		status int
		words  string
	}{
		{name: "no body", status: 202},
		{name: "empty object", body: map[string]any{}, status: 202},
		{name: "unrelated decision", body: map[string]string{"applyIntent": "unrelated", "applyResolution": "restart_again"}, status: 409, words: "this job has no service-apply decision pending"},
		{name: "missing intent", body: map[string]string{"applyResolution": "restart_again"}, status: 400},
		{name: "null fields", body: map[string]any{"applyIntent": nil, "applyResolution": nil}, status: 400},
	} {
		t.Run(retry.name, func(t *testing.T) {
			w := workerSetup(t, false)
			w.worker.Faults.Refuse, w.worker.Faults.RefuseReason = workerchan.Bind, "binding_failed"
			w.issue()
			w.run(w.ended)
			d := w.dep()
			if d.State != engine.JobNeedsAttention || d.FailureCode != cause.WorkerBindRefused {
				t.Fatalf("expected a parked worker bind, got %s (%s)", d.State, d.FailureCode)
			}
			c := w.user("operator")
			path := "/api/v1/jobs/" + d.JobID + "/retry"
			reply := c.must(retry.status, "POST", path, retry.body)
			if message, _ := reply["error"].(string); !strings.Contains(message, retry.words) {
				t.Errorf("unexpected conflict: %v", reply)
			}
			if after := w.dep(); retry.status != 202 && (after.State != d.State || after.FailureCode != d.FailureCode) {
				t.Fatalf("refused resolution changed the deployment: %s (%s)", after.State, after.FailureCode)
			}
		})
	}
}
