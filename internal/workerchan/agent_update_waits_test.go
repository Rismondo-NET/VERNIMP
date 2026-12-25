package workerchan

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

type waitingUpdate struct {
	*testing.T
	c    *Channel
	p    Peer
	jobs int
}

type service struct{ kind, instance string }

func newWaitingUpdate(t *testing.T) *waitingUpdate {
	c, _, p := newTestChannel(t)
	installAgentFixture(t, c)
	w := &waitingUpdate{T: t, c: c, p: p}
	w.poll()
	if _, err := queueApprovedAgentFixture(t, c, "operator", p.id); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *waitingUpdate) poll() Lease {
	w.Helper()
	l, err := w.c.PollBinary(w.Context(), w.p, "1.2.2", "", AgentPoll{Supported: true})
	if err != nil {
		w.Fatal(err)
	}
	return l
}

// inspected records an inspection: its inventory and one read of each service.
func (w *waitingUpdate) inspected(reads map[service]FailureReason) {
	w.Helper()
	w.jobs++
	job := "job_waits_" + strconv.Itoa(w.jobs)
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES(?1,'inspect_host',?1,'worker_host',?2,'succeeded',0,0,0)`, job, w.p.id)
	record := func(id string, o Operation, status, result string) {
		operation, err := json.Marshal(o)
		if err != nil {
			w.Fatal(err)
		}
		w.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms,reported_status,result)
			VALUES(?1,?1,?2,?3,NULL,'reported',?4,0,'lease_'||?1,0,?5,?6)`, id, w.p.id, job, string(operation), status, result)
	}
	const empty = `{"certificates":[],"bindings":[]}`
	record(job+"_inv", Operation{Kind: Inventory}, "ok", empty)
	w.exec(`INSERT INTO worker_observations(operation_id,host_id,job_id,observed_ms,kind,binding,result) VALUES(?,?,?,0,'inventory','',?)`, job+"_inv", w.p.id, job, empty)
	for place, reason := range reads {
		status := "ok"
		if reason.Reason != "" {
			status = "failed"
		}
		result, err := json.Marshal(reason)
		if err != nil {
			w.Fatal(err)
		}
		record(job+"_"+place.kind, Operation{Kind: ReadBinding, Binding: &Binding{Kind: place.kind, Params: map[string]string{"instance": place.instance}}}, status, string(result))
	}
}

func (w *waitingUpdate) exec(stmt string, args ...any) {
	w.Helper()
	if _, err := w.c.DB.SQL().ExecContext(w.Context(), stmt, args...); err != nil {
		w.Fatal(err)
	}
}

func (w *waitingUpdate) wants(state, code string, words ...string) {
	w.Helper()
	status, err := w.c.AgentUpdateStatus(w.Context(), w.p.id)
	if err != nil || status.Latest == nil || status.Latest.State != state || status.Latest.Cause == nil {
		w.Fatalf("status %+v (%v), want %s with a cause", status.Latest, err, state)
	}
	if got := status.Latest.Cause; got.Code != code || got.Sentence == "" {
		w.Fatalf("cause %s %q, want %s", got.Code, got.Sentence, code)
	}
	for _, word := range words {
		if !strings.Contains(status.Latest.Cause.Sentence, word) {
			w.Fatalf("%q does not say %q", status.Latest.Cause.Sentence, word)
		}
	}
}

func (w *waitingUpdate) lacks(words ...string) {
	w.Helper()
	status, err := w.c.AgentUpdateStatus(w.Context(), w.p.id)
	if err != nil {
		w.Fatal(err)
	}
	for _, word := range words {
		if word == "" || strings.Contains(status.Latest.Cause.Sentence, word) {
			w.Fatalf("%q says %q", status.Latest.Cause.Sentence, word)
		}
	}
}

func TestAQueuedAgentUpdateSaysWhatItWaitsFor(t *testing.T) {
	t.Parallel()
	w := newWaitingUpdate(t)
	w.wants("queued", updateWaiting)

	report, sql := service{ReportingServicesBinding, "SSRS"}, service{SQLServerBinding, "MSSQLSERVER"}
	w.inspected(map[service]FailureReason{report: {}, sql: {Reason: "binding_service_not_restored"}})
	w.wants("queued", updateChangeHeld, "could not read SQL Server instance MSSQLSERVER.", "could not put the previous state back",
		"If a certificate change there is unfinished", cause.HostScript("Status-Worker"))

	// The next inspection says it again or does not. An older one counts no more.
	w.inspected(map[service]FailureReason{sql: {}, report: {Reason: "binding_service_down"}})
	w.wants("queued", updateChangeHeld, "could not read Report server SSRS.")
	w.inspected(map[service]FailureReason{sql: {}, report: {}})
	w.wants("queued", updateWaiting)

	w.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms,reported_status,result)
		VALUES('wop_setup','wop_setup',?,'job_test','dep_test','unknown','{"kind":"initialize_binding"}',0,'lease_setup',0,'','')`, w.p.id)
	w.wants("queued", updateSetupOpen, cause.HostScript("Clear-WorkerHold", "-LdapsSetup"))
}

// A refused write alone does not say that a change is open: here another
// administrator was faster, and the agent recorded nothing.
func TestARefusedDeliveryIsNotCalledAnOpenChange(t *testing.T) {
	t.Parallel()
	w := newWaitingUpdate(t)
	w.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms,reported_status,result)
		VALUES('wop_bind','wop_bind',?,'job_test','dep_test','reported','{"kind":"bind","binding":{"kind":"sql_server","params":{"instance":"MSSQLSERVER"}}}',0,'lease_bind',0,'failed','{"reason":"binding_service_changed"}')`, w.p.id)
	w.wants("queued", updateWaiting)
}

// The agent refuses the download while the change is open, and the lease ends.
func TestAnAgentUpdateThatAHeldChangeBlockedNamesIt(t *testing.T) {
	t.Parallel()
	w := newWaitingUpdate(t)
	held := service{ReportingServicesBinding, "SSRS"}
	w.inspected(map[service]FailureReason{held: {Reason: "binding_service_down"}})
	if l := w.poll(); l.Operation.AgentUpdate == nil {
		t.Fatal("the update was not offered")
	}
	w.wants("leased", updateChangeHeld, "Report server SSRS")
	w.c.Clock.(interface{ Advance(time.Duration) }).Advance(AgentUpdateLeaseDuration + time.Minute)
	w.poll()
	// The offer is over, so the inspection only adds what to check.
	expired := updateCauseSentences[updateLeaseExpired]
	w.wants("cancelled", updateLeaseExpired, expired+" Before another offer, also check what the last inspection could not read: Report server SSRS.")
	w.lacks("holds this update back")

	// Once the service is read again, the page says only what is known.
	w.inspected(map[service]FailureReason{held: {}})
	w.wants("cancelled", updateLeaseExpired, expired)
	w.lacks("inspection")
}

// The agent was replaced after the update was queued. No poll of the new one
// gets the update, so the page does not promise it.
func TestAnAgentWithoutUpdateSupportIsNotPromisedTheUpdate(t *testing.T) {
	t.Parallel()
	for name, scope := range map[string]*linuxbinding.HostScope{
		"windows": nil,
		"linux":   {Arch: "amd64", Paths: []string{"/etc/web-tls"}, Units: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWaitingUpdate(t)
			if scope != nil {
				w.exec(`UPDATE worker_hosts SET linux_scope=? WHERE id=?`, `{"arch":"amd64","paths":["/etc/web-tls"],"units":[]}`, w.p.id)
			}
			if l, err := w.c.PollBinary(t.Context(), w.p, "1.2.2", "", AgentPoll{Linux: scope}); err != nil || l.Operation.AgentUpdate != nil {
				t.Fatalf("lease %+v (%v), want no update", l, err)
			}
			w.wants("queued", updateNoSupport, "Run the current setup on the computer first.")
			w.lacks("next asks for work")
			w.inspected(map[service]FailureReason{{SQLServerBinding, "MSSQLSERVER"}: {Reason: "binding_service_down"}})
			w.wants("queued", updateNoSupport)
		})
	}
}

// The advice for one service is not given for another.
func TestServicesWithDifferentReasonsGetNoCommonAdvice(t *testing.T) {
	t.Parallel()
	w := newWaitingUpdate(t)
	report, sql := service{ReportingServicesBinding, "SSRS"}, service{SQLServerBinding, "MSSQLSERVER"}
	said := func(reason string) string {
		return cause.Sentence(cause.Cause{Code: reason, Evidence: map[string]any{"hostReason": reason, "hostDetail": ""}}, false)
	}
	down, changed := "binding_service_down", "binding_service_changed"
	w.inspected(map[service]FailureReason{sql: {Reason: down}, report: {Reason: changed}})
	w.wants("queued", updateChangeHeld, "SQL Server instance MSSQLSERVER", "Report server SSRS", "If a certificate change there is unfinished", cause.HostScript("Status-Worker"))
	w.lacks(said(down), said(changed))

	w.inspected(map[service]FailureReason{sql: {Reason: down}, report: {Reason: down}})
	w.wants("queued", updateChangeHeld, "SQL Server instance MSSQLSERVER", "Report server SSRS", said(down))
}
