package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type restartJournalDouble struct {
	atomicApplyDouble
	pid      int
	evidence bool
}

func (a *restartJournalDouble) CaptureApply(context.Context, adapters.Target, adapters.Binding, adapters.Change) (json.RawMessage, error) {
	if !a.evidence {
		return nil, nil
	}
	return json.Marshal(a.pid)
}

func (a *restartJournalDouble) Applied(_ context.Context, _ adapters.Target, _ adapters.Binding, c adapters.Change) (bool, error) {
	var before int
	if len(c.ApplyEvidence) == 0 || json.Unmarshal(c.ApplyEvidence, &before) != nil {
		return false, nil
	}
	return before > 0 && a.pid != before && a.applied == c.To, nil
}

func (a *restartJournalDouble) Apply(_ context.Context, _ adapters.Target, _ adapters.Binding, c adapters.Change) error {
	a.applies++
	a.pid++
	a.applied = c.To
	if a.applies == 1 {
		return remote.Errorf(remote.Unknown, "the restart response was lost")
	}
	return nil
}

func TestServiceApplyCrashAndOperatorResolution(t *testing.T) {
	for _, tt := range []struct {
		name       string
		evidence   bool
		decision   string
		wantWrites int
	}{
		{name: "reconciles from persisted evidence", evidence: true, wantWrites: 1},
		{name: "operator confirms", decision: "confirm_restarted", wantWrites: 1},
		{name: "operator restarts once", decision: "restart_again", wantWrites: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			w.issue()
			w.drive()
			a := &restartJournalDouble{
				atomicApplyDouble: atomicApplyDouble{Adapter: fortios.New(), selected: "original", applied: "original"},
				pid:               100, evidence: tt.evidence,
			}
			registry := adapters.NewRegistry(a)
			w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
			c := w.admin()
			binding := w.bindKind(fortios.KindAdminServerCert, nil, nil)
			base := "/api/v1/consumers/" + w.consumerID
			body := map[string]any{"bindingId": binding, "versionNumber": 1}
			preview := c.must(200, "POST", base+"/preview", body)
			body["lossyRollbackAcknowledgements"] = preview["lossyRollbackAcknowledgements"]
			c.must(202, "POST", base+"/redeploy", body)
			w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
				return kind == "deploy" && step == "apply" && point == engine.BeforeOutcome
			}
			if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
				t.Fatalf("the apply crash hook did not interrupt the job: %v\n%s", err, w.jobs())
			}
			w.restart()
			w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
			c = w.admin()
			w.drive()
			dep := w.deploymentFor(w.consumerID)
			if tt.decision != "" {
				if dep.State != "needs_attention" || dep.FailureCode != "service_apply_unknown" || a.applies != 1 || dep.RollbackJobID != "" {
					t.Fatalf("unknown restart did not park without compensation: %s (%d restarts)\n%s", dep.State, a.applies, w.jobs())
				}
				path := "/api/v1/jobs/" + dep.JobID + "/retry"
				for _, body := range []any{nil, map[string]any{}} {
					reply := c.must(409, "POST", path, body)
					if message, _ := reply["error"].(string); !strings.Contains(message, "choose Confirm the service was restarted or Restart again") {
						t.Errorf("retry without a decision, body %v: %v", body, reply)
					}
				}
				stale := c.must(409, "POST", path, map[string]any{"applyIntent": "stale", "applyResolution": tt.decision})
				if message, _ := stale["error"].(string); !strings.Contains(message, "this service apply intent is no longer waiting for a decision") {
					t.Errorf("stale decision: %v", stale)
				}
				if got := w.deploymentFor(w.consumerID).State; got != "needs_attention" {
					t.Fatalf("refused restart decision changed deployment state to %s", got)
				}
				c.must(202, "POST", path, map[string]any{"applyIntent": dep.FailureEvidence["applyIntent"], "applyResolution": tt.decision})
				if got := w.deploymentFor(w.consumerID).State; got != "pending" {
					t.Fatalf("accepted restart decision left deployment state at %s", got)
				}
				w.drive()
				rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
				if err != nil || !slices.ContainsFunc(rows, func(row audit.Row) bool {
					return row.Action == "deployment.service_apply_resolved" && row.ObjectID == dep.ID && row.Detail["decision"] == tt.decision
				}) {
					t.Fatal("operator resolution was not audited")
				}
			}
			dep = w.deploymentFor(w.consumerID)
			if dep.State != "succeeded" || dep.Stage != "bound" || a.applies != tt.wantWrites || a.uploads != 1 {
				t.Fatalf("after reconciliation = %s/%s, %d restarts, %d uploads\n%s", dep.State, dep.Stage, a.applies, a.uploads, w.jobs())
			}
		})
	}
}

type applyReadBackDouble struct {
	atomicApplyDouble
	loseApply       int
	omitReplacement bool
	checks, plans   int
	captureError    error
}

func (a *applyReadBackDouble) Plan(ctx context.Context, target adapters.Target, request adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	a.plans++
	plan, err := a.atomicApplyDouble.Plan(ctx, target, request, bindings)
	if a.omitReplacement && a.selected == request.Fingerprint {
		plan.Places[0].Replaces = ""
	}
	return plan, err
}

func (a *applyReadBackDouble) Applied(ctx context.Context, target adapters.Target, binding adapters.Binding, change adapters.Change) (bool, error) {
	a.checks++
	return a.atomicApplyDouble.Applied(ctx, target, binding, change)
}

func (a *applyReadBackDouble) CaptureApply(context.Context, adapters.Target, adapters.Binding, adapters.Change) (json.RawMessage, error) {
	return nil, a.captureError
}

func (a *applyReadBackDouble) Apply(_ context.Context, _ adapters.Target, _ adapters.Binding, change adapters.Change) error {
	a.applies++
	if a.applies == a.loseApply {
		return remote.Errorf(remote.Unknown, "the restart never took effect")
	}
	a.applied = change.To
	return nil
}

func prepareServiceApplyDelivery(t *testing.T, a *applyReadBackDouble) (*world, *client, string, map[string]any) {
	t.Helper()
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	registry := adapters.NewRegistry(a)
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	binding := w.bindKind(fortios.KindAdminServerCert, nil, nil)
	body := map[string]any{"bindingId": binding, "versionNumber": 1}
	preview := c.must(200, "POST", path+"/preview", body)
	body["lossyRollbackAcknowledgements"] = preview["lossyRollbackAcknowledgements"]
	return w, c, path, body
}

func TestServiceApplyUnknownBlocksNewDelivery(t *testing.T) {
	a := &applyReadBackDouble{
		atomicApplyDouble: atomicApplyDouble{Adapter: fortios.New(), selected: "original", applied: "original"},
		loseApply:         1,
	}
	w, c, path, body := prepareServiceApplyDelivery(t, a)
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	first := w.deploymentFor(w.consumerID)
	if first.FailureCode != "service_apply_unknown" || a.applied == a.selected || a.applies != 1 {
		t.Fatalf("the restart did not park without taking effect: %s (%d applies)", first.FailureCode, a.applies)
	}
	previewBody := map[string]any{"bindingId": body["bindingId"], "versionNumber": 1}
	for route, request := range map[string]map[string]any{"redeploy": body, "preview": previewBody} {
		refusal := c.must(409, "POST", path+"/"+route, request)
		if msg, _ := refusal["error"].(string); !strings.Contains(msg, first.JobID) {
			t.Fatalf("%s did not tell the operator which job to resolve: %v", route, refusal)
		}
	}
	rollback := c.must(409, "POST", path+"/rollback", map[string]any{"bindingId": body["bindingId"]})
	if msg, _ := rollback["error"].(string); !strings.Contains(msg, first.JobID) {
		t.Fatalf("rollback did not tell the operator which job to resolve: %v", rollback)
	}
	if got := w.deploymentFor(w.consumerID).ID; got != first.ID {
		t.Fatalf("refused delivery still created a newer deployment %s", got)
	}
	retry := map[string]any{"applyIntent": first.FailureEvidence["applyIntent"], "applyResolution": "restart_again"}
	c.must(202, "POST", "/api/v1/jobs/"+first.JobID+"/retry", retry)
	// An authorized restart still needs to run. Keep competing work out until it finishes.
	c.must(409, "POST", path+"/redeploy", body)
	w.drive()
	if a.applies != 2 || a.applied != a.selected {
		t.Fatalf("the original job did not finish its authorized restart: %d applies", a.applies)
	}
	c.must(200, "POST", path+"/preview", previewBody)
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	if newer := w.deploymentFor(w.consumerID); newer.ID == first.ID || newer.State != "succeeded" || a.applies != 2 {
		t.Fatalf("delivery after resolution = %s/%s, %d applies", newer.ID, newer.State, a.applies)
	}
}

func TestServiceApplyUnknownBlocksQueuedDeliveryPlan(t *testing.T) {
	a := &applyReadBackDouble{
		atomicApplyDouble: atomicApplyDouble{Adapter: fortios.New(), selected: "original", applied: "original"},
		loseApply:         1,
	}
	w, c, path, body := prepareServiceApplyDelivery(t, a)
	c.must(202, "POST", path+"/redeploy", body)
	first := w.deploymentFor(w.consumerID)
	w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
		return kind == "deploy" && step == "apply" && point == engine.AfterIntent
	}
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("did not interrupt the original delivery before the device restart: %v", err)
	}
	w.app.Engine.Crash = nil
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	first, err := store.GetDeployment(w.ctx, w.app.DB.SQL(), first.ID)
	if err != nil || first.FailureCode != "service_apply_unknown" {
		t.Fatalf("original delivery did not park on its restart: %v (%v)\n%s", first.FailureCode, err, w.jobs())
	}
	blocked := w.deploymentFor(w.consumerID)
	if blocked.ID == first.ID || blocked.FailureCode != "service_apply_blocked" || blocked.FailureEvidence["jobId"] != first.JobID || a.plans != 2 || a.applies != 1 {
		t.Fatalf("queued delivery reached planning or apply despite the earlier intent: %+v (%d plans, %d applies)", blocked, a.plans, a.applies)
	}
	// An authorized restart can fail before sending the request. The job still
	// owns the reservation even if the latest error has a different cause.
	a.captureError = remote.Errorf(remote.Terminal, "cannot collect service status")
	c.must(202, "POST", "/api/v1/jobs/"+first.JobID+"/retry",
		map[string]any{"applyIntent": first.FailureEvidence["applyIntent"], "applyResolution": "restart_again"})
	w.drive()
	job, err := w.app.Engine.Job(w.ctx, first.JobID)
	if err != nil || job.CauseCode != "device_refused" || a.applies != 1 {
		t.Fatalf("restart was attempted without the preflight: %s (%d applies, %v)", job.CauseCode, a.applies, err)
	}
	a.captureError = nil
	c.must(202, "POST", "/api/v1/jobs/"+first.JobID+"/retry", nil)
	w.drive()
	if a.applies != 2 || a.applied != a.selected {
		t.Fatalf("the earlier job could not finish: %d applies", a.applies)
	}
}

func TestServiceApplyUnknownBlocksPlannedDelivery(t *testing.T) {
	for _, tt := range []struct {
		name, step       string
		point            engine.CrashPoint
		changedSelection bool
		wantCalls        int
	}{
		{name: "plan", step: "plan", point: engine.BeforeOutcome, changedSelection: true, wantCalls: 1},
		{name: "apply", step: "apply", point: engine.AfterIntent, wantCalls: 1},
		{name: "verify_after_apply", step: "apply", point: engine.BeforeOutcome, changedSelection: true, wantCalls: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := &applyReadBackDouble{atomicApplyDouble: atomicApplyDouble{Adapter: fortios.New(), selected: "original", applied: "original"}}
			w, c, path, body := prepareServiceApplyDelivery(t, a)
			c.must(202, "POST", path+"/redeploy", body)
			w.drive()
			first := w.deploymentFor(w.consumerID)
			if tt.changedSelection {
				a.selected, a.applied = "changed-outside-vernimp", "changed-outside-vernimp"
				preview := c.must(200, "POST", path+"/preview", map[string]any{"bindingId": body["bindingId"], "versionNumber": 1})
				body["lossyRollbackAcknowledgements"] = preview["lossyRollbackAcknowledgements"]
			}
			// Simulate reconciliation encountering a competing record at this
			// boundary. The apply case lands after the engine's step gate.
			injected := false
			w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
				if kind == "deploy" && step == tt.step && point == tt.point && !injected {
					_, err := w.app.DB.SQL().ExecContext(w.ctx, `INSERT INTO service_apply_journal
						(intent_id,job_id,binding_id,selection,state,intended_ms) VALUES (?,?,?,?,'intended',?)`,
						"competing-intent", first.JobID, body["bindingId"], first.ObjectName, store.Ms(w.clk.Now()))
					if err != nil {
						t.Fatal(err)
					}
					if tt.point == engine.AfterIntent {
						a.applied = "changed-outside-vernimp"
					}
					injected = true
				}
				return false
			}
			c.must(202, "POST", path+"/redeploy", body)
			w.drive()
			dep := w.deploymentFor(w.consumerID)
			if !injected || dep.FailureCode != "service_apply_blocked" || dep.FailureEvidence["jobId"] != first.JobID || dep.RollbackJobID != "" ||
				a.checks != tt.wantCalls || a.applies != tt.wantCalls || a.uploads != tt.wantCalls {
				t.Fatalf("competing apply did not block the delivery: %s (%d apply checks, %d applies, %d uploads)", dep.FailureCode, a.checks, a.applies, a.uploads)
			}
		})
	}
}

func TestServiceApplyUnknownKeepsAlreadySelectedBindingPaired(t *testing.T) {
	a := &applyReadBackDouble{
		atomicApplyDouble: atomicApplyDouble{Adapter: fortios.New(), selected: "original", applied: "original"},
		loseApply:         2,
	}
	w, c, path, body := prepareServiceApplyDelivery(t, a)
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	a.applied = "original"
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	if dep.FailureCode != "service_apply_unknown" || a.applies != 2 || a.uploads != 1 {
		t.Fatalf("restart-only delivery did not park without another upload: %s (%d applies, %d uploads)", dep.FailureCode, a.applies, a.uploads)
	}
	c.must(409, "DELETE", path+"/bindings/"+body["bindingId"].(string), nil)
	c.must(202, "POST", "/api/v1/jobs/"+dep.JobID+"/retry",
		map[string]any{"applyIntent": dep.FailureEvidence["applyIntent"], "applyResolution": "restart_again"})
	w.drive()
	if got := w.deploymentFor(w.consumerID).State; got != "succeeded" || a.applies != 3 || a.uploads != 1 || a.applied != a.selected {
		t.Fatalf("the restart-only delivery could not finish: %s (%d applies, %d uploads)", got, a.applies, a.uploads)
	}
	c.must(204, "DELETE", path+"/bindings/"+body["bindingId"].(string), nil)
}

func TestServiceApplyReadsBackAlreadySelectedCertificate(t *testing.T) {
	for _, omitReplacement := range []bool{false, true} {
		name := "same replacement"
		if omitReplacement {
			name = "empty replacement"
		}
		t.Run(name, func(t *testing.T) {
			a := &applyReadBackDouble{
				atomicApplyDouble: atomicApplyDouble{Adapter: fortios.New(), selected: "original", applied: "original"},
				omitReplacement:   omitReplacement,
			}
			w, c, path, body := prepareServiceApplyDelivery(t, a)
			c.must(202, "POST", path+"/redeploy", body)
			w.drive()
			if a.checks != 1 || a.applies != 1 || a.uploads != 1 {
				t.Fatalf("first delivery: %d apply checks, %d applies, %d uploads", a.checks, a.applies, a.uploads)
			}
			c.must(202, "POST", path+"/redeploy", body)
			w.drive()
			if newer := w.deploymentFor(w.consumerID); newer.State != "succeeded" || a.checks != 2 || a.applies != 1 || a.uploads != 1 {
				t.Fatalf("same certificate: %s (%d apply checks, %d applies, %d uploads)", newer.State, a.checks, a.applies, a.uploads)
			}
			// The selection still matches, but the service now reports a different certificate.
			a.applied = "original"
			c.must(202, "POST", path+"/redeploy", body)
			w.drive()
			if newer := w.deploymentFor(w.consumerID); newer.State != "succeeded" || a.checks != 3 || a.applies != 2 || a.uploads != 1 || a.applied != a.selected {
				t.Fatalf("same selection was mistaken for applied: %s (%d apply checks, %d applies, %d uploads)", newer.State, a.checks, a.applies, a.uploads)
			}
		})
	}
}
