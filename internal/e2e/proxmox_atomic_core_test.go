package e2e_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The management identity comes from the existing TLS double. Selection and
// apply are independent here so a lost response can interrupt either step.
type atomicApplyDouble struct {
	adapters.Adapter
	selected, applied string
	uploads, applies  int
}

func (a *atomicApplyDouble) Manifest() adapters.Manifest {
	m := a.Adapter.Manifest()
	m.BindingKinds = []adapters.BindingKind{{Kind: fortios.KindAdminServerCert, ReadBackOnly: true}}
	m.Capabilities.LossyRollbackNotice = "Recover the previous certificate and key from your backup."
	return m
}

func (a *atomicApplyDouble) Stage(_ context.Context, _ adapters.Target, req adapters.Request) (string, error) {
	return req.Fingerprint, nil
}

func (a *atomicApplyDouble) Plan(_ context.Context, _ adapters.Target, req adapters.Request, b []adapters.Binding) (adapters.Plan, error) {
	return adapters.Plan{ObjectName: req.Fingerprint, Places: []adapters.Place{
		{Key: b[0].Key(), Current: []string{a.selected}, Replaces: a.selected},
	}}, nil
}

func (a *atomicApplyDouble) Upload(_ context.Context, t adapters.Target, _ adapters.Binding, c adapters.Change, _ adapters.Request) error {
	if t.Sleep == nil {
		return remote.Errorf(remote.Terminal, "the guarded target has no injected sleep")
	}
	a.uploads++
	a.selected = c.To
	return remote.Errorf(remote.Unknown, "the upload response was lost")
}

func (a *atomicApplyDouble) ReadBack(_ context.Context, _ adapters.Target, _ string, b []adapters.Binding) (adapters.State, error) {
	return adapters.State{Bindings: map[string][]string{b[0].Key(): {a.selected}}}, nil
}

func (a *atomicApplyDouble) Applied(_ context.Context, _ adapters.Target, _ adapters.Binding, c adapters.Change) (bool, error) {
	return a.applied == c.To, nil
}

func (a *atomicApplyDouble) Apply(_ context.Context, _ adapters.Target, _ adapters.Binding, c adapters.Change) error {
	a.applies++
	a.applied = c.To
	return remote.Errorf(remote.Unknown, "the apply response was lost")
}

func TestAtomicApplyReconcilesAndKeepsUnprobedBindingBound(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	a := &atomicApplyDouble{Adapter: fortios.New(), selected: "original", applied: "original"}
	registry := adapters.NewRegistry(a)
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	binding := map[string]any{"certificateId": w.certID, "kind": fortios.KindAdminServerCert,
		"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.Port}}}
	w.approvePair(c, w.certID, w.consumerID, fortios.KindAdminServerCert, nil)
	c.must(400, "POST", path+"/bindings", binding)
	w.bindingID = w.bindKind(fortios.KindAdminServerCert, nil, nil)
	body := map[string]any{"bindingId": w.bindingID}

	c.must(202, "POST", path+"/deploy", body)
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	if dep.State != "needs_attention" || a.uploads != 0 || a.applies != 0 {
		t.Fatalf("delivery without acknowledgement reached the target: %s (%d uploads, %d applies)", dep.State, a.uploads, a.applies)
	}
	preview := c.must(200, "POST", path+"/preview", body)
	ack, _ := preview["lossyRollbackAcknowledgements"].(map[string]any)
	if ack[w.bindingID] == nil {
		t.Fatal("preview has no acknowledgement for losing the previous certificate")
	}
	body["lossyRollbackAcknowledgements"] = ack
	a.selected, a.applied = "changed-outside-vernimp", "changed-outside-vernimp"
	c.must(202, "POST", path+"/deploy", body)
	w.drive()
	if dep := w.deploymentFor(w.consumerID); dep.State != "needs_attention" || a.uploads != 0 {
		t.Fatalf("stale acknowledgement authorized a write: %s (%d uploads)", dep.State, a.uploads)
	}
	preview = c.must(200, "POST", path+"/preview", map[string]any{"bindingId": w.bindingID})
	body["lossyRollbackAcknowledgements"] = preview["lossyRollbackAcknowledgements"]
	c.must(202, "POST", path+"/deploy", body)
	w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
		return kind == "deploy" && step == "bind" && point == engine.AfterIntent
	}
	if err := w.app.Engine.RunDue(w.ctx); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("did not pause between planning and uploading: %v", err)
	}
	w.app.Engine.Crash = nil
	a.selected = "changed-after-plan"
	w.drive()
	if dep := w.deploymentFor(w.consumerID); dep.State != "needs_attention" || a.uploads != 0 {
		t.Fatalf("selection changed after plan but the receipt was accepted: %s (%d uploads)", dep.State, a.uploads)
	}
	preview = c.must(200, "POST", path+"/preview", map[string]any{"bindingId": w.bindingID})
	body["lossyRollbackAcknowledgements"] = preview["lossyRollbackAcknowledgements"]
	c.must(202, "POST", path+"/deploy", body)
	w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
		return kind == "deploy" && step == "bind" && point == engine.BeforeOutcome
	}
	if err := w.app.Engine.RunDue(w.ctx); !errors.Is(err, engine.ErrCrashed) || a.uploads != 1 || a.applies != 0 {
		t.Fatalf("did not interrupt after the upload and before apply: %v (%d uploads, %d applies)", err, a.uploads, a.applies)
	}
	w.app.Engine.Crash = nil
	w.drive()
	dep = w.deploymentFor(w.consumerID)
	if dep.Stage != "bound" || dep.State != "succeeded" || !dep.Verified.IsZero() || a.uploads != 1 || a.applies != 1 {
		t.Fatalf("apply and reconciliation: %s/%s (%d uploads, %d applies)\n%s", dep.State, dep.Stage, a.uploads, a.applies, w.jobs())
	}
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
	if err != nil || len(places) != 1 || places[0].State != store.BindBound || places[0].ConfiguredFP != dep.ObjectName {
		t.Fatalf("binding should show confirmed selection only: %v (%v)", places, err)
	}
	steps, err := w.app.Engine.Steps(w.ctx, dep.JobID)
	if err != nil || !slices.ContainsFunc(steps, func(s engine.StepRecord) bool {
		return s.Name == "apply" && !s.Intent.IsZero() && !s.Finished.IsZero()
	}) {
		t.Fatalf("apply did not have its own intent and outcome: %v (%v)", steps, err)
	}
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	if err != nil || !slices.ContainsFunc(rows, func(r audit.Row) bool {
		return r.Action == "deployment.lossy_rollback_acknowledged" && r.ObjectID == dep.ID
	}) {
		t.Fatal("the accepted acknowledgement was not audited")
	}
}
