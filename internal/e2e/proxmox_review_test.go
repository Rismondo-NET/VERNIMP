package e2e_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/entra"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/proxmox"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/graphdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/proxmoxdouble"
)

type twoPlaceReviewAdapter struct {
	adapters.Adapter
	selected    map[string]string
	uploads     []adapters.Change
	afterUpload func()
	reported    string
}

func (a *twoPlaceReviewAdapter) Manifest() adapters.Manifest {
	m := a.Adapter.Manifest()
	m.BindingKinds = []adapters.BindingKind{{Kind: fortios.KindAdminServerCert, EndpointOptional: true}, {Kind: fortios.KindAuthCert, EndpointOptional: true}}
	m.Capabilities.LossyRollbackNotice = "Recover the previous certificate and key from your backup."
	return m
}

func (a *twoPlaceReviewAdapter) Stage(_ context.Context, _ adapters.Target, req adapters.Request) (string, error) {
	return req.Fingerprint, nil
}

func (a *twoPlaceReviewAdapter) Plan(_ context.Context, _ adapters.Target, req adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	plan := adapters.Plan{ObjectName: req.Fingerprint}
	for _, b := range bindings {
		current := a.selected[b.Key()]
		plan.Places = append(plan.Places, adapters.Place{Key: b.Key(), Current: []string{current}, Replaces: current})
	}
	return plan, nil
}

func (a *twoPlaceReviewAdapter) Upload(_ context.Context, _ adapters.Target, b adapters.Binding, c adapters.Change, _ adapters.Request) error {
	a.uploads = append(a.uploads, c)
	a.selected[b.Key()] = c.To
	if a.afterUpload != nil {
		a.afterUpload()
	}
	return nil
}

func (a *twoPlaceReviewAdapter) ReadBack(_ context.Context, _ adapters.Target, _ string, bindings []adapters.Binding) (adapters.State, error) {
	st := adapters.State{Bindings: map[string][]string{}, Fingerprints: map[string]string{}}
	for _, b := range bindings {
		st.Bindings[b.Key()] = []string{a.selected[b.Key()]}
		if a.reported != "" && slices.ContainsFunc(a.uploads, func(c adapters.Change) bool { return c.To == a.selected[b.Key()] }) {
			st.Fingerprints[b.Key()] = a.reported
		}
	}
	return st, nil
}

func pairTwoPlaceReviewAdapter(w *world, a *twoPlaceReviewAdapter) {
	w.t.Helper()
	registry := adapters.NewRegistry(a)
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	w.bindingID = w.bindKind(fortios.KindAdminServerCert, nil, nil)
	w.bindKind(fortios.KindAuthCert, nil, nil)
}

func TestProxmoxCoreStaleSecondAcknowledgementPreventsFirstUpload(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	a := &twoPlaceReviewAdapter{Adapter: fortios.New(), selected: map[string]string{
		fortios.KindAdminServerCert: "first-original", fortios.KindAuthCert: "second-original",
	}}
	pairTwoPlaceReviewAdapter(w, a)
	c := w.admin()
	body := approveProxmoxPlan(w, c, 1)
	if len(body["lossyRollbackAcknowledgements"].(map[string]any)) != 2 {
		t.Fatal("preview did not return both rollback acknowledgements")
	}
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", body)
	w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
		return kind == deploy.Kind && step == "bind" && point == engine.AfterIntent
	}
	if err := w.app.Engine.RunDue(w.ctx); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("did not pause between planning and uploading: %v", err)
	}
	w.app.Engine.Crash = nil
	a.selected[fortios.KindAuthCert] = "second-changed-after-plan"
	driveEntraJobs(w)
	dep := w.deploymentFor(w.consumerID)
	if len(a.uploads) != 0 || dep.State != deploy.StateNeedsAttention || dep.FailureCode != "lossy_rollback_acknowledgement_required" {
		t.Fatalf("the stale second place allowed a write: %d uploads, %s/%s", len(a.uploads), dep.State, dep.FailureCode)
	}
}

func TestProxmoxCoreLateStaleAcknowledgementCompensatesEarlierUpload(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.setPolicy(true)
	w.issue()
	w.drive()
	previous := w.fingerprint()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	a := &twoPlaceReviewAdapter{Adapter: fortios.New(), selected: map[string]string{
		fortios.KindAdminServerCert: previous, fortios.KindAuthCert: "second-original",
	}}
	a.afterUpload = func() {
		a.selected[fortios.KindAuthCert] = "second-changed-during-upload"
		if len(a.uploads) == 2 {
			a.reported = strings.Repeat("c", 64)
		}
	}
	pairTwoPlaceReviewAdapter(w, a)
	c := w.admin()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w, c, 2))
	driveEntraJobs(w)
	dep := w.deploymentFor(w.consumerID)
	if len(a.uploads) != 2 || dep.State != deploy.StateRolledBack || a.selected[fortios.KindAdminServerCert] != previous {
		t.Fatalf("a stale acknowledgement bypassed compensation: %d uploads, %s/%s\n%s", len(a.uploads), dep.State, dep.FailureCode, w.jobs())
	}
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
	if err != nil || len(places) != 2 || places[0].ConfiguredFP != a.reported {
		t.Fatalf("rollback read-back fingerprint replaced by inferred value: %v, %v", places, err)
	}
}

type wrongFactoryPin struct{ *proxmox.VE }

func (a wrongFactoryPin) Plan(ctx context.Context, t adapters.Target, req adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	plan, err := a.VE.Plan(ctx, t, req, bindings)
	if err == nil && plan.Places[0].Factory != nil {
		plan.Places[0].Factory.SPKI = strings.Repeat("b", 64)
	}
	return plan, err
}

func TestProxmoxFactorySPKIMustMatchDER(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.setPolicy(true)
	w.issue()
	w.drive()
	d := proxmoxdouble.Start(t, w.clk, proxmoxdouble.VE)
	d.SetForeign(t)
	pairProxmox(w, d, wrongFactoryPin{proxmox.NewVE()}, store.EnvLab)
	c := w.admin()
	body := approveProxmoxPlan(w, c, 1)
	d.SetFaults(proxmoxdouble.Faults{ServePrevious: true})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", body)
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	if dep.State != deploy.StateNeedsAttention || dep.FailureCode != "rollback_previous_not_retained" ||
		dep.RollbackJobID != "" || d.Counts().Deletes != 0 || slices.Contains(w.connection().Pins, strings.Repeat("b", 64)) {
		t.Fatalf("rollback trusted a pin inconsistent with the factory certificate\n%s", w.jobs())
	}
}

type alteredEntraEndpoint struct {
	*entra.Adapter
	alter func(*adapters.Endpoint)
}

func (a alteredEntraEndpoint) Plan(ctx context.Context, t adapters.Target, req adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	plan, err := a.Adapter.Plan(ctx, t, req, bindings)
	if err == nil {
		a.alter(plan.Places[0].Endpoint)
	}
	return plan, err
}

func TestEntraRejectsInvalidDerivedPublicEndpointDuringPlanning(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*adapters.Endpoint)
	}{
		{"port", func(ep *adapters.Endpoint) { ep.Port = 8443 }},
		{"SNI", func(ep *adapters.Endpoint) { ep.SNI = "another.example.test" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, c, d, _, consumer := entraDeliveryFixture(t, graphdouble.Options{}, 0)
			registry := adapters.NewRegistry(fortios.New(), alteredEntraEndpoint{entra.New(), tc.alter})
			w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
			submitEntraDelivery(w, c, consumer)
			driveEntraJobs(w)
			dep := w.deploymentFor(consumer)
			attempts, _, _, _ := d.Counts()
			if attempts != 0 || !strings.Contains(dep.LastError, "exact HTTPS verification endpoint") {
				t.Fatalf("planning accepted an invalid derived public %s\n%s", tc.name, w.jobs())
			}
		})
	}
}

func TestProxmoxCoreKeepsFingerprintReportedByAtomicReadBack(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	a := &twoPlaceReviewAdapter{Adapter: fortios.New(), selected: map[string]string{
		fortios.KindAdminServerCert: "first-original", fortios.KindAuthCert: "second-original",
	}, reported: strings.Repeat("c", 64)}
	pairTwoPlaceReviewAdapter(w, a)
	c := w.admin()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w, c, 1))
	driveEntraJobs(w)
	dep := w.deploymentFor(w.consumerID)
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
	if err != nil || len(places) != 2 || places[0].ConfiguredFP != a.reported || places[1].ConfiguredFP != a.reported {
		t.Fatalf("atomic read-back fingerprint replaced by inferred value: %v, %v", places, err)
	}
}
