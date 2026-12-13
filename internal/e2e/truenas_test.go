package e2e_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/builtin"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/truenasdouble"
)

const trueNASCoreType = "truenas-core"

// pairTrueNAS connects the double through the registered adapter
// and binds the managed certificate to its web UI (no params; the endpoint is
// the connection target).
func pairTrueNAS(w *world, d *truenasdouble.Double, adapter string) {
	w.t.Helper()
	a, err := builtin.Registry().Get(adapter)
	if err != nil {
		w.t.Fatalf("%s adapter is not registered: %v", adapter, err)
	}
	m := a.Manifest()
	kind, ok := m.BindingKind("web_ui")
	if !ok || len(kind.Params) != 0 || !kind.EndpointFromTarget {
		w.t.Fatalf("%s must offer web_ui without params, endpoint from target: %+v", adapter, m.BindingKinds)
	}
	registry := adapters.NewRegistry(fortios.New(), a)
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	c := w.admin()
	w.connID = id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "TrueNAS double", "adapter": adapter, "environment": store.EnvLab, "host": d.Host, "port": d.Port,
		"pins": []string{d.CurrentPin()}, "token": d.Credential, "allowLoopback": true,
	}))
	w.consumerID = id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "TrueNAS web UI", "adapter": adapter, "connectionProfileId": w.connID, "environment": store.EnvLab,
	}))
	params := map[string]string{}
	w.approvePair(c, w.certID, w.consumerID, kind.Kind, params)
	w.bindingID = id(w, c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{
		"certificateId": w.certID, "kind": kind.Kind, "params": params,
	}))
}

func trueNASWorld(t *testing.T, adapter string, autoRollback bool) (*world, *truenasdouble.Double) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.setPolicy(autoRollback)
	w.issue()
	w.drive()
	d := truenasdouble.Start(t, w.clk)
	pairTrueNAS(w, d, adapter)
	return w, d
}

func TestTrueNASSCALEReconcilesLostReplies(t *testing.T) {
	w, d := trueNASWorld(t, "truenas", false)
	c := w.admin()
	d.SetFaults(truenasdouble.Faults{LostImport: true, LostSelection: true, LostRestart: true})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w, c, 1))
	w.drive()
	n := d.Counts()
	dep := w.deploymentFor(w.consumerID)
	if dep.Stage != "verified" || n.Imports != 1 || n.Selects != 1 || n.Restarts != 1 || d.CurrentFingerprint() == d.FactoryFingerprint() || !slices.Equal(w.connection().Pins, []string{d.CurrentPin()}) {
		t.Fatalf("read-back did not settle the three writes: %s/%s %+v\n%s", dep.Stage, dep.State, n, w.jobs())
	}
}

func TestTrueNASCoreDelivery(t *testing.T) {
	w, d := trueNASWorld(t, trueNASCoreType, false)
	c := w.admin()
	body := approveProxmoxPlan(w, c, 1)
	d.SetFaults(truenasdouble.Faults{Outage: 6 * time.Second})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", body)
	w.drive()

	dep := w.deploymentFor(w.consumerID)
	fp := w.fingerprint()
	if dep.Stage != "verified" || dep.State != deploy.StateSucceeded || d.CurrentFingerprint() != fp {
		t.Fatalf("delivery ended %s/%s\n%s", dep.Stage, dep.State, w.jobs())
	}
	if d.SelectedID() == 1 || d.CertificateCount() != 2 {
		t.Fatalf("web UI selection did not move to the imported certificate: id=%d count=%d", d.SelectedID(), d.CertificateCount())
	}
	if n := d.Counts(); n.Imports != 1 || n.Selects != 1 || n.Restarts != 1 || n.Outages == 0 {
		t.Fatalf("expected one import, selection and UI restart across the outage: %+v", n)
	}
	obs, err := store.ListObservations(w.ctx, w.app.DB.SQL(), dep.ID)
	if err != nil || !slices.ContainsFunc(obs, func(o store.Observation) bool {
		return o.Purpose == "deploy" && o.FingerprintMatch && o.Port == d.Port && o.ServedLeafFP == fp
	}) {
		t.Fatalf("verified without a live probe of the web UI port: %v", err)
	}
	if conn := w.connection(); !slices.Equal(conn.Pins, []string{d.CurrentPin()}) {
		t.Fatal("API pin did not follow the certificate now served by the web UI")
	}
	if strings.Contains(w.answers.String(), d.Credential) || strings.Contains(w.logs.String(), d.Credential) {
		t.Fatal("TrueNAS API key appeared in API answers or logs")
	}
	if strings.Contains(w.answers.String(), "PRIVATE KEY") || strings.Contains(w.logs.String(), "PRIVATE KEY") {
		t.Fatal("private key material appeared in API answers or logs")
	}

	// A repeated delivery of the same version reconciles from read-back and
	// does not import a second copy.
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w, c, 1))
	w.drive()
	if dep := w.deploymentFor(w.consumerID); dep.Stage != "verified" || d.Counts().Imports != 1 || d.CertificateCount() != 2 {
		t.Fatalf("redeploy reimported or failed: %s/%s %+v\n%s", dep.Stage, dep.State, d.Counts(), w.jobs())
	}
}

func TestTrueNASCoreRollbackAfterProbeMismatch(t *testing.T) {
	w, d := trueNASWorld(t, trueNASCoreType, true)
	c := w.admin()
	body := approveProxmoxPlan(w, c, 1)
	d.SetFaults(truenasdouble.Faults{KeepServing: true, Outage: 2 * time.Second})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", body)
	w.drive()

	dep := w.deploymentFor(w.consumerID)
	if dep.State != deploy.StateRolledBack || d.SelectedID() != 1 || d.CurrentFingerprint() != d.FactoryFingerprint() {
		t.Fatalf("rollback to the previous web UI certificate was not observed: state=%s selected=%d\n%s",
			dep.State, d.SelectedID(), w.jobs())
	}
	// KeepServing left the original leaf active. Re-selecting its ID is
	// necessary, but TLS confirms that another restart would be redundant.
	if n := d.Counts(); n.Imports != 1 || n.Selects != 2 || n.Restarts != 1 {
		t.Fatalf("rollback must reselect the previous id without a second restart or import: %+v", n)
	}
	obs, err := store.ListObservations(w.ctx, w.app.DB.SQL(), dep.ID)
	if err != nil || !slices.ContainsFunc(obs, func(o store.Observation) bool {
		return o.Purpose == "rollback" && o.FingerprintMatch && o.ServedLeafFP == d.FactoryFingerprint()
	}) {
		t.Fatal("rollback was not verified on the wire")
	}
	if !slices.Contains(w.connection().Pins, d.FactoryPin()) {
		t.Fatal("API pin no longer accepts the certificate the web UI serves after rollback")
	}
}
