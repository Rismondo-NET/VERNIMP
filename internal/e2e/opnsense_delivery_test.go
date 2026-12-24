package e2e_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/opnsense"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/opnsensedouble"
)

func TestOPNsenseInventoryUsesOnlyScopedSearchAndDiscardsPrivateFields(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	d := opnsensedouble.Start(t, w.clk)
	networkTarget(w, opnsense.New(), d.Port, d.Credential, d.Pin, "lab")
	d.SetFaults(opnsensedouble.Faults{KeyCanary: true, Unreadable: opnsense.KindCaddy})
	binding := w.bindKind(opnsense.KindOpenVPN, map[string]string{opnsense.ParamUUID: opnsensedouble.UUID(opnsense.KindOpenVPN)}, nil)
	versions, err := store.ListVersions(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil || len(versions) != 1 {
		t.Fatalf("fixture versions = %d (%v)", len(versions), err)
	}
	p, err := w.app.Deployer.Preview(w.ctx, "system", w.consumerID, versions[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Inventory.Places) != 4 || len(p.Inventory.Objects) != 1 || p.Inventory.Objects[0].Fingerprint != d.FactoryFP {
		t.Fatal("inventory did not report all discovered places and the one referenced certificate")
	}
	for _, place := range p.Inventory.Places {
		if place.Name != "portal.example.test" {
			t.Errorf("%s is shown as %q and not by the name in OPNsense", place.Binding, place.Name)
		}
		if strings.HasPrefix(place.Binding, "caddy?") {
			if place.Cause == nil {
				t.Error("unreadable place has no cause")
			}
		} else if place.Cause != nil || place.Thumbprint != d.FactoryFP || len(p.Inventory.Bindings[place.Binding]) != 1 {
			t.Errorf("readable place has no selection: %s", place.Binding)
		}
	}
	if n := d.Count("GET /api/trust/cert/search"); n != 3 || d.Count("GET /api/trust/cert/get/f0000000-aaaa-4000-8000-000000000001") != 0 {
		t.Fatalf("expected stage, inventory, and plan to use scoped searches, got %d searches", n)
	}
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	api := c.must(200, "POST", path+"/preview", map[string]any{"bindingId": binding})
	d.SetFaults(opnsensedouble.Faults{KeyCanary: true, LoseApply: true})
	c.must(202, "POST", path+"/redeploy", map[string]any{"bindingId": binding, "versionNumber": 1})
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	if dep.FailureCode != "service_apply_unknown" {
		t.Fatalf("expected the lost apply to create a cause with evidence, got %s", dep.FailureCode)
	}
	job, err := w.app.Engine.Job(w.ctx, dep.JobID)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := json.Marshal([]any{p.Inventory, p.Plan, api, dep, job, w.deployment(), rows})
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{opnsensedouble.KeyCanary, base64.StdEncoding.EncodeToString([]byte(opnsensedouble.KeyCanary)), `"prv_payload"`, `"prv"`} {
		if strings.Contains(string(observed), private) || strings.Contains(w.logs.String(), private) {
			t.Fatal("an OPNsense private field escaped the search response")
		}
	}
	if !strings.Contains(string(observed), `"key_status":"not read"`) {
		t.Fatal("inventory did not describe the unchecked key")
	}
	changes := strings.Join(p.Plan.Changes, " ")
	if !strings.Contains(changes, "system trust") || !strings.Contains(changes, "every OpenVPN instance") {
		t.Fatalf("preview omitted the global effects: %v", p.Plan.Changes)
	}
}

func networkTarget(w *world, adapter adapters.Adapter, port int, token, pin, environment string) {
	w.t.Helper()
	registry := adapters.NewRegistry(fortios.New(), adapter)
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	c := w.admin()
	w.connID = id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "network API double", "adapter": adapter.Manifest().Type, "host": "127.0.0.1", "port": port,
		"environment": "lab", "allowLoopback": true, "pins": []string{pin}, "token": token,
	}))
	w.consumerID = id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "network API consumer", "adapter": adapter.Manifest().Type, "connectionProfileId": w.connID,
	}))
	if environment == "production" {
		w.markLegacyConsumerProduction(w.consumerID)
	}
}

func TestOPNsenseDeliversEverySupportedKindAndResolvesUnknownImport(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	d := opnsensedouble.Start(t, w.clk)
	networkTarget(w, opnsense.New(), d.Port, d.Credential, d.Pin, "lab")
	d.SetFaults(opnsensedouble.Faults{LoseImport: true, ApplyOutage: true})
	kinds := []string{opnsense.KindCaptivePortal, opnsense.KindOpenVPN, opnsense.KindHAProxy, opnsense.KindCaddy}
	for _, kind := range kinds {
		var endpoints []endpoint
		if port := d.ServicePorts[kind]; port != 0 {
			endpoints = []endpoint{{port, opnsensedouble.DNSName}}
		}
		w.bindKind(kind, map[string]string{opnsense.ParamUUID: opnsensedouble.UUID(kind)}, endpoints)
	}
	w.issue()
	w.drive()
	fp := w.fingerprint()
	dep := w.deployment()
	w.expect(dep, "state", "succeeded")
	states := w.places(dep)
	for _, kind := range kinds {
		if got := d.Selection(kind); got != fp[:13] {
			t.Errorf("%s selected %s, expected %s\n%s", kind, got, fp[:13], w.jobs())
		}
		if kind == opnsense.KindOpenVPN {
			w.expect(states[kind], "state", "bound")
			w.expect(states[kind], "verifiable", false)
		} else {
			w.expect(states[kind], "state", "verified")
			if wire := w.probe(d.ServicePorts[kind]); wire.ServedLeafFingerprint != fp || wire.PresentedCerts != 2 {
				t.Errorf("%s did not serve the delivered leaf and intermediate: %+v", kind, wire)
			}
		}
	}
	if got := d.Count("POST /api/trust/cert/add"); got != 1 {
		t.Errorf("unknown import was not reconciled from read-back: %d writes", got)
	}
	if got := d.Count("POST /api/trust/ca/add"); got != 1 {
		t.Errorf("intermediate imports = %d, want 1", got)
	}
	if strings.Contains(w.logs.String(), d.Credential) {
		t.Fatal("management credential reached the logs")
	}
}

func TestOPNsenseRejectsAuthenticationWithoutWrites(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	d := opnsensedouble.Start(t, w.clk)
	networkTarget(w, opnsense.New(), d.Port, d.Credential, d.Pin, "lab")
	d.SetFaults(opnsensedouble.Faults{RefuseAuth: true})
	w.bindKind(opnsense.KindCaddy, map[string]string{opnsense.ParamUUID: opnsensedouble.UUID(opnsense.KindCaddy)},
		[]endpoint{{d.ServicePorts[opnsense.KindCaddy], opnsensedouble.DNSName}})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "needs_attention")
	if d.Count("POST /api/trust/cert/add") != 0 {
		t.Fatal("failed authentication reached import")
	}
}

func TestOPNsenseRedeployAppliesAlreadySelectedCertificate(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	d := opnsensedouble.Start(t, w.clk)
	networkTarget(w, opnsense.New(), d.Port, d.Credential, d.Pin, "lab")
	binding := w.bindKind(opnsense.KindOpenVPN, map[string]string{opnsense.ParamUUID: opnsensedouble.UUID(opnsense.KindOpenVPN)}, nil)
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	d.ServeFactory(opnsense.KindOpenVPN)
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	body := map[string]any{"bindingId": binding, "versionNumber": 1}
	preview := c.must(200, "POST", path+"/preview", body)
	if preview["change"] != nil {
		t.Fatal("preview reported a replacement for the existing selection")
	}
	c.must(202, "POST", path+"/redeploy", body)
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	if d.Serving(opnsense.KindOpenVPN) != w.fingerprint()[:13] || d.Count("POST /api/openvpn/service/reconfigure") != 2 || d.Count("POST /api/trust/cert/add") != 1 {
		t.Fatal("redeploy did not reload the existing selection without reimport")
	}
}

func TestOPNsenseProbeMismatchReappliesPreviousRefID(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	d := opnsensedouble.Start(t, w.clk)
	networkTarget(w, opnsense.New(), d.Port, d.Credential, d.Pin, "lab")
	d.SetFaults(opnsensedouble.Faults{Stale: opnsense.KindCaddy})
	w.bindKind(opnsense.KindCaddy, map[string]string{opnsense.ParamUUID: opnsensedouble.UUID(opnsense.KindCaddy)},
		[]endpoint{{d.ServicePorts[opnsense.KindCaddy], opnsensedouble.DNSName}})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	if d.Selection(opnsense.KindCaddy) != opnsensedouble.Factory || w.probe(d.ServicePorts[opnsense.KindCaddy]).ServedLeafFingerprint != d.FactoryFP {
		t.Fatal("rollback did not restore the previous refid and serving leaf")
	}
	if count := d.Count("POST /api/caddy/service/reconfigure"); count != 2 {
		t.Fatalf("want one apply and one rollback apply, got %d", count)
	}
	if count := d.Count("POST /api/trust/cert/add"); count != 1 {
		t.Fatalf("rollback must reuse the previous object, got %d imports", count)
	}
}

func TestOPNsenseDoesNotRepeatAnUnconfirmedReload(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	d := opnsensedouble.Start(t, w.clk)
	networkTarget(w, opnsense.New(), d.Port, d.Credential, d.Pin, "lab")
	d.SetFaults(opnsensedouble.Faults{LoseApply: true})
	w.bindKind(opnsense.KindCaddy, map[string]string{opnsense.ParamUUID: opnsensedouble.UUID(opnsense.KindCaddy)},
		[]endpoint{{d.ServicePorts[opnsense.KindCaddy], opnsensedouble.DNSName}})
	w.issue()
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	if dep.State != "needs_attention" || dep.FailureCode != "service_apply_unknown" || d.Count("POST /api/caddy/service/reconfigure") != 1 {
		t.Fatalf("the lost reload must stop without a second write\n%s", w.jobs())
	}
	w.admin().must(202, "POST", "/api/v1/jobs/"+dep.JobID+"/retry", map[string]any{
		"applyIntent": dep.FailureEvidence["applyIntent"], "applyResolution": "confirm_restarted",
	})
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	if count := d.Count("POST /api/caddy/service/reconfigure"); count != 1 {
		t.Fatalf("confirmation wrote a second reload, count=%d", count)
	}
}

func TestOPNsenseRollbackMovesToRunningAfterRestartConfirmation(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	d := opnsensedouble.Start(t, w.clk)
	networkTarget(w, opnsense.New(), d.Port, d.Credential, d.Pin, "lab")
	binding := w.bindKind(opnsense.KindCaddy, map[string]string{opnsense.ParamUUID: opnsensedouble.UUID(opnsense.KindCaddy)},
		[]endpoint{{d.ServicePorts[opnsense.KindCaddy], opnsensedouble.DNSName}})
	w.issue()
	w.drive()
	d.SetFaults(opnsensedouble.Faults{LoseApply: true})
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	c.must(202, "POST", path+"/rollback", map[string]any{"bindingId": binding})
	w.drive()
	dep := w.deploymentFor(w.consumerID)
	job, err := w.app.Engine.Job(w.ctx, dep.RollbackJobID)
	if dep.State != "needs_attention" || err != nil || job.CauseCode != "service_apply_unknown" {
		t.Fatalf("rollback did not park on its reload: %s/%s (%v)\n%s", dep.State, job.CauseCode, err, w.jobs())
	}
	c.must(202, "POST", "/api/v1/jobs/"+dep.RollbackJobID+"/retry", map[string]any{
		"applyIntent": job.CauseEvidence["applyIntent"], "applyResolution": "confirm_restarted",
	})
	if got := w.deploymentFor(w.consumerID).State; got != "rolling_back" {
		t.Fatalf("accepted restart decision left rollback state at %s", got)
	}
	w.drive()
	if got := w.deploymentFor(w.consumerID).State; got != "rolled_back" || d.Count("POST /api/caddy/service/reconfigure") != 2 {
		t.Fatalf("confirmed rollback did not finish without another reload: %s\n%s", got, w.jobs())
	}
}

func TestOPNsenseProductionGateRefusesUnapprovedDelivery(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	d := opnsensedouble.Start(t, w.clk)
	networkTarget(w, opnsense.New(), d.Port, d.Credential, d.Pin, "production")
	w.bindingID = w.bindKind(opnsense.KindCaddy, map[string]string{opnsense.ParamUUID: opnsensedouble.UUID(opnsense.KindCaddy)},
		[]endpoint{{d.ServicePorts[opnsense.KindCaddy], opnsensedouble.DNSName}})
	w.refusedFor(w.admin(), "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy",
		map[string]any{"bindingId": w.bindingID, "versionNumber": 1}, "deliver")
	if d.Count("POST /api/trust/cert/add") != 0 || d.Selection(opnsense.KindCaddy) != opnsensedouble.Factory {
		t.Fatal("the target changed without a delivery approval")
	}
}
