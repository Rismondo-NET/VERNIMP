package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// Simulate an existing installation with a successful TLS check on the
// portal's IKE listener. The old manifest accepted this for SP signing.
type legacySigning struct{ adapters.Adapter }

func (a legacySigning) Manifest() adapters.Manifest {
	m := a.Adapter.Manifest()
	for i, k := range m.BindingKinds {
		if k.Kind == fortios.KindSAMLCert {
			m.BindingKinds[i].ReadBackOnly = false
			m.BindingKinds[i].EndpointOptional = true
		}
	}
	return m
}

func TestSigningReadBackOnlyUpgrade(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	old := adapters.NewRegistry(legacySigning{fortios.New()})
	w.app.Service.Adapters, w.app.Deployer.Adapters = old, old
	params := map[string]string{fortios.ParamEntry: fortiosdouble.SAMLEntry}
	ep := endpoint{w.dev.SAMLPort, "saml.lab.example.test"}
	signing := w.bindKind(fortios.KindSAMLCert, params, []endpoint{ep})
	portal := w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.issue()
	w.drive()
	previous := w.deployment()
	w.expect(previous, "stage", "verified")
	w.expect(w.places(previous)[fortios.KindSAMLCert], "state", "verified")
	oldID := previous["id"].(string)
	backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "consumer", w.consumerID, "live_expiring:"+signing, "Earlier listener has an expiring certificate."))
	w.restart()
	w.expect(w.alertFor("live_expiring"), "state", "closed")
	db := w.app.DB.SQL()
	c := w.admin()
	b := w.bindingView(w.consumerID, signing)
	w.expect(b, "verification", "none")
	if len(objects(b["endpoints"])) != 0 || len(objects(b["inactiveEndpoints"])) != 1 {
		t.Fatal("missing or active legacy address")
	}
	w.expectCause(c.must(400, "PUT", endpointsPath(w.consumerID, signing), w.endpointList(ep))["cause"], "binding_read_back_only", "warning")
	w.expectCause(c.must(409, "POST", probePath(w.consumerID, signing), nil)["cause"], "binding_read_back_only", "warning")
	for _, d := range []map[string]any{w.deployment(), w.get("/api/v1/deployments/" + oldID), b["deployment"].(map[string]any)} {
		w.expect(d, "stage", "bound")
		w.expect(w.places(d)[fortios.KindSAMLCert], "state", "bound")
		w.expect(w.places(d)[fortios.KindAuthCert], "state", "verified")
		if d["verifiedAt"] != nil {
			t.Fatal("listener still proves the whole delivery")
		}
		for _, e := range objects(d["endpoints"]) {
			if e["bindingId"] == signing {
				t.Fatal("signing check included")
			}
		}
	}
	if _, err := w.app.Deployer.ProbeBinding(w.ctx, "system", oldID, store.Binding{ID: signing}, []store.Endpoint{{Host: w.dev.Host, Port: ep.port, SNI: ep.sni}}, false); err == nil {
		t.Fatal("deployer accepted a signing probe")
	}
	w.expect(w.probeBinding(portal), "verified", true)
	cert := w.get("/api/v1/certificates/" + w.certID)
	w.expect(cert, "verifiedBindings", float64(1))
	w.expect(cert, "unprobedBindings", float64(1))
	history, err := reports.History(w.ctx, db, reports.Range{From: w.clk.Now().Add(-time.Hour), To: w.clk.Now().Add(time.Hour)}, w.app.Service.Adapters)
	backupOK(t, err)
	if len(history.Services) != 1 || history.Services[0].ID != portal {
		t.Fatalf("history includes unrelated evidence: %+v", history.Services)
	}
	compliance, err := reports.Compliance(w.ctx, db, w.clk.Now(), nil, w.app.Service.Adapters)
	backupOK(t, err)
	if len(compliance.Rows) != 2 {
		t.Fatalf("expected a row per binding, got %d", len(compliance.Rows))
	}
	for _, row := range compliance.Rows {
		if row.Binding == signing && (row.CheckedAt != nil || row.Evidence != "No probe configured" || row.Served != "Unknown") {
			t.Fatalf("signing shown as observed: %+v", row)
		}
	}
	var monitors int
	backupOK(t, db.QueryRow("SELECT count(*) FROM monitored_endpoints").Scan(&monitors))
	if monitors != 0 {
		t.Fatal("upgrade started monitoring an address")
	}
	raw, err := store.GetDeployment(w.ctx, db, oldID)
	backupOK(t, err)
	places, err := store.ListDeploymentBindings(w.ctx, db, oldID)
	backupOK(t, err)
	if raw.Stage != "verified" || len(places) != 2 {
		t.Fatal("historical plan changed")
	}
	for _, p := range places {
		if p.State != store.BindVerified || len(p.Endpoints) != 1 {
			t.Fatal("historical proof changed")
		}
	}
	// A different leaf at the old endpoint must neither block a new delivery
	// nor trigger automatic compensation.
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.SAML})
	w.clk.Advance(7 * time.Hour)
	w.drive()
	c = w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	d := w.deployment()
	w.expect(d, "state", "succeeded")
	w.expect(d, "stage", "bound")
	w.expect(w.places(d)[fortios.KindSAMLCert], "configuredFingerprint", w.fingerprint())
	w.expect(w.places(d)[fortios.KindAuthCert], "state", "verified")
	w.expect(d, "versionNumber", float64(2))
	var n int
	backupOK(t, db.QueryRow("SELECT count(*) FROM observations WHERE binding_id=?", signing).Scan(&n))
	if n != 1 {
		t.Fatalf("legacy listener was probed again: %d", n)
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]string{"bindingId": signing})
	w.drive()
	if w.probe(ep.port).ServedLeafFingerprint != w.fingerprint() {
		t.Fatal("expected a matching IKE listener")
	}
	w.expect(w.places(w.deployment())[fortios.KindSAMLCert], "state", "bound")
	backupOK(t, db.QueryRow("SELECT count(*) FROM observations WHERE binding_id=?", signing).Scan(&n))
	if n != 1 {
		t.Fatal("matching IKE listener counted as SP evidence")
	}
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}

func TestSigningRefusesEndpointsAndRestoresWithoutProbe(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	params := map[string]string{fortios.ParamEntry: fortiosdouble.SAMLEntry}
	w.approvePair(c, w.certID, w.consumerID, fortios.KindSAMLCert, params)
	path := "/api/v1/consumers/" + w.consumerID
	body := w.endpointList(endpoint{w.dev.Port, "fw.lab.example.test"})
	body["certificateId"], body["kind"], body["params"] = w.certID, fortios.KindSAMLCert, params
	w.expectCause(c.must(400, "POST", path+"/bindings", body)["cause"], "binding_read_back_only", "warning")
	body["endpoints"] = []any{}
	binding := id(w, c.must(201, "POST", path+"/bindings", body))
	w.issue()
	w.drive()
	w.expect(w.deployment(), "stage", "bound")
	previous := w.dev.SAMLCert(fortiosdouble.SAMLEntry)
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	latest := w.deployment()
	if w.dev.SAMLCert(fortiosdouble.SAMLEntry) == previous {
		t.Fatal("renewal did not change the selection")
	}
	// A saved plan from an older release can still include a now unrelated endpoint.
	backupOK(t, store.SetDeploymentBindingEndpoints(w.ctx, w.app.DB.SQL(), latest["id"].(string), binding, []store.Endpoint{{Host: w.dev.Host, Port: w.dev.Port}}, false))
	c.must(202, "POST", path+"/rollback", map[string]string{"bindingId": binding})
	w.drive()
	d := w.deployment()
	w.expect(d, "state", "rolled_back")
	w.expect(w.places(d)[fortios.KindSAMLCert], "restoredUnverified", true)
	if w.dev.SAMLCert(fortiosdouble.SAMLEntry) != previous || len(objects(d["rollbackEndpoints"])) != 0 {
		t.Fatal("rollback did not restore just the signing selection")
	}
}
