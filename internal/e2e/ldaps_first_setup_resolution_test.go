package e2e_test

import (
	"context"
	"net"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// Assert the real endpoint before using the worker double's ephemeral TLS
// listener. The resolver, address policy, SNI and verification all stay live.
type setupProbeAdapter struct {
	*hostagent.Adapter
	port int
}

func (a *setupProbeAdapter) InitializationEndpoint(b adapters.Binding) (adapters.Endpoint, bool) {
	ep, ok := a.Adapter.InitializationEndpoint(b)
	if !ok || ep != (adapters.Endpoint{Host: ldapsDC, Port: 636, SNI: ldapsDC}) {
		return adapters.Endpoint{}, false
	}
	ep.Port = a.port
	return ep, true
}

// A common operator journey starts with a delivery that discovered an empty
// NTDS store. Follow it through first setup to the next view of the consumer.
func TestLDAPSFirstSetupResolvesTheEmptyStoreAlert(t *testing.T) {
	l := ldapsInitSetup(t)
	c := l.admin()
	c.must(202, "POST", "/api/v1/consumers/"+l.consumer+"/deploy", map[string]any{"bindingId": l.binding})
	l.run(l.ended)
	old := l.dep()
	if old.FailureCode != "binding_ldaps_store_empty" {
		t.Fatalf("ordinary delivery: %s (%s)", old.State, old.FailureCode)
	}
	if n, condition := openAlerts(l.workerDelivery); n != 1 {
		t.Fatalf("before first setup: %d open alerts (%s)", n, condition)
	}
	l.wantNothingWritten()

	// The double's TLS listener needs a default certificate to start. Give
	// an unrelated service its own leaf. Only the approved first setup can
	// cause the double to serve the new LDAPS certificate to the probe.
	l.worker.Seed(adapters.Binding{Kind: "rdgw"}, discoveryCertificate(t, l.clk.Now()))
	server, err := l.worker.TLSListener()
	backupOK(t, err)
	t.Cleanup(server.Close)
	port := server.Listener.Addr().(*net.TCPAddr).Port
	l.app.Deployer.Adapters = adapters.NewRegistry(&setupProbeAdapter{Adapter: hostagent.New(), port: port})

	in := offerOf(t, l.preflight(c, l.version.ID))
	if in["mode"] != workerchan.InitializeFirstActivation {
		t.Fatalf("unexpected setup mode: %v", in["mode"])
	}
	started := c.must(201, "POST", l.path+"/initialization", startBody(in, "first activation after an empty store"))
	job := id(l.world, started["job"].(map[string]any))
	dep := id(l.world, started["deployment"].(map[string]any))
	l.run(func() bool { return settled(l.jobState(job)) })
	view := l.get("/api/v1/deployments/" + dep)
	if l.jobState(job) != engine.JobSucceeded || view["stage"] != "verified" || view["verifiedAt"] == nil {
		t.Fatalf("first setup: %s, stage %v, cause %v", l.jobState(job), view["stage"], view["failureCode"])
	}
	obs := l.observations(dep)
	if len(obs) != 1 || !obs[0].FingerprintMatch || obs[0].Port != port || obs[0].Host != ldapsDC {
		t.Fatalf("live observations: %+v", obs)
	}
	if n, condition := openAlerts(l.workerDelivery); n != 0 {
		t.Errorf("after verification: %d open alerts (%s)", n, condition)
	}
	consumer := l.get("/api/v1/consumers/" + l.consumer)
	if consumer["attentionCause"] != nil || str(consumer["attention"]) != "" {
		t.Errorf("consumer still needs attention after verification: %v", consumer["attention"])
	}
	bindings := objects(consumer["bindings"])
	if len(bindings) != 1 || bindings[0]["id"] != l.binding {
		t.Fatal("the consumer lost its LDAPS binding")
	}
	current, _ := bindings[0]["deployment"].(map[string]any)
	if current["id"] != dep || current["stage"] != "verified" || bindings[0]["placeProblem"] != nil {
		t.Errorf("binding still shows an old delivery or problem: stage %v, problem %v", current["stage"], bindings[0]["placeProblem"])
	}
	if l.worker.Writes[workerchan.ImportPFX] != 1 || l.worker.Writes[workerchan.InitializeBinding] != 1 || l.worker.Writes[workerchan.Bind] != 0 {
		t.Fatalf("unexpected writes: %v", l.worker.Writes)
	}
}

// Simulate a pairing added while the adapter was reading the controller.
type changedRotation struct {
	*rotationAdapter
	afterRead func() error
}

func (a *changedRotation) Plan(ctx context.Context, target adapters.Target, request adapters.Request, bindings []adapters.Binding) (adapters.Plan, error) {
	plan, err := a.rotationAdapter.Plan(ctx, target, request, bindings)
	if err == nil {
		err = a.afterRead()
	}
	return plan, err
}

// Windows may already be serving a different, unmanaged leaf. Pin it under
// its own approval, recheck, then explicitly resume the parked job.
func TestLDAPSRetryAfterSelectingExistingLeaf(t *testing.T) {
	l := ldapsInitSetup(t)
	c := l.admin()
	leaf := rotLeaf(t, l.clk.Now(), "served")
	served, other := pki.Fingerprint(leaf.Leaf), otherFingerprint("also eligible")
	l.worker.Seed(ldapsFor(ldapsDC), leaf)
	server, err := l.worker.TLSListener()
	backupOK(t, err)
	t.Cleanup(server.Close)
	rotation := &rotationAdapter{Adapter: hostagent.New(), port: server.Listener.Addr().(*net.TCPAddr).Port}
	l.app.Deployer.Adapters = adapters.NewRegistry(rotation)
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) {
		m.Consent, m.Selected = false, served
		m.Leaves[served] = workerdouble.EligibleLeaf(served, false)
		m.Leaves[other] = workerdouble.EligibleLeaf(other, false)
	})
	c.must(202, "POST", "/api/v1/consumers/"+l.consumer+"/deploy", map[string]any{"bindingId": l.binding})
	l.run(l.ended)
	old := l.dep()
	if old.FailureCode != "binding_ldaps_store_empty" {
		t.Fatalf("ordinary delivery: %s (%s)", old.State, old.FailureCode)
	}
	first := l.preflight(c, l.version.ID)
	in := offerOf(t, first)
	if in["mode"] != "pin_current" || in["baseline"] != served || in["versionId"] != l.version.ID {
		t.Fatal("expected preparation for the intended version using only the actual served fingerprint")
	}
	l.wantBlocked(c, in, "worker_initialize_consent_required")
	facts := first["facts"].(map[string]any)
	if facts["probe"].(map[string]any)["fingerprint"] != served || len(objects(facts["machine"].(map[string]any)["candidates"])) != 2 {
		t.Fatal("the check must distinguish the served leaf from the other candidate")
	}
	l.wantNothingWritten()
	// The LDAPS role admits only selection of the leaf already on the wire.
	// There is no separate activation consent on this host.
	l.worker.UpdateLDAPS(func(m *workerdouble.LDAPS) { m.CanSelectServed = true })
	in = offerOf(t, l.preflight(c, l.version.ID))
	l.wantBlocked(c, with(in, "baseline", other), "")
	preview := c.must(200, "POST", l.path+"/initialization/preview", in)
	if preview["localConsent"] != false || preview["canSelectServed"] != true {
		t.Fatal("review must distinguish selection from first activation consent")
	}
	if preview["ready"] != true || preview["pins"] != served || preview["needsImport"] != false ||
		preview["target"] != l.version.Fingerprint || len(objects(preview["named"])) != 6 {
		t.Fatalf("wrong preparation review: %v", preview)
	}
	l.wantNothingWritten()
	started := c.must(201, "POST", l.path+"/initialization", startBody(in, "prepare a later delivery"))
	job := started["job"].(map[string]any)
	if _, ok := started["deployment"]; ok || job["kind"] != "initialize_binding" || job["approvalId"] != started["approvalId"] {
		t.Fatalf("invalid preparation job: %v", started)
	}
	c.must(409, "DELETE", l.path, nil)
	c.must(409, "POST", l.path+"/initialization", startBody(in, "duplicate preparation"))
	l.run(func() bool { return settled(l.jobState(str(job["id"]))) })
	if l.jobState(str(job["id"])) != engine.JobSucceeded {
		t.Fatalf("preparation did not succeed: %s", l.jobs())
	}
	detail := c.must(200, "GET", "/api/v1/jobs/"+str(job["id"]), nil)
	steps := objects(detail["steps"])
	if detail["subjectType"] != "binding" || detail["subjectId"] != l.binding ||
		len(steps) != 2 || steps[0]["name"] != "check" || steps[1]["name"] != "initialize" {
		t.Fatal("preparation must be a binding job with only a check and a pin")
	}
	if ops := l.initializeOperations(); len(ops) != 1 || ops[0].Initialize != workerchan.InitializeAdoptServed ||
		ops[0].Fingerprint != served || ops[0].Previous == nil || *ops[0].Previous != served {
		t.Fatalf("wrong pin: %+v", ops)
	}
	if d := l.dep(); d.ID != old.ID || d.JobID != old.JobID || d.State != engine.JobNeedsAttention ||
		d.FailureCode != old.FailureCode || len(l.observations(d.ID)) != 0 || l.jobState(old.JobID) != engine.JobNeedsAttention {
		t.Fatal("preparation credited delivery, verified or resumed the waiting job")
	}
	if n, _ := openAlerts(l.workerDelivery); n != 1 {
		t.Fatal("preparation closed the delivery alert")
	}
	again := l.preflight(c, l.version.ID)
	if again["assessment"].(map[string]any)["state"] != "rotation" || again["offer"] != nil ||
		again["versionId"] != l.version.ID || again["target"] != l.version.Fingerprint ||
		again["bindingId"] != l.binding || again["consumerId"] != l.consumer {
		t.Fatal("the recheck must identify an ordinary rotation for the exact target")
	}
	if l.initializationApprovals()["used"] != 1 || l.worker.Writes[workerchan.ImportPFX] != 0 || l.binds() != 0 {
		t.Fatal("preparation must spend one approval without importing or binding the intended version")
	}
	resume := func() {
		token := objects(l.get("/api/v1/consumers/" + l.consumer)["bindings"])[0]["reviewToken"]
		c.must(202, "POST", "/api/v1/deployments/"+old.ID+"/retry", map[string]any{"reviewedBindings": []any{token}})
	}
	l.app.Deployer.Adapters = adapters.NewRegistry(&changedRotation{rotation, func() error {
		return store.CreateBinding(l.ctx, l.app.DB.SQL(), store.Binding{ID: "bnd_extra", ConsumerID: l.consumer,
			ConnectionProfileID: l.connection, CertificateID: l.certID, Kind: heldIIS.Kind, Params: heldIIS.Params, Created: l.clk.Now()})
	}})
	resume()
	l.run(l.ended)
	places, err := store.ListDeploymentBindings(l.ctx, l.app.DB.SQL(), old.ID)
	backupOK(t, err)
	if d := l.dep(); d.FailureCode != cause.BindingReviewChanged || d.State != engine.JobNeedsAttention || len(places) != 0 {
		t.Fatalf("changed during planning: %s %s, %d places recorded", d.State, d.FailureCode, len(places))
	}
	if l.worker.Writes[workerchan.InitializeBinding] != 1 || l.worker.Writes[workerchan.ImportPFX] != 0 || l.binds() != 0 {
		t.Fatal("review changes must prevent the rotation")
	}
	if got := l.worker.LDAPSState().NTDS; len(got) != 1 || got[0] != served {
		t.Fatal("the operator's existing selection changed before review")
	}
	backupOK(t, store.DeleteBinding(l.ctx, l.app.DB.SQL(), "bnd_extra"))
	l.app.Deployer.Adapters = adapters.NewRegistry(rotation)
	resume()
	l.run(l.ended)
	if d := l.dep(); d.ID != old.ID || d.JobID != old.JobID || d.VersionID != l.version.ID || d.State != engine.JobSucceeded ||
		l.worker.Writes[workerchan.InitializeBinding] != 1 || l.worker.Writes[workerchan.ImportPFX] != 1 || l.binds() != 1 {
		t.Fatalf("expected the original job to rotate once, state %s, cause %s, writes %v", d.State, d.FailureCode, l.worker.Writes)
	}
	if obs := l.observations(old.ID); len(obs) != 1 || !obs[0].FingerprintMatch {
		t.Fatal("the server must observe the delivered leaf on the wire")
	}
}
