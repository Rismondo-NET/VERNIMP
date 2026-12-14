package e2e_test

import (
	"net"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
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
