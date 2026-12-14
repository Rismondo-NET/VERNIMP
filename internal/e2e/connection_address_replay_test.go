package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/builtin"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/truenas"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/truenasdouble"
)

// A create that the device address policy refused is not the kept answer of
// its Idempotency-Key. After the cause is corrected (here: the resolver now
// answers inside the production list) the same key and the same body create
// the connection, a further retry replays that success without a second
// object, and every refusal on the way stays on record.
func TestRefusedConnectionCreateIsCheckedAgainUnderTheSameKey(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true,
		labNetworks: []string{"10.250.43.0/24"}, stagingDevices: []string{}, productionDevices: []string{"127.0.0.1/32", "10.250.45.0/24"}})
	c := w.admin()
	nas := truenasdouble.Start(t, w.clk)
	registry := builtin.Registry()
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	answers := &addressAnswers{names: map[string][]string{}}
	w.app.Service.Guard.Resolver = answers
	body := map[string]any{"name": "replay nas", "adapter": truenas.Type, "environment": "production", "host": "nas.example.test",
		"port": nas.Port, "pins": []string{nas.FactoryPin()}, "token": nas.Credential}
	key := map[string]string{"Idempotency-Key": "connection-refusal-replay-1"}
	profiles := func() int {
		return len(objects(c.must(200, "GET", "/api/v1/connection-profiles", nil)["connectionProfiles"]))
	}
	beforeProfiles := profiles()
	_, beforeRefusals := w.refusalRows()

	// Not resolvable: an input problem, answered 400 and not kept.
	status, out := c.do("POST", "/api/v1/connection-profiles", body, key)
	if status != 400 {
		t.Fatalf("unresolved: %d %v, want 400", status, out)
	}
	w.expectCause(out["cause"], cause.DeviceNameUnresolved, "warning")

	// Outside the list, then partly outside: each a recorded 403, each
	// answered from a fresh check, not from the answer before.
	answers.names["nas.example.test"] = []string{"10.250.46.5"}
	status, out = c.do("POST", "/api/v1/connection-profiles", body, key)
	if status != 403 {
		t.Fatalf("outside: %d %v, want 403", status, out)
	}
	w.expectCause(out["cause"], cause.DeviceAddressOutsideEnvironment, "warning")

	answers.names["nas.example.test"] = []string{"10.250.45.5", "fd00:250::5"}
	status, out = c.do("POST", "/api/v1/connection-profiles", body, key)
	if status != 403 {
		t.Fatalf("partly outside: %d %v, want 403", status, out)
	}
	w.expectCause(out["cause"], cause.DeviceAddressPartlyOutside, "warning")
	if got := profiles(); got != beforeProfiles {
		t.Fatalf("a refused create was saved: %d profiles before, %d after", beforeProfiles, got)
	}

	// After correction the operator can recheck the certificate before
	// resubmitting the very same form. Only one DNS answer is used for
	// this read. No request should have reached the appliance API.
	answers.names["nas.example.test"] = []string{nas.Host}
	beforeRead := answers.calls.Load()
	read := c.must(200, "POST", inspectCertificatePath, map[string]any{
		"adapter": truenas.Type, "environment": "production", "host": "nas.example.test", "port": nas.Port,
	})
	if answers.calls.Load() != beforeRead+1 || read["fingerprint"] != nas.FactoryFingerprint() || read["spki"] != nas.FactoryPin() {
		t.Fatal("the read did not return the appliance certificate and its public key from one lookup")
	}
	if nas.Counts() != (truenasdouble.Counts{}) {
		t.Fatal("an address refusal or a certificate read reached the appliance API")
	}
	status, first := c.do("POST", "/api/v1/connection-profiles", body, key)
	if status != 201 || first["id"] == nil {
		t.Fatalf("corrected create with the same key: %d %v, want 201", status, first)
	}

	// A lost answer is repeated: the kept success comes back, even though
	// the resolver now refuses again, and no second connection is made.
	answers.names["nas.example.test"] = []string{"10.250.46.5"}
	status, again := c.do("POST", "/api/v1/connection-profiles", body, key)
	if status != 201 || again["id"] != first["id"] {
		t.Fatalf("retry after success: %d %v, want 201 with %v", status, again, first["id"])
	}
	if got := profiles(); got != beforeProfiles+1 {
		t.Fatalf("%d connections made, want exactly one", got-beforeProfiles)
	}

	// Both 403 refusals are recorded; the unresolved name is an input
	// problem, not a denial.
	if _, after := w.refusalRows(); after-beforeRefusals != 2 {
		t.Errorf("%d refusals recorded, want the two 403 answers", after-beforeRefusals)
	}

	// Another body under the same key is still a conflict.
	other := map[string]any{}
	for k, v := range body {
		other[k] = v
	}
	other["name"] = "other nas"
	if status, out := c.do("POST", "/api/v1/connection-profiles", other, key); status != 409 {
		t.Fatalf("another body under the key: %d %v, want 409", status, out)
	}

	// Complete Add consumer using the one recovered connection.
	answers.names["nas.example.test"] = []string{nas.Host}
	created := c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "Example NAS", "adapter": truenas.Type, "environment": "production", "connectionProfileId": first["id"],
	})
	detail := w.get("/api/v1/consumers/" + id(w, created))
	if detail["name"] != "Example NAS" || detail["environment"] != "production" || detail["adapterType"] != truenas.Type {
		t.Fatal("the saved consumer does not match the reviewed destination")
	}
	if counts := nas.Counts(); counts.Imports != 0 || counts.Selects != 0 || counts.Restarts != 0 {
		t.Fatal("saving the consumer changed the appliance")
	}
}
