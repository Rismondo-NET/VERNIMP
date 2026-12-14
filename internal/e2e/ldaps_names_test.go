package e2e_test

import (
	"encoding/json"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func ldapsFor(dc string) adapters.Binding {
	return adapters.Binding{Kind: workerchan.LDAPSBinding, Params: map[string]string{"dc_fqdn": dc}}
}

// An LDAPS pairing on a consumer can only name the domain controller that the
// consumer's host enrolled as, with a certificate that carries that exact name.
// Both refusals come before any approval is spent and before the host is asked
// anything; a wildcard with the exact name is a legitimate pairing.
func TestLDAPSPairingNamesOnlyTheEnrolledDomainController(t *testing.T) {
	w := workerSetup(t, false)
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumer + "/bindings"
	writes := func() int { return w.worker.Writes[workerchan.ImportPFX] + w.worker.Writes[workerchan.Bind] }
	before := writes()

	other := ldapsFor("dc02.lab.example.test")
	out := c.must(409, "POST", path, map[string]any{"certificateId": w.certID, "kind": other.Kind, "params": other.Params, "endpoints": []any{}})
	ev := w.expectCause(out["cause"], "binding_ldaps_host_mismatch", "warning")
	if ev["dcFqdn"] != "dc02.lab.example.test" || ev["enrolledHost"] != "agent.lab.example.test" {
		t.Fatalf("evidence: %v", ev)
	}

	own := ldapsFor("agent.lab.example.test")
	wildcard := w.mustCert("lab wildcard only", []string{"*.lab.example.test"}, w.dnsID)
	out = c.must(400, "POST", path, map[string]any{"certificateId": wildcard, "kind": own.Kind, "params": own.Params, "endpoints": []any{}})
	ev = w.expectCause(out["cause"], "binding_ldaps_certificate_name_missing", "warning")
	if ev["wildcardOnly"] != true {
		t.Fatalf("evidence: %v", ev)
	}

	both := w.mustCert("lab wildcard and controller", []string{"*.lab.example.test", "agent.lab.example.test"}, w.dnsID)
	body := map[string]any{"certificateId": both, "kind": own.Kind, "params": own.Params, "endpoints": []any{}}
	c.must(403, "POST", path, body) // passes the name checks and asks for its pairing approval
	p := approval.PairRef(own.Kind, own.Params)
	w.singleUse(c, approval.ActionPair, [2]string{"certificate", both}, [2]string{"consumer", w.consumer},
		[2]string{p.Type, p.ID}, [2]string{"worker_host", w.worker.ID})
	c.must(201, "POST", path, body)
	if writes() != before {
		t.Fatalf("pairing wrote to the host: %v", w.worker.Writes)
	}
}

// A binding stored before the server checked LDAPS names (release 0.1.26 let
// an operator type any dc_fqdn) is shown with its problem and parks every
// delivery before the import that carries the private key: the host receives
// no write at all. Nothing is changed on the binding for the operator.
func TestAStoredLDAPSBindingForAnotherControllerNeverReachesTheHost(t *testing.T) {
	w := workerSetupBinding(t, false, ldapsFor("agent.lab.example.test"))
	stored, err := json.Marshal(map[string]string{"dc_fqdn": "dc02.lab.example.test"})
	backupOK(t, err)
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE bindings SET params=? WHERE id=?`, string(stored), w.binding)
	backupOK(t, err)

	view := w.get("/api/v1/consumers/" + w.consumer)
	bindings := objects(view["bindings"])
	if len(bindings) != 1 {
		t.Fatalf("bindings: %v", bindings)
	}
	ev := w.expectCause(bindings[0]["placeProblem"], "binding_ldaps_host_mismatch", "error")
	if ev["dcFqdn"] != "dc02.lab.example.test" || ev["enrolledHost"] != "agent.lab.example.test" {
		t.Fatalf("evidence: %v", ev)
	}

	w.issue()
	w.run(w.ended)
	j, err := w.app.Engine.Job(w.ctx, w.dep().JobID)
	backupOK(t, err)
	if j.State != engine.JobNeedsAttention || j.CauseCode != "binding_ldaps_host_mismatch" {
		t.Fatalf("delivery state %s, cause %s", j.State, j.CauseCode)
	}
	for _, kind := range []string{workerchan.ImportPFX, workerchan.Bind, workerchan.RemoveOld} {
		if w.worker.Writes[kind] != 0 {
			t.Fatalf("a mismatched LDAPS binding reached the host: %v", w.worker.Writes)
		}
	}
	// A retry asks again and stops at the same place.
	w.retry()
	w.run(w.ended)
	if w.worker.Writes[workerchan.ImportPFX] != 0 || w.worker.Writes[workerchan.Bind] != 0 {
		t.Fatalf("a retry reached the host: %v", w.worker.Writes)
	}
	if got := objects(w.get("/api/v1/consumers/" + w.consumer)["bindings"]); len(got) != 1 || got[0]["params"].(map[string]any)["dc_fqdn"] != "dc02.lab.example.test" {
		t.Fatalf("the stored binding was changed for the operator: %v", got)
	}
}
