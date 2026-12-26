package e2e_test

import (
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func reportDirectory(w *world, agent adcsAgent, config string, truncated bool, certs ...[]byte) {
	w.t.Helper()
	agent.permission = workerchan.ADCSPermissionFile
	agent.poll(w, "")
	w.admin().must(202, "POST", "/api/v1/hosts/"+agent.id+"/adcs-directory", nil)
	adcsTick(w)
	l := agent.poll(w, workerchan.ADCSDirectory)
	raw, err := json.Marshal(workerchan.DirectoryResult{
		Certificates: certs, Templates: []workerchan.DirectoryTemplate{}, Truncated: truncated,
		Authorities: []workerchan.DirectoryCA{{Config: strings.ToUpper(config), Name: "Office CA", Certificates: []int{0}, Templates: []string{}}},
	})
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.app.Service.Workers.Report(w.ctx, agent.peer, workerchan.Report{ID: l.ID, Lease: l.Lease, Status: "ok", Result: raw}); err != nil {
		w.t.Fatal(err)
	}
	w.clk.Advance(30 * time.Second)
	adcsTick(w)
}

func rootWarning(w *world, profile string, want bool) map[string]any {
	w.t.Helper()
	for _, ca := range objects(w.admin().must(200, "GET", "/api/v1/ca-profiles", nil)["caProfiles"]) {
		if ca["id"] == profile {
			check, present := ca["adcs"].(map[string]any)["rootCheck"].(map[string]any)
			if present != want {
				w.t.Fatalf("want warning %v, got %v (agents %v)", want, check, ca["adcs"].(map[string]any)["agents"])
			}
			return check
		}
	}
	w.t.Fatal("profile missing")
	return nil
}

// Even a clear mismatch is only a warning. A profile, a definition, a
// preview and an order all use the same policy with or without a report.
func TestFirstCertificateDirectoryRoots(t *testing.T) {
	w, root, intermediate, peer, settings, d := newADCSWorld(t)
	admin := w.admin()
	agent := adcsAgent{id: d.ID, name: d.Name, peer: peer, permission: workerchan.ADCSPermissionFile}
	profile := id(w, admin.must(201, "POST", adcsPath, settings))
	rootWarning(w, profile, false)
	other, signer := newTestCAChain(w, 2)
	read := func(truncated bool, certs ...[]byte) {
		t.Helper()
		reportDirectory(w, agent, settings["caConfig"].(string), truncated, certs...)
	}
	read(false, signer.cert.Raw)
	rootWarning(w, profile, false)
	read(true, signer.cert.Raw, other.cert.Raw)
	rootWarning(w, profile, false)
	read(false, signer.cert.Raw, other.cert.Raw, root.cert.Raw) // unrelated root is in the pool
	check := rootWarning(w, profile, true)
	if check["agent"] != agent.name || check["readAt"] != w.clk.Now().Add(-30*time.Second).Truncate(time.Millisecond).UTC().Format(time.RFC3339Nano) ||
		objects(check["selected"])[0]["fingerprint"] != pki.Fingerprint(root.cert) ||
		objects(check["found"])[0]["fingerprint"] != pki.Fingerprint(other.cert) {
		t.Fatalf("wrong agent, time or root fingerprints: %v", check)
	}
	admin.must(204, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", settings)
	path := createADCSCertificate(w, profile, "print.svc.lab.test")
	certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
	admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "issue", "certificateId": certificate})
	draft := map[string]any{"caProfileId": profile, "environment": "lab", "keyPolicy": "rsa-3072", "name": "Office", "names": []string{"a.example.test", "svc.lab.test", "b.example.test"}}
	answer := fmt.Sprint(admin.must(400, "POST", "/api/v1/certificates", draft)["error"])
	if !strings.Contains(answer, "a.example.test, b.example.test") {
		t.Fatalf("missing refused names in %s", answer)
	}
	admin.must(202, "POST", path+"/issue", nil)
	adcsIssueTestLeaf(w, peer, adcsLease(w, peer, workerchan.SubmitCSR), intermediate, 73, nil)
	// Keep the agent online but let the report age out, then refresh it
	// immediately before the scheduler admits the renewal.
	due, err := time.Parse(time.RFC3339, admin.must(200, "GET", path, nil)["renewalStartsAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	w.clk.Set(due.Add(-time.Minute))
	agent.poll(w, "")
	rootWarning(w, profile, false)
	read(false, signer.cert.Raw, other.cert.Raw)
	rootWarning(w, profile, true)
	w.clk.Set(due)
	scheduleAndTickADCS(w)
	adcsLease(w, peer, workerchan.SubmitCSR)
}

func TestDirectoryRootRenewedWithSameKey(t *testing.T) {
	w, root, intermediate, peer, settings, d := newADCSWorld(t)
	admin := w.admin()
	agent := adcsAgent{id: d.ID, name: d.Name, peer: peer}
	profile := id(w, admin.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "print.svc.lab.test")
	next := *root.cert
	next.SerialNumber, next.NotAfter = big.NewInt(8), w.clk.Now().Add(900*24*time.Hour)
	renewed := signTestCertificate(t, &next, &next, root.key, root.key.Public())
	reportDirectory(w, agent, settings["caConfig"].(string), false, intermediate.cert.Raw, renewed.Raw)
	rootWarning(w, profile, false)
	admin.must(204, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", settings)
	admin.must(202, "POST", path+"/issue", nil)
	adcsIssueTestLeaf(w, peer, adcsLease(w, peer, workerchan.SubmitCSR), intermediate, 73, nil)
}

func TestDirectoryRootDisagreementAndRevocation(t *testing.T) {
	a := newADCSAgents(t, "lab")
	path := createADCSCertificate(a.world, a.profile, "print.svc.lab.test")
	other, signer := newTestCAChain(a.world, 2)
	selected, err := pki.ParseCertificatesPEM([]byte(a.settings["issuerRootsPem"].(string)))
	if err != nil {
		t.Fatal(err)
	}
	config := a.settings["caConfig"].(string)
	reportDirectory(a.world, a.first, config, false, signer.cert.Raw, other.cert.Raw)
	reportDirectory(a.world, a.next, config, false, signer.cert.Raw, other.cert.Raw)
	if check := rootWarning(a.world, a.profile, true); check["agent"] != a.next.name {
		t.Fatalf("expected the newest report, got %v", check)
	}
	reportDirectory(a.world, a.next, config, false, a.intermediate.cert.Raw, selected[0].Raw)
	rootWarning(a.world, a.profile, false)
	a.revokeFirst()
	rootWarning(a.world, a.profile, false)
	a.clk.Advance(40 * 24 * time.Hour)
	a.c = a.admin()
	a.c.must(204, "PUT", "/api/v1/ca-profiles/"+a.profile+"/adcs", a.settings)
	a.c.must(202, "POST", path+"/issue", nil)
}

func TestDirectoryRootIgnoresRevokedAgent(t *testing.T) {
	a := newADCSAgents(t, "lab")
	other, signer := newTestCAChain(a.world, 2)
	selected, err := pki.ParseCertificatesPEM([]byte(a.settings["issuerRootsPem"].(string)))
	if err != nil {
		t.Fatal(err)
	}
	config := a.settings["caConfig"].(string)
	reportDirectory(a.world, a.next, config, false, signer.cert.Raw, other.cert.Raw)
	reportDirectory(a.world, a.first, config, false, a.intermediate.cert.Raw, selected[0].Raw)
	rootWarning(a.world, a.profile, false)
	a.revokeFirst()
	if check := rootWarning(a.world, a.profile, true); check["agent"] != a.next.name {
		t.Fatalf("revoked agent influenced the warning: %v", check)
	}
}
