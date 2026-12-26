package e2e_test

import (
	"crypto/x509"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func reinstateRecoveryAgent(w *world, d *workerdouble.Double) {
	w.t.Helper()
	d.URL = workerServer(w.t, w).URL
	_, status, err := d.Poll(w.ctx)
	wantWorkerStatus(w.t, 409, status, err)
	host := "/api/v1/hosts/" + d.ID
	c := w.admin()
	w.expect(c.must(200, "POST", host+"/reinstate", map[string]string{"fingerprint": d.Fingerprint()}), "mode", "inspect")
	c.must(200, "POST", host+"/mode", map[string]string{"mode": "deliver"})
}

// Restore an offer that was leased and completed after the archive. Make the
// CA unavailable for the lookup until after the first certificate expires.
func TestLifecycleRecoveryWindowsCA(t *testing.T) {
	w, _, ca, peer, settings, d := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "portal.svc.lab.test")
	w.certID = strings.TrimPrefix(path, certificatesURL)
	c.must(202, "POST", path+"/issue", nil)
	adcsIssueTestLeaf(w, peer, adcsLease(w, peer, workerchan.SubmitCSR), ca, 73, nil)
	first := renewalVersion(w)
	advanceToADCSRenewal(w, c, path)
	_, archive := w.copyBackup()
	submit := adcsLease(w, peer, workerchan.SubmitCSR)
	job := submit.Operation.Enrollment.Intent
	csr, err := x509.ParseCertificateRequest(submit.Operation.Enrollment.CSR)
	backupOK(t, err)
	template := adcsLeafTemplate(w, csr)
	template.SerialNumber.SetInt64(74)
	leaf := signTestCertificate(t, template, ca.cert, ca.key, csr.PublicKey)
	answer := workerchan.EnrollmentResult{State: "issued", RequestID: 74, Leaf: leaf.Raw, Chain: [][]byte{ca.cert.Raw}}
	adcsReport(w, peer, submit, answer)
	w.clk.Advance(5 * time.Second)
	w.drive()
	second := w.fingerprint()
	if w.versionCount() != 2 || second == first.Fingerprint {
		t.Fatal("renewal missing before restore")
	}

	w.restoreFrom(archive)
	releaseRecovery(w)
	reinstateRecoveryAgent(w, d)
	peer, err = w.app.Service.Workers.Authenticate(w.ctx, d.Peer.Leaf, d.Source)
	backupOK(t, err)
	w.clk.Advance(time.Minute)
	read := adcsLease(w, peer, workerchan.RetrieveRequest)
	if q := read.Operation.Enrollment; q.Intent != job || q.RequestID != 0 || q.Resubmit {
		t.Fatal("restored offer did not look up the original intent")
	}
	// Lose the lookup response. A timeout is not proof that the CA
	// never issued the certificate.
	w.clk.Advance(25 * time.Hour)
	scheduleAndTickADCS(w)
	scheduleAndTickADCS(w)
	w.expect(w.job(job)["cause"].(map[string]any), "code", cause.ADCSUnknown)
	alert := recoveryAlert(w, w.certID, "issuance_failed")
	w.clk.Set(first.NotAfter.Add(time.Hour))
	w.drive()
	if recoveryAlert(w, w.certID, "issuance_failed") != alert || w.versionCount() != 1 || len(w.jobsOfKind("issue")) != 2 {
		t.Fatal("outage replaced the offered request or its incident")
	}
	w.expect(w.job(job), "state", "needs_attention")
	w.expect(w.get(path)["adcsRequest"].(map[string]any), "canRecover", true)
	w.admin().must(202, "POST", "/api/v1/jobs/"+job+"/adcs-recovery", map[string]any{"decision": "read_back", "requestId": 74})
	read = adcsLease(w, peer, workerchan.RetrieveRequest)
	if q := read.Operation.Enrollment; q.Intent != job || q.RequestID != 74 || len(q.CSR) != 0 {
		t.Fatal("read-back changed the request")
	}
	adcsReport(w, peer, read, answer)
	w.clk.Advance(5 * time.Second)
	w.drive()
	w.expect(w.get(path), "currentVersion", 2.0)
	if w.fingerprint() != second || slices.Contains(w.openAlerts(), "issuance_failed") || len(w.jobsOfKind("issue")) != 2 {
		t.Fatalf("the original result was not recovered once\n%s", w.jobs())
	}
}

func TestLifecycleRecoveryLinuxAgent(t *testing.T) {
	w := localKeyWorld(t)
	ca := id(w.world, w.admin().must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Local issuer", "environment": "lab", "leafValidityDays": 12,
		"allowedNamePatterns": []string{"*.lab.example.test"}, "permittedDNSDomains": []string{".lab.example.test"}}))
	w.secureLocally(ca)
	w.run(w.delivered)
	first := renewalVersion(w.world)
	due, _ := renewalAt(w.world)
	// Run server sweeps without polling the agent until after expiry.
	w.clk.Set(due.Add(-time.Hour))
	sweep := func() {
		t.Helper()
		backupOK(t, w.app.Service.Workers.Sweep(w.ctx))
		_, err := w.step()
		backupOK(t, err)
	}
	sweep()
	if len(w.jobsOfKind("issue")) != 1 {
		t.Fatal("renewal started before the window")
	}
	w.clk.Set(due)
	sweep()
	job := w.keyJob().ID
	alert := recoveryAlert(w.world, w.worker.ID, workerchan.SilentCondition)
	w.clk.Set(first.NotAfter.Add(time.Hour))
	sweep()
	sweep()
	if w.keyJob().ID != job || len(w.jobsOfKind("issue")) != 2 || len(w.versions()) != 1 || len(w.worker.MadeKeys) != 1 ||
		recoveryAlert(w.world, w.worker.ID, workerchan.SilentCondition) != alert {
		t.Fatal("a silent key computer caused an extra key, order or incident")
	}
	w.expect(w.job(job), "state", "queued")
	w.clk.Advance(2 * time.Minute)
	w.run(func() bool { return len(w.versions()) == 2 && w.delivered() })
	if w.dep().Stage != "verified" || w.keyJob().ID != job || len(w.worker.MadeKeys) != 2 ||
		len(w.certificateSecrets()) != 0 || slices.Contains(w.openAlerts(), workerchan.SilentCondition) {
		t.Fatal("renewal did not resume with one new local key and a verified delivery")
	}
}

// The backup knows the new certificate, but delivery finished only on the
// original installation. Reconnect the same key computer to the restored one.
func TestLifecycleRecoveryLinuxRestore(t *testing.T) {
	w := localKeyWorld(t)
	w.secureLocally(w.caID)
	w.run(w.delivered)
	due, _ := renewalAt(w.world)
	w.travel(due.Add(time.Minute))
	w.run(func() bool { return len(w.versions()) == 2 })
	_, archive := w.copyBackup()
	w.run(w.delivered)
	second := w.fingerprint()
	if w.dep().Stage != "verified" || len(w.worker.MadeKeys) != 2 || w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatal("missing second key or live certificate")
	}
	binds := w.worker.Writes[workerchan.Bind]
	w.restoreFrom(archive)
	releaseRecovery(w.world)
	reinstateRecoveryAgent(w.world, w.worker)
	w.admin().must(204, "PUT", "/api/v1/consumers/"+w.consumer+"/paused", map[string]any{"paused": false})
	w.run(w.delivered)
	checkRenewalCalls(w.world, 2)
	w.expect(w.deployment(), "stage", "verified")
	if w.fingerprint() != second || len(w.worker.MadeKeys) != 2 ||
		len(w.certificateSecrets()) != 0 || w.worker.Writes[workerchan.Bind] != binds {
		t.Fatalf("restore changed the certificate or repeated work: keys=%d binds=%d (was %d)",
			len(w.worker.MadeKeys), w.worker.Writes[workerchan.Bind], binds)
	}
}
