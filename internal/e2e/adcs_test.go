package e2e_test

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const (
	adcsPath         = "/api/v1/ca-profiles/adcs"
	adcsAgentRelease = "1.1.22"
)

// The JSON decoder revisits the buffered value on each read. Under -race
// that costs a scan of up to 44 MiB for each 16 KiB TLS record. Combine
// records in the test transport only. The real handler still limits, reads
// and decodes every byte, including the first byte over its limit.
type listUploadBody struct{ io.ReadCloser }

func (b listUploadBody) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) && n < 1<<20 {
		m, err := b.ReadCloser.Read(p[n:])
		n += m
		if err != nil || m == 0 {
			return n, err
		}
	}
	return n, nil
}

func combineListRecords(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > 16<<20 && strings.HasSuffix(r.URL.Path, "/adcs/revocation-list/file") {
			r.Body = listUploadBody{r.Body}
		}
		next.ServeHTTP(w, r)
	})
}

func newADCSWorld(t *testing.T) (*world, testCA, testCA, workerchan.Peer, map[string]any, *workerdouble.Double) {
	t.Helper()
	root, intermediate := newTestCAChainAt(t, clock.Real().Now().Add(time.Hour), 2)
	w := newWorldWith(t, worldOptions{
		workers: true, noCA: true, noDev: true, wrapConsole: combineListRecords,
		configure: func(cfg *app.Config) {
			cfg.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root.cert)}
		},
	})
	peer, settings, d := adcsFinishFixture(w, root)
	return w, root, intermediate, peer, settings, d
}

func adcsFixture(w *world) (testCA, testCA, workerchan.Peer, map[string]any, *workerdouble.Double) {
	t := w.t
	t.Helper()
	root, intermediate := newTestCAChain(w, 2)
	w.cfg.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root.cert)}
	enableWorkers(w)
	peer, settings, d := adcsFinishFixture(w, root)
	return root, intermediate, peer, settings, d
}

func adcsFinishFixture(w *world, root testCA) (workerchan.Peer, map[string]any, *workerdouble.Double) {
	t := w.t
	t.Helper()
	d := pendingWorker(t, w, workerServer(t, w), "enroller.lab.test", "lab")
	activateWorker(t, w, d)
	// These tests name the next operation of each agent, so no host is inspected in between.
	if _, err := w.app.DB.SQL().Exec(`UPDATE policy SET inspect_days=0`); err != nil {
		t.Fatal(err)
	}
	_, status, err := d.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	w.admin().must(200, "POST", "/api/v1/hosts/"+d.ID+"/mode", map[string]string{"mode": "deliver"})
	peer, err := w.app.Service.Workers.Authenticate(w.ctx, d.Peer.Leaf, d.Source)
	if err != nil {
		t.Fatal(err)
	}
	return peer, map[string]any{
		"name": "Lab AD CS", "hostId": d.ID, "environment": "lab",
		"caConfig": "ca.lab.test\\Lab CA", "template": "VernimpLabTLS",
		"allowedNames": []string{"svc.lab.test"}, "allowedSuffixes": []string{"svc.lab.test"},
		"issuerRootsPem": string(pki.EncodeCertificatesPEM(root.cert)), "renewalDays": 10,
	}, d
}

func createADCSCertificate(w *world, profile, name string) string {
	w.t.Helper()
	c := w.admin()
	// A certificate's environment may not be lower than its CA profile's, so use the profile's own.
	environment := ""
	for _, p := range c.must(200, "GET", "/api/v1/ca-profiles", nil)["caProfiles"].([]any) {
		if m := p.(map[string]any); m["id"] == profile {
			environment, _ = m["environment"].(string)
		}
	}
	if environment == "" {
		w.t.Fatalf("CA profile %s has no environment in the list", profile)
	}
	certificate := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": name, "names": []string{name}, "caProfileId": profile, "environment": environment, "keyPolicy": "ecdsa-p256",
	}))
	return "/api/v1/certificates/" + certificate
}

func adcsLease(w *world, peer workerchan.Peer, kind string) workerchan.Lease {
	w.t.Helper()
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		w.t.Fatal(err)
	}
	ch := w.app.Service.Workers
	old, err := ch.Poll(w.ctx, peer, "1.1.14")
	if err != nil || old.ID != "" {
		w.t.Fatalf("legacy worker received an AD CS lease: %+v, %v", old, err)
	}
	l, err := ch.PollBinary(w.ctx, peer, adcsAgentRelease, "", workerchan.AgentPoll{Enrollment: true, EnrollmentRecovery: true})
	if err != nil || l.Operation.Kind != kind {
		w.t.Fatalf("expected %s; got %s (%v)\n%s", kind, l.Operation.Kind, err, w.jobs())
	}
	return l
}

func adcsReport(w *world, peer workerchan.Peer, l workerchan.Lease, report workerchan.EnrollmentResult) {
	w.t.Helper()
	raw, err := json.Marshal(report)
	if err != nil {
		w.t.Fatal(err)
	}
	err = w.app.Service.Workers.Report(w.ctx, peer, workerchan.Report{ID: l.ID, Lease: l.Lease, Status: "ok", Result: raw})
	if err != nil {
		w.t.Fatal(err)
	}
}

func TestADCSListOverTheAPI(t *testing.T) {
	exerciseADCSList(t)
}

func exerciseADCSList(t *testing.T) *world {
	w, _, intermediate, peer, settings, _ := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := "/api/v1/ca-profiles/" + profile + "/adcs/revocation-list"
	v := c.must(200, "GET", path, nil)
	if v["automatic"] != true || v["state"] != "no_certificate" || v["review"] != nil || v["problem"] == nil {
		t.Fatalf("unexpected source before issuance: %+v", v)
	}
	c.must(400, "GET", path+"?offset=-1", nil)
	c.must(400, "PUT", path, map[string]any{})
	c.must(400, "PUT", path, map[string]any{"enabled": true, "base": "http://other.example.test/list.crl"})
	c.must(400, "PUT", path, map[string]any{"enabled": true, "address": "http://pki.example.test/list.crl"})
	c.must(409, "PUT", path, map[string]any{"key": "gone", "review": "stale"})
	c.must(204, "PUT", path, map[string]any{"enabled": false})
	if v = c.must(200, "GET", path, nil); v["automatic"] != false {
		t.Fatalf("the checks are still on: %+v", v)
	}
	// Both largest files fit in one request, and then need a certificate.
	largest := make([]byte, 16<<20)
	c.must(409, "POST", path+"/file", map[string]any{"full": largest, "delta": largest})
	c.must(413, "POST", path+"/file", map[string]any{"full": largest, "delta": make([]byte, 17<<20)})
	c.must(400, "POST", path+"/file", map[string]any{"file": "other"})

	// The certificate names no address at all. An upload still works, and
	// needs no automatic checks.
	certificate := createADCSCertificate(w, profile, "listed.svc.lab.test")
	c.must(202, "POST", certificate+"/issue", nil)
	submit := adcsLease(w, peer, workerchan.SubmitCSR)
	csr, err := x509.ParseCertificateRequest(submit.Operation.Enrollment.CSR)
	if err != nil {
		t.Fatal(err)
	}
	now := w.clk.Now()
	leaf := signTestCertificate(t, &x509.Certificate{SerialNumber: big.NewInt(73), Subject: csr.Subject, DNSNames: csr.DNSNames, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(20 * 24 * time.Hour)}, intermediate.cert, intermediate.key, csr.PublicKey)
	adcsReport(w, peer, submit, workerchan.EnrollmentResult{State: "issued", RequestID: 73, Leaf: leaf.Raw, Chain: [][]byte{intermediate.cert.Raw}})
	w.clk.Advance(5 * time.Second)
	w.drive()
	if v = c.must(200, "GET", path, nil); v["state"] != "off" || v["key"] == nil || v["base"] != nil {
		t.Fatalf("unexpected source after issuance: %+v", v)
	}
	publish := func(number int64) []byte {
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(24 * time.Hour),
			RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(73), RevocationTime: now.Add(-time.Minute), ReasonCode: 1}}}, intermediate.cert, intermediate.key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	if v = c.must(400, "POST", path+"/file", map[string]any{"full": publish(5), "delta": []byte("text")}); v["file"] != "delta" {
		t.Fatalf("the answer does not name the file: %+v", v)
	}
	if v = c.must(200, "POST", path+"/file", map[string]any{"full": publish(5)}); v["number"] != "5" {
		t.Fatalf("unexpected answer: %+v", v)
	}
	older := map[string]any{"full": publish(4)}
	v = c.must(409, "POST", path+"/file", older)
	older["acceptLower"] = v["review"]
	c.must(200, "POST", path+"/file", older)
	v = c.must(200, "GET", path, nil)
	if v["state"] != "current" || v["uploaded"] != true || v["automatic"] != false || v["listed"] != float64(1) || v["number"] != "4" {
		t.Fatalf("unexpected state after the upload: %+v", v)
	}
	for _, p := range c.must(200, "GET", "/api/v1/ca-profiles", nil)["caProfiles"].([]any) {
		if m := p.(map[string]any); m["id"] == profile && m["adcs"].(map[string]any)["revocationList"].(map[string]any)["state"] != "current" {
			t.Fatalf("the list of CAs says something else: %+v", m)
		}
	}
	c.must(204, "PUT", path, map[string]any{"enabled": true})
	c.must(400, "PUT", path, map[string]any{"key": v["key"], "address": "https://pki.example.test/list.crl"})
	return w
}

func TestADCSProfileRequiresWindowsPoll(t *testing.T) {
	w, _, _, _, settings, windows := newADCSWorld(t)
	c := w.admin()
	other := pendingWorker(t, w, workerServer(t, w), "other.lab.test", "lab")
	activateWorker(t, w, other)
	c.must(200, "POST", "/api/v1/hosts/"+other.ID+"/mode", map[string]string{"mode": "deliver"})
	settings["hostId"] = other.ID
	c.must(400, "POST", adcsPath, settings)
	other.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/certificates"}, Units: []string{}}
	_, status, err := other.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	c.must(400, "POST", adcsPath, settings)
	settings["hostId"] = windows.ID
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	settings["hostId"] = other.ID
	c.must(400, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", settings)
	saved, err := store.GetADCSProfile(w.ctx, w.app.DB.SQL(), profile)
	if err != nil || saved.HostID != windows.ID {
		t.Fatal("refused edit changed the enrollment agent")
	}
}

func TestADCSInspectBeforeLeaseReoffersSameCSR(t *testing.T) {
	w, _, _, peer, settings, d := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "inspect.svc.lab.test")
	job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	var offered string
	if err := w.app.DB.SQL().QueryRow(`SELECT operation FROM worker_operations WHERE job_id=? AND state='offered'`, job).Scan(&offered); err != nil {
		t.Fatal(err)
	}
	c.must(200, "POST", "/api/v1/hosts/"+d.ID+"/mode", map[string]string{"mode": "inspect"})
	c.must(200, "POST", "/api/v1/hosts/"+d.ID+"/mode", map[string]string{"mode": "deliver"})
	w.clk.Advance(10 * time.Second)
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(2 * time.Minute)
	l := adcsLease(w, peer, workerchan.SubmitCSR)
	var first workerchan.Operation
	if err := json.Unmarshal([]byte(offered), &first); err != nil || !bytes.Equal(first.Enrollment.CSR, l.Operation.Enrollment.CSR) {
		t.Fatalf("reoffering changed the stored CSR: %v", err)
	}
}

func TestADCSNeverLeasedOfferCanResumeAfterJobParkOrLeaseRefusal(t *testing.T) {
	for _, invalidation := range []string{"job park", "lease authorization"} {
		t.Run(invalidation, func(t *testing.T) {
			w, _, _, peer, settings, d := newADCSWorld(t)
			c := w.admin()
			profile := id(w, c.must(201, "POST", adcsPath, settings))
			path := createADCSCertificate(w, profile, "unleased.svc.lab.test")
			job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
			adcsTick(w)
			csr := adcsSavedCSR(w, job)
			if invalidation == "job park" {
				// Engine.Park operates on failed jobs. Hold the job before the
				// worker poll, then use the normal sweep and retry entry points.
				adcsExec(w, "UPDATE jobs SET state='failed' WHERE id=?", job)
				if err := w.app.Engine.Park(w.ctx, job, "system", "enrollment paused"); err != nil {
					t.Fatal(err)
				}
				if err := w.app.Service.Workers.Sweep(w.ctx); err != nil {
					t.Fatal(err)
				}
				c.must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
			} else {
				// Simulate the delivery permission changing between the offer
				// and lease authorization, without pre-invalidating the offer.
				adcsExec(w, "UPDATE worker_hosts SET mode='inspect' WHERE id=?", d.ID)
				l, err := w.app.Service.Workers.PollBinary(w.ctx, peer, adcsAgentRelease, "", workerchan.AgentPoll{Enrollment: true, EnrollmentRecovery: true})
				if err != nil || l.ID != "" {
					t.Fatalf("lease-time authorization accepted the offer: %v, %v", l.ID, err)
				}
				adcsExec(w, "UPDATE worker_hosts SET mode='deliver' WHERE id=?", d.ID)
				w.clk.Advance(5 * time.Second)
			}
			adcsTick(w)
			w.clk.Advance(2 * time.Minute)
			lease := adcsLease(w, peer, workerchan.SubmitCSR)
			if lease.Operation.Enrollment.Poll == 0 || !bytes.Equal(csr, lease.Operation.Enrollment.CSR) {
				t.Fatal("resumed operation must use a new call key and the original CSR")
			}
		})
	}
}

func TestADCSUnavailableBeforeOfferStaysSubmitting(t *testing.T) {
	for _, state := range []string{"inspect", "suspended", "revoked", "pending"} {
		t.Run(state, func(t *testing.T) {
			w, _, _, _, settings, d := newADCSWorld(t)
			c := w.admin()
			profile := id(w, c.must(201, "POST", adcsPath, settings))
			path := createADCSCertificate(w, profile, "before.svc.lab.test")
			host := "/api/v1/hosts/" + d.ID
			job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
			switch state {
			case "inspect":
				c.must(200, "POST", host+"/mode", map[string]string{"mode": "inspect"})
			case "suspended":
				adcsExec(w, "UPDATE worker_hosts SET suspension_reason=? WHERE id=?", cause.HostSuspended, d.ID)
			case "revoked":
				c.must(204, "POST", host+"/revoke", typedName(d.Name))
			case "pending":
				// An identity that fails authentication before the INSERT
				// produces ErrAuth, rather than a host Parked error.
				adcsExec(w, "UPDATE worker_hosts SET state='pending' WHERE id=?", d.ID)
			}
			adcsTick(w)
			j, err := w.app.Engine.Job(w.ctx, job)
			want := engine.JobNeedsAttention
			if state == "pending" {
				want = engine.JobQueued
			}
			if err != nil || j.State != want {
				t.Fatalf("expected job to park before offering the CSR: %+v, %v", j, err)
			}
			adcsAssertUnsent(w, job, 0)
		})
	}
}

func TestADCSReenrollmentInvalidatesAnUnleasedOffer(t *testing.T) {
	w, _, _, _, settings, d := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "reenroll.svc.lab.test")
	job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	adcsTick(w)
	// The confirmation path must invalidate an old offer even if the
	// revocation and operation cleanup did not occur together.
	adcsExec(w, "UPDATE worker_hosts SET state='revoked' WHERE id=?", d.ID)
	code := c.must(201, "POST", "/api/v1/hosts/enrolments", map[string]string{
		"hostname": d.Name, "address": d.Source, "environment": "lab",
	})["code"].(string)
	replacement, err := workerdouble.New(d.URL, d.Name, w.app.CA.Certificate(), w.clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	replacement.Key, replacement.Source = d.Key, d.Source
	httpStatus, err := replacement.Enrol(w.ctx, code)
	wantWorkerStatus(t, 202, httpStatus, err)
	activateWorker(t, w, replacement)
	var state, lease string
	if err := w.app.DB.SQL().QueryRow("SELECT state,lease FROM worker_operations WHERE job_id=?", job).Scan(&state, &lease); err != nil || state != "reported" || lease != "" {
		t.Fatalf("re-enrollment did not resolve the old unleased offer: %s %q, %v", state, lease, err)
	}
	w.clk.Advance(5 * time.Second)
	adcsTick(w)
	adcsAssertUnsent(w, job, 1)
}

func TestADCSRestoredOfferIsReconciledBeforeAnySubmit(t *testing.T) {
	w, _, _, peer, settings, _ := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "restored.svc.lab.test")
	job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	adcsTick(w)
	// Resume the saved job with the two relevant records written by restore.
	if err := w.app.Service.Audit.Append(w.ctx, audit.Event{Actor: "test", Action: "backup.restored", ObjectType: "instance", ObjectID: "test"}); err != nil {
		t.Fatal(err)
	}
	adcsExec(w, "UPDATE worker_operations SET state='unknown' WHERE job_id=?", job)
	w.clk.Advance(5 * time.Second)
	l := adcsLease(w, peer, workerchan.RetrieveRequest)
	if l.Operation.Enrollment.Intent != job || l.Operation.Enrollment.RequestID != 0 {
		t.Fatal("a restored snapshot cannot prove that the original offer was never taken")
	}
}

func TestADCSRevokedOfferNeverBecomesAmbiguous(t *testing.T) {
	w, _, _, _, settings, d := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "revoked.svc.lab.test")
	job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	adcsTick(w)
	c.must(204, "POST", "/api/v1/hosts/"+d.ID+"/revoke", typedName(d.Name))
	w.clk.Advance(5 * time.Second)
	adcsTick(w)
	w.clk.Advance(2 * time.Minute)
	adcsTick(w)
	adcsAssertUnsent(w, job, 1)
	j, err := w.app.Engine.Job(w.ctx, job)
	if err != nil || j.CauseCode != cause.HostRevoked {
		t.Fatalf("a revoked unleased host should park with its real cause: %+v, %v", j, err)
	}
}

func adcsTick(w *world) {
	w.t.Helper()
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		w.t.Fatal(err)
	}
}

func adcsExec(w *world, query string, args ...any) {
	w.t.Helper()
	if _, err := w.app.DB.SQL().Exec(query, args...); err != nil {
		w.t.Fatal(err)
	}
}

func adcsSavedCSR(w *world, job string) []byte {
	w.t.Helper()
	var csr []byte
	if err := w.app.DB.SQL().QueryRow("SELECT csr_der FROM adcs_requests WHERE job_id=?", job).Scan(&csr); err != nil {
		w.t.Fatal(err)
	}
	return csr
}

func adcsAssertUnsent(w *world, job string, offers int) {
	w.t.Helper()
	var state string
	var count, requestID int
	err := w.app.DB.SQL().QueryRow(`SELECT state,request_id,(SELECT count(*) FROM worker_operations WHERE job_id=r.job_id)
		FROM adcs_requests r WHERE job_id=?`, job).Scan(&state, &requestID, &count)
	if err != nil || state != "submitting" || requestID != 0 || count != offers {
		w.t.Fatalf("expected an unsent CSR with %d offers, got %q ID %d, offers %d: %v", offers, state, requestID, count, err)
	}
}

func TestADCSLostSubmitAndPendingApprovalResumeWithoutReissue(t *testing.T) {
	w, _, intermediate, peer, settings, _ := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "api.svc.lab.test")
	jobID := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	submit := adcsLease(w, peer, workerchan.SubmitCSR)
	csr, err := x509.ParseCertificateRequest(submit.Operation.Enrollment.CSR)
	if err != nil || csr.CheckSignature() != nil || len(csr.DNSNames) != 1 || csr.DNSNames[0] != "api.svc.lab.test" {
		t.Fatalf("unexpected enrollment CSR: %v, %v", csr, err)
	}
	if len(submit.Operation.Enrollment.CSR) == 0 || submit.Operation.Enrollment.Template != "VernimpLabTLS" {
		t.Fatal("wrong template or missing CSR")
	}

	w.clk.Advance(workerchan.LeaseDuration + time.Second)
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.restart()
	w.clk.Advance(2 * time.Minute)
	read := adcsLease(w, peer, workerchan.RetrieveRequest)
	if read.Operation.Enrollment.Intent != submit.Operation.Enrollment.Intent || read.Operation.Enrollment.RequestID != 0 {
		t.Fatal("lost report should read back only the original intent")
	}
	adcsReport(w, peer, read, workerchan.EnrollmentResult{State: "pending", RequestID: 73})
	w.clk.Advance(5 * time.Second)
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	pending := c.must(200, "GET", path, nil)["adcsRequest"].(map[string]any)
	if pending["state"] != "pending" || pending["requestId"] != float64(73) {
		t.Fatalf("unexpected certificate request status: %v", pending)
	}

	w.clk.Advance(24 * time.Hour)
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	j, err := w.app.Engine.Job(w.ctx, jobID)
	if err != nil || j.State != engine.JobNeedsAttention || j.CauseCode != cause.ADCSPending {
		t.Fatalf("pending request did not park with its cause: %+v, %v", j, err)
	}
	c = w.admin()
	c.must(409, "POST", path+"/force-renew", nil)
	c.must(202, "POST", "/api/v1/jobs/"+jobID+"/retry", nil)
	read = adcsLease(w, peer, workerchan.RetrieveRequest)
	if read.Operation.Enrollment.RequestID != 73 {
		t.Fatalf("retry read request %d, want 73", read.Operation.Enrollment.RequestID)
	}
	wrong := workerchan.Report{ID: read.ID, Lease: read.Lease, Status: "ok", Result: json.RawMessage(`{"state":"pending","request_id":74}`)}
	if err := w.app.Service.Workers.Report(w.ctx, peer, wrong); !errors.Is(err, workerchan.ErrInvalid) {
		t.Fatalf("a read-back report for another request was accepted: %v", err)
	}
	leaf := signTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(73), Subject: csr.Subject, DNSNames: csr.DNSNames, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
		NotBefore: w.clk.Now().Add(-time.Hour), NotAfter: w.clk.Now().Add(20 * 24 * time.Hour),
	}, intermediate.cert, intermediate.key, csr.PublicKey)
	adcsReport(w, peer, read, workerchan.EnrollmentResult{State: "issued", RequestID: 73, Leaf: leaf.Raw, Chain: [][]byte{intermediate.cert.Raw}})
	w.clk.Advance(5 * time.Second)
	w.drive()
	out := c.must(200, "GET", path, nil)
	if out["currentVersion"] != float64(1) || out["renewalSource"] != "template" || out["adcsRequest"].(map[string]any)["state"] != "issued" {
		t.Fatalf("the certificate did not become a template-renewed version: %v", out)
	}
	var submitted int
	if err := w.app.DB.SQL().QueryRow(`SELECT count(*) FROM worker_operations WHERE job_id=? AND json_extract(operation,'$.kind')='submit_csr'`, jobID).Scan(&submitted); err != nil || submitted != 1 {
		t.Fatalf("expected one durable submit, got %d: %v", submitted, err)
	}
	at, err := time.Parse(time.RFC3339, out["renewalStartsAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	w.clk.Set(at.Add(-25 * time.Hour))
	forceJob := w.admin().must(202, "POST", path+"/force-renew", nil)["jobId"].(string)
	forced := adcsLease(w, peer, workerchan.SubmitCSR)
	adcsReport(w, peer, forced, workerchan.EnrollmentResult{State: "pending", RequestID: 80})
	w.clk.Advance(5 * time.Second)
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.clk.Set(at)
	for range 2 {
		if _, err := w.step(); err != nil {
			t.Fatal(err)
		}
	}
	certID := strings.TrimPrefix(path, "/api/v1/certificates/")
	jobs, err := w.app.Engine.JobsOf(w.ctx, "issue", certID)
	if err != nil || len(jobs) != 2 || jobs[0].ID != forceJob || jobs[0].State != engine.JobNeedsAttention {
		t.Fatalf("the parked force renewal should hold the scheduled renewal: %+v, %v", jobs, err)
	}
	w.admin().must(202, "POST", "/api/v1/jobs/"+forceJob+"/retry", nil)
	read = adcsLease(w, peer, workerchan.RetrieveRequest)
	adcsReport(w, peer, read, workerchan.EnrollmentResult{State: "denied", RequestID: 80, Disposition: "Denied by the test CA."})
	w.clk.Advance(5 * time.Second)
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := w.step(); err != nil {
		t.Fatal(err)
	}
	renewal := adcsLease(w, peer, workerchan.SubmitCSR).Operation.Enrollment
	renewalCSR, err := x509.ParseCertificateRequest(renewal.CSR)
	if err != nil || renewal.Template != submit.Operation.Enrollment.Template ||
		renewal.Intent == submit.Operation.Enrollment.Intent || bytes.Equal(renewalCSR.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
		t.Fatalf("automatic renewal should use the same template with a new request and key: %v", err)
	}
}

func TestADCSRefusesForeignNamesAndRequiresProductionApproval(t *testing.T) {
	w, _, _, peer, settings, _ := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	foreign := map[string]any{"name": "foreign", "names": []string{"svc.lab.test", "not-svc.lab.test"}, "caProfileId": profile, "environment": "lab", "keyPolicy": "ecdsa-p256"}
	refused := c.must(400, "POST", "/api/v1/certificates", foreign)
	why, _ := refused["cause"].(map[string]any)
	if text := fmt.Sprint(refused["error"]); why["code"] != cause.CANamesNotAllowed || !strings.Contains(text, "Lab AD CS does not allow not-svc.lab.test.") {
		t.Fatalf("the refusal does not name the CA and the name: %v", refused)
	}
	if n := w.count(`SELECT count(*) FROM certificates`); n != 0 {
		t.Fatalf("a refused certificate was stored: %d", n)
	}

	// The names of the CA can change later: before the order, nothing is ordered.
	path := createADCSCertificate(w, profile, "svc.lab.test")
	allow := func(name string) {
		if _, err := w.app.DB.SQL().Exec(`UPDATE adcs_profiles SET allowed_names=json_array(?), allowed_suffixes='[]' WHERE ca_profile_id=?`, name, profile); err != nil {
			t.Fatal(err)
		}
	}
	certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
	allow("other.lab.test")
	c.must(400, "POST", path+"/issue", nil)
	c.must(400, "POST", path+"/force-renew", nil)
	c.must(400, "POST", "/api/v1/approvals/preview", map[string]any{"action": approval.ActionIssue, "certificateId": certificate})
	if n := w.count(`SELECT count(*) FROM jobs WHERE kind='issue'`); n != 0 {
		t.Fatalf("an order exists for a name that the CA does not allow: %d", n)
	}
	// Between the order and its start, the order itself refuses.
	allow("svc.lab.test")
	jobID := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	allow("other.lab.test")
	w.drive()
	j, err := w.app.Engine.Job(w.ctx, jobID)
	if err != nil || j.State != engine.JobFailed || j.CauseCode != cause.ADCSNamePolicy {
		t.Fatalf("foreign name was not refused: %+v, %v", j, err)
	}
	l, err := w.app.Service.Workers.PollBinary(w.ctx, peer, "1.1.14", "", workerchan.AgentPoll{Enrollment: true})
	if err != nil || l.ID != "" {
		t.Fatalf("worker got a lease for a refused name: %+v, %v", l, err)
	}

	settings["name"], settings["environment"] = "Production classification test", "production"
	profile = id(w, c.must(201, "POST", adcsPath, settings))
	path = createADCSCertificate(w, profile, "approved.svc.lab.test")
	w.refusedFor(c, "POST", path+"/issue", nil, "single-use")
	l, err = w.app.Service.Workers.PollBinary(w.ctx, peer, "1.1.14", "", workerchan.AgentPoll{Enrollment: true})
	if err != nil || l.ID != "" {
		t.Fatalf("worker got a lease without approval: %+v, %v", l, err)
	}
	w.singleUse(c, approval.ActionIssue, [2]string{"certificate", strings.TrimPrefix(path, "/api/v1/certificates/")})
	c.must(202, "POST", path+"/issue", nil)
	adcsLease(w, peer, workerchan.SubmitCSR)
}

func TestADCSDenialEndsTheRequest(t *testing.T) {
	w, _, _, peer, settings, _ := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "denied.svc.lab.test")
	jobID := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	l := adcsLease(w, peer, workerchan.SubmitCSR)
	const why = "The template denied this request."
	adcsReport(w, peer, l, workerchan.EnrollmentResult{State: "denied", RequestID: 74, Disposition: why})
	w.clk.Advance(5 * time.Second)
	w.drive()
	cert := c.must(200, "GET", path, nil)
	if cert["adcsRequest"].(map[string]any)["disposition"] != why {
		t.Fatalf("the CA disposition is missing: %v", cert["adcsRequest"])
	}
	j, err := w.app.Engine.Job(w.ctx, jobID)
	if err != nil || j.State != engine.JobFailed || j.CauseCode != cause.ADCSDenied || strings.Contains(j.LastError, why) {
		t.Fatalf("request should be terminal and keep the external text out of the job error: %+v, %v", j, err)
	}
	c.must(409, "POST", "/api/v1/jobs/"+jobID+"/retry", nil)
}

func TestADCSRecoversAnAmbiguousRequest(t *testing.T) {
	for _, decision := range []string{"read_back", "resubmit"} {
		t.Run(decision, func(t *testing.T) {
			w, root, intermediate, peer, settings, d := newADCSWorld(t)
			c := w.admin()
			profile := id(w, c.must(201, "POST", adcsPath, settings))
			path := createADCSCertificate(w, profile, "recover.svc.lab.test")
			certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
			id := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
			original := adcsLease(w, peer, workerchan.SubmitCSR)
			w.clk.Advance(workerchan.LeaseDuration + time.Second)
			adcsTick(w)
			w.clk.Advance(24 * time.Hour)
			adcsTick(w)
			c = w.admin()
			status := c.must(200, "GET", path, nil)["adcsRequest"].(map[string]any)
			if status["state"] != "unknown" || status["canRecover"] != true {
				t.Fatalf("the lost submit did not expose recovery: %v", status)
			}
			blocked := c.must(409, "POST", path+"/force-renew", nil)
			message, _ := json.Marshal(blocked)
			if !strings.Contains(string(message), "CA history") || !strings.Contains(string(message), "resubmitting") {
				t.Fatalf("force renewal did not explain both recovery actions: %s", message)
			}
			recovery := "/api/v1/jobs/" + id + "/adcs-recovery"
			w.user("operator").must(403, "POST", recovery, map[string]any{"decision": decision, "requestId": 73})
			c.must(400, "POST", recovery, map[string]any{"decision": "read_back", "requestId": -1})
			var l workerchan.Lease
			if decision == "read_back" {
				c.must(202, "POST", recovery, map[string]any{"decision": decision, "requestId": 74})
				wrong := adcsLease(w, peer, workerchan.RetrieveRequest)
				adcsReport(w, peer, wrong, workerchan.EnrollmentResult{State: "denied", RequestID: 74, Disposition: "Denied by the test CA."})
				w.clk.Advance(5 * time.Second)
				adcsTick(w)
				state := c.must(200, "GET", path, nil)["adcsRequest"].(map[string]any)
				if state["canRecover"] != true || state["disposition"] != cause.ADCSCandidateDenied {
					t.Fatalf("denial of an unconfirmed candidate resolved the original request: %v", state)
				}
				c.must(202, "POST", recovery, map[string]any{"decision": decision, "requestId": 73})
				l = adcsLease(w, peer, workerchan.RetrieveRequest)
				if l.Operation.Enrollment.RequestID != 73 || len(l.Operation.Enrollment.CSR) != 0 {
					t.Fatal("read-back must target the operator's exact ID without submitting")
				}
			} else {
				input := map[string]string{"decision": decision}
				c.must(403, "POST", recovery, input)
				need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]string{"action": approval.ActionADCSResubmit, "jobId": id})
				if need["required"] != "single_use" {
					t.Fatalf("missing single-use requirement: %v", need)
				}
				w.singleUse(c, approval.ActionADCSResubmit, [2]string{"job", id})
				c.must(403, "POST", recovery, input)
				grant := w.singleUse(c, approval.ActionADCSResubmit, [2]string{"job", id}, [2]string{"certificate", certificate},
					[2]string{"ca_profile", profile}, [2]string{"worker_host", d.ID})["id"].(string)
				c.must(202, "POST", recovery, input)
				c.must(409, "POST", recovery, input)
				adcsTick(w)
				old, err := w.app.Service.Workers.PollBinary(w.ctx, peer, "1.1.16", "", workerchan.AgentPoll{Enrollment: true})
				if err != nil || old.ID != "" {
					t.Fatalf("an older worker received a recovery operation: %v, %v", old.ID, err)
				}
				l = adcsLease(w, peer, workerchan.SubmitCSR)
				e := l.Operation.Enrollment
				if !e.Resubmit || !bytes.Equal(e.CSR, original.Operation.Enrollment.CSR) || l.ID == original.ID {
					t.Fatal("approved recovery must submit the saved CSR with a new lease")
				}
				var usedBy string
				if err := w.app.DB.SQL().QueryRow("SELECT used_by FROM approvals WHERE id=? AND state='used'", grant).Scan(&usedBy); err != nil || usedBy != id {
					t.Fatalf("approval was not spent for the original job: %q, %v", usedBy, err)
				}
			}
			csr, err := x509.ParseCertificateRequest(original.Operation.Enrollment.CSR)
			if err != nil {
				t.Fatal(err)
			}
			leaf := signTestCertificate(t, adcsLeafTemplate(w, csr), intermediate.cert, intermediate.key, csr.PublicKey)
			adcsReport(w, peer, l, workerchan.EnrollmentResult{State: "issued", RequestID: 73, Leaf: leaf.Raw, Chain: [][]byte{intermediate.cert.Raw, root.cert.Raw}})
			w.clk.Advance(5 * time.Second)
			adcsTick(w)
			v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), certificate)
			if err != nil {
				t.Fatal(err)
			}
			if v.ChainPEM != string(pki.EncodeCertificatesPEM(intermediate.cert)) || v.OrderID != id {
				t.Fatal("version must use the original job and omit the root from the chain")
			}
		})
	}
}

func adcsLeafTemplate(w *world, csr *x509.CertificateRequest) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(73), Subject: csr.Subject, DNSNames: csr.DNSNames,
		NotBefore: w.clk.Now().Add(-time.Hour), NotAfter: w.clk.Now().Add(20 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}

func TestADCSRejectsAnIssuedCertificateOutsideItsCSRAndUsagePolicy(t *testing.T) {
	w, root, intermediate, peer, settings, _ := newADCSWorld(t)
	foreign, unrelated := newTestCAChain(w, 2)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	cases := []struct {
		name   string
		change func(*x509.Certificate)
	}{
		{"wrong-key", func(*x509.Certificate) {}},
		{"extra-san", func(leaf *x509.Certificate) { leaf.DNSNames = append(leaf.DNSNames, "extra.svc.lab.test") }},
		{"missing-san", func(leaf *x509.Certificate) { leaf.DNSNames = nil }},
		{"foreign-cn", func(leaf *x509.Certificate) { leaf.Subject.CommonName = "foreign.svc.lab.test" }},
		{"foreign-root", func(*x509.Certificate) {}},
		{"missing-intermediate", func(*x509.Certificate) {}},
		{"ca-leaf", func(leaf *x509.Certificate) { leaf.IsCA, leaf.BasicConstraintsValid = true, true }},
		{"no-key-usage", func(leaf *x509.Certificate) { leaf.KeyUsage = 0 }},
		{"non-tls-key-usage", func(leaf *x509.Certificate) { leaf.KeyUsage = x509.KeyUsageContentCommitment }},
		{"cert-sign", func(leaf *x509.Certificate) { leaf.KeyUsage |= x509.KeyUsageCertSign }},
		{"crl-sign", func(leaf *x509.Certificate) { leaf.KeyUsage |= x509.KeyUsageCRLSign }},
		{"no-server-auth", func(leaf *x509.Certificate) { leaf.ExtKeyUsage = nil }},
		{"any-purpose", func(leaf *x509.Certificate) { leaf.ExtKeyUsage = append(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) }},
		{"client-auth", func(leaf *x509.Certificate) { leaf.ExtKeyUsage = append(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) }},
		{"code-signing", func(leaf *x509.Certificate) { leaf.ExtKeyUsage = append(leaf.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) }},
		{"smartcard-logon", func(leaf *x509.Certificate) {
			leaf.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}}
		}},
		{"pkinit-client", func(leaf *x509.Certificate) {
			leaf.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 2, 3, 4}}
		}},
		{"certificate-request-agent", func(leaf *x509.Certificate) {
			leaf.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 20, 2, 1}}
		}},
		{"directory-name", func(leaf *x509.Certificate) {
			// A GeneralName Go doesn't expose on Certificate. Reuse an ASN.1
			// library to include it alongside the expected DNS identity.
			raw, err := asn1.Marshal([]asn1.RawValue{
				{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(leaf.DNSNames[0])},
				{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: []byte{0x30, 0x00}},
			})
			if err != nil {
				t.Fatal(err)
			}
			leaf.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: raw}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := createADCSCertificate(w, profile, tc.name+".svc.lab.test")
			job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
			lease := adcsLease(w, peer, workerchan.SubmitCSR)
			csr, err := x509.ParseCertificateRequest(lease.Operation.Enrollment.CSR)
			if err != nil {
				t.Fatal(err)
			}
			template := adcsLeafTemplate(w, csr)
			tc.change(template)
			parent, publicKey := intermediate, csr.PublicKey
			if tc.name == "foreign-root" {
				parent = foreign
			}
			if tc.name == "wrong-key" {
				publicKey = intermediate.key.Public()
			}
			leaf := signTestCertificate(t, template, parent.cert, parent.key, publicKey)
			chain := [][]byte{parent.cert.Raw}
			if tc.name == "missing-intermediate" {
				chain = [][]byte{unrelated.cert.Raw, foreign.cert.Raw}
			}
			adcsReport(w, peer, lease, workerchan.EnrollmentResult{State: "issued", RequestID: 73, Leaf: leaf.Raw, Chain: chain})
			w.clk.Advance(5 * time.Second)
			adcsTick(w)
			j, err := w.app.Engine.Job(w.ctx, job)
			if err != nil || j.State != engine.JobFailed || j.CauseCode != cause.ADCSInvalidCertificate {
				t.Fatalf("invalid issued certificate was not failed: %+v, %v", j, err)
			}
			if tc.name == "no-key-usage" && !strings.Contains(j.LastError, "without a Key Usage extension") {
				t.Fatalf("missing Key Usage extension did not identify the template fix: %s", j.LastError)
			}
			if tc.name == "missing-intermediate" && (!strings.Contains(j.LastError, "no valid path") || strings.Contains(j.LastError, pki.Fingerprint(foreign.cert))) {
				t.Fatalf("unrelated root is not proof of the issuer: %s", j.LastError)
			}
			if tc.name == "foreign-root" {
				detail, _ := c.must(200, "GET", path+"?include=destinations", nil)["latestIssueJob"].(map[string]any)
				if !strings.HasPrefix(strings.TrimPrefix(j.LastError, "terminal: "), "The AD CS certificate chains to another root") || strings.Count(j.LastError, "(SHA-256 ") != 2 {
					t.Fatalf("the certificate page cannot identify the root comparison: %v", j.LastError)
				}
				for _, fact := range []string{"another root", pki.Fingerprint(root.cert), pki.Fingerprint(foreign.cert), "Issued Certificates", "request 73", "Revoke"} {
					if !strings.Contains(j.LastError, fact) || detail["error"] != j.LastError {
						t.Fatalf("missing %q from certificate page: %v", fact, detail["error"])
					}
				}
			}
			if _, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), strings.TrimPrefix(path, "/api/v1/certificates/")); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("issued but invalid leaf became a version: %v", err)
			}
		})
	}
}

func TestADCSOptInAllowsClientAuthAndProfileIsLockedDuringEnrollment(t *testing.T) {
	w, _, intermediate, peer, settings, _ := newADCSWorld(t)
	c := w.admin()
	settings["allowClientAuth"] = true
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	edit := "/api/v1/ca-profiles/" + profile + "/adcs"
	path := createADCSCertificate(w, profile, "client.svc.lab.test")
	c.must(202, "POST", path+"/issue", nil)
	l := adcsLease(w, peer, workerchan.SubmitCSR)
	settings["allowClientAuth"] = false
	c.must(409, "PUT", edit, settings)
	csr, err := x509.ParseCertificateRequest(l.Operation.Enrollment.CSR)
	if err != nil {
		t.Fatal(err)
	}
	template := adcsLeafTemplate(w, csr)
	template.ExtKeyUsage = append(template.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	leaf := signTestCertificate(t, template, intermediate.cert, intermediate.key, csr.PublicKey)
	adcsReport(w, peer, l, workerchan.EnrollmentResult{State: "issued", RequestID: 73, Leaf: leaf.Raw, Chain: [][]byte{intermediate.cert.Raw}})
	w.clk.Advance(5 * time.Second)
	adcsTick(w)
	if v := c.must(200, "GET", path, nil)["currentVersion"]; v != float64(1) {
		t.Fatalf("the profile's explicit client authentication opt-in was ignored: %v", v)
	}
	c.must(204, "PUT", edit, settings)
}

func TestADCSRefusedSubmitAndReadBack(t *testing.T) {
	for _, step := range []string{workerchan.SubmitCSR, workerchan.RetrieveRequest} {
		t.Run(step, func(t *testing.T) {
			w, _, _, peer, settings, _ := newADCSWorld(t)
			c := w.admin()
			profile := id(w, c.must(201, "POST", adcsPath, settings))
			path := createADCSCertificate(w, profile, "refused.svc.lab.test")
			job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
			l := adcsLease(w, peer, workerchan.SubmitCSR)
			var requestID int32
			if step == workerchan.RetrieveRequest {
				adcsReport(w, peer, l, workerchan.EnrollmentResult{State: "pending", RequestID: 73})
				w.clk.Advance(5 * time.Second)
				adcsTick(w)
				w.clk.Advance(2 * time.Minute)
				l = adcsLease(w, peer, step)
				requestID = 73
			}
			adcsReport(w, peer, l, workerchan.EnrollmentResult{State: "refused", RequestID: requestID, Disposition: "adcs_pair_not_allowed"})
			w.clk.Advance(5 * time.Second)
			adcsTick(w)
			j, err := w.app.Engine.Job(w.ctx, job)
			want := engine.JobFailed
			if step == workerchan.RetrieveRequest {
				want = engine.JobNeedsAttention
			}
			if err != nil || j.State != want || j.CauseCode != "adcs_pair_not_allowed" {
				t.Fatalf("wrong state for refused %s: %+v, %v", step, j, err)
			}
			if step == workerchan.RetrieveRequest {
				c.must(409, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", settings)
				c.must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
				if got := adcsLease(w, peer, step).Operation.Enrollment.RequestID; got != 73 {
					t.Fatalf("read-back refusal lost ID 73: %d", got)
				}
			}
		})
	}
}

func TestADCSScheduledRenewalResumesAnUnleasedSubmit(t *testing.T) {
	w, _, intermediate, peer, settings, d := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "renew.svc.lab.test")
	c.must(202, "POST", path+"/issue", nil)
	issue := adcsLease(w, peer, workerchan.SubmitCSR)
	csr, err := x509.ParseCertificateRequest(issue.Operation.Enrollment.CSR)
	if err != nil {
		t.Fatal(err)
	}
	leaf := signTestCertificate(t, adcsLeafTemplate(w, csr), intermediate.cert, intermediate.key, csr.PublicKey)
	adcsReport(w, peer, issue, workerchan.EnrollmentResult{State: "issued", RequestID: 73, Leaf: leaf.Raw, Chain: [][]byte{intermediate.cert.Raw}})
	w.clk.Advance(5 * time.Second)
	adcsTick(w)

	at, err := time.Parse(time.RFC3339, c.must(200, "GET", path, nil)["renewalStartsAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	w.clk.Set(at)
	if _, err := w.step(); err != nil {
		t.Fatal(err)
	}
	certID := strings.TrimPrefix(path, "/api/v1/certificates/")
	renewal, err := w.app.Engine.LatestJobOf(w.ctx, "issue", certID)
	if err != nil || renewal.Params["action"] != approval.ActionRenew {
		t.Fatalf("expected a scheduled renewal: %+v, %v", renewal, err)
	}
	saved := adcsSavedCSR(w, renewal.ID)
	c = w.admin()
	host := "/api/v1/hosts/" + d.ID
	c.must(200, "POST", host+"/mode", map[string]string{"mode": "inspect"})
	w.clk.Advance(5 * time.Second)
	adcsTick(w)
	w.clk.Advance(2 * time.Minute)
	adcsTick(w)
	parked, err := w.app.Engine.Job(w.ctx, renewal.ID)
	if err != nil || parked.State != engine.JobNeedsAttention || parked.CauseCode != cause.HostInspectOnly {
		t.Fatalf("renewal should be parked for Inspect mode: %+v, %v", parked, err)
	}
	c.must(200, "POST", host+"/mode", map[string]string{"mode": "deliver"})
	w.clk.Advance(48 * time.Hour)
	if _, err := w.step(); err != nil {
		t.Fatal(err)
	}
	l := adcsLease(w, peer, workerchan.SubmitCSR)
	if e := l.Operation.Enrollment; e.Intent != renewal.ID || !bytes.Equal(e.CSR, saved) || e.Resubmit {
		t.Fatal("automatic renewal must resume its unleased CSR in the original job")
	}
	// A proven non-dispatch also permits the same CSR to be reoffered.
	adcsReport(w, peer, l, workerchan.EnrollmentResult{State: "not_submitted", Disposition: cause.ADCSRPCNotDispatched})
	w.clk.Advance(5 * time.Second)
	adcsTick(w)
	w.clk.Advance(10 * time.Minute)
	next := adcsLease(w, peer, workerchan.SubmitCSR)
	if next.ID == l.ID || !bytes.Equal(next.Operation.Enrollment.CSR, saved) {
		t.Fatal("a proven failed dispatch should reoffer the same CSR under a new call key")
	}
}

func TestADCSLargeCSRUsesEnrollmentPollLimit(t *testing.T) {
	w, _, _, _, settings, agent := newADCSWorld(t)
	c := w.admin()
	caID := id(w, c.must(201, "POST", adcsPath, settings))
	names := make([]string, 100)
	label := strings.Repeat("x", 58)
	for i := range names {
		names[i] = fmt.Sprintf("%02d.%s.%s.%s.%s.svc.lab.test", i, label, label, label, label)
	}
	certID := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Large CSR", "names": names, "caProfileId": caID, "environment": "lab", "keyPolicy": "ecdsa-p256",
	}))
	c.must(202, "POST", "/api/v1/certificates/"+certID+"/issue", nil)
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: agent.Roots, Certificates: []tls.Certificate{agent.Peer}, Time: w.clk.Now,
	}}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(w.ctx, "POST", agent.URL+workerPrefix+"poll", strings.NewReader(`{"agent_version":"1.1.15"}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Vernimp-Worker-Version", "1")
	request.Header.Set("Vernimp-Agent-Enrollment", "1")
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 || len(raw) <= 32<<10 || response.Header.Get("Vernimp-Agent-Enrollment") != "1" {
		t.Fatalf("expected the extended enrollment response, got HTTP %d, %d bytes: %v", response.StatusCode, len(raw), err)
	}
}

func init() {
	registerEndpointChecks(beforeSignOut, "AD CS profiles", func(w *world, _ *client) {
		_, _, peer, settings, _ := adcsFixture(w)
		c := w.admin()
		profile := id(w, c.must(201, "POST", adcsPath, settings))
		settings["name"] = "Updated AD CS"
		c.must(204, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", settings)
		profiles := c.must(200, "GET", "/api/v1/ca-profiles", nil)["caProfiles"].([]any)
		for _, raw := range profiles {
			p := raw.(map[string]any)
			if p["id"] == profile && p["name"] == "Updated AD CS" && p["source"] == "adcs-agent" {
				path := createADCSCertificate(w, profile, "inventory.svc.lab.test")
				job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
				submit := adcsLease(w, peer, workerchan.SubmitCSR)
				adcsReport(w, peer, submit, workerchan.EnrollmentResult{State: "parked", Disposition: cause.ADCSCAError})
				w.clk.Advance(5 * time.Second)
				adcsTick(w)
				c.must(202, "POST", "/api/v1/jobs/"+job+"/adcs-recovery", map[string]any{"decision": "read_back", "requestId": 73})
				read := adcsLease(w, peer, workerchan.RetrieveRequest)
				adcsReport(w, peer, read, workerchan.EnrollmentResult{State: "denied", RequestID: 73, Disposition: "Denied by the test CA."})
				w.clk.Advance(5 * time.Second)
				adcsTick(w)
				return
			}
		}
		w.t.Fatalf("updated AD CS profile missing in %v", profiles)
	})
}
