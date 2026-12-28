package e2e_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const deviceAgentRelease = "1.1.51"

// deviceCA is an AD CS CA behind the agent double, and a profile that devices
// enroll with there.
type deviceCA struct {
	*world
	peer         workerchan.Peer
	agent        *workerdouble.Double // the same host as peer, over HTTP
	intermediate testCA
	ca           string
	next         int32
	release      string
}

func newDeviceCA(t *testing.T, environment string) *deviceCA {
	t.Helper()
	w, _, intermediate, peer, settings, agent := newADCSWorld(t)
	w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	enableSCEP(w)
	settings["environment"] = environment
	d := &deviceCA{world: w, peer: peer, agent: agent, intermediate: intermediate, next: 100, release: deviceAgentRelease}
	d.ca = id(w, w.admin().must(201, "POST", adcsPath, settings))
	d.poll() // the host reports its release
	return d
}

func (d *deviceCA) body(name, authorization string) map[string]any {
	return map[string]any{"name": name, "caId": d.ca, "template": "VernimpDevice", "authorization": authorization, "allowRenewal": true, "renewalDays": 90,
		"extendedKeyUsages": []string{"client_auth"}, "names": map[string]any{"dns": []string{"*.lab.example.test"}}}
}

func (d *deviceCA) poll() workerchan.Lease {
	d.t.Helper()
	l, err := d.app.Service.Workers.PollBinary(d.ctx, d.peer, d.release, "", workerchan.AgentPoll{Enrollment: true, EnrollmentRecovery: true, ADCSPermission: workerchan.ADCSPermissionFile})
	if err != nil {
		d.t.Fatal(err)
	}
	return l
}

// lease runs the engine and takes the operation the agent gets then.
func (d *deviceCA) lease(kind string) workerchan.Lease {
	d.t.Helper()
	d.clk.Advance(5 * time.Second)
	adcsTick(d.world)
	l := d.poll()
	if l.Operation.Kind != kind {
		d.t.Fatalf("the agent got %q, want %q\n%s", l.Operation.Kind, kind, d.jobs())
	}
	if e := l.Operation.Enrollment; e != nil && (e.Device || (e.Devices != nil) != (kind == workerchan.SubmitCSR) || e.Resubmit) {
		d.t.Fatalf("operation = %+v", e)
	}
	return l
}

func (d *deviceCA) report(l workerchan.Lease, result workerchan.EnrollmentResult) {
	d.t.Helper()
	adcsReport(d.world, d.peer, l, result)
	d.clk.Advance(5 * time.Second)
	adcsTick(d.world)
}

// sign issues for the CSR what a template that takes the names from the request
// does. change turns it into something else.
func (d *deviceCA) sign(der []byte, change func(*x509.Certificate) any) workerchan.EnrollmentResult {
	d.t.Helper()
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		d.t.Fatal(err)
	}
	d.next++
	cert := &x509.Certificate{SerialNumber: big.NewInt(int64(d.next)), RawSubject: csr.RawSubject, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: d.clk.Now().Add(-time.Hour), NotAfter: d.clk.Now().Add(60 * 24 * time.Hour)}
	for _, e := range csr.Extensions {
		if e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			cert.ExtraExtensions = append(cert.ExtraExtensions, e)
		}
	}
	key := csr.PublicKey
	if change != nil {
		if other := change(cert); other != nil {
			key = other
		}
	}
	leaf := signTestCertificate(d.t, cert, d.intermediate.cert, d.intermediate.key, key)
	return workerchan.EnrollmentResult{State: "issued", RequestID: d.next, Leaf: leaf.Raw, Chain: [][]byte{d.intermediate.cert.Raw}}
}

// submissions counts what may have reached the CA: every submission that an
// agent was given.
func (d *deviceCA) submissions() int {
	d.t.Helper()
	var n int
	if err := d.app.DB.SQL().QueryRow(`SELECT count(*) FROM worker_operations WHERE json_extract(operation,'$.kind')='submit_csr' AND lease<>''`).Scan(&n); err != nil {
		d.t.Fatal(err)
	}
	return n
}

func (d *deviceCA) wantSubmissions(want int) {
	d.t.Helper()
	if n := d.submissions(); n != want {
		d.t.Fatalf("%d submissions, want %d\n%s", n, want, d.jobs())
	}
}

func (d *deviceCA) reopen() {
	d.t.Helper()
	d.restart()
	enableSCEP(d.world)
}

// at gives the device the address the server has after a restart.
func (d *deviceCA) at(device *scepDevice) *scepDevice {
	_, path, _ := strings.Cut(device.url, "/scep/")
	device.url = d.srv.URL + "/scep/" + path
	return device
}

func (d *deviceCA) profile(body map[string]any) (path, url string) {
	d.t.Helper()
	created := d.admin().must(201, "POST", scepProfiles, body)
	if created["issuer"] != "adcs" || created["template"] != body["template"] {
		d.t.Fatalf("created profile = %v", created)
	}
	return scepProfiles + "/" + created["id"].(string), created["url"].(string)
}

func (d *deviceCA) challenge(path string, names ...string) string {
	d.t.Helper()
	return d.admin().must(201, "POST", path+"/challenges", map[string]any{"names": names})["challenge"].(string)
}

func (d *deviceCA) history(path string) map[string]any {
	d.t.Helper()
	return scepHistory(d.admin(), path)[0]
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSCEPFromAnADCSCA(t *testing.T) { exerciseSCEPADCS(t) }

func exerciseSCEPADCS(t *testing.T) *world {
	t.Helper()
	d := newDeviceCA(t, "lab")
	admin := d.admin()
	admin.must(200, "GET", d.registrations(), nil)
	path, url := d.profile(d.body("Laptops", "one_time"))
	const name = "laptop.lab.example.test"
	secret := d.challenge(path, name)
	device := newSCEPDevice(d.world, url)
	for range 2 {
		if reply := device.enroll(name, secret); reply.PKIStatus != wire.PENDING {
			t.Fatalf("enrollment answers %v %v", reply.PKIStatus, reply.FailInfo)
		}
	}
	submit := d.lease(workerchan.SubmitCSR)
	csr, err := x509.ParseCertificateRequest(submit.Operation.Enrollment.CSR)
	if err != nil || csr.CheckSignature() != nil || !device.key.PublicKey.Equal(csr.PublicKey) || submit.Operation.Enrollment.Template != "VernimpDevice" {
		t.Fatalf("submitted %+v, %v", submit.Operation.Enrollment, err)
	}
	// The template waits for the CA manager.
	d.report(submit, workerchan.EnrollmentResult{State: "pending", RequestID: 73})
	if reply := device.enroll(name, secret); reply.PKIStatus != wire.PENDING {
		t.Fatalf("while the CA manager decides: %v", reply.PKIStatus)
	}
	if h := d.history(path); h["state"] != "issuing" || h["adcsRequestId"] != 73.0 {
		t.Fatalf("history = %v", h)
	}
	d.clk.Advance(2 * time.Minute)
	read := d.lease(workerchan.RetrieveRequest)
	if read.Operation.Enrollment.RequestID != 73 || len(read.Operation.Enrollment.CSR) != 0 {
		t.Fatalf("read-back = %+v", read.Operation.Enrollment)
	}
	issued := d.sign(submit.Operation.Enrollment.CSR, nil)
	issued.RequestID = 73
	d.report(read, issued)
	d.drive()
	first := device.enroll(name, secret)
	if first.PKIStatus != wire.SUCCESS || !device.key.PublicKey.Equal(first.Certificate.PublicKey) || !slices.Equal(first.Certificate.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Fatalf("after the issuance: %v %v\n%s", first.PKIStatus, first.FailInfo, d.jobs())
	}
	h := d.history(path)
	certificate := "/api/v1/certificates/" + h["certificateId"].(string)
	if view := admin.must(200, "GET", certificate, nil); h["state"] != "issued" || view["source"] != "scep" || view["keyDeliveryRestricted"] != true {
		t.Fatalf("history = %v, inventory = %v", h, view)
	}
	var keys int
	if err := d.app.DB.SQL().QueryRow(`SELECT (SELECT count(*) FROM versions WHERE key_secret_id<>'')+(SELECT count(*) FROM adcs_requests WHERE key_secret_id<>'')`).Scan(&keys); err != nil || keys != 0 {
		t.Fatalf("%d keys were stored, %v", keys, err)
	}
	admin.must(409, "POST", certificate+"/issue", nil)
	admin.must(409, "POST", certificate+"/force-renew", nil)

	// The device renews with a new key, signed with its certificate.
	device.cert = first.Certificate
	next := newRSAKey(t)
	if reply := device.send(wire.RenewalReq, next, name, ""); reply.PKIStatus != wire.PENDING {
		t.Fatalf("renewal answers %v %v", reply.PKIStatus, reply.FailInfo)
	}
	renewal := d.lease(workerchan.SubmitCSR)
	d.report(renewal, d.sign(renewal.Operation.Enrollment.CSR, nil))
	d.drive()
	renewed := device.send(wire.RenewalReq, next, name, "")
	if renewed.PKIStatus != wire.SUCCESS || !next.PublicKey.Equal(renewed.Certificate.PublicKey) {
		t.Fatalf("after the renewal: %v %v\n%s", renewed.PKIStatus, renewed.FailInfo, d.jobs())
	}
	d.wantSubmissions(2)

	// A revocation at the CA is recorded by hand and ends the renewals.
	h = d.history(path)
	mark := path + "/requests/" + h["id"].(string) + "/revoked"
	d.user("operator").must(403, "POST", mark, nil)
	admin = d.admin()
	admin.must(204, "POST", mark, nil)
	admin.must(204, "POST", mark, nil)
	admin.must(404, "POST", path+"/requests/unknown/revoked", nil)
	admin.must(204, "POST", path+"/resume", nil) // it is not stopped, so nothing changes
	if h := d.history(path); h["revoked"] != true {
		t.Fatalf("history = %v", h)
	}
	device.cert, device.key = renewed.Certificate, next
	if reply := device.send(wire.RenewalReq, newRSAKey(t), name, ""); reply.PKIStatus != wire.FAILURE || d.history(path)["cause"] != "revoked" {
		t.Fatalf("a revoked certificate renews: %v", reply.PKIStatus)
	}
	d.wantSubmissions(2)
	return d.world
}

// Whatever happens between the request and the certificate, the CA gets the CSR
// once.
func TestSCEPADCSSubmitsOnce(t *testing.T) {
	const name = "laptop.lab.example.test"
	for step, fail := range map[string]func(*testing.T, *deviceCA){
		"restart before the offer": func(_ *testing.T, d *deviceCA) { d.reopen() },
		"restart after the offer": func(_ *testing.T, d *deviceCA) {
			adcsTick(d.world)
			d.reopen()
		},
		"lost answer": func(t *testing.T, d *deviceCA) {
			submit := d.lease(workerchan.SubmitCSR)
			d.clk.Advance(workerchan.LeaseDuration + time.Second)
			adcsTick(d.world)
			d.reopen()
			d.clk.Advance(2 * time.Minute)
			read := d.lease(workerchan.RetrieveRequest)
			if read.Operation.Enrollment.Intent != submit.Operation.Enrollment.Intent {
				t.Fatal("the read-back asks for another request")
			}
			d.report(read, d.sign(submit.Operation.Enrollment.CSR, nil))
		},
		"restart after the answer": func(_ *testing.T, d *deviceCA) {
			submit := d.lease(workerchan.SubmitCSR)
			adcsReport(d.world, d.peer, submit, d.sign(submit.Operation.Enrollment.CSR, nil))
			d.reopen()
		},
		"restart after the issuance": func(_ *testing.T, d *deviceCA) {
			submit := d.lease(workerchan.SubmitCSR)
			d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
			d.drive()
			d.reopen()
		},
	} {
		t.Run(step, func(t *testing.T) {
			d := newDeviceCA(t, "lab")
			path, url := d.profile(d.body("Laptops", "one_time"))
			secret := d.challenge(path, name)
			device := newSCEPDevice(d.world, url)
			device.enroll(name, secret)
			fail(t, d)
			d.at(device)
			if d.submissions() == 0 {
				if reply := device.enroll(name, secret); reply.PKIStatus != wire.PENDING {
					t.Fatalf("the repeated request answers %v", reply.PKIStatus)
				}
				d.clk.Advance(2 * time.Minute)
				submit := d.lease(workerchan.SubmitCSR)
				d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
			}
			d.clk.Advance(5 * time.Second)
			d.drive()
			for range 2 {
				if reply := device.enroll(name, secret); reply.PKIStatus != wire.SUCCESS {
					t.Fatalf("the device gets %v %v\n%s", reply.PKIStatus, reply.FailInfo, d.jobs())
				}
			}
			d.wantSubmissions(1)
			if len(d.jobsOfKind("issue")) != 1 {
				t.Fatalf("orders:\n%s", d.jobs())
			}
		})
	}
}

// Nobody can tell what became of the request. It is never sent again, and only
// an administrator who looked at the CA ends it.
func TestSCEPADCSUnknownOutcomeIsClosedByHand(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	const name = "laptop.lab.example.test"
	secret := d.challenge(path, name)
	device := newSCEPDevice(d.world, url)
	device.enroll(name, secret)
	d.lease(workerchan.SubmitCSR)
	d.clk.Advance(workerchan.LeaseDuration + time.Second)
	adcsTick(d.world)
	d.clk.Advance(24 * time.Hour)
	adcsTick(d.world)
	job := d.newestJob()
	if job.State != engine.JobNeedsAttention {
		t.Fatalf("job = %+v", job)
	}
	admin := d.admin()
	recovery := "/api/v1/jobs/" + job.ID + "/adcs-recovery"
	if out := admin.must(409, "POST", recovery, map[string]any{"decision": "resubmit"}); !strings.Contains(fmt.Sprint(out), "only once") {
		t.Fatalf("resubmission = %v", out)
	}
	admin.must(409, "POST", "/api/v1/approvals/preview", map[string]any{"action": "adcs_resubmit", "jobId": job.ID})
	if reply := device.enroll(name, secret); reply.PKIStatus != wire.PENDING {
		t.Fatalf("the waiting device gets %v", reply.PKIStatus)
	}
	view := admin.must(200, "GET", "/api/v1/certificates/"+job.SubjectID, nil)["adcsRequest"].(map[string]any)
	if view["device"] != true || view["canRecover"] != true {
		t.Fatalf("request = %v", view)
	}
	d.user("operator").must(403, "POST", recovery, map[string]any{"decision": "close"})
	admin.must(202, "POST", recovery, map[string]any{"decision": "close"})
	admin.must(409, "POST", recovery, map[string]any{"decision": "close"})
	admin.must(409, "POST", "/api/v1/jobs/"+job.ID+"/retry", nil)
	for range 2 {
		if reply := device.enroll(name, secret); reply.PKIStatus != wire.FAILURE {
			t.Fatalf("the closed request answers %v", reply.PKIStatus)
		}
	}
	if h := scepHistory(admin, path); len(h) != 1 || h[0]["cause"] != "adcs_closed" {
		t.Fatalf("history = %v", h)
	}
	fresh := newSCEPDevice(d.world, url)
	if reply := fresh.enroll(name, d.challenge(path, name)); reply.PKIStatus != wire.PENDING {
		t.Fatalf("a new request answers %v %v", reply.PKIStatus, reply.FailInfo)
	}
	submit := d.lease(workerchan.SubmitCSR)
	if csr, err := x509.ParseCertificateRequest(submit.Operation.Enrollment.CSR); err != nil || !fresh.key.PublicKey.Equal(csr.PublicKey) {
		t.Fatalf("the closed request was sent again, %v", err)
	}
}

func TestSCEPADCSDenialIsFinal(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "manual"))
	const name = "laptop.lab.example.test"
	device := newSCEPDevice(d.world, url)
	device.enroll(name, "")
	if len(d.jobsOfKind("issue")) != 0 {
		t.Fatal("a request without approval was ordered")
	}
	admin := d.admin()
	admin.must(204, "POST", path+"/requests/"+d.history(path)["id"].(string)+"/approve", nil)
	submit := d.lease(workerchan.SubmitCSR)
	const why = "Denied by the test CA."
	d.report(submit, workerchan.EnrollmentResult{State: "denied", RequestID: 74, Disposition: why})
	checkRetry := func() {
		t.Helper()
		job := d.newestJob()
		status, out := d.admin().do("POST", "/api/v1/jobs/"+job.ID+"/retry", nil, nil)
		if message := fmt.Sprint(out); status != 409 || !strings.Contains(message, "device must send a new request") || strings.Contains(message, "Order the certificate again") {
			t.Errorf("retry of %s device order: %d %v", job.State, status, out)
		}
	}
	checkRetry()
	d.clk.Advance(48 * time.Hour)
	for range 2 {
		if reply := device.enroll(name, ""); reply.PKIStatus != wire.FAILURE {
			t.Fatalf("the denied request answers %v", reply.PKIStatus)
		}
	}
	h := scepHistory(d.admin(), path)
	if len(h) != 1 || h[0]["state"] != "refused" || h[0]["cause"] != "adcs_denied" || h[0]["adcsRequestId"] != 74.0 || h[0]["caMessage"] != why {
		t.Fatalf("history = %v", h)
	}
	if job := d.newestJob(); job.State != engine.JobCancelled {
		t.Fatalf("the denied order is %s", job.State)
	}
	checkRetry()
	d.wantSubmissions(1)
}

// The template decides about the certificate. What the profile does not allow
// is refused, and nothing is issued a second time for it.
func TestSCEPADCSRefusesWhatTheProfileDoesNotAllow(t *testing.T) {
	account := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2}, Value: []byte{0x30, 0}}
	const name = "laptop.lab.example.test"
	for what, change := range map[string]func(*testing.T, *x509.Certificate) any{
		"another key": func(t *testing.T, _ *x509.Certificate) any { return newRSAKey(t).Public() },
		"another name": func(_ *testing.T, c *x509.Certificate) any {
			c.ExtraExtensions, c.DNSNames = nil, []string{"other.lab.example.test"}
			return nil
		},
		"one more name": func(_ *testing.T, c *x509.Certificate) any {
			c.ExtraExtensions, c.DNSNames = nil, []string{name, "admin.lab.example.test"}
			return nil
		},
		"no name": func(_ *testing.T, c *x509.Certificate) any { c.ExtraExtensions = nil; return nil },
		"a user name": func(_ *testing.T, c *x509.Certificate) any {
			c.ExtraExtensions, c.EmailAddresses, c.DNSNames = nil, []string{"admin@example.test"}, []string{name}
			return nil
		},
		"another subject": func(_ *testing.T, c *x509.Certificate) any {
			c.RawSubject, c.Subject = nil, pkix.Name{CommonName: "Administrator"}
			return nil
		},
		"one more subject field": func(_ *testing.T, c *x509.Certificate) any {
			c.RawSubject, c.Subject = nil, pkix.Name{CommonName: name, OrganizationalUnit: []string{"Administrators"}}
			return nil
		},
		"an account": func(_ *testing.T, c *x509.Certificate) any {
			c.ExtraExtensions = append(c.ExtraExtensions, account)
			return nil
		},
		"the key identifier of another key": func(_ *testing.T, c *x509.Certificate) any {
			c.SubjectKeyId = []byte("identifier of a user")
			return nil
		},
		"server authentication": func(_ *testing.T, c *x509.Certificate) any {
			c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
			return nil
		},
		"a key in a TPM": func(t *testing.T, c *x509.Certificate) any {
			policy, err := x509.OIDFromInts([]uint64{1, 3, 6, 1, 4, 1, 311, 21, 32})
			if err != nil {
				t.Fatal(err)
			}
			c.Policies, c.PolicyIdentifiers = []x509.OID{policy}, []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 21, 32}}
			return nil
		},
		"every usage": func(_ *testing.T, c *x509.Certificate) any { c.ExtKeyUsage = nil; return nil },
		"smart card sign-in": func(_ *testing.T, c *x509.Certificate) any {
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}}
			return nil
		},
		"certificate signing": func(_ *testing.T, c *x509.Certificate) any { c.KeyUsage |= x509.KeyUsageCertSign; return nil },
		"a CA certificate":    func(_ *testing.T, c *x509.Certificate) any { c.IsCA, c.BasicConstraintsValid = true, true; return nil },
	} {
		t.Run(what, func(t *testing.T) {
			d := newDeviceCA(t, "lab")
			path, url := d.profile(d.body("Laptops", "one_time"))
			secret := d.challenge(path, name)
			device := newSCEPDevice(d.world, url)
			device.enroll(name, secret)
			submit := d.lease(workerchan.SubmitCSR)
			d.report(submit, d.sign(submit.Operation.Enrollment.CSR, func(c *x509.Certificate) any { return change(t, c) }))
			d.drive()
			for range 2 {
				if reply := device.enroll(name, secret); reply.PKIStatus != wire.FAILURE {
					t.Fatalf("the device gets %v\n%s", reply.PKIStatus, d.jobs())
				}
			}
			h := scepHistory(d.admin(), path)
			if len(h) != 1 || h[0]["cause"] != "adcs_certificate" || h[0]["adcsRequestId"] != float64(d.next) || d.versionCount() != 0 {
				t.Fatalf("history = %v, %d certificates", h, d.versionCount())
			}
			d.wantSubmissions(1)
		})
	}
}

// VERNIMP lets an extension pass that it does not know. A device gets the
// certificate only if the CA did not copy that extension.
func TestSCEPADCSUnknownExtension(t *testing.T) {
	const name = "laptop.lab.example.test"
	unknown := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 2}, Critical: true, Value: []byte{0x30, 0}}
	other := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 3}, Value: []byte{0x30, 0}}
	own := pkix.Extension{Id: unknown.Id, Value: []byte{5, 0}}
	for _, tc := range []struct {
		what   string
		added  []pkix.Extension
		status wire.PKIStatus
	}{
		{"left out", nil, wire.SUCCESS},
		{"one of the template", []pkix.Extension{other}, wire.SUCCESS},
		{"the same with a value of the template", []pkix.Extension{own}, wire.SUCCESS},
		{"copied", []pkix.Extension{unknown}, wire.FAILURE},
	} {
		d := newDeviceCA(t, "lab")
		path, url := d.profile(d.body("Laptops", "manual"))
		device := newSCEPDevice(d.world, url)
		request := x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, ExtraExtensions: []pkix.Extension{unknown}}
		if reply := device.ask(wire.PKCSReq, device.key, "", request); reply.PKIStatus != wire.PENDING {
			t.Fatalf("%s: enrollment answers %v %v", tc.what, reply.PKIStatus, d.history(path))
		}
		d.admin().must(204, "POST", path+"/requests/"+d.history(path)["id"].(string)+"/approve", nil)
		submit := d.lease(workerchan.SubmitCSR)
		d.report(submit, d.sign(submit.Operation.Enrollment.CSR, func(c *x509.Certificate) any {
			c.ExtraExtensions = append(c.ExtraExtensions, tc.added...)
			return nil
		}))
		d.drive()
		if reply := device.ask(wire.PKCSReq, device.key, "", request); reply.PKIStatus != tc.status {
			t.Errorf("%s: %v %v", tc.what, reply.PKIStatus, d.history(path))
		}
		if h := d.history(path); tc.status == wire.FAILURE && (h["cause"] != "adcs_certificate" || d.versionCount() != 0) {
			t.Errorf("%s: %v, %d certificates", tc.what, h, d.versionCount())
		}
	}
}

// Other subject fields reach the CA as the device wrote them. A template often
// leaves some out, which takes nothing away from what the profile allows.
func TestSCEPADCSSubjectFields(t *testing.T) {
	const name = "laptop.lab.example.test"
	mail := pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: "laptop@example.test"}
	subject := pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{mail, {Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: "Example"}, {Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: name}}}
	for _, keep := range []bool{true, false} {
		d := newDeviceCA(t, "lab")
		body := d.body("Laptops", "manual")
		body["names"] = map[string]any{"dns": []string{"*.lab.example.test"}, "commonNames": []string{"*.lab.example.test"}, "subject": map[string]any{"O": []string{"Example"}, "EMAILADDRESS": []string{"*@example.test"}}}
		path, url := d.profile(body)
		device := newSCEPDevice(d.world, url)
		request := x509.CertificateRequest{Subject: subject, DNSNames: []string{name}}
		if reply := device.ask(wire.PKCSReq, device.key, "", request); reply.PKIStatus != wire.PENDING {
			t.Fatalf("enrollment answers %v %v", reply.PKIStatus, reply.FailInfo)
		}
		d.admin().must(204, "POST", path+"/requests/"+d.history(path)["id"].(string)+"/approve", nil)
		submit := d.lease(workerchan.SubmitCSR)
		csr, err := x509.ParseCertificateRequest(submit.Operation.Enrollment.CSR)
		sent, e := asn1.Marshal(subject.ToRDNSequence())
		if err != nil || e != nil || !slices.Equal(csr.RawSubject, sent) {
			t.Fatalf("the CA got the subject %x, %v, %v", csr.RawSubject, err, e)
		}
		d.report(submit, d.sign(submit.Operation.Enrollment.CSR, func(c *x509.Certificate) any {
			if !keep {
				c.RawSubject, c.Subject = nil, pkix.Name{CommonName: name}
			}
			return nil
		}))
		d.drive()
		if reply := device.ask(wire.PKCSReq, device.key, "", request); reply.PKIStatus != wire.SUCCESS || slices.Equal(reply.Certificate.RawSubject, sent) != keep {
			t.Fatalf("after the issuance: %v %v\n%s", reply.PKIStatus, reply.FailInfo, d.jobs())
		}
		d.wantSubmissions(1)
	}
}

// AD CS gets the request unchanged, so nothing leaves that the template could
// honour against the profile.
func TestSCEPADCSRefusesTheRequest(t *testing.T) {
	d := newDeviceCA(t, "lab")
	body := d.body("Laptops", "manual")
	body["names"] = map[string]any{"dns": []string{"*.lab.example.test"}, "uriPrefixes": []string{"https://device.example.test/"}}
	path, url := d.profile(body)
	extension := func(id asn1.ObjectIdentifier, value any) []pkix.Extension {
		t.Helper()
		raw, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return []pkix.Extension{{Id: id, Value: raw}}
	}
	usage := asn1.ObjectIdentifier{2, 5, 29, 37}
	for what, tc := range map[string]struct {
		cause   string
		content x509.CertificateRequest
	}{
		"account":      {"account_identifier", x509.CertificateRequest{ExtraExtensions: extension(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2}, []int{1})}},
		"template":     {"request_content:1.3.6.1.4.1.311.20.2", x509.CertificateRequest{ExtraExtensions: extension(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2}, "User")}},
		"server usage": {"request_content", x509.CertificateRequest{ExtraExtensions: extension(usage, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}})}},
		"foreign name": {"name", x509.CertificateRequest{DNSNames: []string{"dc.example.test"}}},
		"user name":    {"name", x509.CertificateRequest{EmailAddresses: []string{"admin@example.test"}}},
		"common name":  {"name", x509.CertificateRequest{Subject: pkix.Name{CommonName: "Administrator"}, DNSNames: []string{"laptop.lab.example.test"}}},
	} {
		if tc.content.Subject.CommonName == "" {
			tc.content.Subject.CommonName = "laptop.lab.example.test"
		}
		if len(tc.content.DNSNames)+len(tc.content.EmailAddresses) == 0 {
			tc.content.DNSNames = []string{"laptop.lab.example.test"}
		}
		device := newSCEPDevice(d.world, url)
		if reply := device.ask(wire.PKCSReq, device.key, "", tc.content); reply.PKIStatus != wire.FAILURE {
			t.Errorf("%s: %v", what, reply.PKIStatus)
		}
		if h := d.history(path); h["cause"] != tc.cause {
			t.Errorf("%s: history = %v", what, h)
		}
	}
	// A challenge of another system would reach the CA.
	device := newSCEPDevice(d.world, url)
	if reply := device.enroll("laptop.lab.example.test", "secret of another system"); reply.PKIStatus != wire.FAILURE || len(d.jobsOfKind("issue")) != 0 {
		t.Fatalf("a foreign challenge answers %v with %d orders", reply.PKIStatus, len(d.jobsOfKind("issue")))
	}
	for text, change := range map[string]func(map[string]any){
		"shared challenge":            func(b map[string]any) { b["authorization"] = "static" },
		"AD CS template, as":          func(b map[string]any) { b["template"] = "" },
		"sets the validity":           func(b map[string]any) { b["validityDays"] = 30 },
		"choose the certificate uses": func(b map[string]any) { b["extendedKeyUsages"] = []string{} },
	} {
		body := d.body("Refused", "manual")
		change(body)
		if out := d.admin().must(400, "POST", scepProfiles, body); !strings.Contains(fmt.Sprint(out), text) {
			t.Errorf("%s: %v", text, out)
		}
	}
}

// The certificate is marked as revoked while its renewal waits at the CA. The
// CA issues the new one, but whoever holds the revoked key does not get it.
func TestSCEPADCSRevokedWhileTheRenewalWaits(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	const name = "laptop.lab.example.test"
	secret := d.challenge(path, name)
	device := newSCEPDevice(d.world, url)
	device.enroll(name, secret)
	submit := d.lease(workerchan.SubmitCSR)
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
	d.drive()
	first := device.enroll(name, secret)
	id := scepHistory(d.admin(), path)[0]["id"].(string)
	device.cert = first.Certificate
	next := newRSAKey(t)
	if reply := device.send(wire.RenewalReq, next, name, ""); reply.PKIStatus != wire.PENDING {
		t.Fatalf("the renewal answers %v", reply.PKIStatus)
	}
	renewal := d.lease(workerchan.SubmitCSR)
	d.report(renewal, workerchan.EnrollmentResult{State: "pending", RequestID: 200})
	d.admin().must(204, "POST", path+"/requests/"+id+"/revoked", nil)
	if reply := device.send(wire.CertPoll, next, name, ""); reply.PKIStatus != wire.PENDING {
		t.Fatalf("while the CA decides, the device gets %v", reply.PKIStatus)
	}
	d.clk.Advance(2 * time.Minute)
	read := d.lease(workerchan.RetrieveRequest)
	issued := d.sign(renewal.Operation.Enrollment.CSR, nil)
	issued.RequestID = 200
	d.report(read, issued)
	d.drive()
	for _, kind := range []wire.MessageType{wire.CertPoll, wire.RenewalReq} {
		if reply := device.send(kind, next, name, ""); reply.PKIStatus != wire.FAILURE || reply.Certificate != nil {
			t.Fatalf("message %v answers %v", kind, reply.PKIStatus)
		}
	}
	for _, row := range scepHistory(d.admin(), path) {
		if row["state"] == "refused" { // the repeated message
			continue
		}
		if renewed := row["renewal"] == true; (row["renewsRevoked"] == true) != renewed || (row["revoked"] == true) == renewed || row["state"] != "issued" {
			t.Fatalf("history = %v", row)
		}
	}
	d.wantSubmissions(2)
}

// A device renewed twice, and the first certificate is marked as revoked while
// the second renewal waits. It goes back to the revoked key, so it is not sent,
// and not handed out if the CA already had it.
func TestSCEPADCSEarlierCertificateRevokedWhileTheRenewalWaits(t *testing.T) {
	for name, sent := range map[string]bool{"not sent": false, "at the CA": true} {
		t.Run(name, func(t *testing.T) {
			d := newDeviceCA(t, "lab")
			path, url := d.profile(d.body("Laptops", "one_time"))
			device := d.enrolled(path, url)
			first := d.history(path)["id"].(string)
			key := newRSAKey(t)
			device.send(wire.RenewalReq, key, endedName, "")
			submit := d.lease(workerchan.SubmitCSR)
			d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
			d.drive()
			second := device.send(wire.RenewalReq, key, endedName, "")
			if second.PKIStatus != wire.SUCCESS {
				t.Fatalf("the first renewal answers %v", second.PKIStatus)
			}
			device.key, device.cert = key, second.Certificate
			next := newRSAKey(t)
			if reply := device.send(wire.RenewalReq, next, endedName, ""); reply.PKIStatus != wire.PENDING {
				t.Fatalf("the second renewal answers %v", reply.PKIStatus)
			}
			revoke := func() { d.admin().must(204, "POST", path+"/requests/"+first+"/revoked", nil) }
			if sent {
				submit = d.lease(workerchan.SubmitCSR)
				revoke()
				d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
			} else {
				revoke()
				d.ticks()
				if l := d.poll(); l.ID != "" {
					t.Fatalf("the agent got %s after the revocation", l.Operation.Kind)
				}
			}
			d.drive()
			for _, kind := range []wire.MessageType{wire.CertPoll, wire.RenewalReq} {
				if reply := device.send(kind, next, endedName, ""); reply.PKIStatus != wire.FAILURE || reply.Certificate != nil {
					t.Fatalf("message %v answers %v\n%s", kind, reply.PKIStatus, d.jobs())
				}
			}
			if !sent {
				d.wantSubmissions(2)
				return
			}
			d.wantSubmissions(3)
			marked := 0
			for _, row := range scepHistory(d.admin(), path) {
				if row["renewsRevoked"] == true {
					marked++
				}
			}
			if marked != 2 {
				t.Fatalf("%d of the two renewals are shown as going back to a revoked certificate", marked)
			}
		})
	}
}

// The grant names the CA, the template and the agent. It is checked again before
// the submission.
func TestSCEPADCSProductionRunsUnderTheGrant(t *testing.T) {
	const name = "laptop.lab.example.test"
	grant := func(d *deviceCA, path string) {
		d.t.Helper()
		admin := d.admin()
		preview := admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "scep_grant_create", "scepProfileId": strings.TrimPrefix(path, scepProfiles+"/")})
		objects := preview["named"].([]any)
		if len(objects) != 4 {
			d.t.Fatalf("the approval names %v", objects)
		}
		d.approve(admin, map[string]any{"kind": "single_use", "action": "scep_grant_create", "reason": "laptops", "objects": objects})
		admin.must(200, "POST", path+"/grant", map[string]any{"grantDays": 30})
	}
	for what, change := range map[string]struct {
		change func(d *deviceCA, path string)
		ends   bool // the order must not run under a later grant either
	}{
		"withdrawn": {func(d *deviceCA, path string) { d.admin().must(204, "DELETE", path+"/grant", nil) }, false},
		"expired": {func(d *deviceCA, _ string) {
			d.exec("UPDATE approvals SET expires_ms=? WHERE action='scep_enroll'", d.clk.Now().UnixMilli())
		}, false},
		"CA": {func(d *deviceCA, _ string) {
			d.exec("UPDATE adcs_profiles SET ca_config='other.lab.test\\Lab CA' WHERE ca_profile_id=?", d.ca)
		}, false},
		"template": {func(d *deviceCA, path string) {
			body := d.body("Laptops", "one_time")
			body["template"] = "OtherDevice"
			d.admin().must(200, "PUT", path, body)
		}, true},
		"names": {func(d *deviceCA, path string) {
			body := d.body("Laptops", "one_time")
			body["names"] = map[string]any{"dns": []string{"other.lab.example.test"}}
			d.admin().must(200, "PUT", path, body)
		}, true},
	} {
		for _, offered := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, offered %v", what, offered), func(t *testing.T) {
				d := newDeviceCA(t, "production")
				path, url := d.profile(d.body("Laptops", "one_time"))
				device := newSCEPDevice(d.world, url)
				if status, _ := device.call(http.MethodGet, "GetCACert", nil); status != http.StatusNotFound {
					t.Fatalf("without a grant the profile answers %d", status)
				}
				grant(d, path)
				secret := d.challenge(path, name)
				if reply := device.enroll(name, secret); reply.PKIStatus != wire.PENDING {
					t.Fatalf("enrollment answers %v %v", reply.PKIStatus, reply.FailInfo)
				}
				if offered { // the agent could take the request at any moment
					adcsTick(d.world)
				}
				change.change(d, path)
				if status := d.admin().must(200, "GET", path, nil)["status"]; status != "grant_needed" {
					t.Fatalf("status = %v", status)
				}
				for range 2 {
					if l := d.poll(); l.ID != "" {
						t.Fatalf("the agent got %s", l.Operation.Kind)
					}
					d.clk.Advance(5 * time.Second)
					adcsTick(d.world)
				}
				d.wantSubmissions(0)
				if what == "CA" && offered {
					return // the profile of the CA cannot change while an order is open
				}
				grant(d, path)
				job := d.newestJob()
				if change.ends {
					if job.State != engine.JobFailed && job.State != engine.JobCancelled {
						t.Fatalf("the order is %s\n%s", job.State, d.jobs())
					}
					device.enroll(name, secret)
					d.wantSubmissions(0)
					if h := scepHistory(d.admin(), path); !slices.ContainsFunc(h, func(r map[string]any) bool { return r["cause"] == "adcs_not_sent" }) {
						t.Fatalf("history = %v", h)
					}
					return
				}
				if job.State != engine.JobNeedsAttention || job.CauseCode != "approval_missing" {
					t.Fatalf("the order is %s %s\n%s", job.State, job.CauseCode, d.jobs())
				}
				d.admin().must(http.StatusAccepted, "POST", "/api/v1/jobs/"+job.ID+"/retry", nil)
				adcsTick(d.world) // sees that the first offer was not taken
				d.clk.Advance(2 * time.Minute)
				submit := d.lease(workerchan.SubmitCSR)
				d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
				d.drive()
				if reply := device.enroll(name, secret); reply.PKIStatus != wire.SUCCESS {
					t.Fatalf("under the new grant: %v %v\n%s", reply.PKIStatus, reply.FailInfo, d.jobs())
				}
				d.wantSubmissions(1)
			})
		}
	}
}

// The grant ends after the agent took the request. Its result is still read,
// because the certificate exists.
func TestSCEPADCSReadsTheResultWithoutAGrant(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	const name = "laptop.lab.example.test"
	secret := d.challenge(path, name)
	device := newSCEPDevice(d.world, url)
	device.enroll(name, secret)
	submit := d.lease(workerchan.SubmitCSR)
	body := d.body("Laptops", "one_time")
	body["enabled"] = false
	d.admin().must(200, "PUT", path, body)
	d.report(submit, workerchan.EnrollmentResult{State: "pending", RequestID: 80})
	d.clk.Advance(2 * time.Minute)
	read := d.lease(workerchan.RetrieveRequest)
	issued := d.sign(submit.Operation.Enrollment.CSR, nil)
	issued.RequestID = 80
	d.report(read, issued)
	d.drive()
	body["enabled"] = true
	d.admin().must(200, "PUT", path, body)
	if reply := device.enroll(name, secret); reply.PKIStatus != wire.SUCCESS {
		t.Fatalf("after the profile is on again: %v %v\n%s", reply.PKIStatus, reply.FailInfo, d.jobs())
	}
	d.wantSubmissions(1)
}

// An agent that does not know device requests would check only DNS names.
func TestSCEPADCSWaitsForACurrentAgent(t *testing.T) {
	d := newDeviceCA(t, "lab")
	d.release = "1.1.41"
	d.poll()
	path, url := d.profile(d.body("Laptops", "one_time"))
	if status := d.admin().must(200, "GET", path, nil)["status"]; status != "agent_update_needed" {
		t.Fatalf("status = %v", status)
	}
	const name = "laptop.lab.example.test"
	secret := d.challenge(path, name)
	device := newSCEPDevice(d.world, url)
	device.enroll(name, secret)
	d.clk.Advance(5 * time.Second)
	adcsTick(d.world)
	if l := d.poll(); l.ID != "" {
		t.Fatalf("the old agent got %s", l.Operation.Kind)
	}
	d.release = deviceAgentRelease
	d.poll()
	d.clk.Advance(10 * time.Minute)
	submit := d.lease(workerchan.SubmitCSR)
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
	d.drive()
	if reply := device.enroll(name, secret); reply.PKIStatus != wire.SUCCESS {
		t.Fatalf("after the update: %v %v\n%s", reply.PKIStatus, reply.FailInfo, d.jobs())
	}
	d.wantSubmissions(1)
}

// withValidityPeriod adds what Windows sends for the validity period of an
// Intune profile, two years here, and signs the request again.
func withValidityPeriod(t *testing.T, der []byte, key *rsa.PrivateKey) []byte {
	t.Helper()
	var request struct {
		Body struct {
			Version            int
			Subject, PublicKey asn1.RawValue
			Attributes         []asn1.RawValue `asn1:"tag:0"`
		}
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &request); err != nil {
		t.Fatal(err)
	}
	// The hash of the temporary SCEP certificate, which newer Windows builds add.
	hash, err := asn1.Marshal(struct {
		ID     asn1.ObjectIdentifier
		Values [][]byte `asn1:"set"`
	}{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 42}, [][]byte{make([]byte, 32)}})
	if err != nil {
		t.Fatal(err)
	}
	period, err := hex.DecodeString("3068060a2b0601040182370d0201315a302a1e1c00560061006c006900640069007400790050006500720069006f00641e0a00590065006100720073" +
		"302c1e2600560061006c006900640069007400790050006500720069006f00640055006e0069007400731e020032")
	if err != nil {
		t.Fatal(err)
	}
	request.Body.Attributes = append(request.Body.Attributes, asn1.RawValue{FullBytes: period}, asn1.RawValue{FullBytes: hash})
	body, err := asn1.Marshal(request.Body)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	request.Signature = asn1.BitString{Bytes: signature, BitLength: 8 * len(signature)}
	out, err := asn1.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Windows sends the validity period of an Intune profile along. An agent before
// 1.1.51 would refuse what else is in it, so only such a request waits for a newer one.
func TestSCEPADCSRequestOfWindowsForIntune(t *testing.T) {
	d := newDeviceCA(t, "lab")
	d.release = "1.1.50"
	d.poll()
	path, url := d.profile(d.body("Laptops", "one_time"))
	if status := d.admin().must(200, "GET", path, nil)["status"]; status != "active" {
		t.Fatalf("status = %v", status)
	}
	windows, other := newSCEPDevice(d.world, url), newSCEPDevice(d.world, url)
	windows.change = func(der []byte) []byte { return withValidityPeriod(t, der, windows.key) }
	const name, second = "laptop.lab.example.test", "printer.lab.example.test"
	secret := d.challenge(path, name)
	if reply := windows.enroll(name, secret); reply.PKIStatus != wire.PENDING {
		t.Fatalf("the request of Windows: %v %v %v", reply.PKIStatus, reply.FailInfo, d.history(path))
	}
	d.clk.Advance(5 * time.Second)
	adcsTick(d.world)
	if l := d.poll(); l.ID != "" {
		t.Fatalf("the old agent got %s", l.Operation.Kind)
	}
	// The same identifier in the value of an extension is not a request
	// attribute. This device can still use the older agent.
	value, err := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 13, 2, 1})
	if err != nil {
		t.Fatal(err)
	}
	printer := x509.CertificateRequest{Subject: pkix.Name{CommonName: second}, DNSNames: []string{second},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 2}, Value: value}}}
	if reply := other.ask(wire.PKCSReq, other.key, d.challenge(path, second), printer); reply.PKIStatus != wire.PENDING {
		t.Fatalf("printer request = %v", reply.PKIStatus)
	}
	submit := d.lease(workerchan.SubmitCSR)
	if csr, err := x509.ParseCertificateRequest(submit.Operation.Enrollment.CSR); err != nil || csr.Subject.CommonName != second || !bytes.Contains(csr.Raw, value) {
		t.Fatalf("the old agent got the request of %v, %v", csr, err)
	}
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
	d.release = deviceAgentRelease
	d.poll()
	d.clk.Advance(10 * time.Minute)
	submit = d.lease(workerchan.SubmitCSR)
	for _, id := range [][]byte{{0x2b, 6, 1, 4, 1, 0x82, 0x37, 0x0d, 2, 1}, {0x2b, 6, 1, 4, 1, 0x82, 0x37, 0x15, 42}} {
		if !bytes.Contains(submit.Operation.Enrollment.CSR, id) {
			t.Fatalf("the CA got a request without %x", id)
		}
	}
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
	d.drive()
	if reply := windows.enroll(name, secret); reply.PKIStatus != wire.SUCCESS {
		t.Fatalf("after the update: %v %v\n%s", reply.PKIStatus, reply.FailInfo, d.jobs())
	}
	d.wantSubmissions(2)
}

func TestSCEPADCSSubjectFieldCounts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		issued []string
		want   wire.PKIStatus
	}{
		{"extra copy replaces another field", []string{"Example", "Example"}, wire.FAILURE},
		{"reordered", []string{"Devices", "Example"}, wire.SUCCESS},
		{"omitted", []string{"Example"}, wire.SUCCESS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDeviceCA(t, "lab")
			body := d.body("Tablets", "manual")
			body["names"] = map[string]any{"commonNames": []string{"Tablet"}, "subject": map[string][]string{"O": {"Example", "Devices"}}}
			path, address := d.profile(body)
			device := newSCEPDevice(d.world, address)
			subject := func(orgs []string) pkix.Name {
				name := pkix.Name{CommonName: "Tablet"}
				for _, org := range orgs {
					name.ExtraNames = append(name.ExtraNames, pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: org})
				}
				return name
			}
			ask := func() wire.PKIStatus {
				csr := x509.CertificateRequest{Subject: subject([]string{"Example", "Devices"})}
				return device.ask(wire.PKCSReq, device.key, "", csr).PKIStatus
			}
			if got := ask(); got != wire.PENDING {
				t.Fatalf("request = %v, history %v", got, d.history(path))
			}
			d.admin().must(204, "POST", path+"/requests/"+d.history(path)["id"].(string)+"/approve", nil)
			submit := d.lease(workerchan.SubmitCSR)
			d.report(submit, d.sign(submit.Operation.Enrollment.CSR, func(leaf *x509.Certificate) any {
				leaf.RawSubject, leaf.Subject = nil, subject(tc.issued)
				return nil
			}))
			d.drive()
			if got := ask(); got != tc.want {
				t.Fatalf("device got %v, want %v, history %v", got, tc.want, d.history(path))
			}
		})
	}
}

// A user certificate for VPN or Wi-Fi: a user principal name, client
// authentication and nothing else.
func TestSCEPADCSUserCertificate(t *testing.T) {
	d := newDeviceCA(t, "lab")
	body := d.body("VPN users", "manual")
	body["names"] = map[string]any{"commonNames": []string{"*"}, "upnSuffixes": []string{"example.test"}}
	path, url := d.profile(body)
	user := func(upn string) x509.CertificateRequest {
		t.Helper()
		type other struct {
			Type  asn1.ObjectIdentifier
			Value string `asn1:"explicit,tag:0,utf8"`
		}
		san, err := asn1.Marshal(struct {
			Name other `asn1:"tag:0"`
		}{other{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}, upn}})
		if err != nil {
			t.Fatal(err)
		}
		return x509.CertificateRequest{Subject: pkix.Name{CommonName: "Alex Example"}, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}}}
	}
	foreign := newSCEPDevice(d.world, url)
	if reply := foreign.ask(wire.PKCSReq, foreign.key, "", user("alex@example.org")); reply.PKIStatus != wire.FAILURE || d.history(path)["cause"] != "name" {
		t.Fatalf("a foreign user = %v", reply.PKIStatus)
	}
	device := newSCEPDevice(d.world, url)
	ask := func() *wire.PKIMessage { return device.ask(wire.PKCSReq, device.key, "", user("alex@example.test")) }
	if reply := ask(); reply.PKIStatus != wire.PENDING {
		t.Fatalf("the request answers %v %v", reply.PKIStatus, reply.FailInfo)
	}
	d.admin().must(204, "POST", path+"/requests/"+d.history(path)["id"].(string)+"/approve", nil)
	submit := d.lease(workerchan.SubmitCSR)
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
	d.drive()
	reply := ask()
	if reply.PKIStatus != wire.SUCCESS || reply.Certificate.Subject.CommonName != "Alex Example" || len(reply.Certificate.DNSNames) != 0 {
		t.Fatalf("after the issuance: %v %v\n%s", reply.PKIStatus, reply.FailInfo, d.jobs())
	}
}

// Another profile does not send the same request once more.
func TestSCEPADCSOneSubmissionAcrossProfiles(t *testing.T) {
	d := newDeviceCA(t, "lab")
	first, firstURL := d.profile(d.body("Laptops", "manual"))
	second, secondURL := d.profile(d.body("Other laptops", "manual"))
	const name = "laptop.lab.example.test"
	device := newSCEPDevice(d.world, firstURL)
	device.enroll(name, "")
	d.admin().must(204, "POST", first+"/requests/"+d.history(first)["id"].(string)+"/approve", nil)
	d.report(d.lease(workerchan.SubmitCSR), workerchan.EnrollmentResult{State: "denied", RequestID: 77, Disposition: "Denied by the test CA."})
	device.url = secondURL
	if reply := device.enroll(name, ""); reply.PKIStatus != wire.FAILURE || d.history(second)["cause"] != "adcs_repeated" {
		t.Fatalf("the repeated request answers %v\n%s", reply.PKIStatus, d.jobs())
	}
	d.wantSubmissions(1)
}

// While its tenant is suspended, a request that was accepted before does not
// reach the CA.
func TestSCEPADCSSuspendedTenant(t *testing.T) {
	w, open := splitAgents(t)
	root, _ := newTestCAChain(w, 2)
	w.cfg.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root.cert)}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { w.app.API.Handler().ServeHTTP(rw, r) }))
	w.srv, w.cfg.PublicURL = srv, "https://"+srv.Listener.Addr().String()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	beta := open()
	agent := cellDouble(t, w, "beta.example.test", betaIP)
	code := beta.must(t, 201, "POST", "/api/v1/hosts/enrolments", map[string]string{"hostname": agent.Name, "address": agent.Source, "environment": "lab"})["code"].(string)
	cellEnroll(t, w, agent, code, 202)
	cellActivate(t, w, beta, agent)
	beta.must(t, 200, "POST", "/api/v1/hosts/"+agent.ID+"/mode", map[string]string{"mode": "deliver"})
	poll := func(want int) *httptest.ResponseRecorder {
		t.Helper()
		return agentCall(t, w.app.API, agent, "poll", map[string]string{"agent_version": deviceAgentRelease}, map[string]string{"Vernimp-Agent-Enrollment": "1", "Vernimp-Agent-Enrollment-Recovery": "1", workerchan.ADCSPermissionHeader: workerchan.ADCSPermissionFile}, want)
	}
	poll(204)
	w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	ca := id(w, beta.must(t, 201, "POST", adcsPath, map[string]any{"name": "Beta AD CS", "hostId": agent.ID, "environment": "lab", "caConfig": "ca.example.test\\Beta CA", "template": "VernimpTLS",
		"allowedNames": []string{"svc.example.test"}, "allowedSuffixes": []string{}, "issuerRootsPem": string(pki.EncodeCertificatesPEM(root.cert)), "renewalDays": 10}))
	profile := beta.must(t, 201, "POST", scepProfiles, (&deviceCA{ca: ca}).body("Laptops", "one_time"))
	const name = "laptop.lab.example.test"
	secret := beta.must(t, 201, "POST", scepProfiles+"/"+profile["id"].(string)+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
	device := newSCEPDevice(w, profile["url"].(string))
	if reply := device.enroll(name, secret); reply.PKIStatus != wire.PENDING {
		t.Fatalf("enrollment answers %v %v", reply.PKIStatus, reply.FailInfo)
	}
	w.clk.Advance(time.Hour)
	engine := w.app.API.SessionCell(w.ctx, "beta").Service.Engine
	tick := func() {
		t.Helper()
		_, err := engine.Tick(w.ctx)
		cellOK(t, err)
		engine.Wait()
	}
	tick()
	q := w.app.Platform.DB.SQL()
	cellOK(t, store.ChangeTenantState(w.ctx, q, "beta", "active", "suspended", w.clk.Now()))
	poll(401)
	if status, _ := device.call(http.MethodGet, "GetCACert", nil); status != http.StatusNotFound {
		t.Fatalf("the suspended tenant answers %d", status)
	}
	cellOK(t, store.ChangeTenantState(w.ctx, q, "beta", "suspended", "active", w.clk.Now()))
	w.clk.Advance(5 * time.Second)
	tick()
	if lease := poll(200).Body.String(); !strings.Contains(lease, `"kind":"submit_csr"`) || !strings.Contains(lease, `"devices":{"usages":["client_auth"],"dns_suffixes":["lab.example.test"]}`) {
		t.Fatalf("lease = %s", lease)
	}
	tick()
	poll(204)
}

func TestESTFromAnADCSCA(t *testing.T) {
	d := newDeviceCA(t, "lab")
	srv := enableEST(d.world)
	body := d.body("Switches", "one_time")
	body["protocol"], body["keyTypes"] = "est", []string{"ecdsa-p256"}
	path, url := d.profile(body)
	const name = "switch.lab.example.test"
	secret := d.challenge(path, name)
	device := newESTDevice(d.world, srv, url, name)
	status, _, data := device.call(http.MethodGet, "cacerts", "", nil)
	if status != http.StatusOK || d.intermediate.cert.CheckSignatureFrom(device.certificates(data)[0]) != nil {
		t.Fatalf("cacerts = %d", status)
	}
	reopen := func() {
		d.reopen()
		d.app.Service.ESTOrigin = srv.URL
		enableSCEP(d.world)
	}
	if status, _ := device.send("simpleenroll", secret); status != http.StatusAccepted {
		t.Fatalf("simpleenroll = %d", status)
	}
	submit := d.lease(workerchan.SubmitCSR)
	reopen()
	if status, _ := device.send("simpleenroll", secret); status != http.StatusAccepted { // signed again
		t.Fatalf("the repetition after a restart = %d", status)
	}
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
	d.drive()
	status, cert := device.send("simpleenroll", secret)
	if status != http.StatusOK {
		t.Fatalf("after the issuance = %d\n%s", status, d.jobs())
	}
	d.wantSubmissions(1)
	device.use(cert)
	if status, _ := device.send("simplereenroll", ""); status != http.StatusAccepted {
		t.Fatalf("simplereenroll = %d", status)
	}
	submit = d.lease(workerchan.SubmitCSR)
	d.report(submit, workerchan.EnrollmentResult{State: "denied", RequestID: 90, Disposition: "Denied by the test CA."})
	if status, header, _ := device.call(http.MethodPost, "simplereenroll", "", device.request()); status != http.StatusForbidden || header.Get("Retry-After") == "" {
		t.Fatalf("after the denial = %d %v", status, header)
	}
	d.wantSubmissions(2)
	if h := d.history(path); h["cause"] != "adcs_denied" || h["renewal"] != true {
		t.Fatalf("history = %v", h)
	}
}

// The CA gets a request once, also after its certificate was issued. The device
// learns at once that it needs a new one, and its secret stays valid.
func TestESTFromAnADCSCARefusesTheSameRequestAgain(t *testing.T) {
	d := newDeviceCA(t, "lab")
	srv := enableEST(d.world)
	body := d.body("Switches", "one_time")
	body["protocol"], body["keyTypes"] = "est", []string{"ecdsa-p256"}
	path, url := d.profile(body)
	const name = "switch.lab.example.test"
	device := newESTDevice(d.world, srv, url, name)
	key := device.key
	same, err := io.ReadAll(device.request())
	if err != nil {
		t.Fatal(err)
	}
	send := func(operation, secret string, body []byte) (int, []byte) {
		status, _, data := device.call(http.MethodPost, operation, secret, bytes.NewReader(body))
		return status, data
	}
	issue := func(operation, secret string, body []byte) {
		t.Helper()
		if status, data := send(operation, secret, body); status != http.StatusAccepted {
			t.Fatalf("%s = %d %s", operation, status, data)
		}
		submit := d.lease(workerchan.SubmitCSR)
		d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
		d.drive()
		status, data := send(operation, secret, body)
		if status != http.StatusOK {
			t.Fatalf("%s after the issuance = %d %s", operation, status, data)
		}
		device.use(device.certificates(data)[0])
	}
	secret := d.challenge(path, name)
	issue("simpleenroll", secret, same)
	if status, _ := send("simpleenroll", secret, same); status != http.StatusOK {
		t.Fatalf("a device that lost the answer gets %d", status)
	}
	repeated := func(operation, secret string) {
		t.Helper()
		if status, text := send(operation, secret, same); status != http.StatusBadRequest || !strings.Contains(string(text), "The device has to create a new one") {
			t.Fatalf("%s with the same request = %d %s", operation, status, text)
		}
		if h := d.history(path); h["cause"] != "adcs_repeated" {
			t.Fatalf("history = %v", h)
		}
	}
	repeated("simplereenroll", "")
	open := d.challenge(path, name)
	repeated("simpleenroll", open)
	d.wantSubmissions(1)

	// New requests, the first one with the key that is already certified.
	device.key = key
	for _, step := range [][2]string{{"simpleenroll", open}, {"simplereenroll", ""}} {
		next, err := io.ReadAll(device.request())
		if err != nil {
			t.Fatal(err)
		}
		issue(step[0], step[1], next)
	}
	d.wantSubmissions(3)
}
