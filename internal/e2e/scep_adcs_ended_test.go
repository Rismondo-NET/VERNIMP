package e2e_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const endedName = "laptop.lab.example.test"

// crashEnroll stops the server while the request is being handed to the agent.
// The step stays unknown, so the engine parks whatever ends it.
func (d *deviceCA) crashEnroll(device *scepDevice) {
	d.t.Helper()
	d.app.Engine.Crash = func(_, step string, at engine.CrashPoint) bool {
		return step == "enroll_csr" && at == engine.BeforeOutcome
	}
	d.clk.Advance(5 * time.Second)
	if _, err := d.app.Engine.Tick(d.ctx); err == nil {
		d.t.Fatal("the server did not stop")
	}
	d.reopen()
	d.at(device)
	d.clk.Advance(2 * time.Minute)
}

// ticks lets the engine look at a step again whose outcome it did not know.
func (d *deviceCA) ticks() {
	for range 3 {
		d.clk.Advance(2 * time.Minute)
		adcsTick(d.world)
	}
}

func (d *deviceCA) enrolled(path, url string) *scepDevice {
	d.t.Helper()
	secret := d.challenge(path, endedName)
	device := newSCEPDevice(d.world, url)
	device.enroll(endedName, secret)
	submit := d.lease(workerchan.SubmitCSR)
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
	d.drive()
	reply := device.enroll(endedName, secret)
	if reply.PKIStatus != wire.SUCCESS {
		d.t.Fatalf("enrollment answers %v\n%s", reply.PKIStatus, d.jobs())
	}
	device.cert = reply.Certificate
	return device
}

// closes ends the request of the newest job by hand in the case the server names.
func (d *deviceCA) closes(which string) {
	d.t.Helper()
	job := d.newestJob()
	view, _ := d.admin().must(200, "GET", "/api/v1/certificates/"+job.SubjectID, nil)["adcsRequest"].(map[string]any)
	if view["jobId"] != job.ID || view["closeCase"] != which || view["device"] != true {
		d.t.Fatalf("request = %v, want the case %s\n%s", view, which, d.jobs())
	}
	d.admin().must(202, "POST", "/api/v1/jobs/"+job.ID+"/adcs-recovery", map[string]any{"decision": "close"})
}

func (d *deviceCA) wantEnded(path, cause string) {
	d.t.Helper()
	if h := d.history(path); h["state"] != "refused" || h["cause"] != cause {
		d.t.Fatalf("history = %v, want %s\n%s", h, cause, d.jobs())
	}
	if n := d.count(`SELECT count(*) FROM scep_requests WHERE state='issuing'`); n != 0 {
		d.t.Fatalf("%d requests are still open", n)
	}
}

// A request that ends without a certificate refuses the device, also when the
// server stopped while the request was on its way.
func TestSCEPADCSEndedRequestRefusesTheDevice(t *testing.T) {
	for cause, end := range map[string]func(*deviceCA, workerchan.Lease) workerchan.EnrollmentResult{
		"adcs_denied": func(*deviceCA, workerchan.Lease) workerchan.EnrollmentResult {
			return workerchan.EnrollmentResult{State: "denied", RequestID: 74, Disposition: "Denied by the test CA."}
		},
		"adcs_not_sent": func(*deviceCA, workerchan.Lease) workerchan.EnrollmentResult {
			return workerchan.EnrollmentResult{State: "refused", Disposition: "adcs_agent_device_limits"}
		},
		"adcs_certificate": func(d *deviceCA, l workerchan.Lease) workerchan.EnrollmentResult {
			other := newRSAKey(d.t)
			return d.sign(l.Operation.Enrollment.CSR, func(*x509.Certificate) any { return other.Public() })
		},
	} {
		for _, crash := range []string{"", " after a restart"} {
			t.Run(cause+crash, func(t *testing.T) {
				d := newDeviceCA(t, "lab")
				path, url := d.profile(d.body("Laptops", "one_time"))
				secret := d.challenge(path, endedName)
				device := newSCEPDevice(d.world, url)
				device.enroll(endedName, secret)
				if crash != "" {
					d.crashEnroll(device)
				}
				submit := d.lease(workerchan.SubmitCSR)
				d.report(submit, end(d, submit))
				d.ticks()
				if err := d.app.Service.SCEP.Sweep(d.ctx); err != nil {
					t.Fatal(err)
				}
				d.wantEnded(path, cause)
				if reply := device.enroll(endedName, secret); reply.PKIStatus != wire.FAILURE {
					t.Fatalf("the device gets %v", reply.PKIStatus)
				}
				if job := d.newestJob(); job.State != engine.JobCancelled {
					t.Fatalf("the job can still be taken up again: %+v", job)
				}
				d.wantSubmissions(1)
			})
		}
	}
}

// A renewal that ended does not stand in the way of the next one.
func TestSCEPADCSEndedRenewalFreesTheNextOne(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	device := d.enrolled(path, url)
	if r := device.send(wire.RenewalReq, newRSAKey(t), endedName, ""); r.PKIStatus != wire.PENDING {
		t.Fatalf("renewal answers %v", r.PKIStatus)
	}
	d.crashEnroll(device)
	d.report(d.lease(workerchan.SubmitCSR), workerchan.EnrollmentResult{State: "denied", RequestID: 90, Disposition: "Denied by the test CA."})
	d.ticks()
	if err := d.app.Service.SCEP.Sweep(d.ctx); err != nil {
		t.Fatal(err)
	}
	d.clk.Advance(2 * time.Hour)
	next := newRSAKey(t)
	if r := device.send(wire.RenewalReq, next, endedName, ""); r.PKIStatus != wire.PENDING {
		t.Fatalf("the next renewal answers %v, %v", r.PKIStatus, d.history(path))
	}
	submit := d.lease(workerchan.SubmitCSR)
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
	d.drive()
	if r := device.send(wire.RenewalReq, next, endedName, ""); r.PKIStatus != wire.SUCCESS {
		t.Fatalf("after the issuance: %v", r.PKIStatus)
	}
	d.wantSubmissions(3)
}

// The CA knew the request and has lost it, so nobody can read its result.
func TestSCEPADCSClosesARequestWithAnID(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	secret := d.challenge(path, endedName)
	device := newSCEPDevice(d.world, url)
	device.enroll(endedName, secret)
	d.report(d.lease(workerchan.SubmitCSR), workerchan.EnrollmentResult{State: "pending", RequestID: 73})
	d.clk.Advance(2 * time.Minute)
	read := d.lease(workerchan.RetrieveRequest)
	job := d.newestJob()
	d.admin().must(409, "POST", "/api/v1/jobs/"+job.ID+"/adcs-recovery", map[string]any{"decision": "close"}) // still asking
	d.report(read, workerchan.EnrollmentResult{State: "unknown", RequestID: 73})
	d.clk.Advance(25 * time.Hour)
	adcsTick(d.world)
	d.closes("request_known")
	if reply := device.enroll(endedName, secret); reply.PKIStatus != wire.FAILURE {
		t.Fatalf("the device gets %v", reply.PKIStatus)
	}
	d.wantEnded(path, "adcs_closed")
	if h := d.history(path); h["adcsRequestId"] != 73.0 {
		t.Fatalf("history = %v", h)
	}
	d.wantSubmissions(1)
}

// A request that was not sent ends without a person once the profile does not
// allow it any more. After a restore nobody knows whether it was sent.
func TestSCEPADCSUnsentRequestEnds(t *testing.T) {
	for what, stop := range map[string]func(*deviceCA, *scepDevice){
		"adcs_not_sent": func(d *deviceCA, device *scepDevice) { d.crashEnroll(device) },
		"adcs_closed": func(d *deviceCA, _ *scepDevice) {
			d.clk.Advance(5 * time.Second)
			adcsTick(d.world)
			d.exec(`DELETE FROM worker_operations`)
			if err := d.app.Audit.Append(d.ctx, audit.Event{Actor: "system", Action: "backup.restored", ObjectType: "system", ObjectID: "x"}); err != nil {
				d.t.Fatal(err)
			}
		},
	} {
		t.Run(what, func(t *testing.T) {
			d := newDeviceCA(t, "lab")
			path, url := d.profile(d.body("Laptops", "one_time"))
			secret := d.challenge(path, endedName)
			device := newSCEPDevice(d.world, url)
			device.enroll(endedName, secret)
			stop(d, device)
			body := d.body("Laptops", "one_time")
			body["template"] = "OtherDevice"
			d.admin().must(200, "PUT", path, body)
			for range 3 {
				d.clk.Advance(13 * time.Hour)
				adcsTick(d.world)
			}
			if what == "adcs_closed" {
				if reply := device.enroll(endedName, secret); reply.PKIStatus != wire.PENDING {
					t.Fatalf("before a person decides: %v", reply.PKIStatus)
				}
				d.closes("outcome_unknown")
			}
			if reply := device.enroll(endedName, secret); reply.PKIStatus != wire.FAILURE {
				t.Fatalf("the device gets %v", reply.PKIStatus)
			}
			d.wantEnded(path, what)
			d.wantSubmissions(0)
		})
	}
}

// A request that waits for a grant nobody will give can be closed. The
// device can come back with a new challenge.
func TestSCEPADCSClosesARequestThatWaitsForAGrant(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	secret := d.challenge(path, endedName)
	device := newSCEPDevice(d.world, url)
	device.enroll(endedName, secret)
	job := d.newestJob()
	d.exec(`UPDATE jobs SET state='needs_attention',cause_code='approval_missing' WHERE id=?`, job.ID)
	d.closes("not_sent")
	if err := d.app.Service.SCEP.Sweep(d.ctx); err != nil {
		t.Fatal(err)
	}
	d.wantEnded(path, "adcs_closed")
	if reply := device.enroll(endedName, secret); reply.PKIStatus != wire.FAILURE {
		t.Fatalf("the device gets %v", reply.PKIStatus)
	}
	d.wantSubmissions(0)
	if reply := device.enroll(endedName, d.challenge(path, endedName)); reply.PKIStatus != wire.PENDING {
		t.Fatalf("a new authorization answers %v, %v", reply.PKIStatus, d.history(path))
	}
	d.lease(workerchan.SubmitCSR)
}

// Only a certificate for the key of the device proves that an entered request
// ID is the right one. If the device must not get it, the request ends.
func TestSCEPADCSEnteredRequestID(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	secret := d.challenge(path, endedName)
	device := newSCEPDevice(d.world, url)
	device.enroll(endedName, secret)
	submit := d.lease(workerchan.SubmitCSR)
	d.clk.Advance(workerchan.LeaseDuration + time.Second)
	adcsTick(d.world)
	d.clk.Advance(24 * time.Hour)
	adcsTick(d.world)
	d.poll()
	enter := func(id int32, result workerchan.EnrollmentResult) {
		t.Helper()
		d.admin().must(202, "POST", "/api/v1/jobs/"+d.newestJob().ID+"/adcs-recovery", map[string]any{"decision": "read_back", "requestId": id})
		read := d.lease(workerchan.RetrieveRequest)
		result.RequestID = id
		d.report(read, result)
	}
	if h := d.history(path); h["state"] != "issuing" || !strings.Contains(fmt.Sprint(h["message"]), "enter the request ID") || strings.Contains(fmt.Sprint(h["message"]), "Retry") {
		t.Fatalf("history = %v", h)
	}
	other := newRSAKey(t)
	enter(5, d.sign(submit.Operation.Enrollment.CSR, func(*x509.Certificate) any { return other.Public() }))
	enter(6, workerchan.EnrollmentResult{State: "denied", Disposition: "Denied by the test CA."})
	if reply := device.enroll(endedName, secret); reply.PKIStatus != wire.PENDING {
		t.Fatalf("after the IDs of other requests: %v", reply.PKIStatus)
	}
	enter(8, d.sign(submit.Operation.Enrollment.CSR, func(c *x509.Certificate) any { c.ExtKeyUsage = nil; return nil }))
	if reply := device.enroll(endedName, secret); reply.PKIStatus != wire.FAILURE {
		t.Fatalf("after the ID of its own request: %v\n%s", reply.PKIStatus, d.jobs())
	}
	d.wantEnded(path, "adcs_certificate")
	if h := d.history(path); h["adcsRequestId"] != 8.0 {
		t.Fatalf("history = %v", h)
	}
	if d.count(`SELECT count(*) FROM alerts WHERE state<>'closed' AND message LIKE '%Revoke the certificate for CA request 8.%'`) != 1 {
		t.Fatal("no alert names the certificate to revoke")
	}
	d.wantSubmissions(1)
}

// A device can use one key for several requests, so the key does not show that
// an entered ID is the right one. An ID or a certificate of another order is
// refused, and the right ID can still be entered.
func TestSCEPADCSEnteredRequestIDOfAnotherOrder(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	first := newSCEPDevice(d.world, url)
	secret := d.challenge(path, endedName)
	first.enroll(endedName, secret)
	submit := d.lease(workerchan.SubmitCSR)
	earlier := d.sign(submit.Operation.Enrollment.CSR, nil)
	d.report(submit, earlier)
	d.drive()

	body := d.body("Tablets", "one_time")
	body["names"] = map[string]any{"dns": []string{"*.lab.example.test"}, "commonNames": []string{"*.lab.example.test"}, "subject": map[string]any{"O": []string{"Example"}}}
	path, url = d.profile(body)
	second := newSCEPDevice(d.world, url)
	second.key, second.cert = first.key, first.cert
	secret = d.challenge(path, endedName)
	request := x509.CertificateRequest{Subject: pkix.Name{CommonName: endedName, Organization: []string{"Example"}}, DNSNames: []string{endedName}}
	if r := second.ask(wire.PKCSReq, second.key, secret, request); r.PKIStatus != wire.PENDING {
		t.Fatalf("the second request answers %v %v", r.PKIStatus, r.FailInfo)
	}
	submit = d.lease(workerchan.SubmitCSR)
	d.clk.Advance(workerchan.LeaseDuration + time.Second)
	adcsTick(d.world)
	d.clk.Advance(24 * time.Hour)
	adcsTick(d.world)
	d.poll()

	recovery := "/api/v1/jobs/" + d.newestJob().ID + "/adcs-recovery"
	enter := func(status int, id int32) map[string]any {
		t.Helper()
		return d.admin().must(status, "POST", recovery, map[string]any{"decision": "read_back", "requestId": id})
	}
	if out := enter(409, earlier.RequestID); !strings.Contains(fmt.Sprint(out), "another order") {
		t.Fatalf("the ID of the first order = %v", out)
	}
	// The certificate shows it too when the ID is not known here.
	d.exec(`UPDATE adcs_requests SET request_id=900 WHERE request_id=?`, earlier.RequestID)
	enter(202, earlier.RequestID)
	d.report(d.lease(workerchan.RetrieveRequest), earlier)
	d.drive()
	if r := second.ask(wire.PKCSReq, second.key, secret, request); r.PKIStatus != wire.PENDING {
		t.Fatalf("after the certificate of the first order: %v\n%s", r.PKIStatus, d.jobs())
	}
	if p := d.admin().must(200, "GET", path, nil); p["stopped"] != nil || d.versionCount() != 1 {
		t.Fatalf("stopped = %v, %d certificates", p["stopped"], d.versionCount())
	}
	own := d.sign(submit.Operation.Enrollment.CSR, nil)
	enter(202, own.RequestID)
	d.report(d.lease(workerchan.RetrieveRequest), own)
	d.drive()
	if r := second.ask(wire.PKCSReq, second.key, secret, request); r.PKIStatus != wire.SUCCESS || r.Certificate.SerialNumber.Int64() != int64(own.RequestID) {
		t.Fatalf("after the own ID: %v\n%s", r.PKIStatus, d.jobs())
	}
	d.wantSubmissions(2)
}

func (d *deviceCA) restored() {
	d.t.Helper()
	if err := d.app.Audit.Append(d.ctx, audit.Event{Actor: "system", Action: "backup.restored", ObjectType: "system", ObjectID: "x"}); err != nil {
		d.t.Fatal(err)
	}
	d.reopen()
}

// nothingSent lets the time pass in which a request would reach the CA.
func (d *deviceCA) nothingSent() {
	d.t.Helper()
	for range 3 {
		d.clk.Advance(13 * time.Hour)
		adcsTick(d.world)
		if l := d.poll(); l.ID != "" && l.Operation.Kind == workerchan.SubmitCSR {
			d.t.Fatal("the request is sent again")
		}
	}
}

// A backup can hold an accepted order that was not sent yet. The original server
// may have sent it, so nothing is sent after the restore.
func TestSCEPADCSRestoredBeforeTheRequestIsSent(t *testing.T) {
	for _, parked := range []bool{false, true} {
		d := newDeviceCA(t, "lab")
		path, url := d.profile(d.body("Laptops", "one_time"))
		secret := d.challenge(path, endedName)
		device := newSCEPDevice(d.world, url)
		if r := device.enroll(endedName, secret); r.PKIStatus != wire.PENDING || d.count(`SELECT count(*) FROM adcs_requests WHERE state='submitting'`) != 1 {
			t.Fatalf("enrollment answers %v, %d requests recorded", r.PKIStatus, d.count(`SELECT count(*) FROM adcs_requests`))
		}
		if parked { // it waited for a grant when the backup was made
			d.exec(`UPDATE jobs SET state='needs_attention',cause_code='approval_missing' WHERE id=?`, d.newestJob().ID)
		}
		d.restored()
		d.at(device)
		d.nothingSent()
		if r := device.enroll(endedName, secret); r.PKIStatus != wire.PENDING {
			t.Fatalf("before a person decides: %v\n%s", r.PKIStatus, d.jobs())
		}
		d.closes("outcome_unknown")
		if r := device.enroll(endedName, secret); r.PKIStatus != wire.FAILURE {
			t.Fatalf("the closed request answers %v", r.PKIStatus)
		}
		d.wantEnded(path, "adcs_closed")
		d.wantSubmissions(0)
	}
}

// The same holds when the device asks through another profile after the restore.
// The result of the first request can be read although its profile is off, or
// was waiting for a grant when the backup was made.
func TestSCEPADCSRestoredRequestThroughAnotherProfile(t *testing.T) {
	for _, parked := range []bool{false, true} {
		d := newDeviceCA(t, "lab")
		first, firstURL := d.profile(d.body("Laptops", "manual"))
		second, secondURL := d.profile(d.body("Other laptops", "manual"))
		device := newSCEPDevice(d.world, firstURL)
		device.enroll(endedName, "")
		d.admin().must(204, "POST", first+"/requests/"+d.history(first)["id"].(string)+"/approve", nil)
		job := d.newestJob()
		var csr []byte
		if err := d.app.DB.SQL().QueryRow(`SELECT csr_der FROM adcs_requests WHERE job_id=?`, job.ID).Scan(&csr); err != nil {
			t.Fatal(err)
		}
		if parked {
			d.exec(`UPDATE jobs SET state='needs_attention',cause_code='approval_missing' WHERE id=?`, job.ID)
		}
		d.restored()
		body := d.body("Laptops", "manual")
		body["enabled"] = false
		d.admin().must(200, "PUT", first, body)

		device.url = secondURL
		d.at(device)
		if r := device.enroll(endedName, ""); r.PKIStatus == wire.PENDING {
			d.admin().do("POST", second+"/requests/"+d.history(second)["id"].(string)+"/approve", nil, nil)
		}
		if h := d.history(second); h["cause"] != "adcs_repeated" {
			t.Fatalf("the second profile answers %v\n%s", h, d.jobs())
		}
		d.nothingSent()

		view, _ := d.admin().must(200, "GET", "/api/v1/certificates/"+job.SubjectID, nil)["adcsRequest"].(map[string]any)
		if view["canRecover"] != true || view["state"] == "submitting" {
			t.Fatalf("request = %v\n%s", view, d.jobs())
		}
		issued := d.sign(csr, nil) // by the original server
		d.admin().must(202, "POST", "/api/v1/jobs/"+job.ID+"/adcs-recovery", map[string]any{"decision": "read_back", "requestId": issued.RequestID})
		d.report(d.lease(workerchan.RetrieveRequest), issued)
		d.drive()
		if h := d.history(first); h["state"] != "issued" {
			t.Fatalf("history = %v\n%s", h, d.jobs())
		}
		d.wantSubmissions(0)
	}
}

// AD CS issues what the profile does not allow. The template is wrong for every
// device, so nothing of the profile reaches the CA until a person corrected it.
// The names of the certificates to revoke do not depend on how long the server
// takes to stop the profile.
func TestSCEPADCSStoppedProfileNamesTheCertificate(t *testing.T) {
	d := newDeviceCA(t, "lab")
	d.app.Service.IssuingCA.Clock = movingClock{d.clk}
	path, url := d.profile(d.body("Laptops", "one_time"))
	device := newSCEPDevice(d.world, url)
	device.enroll(endedName, d.challenge(path, endedName))
	submit := d.lease(workerchan.SubmitCSR)
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, func(c *x509.Certificate) any { c.ExtKeyUsage = nil; return nil }))
	d.drive()
	d.wantEnded(path, "adcs_certificate")
	stopped, _ := d.admin().must(200, "GET", path, nil)["stopped"].(map[string]any)
	list, _ := stopped["certificates"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["adcsRequestId"] != float64(d.next) {
		t.Fatalf("stopped = %v, want request %d", stopped, d.next)
	}
}

// certmonger sends a wrong key identifier. An updated CA replaces it. One without
// the update copies it, and then the agent keeps the certificate.
func TestSCEPADCSForeignKeyIdentifier(t *testing.T) {
	foreign, err := asn1.Marshal([]byte("identifier of a user"))
	if err != nil {
		t.Fatal(err)
	}
	for _, copied := range []bool{false, true} {
		d := newDeviceCA(t, "lab")
		path, url := d.profile(d.body("Laptops", "one_time"))
		device := newSCEPDevice(d.world, url)
		secret := d.challenge(path, endedName)
		request := x509.CertificateRequest{Subject: pkix.Name{CommonName: endedName}, DNSNames: []string{endedName},
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 14}, Value: foreign}}}
		if r := device.ask(wire.PKCSReq, device.key, secret, request); r.PKIStatus != wire.PENDING {
			t.Fatalf("enrollment answers %v %v", r.PKIStatus, r.FailInfo)
		}
		submit := d.lease(workerchan.SubmitCSR)
		issued := d.sign(submit.Operation.Enrollment.CSR, nil)
		if !copied {
			d.report(submit, issued)
			d.drive()
			if r := device.ask(wire.PKCSReq, device.key, secret, request); r.PKIStatus != wire.SUCCESS {
				t.Fatalf("after the issuance: %v %v\n%s", r.PKIStatus, r.FailInfo, d.jobs())
			}
			continue
		}
		d.report(submit, workerchan.EnrollmentResult{State: "parked", RequestID: issued.RequestID, Disposition: cause.ADCSInvalidCertificate})
		d.drive()
		d.wantEnded(path, "adcs_certificate")
		if d.admin().must(200, "GET", path, nil)["stopped"] == nil || !strings.Contains(d.jobs(), "subject key identifier") {
			t.Fatalf("the profile goes on, or nobody learns why\n%s", d.jobs())
		}
		d.wantSubmissions(1)
	}
}

// The agent answered in time, but the server was down until after the time for
// the request. The answer counts, and nobody can close the request before.
func TestSCEPADCSReadsAnAnswerAfterTheDeadline(t *testing.T) {
	t.Parallel()
	for _, parked := range []bool{false, true} {
		d := newDeviceCA(t, "lab")
		path, url := d.profile(d.body("Laptops", "one_time"))
		secret := d.challenge(path, endedName)
		device := newSCEPDevice(d.world, url)
		device.enroll(endedName, secret)
		submit := d.lease(workerchan.SubmitCSR)
		job := d.newestJob()
		adcsReport(d.world, d.peer, submit, d.sign(submit.Operation.Enrollment.CSR, nil))
		if parked {
			d.exec(`UPDATE jobs SET state='needs_attention',cause_code='adcs_unknown' WHERE id='` + job.ID + `'`)
		}
		d.clk.Advance(25 * time.Hour)
		d.reopen()
		d.at(device)
		if parked {
			view := d.admin().must(200, "GET", "/api/v1/certificates/"+job.SubjectID, nil)["adcsRequest"].(map[string]any)
			if view["closeCase"] != nil {
				t.Fatalf("a request with a waiting answer can be closed: %v", view)
			}
			d.admin().must(409, "POST", "/api/v1/jobs/"+job.ID+"/adcs-recovery", map[string]any{"decision": "close"})
			// A report about the key does not leave the issued certificate behind.
			key, err := pki.PublicKeyFingerprint(device.key.Public())
			backupOK(t, err)
			backupOK(t, store.MarkLeaked(d.ctx, d.app.DB.SQL(), job.SubjectID, key, "admin", d.clk.Now()))
			d.admin().must(202, "POST", "/api/v1/jobs/"+job.ID+"/retry", nil)
		}
		d.drive()
		if h := d.history(path); h["state"] != "issued" {
			t.Fatalf("parked %v: history = %v\n%s", parked, h, d.jobs())
		}
		d.wantSubmissions(1)
	}
}

// The answer of the agent is read at once and not at the next planned check.
func TestSCEPADCSReadsTheAnswerAtOnce(t *testing.T) {
	t.Parallel()
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	device := newSCEPDevice(d.world, url)
	device.enroll(endedName, d.challenge(path, endedName))
	submit := d.lease(workerchan.SubmitCSR)
	adcsTick(d.world) // plans the next check
	adcsReport(d.world, d.peer, submit, d.sign(submit.Operation.Enrollment.CSR, nil))
	for range 5 {
		adcsTick(d.world)
	}
	if n := d.count(`SELECT count(*) FROM adcs_requests WHERE state='issued'`); n != 1 {
		t.Fatalf("the answer waits for the next check\n%s", d.jobs())
	}
}

// A profile that stopped names every certificate to revoke.
func TestSCEPADCSStoppedProfileNamesAll(t *testing.T) {
	t.Parallel()
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	newSCEPDevice(d.world, url).enroll(endedName, d.challenge(path, endedName))
	submit := d.lease(workerchan.SubmitCSR)
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, func(c *x509.Certificate) any {
		c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
		return nil
	}))
	d.drive()
	columns := ""
	rows, err := d.app.DB.SQL().Query(`SELECT name FROM pragma_table_info('scep_requests') WHERE name NOT IN ('id','transaction_id','job_id')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		columns += "," + name
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	d.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<104)
		INSERT INTO scep_requests(id,transaction_id,job_id` + columns + `) SELECT 'copy'||i,'copy'||i,''` + columns + ` FROM scep_requests,n`)
	stopped, _ := d.admin().must(200, "GET", path, nil)["stopped"].(map[string]any)
	if list, _ := stopped["certificates"].([]any); len(list) != 105 {
		t.Fatalf("%d listed", len(list))
	}
}

// movingClock goes on by a millisecond with each reading.
type movingClock struct{ *clock.Fake }

func (c movingClock) Now() time.Time {
	c.Advance(time.Millisecond)
	return c.Fake.Now()
}

func TestSCEPADCSStopsAfterAWrongCertificate(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	device := d.enrolled(path, url)
	const name = "tablet.lab.example.test"
	alerts := func() int {
		return d.count(`SELECT count(*) FROM alerts WHERE condition='scep_certificate_withheld' AND state='open'`)
	}
	wrong := func(c *x509.Certificate) any {
		c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
		return nil
	}
	if r := device.send(wire.RenewalReq, newRSAKey(t), endedName, ""); r.PKIStatus != wire.PENDING {
		t.Fatalf("renewal answers %v", r.PKIStatus)
	}
	submit := d.lease(workerchan.SubmitCSR)
	// Another request is accepted and waits for its turn.
	waiting := d.challenge(path, name)
	other := newSCEPDevice(d.world, url)
	if r := other.enroll(name, waiting); r.PKIStatus != wire.PENDING {
		t.Fatalf("enrollment answers %v", r.PKIStatus)
	}
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, wrong))
	if l := d.poll(); l.ID != "" {
		t.Fatalf("the agent got %s after the wrong certificate", l.Operation.Kind)
	}

	// Every device is refused, with its challenge untouched.
	secret := d.challenge(path, endedName)
	for i := range 4 {
		if r := device.send(wire.RenewalReq, newRSAKey(t), endedName, ""); r.PKIStatus != wire.FAILURE {
			t.Fatalf("renewal %d answers %v", i, r.PKIStatus)
		}
		if h := d.history(path); h["cause"] != "adcs_stopped" {
			t.Fatalf("history = %v", h)
		}
		d.clk.Advance(5 * time.Hour)
		adcsTick(d.world)
	}
	fresh := newSCEPDevice(d.world, url)
	if r := fresh.enroll(endedName, secret); r.PKIStatus != wire.FAILURE {
		t.Fatalf("enrollment answers %v", r.PKIStatus)
	}
	d.wantSubmissions(2)
	if n := alerts(); n != 1 {
		t.Fatalf("%d alerts", n)
	}
	view := d.admin().must(200, "GET", path, nil)
	stopped, _ := view["stopped"].(map[string]any)
	list, _ := stopped["certificates"].([]any)
	if view["status"] != "stopped" || len(list) != 1 || list[0].(map[string]any)["adcsRequestId"] != float64(d.next) {
		t.Fatalf("profile = %v %v", view["status"], stopped)
	}
	if n := d.count(`SELECT count(*) FROM scep_requests WHERE cause='adcs_not_sent'`); n != 1 {
		t.Fatalf("%d waiting requests ended unsent", n)
	}

	d.user("operator").must(403, "POST", path+"/resume", nil)
	d.admin().must(204, "POST", path+"/resume", nil)
	d.admin().must(204, "POST", path+"/resume", nil)
	if view := d.admin().must(200, "GET", path, nil); view["status"] != "active" || view["stopped"] != nil || alerts() != 0 {
		t.Fatalf("after going on: %v, %d alerts", view["status"], alerts())
	}
	for _, step := range []struct {
		device *scepDevice
		name   string
		secret string
	}{{fresh, endedName, secret}, {other, name, waiting}} {
		if r := step.device.enroll(step.name, step.secret); r.PKIStatus != wire.PENDING {
			t.Fatalf("%s answers %v, %v", step.name, r.PKIStatus, d.history(path))
		}
		submit := d.lease(workerchan.SubmitCSR)
		d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
		d.drive()
		if r := step.device.enroll(step.name, step.secret); r.PKIStatus != wire.SUCCESS {
			t.Fatalf("%s gets %v", step.name, r.PKIStatus)
		}
	}

	// It stops again, and saving the profile counts as the correction.
	if r := device.send(wire.RenewalReq, newRSAKey(t), endedName, ""); r.PKIStatus != wire.PENDING {
		t.Fatalf("renewal answers %v, %v", r.PKIStatus, d.history(path))
	}
	submit = d.lease(workerchan.SubmitCSR)
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, wrong))
	if status := d.admin().must(200, "GET", path, nil)["status"]; status != "stopped" { // before anything settled it
		t.Fatalf("status = %v", status)
	}
	// Turning it off and on corrects nothing.
	for _, enabled := range []bool{false, true} {
		body := d.body("Laptops", "one_time")
		body["enabled"] = enabled
		d.admin().must(200, "PUT", path, body)
	}
	if status := d.admin().must(200, "GET", path, nil)["status"]; status != "stopped" || alerts() != 1 {
		t.Fatalf("off and on: %v, %d alerts", status, alerts())
	}
	if view := d.admin().must(200, "PUT", path, d.body("Laptops", "one_time")); view["status"] != "active" {
		t.Fatalf("after saving: %v", view["status"])
	}
	if err := d.app.Service.SCEP.Sweep(d.ctx); err != nil || alerts() != 0 {
		t.Fatalf("%d alerts, %v", alerts(), err)
	}
}

// The history of a profile shows its newest requests. An administrator still
// finds an older certificate on its own page and can mark it as revoked there.
func TestSCEPADCSRevocationOfAnOlderCertificate(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	device := d.enrolled(path, url)
	first, certificate := d.history(path)["id"], d.newestJob().SubjectID
	for i := range 500 {
		d.exec(`INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,replaces,identity,key_type,state,created_ms,updated_ms)
			SELECT 'scr_other'||?1,profile_id,'t'||?1,'19','h'||?1,'k'||?1,'','{"subject":[]}',key_type,'denied',created_ms+1000,updated_ms+1000 FROM scep_requests WHERE id=?2`, i, first)
	}
	for _, r := range scepHistory(d.admin(), path) {
		if r["id"] == first {
			t.Fatal("the list still holds the first request, so this test shows nothing")
		}
	}
	version := func() map[string]any {
		t.Helper()
		versions := d.admin().must(200, "GET", "/api/v1/certificates/"+certificate, nil)["versions"].([]any)
		if len(versions) != 1 {
			t.Fatalf("versions = %v", versions)
		}
		return versions[0].(map[string]any)["adcsDevice"].(map[string]any)
	}
	of := version()
	if of["id"] != first || of["revoked"] != nil || of["requestId"] == nil || !strings.HasSuffix(path, "/"+of["profileId"].(string)) {
		t.Fatalf("the certificate names %v", of)
	}
	d.admin().must(204, "POST", "/api/v1/scep-profiles/"+of["profileId"].(string)+"/requests/"+of["id"].(string)+"/revoked", nil)
	if of := version(); of["revoked"] != true {
		t.Fatalf("after the mark the certificate names %v", of)
	}
	if reply := device.send(wire.RenewalReq, newRSAKey(t), endedName, ""); reply.PKIStatus != wire.FAILURE || d.history(path)["cause"] != "revoked" {
		t.Fatalf("a renewal of the revoked certificate answers %v %v", reply.PKIStatus, d.history(path))
	}
	d.wantSubmissions(1)
}

// An order that ended and stops the profile, seen by a stale save, a turn-off, a refused save and a full save.
func TestSCEPProfileRevisionSettlement(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	device := d.enrolled(path, url)
	if r := device.send(wire.RenewalReq, newRSAKey(t), endedName, ""); r.PKIStatus != wire.PENDING {
		t.Fatal(r.PKIStatus)
	}
	submit := d.lease(workerchan.SubmitCSR)
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, func(c *x509.Certificate) any {
		c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
		return nil
	}))
	admin := d.admin()
	facts := func() [6]int {
		return [6]int{d.count(`SELECT count(*) FROM scep_requests WHERE state='issuing'`), d.count(`SELECT count(*) FROM scep_profiles WHERE stopped_ms IS NOT NULL`),
			d.count(`SELECT count(*) FROM alerts`), d.count(`SELECT count(*) FROM audit_log`), d.count(`SELECT count(*) FROM jobs WHERE state='cancelled'`), d.count(`SELECT coalesce(max(updated_ms),0) FROM scep_profiles`)}
	}
	before := facts()
	if before[0] != 1 {
		t.Fatal("nothing to settle")
	}
	revision := admin.must(200, "GET", path, nil)["revision"]
	stale := d.body("Changed", "one_time")
	stale["revision"] = "00"
	admin.must(409, "PUT", path, stale)
	if got := facts(); got != before {
		t.Fatalf("stale save: %v", got)
	}
	// Preparing an Intune credential reads the clock before the write.
	// Commit a competing rename after the initial profile read.
	seen := revision.(string)
	edit := scep.ProfileInput{Name: "Loser", Revision: &seen, Settings: scep.Settings{Authorization: scep.AuthIntune}}
	ca := d.app.Service.IssuingCA
	original := ca.Clock
	ca.Clock = &profileRenameClock{Clock: original, rename: func() { d.exec("UPDATE scep_profiles SET name='Winner'") }}
	_, _, err := d.app.Service.SCEP.UpdateProfile(d.ctx, "admin", strings.TrimPrefix(path, scepProfiles+"/"), edit)
	ca.Clock = original
	if !errors.Is(err, scep.ErrProfileChanged) {
		t.Fatalf("late save: %v", err)
	}
	if got := facts(); got != before {
		t.Fatalf("late loser changed something: %v", got)
	}
	d.exec("UPDATE scep_profiles SET name='Laptops'")
	bad := d.body("Laptops", "one_time")
	bad["revision"], bad["maxPerHour"] = revision, 20000
	admin.must(400, "PUT", path, bad)
	if got := facts(); got != before {
		t.Fatalf("refused edit settled an order: %v", got)
	}
	off := d.body("Laptops", "one_time")
	off["revision"], off["enabled"] = revision, false
	view := admin.must(200, "PUT", path, off)
	if got := facts(); got[0] != 0 || got[1] != 1 {
		t.Fatalf("turn off did not settle: %v", got)
	}
	on := d.body("Laptops", "one_time")
	on["revision"], on["enabled"] = view["revision"], true
	view = admin.must(200, "PUT", path, on)
	if view["status"] != "stopped" {
		t.Fatal("the stop is lost")
	}
	save := d.body("Laptops", "one_time")
	save["revision"] = view["revision"]
	if view = admin.must(200, "PUT", path, save); view["status"] != "active" {
		t.Fatal(view["status"])
	}
}

type profileRenameClock struct {
	clock.Clock
	once   sync.Once
	rename func()
}

func (c *profileRenameClock) Now() time.Time {
	c.once.Do(c.rename)
	return c.Clock.Now()
}
