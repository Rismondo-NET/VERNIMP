package e2e_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func (w *world) leakedKeyAlert() bool {
	w.t.Helper()
	return slices.Contains(w.openAlerts(), "leaked_key")
}

// versionViews are the versions of the certificate, newest first.
func (w *world) versionViews() []map[string]any {
	w.t.Helper()
	return objects(w.get("/api/v1/certificates/" + w.certID)["versions"])
}

func (w *world) reportLeak(version map[string]any) {
	w.t.Helper()
	w.admin().must(204, "POST", "/api/v1/certificates/"+w.certID+"/versions/"+version["id"].(string)+"/leaked-key", nil)
}

func (w *world) replaceKey() {
	w.t.Helper()
	w.clk.Advance(time.Hour)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
}

// The report stays on the server until the version is revoked, whoever looks.
func TestALeakedKeyStaysAnOpenTaskUntilTheVersionIsRevoked(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	path, body := acmeRevokeRequest(w)
	w.reportLeak(w.versionViews()[0])
	alert := w.alertFor("leaked_key")
	w.expect(alert, "severity", "error")
	w.expect(alert, "objectId", w.certID)
	if m, _ := alert["message"].(string); !strings.HasPrefix(m, "The leaked key of ") || !strings.HasSuffix(m, " is still valid.") {
		t.Errorf("message: %q", m)
	}
	seen := objects(w.user("viewer").must(200, "GET", "/api/v1/certificates/"+w.certID, nil)["versions"])[0]
	mark, _ := seen["keyLeaked"].(map[string]any)
	if mark == nil || mark["at"] == nil || mark["by"] == "" {
		t.Errorf("a viewer sees %v", seen["keyLeaked"])
	}
	// The list and the page say it, next to the state of the newest version.
	leaked := func() (page, list any) {
		for _, c := range objects(w.get("/api/v1/certificates")["certificates"]) {
			if c["id"] == w.certID {
				list = c["leakedKeyValid"]
			}
		}
		return w.get("/api/v1/certificates/" + w.certID)["leakedKeyValid"], list
	}
	if page, list := leaked(); page != true || list != true {
		t.Errorf("leakedKeyValid: %v on the page, %v in the list", page, list)
	}
	// It is not delivered again, and nobody gets the private key.
	w.admin().must(409, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	for _, v := range objects(w.bindingView(w.consumerID, w.bindingID)["versions"]) {
		t.Errorf("version offered for delivery: %v", v["number"])
	}

	w.replaceKey()
	w.expect(w.deployment(), "stage", "verified")
	w.restart()
	w.wait(48 * time.Hour)
	if !w.leakedKeyAlert() {
		t.Fatal("closed although the version is valid")
	}
	versions := w.versionViews()
	if versions[0]["keyLeaked"] != nil || versions[1]["keyLeaked"] == nil {
		t.Errorf("marks: %v, %v", versions[0]["keyLeaked"], versions[1]["keyLeaked"])
	}
	w.admin().must(200, "POST", path, body)
	w.drive()
	if w.leakedKeyAlert() {
		t.Error("open although the version is revoked")
	}
	if page, list := leaked(); page != nil || list != nil {
		t.Errorf("leakedKeyValid after the revocation: %v on the page, %v in the list", page, list)
	}
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}

// A failed replacement puts the old version back, so the service keeps running.
// The alert stays, and the new version is delivered again.
func TestAFailedReplacementGoesBackToTheLeakedKey(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.reportLeak(w.versionViews()[0])
	old := w.probe(w.dev.Port).ServedLeafFingerprint
	w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
	w.replaceKey()
	w.expect(w.deployment(), "state", "rolled_back")
	if got := w.probe(w.dev.Port).ServedLeafFingerprint; got != old {
		t.Fatalf("served: %s, want the old version", got)
	}
	w.expect(w.redelivery(), "state", "scheduled")
	w.expect(w.redelivery(), "servedVersion", float64(1))
	if !w.leakedKeyAlert() {
		t.Error("the alert is closed")
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.wait(3 * time.Hour)
	w.expect(w.deployment(), "stage", "verified")
	// A person may go back as well.
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingID})
	w.drive()
	if got := w.probe(w.dev.Port).ServedLeafFingerprint; got != old || !w.leakedKeyAlert() {
		t.Errorf("served %s, alerts %v", got, w.openAlerts())
	}
}

// One delivery replaced different certificates at two bindings. Each binding says
// what it serves again, whichever of the two expires first.
func TestARollbackSaysWhatEachBindingServes(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.reportLeak(w.versionViews()[0])
	w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
	w.replaceKey()
	w.expect(w.redelivery(), "servedVersion", float64(1))
	until := w.redelivery()["servedUntil"]
	w.exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms)
		SELECT 'second',consumer_id,connection_profile_id,certificate_id,kind,'{"place":"second"}',endpoints,created_ms+1 FROM bindings WHERE id=?`, w.bindingID)
	w.exec(`INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,endpoints,replaces,replaces_fp,replaces_not_after_ms,state)
		SELECT deployment_id,'second','second',kind,'{"place":"second"}',endpoints,replaces,?,1,state FROM deployment_bindings WHERE binding_id=? AND deployment_id=?`,
		strings.Repeat("ab", 32), w.bindingID, w.deployment()["id"])
	for name, days := range map[string]int{"the other certificate expires first": 5, "the leaked one expires first": 3000} {
		other := w.clk.Now().Add(time.Duration(days) * 24 * time.Hour)
		w.exec(`UPDATE deployment_bindings SET replaces_not_after_ms=? WHERE binding_id='second'`, other.UnixMilli())
		w.expect(w.redelivery(), "servedVersion", float64(1))
		w.expect(w.redelivery(), "servedUntil", until)
		second, _ := w.bindingView(w.consumerID, "second")["redelivery"].(map[string]any)
		if second["servedVersion"] != nil || second["servedFingerprint"] != strings.Repeat("ab", 32) || second["servedUntil"] == until {
			t.Errorf("%s: the second binding: %v", name, second)
		}
		cause, _ := w.alertFor("deploy_failed")["cause"].(map[string]any)
		evidence, _ := cause["evidence"].(map[string]any)
		about, _ := evidence["redelivery"].(map[string]any)
		first := until
		if days == 5 {
			first = second["servedUntil"]
		}
		if about["servedDiffers"] != true || about["servedUntil"] != first || about["servedFingerprint"] != nil {
			t.Errorf("%s: the alert: %v", name, about)
		}
	}
}

// A delivery that has not started when the key is reported does not start.
func TestAStoppedDeliveryOfALeakedKeyIsNotContinued(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.dev.SetFaults(fortiosdouble.Faults{Status: 503})
	w.issue()
	w.drive()
	w.reportLeak(w.versionViews()[0])
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.wait(5 * time.Hour)
	w.expect(w.redelivery(), "state", "stopped")
	w.expect(w.redelivery(), "reason", "revoked")
	if n := len(w.dev.Writes()); n != 0 {
		t.Errorf("%d writes", n)
	}
}

func TestALeakedKeyReportCanBeWithdrawnAndEndsWithTheVersion(t *testing.T) {
	exerciseLeakedKeyReport(t)
}

func exerciseLeakedKeyReport(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	mark := "/api/v1/certificates/" + w.certID + "/leaked-key"
	report := "/api/v1/certificates/" + w.certID + "/versions/" + w.versionViews()[0]["id"].(string) + "/leaked-key"
	for _, role := range []string{"viewer", "operator"} {
		c := w.user(role)
		c.must(403, "POST", report, nil)
		c.must(403, "DELETE", mark, nil)
	}
	c := w.admin()
	c.must(409, "DELETE", mark, nil)
	c.must(404, "POST", "/api/v1/certificates/"+w.certID+"/versions/none/leaked-key", nil)
	c.must(204, "POST", report, nil)
	c.must(204, "POST", report, nil) // a second report changes nothing
	c.must(204, "DELETE", mark, nil)
	if w.leakedKeyAlert() || w.versionViews()[0]["keyLeaked"] != nil {
		t.Error("the mark is still there")
	}
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	w.drive()

	c.must(204, "POST", report, nil)
	w.exec(`UPDATE versions SET not_after_ms=?`, w.clk.Now().UnixMilli())
	w.drive()
	if w.leakedKeyAlert() {
		t.Error("open although the version has expired")
	}
	var events int
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action IN ('certificate.key_leaked','certificate.key_leak_withdrawn')`).Scan(&events))
	if events != 4 {
		t.Errorf("audit events: %d", events)
	}
	return w
}

// Every way to hand out a version asks the same question.
func TestALeakedKeyIsNotHandedOut(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	version := w.versionViews()[0]
	w.reportLeak(version)
	c, writes := w.admin(), len(w.dev.Writes())
	consumer := "/api/v1/consumers/" + w.consumerID
	c.must(409, "POST", consumer+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	c.must(409, "POST", consumer+"/import", map[string]any{"certificateId": w.certID, "versionNumber": 1})
	bundle := "/api/v1/certificates/" + w.certID + "/versions/" + version["id"].(string) + "/bundle"
	name := w.get("/api/v1/certificates/" + w.certID)["name"]
	c.must(400, "POST", bundle, map[string]any{"format": "key", "typedName": name, "password": adminPassword})
	c.must(200, "POST", bundle, map[string]any{"format": "certificate"}) // public
	w.wait(5 * time.Hour)
	if n := len(w.dev.Writes()); n != writes {
		t.Errorf("%d writes after the report", n-writes)
	}
}

// The agent leased the import before the key was reported.
func TestALeakedKeyIsNotHandedToAnAgentWithALease(t *testing.T) {
	w := workerSetup(t, false)
	w.worker.Faults.DropLease = workerchan.ImportPFX
	w.issue()
	w.run(func() bool { return w.worker.Last.Operation.Kind == workerchan.ImportPFX })
	lease := w.worker.Last
	w.reportLeak(w.versionViews()[0])
	status, body, err := w.worker.Fetch(w.ctx, lease)
	wantWorkerStatus(t, 409, status, err)
	if len(body) > 512 || w.worker.Writes[workerchan.ImportPFX] != 0 {
		t.Errorf("%d bytes and %d imports after the report", len(body), w.worker.Writes[workerchan.ImportPFX])
	}
}

// Going back to the version with the leaked key keeps the service running, at an
// agent as well. The dialog names it before.
func TestAnAgentMayGoBackToALeakedKey(t *testing.T) {
	w := workerSetup(t, false)
	w.issue()
	w.run(func() bool { return w.dep().State == "succeeded" })
	first := w.dep()
	w.reportLeak(w.versionViews()[0])
	w.clk.Advance(time.Hour)
	c := w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.run(func() bool { return w.dep().ID != first.ID && w.dep().State == "succeeded" })
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "rollback", "consumerId": w.consumer, "bindingId": w.binding})
	places := objects(need["places"])
	if len(places) != 1 || places[0]["leakedKey"] != true {
		t.Errorf("the preview of the rollback: %v", places)
	}
	c.must(202, "POST", "/api/v1/consumers/"+w.consumer+"/rollback", map[string]any{"bindingId": w.binding})
	w.run(func() bool { return w.dep().State == "rolled_back" })
	if !w.leakedKeyAlert() {
		t.Error("the alert is closed")
	}
}

// The requester holds the key and every order uses the same CSR: nothing is
// ordered, and an order whose CSR the CA already has does not end the alert.
func TestALeakedKeyOfARequesterIsNotCertifiedAgain(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	w.user("scoped")
	requester := w.user("requester")
	team := portalTeam(w, admin)
	request, _ := submitPublicCSR(w, requester, team)
	admin.must(200, "POST", "/api/v1/requests/"+request+"/approve", nil)
	w.drive()
	req, err := store.GetCertificateRequest(w.ctx, w.app.DB.SQL(), request)
	backupOK(t, err)
	w.certID = req.Input.CertificateID
	page := "/api/v1/certificates/" + w.certID
	w.expect(w.get(page), "requesterKey", true)
	first := w.versionViews()[0]
	w.clk.Advance(time.Hour)
	admin = w.admin()
	admin.must(202, "POST", page+"/force-renew", nil)
	sent := w.ca.Requests(pebbletest.PathFinalize)
	backupOK(t, w.driveUntil(func() bool { return w.ca.Requests(pebbletest.PathFinalize) > sent }))
	w.reportLeak(first)
	w.drive()
	versions := w.versionViews()
	if len(versions) != 2 || versions[0]["keyFingerprint"] != first["keyFingerprint"] || versions[0]["keyLeaked"] == nil {
		t.Fatalf("the version of the running order: %v", versions[0])
	}
	name := w.get(page)["name"]
	for i, v := range []map[string]any{first, versions[0]} {
		if !w.leakedKeyAlert() {
			t.Fatalf("closed after %d of 2 revocations", i)
		}
		w.admin().must(200, "POST", page+"/versions/"+v["id"].(string)+"/revoke-acme",
			map[string]any{"caProfileId": w.caID, "fingerprint": v["fingerprint"], "typedName": name, "reasonCode": 1})
		w.drive()
		w.clk.Advance(time.Hour)
	}
	if w.leakedKeyAlert() {
		t.Error("open although no version with the key is valid")
	}

	orders := w.ca.Requests(pebbletest.PathNewOrder)
	if orders != 2 {
		t.Fatalf("the test CA counted %d orders for 2 versions", orders)
	}
	seen := w.get(page)
	w.expect(seen, "renewalSource", "held")
	w.expect(seen, "renewalProblem", "leaked_key")
	may := seen["actions"].(map[string]any)["forceRenew"].(map[string]any)
	said, _ := w.admin().must(409, "POST", page+"/force-renew", nil)["error"].(string)
	for _, text := range []string{fmt.Sprint(may["reason"]), said} {
		if may["allowed"] != false || !strings.HasSuffix(text, makeANewKey) {
			t.Errorf("the way out is missing: %q", text)
		}
	}
	w.clk.Advance(70 * 24 * time.Hour) // past its renewal
	w.drive()
	if n := w.ca.Requests(pebbletest.PathNewOrder); n != orders {
		t.Errorf("%d orders for the leaked key", n-orders)
	}
	w.admin().must(204, "DELETE", page+"/leaked-key", nil)
	if got := w.get(page)["renewalSource"]; got == "held" {
		t.Error("still on hold without the mark")
	}
}

const makeANewKey = "This private key was reported as leaked. A new certificate needs a new key and a new request."

// The CA gets the key only with the CSR at the end of an order. One that waits for
// DNS while the key is reported ends there, and a retry orders nothing.
func TestAWaitingOrderDoesNotSendALeakedKey(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	w.user("scoped")
	requester := w.user("requester")
	team := portalTeam(w, admin)
	body, _ := portalCSR(w, team)
	approve := func(name string) string {
		t.Helper()
		body["name"] = name
		request := id(w, requester.must(201, "POST", "/api/v1/requests", body))
		w.admin().must(200, "POST", "/api/v1/requests/"+request+"/approve", nil)
		return request
	}
	certificate := func(request string) string {
		t.Helper()
		req, err := store.GetCertificateRequest(w.ctx, w.app.DB.SQL(), request)
		backupOK(t, err)
		return req.Input.CertificateID
	}
	first := certificate(approve("First"))
	w.drive()
	orders, sent := w.ca.Requests(pebbletest.PathNewOrder), w.ca.Requests(pebbletest.PathFinalize)
	if orders != 1 || sent != 1 {
		t.Fatalf("%d orders, %d finalized", orders, sent)
	}

	request, before := approve("Waits for DNS"), len(w.records())
	backupOK(t, w.driveUntil(func() bool { return len(w.records()) > before }))
	w.certID = first
	w.reportLeak(w.versionViews()[0])
	w.drive()
	w.certID = certificate(request)
	stopped := func() {
		t.Helper()
		if n := w.ca.Requests(pebbletest.PathNewOrder); n != orders+1 {
			t.Errorf("%d orders at the CA, want %d", n, orders+1)
		}
		if n := w.ca.Requests(pebbletest.PathFinalize); n != sent {
			t.Errorf("the CA received the leaked key %d times", n-sent)
		}
		if n := len(w.versionViews()); n != 0 {
			t.Errorf("%d versions", n)
		}
	}
	stopped()
	job := w.lastJob()
	got := w.job(job)
	w.expect(got, "state", "failed")
	if said := fmt.Sprint(got["error"]); !strings.HasSuffix(said, makeANewKey) {
		t.Errorf("the job says %q\n%v", said, got)
	}
	for _, r := range w.records() {
		if r.State != "removed" {
			t.Errorf("the DNS record %s is %s", r.Name, r.State)
		}
	}
	w.jobCauseOf(job, "key_leaked")
	alert := w.alertFor("issuance_failed")
	w.expect(alert, "objectId", w.certID)
	if said := fmt.Sprint(alert["cause"]); !strings.Contains(said, makeANewKey) {
		t.Errorf("the alert says %s", said)
	}
	got = requester.must(200, "GET", "/api/v1/requests/"+request, nil)
	w.expect(got, "state", "failed")
	w.expect(got, "reason", makeANewKey)

	if said, _ := w.admin().must(409, "POST", "/api/v1/jobs/"+job+"/retry", nil)["error"].(string); !strings.HasSuffix(said, makeANewKey) {
		t.Errorf("the retry says %q", said)
	}
	w.admin().must(409, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.clk.Advance(24 * time.Hour)
	w.drive()
	stopped()
}

// The mark is on the key, so another entry for the same CSR orders nothing
// either: not for a new request, not for one that was sent before the report, and
// not for a certificate that already exists.
func TestALeakedKeyIsNotCertifiedAtAnotherEntry(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	w.user("scoped")
	requester := w.user("requester")
	team := portalTeam(w, admin)
	body, _ := portalCSR(w, team)
	submit := func(name string) string {
		t.Helper()
		body["name"] = name
		return id(w, requester.must(201, "POST", "/api/v1/requests", body))
	}
	certificate := func(request string) string {
		t.Helper()
		req, err := store.GetCertificateRequest(w.ctx, w.app.DB.SQL(), request)
		backupOK(t, err)
		return req.Input.CertificateID
	}
	first, second := submit("First"), submit("Second")
	admin.must(200, "POST", "/api/v1/requests/"+first+"/approve", nil)
	admin.must(200, "POST", "/api/v1/requests/"+second+"/approve", nil)
	w.drive()
	waiting := submit("Sent before the report")
	w.certID = certificate(first)
	w.reportLeak(w.versionViews()[0])
	orders := w.ca.Requests(pebbletest.PathNewOrder)
	if orders != 2 {
		t.Fatalf("%d orders for 2 certificates", orders)
	}

	refused := func(body map[string]any) {
		t.Helper()
		if said, _ := requester.must(400, "POST", "/api/v1/requests", body)["error"].(string); !strings.HasSuffix(said, makeANewKey) {
			t.Errorf("the requester hears %q", said)
		}
	}
	before := w.count(`SELECT count(*) FROM certificate_requests`)
	body["name"] = "Sent after the report"
	refused(body)
	refused(map[string]any{"type": "renew", "certificateId": certificate(second)})
	if n := w.count(`SELECT count(*) FROM certificate_requests`); n != before {
		t.Errorf("%d refused requests were stored", n-before)
	}

	admin = w.admin()
	admin.must(200, "POST", "/api/v1/requests/"+waiting+"/approve", nil)
	w.drive()
	got := requester.must(200, "GET", "/api/v1/requests/"+waiting, nil)
	w.expect(got, "state", "failed")
	w.expect(got, "reason", makeANewKey)

	other := "/api/v1/certificates/" + certificate(second)
	w.expect(w.get(other), "renewalSource", "held")
	w.expect(w.get(other), "renewalProblem", "leaked_key")
	admin.must(409, "POST", other+"/force-renew", nil)
	w.clk.Advance(70 * 24 * time.Hour)
	w.drive()
	if n := w.ca.Requests(pebbletest.PathNewOrder); n != orders {
		t.Errorf("%d orders for the leaked key", n-orders)
	}

	// The way out works.
	requester = w.user("requester")
	body, _ = portalCSR(w, team)
	fresh := submit("With a new key")
	w.admin().must(200, "POST", "/api/v1/requests/"+fresh+"/approve", nil)
	w.drive()
	if n := w.ca.Requests(pebbletest.PathNewOrder); n != orders+1 {
		t.Errorf("%d orders for the new key", n-orders)
	}
}

// A device gets a proper refusal, and a public CA gets no order.
func TestALeakedKeyOfADeviceIsNotOrdered(t *testing.T) {
	w, admin := publicSCEP(t)
	created := admin.must(201, "POST", scepProfiles, publicBody(w, "Public printers", "one_time"))
	path := scepProfiles + "/" + created["id"].(string)
	const name = "printer.lab.example.test"
	challenge := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
	device := newSCEPDevice(w, created["url"].(string))
	key, err := pki.PublicKeyFingerprint(device.key.Public())
	backupOK(t, err)
	backupOK(t, store.MarkLeaked(w.ctx, w.app.DB.SQL(), w.certID, key, "admin", w.clk.Now()))
	if reply := device.enroll(name, challenge); reply.PKIStatus != wire.FAILURE || reply.FailInfo != wire.BadRequest {
		t.Fatalf("the device gets %v %v", reply.PKIStatus, reply.FailInfo)
	}
	h := scepHistory(admin, path)
	if text := fmt.Sprint(h); len(h) != 1 || h[0]["cause"] != "key_leaked" || !strings.Contains(text, "was reported as leaked. The device needs a new key") {
		t.Errorf("history: %v", h)
	}
	w.drive()
	if n := w.ca.Requests(pebbletest.PathNewOrder); n != 0 {
		t.Errorf("%d orders", n)
	}
	// The challenge is not used up, so the device enrolls with a new key.
	if reply := newSCEPDevice(w, created["url"].(string)).enroll(name, challenge); reply.PKIStatus != wire.PENDING {
		t.Errorf("with a new key: %v %v", reply.PKIStatus, reply.FailInfo)
	}
}

// The key is reported between the acceptance and the submission to AD CS.
func TestALeakedKeyIsNotSentToADCS(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	device := newSCEPDevice(d.world, url)
	secret := d.challenge(path, endedName)
	if reply := device.enroll(endedName, secret); reply.PKIStatus != wire.PENDING {
		t.Fatalf("enrollment: %v %v", reply.PKIStatus, reply.FailInfo)
	}
	key, err := pki.PublicKeyFingerprint(device.key.Public())
	backupOK(t, err)
	backupOK(t, store.MarkLeaked(d.ctx, d.app.DB.SQL(), d.newestJob().SubjectID, key, "admin", d.clk.Now()))
	d.ticks()
	if l := d.poll(); l.Operation.Kind == workerchan.SubmitCSR {
		t.Error("the agent got the request")
	}
	d.wantSubmissions(0)
	if reply := device.enroll(endedName, secret); reply.PKIStatus != wire.FAILURE {
		t.Errorf("the device gets %v", reply.PKIStatus)
	}
}
