package e2e_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func publicSCEP(t *testing.T) (*world, *client) {
	t.Helper()
	// Shorter than the 90 renewal days of the profile: the CA uses the wall
	// clock, so a device on a slow machine would otherwise renew too early.
	w := newWorldWith(t, worldOptions{caValidity: 60 * 24 * time.Hour})
	w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	w.configure(options{noBinding: true})
	enableSCEP(w)
	return w, w.admin()
}

func publicBody(w *world, name, authorization string) map[string]any {
	return map[string]any{"name": name, "caId": w.caID, "dnsProfileIds": []string{w.dnsID}, "authorization": authorization,
		"allowRenewal": true, "renewalDays": 90, "names": map[string]any{"dns": []string{"*.lab.example.test"}}}
}

func scepHistory(c *client, path string) []map[string]any {
	return objects(c.must(200, "GET", path+"/requests", nil)["requests"])
}

func TestSCEPPublicCAIssuesForTheKeyOfTheDevice(t *testing.T) {
	w, admin := publicSCEP(t)
	created := admin.must(201, "POST", scepProfiles, publicBody(w, "Public printers", "one_time"))
	path := scepProfiles + "/" + created["id"].(string)
	if created["issuer"] != "acme" || created["status"] != "active" || created["caFingerprintOf"] != "registration_authority" || created["validityDays"] != 0.0 {
		t.Fatalf("created profile = %v", created)
	}
	challenge := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{"printer.lab.example.test"}})["challenge"].(string)
	device := newSCEPDevice(w, created["url"].(string))
	for range 2 { // a repeated request joins the open order
		if reply := device.enroll("printer.lab.example.test", challenge); reply.PKIStatus != wire.PENDING {
			t.Fatalf("enrollment answers %v %v", reply.PKIStatus, reply.FailInfo)
		}
	}
	if h := scepHistory(admin, path); len(h) != 1 || h[0]["state"] != "issuing" {
		t.Fatalf("history = %v", h)
	}
	admin.must(409, "DELETE", path, nil)
	admin.must(409, "DELETE", "/api/v1/dns-profiles/"+w.dnsID, map[string]any{"confirmName": "lab dns"})
	w.drive()
	reply := device.enroll("printer.lab.example.test", challenge)
	if reply.PKIStatus != wire.SUCCESS || !reply.Certificate.PublicKey.(*rsa.PublicKey).Equal(device.key.Public()) {
		t.Fatalf("after the order: %v %v\n%s", reply.PKIStatus, reply.FailInfo, w.jobs())
	}
	if n := w.ca.Requests(pebbletest.PathFinalize); n != 1 {
		t.Fatalf("%d certificates ordered", n)
	}
	h := scepHistory(admin, path)
	certificate := h[0]["certificateId"].(string)
	view := admin.must(200, "GET", "/api/v1/certificates/"+certificate, nil)
	if h[0]["state"] != "issued" || view["source"] != "scep" || view["keyDeliveryRestricted"] != true {
		t.Fatalf("history = %v, inventory = %v", h, view)
	}
	admin.must(409, "POST", "/api/v1/certificates/"+certificate+"/issue", nil)
	admin.must(409, "POST", "/api/v1/certificates/"+certificate+"/force-renew", nil)

	// The device renews with a new key, signed with its public certificate.
	device.cert = reply.Certificate
	next, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{"scanner.lab.example.test"}})["challenge"].(string)
	if reply := device.send(wire.RenewalReq, next, "printer.lab.example.test", other); reply.PKIStatus != wire.FAILURE {
		t.Fatal("an unused challenge was forwarded to the public CA")
	}
	if reply := device.send(wire.RenewalReq, next, "printer.lab.example.test", ""); reply.PKIStatus != wire.PENDING {
		t.Fatalf("renewal answers %v %v", reply.PKIStatus, reply.FailInfo)
	}
	w.drive()
	renewed := device.send(wire.RenewalReq, next, "printer.lab.example.test", "")
	if renewed.PKIStatus != wire.SUCCESS || !renewed.Certificate.PublicKey.(*rsa.PublicKey).Equal(next.Public()) {
		t.Fatalf("after the renewal: %v %v\n%s", renewed.PKIStatus, renewed.FailInfo, w.jobs())
	}
	if h := scepHistory(admin, path); h[0]["certificateId"] != certificate || w.ca.Requests(pebbletest.PathFinalize) != 2 {
		t.Fatalf("the renewal left the inventory entry: %v", h)
	}

	// The account that ordered a certificate revokes it. The key stays unknown.
	detail := admin.must(200, "GET", "/api/v1/certificates/"+certificate, nil)
	version := objects(detail["versions"])[0]
	if version["ownedAcme"] != true {
		t.Fatalf("version = %v", version)
	}
	revoke := "/api/v1/certificates/" + certificate + "/versions/" + version["id"].(string) + "/revoke-acme"
	if got := admin.must(200, "POST", revoke, map[string]any{"typedName": detail["name"], "reasonCode": 1,
		"fingerprint": version["fingerprint"], "caProfileId": w.caID}); got["state"] != "revoked" {
		t.Fatalf("revocation = %v", got)
	}
	revoked := 0
	for _, r := range scepHistory(admin, path) {
		if r["versionId"] == version["id"] && r["revoked"] == true {
			revoked++
		}
	}
	if revoked != 1 {
		t.Fatalf("history after the revocation = %v", scepHistory(admin, path))
	}
	last := renewed.Certificate
	if last.SerialNumber.Cmp(reply.Certificate.SerialNumber) == 0 {
		t.Fatal("the renewal returned the old certificate")
	}
	device.cert, device.key = last, next
	third, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if reply := device.send(wire.RenewalReq, third, "printer.lab.example.test", ""); reply.PKIStatus != wire.FAILURE {
		t.Fatalf("a revoked certificate renews: %v", reply.PKIStatus)
	}
}

// certmonger keeps its key and its request, signs with the certificate it has
// and polls. It also wants to know the CA of its certificate.
func TestSCEPPublicCACompleteLifeWithTheSameKey(t *testing.T) {
	w, admin := publicSCEP(t)
	created := admin.must(201, "POST", scepProfiles, publicBody(w, "Public servers", "one_time"))
	const name = "server.lab.example.test"
	challenge := admin.must(201, "POST", scepProfiles+"/"+created["id"].(string)+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
	d := newSCEPDevice(w, created["url"].(string))
	want := func(what string, reply *wire.PKIMessage, status wire.PKIStatus, orders int) *x509.Certificate {
		t.Helper()
		if n := w.ca.Requests(pebbletest.PathNewOrder); reply.PKIStatus != status || n != orders {
			t.Fatalf("%s: answer %v with %d orders, want %v with %d\n%s", what, reply.PKIStatus, n, status, orders, w.jobs())
		}
		return reply.Certificate
	}
	poll := func() *wire.PKIMessage { return d.send(wire.CertPoll, d.key, name, "") }
	if n := len(d.authority()); n != 1 {
		t.Fatalf("%d CA certificates before the first order", n)
	}
	want("enrollment", d.enroll(name, challenge), wire.PENDING, 0)
	w.drive()
	first := want("poll", poll(), wire.SUCCESS, 1)
	d.cert = first
	if certs := d.authority(); len(certs) < 2 || certs[0].IsCA || first.CheckSignatureFrom(certs[1]) != nil {
		t.Fatalf("%d CA certificates without the issuer of the certificate", len(certs))
	}

	w.ca.Inject(refusedByCA)
	want("renewal", d.enroll(name, challenge), wire.PENDING, 1)
	want("poll of the renewal", poll(), wire.PENDING, 1)
	w.drive()
	want("poll of the refused renewal", poll(), wire.FAILURE, 2)
	want("refused renewal", d.enroll(name, challenge), wire.FAILURE, 2)
	w.ca.ClearFaults()
	w.clk.Advance(61 * time.Minute)
	want("renewal after the wait", d.enroll(name, challenge), wire.PENDING, 2)
	w.drive()
	second := want("poll of the next order", poll(), wire.SUCCESS, 3)
	if second.Equal(first) || !second.PublicKey.(*rsa.PublicKey).Equal(d.key.Public()) {
		t.Fatal("the renewal returned the old certificate")
	}
	d.cert = second
	want("next renewal", d.enroll(name, challenge), wire.PENDING, 3)
	w.drive()
	if third := want("poll of the next renewal", poll(), wire.SUCCESS, 4); third.Equal(second) {
		t.Fatal("the next renewal returned the old certificate")
	}
}

func TestSCEPPublicCALostFinalizeIsNotRepeated(t *testing.T) {
	w, admin := publicSCEP(t)
	created := admin.must(201, "POST", scepProfiles, publicBody(w, "Public printers", "manual"))
	path := scepProfiles + "/" + created["id"].(string)
	device := newSCEPDevice(w, created["url"].(string))
	if reply := device.enroll("box.lab.example.test", "secret of another system"); reply.PKIStatus != wire.FAILURE {
		t.Fatal("a challenge would reach the public CA")
	}
	if reply := device.enroll("box.lab.example.test", ""); reply.PKIStatus != wire.PENDING || len(w.jobsOfKind("issue")) != 0 {
		t.Fatalf("a request without approval answers %v and has %d orders", reply.PKIStatus, len(w.jobsOfKind("issue")))
	}
	waiting := scepHistory(admin, path)[0]
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathFinalize, Mode: pebbletest.DropAfterServing})
	admin.must(204, "POST", path+"/requests/"+waiting["id"].(string)+"/approve", nil)
	w.drive()
	if reply := device.enroll("box.lab.example.test", ""); reply.PKIStatus != wire.SUCCESS || w.ca.Requests(pebbletest.PathFinalize) != 1 {
		t.Fatalf("after a lost answer: %v, %d finalize requests\n%s", reply.PKIStatus, w.ca.Requests(pebbletest.PathFinalize), w.jobs())
	}
}

func TestSCEPPublicCARefusalEndsTheRequest(t *testing.T) {
	w, admin := publicSCEP(t)
	created := admin.must(201, "POST", scepProfiles, publicBody(w, "Public printers", "manual"))
	path := scepProfiles + "/" + created["id"].(string)
	device := newSCEPDevice(w, created["url"].(string))
	device.enroll("box.lab.example.test", "")
	request := scepHistory(admin, path)[0]["id"].(string)
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondWith, Status: 400,
		Body: `{"type":"urn:ietf:params:acme:error:rejectedIdentifier","status":400,"detail":"policy forbids this name"}`})
	admin.must(204, "POST", path+"/requests/"+request+"/approve", nil)
	w.drive()
	h := scepHistory(admin, path)
	if h[0]["state"] != "refused" || h[0]["cause"] != "acme_order" {
		t.Fatalf("history = %v\n%s", h, w.jobs())
	}
	job := w.newestJob()
	if job.State != engine.JobCancelled {
		t.Fatalf("the failed order is %s and could be taken up without the device", job.State)
	}
	// The device asks again and gets a new decision and a new order.
	w.ca.ClearFaults()
	if reply := device.enroll("box.lab.example.test", ""); reply.PKIStatus != wire.PENDING {
		t.Fatalf("the second request answers %v", reply.PKIStatus)
	}
	h = scepHistory(admin, path)
	admin.must(204, "POST", path+"/requests/"+h[0]["id"].(string)+"/approve", nil)
	w.drive()
	if reply := device.enroll("box.lab.example.test", ""); reply.PKIStatus != wire.SUCCESS {
		t.Fatalf("the second order answers %v\n%s", reply.PKIStatus, w.jobs())
	}
}

func TestSCEPPublicCARefusesWhatItCannotIssue(t *testing.T) {
	w, admin := publicSCEP(t)
	for text, change := range map[string]func(map[string]any){
		"shared challenge":      func(b map[string]any) { b["authorization"] = "static" },
		"client authentication": func(b map[string]any) { b["extendedKeyUsages"] = []string{"client_auth"} },
		"only issues DNS names": func(b map[string]any) {
			b["names"] = map[string]any{"dns": []string{"*.lab.example.test"}, "upnSuffixes": []string{"example.test"}}
		},
		"internal name":            func(b map[string]any) { b["names"] = map[string]any{"dns": []string{"printer.local"}} },
		"not in a zone":            func(b map[string]any) { b["names"] = map[string]any{"dns": []string{"*.example.org"}} },
		"between 1 and 10":         func(b map[string]any) { b["dnsProfileIds"] = []string{} },
		"sets the validity":        func(b map[string]any) { b["validityDays"] = 30 },
		"DNS profiles no longer":   func(b map[string]any) { b["dnsProfileIds"] = []string{"dns_unknown"} },
		"at least one DNS name":    func(b map[string]any) { b["names"] = map[string]any{} },
		"public CA sets the key u": func(b map[string]any) { b["keyUsages"] = []string{"digital_signature"} },
	} {
		body := publicBody(w, "Refused", "manual")
		change(body)
		if out := admin.must(400, "POST", scepProfiles, body); !strings.Contains(fmt.Sprint(out), text) {
			t.Errorf("%s: %v", text, out)
		}
	}
	if rows := objects(admin.must(200, "GET", scepProfiles, nil)["profiles"]); len(rows) != 0 {
		t.Fatalf("a refused profile was stored: %v", rows)
	}
}

// The order needs the grant of its profile at every step. Without it nothing
// reaches the CA, and a new grant for the profile lets the same order go on.
func TestSCEPPublicCAOrderRunsUnderTheGrant(t *testing.T) {
	w, admin := publicSCEP(t)
	w.exec("UPDATE ca_profiles SET environment='production' WHERE id=?", w.caID)
	created := admin.must(201, "POST", scepProfiles, publicBody(w, "Production", "manual"))
	path := scepProfiles + "/" + created["id"].(string)
	if created["environment"] != "production" || created["status"] != "grant_needed" {
		t.Fatalf("created profile = %v", created)
	}
	grant := func() {
		w.approve(admin, map[string]any{"kind": "single_use", "action": "scep_grant_create", "reason": "public printers",
			"objects": scepGrantObjects(admin, created["id"])})
		admin.must(200, "POST", path+"/grant", map[string]any{"grantDays": 30})
	}
	grant()
	device := newSCEPDevice(w, created["url"].(string))
	device.enroll("box.lab.example.test", "")
	request := scepHistory(admin, path)[0]["id"].(string)
	admin.must(204, "POST", path+"/requests/"+request+"/approve", nil)
	admin.must(204, "DELETE", path+"/grant", nil)
	w.drive()
	job := w.newestJob()
	if job.State != engine.JobNeedsAttention || job.CauseCode != "approval_missing" || w.ca.Requests(pebbletest.PathNewOrder) != 0 {
		t.Fatalf("without the grant: %d orders\n%s", w.ca.Requests(pebbletest.PathNewOrder), w.jobs())
	}
	if reply := device.enroll("box.lab.example.test", ""); reply.PKIStatus != wire.PENDING {
		t.Fatalf("the waiting device gets %v", reply.PKIStatus)
	}
	grant()
	// The guard keeps production away from the loopback CA. The certificate of
	// the order stays production, so its job still needs the grant.
	w.exec("UPDATE ca_profiles SET environment='lab' WHERE id=?", w.caID)
	admin.must(http.StatusAccepted, "POST", "/api/v1/jobs/"+job.ID+"/retry", nil)
	w.drive()
	if reply := device.enroll("box.lab.example.test", ""); reply.PKIStatus != wire.SUCCESS {
		t.Fatalf("under the new grant: %v\n%s", reply.PKIStatus, w.jobs())
	}
	// DNS records may remain after the order. Removing them needs the grant, but
	// the profile may have changed since.
	covered := func() error {
		t.Helper()
		job, err := w.app.Service.Engine.Job(w.ctx, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		_, err = w.app.Service.Approvals.Check(w.ctx, w.app.DB.SQL(), job, approval.Scope{Certificate: job.SubjectID, CAProfile: w.caID, DNSProfiles: []string{w.dnsID}})
		return err
	}
	w.exec("UPDATE scep_profiles SET enabled=0,policy=json_set(policy,'$.names.dns',json('[]')) WHERE id=?", created["id"])
	if err := covered(); err != nil {
		t.Fatalf("cleaning up after the order: %v", err)
	}
	admin.must(204, "DELETE", path+"/grant", nil)
	if covered() == nil {
		t.Fatal("cleaning up needs no grant")
	}
}

// A grant covers what the profile allows now. An order from before a change
// does not run under the next grant when the profile no longer allows it, and
// no other approval helps it.
func TestSCEPPublicCAOrderFollowsTheProfile(t *testing.T) {
	w, admin := publicSCEP(t)
	w.exec("UPDATE ca_profiles SET environment='production' WHERE id=?", w.caID)
	body := publicBody(w, "Production", "manual")
	created := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + created["id"].(string)
	change := func(names []string, keys []string, enabled bool) {
		t.Helper()
		// The guard keeps production away from the loopback CA. The profile and the
		// certificate of the order stay production.
		w.exec("UPDATE ca_profiles SET environment='production' WHERE id=?", w.caID)
		body["names"], body["keyTypes"], body["enabled"] = map[string]any{"dns": names}, keys, true
		admin.must(200, "PUT", path, body)
		w.approve(admin, map[string]any{"kind": "single_use", "action": "scep_grant_create", "reason": "public printers",
			"objects": scepGrantObjects(admin, created["id"])})
		admin.must(200, "POST", path+"/grant", map[string]any{"grantDays": 30})
		if !enabled {
			body["enabled"] = false
			admin.must(200, "PUT", path, body)
		}
	}
	all, rsa := []string{"*.lab.example.test"}, []string{"rsa-2048"}
	change(all, rsa, true)
	device := newSCEPDevice(w, created["url"].(string))
	device.enroll("box.lab.example.test", "")
	request := scepHistory(admin, path)[0]["id"].(string)
	admin.must(204, "POST", path+"/requests/"+request+"/approve", nil)
	job := w.newestJob()
	for i, step := range []struct {
		names, keys []string
		enabled     bool
	}{{[]string{"only.lab.example.test"}, rsa, true}, {all, []string{"rsa-4096"}, true}, {all, rsa, false}} {
		change(step.names, step.keys, step.enabled)
		if grant := admin.must(200, "GET", path, nil); grant["grantState"] != "active" {
			t.Fatalf("step %d: profile = %v", i, grant)
		}
		w.exec("UPDATE ca_profiles SET environment='lab' WHERE id=?", w.caID)
		if i > 0 {
			if out := admin.must(409, "POST", "/api/v1/jobs/"+job.ID+"/retry", nil); !strings.Contains(fmt.Sprint(out), "enrollment profile is off") {
				t.Fatalf("step %d: %v", i, out)
			}
		}
		w.drive()
		if got := w.newestJob(); got.ID != job.ID || got.State != engine.JobNeedsAttention || got.CauseCode != "approval_missing" || w.ca.Requests(pebbletest.PathNewOrder) != 0 {
			t.Fatalf("step %d: %d orders\n%s", i, w.ca.Requests(pebbletest.PathNewOrder), w.jobs())
		}
	}
	change(all, rsa, true)
	w.exec("UPDATE ca_profiles SET environment='lab' WHERE id=?", w.caID)
	admin.must(http.StatusAccepted, "POST", "/api/v1/jobs/"+job.ID+"/retry", nil)
	w.drive()
	if reply := device.enroll("box.lab.example.test", ""); reply.PKIStatus != wire.SUCCESS {
		t.Fatalf("with a profile that allows it again: %v\n%s", reply.PKIStatus, w.jobs())
	}
}

// Each order is judged by its own key. Another request for the same name does
// not lend it a key type that the profile allows.
func TestSCEPPublicCAOrderKeepsItsKeyType(t *testing.T) {
	w, admin := publicSCEP(t)
	w.exec("UPDATE ca_profiles SET environment='production' WHERE id=?", w.caID)
	body := publicBody(w, "Production", "manual")
	body["keyTypes"] = []string{"rsa-2048", "rsa-3072"}
	created := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + created["id"].(string)
	grant := func() {
		t.Helper()
		w.approve(admin, map[string]any{"kind": "single_use", "action": "scep_grant_create", "reason": "public printers",
			"objects": scepGrantObjects(admin, created["id"])})
		admin.must(200, "POST", path+"/grant", map[string]any{"grantDays": 30})
	}
	order := func(d *scepDevice) {
		t.Helper()
		d.enroll("box.lab.example.test", "")
		admin.must(204, "POST", path+"/requests/"+scepHistory(admin, path)[0]["id"].(string)+"/approve", nil)
	}
	grant()
	small, large := newSCEPDevice(w, created["url"].(string)), newSCEPDeviceWithKey(w, created["url"].(string), 3072)
	order(small)
	body["keyTypes"] = []string{"rsa-3072"}
	admin.must(200, "PUT", path, body)
	grant()
	order(large)
	w.exec("UPDATE ca_profiles SET environment='lab' WHERE id=?", w.caID)
	w.drive()
	if a, b := small.enroll("box.lab.example.test", ""), large.enroll("box.lab.example.test", ""); a.PKIStatus != wire.PENDING || b.PKIStatus != wire.SUCCESS || w.ca.Requests(pebbletest.PathFinalize) != 1 {
		t.Fatalf("2048 bits: %v, 3072 bits: %v, %d certificates\n%s", a.PKIStatus, b.PKIStatus, w.ca.Requests(pebbletest.PathFinalize), w.jobs())
	}
}

// Turning a profile off never hides that another change was not taken.
func TestSCEPPublicCATurnsOffOnlyWhatIsUnchanged(t *testing.T) {
	w, admin := publicSCEP(t)
	body := publicBody(w, "Printers", "one_time")
	body["allowRenewal"], body["renewalDays"], body["extendedKeyUsages"] = true, 1, []string{"server_auth"}
	path := scepProfiles + "/" + admin.must(201, "POST", scepProfiles, body)["id"].(string)
	body["enabled"], body["keyUsages"] = false, []string{"digital_signature", "key_encipherment"}
	admin.must(400, "PUT", path, body)
	if admin.must(200, "GET", path, nil)["enabled"] != true {
		t.Fatal("a refused change turned the profile off")
	}
	delete(body, "keyUsages")
	if off := admin.must(200, "PUT", path, body); off["enabled"] != false || off["renewalDays"] != 1.0 {
		t.Fatalf("profile = %v", off)
	}
	body["renewalDays"] = 0
	if off := admin.must(200, "PUT", path, body); off["enabled"] != false || off["renewalDays"] != 30.0 {
		t.Fatalf("the renewal window is not back at its default: %v", off["renewalDays"])
	}
}
