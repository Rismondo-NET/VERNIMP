package e2e_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"
)

const scepProfiles = "/api/v1/scep-profiles"

// scepDevice speaks SCEP with the client side of the library, the way a
// printer or a device manager does.
type scepDevice struct {
	w    *world
	url  string
	key  *rsa.PrivateKey
	cert *x509.Certificate
	// change turns the request into one that the library cannot write.
	change func([]byte) []byte
}

func newSCEPDevice(w *world, url string) *scepDevice {
	w.t.Helper()
	return newSCEPDeviceWithKey(w, url, 2048)
}

func newSCEPDeviceWithKey(w *world, url string, bits int) *scepDevice {
	w.t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		w.t.Fatal(err)
	}
	now := w.clk.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "device"}, NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		w.t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		w.t.Fatal(err)
	}
	return &scepDevice{w: w, url: url, key: key, cert: cert}
}

func (d *scepDevice) call(method, query string, body []byte) (int, []byte) {
	d.w.t.Helper()
	req, err := http.NewRequestWithContext(d.w.ctx, method, d.url+"/pkiclient.exe?operation="+query, bytes.NewReader(body))
	if err != nil {
		d.w.t.Fatal(err)
	}
	resp, err := d.w.srv.Client().Do(req)
	if err != nil {
		d.w.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		d.w.t.Fatal(err)
	}
	if resp.StatusCode == http.StatusOK {
		d.w.markExercised(method + " /scep/{profile}")
	}
	return resp.StatusCode, data
}

func (d *scepDevice) authority() []*x509.Certificate {
	d.w.t.Helper()
	status, data := d.call(http.MethodGet, "GetCACert", nil)
	if status != http.StatusOK {
		d.w.t.Fatalf("GetCACert = %d", status)
	}
	if one, err := x509.ParseCertificate(data); err == nil {
		return []*x509.Certificate{one}
	}
	certs, err := wire.CACerts(data)
	if err != nil {
		d.w.t.Fatal(err)
	}
	return certs
}

func (d *scepDevice) enroll(name, challenge string) *wire.PKIMessage {
	d.w.t.Helper()
	return d.send(wire.PKCSReq, d.key, name, challenge)
}

// send asks for a certificate for key, signed with the identity of the device.
func (d *scepDevice) send(kind wire.MessageType, key *rsa.PrivateKey, name, challenge string) *wire.PKIMessage {
	d.w.t.Helper()
	return d.ask(kind, key, challenge, x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}})
}

// ask is send with everything a request can contain.
func (d *scepDevice) ask(kind wire.MessageType, key *rsa.PrivateKey, challenge string, content x509.CertificateRequest) *wire.PKIMessage {
	d.w.t.Helper()
	return d.askWith(d.authority(), kind, key, challenge, content)
}

// askWith is ask with the answer of GetCACert that the device kept.
func (d *scepDevice) askWith(certs []*x509.Certificate, kind wire.MessageType, key *rsa.PrivateKey, challenge string, content x509.CertificateRequest) *wire.PKIMessage {
	d.w.t.Helper()
	status, reply := d.post(certs, kind, key, challenge, content)
	if status != http.StatusOK {
		d.w.t.Fatalf("PKIOperation = %d", status)
	}
	return reply
}

// post is askWith for an answer that can be an HTTP error, which has no reply.
func (d *scepDevice) post(certs []*x509.Certificate, kind wire.MessageType, key *rsa.PrivateKey, challenge string, content x509.CertificateRequest) (int, *wire.PKIMessage) {
	d.w.t.Helper()
	der, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{ChallengePassword: challenge, CertificateRequest: content}, key)
	if err != nil {
		d.w.t.Fatal(err)
	}
	if d.change != nil {
		der = d.change(der)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		d.w.t.Fatal(err)
	}
	msg, err := wire.NewCSRRequest(csr, &wire.PKIMessage{MessageType: kind, Recipients: certs[:1], SignerKey: d.key, SignerCert: d.cert})
	if err != nil {
		d.w.t.Fatal(err)
	}
	status, data := d.call(http.MethodPost, "PKIOperation", msg.Raw)
	if status != http.StatusOK {
		return status, nil
	}
	reply, err := wire.ParsePKIMessage(data, wire.WithCACerts(certs))
	if err != nil {
		d.w.t.Fatal(err)
	}
	if reply.PKIStatus == wire.SUCCESS {
		if err := reply.DecryptPKIEnvelope(d.cert, d.key); err != nil {
			d.w.t.Fatal(err)
		}
	}
	return status, reply
}

func enableSCEP(w *world) {
	w.t.Helper()
	if err := w.app.Service.EnableSCEP(w.srv.URL, 14, nil, nil); err != nil {
		w.t.Fatal(err)
	}
	w.app.API.SCEP = w.app.Service.SCEP
}

func scepBody(ca, name, authorization string) map[string]any {
	return map[string]any{"name": name, "caId": ca, "authorization": authorization, "validityDays": 30, "allowRenewal": true,
		"extendedKeyUsages": []string{"server_auth"}, "names": map[string]any{"dns": []string{"*.lab.example.test"}}}
}

func TestSCEPFromTheConsoleToTheInventory(t *testing.T) { exerciseSCEP(t) }

func exerciseSCEP(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	enableSCEP(w)
	admin, viewer := w.admin(), w.user("viewer")
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "SCEP Lab CA", "environment": "lab",
		"issuerUrl": "http://pki.example.test/scep.crt", "crlUrl": "http://pki.example.test/scep.crl"}))
	viewer.must(403, "POST", scepProfiles, scepBody(ca, "Printers", "static"))
	bad := scepBody(ca, "Printers", "static")
	bad["names"] = map[string]any{}
	admin.must(400, "POST", scepProfiles, bad)
	created := admin.must(201, "POST", scepProfiles, scepBody(ca, "Printers", "static"))
	admin.must(409, "POST", scepProfiles, scepBody(ca, "Printers", "static"))
	profile := created["id"].(string)
	path := scepProfiles + "/" + profile
	challenge, _ := created["challenge"].(string)
	if len(challenge) != 32 || created["status"] != "active" || created["caFingerprint"] == "" {
		t.Fatalf("created profile = %v", created)
	}
	if again := viewer.must(200, "GET", path, nil); again["challenge"] != nil || again["challengeSet"] != true {
		t.Fatalf("read profile = %v", again)
	}
	viewer.must(403, "POST", path+"/challenge", nil)
	viewer.must(403, "GET", path+"/challenges", nil)

	device := newSCEPDevice(w, created["url"].(string))
	if reply := device.enroll("printer.lab.example.test", "wrong"); reply.PKIStatus != wire.FAILURE || reply.FailInfo != wire.BadRequest {
		t.Fatalf("a wrong challenge answers %v %v", reply.PKIStatus, reply.FailInfo)
	}
	reply := device.enroll("printer.lab.example.test", challenge)
	if reply.PKIStatus != wire.SUCCESS || !slices.Equal(reply.Certificate.DNSNames, []string{"printer.lab.example.test"}) {
		t.Fatalf("enrollment answers %v %v", reply.PKIStatus, reply.FailInfo)
	}
	// Windows and others refuse a certificate that is not valid yet by their own clock.
	if c := reply.Certificate; !c.NotBefore.Equal(w.clk.Now().UTC().Truncate(time.Second).Add(-5*time.Minute)) || c.NotAfter.Sub(c.NotBefore) != 30*24*time.Hour {
		t.Fatalf("valid from %v to %v at %v", c.NotBefore, c.NotAfter, w.clk.Now())
	}
	history := objects(viewer.must(200, "GET", path+"/requests", nil)["requests"])
	if len(history) != 2 || history[0]["state"] != "issued" || history[1]["cause"] != "challenge" || !strings.Contains(history[1]["message"].(string), "challenge") {
		t.Fatalf("history = %v", history)
	}
	certificate := history[0]["certificateId"].(string)
	inventory := viewer.must(200, "GET", "/api/v1/certificates/"+certificate, nil)
	if inventory["source"] != "scep" || inventory["scepProfileId"] != profile || inventory["keyDeliveryRestricted"] != true {
		t.Fatalf("inventory = %v", inventory)
	}
	admin.must(409, "POST", "/api/v1/certificates/"+certificate+"/issue", nil)
	admin.must(409, "PUT", "/api/v1/certificates/"+certificate+"/paused", map[string]any{"paused": false})
	admin.must(409, "PUT", "/api/v1/certificates/"+certificate+"/archived", map[string]any{"archived": true, "confirmName": inventory["name"]})
	admin.must(409, "DELETE", path, nil)

	rotated := admin.must(200, "POST", path+"/challenge", nil)["challenge"].(string)
	other := newSCEPDevice(w, created["url"].(string))
	if reply := other.enroll("other.lab.example.test", challenge); reply.PKIStatus != wire.FAILURE {
		t.Fatal("the replaced challenge still works")
	}
	change := scepBody(ca, "Printers", "static")
	change["enabled"] = false
	if out := admin.must(200, "PUT", path, change); out["status"] != "disabled" || out["challenge"] != nil {
		t.Fatalf("changed profile = %v", out)
	}
	if status, _ := other.call(http.MethodGet, "GetCACaps", nil); status != http.StatusNotFound {
		t.Fatalf("a disabled profile answers %d", status)
	}
	change["enabled"] = true
	admin.must(200, "PUT", path, change)
	if reply := other.enroll("other.lab.example.test", rotated); reply.PKIStatus != wire.SUCCESS {
		t.Fatal("the current challenge does not work")
	}

	once := admin.must(201, "POST", scepProfiles, scepBody(ca, "Phones", "one_time"))
	onePath := scepProfiles + "/" + once["id"].(string)
	admin.must(400, "POST", onePath+"/challenges", map[string]any{"names": []string{}})
	voucher := admin.must(201, "POST", onePath+"/challenges", map[string]any{"names": []string{"phone.lab.example.test"}, "validMinutes": 60})
	list := objects(admin.must(200, "GET", onePath+"/challenges", nil)["challenges"])
	if len(list) != 1 || list[0]["state"] != "open" || list[0]["challenge"] != nil {
		t.Fatalf("challenges = %v", list)
	}
	phone := newSCEPDevice(w, once["url"].(string))
	if reply := phone.enroll("phone.lab.example.test", voucher["challenge"].(string)); reply.PKIStatus != wire.SUCCESS {
		t.Fatal("the one-time challenge does not work")
	}
	admin.must(409, "DELETE", onePath+"/challenges/"+voucher["id"].(string), nil)
	unused := admin.must(201, "POST", onePath+"/challenges", map[string]any{"names": []string{"tablet.lab.example.test"}, "validMinutes": 60})
	admin.must(204, "DELETE", onePath+"/challenges/"+unused["id"].(string), nil)
	tablet := newSCEPDevice(w, once["url"].(string))
	if reply := tablet.enroll("tablet.lab.example.test", unused["challenge"].(string)); reply.PKIStatus != wire.FAILURE {
		t.Fatal("a withdrawn challenge still works")
	}

	manual := admin.must(201, "POST", scepProfiles, scepBody(ca, "Manual", "manual"))
	manualPath := scepProfiles + "/" + manual["id"].(string)
	waiting := newSCEPDevice(w, manual["url"].(string))
	if reply := waiting.enroll("box.lab.example.test", ""); reply.PKIStatus != wire.PENDING {
		t.Fatalf("manual enrollment answers %v", reply.PKIStatus)
	}
	pending := objects(admin.must(200, "GET", manualPath+"/requests", nil)["requests"])
	decide := manualPath + "/requests/" + pending[0]["id"].(string)
	viewer.must(403, "POST", decide+"/approve", nil)
	admin.must(204, "POST", decide+"/approve", nil)
	if reply := waiting.enroll("box.lab.example.test", ""); reply.PKIStatus != wire.SUCCESS {
		t.Fatalf("the approved request answers %v", reply.PKIStatus)
	}
	admin.must(409, "POST", decide+"/deny", nil)
	unwanted := newSCEPDevice(w, manual["url"].(string))
	if reply := unwanted.enroll("unwanted.lab.example.test", ""); reply.PKIStatus != wire.PENDING {
		t.Fatalf("manual enrollment answers %v", reply.PKIStatus)
	}
	for _, r := range objects(admin.must(200, "GET", manualPath+"/requests", nil)["requests"]) {
		if r["state"] == "pending" {
			admin.must(204, "POST", manualPath+"/requests/"+r["id"].(string)+"/deny", nil)
		}
	}
	if reply := unwanted.enroll("unwanted.lab.example.test", ""); reply.PKIStatus != wire.FAILURE {
		t.Fatalf("the denied request answers %v", reply.PKIStatus)
	}

	empty := admin.must(201, "POST", scepProfiles, scepBody(ca, "Never used", "static"))
	admin.must(204, "DELETE", scepProfiles+"/"+empty["id"].(string), nil)
	if left := objects(viewer.must(200, "GET", scepProfiles, nil)["profiles"]); len(left) != 3 {
		t.Fatalf("%d profiles after the deletion", len(left))
	}
	return w
}

func TestSCEPProductionNeedsAGrant(t *testing.T) { exerciseSCEPGrant(t) }

func exerciseSCEPGrant(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	enableSCEP(w)
	admin := w.admin()
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "SCEP Production CA", "environment": "production", "allowedNamePatterns": []string{"*.lab.example.test"},
		"issuerUrl": "http://pki.example.test/scep.crt", "crlUrl": "http://pki.example.test/scep.crl"}))
	input, _ := approveRootActivation(w, admin, ca, map[string]any{})
	admin.must(200, "POST", issuingCAsPath+"/"+ca+"/activate", input)
	created := admin.must(201, "POST", scepProfiles, scepBody(ca, "Production printers", "static"))
	profile, challenge := created["id"].(string), created["challenge"].(string)
	path := scepProfiles + "/" + profile
	device := newSCEPDevice(w, created["url"].(string))
	if status, _ := device.call(http.MethodGet, "GetCACert", nil); created["status"] != "grant_needed" || status != http.StatusNotFound {
		t.Fatalf("status %v answers %d", created["status"], status)
	}
	admin.must(403, "POST", path+"/grant", map[string]any{"grantDays": 30})
	question := admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "scep_grant_create", "scepProfileId": profile})
	if question["production"] != true || question["required"] != "single_use" {
		t.Fatalf("preview = %v", question)
	}
	// The console finds the profile by the words in front of its ID.
	script, err := os.ReadFile("../../web/static/approvals.js")
	if err != nil {
		t.Fatal(err)
	}
	named := false
	for _, object := range question["productionObjects"].([]any) {
		label, found := strings.CutSuffix(object.(string), " "+profile)
		named = named || found && strings.Contains(string(script), "['"+label+"', 'scep_profile']")
	}
	if !named {
		t.Fatalf("the console has no label for %v", question["productionObjects"])
	}
	bare := map[string]any{"kind": "single_use", "action": "scep_grant_create", "reason": "printers", "password": adminPassword,
		"objects": []map[string]any{{"type": "scep_profile", "id": profile}}}
	if refused := admin.must(400, "POST", "/api/v1/approvals", bare); !strings.Contains(fmt.Sprint(refused), "with its settings") {
		t.Fatalf("an approval without the settings answers %v", refused)
	}
	approval := map[string]any{"kind": "single_use", "action": "scep_grant_create", "reason": "printers of the test site",
		"objects": question["named"]}
	w.approve(admin, approval)
	admin.must(400, "POST", path+"/grant", map[string]any{"grantDays": 36501})
	admin.must(400, "POST", path+"/grant", map[string]any{"grantDays": 1e30})
	admin.must(403, "POST", path+"/grant", map[string]any{"grantDays": 91}) // the approval names no longer time than usual
	open := admin.must(200, "POST", path+"/grant", map[string]any{"grantDays": 30})
	if open["status"] != "active" || open["grantId"] == "" {
		t.Fatalf("granted profile = %v", open)
	}
	admin.must(403, "POST", path+"/grant", map[string]any{"grantDays": 30}) // the approval is spent
	if reply := device.enroll("printer.lab.example.test", challenge); reply.PKIStatus != wire.SUCCESS {
		t.Fatalf("enrollment answers %v %v", reply.PKIStatus, reply.FailInfo)
	}
	var recorded int
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, "SELECT count(*) FROM audit_log WHERE action='approval.used' AND object_id=? AND actor=?", open["grantId"], "scep:"+profile).Scan(&recorded); err != nil || recorded != 1 {
		t.Fatalf("%d issuances recorded against the grant, %v", recorded, err)
	}
	admin.must(204, "DELETE", path+"/grant", nil)
	if status, _ := device.call(http.MethodGet, "GetCACaps", nil); status != http.StatusOK {
		t.Fatalf("GetCACaps after revocation = %d", status)
	}
	other := newSCEPDevice(w, created["url"].(string))
	if reply := other.enroll("other.lab.example.test", challenge); reply.PKIStatus != wire.FAILURE {
		t.Fatal("the revoked grant still issues")
	}
	return w
}

// scepGrantObjects is what the console lets a person approve for the grant.
func scepGrantObjects(c *client, profile any) any {
	return c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "scep_grant_create", "scepProfileId": profile})["named"]
}

// Somebody approves the profile as it is. A wider one needs an approval of its
// own, whatever CA issues.
func TestSCEPApprovalDoesNotCoverAWiderProfile(t *testing.T) {
	check := func(t *testing.T, w *world, admin *client, path string, body map[string]any, change func(map[string]any)) {
		t.Helper()
		profile := strings.TrimPrefix(path, scepProfiles+"/")
		approve := func(objects any) {
			w.approve(admin, map[string]any{"kind": "single_use", "action": "scep_grant_create", "reason": "devices", "objects": objects})
		}
		seen := scepGrantObjects(admin, profile)
		approve(seen)
		body["name"] = "Another name"
		admin.must(200, "PUT", path, body)
		change(body)
		admin.must(200, "PUT", path, body)
		admin.must(403, "POST", path+"/grant", map[string]any{"grantDays": 30})
		approve(seen) // what somebody saw before the change
		admin.must(403, "POST", path+"/grant", map[string]any{"grantDays": 30})
		approve(scepGrantObjects(admin, profile))
		if got := admin.must(200, "POST", path+"/grant", map[string]any{"grantDays": 30}); got["status"] != "active" {
			t.Fatalf("granted profile = %v", got)
		}
		body["name"] = "One more name"
		if got := admin.must(200, "PUT", path, body); got["status"] != "active" {
			t.Fatalf("after a new name the profile is %v", got["status"])
		}
	}
	names := func(body map[string]any) {
		body["names"] = map[string]any{"commonNames": []string{"*"}, "upnSuffixes": []string{"example.test"}, "dns": []string{"*.example.test"}}
	}
	t.Run("AD CS", func(t *testing.T) {
		d := newDeviceCA(t, "production")
		body := d.body("Laptops", "one_time")
		path, _ := d.profile(body)
		check(t, d.world, d.admin(), path, body, names)
	})
	t.Run("AD CS with another use", func(t *testing.T) {
		d := newDeviceCA(t, "production")
		body := d.body("Laptops", "one_time")
		path, _ := d.profile(body)
		check(t, d.world, d.admin(), path, body, func(body map[string]any) { body["extendedKeyUsages"] = []string{"client_auth", "server_auth"} })
	})
	t.Run("public CA", func(t *testing.T) {
		w, admin := publicSCEP(t)
		w.exec("UPDATE ca_profiles SET environment='production' WHERE id=?", w.caID)
		body := publicBody(w, "Production", "manual")
		created := admin.must(201, "POST", scepProfiles, body)
		check(t, w, admin, scepProfiles+"/"+created["id"].(string), body, func(body map[string]any) { body["authorization"] = "one_time" })
	})
}

// The preview names the days that go beyond the usual 90, for SCEP and EST
// alike, and only an administrator can approve and use them.
func TestAYearOfEnrollmentIsNamedInItsApproval(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	enableEST(w)
	admin := w.admin()
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Example CA", "environment": "production"}))
	activation, _ := approveRootActivation(w, admin, ca, map[string]any{})
	admin.must(200, "POST", issuingCAsPath+"/"+ca+"/activate", activation)
	for _, protocol := range []string{"scep", "est"} {
		body := scepBody(ca, "Example "+protocol, "one_time")
		body["protocol"] = protocol
		profile := admin.must(201, "POST", scepProfiles, body)["id"].(string)
		ask := func(days int) map[string]any {
			return map[string]any{"action": "scep_grant_create", "scepProfileId": profile, "grantDays": days}
		}
		length := func(question map[string]any) (days []string) {
			for _, o := range question["named"].([]any) {
				if o := o.(map[string]any); o["type"] == "enrollment_days" {
					days = append(days, o["id"].(string))
				}
			}
			return days
		}
		for days, want := range map[int]string{0: "[]", 90: "[]", 91: "[91]", 365: "[365]"} {
			if got := fmt.Sprint(length(admin.must(200, "POST", "/api/v1/approvals/preview", ask(days)))); got != want {
				t.Fatalf("%s, %d days: the approval names %s", protocol, days, got)
			}
		}
		admin.must(400, "POST", "/api/v1/approvals/preview", ask(36501))
		admin.must(400, "POST", "/api/v1/approvals/preview", ask(-1))
		year := admin.must(200, "POST", "/api/v1/approvals/preview", ask(365))["named"]
		grant, days := scepProfiles+"/"+profile+"/grant", map[string]any{"grantDays": 365}
		for _, role := range []string{"viewer", "operator"} {
			other := w.user(role)
			other.must(403, "POST", "/api/v1/approvals", map[string]any{"kind": "single_use", "action": "scep_grant_create", "objects": year, "password": adminPassword})
			other.must(403, "POST", grant, days)
		}
		admin.must(403, "POST", grant, days)
		w.approve(admin, map[string]any{"kind": "single_use", "action": "scep_grant_create", "objects": year})
		admin.must(403, "POST", grant, map[string]any{}) // it covers the year and nothing else
		if open := admin.must(200, "POST", grant, days); open["status"] != "active" {
			t.Fatalf("%s: %v", protocol, open)
		}
		admin.must(403, "POST", grant, days)
	}
}

// The CA becomes stricter than a profile that is in use. The profile can still
// be turned off, exactly as the console does it, and only turned off.
func TestSCEPProfileIsTurnedOffUnderAStricterCA(t *testing.T) {
	w := newWorld(t)
	w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	enableSCEP(w)
	admin := w.admin()
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "SCEP Lab CA", "environment": "lab",
		"issuerUrl": "http://pki.example.test/scep.crt", "crlUrl": "http://pki.example.test/scep.crl"}))
	body := scepBody(ca, "Printers", "one_time")
	body["names"] = map[string]any{"dns": []string{"*.lab.example.test"}, "commonNames": []string{"Printer *"}}
	created := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + created["id"].(string)
	const name = "printer.lab.example.test"
	secret := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
	device := newSCEPDevice(w, created["url"].(string))
	if reply := device.enroll(name, secret); reply.PKIStatus != wire.SUCCESS {
		t.Fatalf("enrollment answers %q %q", string(reply.PKIStatus), string(reply.FailInfo))
	}
	w.changePolicy(admin, ca, map[string]any{"allowedNamePatterns": []string{"*.lab.example.test"}})

	shown := admin.must(200, "GET", path, nil)
	settings := map[string]any{}
	for _, key := range []string{"name", "protocol", "caId", "authorization", "names", "keyTypes", "keyUsages", "extendedKeyUsages", "validityDays", "allowRenewal", "renewalDays", "maxPerHour", "allowHttp"} {
		settings[key] = shown[key]
	}
	settings["enabled"], settings["validityDays"] = false, 20.0
	admin.must(400, "PUT", path, settings) // another change is checked, also together with turning off
	settings["validityDays"] = shown["validityDays"]
	if off := admin.must(200, "PUT", path, settings); off["enabled"] != false {
		t.Fatalf("profile = %v", off)
	}
	resp, err := w.srv.Client().Get(created["url"].(string) + "?operation=GetCACert")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("a profile that is turned off answers %d", resp.StatusCode)
	}
	admin.must(200, "PUT", path, settings) // once more changes nothing
	settings["enabled"] = true
	admin.must(400, "PUT", path, settings)
	settings["names"] = map[string]any{"dns": []string{"*.lab.example.test"}}
	admin.must(200, "PUT", path, settings)
}

func TestSCEPProfileRevision(t *testing.T) {
	w := newWorld(t)
	enableSCEP(w)
	admin, second := w.admin(), w.user("admin")
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Lab CA", "environment": "lab", "issuerUrl": "http://pki.example.test/scep.crt", "crlUrl": "http://pki.example.test/scep.crl"}))
	body := scepBody(ca, "Printers", "static")
	created := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + id(w, created)
	revision := second.must(200, "GET", path, nil)["revision"]
	if revision == nil || revision == "" || revision != created["revision"] {
		t.Fatal("missing or inconsistent profile revision")
	}
	admin.must(200, "POST", path+"/challenge", nil)
	body["revision"], body["name"] = revision, "East"
	saved := admin.must(200, "PUT", path, body)
	if saved["revision"] == revision {
		t.Fatal("rename kept old revision")
	}
	body["name"] = "West"
	w.exec("UPDATE users SET role='viewer' WHERE username='admin-user'")
	denied := second.must(403, "PUT", path, body)
	if denied["code"] != nil || denied["revision"] != nil || strings.Contains(fmt.Sprint(denied), "East") {
		t.Fatal("permission refusal disclosed profile changes")
	}
	w.restart()
	enableSCEP(w)
	admin = w.admin()
	if admin.must(200, "GET", path, nil)["revision"] != saved["revision"] {
		t.Fatal("restart changed revision")
	}
	stale := admin.must(409, "PUT", path, body)
	if len(stale) != 2 || stale["code"] != "scep_profile_changed" || !strings.Contains(fmt.Sprint(stale["error"]), "Someone else") {
		t.Fatal("missing or unexpected conflict details")
	}
	delete(body, "revision")
	west := admin.must(200, "PUT", path, body)
	if west["name"] != "West" {
		t.Fatal("legacy edit failed")
	}
	body["revision"], body["enabled"] = west["revision"], false
	off := admin.must(200, "PUT", path, body)
	if off["revision"] == west["revision"] {
		t.Fatal("turning off kept old revision")
	}
	body["revision"], body["enabled"] = off["revision"], true
	if admin.must(200, "PUT", path, body)["revision"] != west["revision"] {
		t.Fatal("returning to the same settings changed revision")
	}
	body["revision"], body["validityDays"] = west["revision"], 25
	if admin.must(200, "PUT", path, body)["revision"] == west["revision"] {
		t.Fatal("policy change kept old revision")
	}
	admin.must(409, "PUT", path, body)
}
