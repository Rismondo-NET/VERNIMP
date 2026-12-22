package e2e_test

import (
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/retention"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const laptop = "laptop.lab.example.test"

func (d *deviceCA) registrations() string {
	return "/api/v1/ca-profiles/" + d.ca + "/registration-certificates"
}

// bothUses is what a template with the purpose signature and encryption gives.
func bothUses(c *x509.Certificate) any {
	c.KeyUsage |= x509.KeyUsageKeyEncipherment
	return nil
}

// issueManaged lets the CA answer the order that waits for a certificate of
// VERNIMP itself.
func (d *deviceCA) issueManaged(change func(*x509.Certificate) any) {
	d.t.Helper()
	d.clk.Advance(5 * time.Second)
	adcsTick(d.world)
	l := d.poll()
	if e := l.Operation.Enrollment; l.Operation.Kind != workerchan.SubmitCSR || e == nil || e.Devices != nil {
		d.t.Fatalf("the agent got %+v\n%s", l.Operation, d.jobs())
	}
	d.report(l, d.sign(l.Operation.Enrollment.CSR, func(c *x509.Certificate) any {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		return change(c)
	}))
	for range 2 { // the order of a device may still wait
		d.clk.Advance(5 * time.Second)
		adcsTick(d.world)
	}
}

// managed orders a certificate that VERNIMP holds and returns its ID.
func (d *deviceCA) managed(ca, name, key string, change func(*x509.Certificate) any) string {
	d.t.Helper()
	admin := d.admin()
	created := id(d.world, admin.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": name, "names": []string{name}, "caProfileId": ca, "environment": "lab", "keyPolicy": key}))
	admin.must(202, "POST", "/api/v1/certificates/"+created+"/issue", nil)
	d.issueManaged(change)
	if _, err := store.LatestVersion(d.ctx, d.app.DB.SQL(), created); err != nil {
		d.t.Fatalf("%s was not issued: %v\n%s", name, err, d.jobs())
	}
	return created
}

func (d *deviceCA) answered(device *scepDevice, authority []*x509.Certificate, secret string) *wire.PKIMessage {
	d.t.Helper()
	return device.askWith(authority, wire.PKCSReq, device.key, secret, x509.CertificateRequest{Subject: pkix.Name{CommonName: laptop}, DNSNames: []string{laptop}})
}

// windowsAccepts is what the SCEP client of Windows checks: one CA of the
// answer signed the registration authority and the certificate of the device.
func windowsAccepts(authority []*x509.Certificate, leaf *x509.Certificate) bool {
	return slices.ContainsFunc(authority[1:], func(ca *x509.Certificate) bool {
		return authority[0].CheckSignatureFrom(ca) == nil && leaf.CheckSignatureFrom(ca) == nil
	})
}

func (d *deviceCA) refused(want int, method, path string, body map[string]any, text string) {
	d.t.Helper()
	if got, _ := d.admin().must(want, method, path, body)["error"].(string); !strings.Contains(got, text) {
		d.t.Fatalf("%s %s answers %q, want %q", method, path, got, text)
	}
}

func TestSCEPADCSRegistrationCertificate(t *testing.T) {
	t.Parallel()
	d := newDeviceCA(t, "lab")
	body := d.body("Laptops", "one_time")
	path, url := d.profile(body)
	secret := d.challenge(path, laptop)
	device := newSCEPDevice(d.world, url)

	// Without one the registration authority signs itself, which Windows refuses.
	own := device.authority()
	if own[0].Subject.String() != own[0].Issuer.String() {
		t.Fatalf("the registration authority is signed by %s", own[0].Issuer)
	}
	if reply := d.answered(device, own, secret); reply.PKIStatus != wire.PENDING {
		t.Fatalf("enrollment answers %v %v", reply.PKIStatus, reply.FailInfo)
	}
	submit := d.lease(workerchan.SubmitCSR)
	d.report(submit, workerchan.EnrollmentResult{State: "pending", RequestID: 73})

	fits := d.managed(d.ca, "scep.svc.lab.test", "rsa-3072", bothUses)
	signs := d.managed(d.ca, "signs.svc.lab.test", "rsa-3072", func(*x509.Certificate) any { return nil })
	curve := d.managed(d.ca, "curve.svc.lab.test", "ecdsa-p256", bothUses)
	listed := map[string]any{}
	for _, c := range objects(d.admin().must(200, "GET", d.registrations(), nil)["certificates"]) {
		listed[c["id"].(string)] = c["problem"]
	}
	if len(listed) != 3 || listed[fits] != nil || listed[signs] != "key_usage" || listed[curve] != "key_type" {
		t.Fatalf("listed = %v", listed)
	}
	for certificate, text := range map[string]string{signs: "digital signature and key encipherment", curve: "RSA key", "crt_unknown": "does not exist"} {
		body["registrationCertificateId"] = certificate
		d.refused(400, "PUT", path, body, text)
		other := d.body("Other", "one_time")
		other["registrationCertificateId"] = certificate
		d.refused(400, "POST", scepProfiles, other, text)
	}
	body["registrationCertificateId"] = fits
	view := d.admin().must(200, "PUT", path, body)
	thumbprint := sha1.Sum(d.intermediate.cert.Raw)
	if r := view["registrationCertificate"].(map[string]any); view["status"] != "active" || r["name"] != "scep.svc.lab.test" || r["problem"] != nil ||
		view["caFingerprintOf"] != "issuing_ca" || view["caFingerprint"] != pki.Fingerprint(d.intermediate.cert) || view["caThumbprint"] != hex.EncodeToString(thumbprint[:]) {
		t.Fatalf("profile = %v", view)
	}

	// A device that kept the self-signed one is answered as before.
	if reply := d.answered(device, own, secret); reply.PKIStatus != wire.PENDING {
		t.Fatalf("with the previous registration authority: %v %v", reply.PKIStatus, reply.FailInfo)
	}
	first := device.authority()
	if len(first) < 2 || first[0].DNSNames[0] != "scep.svc.lab.test" || !first[1].Equal(d.intermediate.cert) {
		t.Fatalf("GetCACert names %d certificates, the first for %v", len(first), first[0].DNSNames)
	}

	// The registration certificate is renewed while the CA manager decides.
	d.admin().must(202, "POST", "/api/v1/certificates/"+fits+"/force-renew", nil)
	d.clk.Advance(5 * time.Second)
	adcsTick(d.world)
	renewed := false
	for range 4 { // the agent also reads the request of the device
		l := d.poll()
		switch {
		case l.ID == "":
		case l.Operation.Kind == workerchan.RetrieveRequest:
			d.report(l, workerchan.EnrollmentResult{State: "pending", RequestID: 73})
		case l.Operation.Enrollment.Devices == nil:
			d.report(l, d.sign(l.Operation.Enrollment.CSR, func(c *x509.Certificate) any {
				c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
				return bothUses(c)
			}))
			renewed = true
		default:
			t.Fatalf("the agent got %+v", l.Operation)
		}
		d.clk.Advance(5 * time.Second)
		adcsTick(d.world)
	}
	second := device.authority()
	if !renewed || second[0].Equal(first[0]) {
		t.Fatalf("the renewal did not reach the profile\n%s", d.jobs())
	}
	d.clk.Advance(5 * time.Minute)
	read := d.lease(workerchan.RetrieveRequest)
	issued := d.sign(submit.Operation.Enrollment.CSR, nil)
	issued.RequestID = 73
	d.report(read, issued)
	d.drive()
	for what, authority := range map[string][]*x509.Certificate{"self-signed": own, "previous": first, "current": second} {
		reply := d.answered(device, authority, secret)
		if reply.PKIStatus != wire.SUCCESS {
			t.Fatalf("with the %s registration authority: %v %v", what, reply.PKIStatus, reply.FailInfo)
		}
		if windowsAccepts(authority, reply.Certificate) == (what == "self-signed") {
			t.Fatalf("the %s registration authority: Windows accepts %v", what, what == "self-signed")
		}
	}
	d.wantSubmissions(5) // the device once, and the four orders of VERNIMP

	// Without the setting the registration authority signs itself again.
	delete(body, "registrationCertificateId")
	if view := d.admin().must(200, "PUT", path, body); view["status"] != "active" || view["caFingerprintOf"] != "registration_authority" || view["caThumbprint"] != nil || view["registrationCertificate"] != nil {
		t.Fatalf("profile = %v", view)
	}
	if again := device.authority(); again[0].Equal(own[0]) || again[0].Subject.String() != again[0].Issuer.String() {
		t.Fatalf("the registration authority is %s from %s", again[0].Subject, again[0].Issuer)
	}
}

// Only SCEP devices of an AD CS CA get one, and only from the CA that also
// signs their certificates.
func TestSCEPADCSRegistrationCertificateOfTheSameCA(t *testing.T) {
	t.Parallel()
	d := newDeviceCA(t, "lab")
	_, foreign := newTestCAChain(d.world, 2)
	settings := func(name, config string, root *x509.Certificate) map[string]any {
		return map[string]any{"name": name, "hostId": d.admin().must(200, "GET", "/api/v1/hosts", nil)["hosts"].([]any)[0].(map[string]any)["id"], "environment": "lab",
			"caConfig": config, "template": "VernimpLabTLS", "allowedNames": []string{}, "allowedSuffixes": []string{"svc.lab.test"}, "renewalDays": 10,
			"issuerRootsPem": string(pki.EncodeCertificatesPEM(root))}
	}
	var pem string
	if err := d.app.DB.SQL().QueryRow("SELECT issuer_roots_pem FROM ca_profiles WHERE id=?", d.ca).Scan(&pem); err != nil {
		t.Fatal(err)
	}
	roots, err := pki.ParseCertificatesPEM([]byte(pem))
	if err != nil {
		t.Fatal(err)
	}
	same := id(d.world, d.admin().must(201, "POST", adcsPath, settings("Same CA", "ca.lab.test\\Lab CA", roots[0])))
	other := d.managed(same, "same.svc.lab.test", "rsa-3072", bothUses)

	body := d.body("Laptops", "one_time")
	body["registrationCertificateId"] = other
	// Until the CA of the profile has signed something, nothing shows that both are one.
	d.refused(400, "POST", scepProfiles, body, "has not signed it")
	own := d.managed(d.ca, "own.svc.lab.test", "rsa-3072", bothUses)
	d.profile(body)
	body["name"], body["registrationCertificateId"] = "Phones", own
	path, _ := d.profile(body)

	// The CA of the profile now signs with another certificate.
	later := d.managed(d.ca, "later.svc.lab.test", "rsa-3072", bothUses)
	d.exec("UPDATE versions SET chain_pem=? WHERE certificate_id=?", string(pki.EncodeCertificatesPEM(foreign.cert)), later)
	if view := d.admin().must(200, "GET", path, nil); view["status"] != "active" || view["registrationCertificate"].(map[string]any)["otherIssuer"] != true {
		t.Fatalf("profile = %v", view)
	}
	body["name"], body["registrationCertificateId"] = "Printers", other
	d.refused(400, "POST", scepProfiles, body, "has not signed it")

	est := d.body("Phones", "one_time")
	est["protocol"], est["registrationCertificateId"] = "est", other
	enableEST(d.world)
	d.refused(400, "POST", scepProfiles, est, "only a SCEP profile with a Microsoft AD CS CA")
}

func TestSCEPADCSRegistrationCertificateUnusable(t *testing.T) {
	t.Parallel()
	d := newDeviceCA(t, "lab")
	certificate := d.managed(d.ca, "scep.svc.lab.test", "rsa-3072", func(c *x509.Certificate) any {
		c.NotAfter = d.clk.Now().Add(3 * 24 * time.Hour)
		return bothUses(c)
	})
	body := d.body("Laptops", "one_time")
	path, url := d.profile(body) // with a self-signed one that must not come back
	body["registrationCertificateId"] = certificate
	d.admin().must(200, "PUT", path, body)
	device := newSCEPDevice(d.world, url)
	kept := device.authority()
	latest, err := store.LatestVersion(d.ctx, d.app.DB.SQL(), certificate)
	if err != nil {
		t.Fatal(err)
	}
	alerts := func() int {
		return d.count(`SELECT count(*) FROM alerts WHERE condition='scep_registration_certificate' AND state='open'`)
	}
	unusable := func(problem string) {
		t.Helper()
		view := d.admin().must(200, "GET", path, nil)
		r := view["registrationCertificate"].(map[string]any)
		if view["status"] != "registration_needed" || r["problem"] != problem || r["message"] == "" || view["caFingerprint"] != nil || view["raExpiresAt"] != nil {
			t.Fatalf("%s: profile = %v", problem, view)
		}
		if status, _ := device.call(http.MethodGet, "GetCACert", nil); status != http.StatusNotFound {
			t.Fatalf("%s: GetCACert = %d", problem, status)
		}
		if status, _ := device.call(http.MethodPost, "PKIOperation", []byte("x")); status != http.StatusNotFound {
			t.Fatalf("%s: PKIOperation = %d", problem, status)
		}
		// The profile can still be changed and switched off.
		for _, on := range []bool{false, true} {
			body["enabled"] = on
			d.admin().must(200, "PUT", path, body)
		}
		if err := d.app.Service.SCEP.Sweep(d.ctx); err != nil {
			t.Fatal(err)
		}
		if status, _ := device.call(http.MethodGet, "GetCACert", nil); status != http.StatusNotFound {
			t.Fatalf("%s: after maintenance GetCACert = %d", problem, status)
		}
		if n := alerts(); n != 1 {
			t.Fatalf("%s: %d alerts", problem, n)
		}
	}
	usable := func() {
		t.Helper()
		if view := d.admin().must(200, "GET", path, nil); view["status"] != "active" {
			t.Fatalf("profile = %v", view)
		}
		if got := device.authority(); !got[0].Equal(kept[0]) {
			t.Fatalf("GetCACert names %s", got[0].Subject)
		}
		if err := d.app.Service.SCEP.Sweep(d.ctx); err != nil || alerts() != 0 {
			t.Fatalf("%d alerts, %v", alerts(), err)
		}
	}
	d.exec("CREATE TABLE kept_key AS SELECT ciphertext x FROM secrets WHERE id='" + latest.KeySecretID + "'")
	for problem, change := range map[string][2]string{
		"revoked": {"UPDATE adcs_requests SET revoked_ms=1 WHERE job_id='" + latest.OrderID + "'", "UPDATE adcs_requests SET revoked_ms=NULL"},
		"no_key":  {"UPDATE versions SET key_secret_id=''", "UPDATE versions SET key_secret_id='" + latest.KeySecretID + "'"},
		"key_unusable": {"UPDATE secrets SET ciphertext=zeroblob(length(ciphertext)) WHERE id='" + latest.KeySecretID + "'",
			"UPDATE secrets SET ciphertext=(SELECT x FROM kept_key) WHERE id='" + latest.KeySecretID + "'"},
		"archived": {"UPDATE certificates SET archived=1,paused=1", "UPDATE certificates SET archived=0,paused=0"},
		"missing": {"UPDATE scep_profiles SET policy=json_set(policy,'$.registrationCertificateId','crt_gone')",
			"UPDATE scep_profiles SET policy=json_set(policy,'$.registrationCertificateId','" + certificate + "')"},
	} {
		d.exec(change[0])
		if problem == "missing" {
			body["registrationCertificateId"] = "crt_gone"
		}
		unusable(problem)
		if problem == "key_unusable" { // the list to choose from says so too
			for _, c := range objects(d.admin().must(200, "GET", d.registrations(), nil)["certificates"]) {
				if c["id"] == certificate && c["problem"] != problem {
					t.Fatalf("offered = %v", c)
				}
			}
			fresh := d.body("Phones", "one_time")
			fresh["registrationCertificateId"] = certificate
			d.refused(400, "POST", scepProfiles, fresh, "private key cannot be read")
		}
		d.exec(change[1])
		body["registrationCertificateId"] = certificate
		usable()
	}
	d.exec("DROP TABLE kept_key")
	d.clk.Advance(4 * 24 * time.Hour)
	unusable("expired")

	// A renewal is enough to bring it back.
	d.poll()
	d.admin().must(202, "POST", "/api/v1/certificates/"+certificate+"/force-renew", nil)
	d.issueManaged(bothUses)
	if view := d.admin().must(200, "GET", path, nil); view["status"] != "active" {
		t.Fatalf("after the renewal: %v\n%s", view, d.jobs())
	}
	if got := device.authority(); got[0].Equal(kept[0]) {
		t.Fatal("GetCACert still names the expired certificate")
	}
	// A template that lost a usage is noticed as well.
	d.admin().must(202, "POST", "/api/v1/certificates/"+certificate+"/force-renew", nil)
	d.issueManaged(func(*x509.Certificate) any { return nil })
	unusable("key_usage")
}

// Nothing takes the certificate away while a profile needs it.
func TestSCEPADCSRegistrationCertificateIsHeld(t *testing.T) {
	t.Parallel()
	d := newDeviceCA(t, "lab")
	const name = "scep.svc.lab.test"
	certificate := d.managed(d.ca, name, "rsa-3072", bothUses)
	body := d.body("Laptops", "one_time")
	body["registrationCertificateId"] = certificate
	path, _ := d.profile(body)
	at := "/api/v1/certificates/" + certificate
	delivered := func() any {
		return d.admin().must(200, "GET", path, nil)["registrationCertificate"].(map[string]any)["delivered"]
	}
	if got := delivered(); got != nil {
		t.Fatalf("delivered = %v without a delivery", got)
	}
	// A destination is enough: the key can be on the other system.
	conn, err := d.app.DB.SQL().Conn(d.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, statement := range []string{"PRAGMA foreign_keys=OFF",
		"INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms) VALUES('bnd_reg','cns_reg','con_reg','" + certificate + "','sample',1)", "PRAGMA foreign_keys=ON"} {
		if _, err := conn.ExecContext(d.ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	conn.Close()
	if got := delivered(); got != true {
		t.Fatalf("delivered = %v with a destination", got)
	}
	d.exec("DELETE FROM bindings WHERE id='bnd_reg'")
	archive := map[string]any{"archived": true, "confirmName": name}
	d.refused(409, "PUT", at+"/archived", archive, `registration certificate: "Laptops"`)

	held := func() bool {
		return slices.ContainsFunc(objects(d.admin().must(200, "GET", at+"/deletion", nil)["holds"]), func(h map[string]any) bool {
			return h["kind"] == "enrollment_profile" && strings.Contains(h["message"].(string), `"Laptops"`)
		})
	}
	reason := func() string {
		uses, err := retention.ReadUses(d.ctx, d.app.DB.SQL(), d.clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		v, err := store.LatestVersion(d.ctx, d.app.DB.SQL(), certificate)
		if err != nil {
			t.Fatal(err)
		}
		return uses.Of(v.ID, v.Fingerprint)
	}
	if !held() || !strings.Contains(reason(), `"Laptops"`) {
		t.Fatalf("deletion held %v, key kept for %q", held(), reason())
	}
	blocker := func(key string) string {
		review := d.admin().must(200, "POST", reissuePath(d.ca)+"/review", map[string]any{"targetCaProfileId": d.ca, "keyPolicy": key})
		return objects(review["items"])[0]["blocker"].(string)
	}
	if got := blocker("ecdsa-p256"); !strings.Contains(got, `"Laptops"`) {
		t.Fatalf("a reissue with a curve is blocked by %q", got)
	}
	if got := blocker("rsa-3072"); got != "" {
		t.Fatalf("a reissue with RSA is blocked by %q", got)
	}
	delete(body, "registrationCertificateId")
	d.admin().must(200, "PUT", path, body)
	if held() || reason() != "" || blocker("ecdsa-p256") != "" {
		t.Fatal("the certificate is still held")
	}
	d.admin().must(204, "PUT", at+"/archived", archive)
	body["registrationCertificateId"] = certificate
	d.refused(400, "PUT", path, body, "archived")
}

// The certificate lets nobody get one, so the grant of a production profile
// neither names it nor ends with a change of it.
func TestSCEPADCSRegistrationCertificateAndTheGrant(t *testing.T) {
	t.Parallel()
	d := newDeviceCA(t, "production")
	path, _ := d.profile(d.body("Laptops", "one_time"))
	grant := func() {
		t.Helper()
		admin := d.admin()
		preview := admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "scep_grant_create", "scepProfileId": strings.TrimPrefix(path, scepProfiles+"/")})
		if len(preview["named"].([]any)) != 4 {
			t.Fatalf("the approval names %v", preview["named"])
		}
		d.approve(admin, map[string]any{"kind": "single_use", "action": "scep_grant_create", "reason": "laptops", "objects": preview["named"]})
		admin.must(200, "POST", path+"/grant", map[string]any{"grantDays": 30})
	}
	grant()
	admin := d.admin()
	before := admin.must(200, "GET", path, nil)["grantId"]
	created := id(d.world, admin.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "scep", "names": []string{"scep.svc.lab.test"}, "caProfileId": d.ca, "environment": "production", "keyPolicy": "rsa-3072"}))
	d.singleUse(admin, "issue", [2]string{"certificate", created})
	admin.must(202, "POST", "/api/v1/certificates/"+created+"/issue", nil)
	d.issueManaged(bothUses)
	body := d.body("Laptops", "one_time")
	for _, certificate := range []string{created, ""} {
		body["registrationCertificateId"] = certificate
		view := d.admin().must(200, "PUT", path, body)
		if view["grantId"] != before || view["status"] != "active" || view["raExpiresAt"] == nil {
			t.Fatalf("with %q: %v", certificate, view)
		}
	}
	// Any other change with it still ends the grant.
	body["registrationCertificateId"], body["names"] = created, map[string]any{"dns": []string{"other.lab.example.test"}}
	if view := d.admin().must(200, "PUT", path, body); view["status"] != "grant_needed" {
		t.Fatalf("profile = %v", view)
	}
	grant()
	if view := d.admin().must(200, "GET", path, nil); view["status"] != "active" {
		t.Fatalf("profile = %v", view)
	}
}

// The database of a tenant does not hold the certificates of another one.
func TestSCEPADCSRegistrationCertificateOfAnotherTenant(t *testing.T) {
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
	agentCall(t, w.app.API, agent, "poll", map[string]string{"agent_version": deviceAgentRelease}, map[string]string{"Vernimp-Agent-Enrollment": "1", "Vernimp-Agent-Enrollment-Recovery": "1", workerchan.ADCSPermissionHeader: workerchan.ADCSPermissionFile}, 204)
	ca := id(w, beta.must(t, 201, "POST", adcsPath, map[string]any{"name": "Beta AD CS", "hostId": agent.ID, "environment": "lab", "caConfig": "ca.example.test\\Beta CA", "template": "VernimpTLS",
		"allowedNames": []string{"svc.example.test"}, "allowedSuffixes": []string{}, "issuerRootsPem": string(pki.EncodeCertificatesPEM(root.cert)), "renewalDays": 10}))
	foreign := store.Certificate{ID: store.NewID("crt"), Name: "Alpha registration", Names: []string{"svc.example.test"}, CAProfileID: ca, Environment: "lab", KeyPolicy: "rsa-3072"}
	alpha := w.app.API.SessionCell(w.ctx, "alpha").Service.DB
	if _, err := alpha.SQL().Exec("PRAGMA foreign_keys=OFF"); err != nil {
		t.Fatal(err)
	}
	cellOK(t, store.CreateCertificate(w.ctx, alpha.SQL(), foreign))
	body := (&deviceCA{ca: ca}).body("Laptops", "one_time")
	body["registrationCertificateId"] = foreign.ID
	if got := beta.must(t, 400, "POST", scepProfiles, body); !strings.Contains(got["error"].(string), "does not exist") || strings.Contains(got["error"].(string), "Alpha") {
		t.Fatalf("answer = %v", got)
	}
}
