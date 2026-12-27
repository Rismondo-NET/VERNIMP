package e2e_test

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// A portal CSR also has an external key. It has no device enrollment to
// check the certificate later, so the downloader must still refuse it.
func TestPortalACMERefusesAdditionalDNSName(t *testing.T) {
	w := newWorld(t)
	root, issuer := newTestCAChain(w, 2)
	w.ensureCA()
	w.configure(options{noBinding: true, caExtra: map[string]any{
		"issuerRootsPem": w.ca.IssuerRootPEM + string(pki.EncodeCertificatesPEM(root.cert)),
	}})
	admin := w.admin()
	w.user("scoped")
	requester := w.user("requester")
	requestID, key := submitPublicCSR(w, requester, portalTeam(w, admin))
	path := "/api/v1/requests/" + requestID
	admin.must(200, "POST", path+"/approve", nil)
	const name = "portal.lab.example.test"
	leaf := signTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(41), NotBefore: issuer.cert.NotBefore, NotAfter: w.clk.Now().AddDate(0, 0, 60),
		DNSNames: []string{name, "www." + name}, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, issuer.cert, issuer.key, key.Public())
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondWith, Times: 1,
		Status: http.StatusOK, Body: string(pki.EncodeCertificatesPEM(leaf, issuer.cert))})
	w.drive()
	if !strings.Contains(w.newestJob().LastError, "www."+name) || w.count("SELECT count(*) FROM versions WHERE fingerprint=?", pki.Fingerprint(leaf)) != 0 ||
		requester.must(200, "GET", path, nil)["canDownload"] == true {
		t.Fatal("the portal must reject an additional name before saving a version")
	}
}

func TestWithheldDeviceVersionRevocation(t *testing.T) {
	for _, tc := range []struct{ field, reason string }{
		{"email", "names"}, {"IP", "names"}, {"URI", "names"}, {"CA", "ca"}, {"other key", "key"},
		{"unrelated CA", "key"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			w := newWorld(t)
			root, issuer := newTestCAChain(w, 2)
			w.ensureCA()
			w.configure(options{noBinding: true, caExtra: map[string]any{
				"issuerRootsPem": w.ca.IssuerRootPEM + string(pki.EncodeCertificatesPEM(root.cert)),
			}})
			srv := enableEST(w)
			admin := w.admin()
			body := publicBody(w, "Gateways", "one_time")
			body["protocol"] = "est"
			created := admin.must(201, "POST", scepProfiles, body)
			path := scepProfiles + "/" + created["id"].(string)
			const name = "vpn.lab.example.test"
			d := newESTDevice(w, srv, created["url"].(string), name)
			template := &x509.Certificate{
				SerialNumber: big.NewInt(41), NotBefore: issuer.cert.NotBefore, NotAfter: w.clk.Now().AddDate(0, 0, 60),
				DNSNames: []string{name}, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			public := d.key.Public()
			otherKey := *d
			switch tc.field {
			case "email":
				template.EmailAddresses = []string{"device@example.test"}
			case "IP":
				template.IPAddresses = []net.IP{net.IPv4(192, 0, 2, 1)}
			case "URI":
				template.URIs = []*url.URL{{Scheme: "https", Host: name}}
			case "CA", "unrelated CA":
				template.IsCA = true
				template.KeyUsage |= x509.KeyUsageCertSign
				if tc.field == "unrelated CA" {
					public = testSigningKey(t).Public()
				}
			case "other key":
				otherKey.newKey()
				public = otherKey.key.Public()
			}
			leaf := signTestCertificate(t, template, issuer.cert, issuer.key, public)
			w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondWith, Times: 1,
				Status: http.StatusOK, Body: string(pki.EncodeCertificatesPEM(leaf, issuer.cert))})
			secret := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
			d.send("simpleenroll", secret)
			w.drive()
			if status, _ := d.send("simpleenroll", secret); status != http.StatusForbidden {
				t.Fatalf("collection = %d, want refusal", status)
			}
			if status, _, _ := d.call(http.MethodGet, "cacerts", "", nil); status != http.StatusNotFound {
				t.Errorf("CA certificates from a withheld version = %d, want 404", status)
			}
			h := scepHistory(admin, path)
			if len(h) != 1 || h[0]["state"] != "refused" || h[0]["cause"] != "acme_certificate:"+tc.reason || h[0]["versionId"] != nil {
				t.Fatalf("history = %v", h)
			}
			id := h[0]["certificateId"].(string)
			if openAlertFor(admin, id, "scep_acme_withheld") == nil || w.ca.Requests("/revoke-cert") != 0 {
				t.Fatal("administrator must decide on revocation")
			}
			detail := admin.must(200, "GET", "/api/v1/certificates/"+id, nil)
			versions := objects(detail["versions"])
			if len(versions) != 1 || versions[0]["ownedAcme"] != true || versions[0]["fingerprint"] != pki.Fingerprint(leaf) {
				t.Fatal("missing withheld version")
			}
			w.ca.Inject(pebbletest.Fault{Path: "/revoke-cert", Mode: pebbletest.RespondWith, Times: 1,
				Status: 400, Body: `{"type":"urn:ietf:params:acme:error:alreadyRevoked","status":400}`})
			target := "/api/v1/certificates/" + id + "/versions/" + versions[0]["id"].(string) + "/revoke-acme"
			revoke := map[string]any{"caProfileId": w.caID, "fingerprint": pki.Fingerprint(leaf), "typedName": detail["name"], "reasonCode": 4}
			if tc.field == "email" || tc.field == "other key" {
				revoke["reasonCode"] = 1
			} else if tc.field == "IP" {
				revoke["reasonCode"] = 3
			}
			if tc.field == "unrelated CA" {
				admin.must(409, "POST", target, revoke)
				if w.ca.Requests("/revoke-cert") != 0 {
					t.Fatal("sent a CA with an unrelated key for revocation")
				}
				return
			}
			result := admin.must(200, "POST", target, revoke)
			if result["state"] != "revoked" || w.ca.Requests("/revoke-cert") != 1 {
				t.Fatalf("revocation = %v", result["state"])
			}
			if tc.field == "email" || tc.field == "IP" || tc.field == "other key" {
				alert := openAlertFor(admin, id, "scep_acme_withheld")
				if !strings.Contains(alert["nextStep"].(string), "new key") {
					t.Error("missing compromised key guidance")
				}
				resumeDevice(admin, alert)
				fresh := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
				if tc.field == "other key" {
					if status, _ := otherKey.send("simpleenroll", fresh); status != http.StatusForbidden {
						t.Fatalf("the compromised key in the wrong certificate got %d", status)
					}
				}
				if tc.field == "email" {
					if status, _ := d.send("simpleenroll", fresh); status != http.StatusForbidden {
						t.Fatalf("compromised key after Resume = %d, want refusal", status)
					}
					d.newKey()
				}
				if status, _ := d.send("simpleenroll", fresh); status != http.StatusAccepted {
					t.Fatalf("uncompromised key after Resume = %d", status)
				}
			}
		})
	}
}

func resumeDevice(admin *client, alert map[string]any) {
	admin.w.t.Helper()
	path := "/api/v1/alerts/" + alert["id"].(string) + "/resume-enrollment"
	body := map[string]any{"clearToken": alert["clearToken"]}
	admin.must(204, "POST", path, body)
	admin.must(409, "POST", path, body)
}

// A public CA adds a name that the device did not ask for. The administrator
// allows the next request.
func exerciseDeviceHold(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	root, issuer := newTestCAChain(w, 2)
	w.ensureCA()
	w.configure(options{noBinding: true, caExtra: map[string]any{
		"issuerRootsPem": w.ca.IssuerRootPEM + string(pki.EncodeCertificatesPEM(root.cert)),
	}})
	srv := enableEST(w)
	admin := w.admin()
	body := publicBody(w, "Gateways", "one_time")
	body["protocol"] = "est"
	created := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + created["id"].(string)
	const name = "vpn.lab.example.test"
	d := newESTDevice(w, srv, created["url"].(string), name)
	leaf := signTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(41), NotBefore: issuer.cert.NotBefore, NotAfter: w.clk.Now().AddDate(0, 0, 60),
		DNSNames: []string{name, "www." + name}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, issuer.cert, issuer.key, d.key.Public())
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondWith, Times: 1,
		Status: http.StatusOK, Body: string(pki.EncodeCertificatesPEM(leaf, issuer.cert))})
	d.send("simpleenroll", admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string))
	w.drive()
	alert := openAlertFor(admin, scepHistory(admin, path)[0]["certificateId"].(string), "scep_acme_withheld")
	if alert == nil {
		t.Fatal("the certificate with an added name was not withheld")
	}
	resumeDevice(admin, alert)
	return w
}

func TestWithheldRenewalKeepsDeviceExpiry(t *testing.T) {
	w := newWorld(t)
	root, issuer := newTestCAChain(w, 2)
	w.ensureCA()
	w.configure(options{noBinding: true, caExtra: map[string]any{
		"issuerRootsPem": w.ca.IssuerRootPEM + string(pki.EncodeCertificatesPEM(root.cert)),
	}})
	srv := enableEST(w)
	admin := w.admin()
	body := publicBody(w, "Gateways", "one_time")
	body["protocol"] = "est"
	created := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + created["id"].(string)
	const name = "vpn.lab.example.test"
	d := newESTDevice(w, srv, created["url"].(string), name)
	respond := func(serial int64, days int, names ...string) {
		leaf := signTestCertificate(t, &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: issuer.cert.NotBefore.AddDate(0, 0, -60), NotAfter: w.clk.Now().AddDate(0, 0, days),
			DNSNames: names, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, issuer.cert, issuer.key, d.key.Public())
		w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondWith, Times: 1,
			Status: http.StatusOK, Body: string(pki.EncodeCertificatesPEM(leaf, issuer.cert))})
	}
	secret := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
	respond(41, 5, name)
	d.send("simpleenroll", secret)
	w.drive()
	status, cert := d.send("simpleenroll", secret)
	if status != http.StatusOK {
		t.Fatalf("enrollment = %d", status)
	}
	collector := *d
	d.use(cert)
	id := scepHistory(admin, path)[0]["certificateId"].(string)
	if openAlertFor(admin, id, "expiring") == nil {
		t.Fatal("no initial expiry warning")
	}
	respond(42, 90, name, "www."+name)
	original, err := io.ReadAll(d.request())
	backupOK(t, err)
	repeat := func() int {
		status, _, _ := d.call(http.MethodPost, "simplereenroll", "", bytes.NewReader(original))
		return status
	}
	if repeat() != http.StatusAccepted {
		t.Fatal("renewal not placed")
	}
	w.drive()
	if status, _ := d.send("simplereenroll", ""); status != http.StatusForbidden {
		t.Fatalf("renewal = %d", status)
	}
	detail := admin.must(200, "GET", "/api/v1/certificates/"+id, nil)
	if len(objects(detail["versions"])) != 2 || detail["currentVersion"] != float64(1) || openAlertFor(admin, id, "expiring") == nil {
		t.Fatalf("version %v is current, expiry alert open = %v", detail["currentVersion"], openAlertFor(admin, id, "expiring") != nil)
	}
	versions := objects(detail["versions"])
	if versions[0]["deviceCheck"] != "withheld" || versions[1]["deviceCheck"] != nil {
		t.Error("only the unaccepted version must be marked Withheld")
	}
	if w.count("SELECT count(*) FROM notification_renewals WHERE certificate_id=?", id) != 0 {
		t.Error("a withheld renewal entered the success event and summary queue")
	}
	if status, served := collector.send("simpleenroll", secret); status != http.StatusOK || !cert.Equal(served) {
		t.Errorf("collection of an accepted certificate during a hold = %d", status)
	}
	counts, err := store.CountTenantCertificates(w.ctx, w.app.DB.SQL(), w.clk.Now())
	backupOK(t, err)
	if !counts.NextExpiry.Equal(cert.NotAfter) {
		t.Errorf("next tenant expiry = %v, want %v", counts.NextExpiry, cert.NotAfter)
	}
	items := objects(admin.must(200, "GET", "/api/v1/discovery/managed", nil)["items"])
	if len(items) != 1 || items[0]["fingerprint"] != pki.Fingerprint(cert) {
		t.Error("discovery did not use the accepted certificate")
	}
	checkDeviceReport(w, id, cert)
	w.clk.Advance(25 * time.Hour)
	admin = w.admin()
	key := d.key
	d.newKey()
	if status, _ := d.send("simplereenroll", ""); status != http.StatusForbidden {
		t.Fatalf("renewal with another key = %d, want refusal", status)
	}
	d.key = key
	if repeat() != http.StatusForbidden || len(scepHistory(admin, path)) != 2 {
		t.Fatal("another order was allowed during the hold")
	}
	expiry := openAlertFor(admin, id, "expiring")
	why := expiry["cause"].(map[string]any)
	if ends := why["evidence"].(map[string]any)["expiresAt"]; ends != cert.NotAfter.UTC().Format(time.RFC3339) ||
		why["summary"] != "VERNIMP had no accepted replacement for this EST certificate." {
		t.Errorf("expiry warning must be about the accepted certificate that ends %v: %v", cert.NotAfter, why)
	}
	admin.must(409, "POST", "/api/v1/alerts/"+expiry["id"].(string)+"/resume-enrollment", map[string]any{"clearToken": expiry["clearToken"]})
	resumeDevice(admin, openAlertFor(admin, id, "scep_acme_withheld"))
	respond(43, 90, name)
	if repeat() != http.StatusAccepted {
		t.Fatal("an identical renewal must work again after the administrator resumes enrollment")
	}
	backupOK(t, w.driveUntil(func() bool { return w.newestJob().State == "succeeded" }))
	pending := admin.must(200, "GET", "/api/v1/certificates/"+id, nil)
	if objects(pending["versions"])[0]["deviceCheck"] != "pending" || pending["currentVersion"] != float64(1) ||
		w.count("SELECT count(*) FROM notification_renewals WHERE certificate_id=?", id) != 0 {
		t.Fatal("the CA result was announced before the enrollment accepted it")
	}
	w.drive()
	if repeat() != http.StatusOK || w.ca.Requests(pebbletest.PathFinalize) != 3 {
		t.Fatal("could not collect the replacement")
	}
	if w.count("SELECT count(*) FROM notification_renewals WHERE certificate_id=? AND completed_ms IS NOT NULL", id) != 1 {
		t.Error("only the accepted renewal should count as complete")
	}
	if strings.Contains(scepHistory(admin, path)[1]["message"].(string), "are paused") {
		t.Error("an old refusal still reports a hold after Resume")
	}
}

func checkDeviceReport(w *world, id string, cert *x509.Certificate) {
	w.t.Helper()
	now, name := w.clk.Now(), cert.DNSNames[0]
	w.exec(`INSERT INTO monitored_endpoints(id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms,certificate_id)
		VALUES('mon_vpn','VPN',?,443,'tls',?,21600,'[30]',0,?,?)`, name, name, store.Ms(now.AddDate(0, 0, 10)), id)
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		VALUES('job_vpn','monitor_probe','job_vpn','monitored_endpoint','mon_vpn','succeeded',0,0,0)`)
	w.exec(`INSERT INTO monitor_observations(endpoint_id,job_id,revision,checked_ms,status,fingerprint,facts)
		VALUES('mon_vpn','job_vpn',1,?,'observed',?,?)`, store.Ms(now), pki.Fingerprint(cert),
		store.JSONString(map[string]any{"names": cert.DNSNames, "notAfter": cert.NotAfter, "nameMatches": true, "chainResult": "ok"}))
	def := customer.Definition{Spec: customer.Spec{Scope: customer.ScopeAll, TimeZone: "UTC", Language: "en", ShowTargets: true}}
	report, err := customer.Build(w.ctx, w.app.Service.CustomerReportSource(now), def, customer.Period{From: now.AddDate(0, 0, -1), To: now.AddDate(0, 0, 1)})
	backupOK(w.t, err)
	if len(report.Services) != 1 || report.Services[0].Result != "expected" {
		w.t.Error("customer report does not recognize the accepted certificate on the service")
	}
}

func TestDeviceOrderKeepsCSRUntilSettlement(t *testing.T) {
	w, admin := publicSCEP(t)
	created := admin.must(201, "POST", scepProfiles, publicBody(w, "Gateways", "manual"))
	path := scepProfiles + "/" + created["id"].(string)
	const name = "vpn.lab.example.test"
	queue := func(d *scepDevice) string {
		if d.enroll(name, "").PKIStatus != wire.PENDING {
			t.Fatal("request did not reach the approval queue")
		}
		return path + "/requests/" + scepHistory(admin, path)[0]["id"].(string) + "/approve"
	}
	first := newSCEPDevice(w, created["url"].(string))
	second := newSCEPDevice(w, created["url"].(string))
	one, two := queue(first), queue(second)
	admin.must(204, "POST", one, nil)
	// Stop after the order succeeds but before the scheduler settles the
	// request. Approving another request here must preserve the first CSR.
	backupOK(t, w.driveUntil(func() bool { return w.newestJob().State == "succeeded" }))
	if w.count("SELECT count(*) FROM scep_requests WHERE state='issuing'") != 1 {
		t.Fatal("the test must stop before settlement")
	}
	admin.must(204, "POST", two, nil)
	w.drive()
	if first.enroll(name, "").PKIStatus != wire.SUCCESS || second.enroll(name, "").PKIStatus != wire.SUCCESS {
		t.Fatal("one request lost its original CSR before settlement")
	}
}

func TestDeviceHoldRequiresAnAuthorizedOrder(t *testing.T) {
	w, admin := publicSCEP(t)
	created := admin.must(201, "POST", scepProfiles, publicBody(w, "Gateways", "one_time"))
	path := scepProfiles + "/" + created["id"].(string)
	const name = "vpn.lab.example.test"
	intruder := newSCEPDevice(w, created["url"].(string))
	if intruder.enroll(name, "invalid").PKIStatus != wire.FAILURE {
		t.Fatal("an invalid challenge must fail")
	}
	if w.count("SELECT count(*) FROM alerts WHERE condition='scep_acme_withheld'") != 0 ||
		w.count("SELECT count(*) FROM scep_requests WHERE job_id<>''") != 0 {
		t.Fatal("an unauthorized request caused an order or a hold")
	}
	d := newSCEPDevice(w, created["url"].(string))
	secret := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
	if d.enroll(name, secret).PKIStatus != wire.PENDING {
		t.Fatal("an unauthorized request held up the real device")
	}
	w.drive()
	if d.enroll(name, secret).PKIStatus != wire.SUCCESS {
		t.Fatal("the authorized device could not collect its certificate")
	}
}

func TestWithheldSCEPManualApproval(t *testing.T) {
	w := newWorld(t)
	w.clk.StepBack(time.Hour)
	root, issuer := newTestCAChain(w, 2)
	w.ensureCA()
	w.configure(options{noBinding: true, caExtra: map[string]any{
		"issuerRootsPem": w.ca.IssuerRootPEM + string(pki.EncodeCertificatesPEM(root.cert)),
	}})
	enableSCEP(w)
	admin := w.admin()
	created := admin.must(201, "POST", scepProfiles, publicBody(w, "Gateways", "manual"))
	path := scepProfiles + "/" + created["id"].(string)
	const name = "vpn.lab.example.test"
	d := newSCEPDevice(w, created["url"].(string))
	other := newSCEPDevice(w, created["url"].(string))
	approval := func() string {
		return path + "/requests/" + scepHistory(admin, path)[0]["id"].(string) + "/approve"
	}
	other.enroll(name, "")
	queued := approval()
	d.enroll(name, "")
	leaf := signTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(41), NotBefore: issuer.cert.NotBefore, NotAfter: w.clk.Now().AddDate(0, 0, 60),
		DNSNames: []string{name, "www." + name}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, issuer.cert, issuer.key, d.key.Public())
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondWith, Times: 1,
		Status: http.StatusOK, Body: string(pki.EncodeCertificatesPEM(leaf, issuer.cert))})
	admin.must(204, "POST", approval(), nil)
	w.drive()
	id := scepHistory(admin, path)[1]["certificateId"].(string) // pending requests come first
	admin.must(409, "POST", queued, nil)
	if d.enroll(name, "").PKIStatus != wire.FAILURE {
		t.Fatal("device must get the same refusal")
	}
	const different = "printer.lab.example.test"
	printer := newSCEPDevice(w, created["url"].(string))
	printer.enroll(different, "")
	admin.must(204, "POST", approval(), nil)
	w.drive()
	if printer.enroll(different, "").PKIStatus != wire.SUCCESS {
		t.Fatal("a different device on the same profile was held up")
	}
	separate := admin.must(201, "POST", scepProfiles, publicBody(w, "Other profile", "one_time"))
	otherPath := scepProfiles + "/" + separate["id"].(string)
	secret := admin.must(201, "POST", otherPath+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
	second := newSCEPDevice(w, separate["url"].(string))
	if second.enroll(name, secret).PKIStatus != wire.PENDING {
		t.Fatal("the same names on another profile were held up")
	}
	w.drive()
	if second.enroll(name, secret).PKIStatus != wire.SUCCESS {
		t.Fatal("the other profile failed")
	}
	resumeDevice(admin, openAlertFor(admin, id, "scep_acme_withheld"))
	if d.enroll(name, "").PKIStatus != wire.PENDING {
		t.Fatal("the same request must reach the administrator again")
	}
	admin.must(204, "POST", approval(), nil)
	w.drive()
	if d.enroll(name, "").PKIStatus != wire.SUCCESS || w.ca.Requests(pebbletest.PathFinalize) != 4 {
		t.Fatal("manual recovery failed")
	}
}

// The signed leaf determines what a device can collect. A fresh request
// can get a server certificate that also permits client authentication.
func TestPublicCAWithholdsDeviceCertificate(t *testing.T) {
	const name = "vpn.lab.example.test"
	const extra = "www." + name
	for _, tc := range []struct{ protocol, reason, detail string }{
		{"scep", "extended_usage", "extended key usage"},
		{"est", "extended_usage", "extended key usage"},
		{"scep", "names", extra},
		{"est", "names", extra},
	} {
		t.Run(tc.protocol+"/"+tc.reason, func(t *testing.T) {
			protocol := tc.protocol
			w := newWorld(t)
			w.clk.StepBack(time.Hour)
			root, issuer := newTestCAChain(w, 2)
			w.ensureCA()
			w.configure(options{noBinding: true, caExtra: map[string]any{
				"issuerRootsPem": w.ca.IssuerRootPEM + string(pki.EncodeCertificatesPEM(root.cert)),
			}})
			srv := enableEST(w)
			admin := w.admin()
			body := publicBody(w, "Gateways", "one_time")
			body["protocol"] = protocol
			created := admin.must(201, "POST", scepProfiles, body)
			path := scepProfiles + "/" + created["id"].(string)
			challenge := func() string {
				return admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{name}})["challenge"].(string)
			}
			var public any
			var request func(string) string
			if protocol == "scep" {
				d := newSCEPDevice(w, created["url"].(string))
				public = d.key.Public()
				request = func(secret string) string {
					// A critical request extension by itself says nothing about the result.
					reply := d.ask(wire.PKCSReq, d.key, secret, x509.CertificateRequest{
						Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
						ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 2}, Critical: true, Value: []byte{5, 0}}},
					})
					return map[wire.PKIStatus]string{wire.PENDING: "waiting", wire.FAILURE: "refused", wire.SUCCESS: "issued"}[reply.PKIStatus]
				}
			} else {
				d := newESTDevice(w, srv, created["url"].(string), name)
				public = d.key.Public()
				request = func(secret string) string {
					status, _ := d.send("simpleenroll", secret)
					return map[int]string{http.StatusAccepted: "waiting", http.StatusForbidden: "refused", http.StatusOK: "issued"}[status]
				}
			}
			template := &x509.Certificate{
				SerialNumber: big.NewInt(41), NotBefore: issuer.cert.NotBefore, NotAfter: w.clk.Now().AddDate(0, 0, 60),
				DNSNames: []string{name}, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			}
			respond := func(c *x509.Certificate) *x509.Certificate {
				leaf := signTestCertificate(t, c, issuer.cert, issuer.key, public)
				w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondWith, Times: 1,
					Status: http.StatusOK, Body: string(pki.EncodeCertificatesPEM(leaf, issuer.cert))})
				return leaf
			}
			wrong := *template
			if tc.reason == "names" {
				wrong.DNSNames = []string{name, extra}
			} else {
				wrong.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageCodeSigning}
			}
			leaf := respond(&wrong)
			first := challenge()
			if got := request(first); got != "waiting" {
				t.Fatalf("first request = %s", got)
			}
			w.drive()
			for range 2 {
				if got := request(first); got != "refused" {
					t.Fatalf("after the wrong certificate = %s, want refused", got)
				}
			}
			h := scepHistory(admin, path)
			if len(h) != 1 || h[0]["state"] != "refused" || h[0]["cause"] != "acme_certificate:"+tc.reason ||
				h[0]["versionId"] != nil || !strings.Contains(h[0]["message"].(string), tc.detail) {
				t.Fatalf("history = %v", h)
			}
			if w.count(`SELECT count(*) FROM audit_log WHERE action=? AND json_extract(detail,'$.cause')=?`,
				protocol+".request_refused", h[0]["cause"]) == 0 {
				t.Fatal("a repeated refusal must audit the cause code without the added DNS name")
			}
			certID := h[0]["certificateId"].(string)
			detail := admin.must(200, "GET", "/api/v1/certificates/"+certID, nil)
			versions := objects(detail["versions"])
			if detail["currentVersion"] != float64(0) {
				t.Fatal("a withheld first version must not be current")
			}
			if protocol == "scep" && len(newSCEPDevice(w, created["url"].(string)).authority()) != 1 {
				t.Error("SCEP published an unaccepted CA chain")
			}
			if len(versions) != 1 || versions[0]["ownedAcme"] != true || versions[0]["fingerprint"] != pki.Fingerprint(leaf) {
				t.Fatal("administrator cannot identify the withheld version for revocation")
			}
			if w.count(`SELECT count(*) FROM audit_log WHERE action=? AND json_extract(detail,'$.version')=?
				AND json_extract(detail,'$.cause')=?`, protocol+".order_failed", versions[0]["id"], h[0]["cause"]) != 1 {
				t.Fatal("missing audit record for the withheld version and cause")
			}
			alert := openAlertFor(admin, certID, "scep_acme_withheld")
			if alert == nil || alert["page"] != "certificates/"+certID || !strings.Contains(alert["nextStep"].(string), "revoke") {
				t.Fatal("the alert must explain the mismatch and link to the certificate for a revocation decision")
			}
			summary := alert["cause"].(map[string]any)["summary"].(string)
			if !strings.Contains(summary, tc.detail) || !strings.Contains(summary, "version 1") {
				t.Fatalf("the alert must identify the cause and affected version, got %q", summary)
			}
			if w.count("SELECT count(*) FROM alerts WHERE condition='scep_acme_withheld'") != 1 ||
				w.openIssuanceAlerts() != 0 || w.count("SELECT count(*) FROM acme_revocations") != 0 ||
				admin.must(200, "GET", path, nil)["status"] != "active" {
				t.Fatal("wrong alerts, revocation or profile status after withholding")
			}
			w.clk.Advance(2 * time.Hour)
			admin = w.admin()
			if request(first) != "refused" || w.ca.Requests(pebbletest.PathFinalize) != 1 {
				t.Fatal("spent challenge placed another order")
			}
			next := challenge()
			admin.must(204, "POST", alertsClear, map[string]any{"tokens": []string{alert["clearToken"].(string)}})
			if request(next) != "refused" {
				t.Fatal("a fresh challenge or hiding the alert circumvented the hold")
			}
			action := "/api/v1/alerts/" + alert["id"].(string) + "/resume-enrollment"
			viewer := w.user("viewer")
			viewerAlert := openAlertFor(viewer, certID, "scep_acme_withheld")
			viewer.must(403, "POST", action, map[string]any{"clearToken": viewerAlert["clearToken"]})
			admin.must(409, "POST", action, map[string]any{"clearToken": viewerAlert["clearToken"]})
			resumeDevice(admin, alert)
			if !strings.Contains(alert["nextStep"].(string), "Resume enrollment") ||
				w.count("SELECT count(*) FROM audit_log WHERE action='device.enrollment_resumed' AND object_id=? AND actor<>'system'", certID) != 1 {
				t.Fatal("missing instructions or audit for administrator release")
			}
			template.SerialNumber = big.NewInt(42)
			template.Subject = pkix.Name{CommonName: name, Organization: []string{"Example Inc"}, Country: []string{"XX"}, Locality: []string{"Example Town"}}
			respond(template)
			if request(next) != "waiting" {
				t.Fatal("could not enroll again with a fresh challenge")
			}
			w.drive()
			if request(next) != "issued" || openAlertFor(admin, certID, "scep_acme_withheld") != nil || w.ca.Requests(pebbletest.PathFinalize) != 2 {
				t.Fatalf("recovery failed, history = %v", scepHistory(admin, path))
			}
			if w.count("SELECT count(*) FROM notification_renewals WHERE certificate_id=?", certID) != 0 {
				t.Error("a withheld predecessor turned first acceptance into a renewal")
			}
		})
	}
}
