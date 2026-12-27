package e2e_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// enableEST serves the EST listener. It outlives a restart of the world, as the
// address of an installation does.
func enableEST(w *world) *httptest.Server {
	w.t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { w.app.API.ESTHandler().ServeHTTP(rw, r) }))
	ts.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, SessionTicketsDisabled: true}
	ts.StartTLS()
	w.t.Cleanup(ts.Close)
	w.app.Service.ESTOrigin = ts.URL
	enableSCEP(w)
	return ts
}

// estDevice speaks EST with an ordinary HTTPS client.
type estDevice struct {
	w    *world
	srv  *httptest.Server
	url  string
	name string
	key  *ecdsa.PrivateKey
	cert *tls.Certificate
}

func newESTDevice(w *world, srv *httptest.Server, url, name string) *estDevice {
	w.t.Helper()
	d := &estDevice{w: w, srv: srv, url: url, name: name}
	d.newKey()
	return d
}

func (d *estDevice) newKey() {
	d.w.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		d.w.t.Fatal(err)
	}
	d.key = key
}

// use connects with cert from now on and prepares the key of the next one.
func (d *estDevice) use(cert *x509.Certificate) {
	d.w.t.Helper()
	d.cert = &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: d.key}
	d.newKey()
}

func (d *estDevice) call(method, operation, secret string, body io.Reader) (int, http.Header, []byte) {
	d.w.t.Helper()
	req, err := http.NewRequestWithContext(d.w.ctx, method, d.url+"/"+operation, body)
	if err != nil {
		d.w.t.Fatal(err)
	}
	if secret != "" {
		req.SetBasicAuth("device", secret)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/pkcs10")
	}
	config := d.srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	if d.cert != nil {
		config.Certificates = []tls.Certificate{*d.cert}
	}
	resp, err := (&http.Transport{TLSClientConfig: config, DisableKeepAlives: true}).RoundTrip(req)
	if err != nil {
		d.w.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		d.w.t.Fatal(err)
	}
	if resp.StatusCode < 300 && d.url != d.srv.URL+"/.well-known/est" {
		d.w.markExercised(method + " /.well-known/est/{profile}/" + operation)
	}
	return resp.StatusCode, resp.Header, data
}

func (d *estDevice) certificates(data []byte) []*x509.Certificate {
	d.w.t.Helper()
	der, err := base64.StdEncoding.DecodeString(string(data))
	if err != nil {
		d.w.t.Fatal(err)
	}
	message, err := pkcs7.Parse(der)
	if err != nil {
		d.w.t.Fatal(err)
	}
	return message.Certificates
}

func (d *estDevice) request(names ...string) io.Reader {
	d.w.t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: d.name}, DNSNames: append([]string{d.name}, names...)}, d.key)
	if err != nil {
		d.w.t.Fatal(err)
	}
	return strings.NewReader(base64.StdEncoding.EncodeToString(der))
}

// send returns the status and the issued certificate, if there is one.
func (d *estDevice) send(operation, secret string, names ...string) (int, *x509.Certificate) {
	d.w.t.Helper()
	status, _, data := d.call(http.MethodPost, operation, secret, d.request(names...))
	if status != http.StatusOK {
		return status, nil
	}
	certs := d.certificates(data)
	if len(certs) != 1 || !d.key.PublicKey.Equal(certs[0].PublicKey) {
		d.w.t.Fatalf("the answer holds %d certificates or another key", len(certs))
	}
	return status, certs[0]
}

func estBody(ca, name string) map[string]any {
	body := scepBody(ca, name, "one_time")
	body["protocol"], body["renewalDays"] = "est", 29
	return body
}

func TestESTFromTheConsoleToTheInventory(t *testing.T) { exerciseEST(t) }

// A listener alone is not enough: devices need the server address too.
func TestESTListenerWithoutServerAddress(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true, configure: func(cfg *app.Config) { cfg.ESTListen = "127.0.0.1:8446" }})
	if err := w.app.Service.EnableSCEP("", 14, nil, nil); err != nil {
		t.Fatal(err)
	}
	w.app.API.SCEP = w.app.Service.SCEP
	admin := w.admin()
	if out := admin.must(200, "GET", scepProfiles, nil); out["estAvailable"] != false || out["serverAddressSet"] != false {
		t.Fatalf("a listener without a server address: %v", out)
	}
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "EST Lab CA", "environment": "lab"}))
	if out := admin.must(400, "POST", scepProfiles, estBody(ca, "Switches")); !strings.Contains(out["error"].(string), "set the server address") {
		t.Fatalf("a profile without a server address: %v", out)
	}
}

func exerciseEST(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	enableSCEP(w)
	admin, viewer := w.admin(), w.user("viewer")
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "EST Lab CA", "environment": "lab",
		"issuerUrl": "http://pki.example.test/est.crt", "crlUrl": "http://pki.example.test/est.crl"}))
	if out := admin.must(200, "GET", scepProfiles, nil); out["estAvailable"] != false || out["serverAddressSet"] != true {
		t.Fatalf("without a listener: %v", out)
	}
	if out := admin.must(400, "POST", scepProfiles, estBody(ca, "Switches")); !strings.Contains(out["error"].(string), "Settings > Server settings > Listeners") {
		t.Fatalf("a profile without a listener: %v", out)
	}
	srv := enableEST(w)
	viewer.must(403, "POST", scepProfiles, estBody(ca, "Switches"))
	limited := estBody(ca, "Switches")
	limited["maxPerHour"], limited["keyTypes"] = 4, []string{"ecdsa-p256"}
	created := admin.must(201, "POST", scepProfiles, limited)
	profile := created["id"].(string)
	path, address := scepProfiles+"/"+profile, created["url"].(string)
	if created["protocol"] != "est" || created["status"] != "active" || created["challenge"] != nil || address != srv.URL+"/.well-known/est/"+profile || created["caFingerprintOf"] != "issuing_ca" {
		t.Fatalf("created profile = %v", created)
	}
	admin.must(400, "POST", path+"/challenges", map[string]any{"names": []string{}})
	admin.must(400, "POST", path+"/challenges", map[string]any{"names": []string{}, "maxUses": 1001})
	one := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{"switch.lab.example.test"}})
	shared := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{}, "maxUses": 3})
	if list := objects(admin.must(200, "GET", path+"/challenges", nil)["challenges"]); len(list) != 2 || list[0]["challenge"] != nil || list[1]["challenge"] != nil {
		t.Fatalf("secrets = %v", list)
	}

	d := newESTDevice(w, srv, address, "switch.lab.example.test")
	status, _, data := d.call(http.MethodGet, "cacerts", "", nil)
	if status != http.StatusOK || !d.certificates(data)[0].IsCA {
		t.Fatalf("cacerts = %d", status)
	}
	// The address without a label serves the same CA only while assigned.
	bare := *d
	bare.url = srv.URL + "/.well-known/est"
	assign := map[string]any{"on": true, "current": ""}
	viewer.must(403, "PUT", path+"/without-label", assign)
	admin.must(204, "PUT", path+"/without-label", assign)
	admin.must(409, "PUT", path+"/without-label", map[string]any{"on": false, "current": ""})
	if out := viewer.must(200, "GET", path, nil); out["withoutLabel"] != true || out["withoutLabelUrl"] != bare.url {
		t.Fatal("the profile does not show its address without a label")
	}
	if code, _, chain := bare.call(http.MethodGet, "cacerts", "", nil); code != http.StatusOK || !bare.certificates(chain)[0].Equal(d.certificates(data)[0]) {
		t.Fatalf("cacerts without a label did not return the same CA (status %d)", code)
	}
	admin.must(204, "PUT", path+"/without-label", map[string]any{"on": false, "current": profile})
	if code, _, _ := bare.call(http.MethodGet, "cacerts", "", nil); code != http.StatusNotFound {
		t.Fatalf("cacerts without a label after unassigning the profile = %d", code)
	}
	if status, header, _ := d.call(http.MethodGet, "csrattrs", "", nil); status != http.StatusOK || header.Get("Content-Type") != "application/csrattrs" {
		t.Fatalf("csrattrs = %d", status)
	}
	if status, _ := d.send("simpleenroll", "wrong"); status != http.StatusUnauthorized {
		t.Fatalf("a wrong secret = %d", status)
	}
	secret := one["challenge"].(string)
	status, cert := d.send("simpleenroll", secret)
	if status != http.StatusOK || !slices.Equal(cert.DNSNames, []string{"switch.lab.example.test"}) {
		t.Fatalf("simpleenroll = %d", status)
	}
	// The answer is lost, the server restarts, and the device asks again.
	w.restart()
	w.app.Service.ESTOrigin = srv.URL
	enableSCEP(w)
	if status, again := d.send("simpleenroll", secret); status != http.StatusOK || !again.Equal(cert) {
		t.Fatalf("the repetition after a restart = %d", status)
	}
	unknown := newESTDevice(w, srv, srv.URL+"/.well-known/est/est_unknown", d.name)
	if status, _ := unknown.send("simpleenroll", secret); status != http.StatusNotFound {
		t.Fatalf("a wrong label = %d", status)
	}
	other := newESTDevice(w, srv, address, "other.lab.example.test")
	if status, _ := other.send("simpleenroll", secret); status != http.StatusUnauthorized {
		t.Fatalf("a used secret = %d", status)
	}
	if status, _ := other.send("simpleenroll", shared["challenge"].(string), "www.example.org"); status != http.StatusForbidden {
		t.Fatalf("a foreign name = %d", status)
	}

	history := objects(viewer.must(200, "GET", path+"/requests", nil)["requests"])
	if len(history) != 4 || history[3]["state"] != "refused" || history[2]["state"] != "issued" || history[2]["keyType"] != "ecdsa-p256" {
		t.Fatalf("history = %v", history)
	}
	certificate := history[2]["certificateId"].(string)
	inventory := viewer.must(200, "GET", "/api/v1/certificates/"+certificate, nil)
	if inventory["source"] != "est" || inventory["scepProfileId"] != profile || inventory["keyDeliveryRestricted"] != true {
		t.Fatalf("inventory = %v", inventory)
	}
	report := objects(viewer.must(200, "GET", "/api/v1/reports/certificates?format=json", nil)["certificates"])
	if !slices.ContainsFunc(report, func(r map[string]any) bool {
		return r["id"] == certificate && r["source"] == "est" && r["scepProfileId"] == profile
	}) {
		t.Fatalf("report = %v", report)
	}
	admin.must(409, "POST", "/api/v1/certificates/"+certificate+"/issue", nil)
	admin.must(409, "DELETE", path, nil)

	w.clk.Advance(48 * time.Hour)
	admin = w.admin() // the session has ended
	d.use(cert)
	if status, _ := d.send("simplereenroll", "", "more.lab.example.test"); status != http.StatusBadRequest {
		t.Fatalf("a renewal with other names = %d", status)
	}
	status, renewed := d.send("simplereenroll", "")
	if status != http.StatusOK || renewed.Equal(cert) {
		t.Fatalf("simplereenroll = %d", status)
	}
	if n := w.versionCount(); n != 2 {
		t.Fatalf("%d certificates were issued", n)
	}
	// A profile with the same CA and names does not accept the certificate.
	foreign := admin.must(201, "POST", scepProfiles, estBody(ca, "Routers"))
	d.use(renewed)
	stranger := *d
	stranger.url = foreign["url"].(string)
	if status, _ := stranger.send("simplereenroll", ""); status != http.StatusForbidden {
		t.Fatalf("a foreign client certificate = %d", status)
	}
	version := objects(admin.must(200, "GET", path+"/requests", nil)["requests"])
	revoke := slices.IndexFunc(version, func(r map[string]any) bool { return r["renewal"] == true && r["state"] == "issued" })
	admin.must(202, "POST", issuingCAsPath+"/"+ca+"/revocations", map[string]any{"versionId": version[revoke]["versionId"], "typedName": inventory["name"], "reasonCode": 1})
	if status, _ := d.send("simplereenroll", ""); status != http.StatusForbidden {
		t.Fatalf("a revoked certificate renews with %d", status)
	}

	for _, name := range []string{"a", "b", "c"} {
		if status, _ := newESTDevice(w, srv, address, name+".lab.example.test").send("simpleenroll", shared["challenge"].(string)); status != http.StatusUnauthorized {
			t.Fatalf("an expired secret = %d", status)
		}
	}
	fresh := admin.must(201, "POST", path+"/challenges", map[string]any{"maxUses": 10})["challenge"].(string)
	for i, name := range []string{"a", "b", "c", "d"} { // the renewal counts as well
		want := http.StatusOK
		if i == 3 {
			want = http.StatusTooManyRequests
		}
		if status, _ := newESTDevice(w, srv, address, name+".lab.example.test").send("simpleenroll", fresh); status != want {
			t.Fatalf("request %d of the hour = %d, want %d", i+2, status, want)
		}
	}
	return w
}

// An order at a public CA takes longer than a request. The device repeats its
// request, and a restart of the server in between orders nothing twice.
func TestESTPublicCASurvivesARestart(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	srv := enableEST(w)
	admin := w.admin()
	body := publicBody(w, "Public gateways", "one_time")
	body["protocol"] = "est"
	created := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + created["id"].(string)
	secret := admin.must(201, "POST", path+"/challenges", map[string]any{"names": []string{"gateway.lab.example.test"}})["challenge"].(string)
	d := newESTDevice(w, srv, created["url"].(string), "gateway.lab.example.test")
	if status, _, _ := d.call(http.MethodGet, "cacerts", "", nil); status != http.StatusNotFound || created["caFingerprint"] != nil {
		t.Fatalf("cacerts before the first certificate = %d", status)
	}
	if status, _ := d.send("simpleenroll", secret); status != http.StatusAccepted {
		t.Fatalf("simpleenroll = %d", status)
	}
	w.restart()
	w.app.Service.ESTOrigin = srv.URL
	enableSCEP(w)
	if status, _ := d.send("simpleenroll", secret); status != http.StatusAccepted {
		t.Fatalf("the repetition after a restart = %d", status)
	}
	if status, _ := d.send("simpleenroll", "guess"); status != http.StatusUnauthorized {
		t.Fatalf("another secret = %d", status)
	}
	w.drive()
	status, cert := d.send("simpleenroll", secret)
	if status != http.StatusOK || w.ca.Requests(pebbletest.PathFinalize) != 1 {
		t.Fatalf("after the order: %d with %d certificates ordered\n%s", status, w.ca.Requests(pebbletest.PathFinalize), w.jobs())
	}
	status, _, data := d.call(http.MethodGet, "cacerts", "", nil)
	if status != http.StatusOK || cert.CheckSignatureFrom(d.certificates(data)[0]) != nil {
		t.Fatalf("cacerts = %d", status)
	}
	d.use(cert)
	if status, _ := d.send("simplereenroll", ""); status != http.StatusAccepted {
		t.Fatalf("simplereenroll = %d", status)
	}
	w.drive()
	if status, _ := d.send("simplereenroll", ""); status != http.StatusOK || w.ca.Requests(pebbletest.PathFinalize) != 2 {
		t.Fatalf("after the renewal: %d with %d certificates ordered\n%s", status, w.ca.Requests(pebbletest.PathFinalize), w.jobs())
	}
}
