package scep

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep/x509util"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// estWorld adds a listener that asks for client certificates.
func estWorld(t *testing.T, days int, environment string) *world {
	t.Helper()
	w := newWorldAt(t, days, environment, nil)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(w.s.ServeEST))
	ts.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, SessionTicketsDisabled: true, MaxVersion: tls.VersionTLS12} // as the listener in internal/app
	ts.StartTLS()
	t.Cleanup(ts.Close)
	w.s.opts.ESTOrigin = ts.URL
	return w
}

func (w *world) estProfile(name string, change func(*ProfileInput)) Profile {
	w.t.Helper()
	p, secret := w.profile(name, AuthOneTime, func(in *ProfileInput) {
		in.Protocol = ProtocolEST
		if change != nil {
			change(in)
		}
	})
	if secret != "" || p.URL != w.s.opts.ESTOrigin+"/.well-known/est/"+p.ID || p.RAExpiresAt != nil {
		w.t.Fatalf("EST profile = %+v", p)
	}
	return p
}

func (w *world) secret(p Profile, uses int, names ...string) (string, string) {
	w.t.Helper()
	c, secret, err := w.s.CreateChallenge(w.ctx, "admin", p.ID, names, uses, 0)
	w.ok(err)
	return string(secret.Reveal()), c.ID
}

// estDevice is an ordinary HTTPS client with a key of its own.
type estDevice struct {
	w        *world
	p        Profile
	key      crypto.Signer
	template x509.CertificateRequest
	cert     *x509.Certificate // presented with the TLS handshake
	certKey  crypto.Signer
}

func (w *world) estDevice(p Profile, name string) *estDevice {
	w.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w.ok(err)
	return &estDevice{w: w, p: p, key: key, template: x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}}}
}

func (d *estDevice) client() *http.Client {
	config := &tls.Config{RootCAs: d.w.http.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs} // both test servers have the same certificate
	if d.cert != nil {
		config.Certificates = []tls.Certificate{{Certificate: [][]byte{d.cert.Raw}, PrivateKey: d.certKey}}
	}
	transport := &http.Transport{TLSClientConfig: config}
	d.w.t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}
}

func (d *estDevice) csr(password string) []byte {
	d.w.t.Helper()
	der, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{CertificateRequest: d.template, ChallengePassword: password}, d.key)
	d.w.ok(err)
	return der
}

type estAnswer struct {
	status int
	header http.Header
	text   string
	cert   *x509.Certificate
}

func (d *estDevice) send(client *http.Client, operation, secret string, csr []byte) estAnswer {
	d.w.t.Helper()
	// Some clients break the lines.
	text := base64.StdEncoding.EncodeToString(csr)
	text = text[:64] + "\r\n" + text[64:] + "\n"
	r, err := http.NewRequest(http.MethodPost, d.p.URL+"/"+operation, strings.NewReader(text))
	d.w.ok(err)
	r.Header.Set("Content-Type", "application/pkcs10")
	if secret != "" {
		r.SetBasicAuth("device", secret)
	}
	resp, err := client.Do(r)
	d.w.ok(err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	d.w.ok(err)
	a := estAnswer{status: resp.StatusCode, header: resp.Header, text: string(body)}
	if a.status == http.StatusOK {
		certs := d.w.pkcs7(resp.Header.Get("Content-Type"), body)
		if len(certs) != 1 {
			d.w.t.Fatalf("%d certificates in the answer", len(certs))
		}
		a.cert = certs[0]
	}
	return a
}

func (w *world) pkcs7(kind string, body []byte) []*x509.Certificate {
	w.t.Helper()
	der, err := base64.StdEncoding.DecodeString(string(body))
	w.ok(err)
	p, err := pkcs7.Parse(der)
	w.ok(err)
	if !strings.HasPrefix(kind, "application/pkcs7-mime") {
		w.t.Fatalf("content type %q", kind)
	}
	return p.Certificates
}

func (d *estDevice) enroll(secret string) estAnswer {
	d.w.t.Helper()
	return d.send(d.client(), "simpleenroll", secret, d.csr(""))
}

func (d *estDevice) reenroll() estAnswer {
	d.w.t.Helper()
	return d.send(d.client(), "simplereenroll", "", d.csr(""))
}

// use makes the device connect with a certificate and ask for a new key.
func (d *estDevice) use(cert *x509.Certificate) {
	d.w.t.Helper()
	d.cert, d.certKey = cert, d.key
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	d.w.ok(err)
	d.key = key
}

func (d *estDevice) want(a estAnswer, status int, cause string) {
	d.w.t.Helper()
	if a.status != status {
		d.w.t.Fatalf("answer = %d %s, want %d", a.status, a.text, status)
	}
	var stored string
	if err := d.w.s.db().QueryRowContext(d.w.ctx, "SELECT cause FROM scep_requests WHERE profile_id=? AND state='refused' ORDER BY rowid DESC LIMIT 1", d.p.ID).Scan(&stored); err != nil || earlyCode(stored) != cause {
		d.w.t.Fatalf("recorded cause = %q, %v, want %q", stored, err, cause)
	}
}

func (w *world) estGet(p Profile, operation string) (int, http.Header, []byte) {
	w.t.Helper()
	resp, err := (&estDevice{w: w}).client().Get(p.URL + "/" + operation)
	w.ok(err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	w.ok(err)
	return resp.StatusCode, resp.Header, body
}

func TestESTEnrollmentAndRenewal(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 25, store.EnvLab)
	p := w.estProfile("Switches", nil)
	status, header, body := w.estGet(p, "cacerts")
	if status != http.StatusOK {
		t.Fatalf("cacerts = %d %s", status, body)
	}
	chain := w.pkcs7(header.Get("Content-Type"), body)
	if len(chain) != 1 || !chain[0].IsCA || pki.Fingerprint(chain[0]) != p.Fingerprint {
		t.Fatalf("cacerts returned %d certificates", len(chain))
	}
	secret, _ := w.secret(p, 1, "switch1.example.test")
	d := w.estDevice(p, "switch1.example.test")
	a := d.enroll(secret)
	if a.cert == nil || a.cert.CheckSignatureFrom(chain[0]) != nil || !slices.Equal(a.cert.DNSNames, []string{"switch1.example.test"}) || a.header.Get("Content-Type") != "application/pkcs7-mime; smime-type=certs-only" {
		t.Fatalf("simpleenroll = %d %s", a.status, a.text)
	}
	// The answer was lost. The device repeats the request, signed again.
	if again := d.enroll(secret); again.cert == nil || !again.cert.Equal(a.cert) {
		t.Fatalf("a repeated request = %d %s", again.status, again.text)
	}
	// Whoever saw the request cannot collect the certificate with another secret.
	other, _ := w.secret(p, 1, "switch2.example.test")
	d.want(d.enroll(strings.Repeat("A", 32)), http.StatusUnauthorized, causeChallenge)
	d.want(d.enroll(other), http.StatusForbidden, causeChallengeName)

	d.use(a.cert)
	d.want(d.reenroll(), http.StatusForbidden, causeTooEarly)
	// An EST device gets 403, not the badTime of SCEP. The history says so and names the day.
	early, err := w.s.Requests(w.ctx, p.ID)
	if err != nil || len(early) == 0 || early[0].Cause != causeTooEarly || strings.Contains(early[0].Message, "badTime") ||
		!strings.Contains(early[0].Message, "told only that it was refused") || !strings.Contains(early[0].Message, "It can renew from that day on") {
		t.Fatalf("early renewal in the history = %+v, %v", early, err)
	}
	w.clk.Advance(21 * 24 * time.Hour)
	b := d.reenroll()
	if b.cert == nil || b.cert.Equal(a.cert) || !slices.Equal(b.cert.DNSNames, a.cert.DNSNames) {
		t.Fatalf("simplereenroll = %d %s", b.status, b.text)
	}
	if again := d.reenroll(); again.cert == nil || !again.cert.Equal(b.cert) {
		t.Fatalf("a repeated renewal = %d %s", again.status, again.text)
	}
	if n := w.count("SELECT count(*) FROM versions"); n != 2 {
		t.Fatalf("%d versions, want 2", n)
	}
	if n := w.count("SELECT count(*) FROM certificates"); n != 1 {
		t.Fatalf("%d inventory entries, want 1", n)
	}
	// The renewed certificate authorizes no second one.
	old := *d
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w.ok(err)
	old.key = key
	old.want(old.reenroll(), http.StatusForbidden, causeReplaced)
	list, err := w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	if i := slices.IndexFunc(list, func(r Request) bool { return r.State == stateIssued }); i < 0 || !list[i].Renewal || list[i].KeyType != "ecdsa-p384" {
		t.Fatalf("history = %+v", list)
	}
	if n := w.count("SELECT count(*) FROM audit_log WHERE actor=?", "est:"+p.ID); n == 0 {
		t.Fatal("the audit log does not name the EST profile")
	}
	if n := w.count("SELECT count(*) FROM scep_credentials"); n != 0 {
		t.Fatal("an EST profile needs no registration authority")
	}
	if n := w.count("SELECT count(*) FROM scep_challenges WHERE instr(CAST(digest AS TEXT)||names,?)>0", secret); n != 0 {
		t.Fatal("the enrollment secret is stored in the clear")
	}
}

func TestESTRenewalNeedsTheRightCertificate(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 60, store.EnvLab)
	always := func(in *ProfileInput) { in.RenewalDays = 29 }
	p, foreign := w.estProfile("Renewals", always), w.estProfile("Foreign", always)
	enrolled := func(p Profile, name string) *estDevice {
		secret, _ := w.secret(p, 1, name)
		d := w.estDevice(p, name)
		a := d.enroll(secret)
		if a.cert == nil {
			t.Fatalf("simpleenroll = %d %s", a.status, a.text)
		}
		d.use(a.cert)
		return d
	}
	d, stranger, lost := enrolled(p, "one.example.test"), enrolled(foreign, "one.example.test"), enrolled(p, "two.example.test")
	w.clk.Advance(2 * 24 * time.Hour)

	none := *d
	none.cert = nil
	none.want(none.reenroll(), http.StatusForbidden, causeUnknownSigner)
	// A header cannot stand in for the handshake.
	r, err := http.NewRequest(http.MethodPost, p.URL+"/simplereenroll", strings.NewReader(base64.StdEncoding.EncodeToString(d.csr(""))))
	w.ok(err)
	r.Header.Set("Content-Type", "application/pkcs10")
	r.Header.Set("X-Client-Cert", base64.StdEncoding.EncodeToString(d.cert.Raw))
	r.Header.Set("X-Forwarded-Client-Cert", "Cert="+base64.StdEncoding.EncodeToString(d.cert.Raw))
	resp, err := none.client().Do(r)
	w.ok(err)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a certificate in a header = %d", resp.StatusCode)
	}
	// A certificate of another profile and one the device signed itself.
	stranger.p = p
	stranger.want(stranger.reenroll(), http.StatusForbidden, causeUnknownSigner)
	self := *d
	der, err := x509.CreateCertificate(rand.Reader, d.cert, d.cert, d.certKey.Public(), d.certKey)
	w.ok(err)
	self.cert, err = x509.ParseCertificate(der)
	w.ok(err)
	self.want(self.reenroll(), http.StatusForbidden, causeUnknownSigner)

	names := *d
	names.template.DNSNames = []string{"one.example.test", "more.example.test"}
	names.want(names.reenroll(), http.StatusBadRequest, causeRenewalName)
	subject := *d
	subject.template.Subject.Organization = []string{"Example"}
	subject.want(subject.reenroll(), http.StatusBadRequest, causeRenewalName)

	w.revoke(w.version(lost.cert).ID)
	lost.want(lost.reenroll(), http.StatusForbidden, causeRevoked)

	// The profile does not renew while it is switched off.
	in := ProfileInput{Name: p.Name, Enabled: new(bool), Settings: p.Settings}
	if _, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in); err != nil {
		t.Fatal(err)
	}
	if a := d.reenroll(); a.status != http.StatusNotFound {
		t.Fatalf("a disabled profile = %d", a.status)
	}
	on := true
	in.Enabled = &on
	_, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	w.ok(err)
	w.clk.Advance(29 * 24 * time.Hour)
	d.want(d.reenroll(), http.StatusForbidden, causeExpired)
	if n := w.count("SELECT count(*) FROM versions"); n != 3 {
		t.Fatalf("%d versions, want 3", n)
	}
}

func TestESTSecrets(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 0, store.EnvLab)
	p := w.estProfile("Secrets", func(in *ProfileInput) { in.MaxPerHour = 4 })
	if _, _, err := w.s.CreateChallenge(w.ctx, "admin", p.ID, nil, 1, 0); err == nil {
		t.Fatal("a one-time secret without names was accepted")
	}
	scep, _ := w.profile("SCEP", AuthOneTime, nil)
	if _, _, err := w.s.CreateChallenge(w.ctx, "admin", scep.ID, []string{"a.example.test"}, 2, 0); err == nil {
		t.Fatal("a SCEP challenge for two devices was accepted")
	}
	missing := w.estDevice(p, "none.example.test")
	if a := missing.enroll(""); a.status != http.StatusUnauthorized || !strings.HasPrefix(a.header.Get("WWW-Authenticate"), "Basic ") {
		t.Fatalf("without a secret = %d", a.status)
	}
	if n := w.count("SELECT count(*) FROM scep_requests"); n != 0 {
		t.Fatal("a request without a secret is not an enrollment")
	}
	missing.want(missing.enroll("wrong"), http.StatusUnauthorized, causeChallenge)

	shared, id := w.secret(p, 2)
	a, b, c := w.estDevice(p, "a.example.test"), w.estDevice(p, "b.example.test"), w.estDevice(p, "c.example.test")
	outside := w.estDevice(p, "host.example.invalid")
	outside.want(outside.enroll(shared), http.StatusForbidden, causeName)
	for _, d := range []*estDevice{a, a, b, b} { // each repeats its request
		if got := d.enroll(shared); got.cert == nil {
			t.Fatalf("shared secret = %d %s", got.status, got.text)
		}
	}
	c.want(c.enroll(shared), http.StatusUnauthorized, causeChallengeUsed)
	list, err := w.s.Challenges(w.ctx, p.ID)
	w.ok(err)
	if len(list) != 1 || list[0].ID != id || list[0].Uses != 2 || list[0].MaxUses != 2 || list[0].State != "used" || len(list[0].Names) != 0 {
		t.Fatalf("secrets = %+v", list)
	}
	revoked, id := w.secret(p, 5)
	w.ok(w.s.RevokeChallenge(w.ctx, "admin", p.ID, id))
	c.want(c.enroll(revoked), http.StatusUnauthorized, causeChallengeUsed)
	expired, _ := w.secret(p, 5)
	w.clk.Advance(25 * time.Hour)
	c.want(c.enroll(expired), http.StatusUnauthorized, causeChallengeUsed)

	open, _ := w.secret(p, 10)
	for _, name := range []string{"d", "e", "f", "g"} {
		if got := w.estDevice(p, name+".example.test").enroll(open); got.cert == nil {
			t.Fatalf("within the limit = %d %s", got.status, got.text)
		}
	}
	got := c.enroll(open)
	c.want(got, http.StatusTooManyRequests, causeLimit)
	if got.header.Get("Retry-After") == "" {
		t.Fatal("the limit does not say when to try again")
	}
}

func TestESTRefusesOtherAddressesAndRequests(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 0, store.EnvLab)
	p := w.estProfile("Strict", func(in *ProfileInput) { in.KeyTypes = []string{"ecdsa-p256"} })
	scep, _ := w.profile("SCEP", AuthOneTime, nil)
	for path, want := range map[string]int{
		p.URL + "/fullcmc": 404, p.URL + "/serverkeygen": 404, p.URL: 404, p.URL + "/": 404, p.URL + "/cacerts/": 404,
		w.s.ESTAddress("est_unknown") + "/cacerts": 404, w.s.ESTAddress(scep.ID) + "/cacerts": 404,
		w.s.opts.ESTOrigin + "/.well-known/est/cacerts": 404, p.URL + "/simpleenroll": 405, p.URL + "/csrattrs": 200,
	} {
		resp, err := (&estDevice{w: w}).client().Get(path)
		w.ok(err)
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s = %d, want %d", path, resp.StatusCode, want)
		}
	}
	if status, _, _ := w.get(Profile{URL: w.s.opts.Origin + prefix + p.ID}, "operation=GetCACaps"); status != http.StatusNotFound {
		t.Fatalf("an EST profile answered SCEP with %d", status)
	}
	secret, _ := w.secret(p, 5)
	d := w.estDevice(p, "device.example.test")
	post := func(kind string, body []byte) int {
		r, err := http.NewRequest(http.MethodPost, p.URL+"/simpleenroll", bytes.NewReader(body))
		w.ok(err)
		r.SetBasicAuth("", secret)
		r.Header.Set("Content-Type", kind)
		resp, err := d.client().Do(r)
		w.ok(err)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := post("text/plain", nil); got != http.StatusUnsupportedMediaType {
		t.Errorf("another content type = %d", got)
	}
	if got := post("application/pkcs10", make([]byte, maxESTBody+1)); got != http.StatusRequestEntityTooLarge {
		t.Errorf("a large body = %d", got)
	}
	for _, body := range [][]byte{nil, []byte("no base64!"), []byte("AAAA"), d.csr("")} { // the last one is not in base64
		if got := post("application/pkcs10", body); got != http.StatusBadRequest {
			t.Errorf("body %q = %d", body[:min(len(body), 10)], got)
		}
	}
	rsa := *d
	rsa.key = deviceKey(t, 1)
	rsa.want(rsa.enroll(secret), http.StatusBadRequest, causeKeyType)
	broken := d.csr("")
	broken[len(broken)-1] ^= 1
	d.want(d.send(d.client(), "simpleenroll", secret, broken), http.StatusBadRequest, causeSignature)

	// The CSR may name the TLS connection it was made for, but no other one.
	d.want(d.send(d.client(), "simpleenroll", secret, d.csr("printer")), http.StatusBadRequest, causeBinding)
	bound := w.estDevice(p, "bound.example.test")
	client := bound.client()
	resp, err := client.Get(p.URL + "/cacerts")
	w.ok(err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	csr := bound.csr(base64.StdEncoding.EncodeToString(resp.TLS.TLSUnique))
	bound.want(bound.send(bound.client(), "simpleenroll", secret, csr), http.StatusBadRequest, causeBinding)
	if a := bound.send(client, "simpleenroll", secret, csr); a.cert == nil {
		t.Errorf("a request bound to its connection = %d %s", a.status, a.text)
	}
}

func TestESTProfileRules(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 0, store.EnvLab)
	for name, change := range map[string]func(*ProfileInput){
		"static": func(in *ProfileInput) { in.Authorization = AuthStatic }, "manual": func(in *ProfileInput) { in.Authorization = AuthManual },
		"intune": func(in *ProfileInput) { in.Authorization = AuthIntune }, "http": func(in *ProfileInput) { in.AllowHTTP = true }, "3des": func(in *ProfileInput) { in.Allow3DES = true },
		"protocol": func(in *ProfileInput) { in.Protocol = "cmp" }, "key": func(in *ProfileInput) { in.KeyTypes = []string{"rsa-1024"} },
	} {
		in := ProfileInput{Name: name, CAID: w.ca, Settings: Settings{Protocol: ProtocolEST, ValidityDays: 30, Names: Names{DNS: []string{"*.example.test"}}}}
		change(&in)
		if _, _, err := w.s.CreateProfile(w.ctx, "admin", in); err == nil {
			t.Errorf("%s: the profile was accepted", name)
		}
	}
	p := w.estProfile("Fixed", nil)
	in := ProfileInput{Name: p.Name, Settings: p.Settings}
	in.Protocol = ProtocolSCEP
	if _, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in); err == nil {
		t.Fatal("the protocol of a profile was changed")
	}
	// The administrator switched the listener off.
	w.s.opts.ESTOrigin = ""
	p, err := w.s.Profile(w.ctx, p.ID)
	if err != nil || p.Status != "listener_needed" || p.URL != "" {
		t.Fatalf("profile without a listener = %+v, %v", p, err)
	}
	if _, _, err := w.s.CreateProfile(w.ctx, "admin", ProfileInput{Name: "Another", CAID: w.ca, Settings: p.Settings}); err == nil || !strings.Contains(err.Error(), "EST listener") {
		t.Fatalf("a profile without a listener: %v", err)
	}
	// A policy stored before EST existed is a SCEP profile and stays unchanged.
	old, _ := w.profile("Old", AuthStatic, nil)
	_, err = w.s.ca.DB.SQL().ExecContext(w.ctx, "UPDATE scep_profiles SET policy=json_remove(policy,'$.protocol') WHERE id=?", old.ID)
	w.ok(err)
	if again, err := w.s.Profile(w.ctx, old.ID); err != nil || store.JSONString(again.Settings) != store.JSONString(old.Settings) {
		t.Fatalf("a stored profile changed: %+v, %v", again.Settings, err)
	}
}

func TestESTInProduction(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 0, store.EnvProduction)
	p := w.estProfile("Production", nil)
	secret, _ := w.secret(p, 1, "device.example.test")
	d := w.estDevice(p, "device.example.test")
	d.want(d.enroll(secret), http.StatusForbidden, causeGrant)
	w.approveGrant(p.ID)
	granted, err := w.s.Grant(w.ctx, "admin", p.ID, 30)
	if err != nil || granted.Status != "active" {
		t.Fatalf("grant = %+v, %v", granted, err)
	}
	a := d.enroll(secret)
	if a.cert == nil {
		t.Fatalf("with a grant = %d %s", a.status, a.text)
	}
	d.use(a.cert)
	in := ProfileInput{Name: p.Name, Settings: p.Settings}
	in.MaxPerHour = p.MaxPerHour + 1
	if changed, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in); err != nil || changed.Status != "grant_needed" {
		t.Fatalf("a changed profile kept its grant: %+v, %v", changed, err)
	}
	d.want(d.reenroll(), http.StatusForbidden, causeGrant)
}

func TestCSRAttributes(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		types []string
		want  string
	}{
		{slices.Concat(keyTypes, curveTypes), ""},
		// The curve part of the example in RFC 7030, section 4.5.2.
		{[]string{"ecdsa-p384"}, "3014" + "301206072a8648ce3d0201310706052b81040022"},
		{[]string{"rsa-3072"}, "3013" + "301106092a864886f70d010101310402020c00"},
		{[]string{"rsa-2048", "rsa-4096"}, "300b" + "06092a864886f70d010101"},
		{[]string{"rsa-4096", "ecdsa-p256"}, "302a" + "301506072a8648ce3d0201310a06082a8648ce3d030107" + "301106092a864886f70d0101013104020210" + "00"},
	} {
		got, err := csrAttributes(test.types)
		if err != nil || hex.EncodeToString(got) != test.want {
			t.Errorf("%v = %x, %v, want %s", test.types, got, err, test.want)
		}
	}
}

// One profile can answer at the address without a label (RFC 7030 3.2.2). Only
// the way to it changes: secrets, names and refusals are those of its own
// address. Unknown, switched off or never chosen, the address answers as before.
func TestESTWithoutLabel(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 0, store.EnvLab)
	p := w.estProfile("Switches", nil)
	other := w.estProfile("Phones", nil)
	scep, _ := w.profile("SCEP", AuthOneTime, nil)
	bare := p
	bare.URL = w.s.ESTWithoutLabel()
	if bare.URL != w.s.opts.ESTOrigin+"/.well-known/est" {
		t.Fatalf("address without a label: %q", bare.URL)
	}
	if status, _, _ := w.estGet(bare, "cacerts"); status != http.StatusNotFound {
		t.Fatalf("before it is chosen: %d", status)
	}
	if err := w.s.SetWithoutLabel(w.ctx, "admin", scep.ID, true, ""); !errors.Is(err, ErrInput) {
		t.Fatalf("a SCEP profile: %v", err)
	}
	w.ok(w.s.SetWithoutLabel(w.ctx, "admin", p.ID, true, ""))
	if err := w.s.SetWithoutLabel(w.ctx, "admin", other.ID, true, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("a stale choice: %v", err)
	}
	status, header, body := w.estGet(bare, "cacerts")
	if status != http.StatusOK || pki.Fingerprint(w.pkcs7(header.Get("Content-Type"), body)[0]) != p.Fingerprint {
		t.Fatalf("cacerts without a label = %d", status)
	}
	for operation, want := range map[string]int{"fullcmc": 404, "serverkeygen": 404, "": 404, "simpleenroll": 405, "csrattrs": 204} {
		if status, _, _ := w.estGet(bare, operation); status != want {
			t.Errorf("GET %s without a label = %d, want %d", operation, status, want)
		}
	}
	secret, _ := w.secret(p, 2, "switch1.example.test")
	d := w.estDevice(bare, "switch1.example.test")
	d.want(d.enroll(strings.Repeat("A", 32)), http.StatusUnauthorized, causeChallenge)
	if a := d.enroll(secret); a.cert == nil || !slices.Equal(a.cert.DNSNames, []string{"switch1.example.test"}) {
		t.Fatalf("simpleenroll without a label = %d %s", a.status, a.text)
	}
	// Another profile takes it over; then none has it.
	w.ok(w.s.SetWithoutLabel(w.ctx, "admin", other.ID, true, p.ID))
	if n := w.count("SELECT count(*) FROM scep_profiles WHERE without_label=1"); n != 1 {
		t.Fatalf("%d profiles answer without a label", n)
	}
	if got, err := w.s.Profile(w.ctx, other.ID); err != nil || !got.WithoutLabel {
		t.Fatalf("the profile says so: %+v %v", got.WithoutLabel, err)
	}
	w.ok(w.s.SetWithoutLabel(w.ctx, "admin", other.ID, false, other.ID))
	if status, _, _ := w.estGet(bare, "cacerts"); status != http.StatusNotFound {
		t.Fatalf("after it was turned off: %d", status)
	}
	// A profile that is off answers there as at its own address: like none.
	w.ok(w.s.SetWithoutLabel(w.ctx, "admin", p.ID, true, ""))
	if _, err := w.s.db().ExecContext(w.ctx, `UPDATE scep_profiles SET enabled=0 WHERE id=?`, p.ID); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := w.estGet(bare, "cacerts"); status != http.StatusNotFound {
		t.Fatalf("a profile that is off: %d", status)
	}
	if n := w.count("SELECT count(*) FROM audit_log WHERE action='scep_profile.without_label_changed'"); n != 4 {
		t.Fatalf("%d audit events", n)
	}
}

// A profile that is off cannot take the address: the one that answers there
// would stop for nothing. Giving the address up is always possible.
func TestESTWithoutLabelNeedsAnActiveProfile(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 0, store.EnvLab)
	p, off := w.estProfile("Switches", nil), w.estProfile("Phones", nil)
	bare := p
	bare.URL = w.s.ESTWithoutLabel()
	w.ok(w.s.SetWithoutLabel(w.ctx, "admin", p.ID, true, ""))
	enabled := func(id string, on int) {
		t.Helper()
		if _, err := w.s.db().ExecContext(w.ctx, `UPDATE scep_profiles SET enabled=? WHERE id=?`, on, id); err != nil {
			t.Fatal(err)
		}
	}
	enabled(off.ID, 0)
	if err := w.s.SetWithoutLabel(w.ctx, "admin", off.ID, true, p.ID); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "Turn on") {
		t.Fatalf("a profile that is off took the address: %v", err)
	}
	if status, _, _ := w.estGet(bare, "cacerts"); status != http.StatusOK {
		t.Fatalf("the profile that has the address stopped answering: %d", status)
	}
	holder := func(want WithoutLabelProfile) {
		t.Helper()
		got, err := w.s.Profile(w.ctx, off.ID)
		w.ok(err)
		now, err := got.WithoutLabelNow()
		if err != nil || now == nil || *now != want {
			t.Fatalf("who has the address: %+v %v, want %+v", now, err, want)
		}
	}
	holder(WithoutLabelProfile{p.ID, "Switches", true})
	// The holder is switched off: it keeps the address, and the console can say
	// that nobody gets an answer there.
	enabled(p.ID, 0)
	holder(WithoutLabelProfile{p.ID, "Switches", false})
	// Another profile that cannot be read does not take the page of this one.
	if _, err := w.s.db().ExecContext(w.ctx, `UPDATE scep_profiles SET policy='[]' WHERE id=?`, p.ID); err != nil {
		t.Fatal(err)
	}
	holder(WithoutLabelProfile{p.ID, "Switches", false})
	enabled(off.ID, 1)
	w.ok(w.s.SetWithoutLabel(w.ctx, "admin", off.ID, true, p.ID))
	enabled(off.ID, 0)
	w.ok(w.s.SetWithoutLabel(w.ctx, "admin", off.ID, false, off.ID))
	if n := w.count("SELECT count(*) FROM scep_profiles WHERE without_label=1"); n != 0 {
		t.Fatalf("%d profiles have the address after it was given up", n)
	}
}
