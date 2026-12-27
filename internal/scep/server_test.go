package scep

import (
	"bytes"
	"context"
	"crypto"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	wire "github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type world struct {
	t    *testing.T
	ctx  context.Context
	clk  *clock.Fake
	s    *Server
	http *httptest.Server
	ca   string
	kek  []byte
}

func newWorld(t *testing.T, environment string, change func(*issuingca.Policy)) *world {
	t.Helper()
	return newWorldAt(t, 0, environment, change)
}

// newWorldAt starts some days ago. The CMS library signs with the wall clock
// and checks it against the certificates, so a test that moves the clock keeps
// today inside the validity of every certificate it signs with.
func newWorldAt(t *testing.T, days int, environment string, change func(*issuingca.Policy)) *world {
	t.Helper()
	ctx := context.Background()
	clk := clock.NewFake(clock.Real().Now().UTC().Truncate(time.Second).AddDate(0, 0, -days))
	path := filepath.Join(t.TempDir(), "scep.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	kek := make([]byte, vault.KeySize)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(1, kek)
	if err != nil {
		t.Fatal(err)
	}
	aud := audit.New(db, clk)
	ca := &issuingca.Authority{DB: db, Keys: &keystore.Keystore{Vault: v, Clock: clk}, Clock: clk, Audit: aud,
		Approvals: &approval.Service{DB: db, Clock: clk, Audit: aud}, PublicationOrigin: "http://pki.test.invalid"}
	w := &world{t: t, ctx: ctx, clk: clk, kek: bytes.Clone(kek)}
	ts := httptest.NewUnstartedServer(nil)
	t.Cleanup(ts.Close)
	s, err := New(ca, Options{Origin: "https://" + ts.Listener.Addr().String(), HTTPOrigin: "http://console.example.test:8443", IntuneNames: true, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = s
	ts.StartTLS()
	w.s, w.http = s, ts
	policy := issuingca.Policy{EKUTemplate: "tls_both", KeyUsages: []string{"digital_signature", "key_encipherment"}}
	if change != nil {
		change(&policy)
	}
	w.ca = w.root("SCEP Test CA", environment, policy)
	return w
}

func (w *world) root(name, environment string, policy issuingca.Policy) string {
	w.t.Helper()
	policy.SetDefaults(name)
	key, err := w.s.ca.PrepareCAKey(policy.KeyPolicy)
	w.ok(err)
	id := store.NewID("ca")
	w.ok(w.s.ca.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		if err := w.s.ca.CreateRoot(w.ctx, tx, store.CAProfile{ID: id, Name: name, Source: store.CASourceVernimp, Environment: environment, Created: w.clk.Now()}, policy); err != nil {
			return err
		}
		return w.s.ca.ActivateRoot(w.ctx, tx, id, key)
	}))
	return id
}

func (w *world) ok(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) profile(name, auth string, change func(*ProfileInput)) (Profile, string) {
	w.t.Helper()
	in := ProfileInput{Name: name, CAID: w.ca, Settings: Settings{Authorization: auth, ValidityDays: 30, AllowRenewal: true, RenewalDays: 10,
		Names: Names{DNS: []string{"*.example.test"}, CommonNames: []string{"Printer *"}, Subject: map[string][]string{"O": {"Example"}}}}}
	if change != nil {
		change(&in)
	}
	p, secret, err := w.s.CreateProfile(w.ctx, "admin", in)
	w.ok(err)
	return p, string(secret.Reveal())
}

func (w *world) count(query string, args ...any) int {
	w.t.Helper()
	var n int
	w.ok(w.s.db().QueryRowContext(w.ctx, query, args...).Scan(&n))
	return n
}

// Device keys are made once per slot. Tests only need them to differ.
var deviceKeys sync.Map

func deviceKey(t *testing.T, slot int) *rsa.PrivateKey {
	t.Helper()
	made, _ := deviceKeys.LoadOrStore(slot, sync.OnceValue(func() *rsa.PrivateKey {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		return key
	}))
	return made.(func() *rsa.PrivateKey)()
}

type client struct {
	w         *world
	profile   Profile
	ra        []*x509.Certificate
	key       *rsa.PrivateKey
	template  x509.CertificateRequest
	challenge string
	id        string
	signer    *x509.Certificate
	signerKey crypto.Signer
}

func (w *world) device(p Profile, slot int, challenge string, names ...string) *client {
	w.t.Helper()
	d := &client{w: w, profile: p, key: deviceKey(w.t, slot), challenge: challenge, id: "txn-" + names[0]}
	d.template = x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names}
	d.self()
	d.ra = w.caCerts(p)
	return d
}

// self gives the device a self-signed certificate for its current key.
func (d *client) self() {
	d.w.t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "device"}, NotBefore: d.w.clk.Now().AddDate(-2, 0, 0), NotAfter: d.w.clk.Now().AddDate(2, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	der, err := x509.CreateCertificate(rand.Reader, template, template, d.key.Public(), d.key)
	d.w.ok(err)
	d.signer, err = x509.ParseCertificate(der)
	d.w.ok(err)
	d.signerKey = d.key
}

func (w *world) get(p Profile, query string) (int, string, []byte) {
	w.t.Helper()
	resp, err := w.http.Client().Get(p.URL + "?" + query)
	w.ok(err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	w.ok(err)
	return resp.StatusCode, resp.Header.Get("Content-Type"), body
}

func (w *world) post(address string, body []byte) (int, []byte) {
	w.t.Helper()
	resp, err := w.http.Client().Post(address+"/pkiclient.exe?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(body))
	w.ok(err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	w.ok(err)
	return resp.StatusCode, data
}

func (w *world) caCerts(p Profile) []*x509.Certificate {
	w.t.Helper()
	status, kind, body := w.get(p, "operation=GetCACert&message=ca")
	if status != http.StatusOK || kind != "application/x-x509-ca-ra-cert" {
		w.t.Fatalf("GetCACert = %d %s", status, kind)
	}
	certs, err := wire.CACerts(body)
	w.ok(err)
	return certs
}

func (d *client) csr() []byte {
	d.w.t.Helper()
	der, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{CertificateRequest: d.template, ChallengePassword: d.challenge}, d.key)
	d.w.ok(err)
	return der
}

type wrapping struct {
	recipient *x509.Certificate
	digest    asn1.ObjectIdentifier
	content   []byte // replaces the encrypted envelope
}

func (d *client) message(kind wire.MessageType, plain []byte, how wrapping) []byte {
	d.w.t.Helper()
	d.w.ok(configure())
	if how.recipient == nil {
		how.recipient = d.ra[0]
	}
	if how.digest == nil {
		how.digest = pkcs7.OIDDigestAlgorithmSHA256
	}
	content := how.content
	if content == nil {
		var err error
		content, err = pkcs7.Encrypt(plain, []*x509.Certificate{how.recipient})
		d.w.ok(err)
	}
	signed, err := pkcs7.NewSignedData(content)
	d.w.ok(err)
	signed.SetDigestAlgorithm(how.digest)
	d.w.ok(signed.AddSigner(d.signer, d.signerKey, pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{
		{Type: oidTransactionID, Value: d.id}, {Type: oidMessageType, Value: string(kind)}, {Type: oidSenderNonce, Value: []byte("0123456789abcdef")},
	}}))
	raw, err := signed.Finish()
	d.w.ok(err)
	return raw
}

type answer struct {
	status wire.PKIStatus
	info   wire.FailInfo
	cert   *x509.Certificate
}

// String avoids the names of the library, which panic for an empty code.
func (a answer) String() string {
	return "status " + string(a.status) + ", failure " + string(a.info)
}

func (d *client) read(raw []byte) answer {
	d.w.t.Helper()
	msg, err := wire.ParsePKIMessage(raw)
	if err != nil {
		d.w.t.Fatalf("reply: %v", err)
	}
	cms, err := pkcs7.Parse(raw)
	d.w.ok(err)
	if signer := cms.GetOnlySigner(); signer == nil || !signer.Equal(d.ra[0]) {
		d.w.t.Fatal("the reply is not signed by the registration authority the device knows")
	}
	if string(msg.TransactionID) != d.id || string(msg.RecipientNonce) != "0123456789abcdef" {
		d.w.t.Fatal("the reply belongs to another request")
	}
	a := answer{status: msg.PKIStatus, info: msg.FailInfo}
	if a.status == wire.SUCCESS {
		d.w.ok(msg.DecryptPKIEnvelope(d.signer, d.signerKey))
		a.cert = msg.Certificate
	}
	return a
}

func (d *client) send(raw []byte) answer {
	d.w.t.Helper()
	status, body := d.w.post(d.profile.URL, raw)
	if status != http.StatusOK {
		d.w.t.Fatalf("PKIOperation = %d %s", status, body)
	}
	return d.read(body)
}

func (d *client) enroll() answer { return d.send(d.message(wire.PKCSReq, d.csr(), wrapping{})) }

func (d *client) wantRefusal(a answer, info wire.FailInfo, cause string) {
	d.w.t.Helper()
	if a.status != wire.FAILURE || a.info != info {
		d.w.t.Fatalf("answer = %v, want a refusal with %s", a, string(info))
	}
	var stored string
	if err := d.w.s.db().QueryRowContext(d.w.ctx, "SELECT cause FROM scep_requests WHERE profile_id=? AND state IN ('refused','denied') ORDER BY rowid DESC LIMIT 1", d.profile.ID).Scan(&stored); err != nil || earlyCode(stored) != cause {
		d.w.t.Fatalf("recorded cause = %q, %v, want %q", stored, err, cause)
	}
}

func TestStaticChallengeEnrollment(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, challenge := w.profile("Printers", AuthStatic, nil)
	if p.Status != "active" || p.URL != w.s.opts.Origin+"/scep/"+p.ID || p.HTTPURL != "" || len(challenge) != 32 || p.Fingerprint == "" {
		t.Fatalf("profile = %+v", p)
	}
	status, _, caps := w.get(p, "operation=GetCACaps")
	for _, want := range []string{"AES", "POSTPKIOperation", "SCEPStandard", "SHA-256", "Renewal"} {
		if status != http.StatusOK || !slices.Contains(strings.Fields(string(caps)), want) {
			t.Fatalf("GetCACaps = %d %q", status, caps)
		}
	}
	d := w.device(p, 1, challenge, "printer1.example.test")
	d.template.Subject.Organization = []string{"Example"}
	if len(d.ra) != 2 || d.ra[0].IsCA || !d.ra[1].IsCA || d.ra[0].CheckSignatureFrom(d.ra[1]) != nil {
		t.Fatal("GetCACert must return the registration authority and its CA")
	}
	a := d.enroll()
	if a.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", a)
	}
	c := a.cert
	if c.CheckSignatureFrom(d.ra[1]) != nil || !d.key.PublicKey.Equal(c.PublicKey) || !slices.Equal(c.DNSNames, []string{"printer1.example.test"}) ||
		c.Subject.CommonName != "printer1.example.test" || !slices.Equal(c.Subject.Organization, []string{"Example"}) || c.IsCA ||
		c.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment || len(c.ExtKeyUsage) != 2 ||
		c.NotAfter.Sub(c.NotBefore) != 30*24*time.Hour {
		t.Fatalf("certificate = %+v", c)
	}
	// A repetition, by POST or GET, returns the same certificate.
	raw := d.message(wire.PKCSReq, d.csr(), wrapping{})
	if again := d.send(raw); again.cert == nil || !again.cert.Equal(c) {
		t.Fatal("a repeated request was issued again")
	}
	code, _, body := w.get(p, "operation=PKIOperation&message="+url.QueryEscape(base64.StdEncoding.EncodeToString(raw)))
	if code != http.StatusOK {
		t.Fatalf("GET PKIOperation = %d", code)
	}
	if again := d.read(body); again.cert == nil || !again.cert.Equal(c) {
		t.Fatal("GET returned another certificate")
	}
	if n := w.count("SELECT count(*) FROM versions"); n != 1 {
		t.Fatalf("%d versions", n)
	}
	list, err := w.s.Requests(w.ctx, p.ID)
	if err != nil || len(list) != 1 || list[0].State != stateIssued || list[0].CertificateID == "" || !slices.Equal(list[0].Names, []string{"printer1.example.test"}) {
		t.Fatalf("history = %+v, %v", list, err)
	}
	// Neither the challenge nor the request is stored in readable form.
	var dump bytes.Buffer
	rows, err := w.s.db().QueryContext(w.ctx, "SELECT policy FROM scep_profiles UNION ALL SELECT COALESCE(material,'')||identity FROM scep_requests UNION ALL SELECT detail FROM audit_log")
	w.ok(err)
	defer rows.Close()
	for rows.Next() {
		var text string
		w.ok(rows.Scan(&text))
		dump.WriteString(text)
	}
	if strings.Contains(dump.String(), challenge) {
		t.Fatal("the challenge is stored in the clear")
	}
}

func TestRefusedRequestsNameTheCause(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, challenge := w.profile("Strict", AuthStatic, func(in *ProfileInput) { in.KeyTypes = []string{"rsa-2048"} })
	for _, test := range []struct {
		name   string
		change func(*client)
		info   wire.FailInfo
		cause  string
	}{
		{"wrong challenge", func(d *client) { d.challenge = strings.Repeat("A", 32) }, wire.BadRequest, causeChallenge},
		{"no challenge", func(d *client) { d.challenge = "" }, wire.BadRequest, causeChallenge},
		{"other domain", func(d *client) { d.template.DNSNames = []string{"host.example.invalid"} }, wire.BadRequest, causeName},
		{"extra name", func(d *client) { d.template.DNSNames = append(d.template.DNSNames, "example.test") }, wire.BadRequest, causeName},
		{"other common name", func(d *client) { d.template.Subject.CommonName = "admin" }, wire.BadRequest, causeName},
		{"wildcard", func(d *client) { d.template.DNSNames = []string{"*.example.test"} }, wire.BadRequest, causeSAN},
		{"address", func(d *client) { d.template.IPAddresses = []net.IP{net.IPv4(192, 0, 2, 1)} }, wire.BadRequest, causeName},
		{"email", func(d *client) { d.template.EmailAddresses = []string{"user@example.test"} }, wire.BadRequest, causeName},
		{"organization", func(d *client) { d.template.Subject.Organization = []string{"Another"} }, wire.BadRequest, "subject:O"},
		{"unknown subject field", func(d *client) {
			d.template.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 12}, Value: "Director"}}
		}, wire.BadRequest, causeSubjectField},
		{"Cisco name", func(d *client) {
			d.template.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 2}, Value: "router.example.test"}}
		}, wire.BadRequest, "subject:UNSTRUCTUREDNAME"},
		{"malformed email address", func(d *client) {
			d.template.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: "a@example.invalid@example.test"}}
		}, wire.BadRequest, causeSubject},
		{"no name", func(d *client) { d.template = x509.CertificateRequest{} }, wire.BadRequest, causeNoName},
		{"CA", func(d *client) {
			d.template.ExtraExtensions = []pkix.Extension{{Id: oidBasicConstraints, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}}}
		}, wire.BadRequest, causeCA},
		{"CA after a path length", func(d *client) {
			d.template.ExtraExtensions = []pkix.Extension{{Id: oidBasicConstraints, Critical: true, Value: []byte{0x30, 0x06, 0x02, 0x01, 0x00, 0x01, 0x01, 0xff}}}
		}, wire.BadRequest, causeCA},
	} {
		d := w.device(p, 1, challenge, "device.example.test")
		test.change(d)
		t.Log(test.name)
		d.wantRefusal(d.enroll(), test.info, test.cause)
	}
	large, secret := w.profile("Large keys", AuthStatic, func(in *ProfileInput) { in.KeyTypes = []string{"rsa-3072"} })
	small := w.device(large, 1, secret, "device.example.test")
	small.wantRefusal(small.enroll(), wire.BadAlg, causeKeyType)
	d := w.device(p, 1, challenge, "device.example.test")
	d.wantRefusal(d.send(d.message(wire.RenewalReq, d.csr(), wrapping{})), wire.BadCertID, causeUnknownSigner)
	d.wantRefusal(d.send(d.message(wire.GetCRL, nil, wrapping{})), wire.BadRequest, causeOperation)
	if n := w.count("SELECT count(*) FROM versions"); n != 0 {
		t.Fatalf("%d certificates were issued for refused requests", n)
	}
	// The same transaction succeeds once the device is corrected.
	if a := d.enroll(); a.status != wire.SUCCESS {
		t.Fatalf("corrected request = %+v", a)
	}
}

// The extensions are those of a Windows computer that Intune manages. Its basic
// constraints hold only a path length, which does not ask for a CA. It signs the
// message with a temporary key, and collects a late certificate with that one.
func TestARequestOfAWindowsComputer(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, _ := w.profile("Windows", AuthManual, nil)
	d := w.device(p, 1, "", "device.example.test")
	temporary := w.device(p, 2, "", "device.example.test")
	d.signer, d.signerKey = temporary.signer, temporary.signerKey
	d.template.ExtraExtensions = []pkix.Extension{
		{Id: oidKeyUsage, Critical: true, Value: []byte{0x03, 0x02, 0x05, 0xa0}},
		{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: []byte{0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02}},
		{Id: oidBasicConstraints, Critical: true, Value: []byte{0x30, 0x03, 0x02, 0x01, 0x00}},
	}
	if a, b := d.enroll(), d.poll(); a.status != wire.PENDING || b.status != wire.PENDING {
		t.Fatalf("request = %v, poll %v", a, b)
	}
	// It restarts and makes another temporary key.
	temporary = w.device(p, 4, "", "device.example.test")
	d.signer, d.signerKey = temporary.signer, temporary.signerKey
	if a, b := d.enroll(), d.poll(); a.status != wire.PENDING || b.status != wire.PENDING {
		t.Fatalf("repeated with another temporary key = %v, poll %v", a, b)
	}
	list, err := w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	if len(list) != 1 {
		t.Fatalf("%d requests", len(list))
	}
	w.ok(w.s.Approve(w.ctx, "admin", p.ID, list[0].ID))
	a := d.poll()
	if a.cert == nil || a.cert.IsCA || !d.key.PublicKey.Equal(a.cert.PublicKey) {
		t.Fatalf("poll after the approval = %v", a)
	}
	if b := d.enroll(); b.cert == nil || !b.cert.Equal(a.cert) {
		t.Fatalf("the repeated request = %v", b)
	}
	if thief := w.device(p, 3, "", "device.example.test").poll(); thief.status != wire.FAILURE || thief.info != wire.BadCertID {
		t.Fatalf("poll with a key of somebody else = %v", thief)
	}
}

func TestHostileMessages(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, func(p *issuingca.Policy) { p.KeyPolicy = pki.RSA3072 })
	p, challenge := w.profile("Hostile", AuthStatic, nil)
	d := w.device(p, 1, challenge, "device.example.test")
	valid := d.message(wire.PKCSReq, d.csr(), wrapping{})
	for name, body := range map[string][]byte{
		"empty": nil, "text": []byte("hello"), "truncated": valid[:len(valid)/2], "indefinite": bytes.Repeat([]byte{0x30, 0x80}, 1000),
		"not signed": d.csr(),
	} {
		if status, _ := w.post(p.URL, body); status != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d", name, status)
		}
	}
	if status, _ := w.post(p.URL, make([]byte, maxMessage+1)); status != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: HTTP %d", status)
	}
	if status, _, _ := w.get(p, "operation=PKIOperation&message="+strings.Repeat("A", maxQuery)); status != http.StatusRequestURITooLong {
		t.Errorf("oversized query: HTTP %d", status)
	}
	// One flipped bit in the signature.
	broken := slices.Clone(valid)
	broken[len(broken)-20] ^= 1
	d.wantRefusal(d.send(broken), wire.BadMessageCheck, causeSignature)
	d.wantRefusal(d.send(d.message(wire.PKCSReq, d.csr(), wrapping{recipient: d.ra[1]})), wire.BadMessageCheck, causeEnvelope)
	d.wantRefusal(d.send(d.message(wire.PKCSReq, d.csr(), wrapping{recipient: d.signer})), wire.BadMessageCheck, causeEnvelope)
	d.wantRefusal(d.send(d.message(wire.PKCSReq, nil, wrapping{content: []byte("not an envelope")})), wire.BadMessageCheck, causeEnvelope)
	d.wantRefusal(d.send(d.message(wire.PKCSReq, []byte("not a request"), wrapping{})), wire.BadRequest, causeCSR)
	// The CSR alone proves that the device holds the key it names.
	unproven := d.csr()
	unproven[len(unproven)-1] ^= 1
	d.wantRefusal(d.send(d.message(wire.PKCSReq, unproven, wrapping{})), wire.BadMessageCheck, causeSignature)
	d.wantRefusal(d.send(d.message(wire.PKCSReq, d.csr(), wrapping{digest: pkcs7.OIDDigestAlgorithmSHA1})), wire.BadAlg, causeAlgorithm)
	// Every damaged ciphertext gives the same answer: no padding oracle.
	envelope, err := pkcs7.Encrypt(d.csr(), []*x509.Certificate{d.ra[0]})
	w.ok(err)
	for _, at := range []int{len(envelope) - 1, len(envelope) - 17, len(envelope) / 2} {
		damaged := slices.Clone(envelope)
		damaged[at] ^= 0x55
		a := d.send(d.message(wire.PKCSReq, nil, wrapping{content: damaged}))
		if a.status != wire.FAILURE || (a.info != wire.BadMessageCheck && a.info != wire.BadRequest) {
			t.Fatalf("damaged envelope = %+v", a)
		}
	}
	if n := w.count("SELECT count(*) FROM versions"); n != 0 {
		t.Fatal("a hostile message was answered with a certificate")
	}
}

// tripleDES encrypts a request the way devices without AES do.
func tripleDES(t *testing.T, plain []byte, to *x509.Certificate) []byte {
	t.Helper()
	key, iv := make([]byte, 24), make([]byte, des.BlockSize)
	_, _ = rand.Read(key)
	_, _ = rand.Read(iv)
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	n := des.BlockSize - len(plain)%des.BlockSize
	sealed := append(slices.Clone(plain), bytes.Repeat([]byte{byte(n)}, n)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(sealed, sealed)
	wrapped, err := rsa.EncryptPKCS1v15(rand.Reader, to.PublicKey.(*rsa.PublicKey), key)
	if err != nil {
		t.Fatal(err)
	}
	type recipient struct {
		Version int
		Issuer  struct {
			Name   asn1.RawValue
			Serial *big.Int
		}
		Algorithm pkix.AlgorithmIdentifier
		Key       []byte
	}
	type encrypted struct {
		Type      asn1.ObjectIdentifier
		Algorithm pkix.AlgorithmIdentifier
		Content   asn1.RawValue
	}
	r := recipient{Algorithm: pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmRSA, Parameters: asn1.NullRawValue}, Key: wrapped}
	r.Issuer.Name, r.Issuer.Serial = asn1.RawValue{FullBytes: to.RawIssuer}, to.SerialNumber
	ivDER, err := asn1.Marshal(iv)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := asn1.Marshal(struct {
		Version    int
		Recipients []recipient `asn1:"set"`
		Content    encrypted
	}{0, []recipient{r}, encrypted{pkcs7.OIDData, pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmDESEDE3CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
		asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: sealed}}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{pkcs7.OIDEnvelopedData, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTripleDESOnlyWhereAccepted(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	strict, secret := w.profile("New devices", AuthStatic, nil)
	d := w.device(strict, 0, secret, "printer.example.test")
	d.wantRefusal(d.send(d.message(wire.PKCSReq, nil, wrapping{content: tripleDES(t, d.csr(), d.ra[0])})), wire.BadAlg, causeTripleDES)

	old, secret := w.profile("Old devices", AuthStatic, func(in *ProfileInput) { in.Allow3DES = true })
	for p, want := range map[*Profile]bool{&strict: false, &old: true} {
		if _, _, caps := w.get(*p, "operation=GetCACaps"); slices.Contains(strings.Fields(string(caps)), "DES3") != want {
			t.Fatalf("%s announces %q", p.Name, caps)
		}
	}
	d = w.device(old, 1, secret, "printer.example.test")
	envelope := tripleDES(t, d.csr(), d.ra[0])
	// The rest stays as strict as it is elsewhere.
	d.wantRefusal(d.send(d.message(wire.PKCSReq, nil, wrapping{content: envelope, digest: pkcs7.OIDDigestAlgorithmSHA1})), wire.BadAlg, causeAlgorithm)
	d.wantRefusal(d.send(d.message(wire.PKCSReq, nil, wrapping{content: tripleDES(t, d.csr(), d.signer)})), wire.BadMessageCheck, causeEnvelope)
	for _, at := range []int{len(envelope) - 1, len(envelope) - 9, len(envelope) / 2} {
		damaged := slices.Clone(envelope)
		damaged[at] ^= 0x55
		if a := d.send(d.message(wire.PKCSReq, nil, wrapping{content: damaged})); a.status != wire.FAILURE || (a.info != wire.BadMessageCheck && a.info != wire.BadRequest) {
			t.Fatalf("damaged envelope = %+v", a)
		}
	}
	if a := d.send(d.message(wire.PKCSReq, nil, wrapping{content: envelope})); a.status != wire.SUCCESS {
		t.Fatalf("a device with 3DES got %+v", a)
	}
	// A device with AES is still served by the same profile.
	d = w.device(old, 2, secret, "other.example.test")
	if a := d.send(d.message(wire.PKCSReq, d.csr(), wrapping{})); a.status != wire.SUCCESS {
		t.Fatalf("a device with AES got %+v", a)
	}
}

func TestOneTimeChallenge(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, none := w.profile("One time", AuthOneTime, nil)
	if none != "" {
		t.Fatal("a one-time profile has no static challenge")
	}
	create := func(life time.Duration, names ...string) (Challenge, string) {
		c, secret, err := w.s.CreateChallenge(w.ctx, "admin", p.ID, names, 0, life)
		w.ok(err)
		return c, string(secret.Reveal())
	}
	if _, _, err := w.s.CreateChallenge(w.ctx, "admin", p.ID, nil, 0, 0); !errors.Is(err, ErrInput) {
		t.Fatalf("a challenge without a name: %v", err)
	}
	_, value := create(0, "a.example.test")
	other := w.device(p, 1, value, "b.example.test")
	other.wantRefusal(other.enroll(), wire.BadRequest, causeChallengeName)
	// A refused request leaves the challenge for its owner.
	d := w.device(p, 2, value, "a.example.test")
	first := d.enroll()
	if first.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", first)
	}
	if again := d.enroll(); again.cert == nil || !again.cert.Equal(first.cert) {
		t.Fatal("the retry was not idempotent")
	}
	replay := w.device(p, 3, value, "a.example.test")
	replay.id = "another transaction"
	replay.wantRefusal(replay.enroll(), wire.BadRequest, causeChallengeUsed)
	c, value := create(time.Hour, "c.example.test")
	w.ok(w.s.RevokeChallenge(w.ctx, "admin", p.ID, c.ID))
	late := w.device(p, 3, value, "c.example.test")
	late.wantRefusal(late.enroll(), wire.BadRequest, causeChallengeUsed)
	_, late.challenge = create(time.Hour, "c.example.test")
	w.clk.Advance(time.Hour)
	late.wantRefusal(late.enroll(), wire.BadRequest, causeChallengeUsed)
	list, err := w.s.Challenges(w.ctx, p.ID)
	if err != nil || len(list) != 3 {
		t.Fatalf("challenges = %+v, %v", list, err)
	}
	var states []string
	for _, c := range list {
		states = append(states, c.State)
	}
	slices.Sort(states)
	if !slices.Equal(states, []string{"expired", "revoked", "used"}) {
		t.Fatalf("states = %v", states)
	}
}

func TestConcurrentRetriesIssueOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, challenge := w.profile("Retries", AuthStatic, nil)
	d := w.device(p, 1, challenge, "busy.example.test")
	raw := d.message(wire.PKCSReq, d.csr(), wrapping{})
	var group sync.WaitGroup
	for range 6 {
		group.Go(func() {
			if status, _ := w.post(p.URL, raw); status != http.StatusOK && status != http.StatusServiceUnavailable {
				t.Errorf("HTTP %d", status)
			}
		})
	}
	group.Wait()
	if n := w.count("SELECT count(*) FROM versions"); n != 1 {
		t.Fatalf("%d certificates for one request", n)
	}
	thief := w.device(p, 2, challenge, "other.example.test")
	thief.id = d.id
	thief.wantRefusal(thief.enroll(), wire.BadRequest, causeTransaction)
}

func TestClosedProfilesLookUnknown(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, challenge := w.profile("Closed", AuthStatic, nil)
	d := w.device(p, 1, challenge, "device.example.test")
	raw := d.message(wire.PKCSReq, d.csr(), wrapping{})
	off := false
	in := ProfileInput{Name: p.Name, Enabled: &off, Settings: p.Settings}
	if _, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in); err != nil {
		t.Fatal(err)
	}
	unknown, body := w.post(w.s.opts.Origin+"/scep/scp_unknown", raw)
	status, closed := w.post(p.URL, raw)
	if status != http.StatusNotFound || status != unknown || !bytes.Equal(body, closed) {
		t.Fatalf("closed %d %q, unknown %d %q", status, closed, unknown, body)
	}
	if status, _, _ := w.get(p, "operation=GetCACert"); status != http.StatusNotFound {
		t.Fatalf("GetCACert of a disabled profile = %d", status)
	}
	if n := w.count("SELECT count(*) FROM scep_requests"); n != 0 {
		t.Fatal("a disabled profile recorded a request")
	}
}

// approveGrant approves the enrollment grant as the preview names it.
func (w *world) approveGrant(id string) {
	w.t.Helper()
	sc, err := w.s.GrantScope(w.ctx, w.s.ca.DB.SQL(), id)
	w.ok(err)
	_, err = w.s.ca.Approvals.Create(w.ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, Action: approval.ActionSCEPGrant, Objects: sc.Named()})
	w.ok(err)
}

func TestProductionNeedsAGrantForThisProfile(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvProduction, nil)
	p, challenge := w.profile("Production", AuthStatic, nil)
	other, _ := w.profile("Other", AuthStatic, nil)
	if p.Status != "grant_needed" || w.count("SELECT count(*) FROM scep_credentials WHERE kind='ra'") != 0 {
		t.Fatalf("a production CA signed before the approval: %+v", p)
	}
	if status, _, _ := w.get(p, "operation=GetCACert"); status != http.StatusNotFound {
		t.Fatalf("GetCACert before the grant = %d", status)
	}
	approve := func(id string) { w.approveGrant(id) }
	approve(other.ID)
	if _, err := w.s.Grant(w.ctx, "admin", p.ID, 30); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("a grant under the approval of another profile: %v", err)
	}
	approve(p.ID)
	if _, err := w.s.Grant(w.ctx, "admin", p.ID, 91); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("a grant of 91 days under an approval that does not name them: %v", err)
	}
	p, err := w.s.Grant(w.ctx, "admin", p.ID, 30)
	if err != nil || p.Status != "active" || p.GrantExpiresAt.Sub(w.clk.Now()) != 30*24*time.Hour {
		t.Fatalf("grant = %+v, %v", p, err)
	}
	if _, err := w.s.Grant(w.ctx, "admin", p.ID, 30); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("a spent approval opened a second grant: %v", err)
	}
	d := w.device(p, 1, challenge, "device.example.test")
	if a := d.enroll(); a.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", a)
	}
	if n := w.count("SELECT count(*) FROM audit_log WHERE action='approval.used' AND object_id=? AND actor=?", p.GrantID, "scep:"+p.ID); n != 1 {
		t.Fatalf("%d issuances are recorded against the grant", n)
	}
	// Changing the reviewed settings ends the grant. The name does not.
	in := ProfileInput{Name: "Renamed", Settings: p.Settings}
	p, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	if err != nil || p.Status != "active" {
		t.Fatalf("rename = %+v, %v", p, err)
	}
	in.Names.DNS = append(in.Names.DNS, "*.staging.example.test")
	p, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	if err != nil || p.Status != "grant_needed" || p.GrantState != approval.StateRevoked {
		t.Fatalf("policy change = %+v, %v", p, err)
	}
	// So does accepting 3DES, and no longer accepting it.
	for _, in.Allow3DES = range []bool{true, false} {
		approve(p.ID)
		if granted, err := w.s.Grant(w.ctx, "admin", p.ID, 30); err != nil || granted.Status != "active" {
			t.Fatalf("grant again = %+v, %v", granted, err)
		}
		p, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
		if err != nil || p.Allow3DES != in.Allow3DES || p.GrantState != approval.StateRevoked {
			t.Fatalf("3DES %t = %+v, %v", in.Allow3DES, p, err)
		}
	}
	d2 := w.device(p, 2, challenge, "second.example.test")
	d2.wantRefusal(d2.enroll(), wire.BadRequest, causeGrant)
	if a := d.enroll(); a.status != wire.SUCCESS {
		t.Fatal("an issued certificate must stay available to its device")
	}
}

func TestLimitsStopFurtherIssuance(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, challenge := w.profile("Limited", AuthStatic, func(in *ProfileInput) { in.MaxPerHour = 1 })
	if a := w.device(p, 1, challenge, "one.example.test").enroll(); a.status != wire.SUCCESS {
		t.Fatalf("first = %+v", a)
	}
	d := w.device(p, 2, challenge, "two.example.test")
	d.wantRefusal(d.enroll(), wire.BadRequest, causeLimit)
	w.clk.Advance(time.Hour)
	d.self()
	if a := d.enroll(); a.status != wire.SUCCESS {
		t.Fatalf("after an hour = %+v", a)
	}
	limited := 0
	for range 80 {
		if status, _, _ := w.get(p, "operation=GetCACaps"); status == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited == 0 {
		t.Fatal("one source was never slowed down")
	}
}

// earlyCode drops the day from an early renewal. TestEarlyRenewalIsToldApartFromAWrongClock checks it.
func earlyCode(cause string) string {
	if causeKind(cause) == causeTooEarly {
		return causeTooEarly
	}
	return cause
}
