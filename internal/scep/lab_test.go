package scep

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func selfSigned(t *testing.T, key crypto.Signer, now time.Time, name string, ip net.IP) *x509.Certificate {
	t.Helper()
	serial, err := pki.RandomSerial()
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: messageUsage, BasicConstraintsValid: true,
	}
	if ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func loopback(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	t.Cleanup(s.Close)
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	cert := selfSigned(t, key, clock.Real().Now(), "loopback", s.Listener.Addr().(*net.TCPAddr).IP)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}}}
	s.StartTLS()
	s.Client().Timeout = 10 * time.Second
	return s
}

func exchange(t *testing.T, s *httptest.Server, method, query, media string, body []byte, status int, wantType string) []byte {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, s.URL+Path+"?"+query, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if media != "" {
		r.Header.Set("Content-Type", media)
	}
	res, err := s.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != status || res.Header.Get("Content-Type") != wantType || res.Header.Get("Cache-Control") != "no-store" ||
		res.StatusCode != http.StatusOK && len(data) > 0 {
		t.Fatalf("got HTTP %d type %q (%d bytes), want %d %q", res.StatusCode, res.Header.Get("Content-Type"), len(data), status, wantType)
	}
	return data
}

func post(t *testing.T, s *httptest.Server, body []byte, status int) []byte {
	t.Helper()
	wantType := ""
	if status == 200 {
		wantType = pkiType
	}
	return exchange(t, s, "POST", "operation=PKIOperation", pkiType, body, status, wantType)
}

type fixture struct {
	lab        Lab
	clock      *clock.Fake
	server     *httptest.Server
	ca, signer *x509.Certificate
	client     crypto.Signer
	csr, raw   []byte
	pin        Pin
}

func prepare(t *testing.T, name string) *fixture {
	t.Helper()
	clk := clock.NewFake(clock.Real().Now())
	l, err := NewLab(clk)
	if err != nil {
		t.Fatal(err)
	}
	s := loopback(t, l)
	caps := exchange(t, s, "GET", "operation=GetCACaps", "", nil, 200, "text/plain")
	if string(caps) != "AES\r\nPOSTPKIOperation\r\nSHA-256\r\n" {
		t.Fatal("unexpected capabilities")
	}
	der := exchange(t, s, "GET", "operation=GetCACert", "", nil, 200, "application/x-x509-ca-cert")
	ca, err := x509.ParseCertificate(der)
	if err != nil || pki.Fingerprint(ca) != l.Fingerprint() || ca.CheckSignatureFrom(ca) != nil || !ca.IsCA ||
		ca.KeyUsage&messageUsage != messageUsage || !ca.MaxPathLenZero {
		t.Fatal("invalid CA or fingerprint")
	}
	client, err := pki.GenerateKey(pki.RSA3072)
	if err != nil {
		t.Fatal(err)
	}
	signer := selfSigned(t, client, clk.Now(), name, nil)
	csr, err := pki.NewCSR(client, []string{name})
	if err != nil {
		t.Fatal(err)
	}
	raw, pin, err := Prepare(ca, signer, client, csr)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{l, clk, s, ca, signer, client, csr, raw, pin}
}

func (f *fixture) approve(t *testing.T) {
	t.Helper()
	if err := f.lab.Approve(f.pin, sha256.Sum256(f.csr)); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) parseReply(t *testing.T, data []byte) *wire.PKIMessage {
	t.Helper()
	req, err := wire.ParsePKIMessage(f.raw)
	if err != nil {
		t.Fatal("bad request signature")
	}
	reply, err := wire.ParsePKIMessage(data, wire.WithCACerts([]*x509.Certificate{f.ca}))
	if err != nil || reply.MessageType != wire.CertRep || reply.TransactionID != req.TransactionID ||
		!bytes.Equal(reply.RecipientNonce, req.SenderNonce) {
		t.Fatal("invalid or uncorrelated CA response")
	}
	cms, err := pkcs7.Parse(data)
	if err != nil || len(cms.Signers) != 1 || !cms.Signers[0].DigestAlgorithm.Algorithm.Equal(pkcs7.OIDDigestAlgorithmSHA256) {
		t.Fatal("wrong response digest")
	}
	return reply
}

const device = "device.scep.test"

func TestLoopbackEnrollment(t *testing.T) {
	f := prepare(t, device)
	profile := machineProfile()
	if _, err := profile.ReviewCSR("other.scep.test", f.csr); err == nil {
		t.Fatal("profile accepted for another machine")
	}
	digest, err := profile.ReviewCSR(device, f.csr)
	if err != nil {
		t.Fatal(err)
	}
	post(t, f.server, f.raw, 403) // Profile review alone cannot authorize issuance.
	// Even a second eligible CSR for the same machine cannot authorize this pin.
	otherKey, err := pki.GenerateKey(profile.KeyType)
	if err != nil {
		t.Fatal(err)
	}
	otherCSR, err := pki.NewCSR(otherKey, profile.DNSNames)
	if err != nil {
		t.Fatal(err)
	}
	otherDigest, err := profile.ReviewCSR(device, otherCSR)
	if err != nil || f.lab.Approve(f.pin, otherDigest) == nil {
		t.Fatal("expected an eligible but independently bound CSR")
	}
	if f.lab.Approve(Pin{}, sha256.Sum256(f.csr)) == nil || f.lab.Approve(f.pin, sha256.Sum256(nil)) == nil {
		t.Fatal("unbound approval accepted")
	}
	if err := f.lab.Approve(f.pin, digest); err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(f.raw)
	tampered[len(tampered)-1] ^= 1
	post(t, f.server, tampered, 403)
	fresh, _, err := Prepare(f.ca, f.signer, f.client, f.csr)
	if err != nil {
		t.Fatal(err)
	}
	post(t, f.server, fresh, 403)

	// Competing submissions and a later retry all receive the original DER.
	var replies [4][]byte
	t.Run("concurrent", func(t *testing.T) {
		for i := range replies {
			t.Run("submit", func(t *testing.T) {
				t.Parallel()
				replies[i] = post(t, f.server, f.raw, 200)
			})
		}
	})
	data := post(t, f.server, f.raw, 200)
	for _, other := range replies {
		if !bytes.Equal(data, other) {
			t.Fatal("replay produced a different response")
		}
	}
	if f.lab.Approve(f.pin, sha256.Sum256(f.csr)) == nil {
		t.Fatal("approval reset")
	}
	post(t, f.server, fresh, 403)
	reply := f.parseReply(t, data)
	if reply.PKIStatus != wire.SUCCESS || reply.DecryptPKIEnvelope(f.signer, f.client) != nil {
		t.Fatal("missing encrypted success")
	}
	leaf := reply.Certificate
	roots := x509.NewCertPool()
	roots.AddCert(f.ca)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: f.clock.Now(), DNSName: device, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil || leaf.IsCA || pki.KeyMatchesCertificate(f.client, leaf) != nil || leaf.Subject.CommonName != profile.CommonName ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs)+len(leaf.UnknownExtKeyUsage) != 0 ||
		!slices.Equal(leaf.DNSNames, []string{device}) || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Fatal("wrong leaf, chain, usage or key")
	}
	f.clock.Advance(5 * time.Minute)
	post(t, f.server, f.raw, 403)
	f.clock.Advance(10 * time.Minute)
	exchange(t, f.server, "GET", "operation=GetCACert", "", nil, 503, "")
}

func TestApprovalStaysExpiredAfterClockCorrection(t *testing.T) {
	f := prepare(t, device)
	f.approve(t)
	f.clock.Advance(5 * time.Minute)
	post(t, f.server, f.raw, 403)
	f.clock.StepBack(time.Minute)
	post(t, f.server, f.raw, 403)
	if f.lab.Approve(f.pin, sha256.Sum256(f.csr)) == nil {
		t.Fatal("expired approval reopened")
	}
}

func TestSignedRefusal(t *testing.T) {
	f := prepare(t, "other.example")
	f.approve(t)
	data := post(t, f.server, f.raw, 200)
	msg := f.parseReply(t, data)
	if msg.PKIStatus != wire.FAILURE || msg.FailInfo != wire.BadRequest || !bytes.Equal(data, post(t, f.server, f.raw, 200)) {
		t.Fatal("missing signed policy refusal")
	}
}

// Drop the first successful CertRep after the handler has tried to send it.
type lostResponse struct {
	http.ResponseWriter
	digest [sha256.Size]byte
}

func (w *lostResponse) Write(data []byte) (int, error) {
	w.digest = sha256.Sum256(data)
	return 0, io.ErrClosedPipe
}

func TestRecoverLostResponse(t *testing.T) {
	f := prepare(t, device)
	f.approve(t)
	lost := make(chan [sha256.Size]byte, 1)
	broken := loopback(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		drop := &lostResponse{ResponseWriter: w}
		f.lab.ServeHTTP(drop, r)
		lost <- drop.digest
	}))
	if len(post(t, broken, f.raw, 200)) != 0 {
		t.Fatal("first client received the reply")
	}
	l := f.lab.(*lab)
	l.mu.Lock()
	retained := l.key != nil
	l.mu.Unlock()
	if retained {
		t.Fatal("signing key retained after the attempt")
	}
	recovered := post(t, f.server, f.raw, 200)
	if sha256.Sum256(recovered) != <-lost || f.parseReply(t, recovered).PKIStatus != wire.SUCCESS {
		t.Fatal("could not recover the original CertRep")
	}
}

// Allow the actual leaf signature, then fail while signing CertRep.
type failReply struct {
	*rsa.PrivateKey
	calls atomic.Int32
}

func (k *failReply) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if k.calls.Add(1) > 1 {
		return nil, errors.New("lab reply signing failure")
	}
	return k.PrivateKey.Sign(r, digest, opts)
}

func TestLostOutcomeNeverRepeatsSigning(t *testing.T) {
	f := prepare(t, device)
	l := f.lab.(*lab)
	key := &failReply{PrivateKey: l.key.(*rsa.PrivateKey)}
	l.key = key
	f.approve(t)
	post(t, f.server, f.raw, 503)
	post(t, f.server, f.raw, 503)
	if key.calls.Load() != 2 {
		t.Fatalf("expected one leaf and one attempted reply signature, got %d calls", key.calls.Load())
	}
}
