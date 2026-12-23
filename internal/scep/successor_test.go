package scep

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A key can have certificates for several names. Each request that is repeated
// gets its own certificate, not the one of the newest request.
func TestAnIdenticalRequestGetsItsOwnAnswer(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 5, store.EnvLab)
	p := w.estProfile("Switches", nil)
	secret, _ := w.secret(p, 5)
	d := w.estDevice(p, "one.example.test")
	one := d.csr("")
	d.template = x509.CertificateRequest{Subject: pkix.Name{CommonName: "two.example.test"}, DNSNames: []string{"two.example.test"}}
	two := d.csr("")
	send := func(csr []byte) *x509.Certificate {
		t.Helper()
		a := d.send(d.client(), "simpleenroll", secret, csr)
		if a.cert == nil {
			t.Fatalf("simpleenroll = %d %s", a.status, a.text)
		}
		return a.cert
	}
	first, second := send(one), send(two)
	if !send(one).Equal(first) || !send(two).Equal(second) || first.Equal(second) {
		t.Fatal("a repeated request got another certificate")
	}
	if n := w.count("SELECT count(*) FROM versions"); n != 2 {
		t.Fatalf("%d certificates, want 2", n)
	}
}

func TestAnIdenticalSCEPRequestGetsItsOwnAnswer(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 5, store.EnvLab, nil)
	q, challenge := w.profile("Printers", AuthStatic, nil)
	a, b := w.device(q, 1, challenge, "one.example.test"), w.device(q, 1, challenge, "two.example.test")
	b.id = a.id // many clients derive it from the key
	raw := [][]byte{a.message(wire.PKCSReq, a.csr(), wrapping{}), b.message(wire.PKCSReq, b.csr(), wrapping{})}
	third, fourth := a.send(raw[0]), b.send(raw[1])
	if again := a.send(raw[0]); third.cert == nil || again.cert == nil || !again.cert.Equal(third.cert) {
		t.Fatalf("the repeated first request = %v", again)
	}
	if again := b.send(raw[1]); fourth.cert == nil || again.cert == nil || !again.cert.Equal(fourth.cert) {
		t.Fatalf("the repeated second request = %v", again)
	}
	if n := w.count("SELECT count(*) FROM versions"); n != 2 {
		t.Fatalf("%d certificates, want 2", n)
	}
}

// A request can wait for a person while the old certificate still renews. Then
// the certificate that was issued last is the newer one, not the last request.
func TestTheOrderOfTheCertificatesDecides(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 25, store.EnvLab, nil)
	p, _ := w.profile("Manual", AuthManual, func(in *ProfileInput) { in.RenewalDays = 29 })
	approve := func() {
		t.Helper()
		list, err := w.s.Requests(w.ctx, p.ID)
		w.ok(err)
		w.ok(w.s.Approve(w.ctx, "admin", p.ID, list[0].ID)) // waiting requests come first
	}
	renew := func(d *client, cert *x509.Certificate, slot int) answer {
		d.renewal(cert, slot)
		d.id = fmt.Sprint("renewal ", slot)
		return d.send(d.message(wire.RenewalReq, d.csr(), wrapping{}))
	}
	a := w.device(p, 1, "", "printer.example.test")
	a.enroll()
	approve()
	first := a.enroll()
	b := w.device(p, 2, "", "printer.example.test")
	b.id = "again"
	b.enroll() // waits
	w.clk.Advance(2 * 24 * time.Hour)
	second := renew(a, first.cert, 3)
	if second.status != wire.SUCCESS {
		t.Fatalf("renewal = %v", second)
	}
	w.clk.Advance(time.Minute)
	approve()
	third := b.enroll()
	if third.status != wire.SUCCESS {
		t.Fatalf("the approved request = %v", third)
	}
	w.clk.Advance(2 * 24 * time.Hour)
	if r := renew(b, third.cert, 5); r.status != wire.SUCCESS {
		t.Fatalf("the approved device renews with %v", r)
	}
	w.revoke(w.version(third.cert).ID)
	a.wantRefusal(renew(a, second.cert, 4), wire.BadRequest, causeRevoked)
}

// Whoever held a revoked key may have renewed with it before.
func TestRevocationEndsTheRenewalsObtainedWithTheCertificate(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 25, store.EnvLab)
	p := w.estProfile("Switches", func(in *ProfileInput) { in.RenewalDays = 29 })
	chain := func(name string) (*estDevice, store.Version) {
		t.Helper()
		secret, _ := w.secret(p, 1, name)
		d := w.estDevice(p, name)
		a := d.enroll(secret)
		if a.cert == nil {
			t.Fatalf("simpleenroll = %d %s", a.status, a.text)
		}
		first := w.version(a.cert)
		for range 2 {
			d.use(a.cert)
			w.clk.Advance(2 * 24 * time.Hour)
			if a = d.reenroll(); a.cert == nil {
				t.Fatalf("simplereenroll = %d %s", a.status, a.text)
			}
		}
		d.use(a.cert)
		w.clk.Advance(2 * 24 * time.Hour)
		return d, first
	}
	d, first := chain("stolen.example.test")
	w.revoke(first.ID)
	d.want(d.reenroll(), http.StatusForbidden, causeRevoked)

	// The administrator tidies up after an ordinary renewal.
	d, first = chain("healthy.example.test")
	w.revokeFor(first.ID, 4)
	if a := d.reenroll(); a.cert == nil {
		t.Fatalf("after a superseded certificate was revoked: %d %s", a.status, a.text)
	}
}

// revocation is what the store keeps of a request to a public CA. It is unknown
// from before the request is sent until the CA has answered.
func (w *world) revocation(v store.Version, state string) {
	w.t.Helper()
	_, err := w.s.db().ExecContext(w.ctx, `INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms) VALUES(?,?,1,?,1)
		ON CONFLICT(version_id) DO UPDATE SET state=excluded.state`, v.ID, v.Fingerprint, state)
	w.ok(err)
}

// A public CA that did not answer may have revoked the certificate.
func TestAnUnknownRevocationStopsTheRenewal(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 25, store.EnvLab)
	p := w.estProfile("Switches", func(in *ProfileInput) { in.RenewalDays = 29 })
	secret, _ := w.secret(p, 1, "switch.example.test")
	d := w.estDevice(p, "switch.example.test")
	a := d.enroll(secret)
	if a.cert == nil {
		t.Fatalf("simpleenroll = %d %s", a.status, a.text)
	}
	d.use(a.cert)
	w.clk.Advance(2 * 24 * time.Hour)
	first := w.version(a.cert)
	w.revocation(first, "unknown")
	d.want(d.reenroll(), http.StatusForbidden, causeRevocationOpen)
	w.revocation(first, "rejected")
	next := d.reenroll()
	if next.cert == nil {
		t.Fatalf("after the CA refused the revocation: %d %s", next.status, next.text)
	}
	// The next certificate waits for the outcome too.
	d.use(next.cert)
	w.clk.Advance(2 * 24 * time.Hour)
	w.revocation(first, "unknown")
	d.want(d.reenroll(), http.StatusForbidden, causeRevocationOpen)
	w.revocation(first, "revoked")
	d.want(d.reenroll(), http.StatusForbidden, causeRevoked)
}

func TestAnUnknownRevocationStopsTheSCEPRenewal(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 25, store.EnvLab, nil)
	p, challenge := w.profile("Printers", AuthStatic, func(in *ProfileInput) { in.RenewalDays = 29 })
	d := w.device(p, 1, challenge, "printer.example.test")
	a := d.enroll()
	if a.cert == nil {
		t.Fatalf("PKCSReq = %v", a)
	}
	first := w.version(a.cert)
	renew := func(cert *x509.Certificate, slot int) answer {
		if d.signer != cert {
			d.renewal(cert, slot)
		}
		d.challenge, d.id = "", fmt.Sprint("renewal ", slot)
		return d.send(d.message(wire.RenewalReq, d.csr(), wrapping{}))
	}
	w.clk.Advance(2 * 24 * time.Hour)
	w.revocation(first, "unknown")
	d.wantRefusal(renew(a.cert, 2), wire.BadRequest, causeRevocationOpen)
	w.revocation(first, "rejected")
	next := renew(a.cert, 2)
	if next.status != wire.SUCCESS {
		t.Fatalf("after the CA refused the revocation: %v", next)
	}
	w.clk.Advance(2 * 24 * time.Hour)
	w.revocation(first, "unknown")
	d.wantRefusal(renew(next.cert, 3), wire.BadRequest, causeRevocationOpen)
	w.revocation(first, "revoked")
	d.wantRefusal(renew(next.cert, 3), wire.BadRequest, causeRevoked)
}

// unsigned is a request with a signature that does not fit.
func unsigned(t *testing.T, bits int, name string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}}, deviceKey(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	var csr struct{ Info, Algorithm, Signature asn1.RawValue }
	var info struct {
		Version                        int
		Subject, PublicKey, Attributes asn1.RawValue
	}
	if _, err := asn1.Unmarshal(der, &csr); err != nil {
		t.Fatal(err)
	}
	if _, err := asn1.Unmarshal(csr.Info.FullBytes, &info); err != nil {
		t.Fatal(err)
	}
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	key, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n.Add(n, big.NewInt(1)), E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	info.PublicKey = asn1.RawValue{FullBytes: key}
	raw, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	csr.Info = asn1.RawValue{FullBytes: raw}
	if der, err = asn1.Marshal(csr); err != nil {
		t.Fatal(err)
	}
	return der
}

// The cost of a signature grows with the key, which the sender chooses.
func TestCheapChecksComeBeforeTheSignature(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		bits        int
		name, cause string
	}{{60000, "device.example.test", causeKeyType}, {2048, "*.example.test", causeSAN}, {2048, "device.example.test", causeSignature}} {
		_, err := parseCSR(unsigned(t, c.bits, c.name), true)
		var no *refusal
		if !errors.As(err, &no) || no.cause != c.cause {
			t.Errorf("%d bits for %s: %v, want %s", c.bits, c.name, err, c.cause)
		}
	}

	// With SCEP the certificate that signs the message has a key too.
	w := newWorld(t, store.EnvLab, nil)
	p, challenge := w.profile("Printers", AuthStatic, nil)
	d := w.device(p, 1, challenge, "printer.example.test")
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	w.ok(err)
	d.key = small
	d.self()
	d.signerKey = deviceKey(t, 2)
	if _, err := parseMessage(d.message(wire.PKCSReq, []byte("request"), wrapping{})); err == nil || err.Error() != refuse(wire.BadAlg, causeSignerKey).Error() {
		t.Errorf("a signer with 1024 bits: %v", err)
	}
}
