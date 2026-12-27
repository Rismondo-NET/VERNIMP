package pki

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestMarshalRSAPKCS1(t *testing.T) {
	key, err := GenerateKey(RSA3072)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	defer pkcs8.Zero()
	parsed, err := ParsePKCS8(pkcs8)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := MarshalRSAPKCS1(parsed.(*rsa.PrivateKey))
	defer pkcs1.Zero()
	block, rest := pem.Decode(pkcs1.Reveal())
	if block == nil || block.Type != "RSA PRIVATE KEY" || len(rest) != 0 {
		t.Fatal("invalid PKCS#1 PEM envelope")
	}
	defer clear(block.Bytes)
	encoded, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil || !encoded.Equal(key) {
		t.Fatal("PKCS#1 key did not match the PKCS#8 source")
	}
}

func TestEncryptTraditionalPEM(t *testing.T) {
	password := bytes.Repeat([]byte("k"), 64)
	for _, policy := range []KeyPolicy{RSA2048, ECDSAP256} {
		key, err := GenerateKey(policy)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := EncryptTraditionalPEM(key, password[:31]); err == nil {
			t.Fatal("a short password was accepted")
		}
		encrypted, err := EncryptTraditionalPEM(key, password)
		if err != nil {
			t.Fatal(err)
		}
		block, rest := pem.Decode(encrypted)
		if block == nil || len(rest) != 0 || !strings.HasPrefix(block.Headers["DEK-Info"], "AES-256-CBC,") {
			t.Fatal("not an AES-256 encrypted PEM block")
		}
		der, err := x509.DecryptPEMBlock(block, password)
		if err != nil {
			t.Fatal(err)
		}
		var back interface{ Equal(crypto.PrivateKey) bool }
		if policy == RSA2048 {
			back, err = x509.ParsePKCS1PrivateKey(der)
		} else {
			back, err = x509.ParseECPrivateKey(der)
		}
		if err != nil || !back.Equal(key) {
			t.Fatalf("%s: the key did not come back: %v", policy, err)
		}
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EncryptTraditionalPEM(ed, password); err == nil {
		t.Fatal("an Ed25519 key has no such form")
	}
}

// issueLeaf issues a leaf for key, signed by a throw-away ECDSA CA.
func issueLeaf(t *testing.T, key crypto.Signer, names []string) Bundle {
	t.Helper()
	caKey, err := GenerateKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	now := clock.Real().Now()
	caTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return Bundle{Leaf: leaf, Chain: []*x509.Certificate{ca}}
}

func TestECDSARoundTripPKCS8AndPFX(t *testing.T) {
	roundTrip(t, ECDSAP256)
	roundTrip(t, ECDSAP384)
}

func TestRSA4096RoundTrip(t *testing.T) {
	roundTrip(t, RSA4096)
}

// TestRSA3072RoundTrip is bounded: a fixed small number of RSA-3072 keys.
func TestRSA3072RoundTrip(t *testing.T) {
	const keys = 3
	for i := 0; i < keys; i++ {
		roundTrip(t, RSA3072)
	}
}

func roundTrip(t *testing.T, p KeyPolicy) {
	t.Helper()
	key, err := GenerateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := csrKeyType(key.Public()); got != string(p) {
		t.Fatalf("generated %q for %q", got, p)
	}
	// PKCS#8 round trip
	sec, err := MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sec.String(), "PRIVATE KEY") {
		t.Fatal("Secret printed key material")
	}
	back, err := ParsePKCS8(sec)
	if err != nil {
		t.Fatal(err)
	}
	b := issueLeaf(t, key, []string{"a.test", "b.test"})
	if err := KeyMatchesCertificate(back, b.Leaf); err != nil {
		t.Fatalf("parsed key must match certificate: %v", err)
	}
	// PFX round trip with the full chain
	pw := vault.SecretString("pfx-password-for-test")
	pfx, err := EncodePFX(key, b, pw)
	if err != nil {
		t.Fatal(err)
	}
	k2, b2, err := DecodePFX(pfx, pw)
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(b2.Leaf) != Fingerprint(b.Leaf) || len(b2.Chain) != 1 || Fingerprint(b2.Chain[0]) != Fingerprint(b.Chain[0]) {
		t.Fatal("pfx did not preserve leaf and chain")
	}
	if err := KeyMatchesCertificate(k2, b2.Leaf); err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodePFX(pfx, vault.SecretString("wrong")); err == nil {
		t.Fatal("wrong password must fail")
	}
	// PEM round trip
	pb, err := ParseBundle(b.PEM())
	if err != nil || Fingerprint(pb.Leaf) != Fingerprint(b.Leaf) || len(pb.Chain) != 1 {
		t.Fatalf("bundle pem round trip: %v", err)
	}
	// CSR carries the names
	csrDER, err := NewCSR(key, []string{"a.test", "b.test"})
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil || len(csr.DNSNames) != 2 {
		t.Fatalf("csr: %v", err)
	}
	if p == RSA4096 || p == ECDSAP384 {
		if p.Valid() || !p.ValidCA() {
			t.Fatalf("%s changed the standard leaf or CA key policy", p)
		}
		if _, got, err := validateCSR(csrDER, false); err != nil || got != string(p) {
			t.Fatalf("expected a well-formed %s CSR, got %q: %v", p, got, err)
		}
		if _, err := RequestCSR(testCSRPEM(csrDER), csr.DNSNames); err != nil {
			t.Fatalf("the portal refused a %s CSR: %v", p, err)
		}
		if _, got, err := CSRPublicKey(csrDER); err != nil || got != p {
			t.Fatalf("a stored %s CSR reads as %q: %v", p, got, err)
		}
	}
}

func TestMismatchedKeyIsRejectedBeforeAnythingIsSent(t *testing.T) {
	k1, _ := GenerateKey(ECDSAP256)
	k2, _ := GenerateKey(ECDSAP256)
	b := issueLeaf(t, k1, []string{"a.test"})
	if err := KeyMatchesCertificate(k2, b.Leaf); err == nil {
		t.Fatal("expected mismatch error")
	}
	if _, err := EncodePFX(k2, b, vault.SecretString("x")); err == nil {
		t.Fatal("pfx with wrong key must be refused")
	}
}

func TestFingerprintsDiffer(t *testing.T) {
	k, _ := GenerateKey(ECDSAP256)
	b := issueLeaf(t, k, []string{"a.test"})
	// A key has the same fingerprint before and after it is certified.
	if key, err := PublicKeyFingerprint(b.Leaf.PublicKey); err != nil || key != SPKIFingerprint(b.Leaf) {
		t.Errorf("key fingerprint %s, %v, want %s", key, err, SPKIFingerprint(b.Leaf))
	}
	if Fingerprint(b.Leaf) == SPKIFingerprint(b.Leaf) || len(Fingerprint(b.Leaf)) != 64 {
		t.Fatal("unexpected fingerprints")
	}
}

func TestInvalidPolicyAndGarbageInput(t *testing.T) {
	if _, err := GenerateKey("dsa-1024"); err == nil {
		t.Fatal("unsupported policy must fail")
	}
	if _, err := ParseCertificatesPEM([]byte("not pem")); err == nil {
		t.Fatal("garbage must fail")
	}
	if _, err := ParsePKCS8(vault.SecretString("not pem")); err == nil {
		t.Fatal("garbage key must fail")
	}
}
