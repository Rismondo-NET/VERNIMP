package discovery

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func TestCertificateFindings(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	newKey := func() crypto.Signer {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	serial := int64(0)
	template := func(name string, isCA bool) *x509.Certificate {
		serial++
		cert := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-60 * 24 * time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
			BasicConstraintsValid: true, IsCA: isCA,
		}
		if isCA {
			cert.KeyUsage = x509.KeyUsageCertSign
		} else {
			cert.DNSNames = []string{name}
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		return cert
	}
	sign := func(cert, parent *x509.Certificate, pub, signer crypto.Signer) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, cert, parent, pub.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		got, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	rootKey, intermediateKey, leafKey := newKey(), newKey(), newKey()
	rootTemplate := template("Discovery test root", true)
	root := sign(rootTemplate, rootTemplate, rootKey, rootKey)
	intermediate := sign(template("Discovery test intermediate", true), root, intermediateKey, rootKey)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	leafTemplate := template("discovery.example.test", false)
	leaf := sign(leafTemplate, intermediate, leafKey, intermediateKey)
	shortTemplate := template("discovery.example.test", false)
	shortTemplate.NotBefore, shortTemplate.NotAfter = now.Add(-time.Hour), now.Add(6*24*time.Hour)
	short := sign(shortTemplate, intermediate, leafKey, intermediateKey)
	endingTemplate := template("discovery.example.test", false)
	endingTemplate.NotBefore, endingTemplate.NotAfter = now.Add(-5*24*time.Hour), now.Add(24*time.Hour)
	ending := sign(endingTemplate, intermediate, leafKey, intermediateKey)
	expiredTemplate := template("discovery.example.test", false)
	expiredTemplate.NotAfter = now.Add(-time.Hour)
	expired := sign(expiredTemplate, intermediate, leafKey, intermediateKey)
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakLeaf := sign(template("discovery.example.test", false), intermediate, weakKey, intermediateKey)
	weakSignature := template("discovery.example.test", false)
	weakSignature.SignatureAlgorithm = x509.ECDSAWithSHA1
	sha1Leaf := sign(weakSignature, intermediate, leafKey, intermediateKey)
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	weakCurve := sign(template("discovery.example.test", false), intermediate, p224, intermediateKey)
	selfTemplate := template("discovery.example.test", false)
	self := sign(selfTemplate, selfTemplate, leafKey, leafKey)
	knownSelf := x509.NewCertPool()
	knownSelf.AddCert(self)
	for _, tt := range []struct {
		name  string
		certs []*x509.Certificate
		roots *x509.CertPool
		host  string
		days  int
		want  []string
	}{
		{"healthy", []*x509.Certificate{leaf, intermediate}, roots, "discovery.example.test", 14, nil},
		{"expiring", []*x509.Certificate{leaf, intermediate}, roots, "discovery.example.test", 30, []string{cause.DiscoveryExpiring}},
		{"healthy and short-lived", []*x509.Certificate{short, intermediate}, roots, "", 14, nil},
		{"short-lived near its end", []*x509.Certificate{ending, intermediate}, roots, "", 14, []string{cause.DiscoveryExpiring}},
		{"expired", []*x509.Certificate{expired, intermediate}, roots, "", 14, []string{cause.DiscoveryExpired}},
		{"weak RSA", []*x509.Certificate{weakLeaf, intermediate}, roots, "", 14, []string{cause.DiscoveryWeakKey}},
		{"unsupported curve", []*x509.Certificate{weakCurve, intermediate}, roots, "", 14, []string{cause.DiscoveryWeakKey}},
		{"weak signature", []*x509.Certificate{sha1Leaf, intermediate}, roots, "", 14, []string{cause.DiscoveryWeakSignature, cause.DiscoveryChainUntrusted}},
		{"other name", []*x509.Certificate{leaf, intermediate}, roots, "other.example.test", 14, []string{cause.DiscoveryNameMismatch}},
		{"missing intermediate", []*x509.Certificate{leaf}, roots, "", 14, []string{cause.DiscoveryChainIncomplete}},
		{"untrusted chain", []*x509.Certificate{leaf, intermediate, root}, x509.NewCertPool(), "", 14, []string{cause.DiscoveryChainUntrusted}},
		{"unknown self-signed", []*x509.Certificate{self}, roots, "", 14, []string{cause.DiscoveryChainUntrusted, cause.DiscoverySelfSigned}},
		{"known self-signed", []*x509.Certificate{self}, knownSelf, "", 14, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := inspect(tt.certs, tt.host, now, tt.roots, []*x509.Certificate{intermediate})
			var codes []string
			for _, finding := range got.findings(now, tt.days) {
				codes = append(codes, finding.Code)
				if len(finding.Evidence) == 0 {
					t.Errorf("finding %s lacks evidence", finding.Code)
				}
			}
			if !slices.Equal(codes, tt.want) {
				t.Fatalf("findings %v, want %v", codes, tt.want)
			}
		})
	}
	t.Run("public key reuse", func(t *testing.T) {
		keys := keyIndex{}
		key := pki.SPKIFingerprint(leaf)
		keys.add(key, pki.Fingerprint(leaf))
		keys.add(key, pki.Fingerprint(leaf))
		if _, ok := keys.finding(key); ok {
			t.Fatal("seeing one leaf at two places is not key reuse")
		}
		keys.add(pki.SPKIFingerprint(expired), pki.Fingerprint(expired))
		why, ok := keys.finding(key)
		if !ok || why.Code != cause.DiscoveryKeyReused || why.Evidence["distinctCertificates"] != 2 {
			t.Fatalf("key reuse: %+v", why)
		}
	})
}
