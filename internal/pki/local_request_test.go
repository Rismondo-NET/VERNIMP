package pki

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
)

func TestLocalRequest(t *testing.T) {
	names := []string{"shop.example.test", "www.example.test"}
	key, err := GenerateKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(tpl x509.CertificateRequest) []byte {
		t.Helper()
		der, err := x509.CreateCertificateRequest(rand.Reader, &tpl, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	want, err := NewLocalRequest(nil, names, ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	der, err := want.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	if public, err := want.Check(der); err != nil || !public.(*ecdsa.PublicKey).Equal(key.Public()) {
		t.Fatalf("own request: %v", err)
	}
	damaged := append([]byte{}, der...)
	damaged[len(damaged)-1] ^= 1
	other, err := GenerateKey(ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	larger := want
	larger.Key = ECDSAP384
	wrongKey, err := larger.Sign(other)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		der  []byte
		says string
	}{
		"names":     {sign(x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: []string{names[0], "evil.example.test"}}), "names"},
		"subject":   {sign(x509.CertificateRequest{Subject: pkix.Name{CommonName: names[1]}, DNSNames: names}), "names"},
		"no names":  {sign(x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}}), "extension"},
		"extension": {sign(x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, ExtraExtensions: []pkix.Extension{{Id: requestBasicConstraints, Value: []byte{0x30, 0}}}}), "names"},
		"signature": {damaged, "signature"},
		"key":       {wrongKey, "ECDSA P-384"},
		"nothing":   {nil, "empty"},
	} {
		if _, err := want.Check(c.der); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := larger.Sign(key); err == nil {
		t.Error("signed with a key of another kind")
	}

	// The full subject, an address and a key that the portal does not take.
	identity := Identity{Subject: Subject{Organization: "Example"}, SANs: []SAN{{SANDNS, names[0]}, {SANIP, "192.0.2.7"}}}
	full, err := NewLocalRequest(&identity, nil, RSA4096)
	if err != nil {
		t.Fatal(err)
	}
	big, err := GenerateKey(RSA4096)
	if err != nil {
		t.Fatal(err)
	}
	if der, err = full.Sign(big); err != nil {
		t.Fatal(err)
	}
	if _, err := full.Check(der); err != nil {
		t.Error(err)
	}
}
