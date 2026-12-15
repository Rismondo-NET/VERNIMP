package acmeserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"
)

func TestIdentifierPolicy(t *testing.T) {
	t.Parallel()
	p := Profile{Identifiers: []string{"example.test", "*.zone.test", "10.0.0.1"}}
	for _, test := range []struct {
		kind, value string
		want        bool
	}{
		{"dns", "example.test", true},
		{"dns", "node.zone.test", true},
		{"dns", "*.zone.test", true},
		{"dns", "zone.test", false},
		{"dns", "deep.node.zone.test", false},
		{"dns", "*.node.zone.test", false},
		{"dns", "other.test", false},
		{"dns", "10.0.0.1", false},
		{"ip", "10.0.0.1", false},
	} {
		if got := p.allows(identifier{test.kind, test.value}); got != test.want {
			t.Errorf("%s %q allowed = %v, want %v", test.kind, test.value, got, test.want)
		}
	}
	p.AllowIP = true
	if !p.allows(identifier{"ip", "10.0.0.1"}) || p.allows(identifier{"ip", "10.0.0.2"}) {
		t.Fatal("only the exact opted-in IP may be allowed")
	}
}

func TestCSRMatchesIdentifiersAndKeyPolicy(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name  string
		curve elliptic.Curve
		names []string
		want  bool
	}{
		{"matching", elliptic.P256(), []string{"node.example.test"}, true},
		{"different", elliptic.P256(), []string{"other.example.test"}, false},
		{"extra", elliptic.P256(), []string{"node.example.test", "other.example.test"}, false},
		{"key policy", elliptic.P384(), []string{"node.example.test"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(test.curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: test.names}, key)
			if err != nil {
				t.Fatal(err)
			}
			_, err = checkCSR(der, []identifier{{"dns", "node.example.test"}}, []string{"ecdsa-p256"})
			if (err == nil) != test.want {
				t.Fatalf("CSR error = %v", err)
			}
		})
	}
}
