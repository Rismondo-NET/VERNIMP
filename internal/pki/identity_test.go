package pki

import (
	"crypto/x509"
	"testing"
)

func TestIdentityCSR(t *testing.T) {
	key, err := GenerateKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	der, err := NewIdentityCSR(key, Identity{Subject: Subject{Organization: "Example", Country: "AT"},
		SANs: []SAN{{Type: SANDNS, Value: "node.example.test"}, {Type: SANIP, Value: "2001:db8::1"}}})
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	if csr.Subject.CommonName != "" || len(csr.Subject.Organization) != 1 || csr.Subject.Organization[0] != "Example" ||
		len(csr.Subject.Country) != 1 || csr.Subject.Country[0] != "AT" ||
		len(csr.DNSNames) != 1 || csr.DNSNames[0] != "node.example.test" ||
		len(csr.IPAddresses) != 1 || csr.IPAddresses[0].String() != "2001:db8::1" {
		t.Fatalf("unexpected CSR subject and SANs: %v, %v, %v", csr.Subject, csr.DNSNames, csr.IPAddresses)
	}
}
