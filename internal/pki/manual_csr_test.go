package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
)

func TestManualCSRUsesProfileSubject(t *testing.T) {
	key, err := GenerateKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	der, err := NewManualCSR(key, []string{"printer.example"}, pkix.Name{Organization: []string{"Example"}})
	if err != nil {
		t.Fatal(err)
	}
	req, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	if req.Subject.CommonName != "printer.example" || len(req.Subject.Organization) != 1 || req.Subject.Organization[0] != "Example" ||
		len(req.DNSNames) != 1 || req.DNSNames[0] != "printer.example" {
		t.Fatalf("unexpected CSR subject or SANs: %v, %v", req.Subject, req.DNSNames)
	}
}
