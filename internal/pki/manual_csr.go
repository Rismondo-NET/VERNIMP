package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net"
)

// NewManualCSR signs a request containing the profile's subject and TLS SANs.
func NewManualCSR(key crypto.Signer, names []string, subject pkix.Name) ([]byte, error) {
	if len(names) == 0 {
		return nil, errors.New("pki: no names")
	}
	if subject.CommonName == "" {
		subject.CommonName = names[0]
	}
	req := &x509.CertificateRequest{Subject: subject}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			req.IPAddresses = append(req.IPAddresses, ip)
		} else {
			req.DNSNames = append(req.DNSNames, name)
		}
	}
	return x509.CreateCertificateRequest(rand.Reader, req, key)
}
