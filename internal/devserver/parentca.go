package devserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// signAsParent signs the request of a subordinate CA the way a CA outside
// VERNIMP does, and returns what a person uploads. With serversOnly the parent
// itself is for server certificates, and the signed one for example.test only.
func (s *Server) signAsParent(ctx context.Context, caID string, serversOnly bool) (map[string]string, error) {
	waiting, err := store.GetIssuingCARequest(ctx, s.app.DB.SQL(), caID)
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(waiting.CSR)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := s.clk.Now()
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "Example Offline Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(3650 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	if serversOnly {
		parent.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	issue := func(template, issuer *x509.Certificate, public any) (*x509.Certificate, error) {
		serial, err := pki.RandomSerial()
		if err != nil {
			return nil, err
		}
		template.SerialNumber = serial
		der, err := x509.CreateCertificate(rand.Reader, template, issuer, public, key)
		if err != nil {
			return nil, err
		}
		return x509.ParseCertificate(der)
	}
	root, err := issue(parent, parent, key.Public())
	if err != nil {
		return nil, err
	}
	own := &x509.Certificate{Subject: csr.Subject, NotBefore: parent.NotBefore, NotAfter: now.Add(1825 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		MaxPathLenZero: true, KeyUsage: parent.KeyUsage}
	if serversOnly { // and its certificate is for fewer names than VERNIMP asked for
		own.PermittedDNSDomains, own.PermittedDNSDomainsCritical = []string{"example.test"}, true
	}
	signed, err := issue(own, root, csr.PublicKey)
	if err != nil {
		return nil, err
	}
	return map[string]string{"certificatePem": string(pki.EncodeCertificatesPEM(signed)), "chainPem": string(pki.EncodeCertificatesPEM(root))}, nil
}
