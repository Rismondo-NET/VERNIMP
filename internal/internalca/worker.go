package internalca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"regexp"
	"time"
)

// WorkerValidity is the maximum lifetime of a worker identity leaf.
const (
	WorkerValidity = 30 * 24 * time.Hour
	WorkerBackdate = backdate
	MaxWorkerCSR   = 8 << 10
)

var workerID = regexp.MustCompile(`^wrk_[a-z0-9]{16,64}$`)

// ParseWorkerCSR accepts a proof of possession for a supported machine key.
// The caller must independently approve its fingerprint; CSR fields other than
// the public key never give the caller authority or influence the certificate.
func ParseWorkerCSR(der []byte) (*x509.CertificateRequest, error) {
	if len(der) > MaxWorkerCSR {
		return nil, ErrRequest
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		return nil, ErrRequest
	}
	switch csr.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
	default:
		return nil, ErrRequest
	}
	switch key := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < 2048 || key.N.BitLen() > 4096 || key.E != 65537 {
			return nil, ErrRequest
		}
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() && key.Curve != elliptic.P384() {
			return nil, ErrRequest
		}
	default:
		return nil, ErrRequest
	}
	return csr, nil
}

// IssueWorker signs only a TLS client-authentication leaf for an assigned
// worker identity. It has no SAN: the CA's DNS and IP name constraints protect
// browsers without turning a worker's claimed hostname into a server name.
func (c *CA) IssueWorker(id string, der []byte, now time.Time) (*x509.Certificate, error) {
	if !workerID.MatchString(id) || now.Before(c.cert.NotBefore) || !now.Before(c.cert.NotAfter) {
		return nil, ErrRequest
	}
	csr, err := ParseWorkerCSR(der)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	until := now.Add(WorkerValidity)
	if c.cert.NotAfter.Before(until) {
		until = c.cert.NotAfter
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: id},
		NotBefore: now.Add(-backdate), NotAfter: until, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, csr.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(raw)
}
