package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"math/big"
	"time"
)

// SubjectKeyID identifies a certificate's public key using a truncated
// SHA-256 digest of its canonical SubjectPublicKeyInfo.
func SubjectKeyID(public crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(der)
	return digest[:20], nil
}

func (p KeyPolicy) ValidCA() bool { return p.Valid() || p == RSA4096 || p == ECDSAP384 }

// GenerateCAKey creates a signing key under the issuing CA policy.
func GenerateCAKey(p KeyPolicy) (crypto.Signer, error) {
	if !p.ValidCA() {
		return nil, fmt.Errorf("pki: unsupported key policy %q", p)
	}
	return GenerateKey(p)
}

// RandomSerial samples a positive serial from the 128-bit serial space.
func RandomSerial() (*big.Int, error) {
	one := big.NewInt(1)
	limit := new(big.Int).Lsh(one, 128)
	serial, err := rand.Int(rand.Reader, limit.Sub(limit, one))
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	return serial.Add(serial, one), nil
}

// NewCACSR requests the CA extensions in template. Use x509's certificate
// encoder to build the extension values with a disposable signing key.
func NewCACSR(key crypto.Signer, template *x509.Certificate) ([]byte, error) {
	temporary, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t := *template
	t.SerialNumber = big.NewInt(1)
	t.NotBefore, t.NotAfter = time.Unix(0, 0), time.Unix(1, 0)
	der, err := x509.CreateCertificate(rand.Reader, &t, &t, temporary.Public(), temporary)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	request := &x509.CertificateRequest{Subject: t.Subject}
	for _, extension := range cert.Extensions {
		switch extension.Id.String() {
		case "2.5.29.15", "2.5.29.19", "2.5.29.30": // key usage, basic constraints, name constraints
			request.ExtraExtensions = append(request.ExtraExtensions, extension)
		}
	}
	return x509.CreateCertificateRequest(rand.Reader, request, key)
}
