package pki

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// ErrPFXPassword identifies a rejected PFX password.
var ErrPFXPassword = pkcs12.ErrIncorrectPassword

// ReadPEMKey reads one unencrypted PKCS#8, PKCS#1, or SEC1 private key.
func ReadPEMKey(in vault.Secret) (crypto.Signer, error) {
	b, rest := pem.Decode(in.Reveal())
	if b == nil || len(b.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("pki: expected one unencrypted PEM private key")
	}
	defer clear(b.Bytes)
	var k any
	var err error
	switch b.Type {
	case "PRIVATE KEY":
		k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(b.Bytes)
	default:
		return nil, errors.New("pki: unsupported PEM private key")
	}
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("pki: the private key is not a signer")
	}
	return signer, nil
}
