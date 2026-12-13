// Package clientassert makes the certificate credential of a confidential
// client and the PS256 client assertions signed with it. The key lives in the
// vault; only the public certificate is ever given out.
package clientassert

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Type is the client_assertion_type of RFC 7523.
const Type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// Errors of Mint.
var (
	// ErrUnusable: the certificate or key is missing, unreadable, expired or
	// they do not belong together.
	ErrUnusable = errors.New("clientassert: the certificate or its key is missing, expired or does not match")
	ErrRandom   = errors.New("clientassert: no random bytes")
	ErrSign     = errors.New("clientassert: signing failed")
)

var b64 = base64.RawURLEncoding

// NewCertificate generates a key pair and a self-signed certificate for it,
// valid for a year. It returns the certificate as PEM and the key as PKCS#8.
func NewCertificate(commonName string, now time.Time) (string, vault.Secret, error) {
	key, err := pki.GenerateKey(pki.RSA3072)
	if err != nil {
		return "", vault.Secret{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", vault.Secret{}, err
	}
	serial.Add(serial, big.NewInt(1))
	now = now.UTC()
	tpl := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: commonName}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, key.Public(), key)
	if err != nil {
		return "", vault.Secret{}, err
	}
	secret, err := pki.MarshalPKCS8(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), secret, err
}

// Mint signs an assertion for client, for the token endpoint audience, valid
// for five minutes from now.
func Mint(certificatePEM string, key vault.Secret, client, audience string, now time.Time) (string, error) {
	certs, err := pki.ParseCertificatesPEM([]byte(certificatePEM))
	private, keyErr := pki.ParsePKCS8(key)
	signer, rsaOK := private.(*rsa.PrivateKey)
	if err != nil || len(certs) != 1 || keyErr != nil || !rsaOK || pki.KeyMatchesCertificate(private, certs[0]) != nil || now.Before(certs[0].NotBefore) || !now.Before(certs[0].NotAfter) {
		return "", ErrUnusable
	}
	thumb := sha256.Sum256(certs[0].Raw)
	options := (&jose.SignerOptions{}).WithType("JWT").WithHeader("x5t#S256", b64.EncodeToString(thumb[:]))
	sign, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.PS256, Key: signer}, options)
	if err != nil {
		return "", ErrSign
	}
	nonce := make([]byte, 24)
	if _, err := rand.Read(nonce); err != nil {
		return "", ErrRandom
	}
	assertion, err := jwt.Signed(sign).Claims(jwt.Claims{Issuer: client, Subject: client, Audience: jwt.Audience{audience}, ID: b64.EncodeToString(nonce),
		IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(5 * time.Minute))}).Serialize()
	if err != nil {
		return "", ErrSign
	}
	return assertion, nil
}

// NotAfter is when a certificate made by NewCertificate expires.
func NotAfter(certificatePEM string) (time.Time, error) {
	block, _ := pem.Decode([]byte(certificatePEM))
	if block == nil {
		return time.Time{}, ErrUnusable
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, ErrUnusable
	}
	return c.NotAfter, nil
}
