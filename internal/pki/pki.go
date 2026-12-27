// Package pki generates keys and CSRs and encodes certificates, keys and PFX
// files. It uses library APIs only: no hand-written ASN.1, key conversion or
// PKCS#12.
package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// KeyPolicy names an allowed key type.
type KeyPolicy string

// Supported key policies.
const (
	// RSA2048 is for a place that takes only the key it has already.
	RSA2048   KeyPolicy = "rsa-2048"
	RSA3072   KeyPolicy = "rsa-3072"
	RSA4096   KeyPolicy = "rsa-4096"
	ECDSAP256 KeyPolicy = "ecdsa-p256"
	ECDSAP384 KeyPolicy = "ecdsa-p384"
)

// StandardLeafKeyPolicies is the original pair of leaf key types.
func StandardLeafKeyPolicies() []KeyPolicy { return []KeyPolicy{RSA3072, ECDSAP256} }

// Valid checks the original standard leaf policy.
func (p KeyPolicy) Valid() bool { return slices.Contains(StandardLeafKeyPolicies(), p) }

// LeafKeyPolicies lists the choices for new certificates and signing requests.
// ACME can additionally keep RSA 2048 for an existing place.
func LeafKeyPolicies() []KeyPolicy {
	return []KeyPolicy{RSA3072, RSA4096, ECDSAP256, ECDSAP384}
}

// KeyPolicyOf names the type and size of any key, also one that is not allowed.
func KeyPolicyOf(key crypto.PublicKey) KeyPolicy {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return KeyPolicy(fmt.Sprintf("rsa-%d", k.N.BitLen()))
	case *ecdsa.PublicKey:
		return KeyPolicy("ecdsa-" + strings.ToLower(strings.ReplaceAll(k.Curve.Params().Name, "-", "")))
	}
	return "unknown"
}

// Words is the key as a person reads it, such as RSA 2048 or ECDSA P-256.
func (p KeyPolicy) Words() string {
	kind, size, _ := strings.Cut(string(p), "-")
	return strings.TrimSpace(strings.ToUpper(kind) + " " + strings.Replace(size, "p", "P-", 1))
}

// GenerateKey creates a private key. Callers enforce the source's key policy.
func GenerateKey(p KeyPolicy) (crypto.Signer, error) {
	switch p {
	case RSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case RSA3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case RSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	case ECDSAP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case ECDSAP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	}
	return nil, fmt.Errorf("pki: unsupported key policy %q", p)
}

// MarshalPKCS8 returns the key as a PKCS#8 PEM wrapped in a Secret.
func MarshalPKCS8(key crypto.Signer) (vault.Secret, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return vault.Secret{}, fmt.Errorf("pki: marshal key: %w", err)
	}
	defer clear(der)
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(encoded)
	return vault.NewSecret(encoded), nil
}

// MarshalRSAPKCS1 returns an RSA PRIVATE KEY PEM in a Secret.
func MarshalRSAPKCS1(key *rsa.PrivateKey) vault.Secret {
	der := x509.MarshalPKCS1PrivateKey(key)
	defer clear(der)
	encoded := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})
	defer clear(encoded)
	return vault.NewSecret(encoded)
}

// EncryptTraditionalPEM returns the key as an RSA or EC PRIVATE KEY PEM encrypted
// with AES-256, the form that Go can write and appliances read. Go calls it
// legacy for two reasons: it hashes a password only once, so the password must be
// random and long, and it does not notice a change, so use it for transport only.
func EncryptTraditionalPEM(key crypto.Signer, password []byte) ([]byte, error) {
	if len(password) < 32 {
		return nil, errors.New("pki: the password for an encrypted key is too short")
	}
	var kind string
	var der []byte
	var err error
	switch k := key.(type) {
	case *rsa.PrivateKey:
		kind, der = "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)
	case *ecdsa.PrivateKey:
		kind = "EC PRIVATE KEY"
		der, err = x509.MarshalECPrivateKey(k)
	default:
		err = errors.New("unsupported private key type")
	}
	if err != nil {
		return nil, fmt.Errorf("pki: marshal key: %w", err)
	}
	defer clear(der)
	block, err := x509.EncryptPEMBlock(rand.Reader, kind, der, password, x509.PEMCipherAES256)
	if err != nil {
		return nil, fmt.Errorf("pki: encrypt key: %w", err)
	}
	return pem.EncodeToMemory(block), nil
}

// ParsePKCS8 parses a PKCS#8 PEM private key.
func ParsePKCS8(s vault.Secret) (crypto.Signer, error) {
	blk, _ := pem.Decode(s.Reveal())
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("pki: not a PKCS#8 PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: parse key: %w", err)
	}
	switch kk := k.(type) {
	case *rsa.PrivateKey:
		return kk, nil
	case *ecdsa.PrivateKey:
		return kk, nil
	case ed25519.PrivateKey:
		return kk, nil
	}
	return nil, errors.New("pki: unsupported private key type")
}

// NewCSR builds a certificate request for names (the first becomes the CN).
func NewCSR(key crypto.Signer, names []string) ([]byte, error) {
	if len(names) == 0 {
		return nil, errors.New("pki: no names")
	}
	tpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names}
	return x509.CreateCertificateRequest(rand.Reader, tpl, key)
}

// ParseCertificatesPEM parses every CERTIFICATE block, in order.
func ParseCertificatesPEM(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("pki: parse certificate: %w", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("pki: no certificate found")
	}
	return out, nil
}

// EncodeCertificatesPEM encodes certs as concatenated PEM blocks.
func EncodeCertificatesPEM(certs ...*x509.Certificate) []byte {
	var b bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return b.Bytes()
}

// Fingerprint is the lower-case hex SHA-256 of the certificate DER.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// SPKIFingerprint is the lower-case hex SHA-256 of the SubjectPublicKeyInfo.
func SPKIFingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// PublicKeyFingerprint is the SPKIFingerprint of a certificate for this key.
func PublicKeyFingerprint(key crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// KeyMatchesCertificate returns nil when key is the private half of cert's key.
func KeyMatchesCertificate(key crypto.Signer, cert *x509.Certificate) error {
	return matchPublicKey(key.Public(), cert, "pki: private key does not match certificate")
}

func PublicKeyMatchesCertificate(key crypto.PublicKey, cert *x509.Certificate) error {
	return matchPublicKey(key, cert, "pki: CSR public key does not match certificate")
}

func matchPublicKey(key crypto.PublicKey, cert *x509.Certificate, mismatch string) error {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	pub, ok := cert.PublicKey.(equaler)
	if !ok {
		return errors.New("pki: unsupported certificate public key")
	}
	if !pub.Equal(key) {
		return errors.New(mismatch)
	}
	return nil
}

// Bundle is an issued certificate in parsed form: leaf first, then the chain.
type Bundle struct {
	Leaf  *x509.Certificate
	Chain []*x509.Certificate // intermediates, nearest issuer first
}

// ParseBundle splits a PEM bundle into leaf and chain.
func ParseBundle(pemData []byte) (Bundle, error) {
	certs, err := ParseCertificatesPEM(pemData)
	if err != nil {
		return Bundle{}, err
	}
	return Bundle{Leaf: certs[0], Chain: certs[1:]}, nil
}

// PEM returns leaf followed by chain.
func (b Bundle) PEM() []byte {
	return EncodeCertificatesPEM(append([]*x509.Certificate{b.Leaf}, b.Chain...)...)
}

// EncodePFX builds a PKCS#12 file with the key, the leaf and the full chain.
func EncodePFX(key crypto.Signer, b Bundle, password vault.Secret) ([]byte, error) {
	return EncodePFXWithEncryption(key, b, password, PFXModern)
}

type PFXEncryption string

const (
	PFXModern     PFXEncryption = "modern"
	PFXCompatible PFXEncryption = "compatible"
)

// EncodePFXWithEncryption selects an encoder preset supplied by go-pkcs12.
func EncodePFXWithEncryption(key crypto.Signer, b Bundle, password vault.Secret, encryption PFXEncryption) ([]byte, error) {
	return encodePFX(key, b, password, encryption, false)
}

// EncodeExportPFX costs more to guess offline when the recipient can use
// PBKDF2. Legacy PBE keeps its compatibility preset.
func EncodeExportPFX(key crypto.Signer, b Bundle, password vault.Secret, encryption PFXEncryption) ([]byte, error) {
	return encodePFX(key, b, password, encryption, true)
}

func encodePFX(key crypto.Signer, b Bundle, password vault.Secret, encryption PFXEncryption, export bool) ([]byte, error) {
	if err := KeyMatchesCertificate(key, b.Leaf); err != nil {
		return nil, err
	}
	encoder := pkcs12.Modern
	switch encryption {
	case PFXModern:
		if export {
			encoder = encoder.WithIterations(600_000)
		}
	case PFXCompatible:
		encoder = pkcs12.LegacyDES
	default:
		return nil, errors.New("pki: unsupported PFX encryption")
	}
	return encoder.Encode(key, b.Leaf, b.Chain, string(password.Reveal()))
}

// DecodePFX reads a PKCS#12 file back (used by tests and import verification).
func DecodePFX(data []byte, password vault.Secret) (crypto.Signer, Bundle, error) {
	k, leaf, chain, err := pkcs12.DecodeChain(data, string(password.Reveal()))
	if err != nil {
		return nil, Bundle{}, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, Bundle{}, errors.New("pki: pfx key is not a signer")
	}
	return s, Bundle{Leaf: leaf, Chain: chain}, nil
}
