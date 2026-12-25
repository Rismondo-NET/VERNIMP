package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
)

const maxCSRBytes = 16 << 10

var (
	requestSAN                  = asn1.ObjectIdentifier{2, 5, 29, 17}
	requestExtensions           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}
	requestCommonName           = asn1.ObjectIdentifier{2, 5, 4, 3}
	requestBasicConstraints     = asn1.ObjectIdentifier{2, 5, 29, 19}
	enrollmentIgnoredExtensions = []asn1.ObjectIdentifier{
		{2, 5, 29, 15},               // keyUsage
		{2, 5, 29, 37},               // extendedKeyUsage
		{2, 5, 29, 14},               // subjectKeyIdentifier
		{1, 3, 6, 1, 5, 5, 7, 1, 24}, // TLS feature
	}
)

// DecodeCSRPEM accepts one PEM certificate request, with no headers or other content.
func DecodeCSRPEM(data []byte) ([]byte, error) {
	if len(data) > maxCSRBytes {
		return nil, errors.New("the CSR must be at most 16 KiB")
	}
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	if block == nil || !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE REQUEST-----")) ||
		block.Type != "CERTIFICATE REQUEST" || len(block.Headers) > 0 || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("upload one PEM certificate signing request")
	}
	return block.Bytes, nil
}

// ValidateEnrollmentCSR accepts DNS or IP SANs and the non-critical extensions
// the issuer ignores. Callers still check their identifier and key policies.
func ValidateEnrollmentCSR(der []byte) (*x509.CertificateRequest, string, error) {
	return validateCSR(der, true)
}

func validateCSR(der []byte, enrollment bool) (*x509.CertificateRequest, string, error) {
	req, err := signedCSR(der)
	if err != nil {
		return nil, "", err
	}
	if err := checkCSRNames(req, enrollment); err != nil {
		return nil, "", err
	}
	keyType := csrKeyType(req.PublicKey)
	if keyType == "" {
		return nil, "", refusedKey(req.PublicKey)
	}
	return req, keyType, nil
}

// signedCSR reads a request with nothing but one extension request in it, whose
// sender has shown to have the private key.
func signedCSR(der []byte) (*x509.CertificateRequest, error) {
	if len(der) == 0 || len(der) > maxCSRBytes {
		return nil, errors.New("the CSR is empty or too large")
	}
	req, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, errors.New("the CSR could not be parsed")
	}
	switch req.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
	default:
		return nil, errors.New("the CSR signature algorithm is unsupported")
	}
	if req.CheckSignature() != nil {
		return nil, errors.New("the CSR signature could not be verified")
	}
	return req, checkCSRAttributes(req)
}

func checkCSRAttributes(req *x509.CertificateRequest) error {
	var raw struct {
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes []asn1.RawValue `asn1:"tag:0"`
	}
	if rest, err := asn1.Unmarshal(req.RawTBSCertificateRequest, &raw); err != nil || len(rest) != 0 || len(raw.Attributes) != 1 {
		return errors.New("the CSR must contain one extension request attribute")
	}
	var attribute struct {
		Type   asn1.ObjectIdentifier
		Values asn1.RawValue
	}
	rest, err := asn1.Unmarshal(raw.Attributes[0].FullBytes, &attribute)
	if err != nil || len(rest) != 0 || !attribute.Type.Equal(requestExtensions) ||
		attribute.Values.Class != asn1.ClassUniversal || attribute.Values.Tag != asn1.TagSet || !attribute.Values.IsCompound {
		return errors.New("the CSR contains an unsupported attribute")
	}
	var entries []asn1.RawValue
	if rest, err := asn1.UnmarshalWithParams(attribute.Values.FullBytes, &entries, "set"); err != nil || len(rest) != 0 || len(entries) != 1 {
		return errors.New("the CSR must contain one extension request attribute value")
	}
	return nil
}

func checkCSRNames(req *x509.CertificateRequest, enrollment bool) error {
	var subject pkix.RDNSequence
	rest, err := asn1.Unmarshal(req.RawSubject, &subject)
	if err != nil || len(rest) != 0 || len(subject) > 1 {
		return errors.New("the CSR subject may contain only one common name")
	}
	for _, set := range subject {
		if len(set) != 1 || !set[0].Type.Equal(requestCommonName) {
			return errors.New("the CSR subject may contain only one common name")
		}
		if cn, ok := set[0].Value.(string); !ok || cn == "" {
			return errors.New("the CSR subject must contain a valid common name")
		}
	}
	san, err := csrSAN(req.Extensions, enrollment)
	if err != nil {
		return err
	}
	var entries []asn1.RawValue
	rest, err = asn1.Unmarshal(san, &entries)
	if err != nil || len(rest) != 0 || len(entries) == 0 || len(entries) > 100 {
		return errors.New("the CSR must contain between 1 and 100 subject alternative names")
	}
	for _, entry := range entries {
		if entry.Class != asn1.ClassContextSpecific || entry.IsCompound || (entry.Tag != 2 && !(enrollment && entry.Tag == 7)) {
			return errors.New("the CSR contains an unsupported subject alternative name")
		}
	}
	names := make(map[string]bool, len(entries))
	for _, dns := range req.DNSNames {
		name := strings.ToLower(dns)
		base := strings.TrimPrefix(name, "*.")
		if !namepolicy.ValidDNSName(base) || net.ParseIP(base) != nil || names[name] {
			return errors.New("the CSR must contain valid and unique DNS names")
		}
		names[name] = true
	}
	for _, ip := range req.IPAddresses {
		name := ip.String()
		if names[name] {
			return errors.New("the CSR must contain unique subject alternative names")
		}
		names[name] = true
	}
	cn := strings.ToLower(req.Subject.CommonName)
	if cn != "" && !names[cn] {
		return errors.New("the CSR common name must also be a subject alternative name")
	}
	return nil
}

func csrSAN(extensions []pkix.Extension, enrollment bool) ([]byte, error) {
	var san []byte
	for _, extension := range extensions {
		switch {
		case extension.Id.Equal(requestSAN):
			if san != nil {
				return nil, errors.New("the CSR repeats the subject alternative name extension")
			}
			san = extension.Value
		case !enrollment:
			return nil, errors.New("the CSR may request only the DNS name extension (subject alternative names)")
		case extension.Critical:
			return nil, errors.New("the CSR contains an unsupported critical extension")
		case extension.Id.Equal(requestBasicConstraints):
			if !EndEntityConstraints(extension.Value) {
				return nil, errors.New("the CSR basic constraints must describe an end-entity certificate")
			}
		case slices.ContainsFunc(enrollmentIgnoredExtensions, extension.Id.Equal):
			// The issuer derives these extensions from its own certificate policy.
		default:
			return nil, errors.New("the CSR contains an unsupported extension")
		}
	}
	return san, nil
}

// EndEntityConstraints reports whether the basic constraints of a request do not
// ask for a CA. A path length alone does not: Windows sends one for a device.
func EndEntityConstraints(der []byte) bool {
	var fields []asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &fields); err != nil || len(rest) != 0 {
		return false
	}
	if len(fields) != 0 && fields[0].Tag == asn1.TagBoolean {
		var isCA bool
		if _, err := asn1.Unmarshal(fields[0].FullBytes, &isCA); err != nil || isCA {
			return false
		}
		fields = fields[1:]
	}
	if len(fields) == 1 {
		var length int
		_, err := asn1.Unmarshal(fields[0].FullBytes, &length)
		return err == nil && length >= 0
	}
	return len(fields) == 0
}

// RequestCSR validates a portal CSR against the reviewed DNS names and key policy.
func RequestCSR(data []byte, names []string) ([]byte, error) {
	der, err := DecodeCSRPEM(data)
	if err != nil {
		return nil, err
	}
	csr, keyType, err := validateCSR(der, false)
	if err != nil {
		return nil, err
	}
	if !KeyPolicy(keyType).Valid() {
		return nil, errors.New("the CSR public key must use RSA-3072 or ECDSA P-256")
	}
	got := make([]string, len(csr.DNSNames))
	for i, name := range csr.DNSNames {
		got[i] = strings.ToLower(name)
	}
	slices.Sort(got)
	want := slices.Clone(names)
	slices.Sort(want)
	if !slices.Equal(want, got) {
		return nil, errors.New("the DNS names in the CSR must match the request")
	}
	return der, nil
}

func CSRPublicKey(der []byte) (crypto.PublicKey, KeyPolicy, error) {
	csr, keyType, err := validateCSR(der, false)
	if err != nil {
		return nil, "", err
	}
	policy := KeyPolicy(keyType)
	if !policy.Valid() {
		return nil, "", errors.New("the stored CSR public key is unsupported")
	}
	return csr.PublicKey, policy, nil
}

// RequestedKey returns the public key of a CSR whose content another policy has
// already accepted, such as that of a SCEP profile.
func RequestedKey(der []byte) (crypto.PublicKey, error) {
	req, err := x509.ParseCertificateRequest(der)
	if err != nil || req.CheckSignature() != nil {
		return nil, errors.New("the stored CSR is damaged")
	}
	return req.PublicKey, nil
}

// refusedKey names the key of the request and the ones to use instead.
func refusedKey(publicKey crypto.PublicKey) error {
	uses := "a key type that VERNIMP does not accept"
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		uses = fmt.Sprintf("RSA %d", key.N.BitLen())
		if key.E != 65537 {
			uses += " with a public exponent other than 65537"
		}
	case *ecdsa.PublicKey:
		uses = "the elliptic curve " + key.Curve.Params().Name
	}
	return fmt.Errorf("This request uses %s. Use RSA 3072, RSA 4096 or an ECDSA key on P-256 or P-384.", uses)
}

func csrKeyType(publicKey crypto.PublicKey) string {
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		if key.E == 65537 {
			switch key.N.BitLen() {
			case 3072:
				return string(RSA3072)
			case 4096:
				return string(RSA4096)
			}
		}
	case *ecdsa.PublicKey:
		switch key.Curve {
		case elliptic.P256():
			return string(ECDSAP256)
		case elliptic.P384():
			return string(ECDSAP384)
		}
	}
	return ""
}
