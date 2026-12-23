package scep

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"net"
	"slices"
	"strings"

	wire "github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

const (
	maxCSR   = 16 << 10
	maxNames = 50
)

var (
	oidSAN              = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidUPN              = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	subjectTypes        = map[string]string{
		"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.8": "ST", "2.5.4.7": "L", "2.5.4.5": "SERIALNUMBER",
	}
)

type attribute struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// identity is what a request asks to be called. It is recorded with the request
// and shown to the operator.
type identity struct {
	Subject []attribute `json:"subject"`
	SANs    []pki.SAN   `json:"sans"`
}

func (i identity) commonName() string {
	for _, a := range i.Subject {
		if a.Type == "CN" {
			return a.Value
		}
	}
	return ""
}

// names are the values an inventory entry is found under: the alternative names,
// or the common name when there are none.
func (i identity) names() []string {
	var out []string
	for _, s := range i.SANs {
		if !slices.Contains(out, s.Value) {
			out = append(out, s.Value)
		}
	}
	if len(out) == 0 {
		out = append(out, i.commonName())
	}
	return out
}

func (i identity) equal(o identity) bool {
	sorted := func(s []pki.SAN) []pki.SAN {
		s = slices.Clone(s)
		slices.SortFunc(s, func(a, b pki.SAN) int {
			return strings.Compare(string(a.Type)+a.Value, string(b.Type)+b.Value)
		})
		return s
	}
	return slices.Equal(i.Subject, o.Subject) && slices.Equal(sorted(i.SANs), sorted(o.SANs))
}

// inventory is the identity as the certificate views show it.
func (i identity) inventory() *pki.Identity {
	out := &pki.Identity{SANs: i.SANs}
	for _, a := range i.Subject {
		switch a.Type {
		case "CN":
			out.CommonName = a.Value
		case "O":
			out.Subject.Organization = a.Value
		case "OU":
			out.Subject.OrganizationalUnit = a.Value
		case "C":
			out.Subject.Country = a.Value
		case "ST":
			out.Subject.State = a.Value
		case "L":
			out.Subject.Locality = a.Value
		}
	}
	return out
}

// request is a certificate request whose own signature has been checked. Its
// names still have to pass the profile.
type request struct {
	csr       *x509.CertificateRequest
	challenge string
	identity  identity
	san       []byte // the subject alternative names exactly as requested, nil when absent
	keyType   string
	hash      string // of the request
	key       string // of the public key
	validated bool   // by Intune
}

func badCSR(cause string) error { return refuse(wire.BadRequest, cause) }

func parseCSR(der []byte) (*request, error) {
	if len(der) == 0 || len(der) > maxCSR {
		return nil, badCSR(causeCSR)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, badCSR(causeCSR)
	}
	switch csr.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA, x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
	default:
		return nil, refuse(wire.BadAlg, causeAlgorithm)
	}
	if csr.CheckSignature() != nil {
		return nil, refuse(wire.BadMessageCheck, causeSignature)
	}
	r := &request{csr: csr, hash: digestOf(csr.Raw), key: digestOf(csr.RawSubjectPublicKeyInfo)}
	if key, ok := csr.PublicKey.(*rsa.PublicKey); ok && key.E == 65537 {
		switch key.N.BitLen() {
		case 2048, 3072, 4096:
			r.keyType = map[int]string{2048: "rsa-2048", 3072: "rsa-3072", 4096: "rsa-4096"}[key.N.BitLen()]
		}
	}
	if r.keyType == "" {
		return nil, refuse(wire.BadAlg, causeKeyType)
	}
	if r.challenge, err = x509util.ParseChallengePassword(der); err != nil || len(r.challenge) > maxCSR {
		return nil, badCSR(causeCSR)
	}
	if r.identity.Subject, err = parseSubject(csr.RawSubject); err != nil {
		return nil, err
	}
	for _, e := range csr.Extensions {
		switch {
		case e.Id.Equal(oidSAN):
			if r.san != nil {
				return nil, badCSR(causeCSR)
			}
			r.san = e.Value
		case e.Id.Equal(oidBasicConstraints):
			var fields []asn1.RawValue
			if rest, err := asn1.Unmarshal(e.Value, &fields); err != nil || len(rest) != 0 {
				return nil, badCSR(causeCSR)
			}
			var ca bool
			if len(fields) != 0 {
				if _, err := asn1.Unmarshal(fields[0].FullBytes, &ca); err != nil || ca {
					return nil, badCSR(causeCA)
				}
			}
		case e.Critical:
			return nil, badCSR(causeExtension)
			// Every other extension is ignored. Usages, policies and identifiers of
			// the certificate come from the profile and the CA.
		}
	}
	if r.san != nil {
		if r.identity.SANs, err = parseSANs(csr, r.san); err != nil {
			return nil, err
		}
	}
	if len(r.identity.SANs) == 0 && r.identity.commonName() == "" {
		return nil, badCSR(causeNoName)
	}
	return r, nil
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func parseSubject(raw []byte) ([]attribute, error) {
	var sequence pkix.RDNSequence
	if rest, err := asn1.Unmarshal(raw, &sequence); err != nil || len(rest) != 0 {
		return nil, badCSR(causeCSR)
	}
	out := []attribute{}
	for _, set := range sequence {
		for _, entry := range set {
			kind := subjectTypes[entry.Type.String()]
			value, ok := entry.Value.(string)
			if kind == "" {
				return nil, badCSR(causeSubject)
			}
			if !ok || !cleanText(value, 128) || (kind == "CN" && len([]rune(value)) > 64) ||
				(kind == "CN" && slices.ContainsFunc(out, func(a attribute) bool { return a.Type == "CN" })) {
				return nil, badCSR(causeSubject)
			}
			out = append(out, attribute{kind, value})
		}
	}
	return out, nil
}

// cleanText keeps control characters out of names, inventory and audit rows.
func cleanText(s string, limit int) bool {
	if s == "" || len(s) > limit || strings.TrimSpace(s) != s {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || (r >= 0x7f && r < 0xa0) || r == 0xfffd })
}

// parseSANs reads every alternative name. An unknown kind is refused, because
// the extension is copied into the certificate as it was signed by the device.
func parseSANs(csr *x509.CertificateRequest, raw []byte) ([]pki.SAN, error) {
	var entries []asn1.RawValue
	if rest, err := asn1.Unmarshal(raw, &entries); err != nil || len(rest) != 0 || len(entries) == 0 || len(entries) > maxNames {
		return nil, badCSR(causeSAN)
	}
	var out []pki.SAN
	add := func(kind pki.SANType, value string) error {
		san := pki.SAN{Type: kind, Value: value}
		if !cleanText(value, 1024) || slices.Contains(out, san) {
			return badCSR(causeSAN)
		}
		out = append(out, san)
		return nil
	}
	known := 0
	for _, e := range entries {
		if e.Class != asn1.ClassContextSpecific {
			return nil, badCSR(causeSAN)
		}
		switch e.Tag {
		case 1, 2, 6, 7: // email, DNS, URI and IP address are parsed by crypto/x509
			known++
		case 0:
			var other struct {
				Type  asn1.ObjectIdentifier
				Value asn1.RawValue `asn1:"explicit,tag:0"`
			}
			var upn string
			if rest, err := asn1.UnmarshalWithParams(e.FullBytes, &other, "tag:0"); err != nil || len(rest) != 0 || !other.Type.Equal(oidUPN) {
				return nil, badCSR(causeSAN)
			}
			if rest, err := asn1.Unmarshal(other.Value.Bytes, &upn); err != nil || len(rest) != 0 || !strings.Contains(upn, "@") {
				return nil, badCSR(causeSAN)
			}
			if err := add(pki.SANUPN, upn); err != nil {
				return nil, err
			}
		default:
			return nil, badCSR(causeSAN)
		}
	}
	if len(csr.DNSNames)+len(csr.EmailAddresses)+len(csr.URIs)+len(csr.IPAddresses) != known {
		return nil, badCSR(causeSAN)
	}
	for _, name := range csr.DNSNames {
		// Wildcards are refused here for every profile.
		if !namepolicy.ValidDNSName(name) || net.ParseIP(name) != nil {
			return nil, badCSR(causeSAN)
		}
		if err := add(pki.SANDNS, strings.ToLower(name)); err != nil {
			return nil, err
		}
	}
	for _, ip := range csr.IPAddresses {
		if err := add(pki.SANIP, ip.String()); err != nil {
			return nil, err
		}
	}
	for _, email := range csr.EmailAddresses {
		if err := add(pki.SANEmail, email); err != nil {
			return nil, err
		}
	}
	for _, uri := range csr.URIs {
		if err := add(pki.SANURI, uri.String()); err != nil {
			return nil, err
		}
	}
	return out, nil
}
