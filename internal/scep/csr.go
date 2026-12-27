package scep

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"net"
	"slices"
	"strings"
	"unicode"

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
	oidKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidUPN              = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	// The last five are from RFC 2985 and RFC 4519. Windows and Cisco devices send them.
	subjectTypes = map[string]string{
		"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.8": "ST", "2.5.4.7": "L", "2.5.4.5": "SERIALNUMBER",
		"1.2.840.113549.1.9.1": fieldEmail, "0.9.2342.19200300.100.1.1": "UID", "0.9.2342.19200300.100.1.25": fieldDomain,
		"1.2.840.113549.1.9.2": fieldUnstructured, "1.2.840.113549.1.9.8": "UNSTRUCTUREDADDRESS",
	}
)

// Subject fields with a string type of their own, see encodeField.
const (
	fieldEmail        = "EMAILADDRESS"
	fieldDomain       = "DC"
	fieldUnstructured = "UNSTRUCTUREDNAME"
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
	challenge string // the challenge password inside the request
	secret    string // what authorizes a new device: the challenge password, or with EST the password of the login
	identity  identity
	subject   []byte // the checked subject, encoded here
	san       []byte // the checked alternative names, encoded here, nil when absent
	keyType   string
	hash      string // of the request
	key       string // of the public key
	validated bool   // by Intune
	mark      string // of a device identity profile, no longer part of identity, see unmark
	hidden    bool   // identity is empty, because the mark was somewhere else in it
}

func badCSR(cause string) error { return refuse(wire.BadRequest, cause) }

// parseCSR reads a request for an RSA key, or for an elliptic curve key as well
// when curves says that the protocol can certify one.
func parseCSR(der []byte, curves bool) (*request, error) {
	if len(der) == 0 || len(der) > maxCSR {
		return nil, badCSR(causeCSR)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, badCSR(causeCSR)
	}
	switch csr.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA, x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
	case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		if !curves {
			return nil, refuse(wire.BadAlg, causeAlgorithm)
		}
	default:
		return nil, refuse(wire.BadAlg, causeAlgorithm)
	}
	r := &request{csr: csr, hash: digestOf(csr.Raw), key: digestOf(csr.RawSubjectPublicKeyInfo)}
	switch key := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.E == 65537 {
			r.keyType = map[int]string{2048: "rsa-2048", 3072: "rsa-3072", 4096: "rsa-4096"}[key.N.BitLen()]
		}
	case *ecdsa.PublicKey:
		r.keyType = map[elliptic.Curve]string{elliptic.P256(): string(pki.ECDSAP256), elliptic.P384(): string(pki.ECDSAP384)}[key.Curve]
	}
	if r.keyType == "" {
		return nil, refuse(wire.BadAlg, causeKeyType)
	}
	if r.challenge, err = x509util.ParseChallengePassword(der); err != nil || len(r.challenge) > maxCSR {
		return nil, badCSR(causeCSR)
	}
	r.secret = r.challenge
	if r.identity.Subject, r.subject, err = parseSubject(csr.RawSubject); err != nil {
		return nil, err
	}
	var san []byte
	for _, e := range csr.Extensions {
		switch {
		case e.Id.Equal(oidSAN):
			if san != nil {
				return nil, badCSR(causeCSR)
			}
			san = e.Value
		case e.Id.Equal(oidBasicConstraints):
			if !pki.EndEntityConstraints(e.Value) {
				return nil, badCSR(causeCA)
			}
			// Every other extension is ignored, also a critical one, as Android and
			// Windows send. Usages, policies and identifiers of the certificate come
			// from the profile and the CA. For AD CS see checkContent.
		}
	}
	if san != nil {
		if r.identity.SANs, err = parseSANs(csr, san); err != nil {
			return nil, err
		}
		if r.san, err = encodeSANs(r.identity.SANs); err != nil {
			return nil, badCSR(causeSAN)
		}
	}
	if len(r.identity.SANs) == 0 && r.identity.commonName() == "" {
		return nil, badCSR(causeNoName)
	}
	// Last, because it costs the most, and more with every bit of the key.
	if csr.CheckSignature() != nil {
		return nil, refuse(wire.BadMessageCheck, causeSignature)
	}
	return r, nil
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// parseSubject also returns the subject encoded again from the values it has
// read, so that the CA never signs bytes a device chose.
func parseSubject(raw []byte) ([]attribute, []byte, error) {
	return readSubject(raw, false)
}

func readSubject(raw []byte, acmeLeaf bool) ([]attribute, []byte, error) {
	var sequence pkix.RDNSequence
	if rest, err := asn1.Unmarshal(raw, &sequence); err != nil || len(rest) != 0 {
		return nil, nil, badCSR(causeCSR)
	}
	out := []attribute{}
	for _, set := range sequence {
		if len(set) == 0 {
			return nil, nil, badCSR(causeSubject)
		}
		for i, entry := range set {
			if acmeLeaf && organizationField(entry.Type) {
				continue
			}
			kind := subjectTypes[entry.Type.String()]
			value, ok := entry.Value.(string)
			if kind == "" {
				return nil, nil, badCSR(causeSubjectField)
			}
			if !ok || !cleanText(value, fieldLimit(kind)) || (kind == "CN" && len([]rune(value)) > 64) ||
				(kind == "CN" && slices.ContainsFunc(out, func(a attribute) bool { return a.Type == "CN" })) {
				return nil, nil, badCSR(causeSubject)
			}
			if set[i].Value, ok = encodeField(kind, value); !ok {
				return nil, nil, badCSR(causeSubject)
			}
			out = append(out, attribute{kind, value})
		}
	}
	encoded, err := asn1.Marshal(sequence)
	if err != nil {
		return nil, nil, badCSR(causeSubject)
	}
	return out, encoded, nil
}

// fieldLimit is the longest value of a subject field. RFC 5280 allows 255
// characters in an email address.
func fieldLimit(kind string) int {
	if kind == fieldEmail {
		return 255
	}
	return 128
}

// encodeField returns the value with the string type that its definition asks
// for. An email address and a domain component are IA5String only (RFC 5280,
// appendix A.1), an unstructured name should be one if it can (RFC 2985, section
// 5.4.2). Every other field is a DirectoryString, for which the ASN.1 package
// chooses PrintableString or UTF8String.
func encodeField(kind, value string) (any, bool) {
	ascii := namepolicy.ASCII(value)
	switch {
	case kind == fieldEmail && strings.Count(value, "@") != 1, (kind == fieldEmail || kind == fieldDomain) && !ascii:
		return nil, false
	case kind == fieldEmail, kind == fieldDomain, kind == fieldUnstructured && ascii:
		return asn1.RawValue{Tag: asn1.TagIA5String, Bytes: []byte(value)}, true
	}
	return value, true
}

// cleanText keeps control and invisible characters out of names, inventory and
// audit rows.
func cleanText(s string, limit int) bool {
	if s == "" || len(s) > limit || strings.TrimSpace(s) != s {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return r < ' ' || (r >= 0x7f && r < 0xa0) || r == 0xfffd || unicode.Is(unicode.Cf, r)
	})
}

// otherName is an alternative name that holds a user principal name.
type otherName struct {
	Type  asn1.ObjectIdentifier
	Value string `asn1:"explicit,tag:0,utf8"`
}

func encodeUPN(upn string) ([]byte, error) {
	return asn1.MarshalWithParams(otherName{oidUPN, upn}, "tag:0")
}

// encodeSANs writes the extension from the checked names, so that the
// certificate says exactly what the profile allowed and the operator sees.
func encodeSANs(sans []pki.SAN) ([]byte, error) {
	var out []asn1.RawValue
	for _, san := range sans {
		entry := asn1.RawValue{Class: asn1.ClassContextSpecific, Bytes: []byte(san.Value)}
		switch san.Type {
		case pki.SANEmail:
			entry.Tag = 1
		case pki.SANDNS:
			entry.Tag = 2
		case pki.SANURI:
			entry.Tag = 6
		case pki.SANIP:
			ip := net.ParseIP(san.Value)
			if four := ip.To4(); four != nil {
				ip = four
			}
			entry.Tag, entry.Bytes = 7, ip
		case pki.SANUPN:
			der, err := encodeUPN(san.Value)
			if err != nil {
				return nil, err
			}
			out = append(out, asn1.RawValue{FullBytes: der})
			continue
		}
		if entry.Tag == 0 || len(entry.Bytes) == 0 || (san.Type != pki.SANIP && !namepolicy.ASCII(san.Value)) {
			return nil, badCSR(causeSAN)
		}
		out = append(out, entry)
	}
	return asn1.Marshal(out)
}

// parseSANs reads every alternative name and refuses an unknown kind. csr holds
// the names as crypto/x509 read them, from a request or a certificate.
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
	var uris []string
	for _, e := range entries {
		if e.Class != asn1.ClassContextSpecific {
			return nil, badCSR(causeSAN)
		}
		switch e.Tag {
		case 1, 2, 6, 7: // email, DNS, URI and IP address are parsed by crypto/x509
			known++
			if e.Tag == 6 {
				uris = append(uris, string(e.Bytes))
			}
		case 0:
			var other otherName
			if rest, err := asn1.UnmarshalWithParams(e.FullBytes, &other, "tag:0"); err != nil || len(rest) != 0 || !other.Type.Equal(oidUPN) || !strings.Contains(other.Value, "@") {
				return nil, badCSR(causeSAN)
			}
			// The parser ignores further fields and accepts other string types.
			if der, err := encodeUPN(other.Value); err != nil || !bytes.Equal(der, e.FullBytes) {
				return nil, badCSR(causeSAN)
			}
			if err := add(pki.SANUPN, other.Value); err != nil {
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
	for i, uri := range uris {
		// The text stays as requested, because programs compare it. It must be the
		// usual form of the URI that the profile checks, apart from its case.
		if i >= len(csr.URIs) || !strings.EqualFold(uri, csr.URIs[i].String()) {
			return nil, badCSR(causeSAN)
		}
		if err := add(pki.SANURI, uri); err != nil {
			return nil, err
		}
	}
	return out, nil
}
