// Package leafnames selects bounded display text from a public TLS leaf.
// These names never identify a version or decide whether a check succeeded.
package leafnames

import (
	"crypto/x509"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
)

// Names deliberately omits the full subject, email, URI and other SAN types.
type Names struct {
	CommonName   string   `json:"commonName,omitempty"`
	DNSNames     []string `json:"dnsNames,omitempty"`
	MoreDNSNames bool     `json:"moreDNSNames,omitempty"`
}

// Same allowlist as the Windows agent. Never accept a DN, email, markup,
// bidi overrides or control characters as a display name.
const letters = `A-Za-z0-9\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}`

var label = regexp.MustCompile(`^[` + letters + `*][` + letters + ` ._*(),:/+-]{0,63}$`)

// ValidLabel reports whether an optional subject or Windows name can be shown.
func ValidLabel(s string) bool {
	return s == "" || (label.MatchString(s) && strings.TrimSpace(s) == s)
}

// ValidIssuer reports whether a choice can name this issuer. The name is text
// from a certificate, so more is allowed than in a label.
func ValidIssuer(s string) bool {
	return s != "" && len(s) <= 256 && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// FromCertificate extracts only the names actually on this leaf. Never fall
// back to the requested identifiers, SNI or a different version.
func FromCertificate(cert *x509.Certificate) *Names {
	n := &Names{}
	if ValidLabel(cert.Subject.CommonName) {
		n.CommonName = cert.Subject.CommonName
	}
	for _, raw := range cert.DNSNames {
		if len(raw) > 253 || !namepolicy.ASCII(raw) {
			continue
		}
		dns := strings.ToLower(raw)
		host := strings.TrimPrefix(dns, "*.")
		// Single-label hosts are valid display text on internal certificates.
		if !strings.Contains(host, ".") {
			host += ".invalid"
		}
		if !namepolicy.ValidDNSName(host) || slices.Contains(n.DNSNames, dns) {
			continue
		}
		if len(n.DNSNames) == 16 {
			n.MoreDNSNames = true
			break
		}
		n.DNSNames = append(n.DNSNames, dns)
	}
	if n.CommonName == "" && len(n.DNSNames) == 0 {
		return nil
	}
	return n
}
