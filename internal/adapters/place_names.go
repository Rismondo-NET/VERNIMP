package adapters

import (
	"crypto/x509"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// PlaceNameCheck refuses a pairing whose place cannot be served under the
// names involved, before anything is sent to the target. It reads and writes
// nothing.
//
// target is the DNS name the enrolled target identifies itself by, empty when
// it is not known. names are the DNS names the certificate holds or will hold,
// nil when they are not known. An adapter checks only what it was given: an
// empty target or nil names prove nothing either way.
type PlaceNameCheck interface {
	CheckPlaceNames(b Binding, target string, names []string) error
}

// PlaceKeyCheck is implemented by an adapter with places that cannot use every
// key type. It checks a pairing or change of key policy without contacting the
// target. A place that keeps the key type may use Binding.CurrentKey if known.
type PlaceKeyCheck interface {
	CheckPlaceKey(b Binding, key pki.KeyPolicy) error
}

// PlaceIssuerCheck is implemented by an adapter whose places do not take the
// certificates of every authority. issuers are certificates of the authority as
// far as they are known. It reads and writes nothing.
type PlaceIssuerCheck interface {
	CheckPlaceIssuers(b Binding, issuers []*x509.Certificate) error
}

// LeafNames are the DNS names a TLS client matches the leaf against: its DNS
// subject alternative names, or its common name when it has none.
func LeafNames(leaf *x509.Certificate) []string {
	if leaf == nil {
		return nil
	}
	if len(leaf.DNSNames) > 0 {
		return append([]string(nil), leaf.DNSNames...)
	}
	if leaf.Subject.CommonName != "" {
		return []string{leaf.Subject.CommonName}
	}
	return []string{}
}

// IssuerName is the name of the issuer as a person knows it: the common name,
// or without one the organizational unit or organization. Windows picks the name
// in the same order, so it can be compared with what an agent reports.
func IssuerName(c *x509.Certificate) string {
	for _, names := range [][]string{{c.Issuer.CommonName}, c.Issuer.OrganizationalUnit, c.Issuer.Organization} {
		if len(names) != 0 && names[0] != "" {
			return names[0]
		}
	}
	return ""
}
