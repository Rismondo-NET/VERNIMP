package adapters

import "crypto/x509"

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
