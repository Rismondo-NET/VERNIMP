package windowscrl

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"net/url"
	"slices"
	"strings"
)

// DistributionURLs reads only direct, all-reasons URI distribution points.
// x509.Certificate.CRLDistributionPoints alone omits the reasons and CRL issuer.
func DistributionURLs(leaf *x509.Certificate) ([]string, error) {
	for _, e := range leaf.Extensions {
		if e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 31}) {
			return distributionURLs(e.Value)
		}
	}
	return nil, nil
}

func distributionURLs(der []byte) ([]string, error) {
	var points []asn1.RawValue
	rest, err := asn1.Unmarshal(der, &points)
	if err != nil || len(rest) != 0 || len(points) == 0 || len(points) > 16 {
		return nil, errors.New("invalid distribution point list")
	}
	return pointURLs(points)
}

// A direct DistributionPoint and an unrestricted IssuingDistributionPoint
// have the same single field. Both use a fullName containing URI names.
func pointURLs(points []asn1.RawValue) ([]string, error) {
	invalid := errors.New("unsupported distribution point; a direct full-list address is required")
	var out []string
	for _, point := range points {
		if point.Class != asn1.ClassUniversal || point.Tag != asn1.TagSequence || !point.IsCompound {
			return nil, invalid
		}
		// DistributionPoint ::= SEQUENCE { distributionPoint [0] DistributionPointName, ... }.
		// Reject every additional field, including IDP scope and indirect flags.
		var name, full asn1.RawValue
		rest, err := asn1.Unmarshal(point.Bytes, &name)
		if err != nil || len(rest) != 0 || !tag(name, 0, true) {
			return nil, invalid
		}
		rest, err = asn1.Unmarshal(name.Bytes, &full)
		if err != nil || len(rest) != 0 || !tag(full, 0, true) || len(full.Bytes) == 0 {
			return nil, invalid
		}
		for names := full.Bytes; len(names) > 0; {
			var uri asn1.RawValue
			names, err = asn1.Unmarshal(names, &uri)
			if err != nil || !tag(uri, 6, false) || len(uri.Bytes) == 0 || len(uri.Bytes) > 2048 || len(out) >= 32 {
				return nil, invalid
			}
			addr := string(uri.Bytes)
			u, err := url.Parse(addr)
			// A Windows file share can use backslashes. Never render user
			// information, query strings from HTTP URLs or opaque file paths.
			if strings.HasPrefix(strings.ToLower(addr), "file:") {
				out = append(out, "File share (unsupported)")
				continue
			}
			if err != nil || u.Scheme == "" || u.User != nil || strings.ContainsAny(addr, "#\\") ||
				strings.IndexFunc(addr, func(r rune) bool { return r < 33 || r > 126 }) >= 0 ||
				(u.Scheme != "ldap" && u.Scheme != "ldaps" && strings.Contains(addr, "?")) {
				out = append(out, "Unsupported address (hidden)")
				continue
			}
			out = append(out, u.Scheme+addr[len(u.Scheme):])
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func tag(v asn1.RawValue, n int, compound bool) bool {
	return v.Class == asn1.ClassContextSpecific && v.Tag == n && v.IsCompound == compound
}

// matchesScope compares the addresses in the list with those of the
// distribution point that it has to cover (RFC 5280, 6.3.3 b). One in common is
// enough. They are used for comparison only, never as new download locations.
// The placeholders of unusable addresses match nothing.
func matchesScope(der []byte, scope []string) bool {
	var point asn1.RawValue
	rest, err := asn1.Unmarshal(der, &point)
	if err != nil || len(rest) != 0 {
		return false
	}
	names, err := pointURLs([]asn1.RawValue{point})
	return err == nil && slices.ContainsFunc(names, func(name string) bool {
		return strings.Contains(name, "://") && slices.Contains(scope, name)
	})
}
