package deploy

import (
	"net"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CheckName is the one name of these that a live check asks for: the first that
// is no address, a wildcard only if there is no other.
func CheckName(names []string) string {
	wildcard := ""
	for _, n := range names {
		switch {
		case net.ParseIP(n) != nil:
		case !strings.HasPrefix(n, "*."):
			return n
		case wildcard == "":
			wildcard = n
		}
	}
	return wildcard
}

// AddressEndpoint is where a place that takes its endpoint from the target is
// checked. A target that VERNIMP reaches by its IP address is used under a name,
// so the check asks for the name saved with the place. Without one it is chosen
// from the names of the certificate, unless they contain the address.
//
// The saved name stays through renewals and for another certificate: one that
// does not cover it is reported.
func AddressEndpoint(ep store.Endpoint, saved []store.Endpoint, names []string) store.Endpoint {
	address := net.ParseIP(ep.Host)
	if address == nil {
		return ep
	}
	if len(saved) == 1 && saved[0].SNI != "" {
		ep.SNI = saved[0].SNI
		return ep
	}
	if ep.SNI != "" && net.ParseIP(ep.SNI) == nil || slices.ContainsFunc(names, func(n string) bool { return address.Equal(net.ParseIP(n)) }) {
		return ep
	}
	if name := CheckName(names); name != "" {
		ep.SNI = name
	}
	return ep
}

// SavedAddress is what a place keeps of such an endpoint: nothing without a name.
func SavedAddress(ep store.Endpoint) []store.Endpoint {
	if net.ParseIP(ep.Host) == nil || ep.SNI == "" || net.ParseIP(ep.SNI) != nil {
		return nil
	}
	return []store.Endpoint{ep}
}
