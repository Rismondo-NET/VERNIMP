package netguard

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// AddressList is a configured set of networks. It is what an environment label
// is bound to: a label alone never makes an address acceptable. It holds
// networks and addresses only: a host name can lead anywhere, so it is never an
// entry, and what a host name resolves to is checked against the networks.
type AddressList struct {
	Prefixes []netip.Prefix
	// Exact additions must not authorize alternate routes such as NAT64
	// or 6to4. A mapped IPv4 address is the same address on a dual stack.
	Exact []netip.Addr
}

var hostEntry = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)

// ParseAddressList reads CIDRs and single addresses. A host name is refused,
// and the error names the entry.
func ParseAddressList(entries []string) (AddressList, error) {
	var l AddressList
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if p, err := netip.ParsePrefix(e); err == nil {
			l.Prefixes = append(l.Prefixes, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(e); err == nil {
			a = a.Unmap()
			l.Prefixes = append(l.Prefixes, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		if hostEntry.MatchString(strings.TrimSuffix(e, ".")) {
			return AddressList{}, fmt.Errorf("%q is a host name: a device list takes networks (10.20.0.0/16) and addresses (10.20.0.1) only, because a name can lead to any address; list the network the device is in", e)
		}
		return AddressList{}, fmt.Errorf("%q is not a network or an address", e)
	}
	return l, nil
}

// Overlaps reports whether the two lists share an address.
func (l AddressList) Overlaps(o AddressList) bool {
	for _, ip := range l.Exact {
		if o.Allows("", ip) {
			return true
		}
	}
	for _, ip := range o.Exact {
		if l.Allows("", ip) {
			return true
		}
	}
	for _, a := range l.Prefixes {
		for _, b := range o.Prefixes {
			if a.Overlaps(b) {
				return true
			}
		}
	}
	return false
}

// Allows reports whether addr is in the list. An empty list allows nothing. The
// host the address was reached through does not matter: the address is what is
// checked.
func (l AddressList) Allows(_ string, addr netip.Addr) bool {
	for _, exact := range l.Exact {
		if exact == addr.Unmap() && addr.Zone() == "" {
			return true
		}
	}
	a := unwrap(addr)
	for _, p := range l.Prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
