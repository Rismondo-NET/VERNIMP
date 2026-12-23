package netguard

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// AddressList is a configured set of networks. It is what an environment label
// is bound to: a label alone never makes an address acceptable. It holds
// networks and addresses only: a host name can lead anywhere, so it is never an
// entry, and what a host name resolves to is checked against the networks.
type AddressList struct {
	Prefixes []netip.Prefix
	// Direct holds the addresses and networks added in the console. They must
	// not authorize alternate routes such as NAT64 or 6to4. A mapped IPv4
	// address is the same address on a dual stack.
	Direct []netip.Prefix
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
	return slices.ContainsFunc(l.Networks(), func(a netip.Prefix) bool {
		return slices.ContainsFunc(o.Networks(), a.Overlaps)
	})
}

// Networks returns every entry as a network, a single address included.
func (l AddressList) Networks() []netip.Prefix { return slices.Concat(l.Prefixes, l.Direct) }

// Empty reports whether nothing is listed.
func (l AddressList) Empty() bool { return len(l.Prefixes)+len(l.Direct) == 0 }

// Allows reports whether addr is in the list. An empty list allows nothing. The
// host the address was reached through does not matter: the address is what is
// checked.
func (l AddressList) Allows(_ string, addr netip.Addr) bool {
	for _, p := range l.Direct {
		if addr.Zone() == "" && p.Contains(addr.Unmap()) {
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

// PublicPart is the list without every private address, for a tenant whose own
// private networks are assigned one by one.
func (l AddressList) PublicPart() AddressList {
	var out AddressList
	for _, p := range l.Prefixes {
		rest, err := WithoutNetworks(p, privateNetworks, 256)
		if err != nil {
			continue
		}
		out.Prefixes = append(out.Prefixes, rest...)
	}
	return out
}
