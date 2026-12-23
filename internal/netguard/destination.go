package netguard

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// ParsePrivateAddresses accepts IPv4 private addresses and IPv6 unique local
// addresses, including prefixes wholly inside those ranges.
func ParsePrivateAddresses(entries []string) (AddressList, error) {
	var out AddressList
	for i, entry := range entries {
		e := strings.TrimSpace(entry)
		if strings.ContainsRune(e, '%') {
			return AddressList{}, fmt.Errorf("entry %d uses a zone ID. Enter the address without the zone ID", i+1)
		}
		one, err := ParseAddressList([]string{e})
		if err != nil {
			// A pasted URL or token may contain credentials. Identify the
			// entry by line and keep the parser's reason without echoing it.
			if hostEntry.MatchString(strings.TrimSuffix(e, ".")) {
				return AddressList{}, fmt.Errorf("entry %d is a host name. Enter a private IP address or network range", i+1)
			}
			return AddressList{}, fmt.Errorf("entry %d is not a network or an address", i+1)
		}
		p := one.Prefixes[0]
		if !p.IsValid() || !slices.ContainsFunc(privateNetworks, func(n netip.Prefix) bool {
			return n.Bits() <= p.Bits() && n.Contains(p.Addr())
		}) {
			return AddressList{}, fmt.Errorf("entry %d (%s) must be a private IP address or network range", i+1, p)
		}
		if p.IsSingleIP() {
			if err := DestinationPolicy(p.Addr().String(), one).Check(p.Addr().String(), p.Addr()); err != nil {
				return AddressList{}, fmt.Errorf("entry %d (%s) is blocked and cannot be allowed by this list", i+1, p.Addr())
			}
		}
		out.Prefixes = append(out.Prefixes, p)
	}
	return out, nil
}

// Strings returns the canonical addresses and ranges, masking host bits in prefixes.
func (l AddressList) Strings() []string {
	out := make([]string, 0, len(l.Prefixes)+len(l.Direct))
	for _, p := range l.Networks() {
		out = append(out, FormatEntry(p))
	}
	return out
}

var privateNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"),
}

var destinationSpecialRanges = []netip.Prefix{
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func destinationSpecialPurpose(a netip.Addr) bool {
	return slices.ContainsFunc(destinationSpecialRanges, func(p netip.Prefix) bool { return p.Contains(a) })
}

// DestinationPolicy allows the named host through public addresses or through
// explicitly permitted private addresses.
func DestinationPolicy(host string, private AddressList) Policy {
	return Policy{Hosts: []string{host}, PrivateWithin: &private}
}

// only answers every lookup with one address.
type only netip.Addr

func (o only) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.Addr(o)}, nil
}

// AddressDialer reaches a host through one of its addresses.
type AddressDialer struct {
	Address netip.Addr
	*Dialer
}

// PerAddress returns a dialer for each of the first limit addresses of host. A
// CA may use any of them, so a proof has to be looked for at every one. The
// policy is applied to each when it is dialled.
func (g *Guard) PerAddress(ctx context.Context, host string, p Policy, limit int) ([]AddressDialer, error) {
	addrs, err := g.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	var out []AddressDialer
	for _, a := range addrs[:min(len(addrs), limit)] {
		one := *g
		one.Resolver = only(a.Unmap())
		out = append(out, AddressDialer{a.Unmap(), one.Dialer(p)})
	}
	return out, nil
}

// SnapshotPrivateAddresses resolves an existing destination for migration.
// It returns individual usable addresses, so a DNS change cannot widen the
// saved exception. It does not open a connection to the destination.
func (g *Guard) SnapshotPrivateAddresses(ctx context.Context, host string) ([]string, error) {
	lookup, cancel := clock.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	answers, err := g.Resolve(lookup, host)
	if err != nil {
		return nil, err
	}
	list := []string{}
	// Permit ordinary private answers long enough to snapshot them. Check all
	// others against the same exclusions as an actual send.
	legacy := DestinationPolicy(host, AddressList{Prefixes: privateNetworks})
	for _, a := range answers {
		if err := legacy.Check(host, a); err != nil {
			return nil, err
		}
		if ip := unwrap(a); ip.IsPrivate() {
			list = append(list, ip.String())
		}
	}
	slices.Sort(list)
	return slices.Compact(list), nil
}
