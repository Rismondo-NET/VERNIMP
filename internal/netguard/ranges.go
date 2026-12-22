package netguard

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// ErrTooManyNetworks says that a range or a remainder needs more networks than
// the caller accepts.
var ErrTooManyNetworks = errors.New("netguard: the range needs too many networks")

// PrivateEntry is one line an administrator typed, read without guessing.
// Networks holds what the line means. When a network has host bits set, Networks
// is empty and Network and Address hold the two things it could mean.
type PrivateEntry struct {
	Networks []netip.Prefix
	Network  netip.Prefix
	Address  netip.Prefix
}

// These say why a line is not a private address or network. None carries the
// line itself: a pasted URL or token may contain a credential.
var (
	ErrEntryHostName = errors.New("a host name cannot be listed. Enter the private IP address or the network the device is in")
	ErrEntryZone     = errors.New("remove the zone ID and enter the address alone")
	ErrEntrySyntax   = errors.New("this is not an IP address, a network such as 10.20.0.0/16 or a range such as 10.20.0.10-40")
	ErrEntryPublic   = errors.New("only private IPv4 addresses and IPv6 unique local addresses can be listed, with every address of a network or range inside one private block")
	ErrEntryBlocked  = errors.New("VERNIMP never contacts this address, so it cannot be listed")
	ErrEntryMapped   = errors.New("enter the IPv4 address directly, not in its IPv6 form")
	ErrEntryOrder    = errors.New("the first address of a range must not be higher than the last")
)

func single(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

// FormatEntry is the one written form of a listed address or network.
func FormatEntry(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// CoversNetwork reports whether every address of p is in outer.
func CoversNetwork(outer, p netip.Prefix) bool {
	return outer.Bits() <= p.Bits() && outer.Contains(p.Addr())
}

func privateNetwork(p netip.Prefix) error {
	if !slices.ContainsFunc(privateNetworks, func(n netip.Prefix) bool { return CoversNetwork(n, p) }) {
		return ErrEntryPublic
	}
	if p.IsSingleIP() {
		// A network may contain a protected address, which Check refuses at
		// every connection. An entry that is only such an address is a mistake.
		host := p.Addr().String()
		if (Policy{ExactIP: p.Addr(), PrivateOnly: true, Hosts: []string{host}}).Check(host, p.Addr()) != nil {
			return ErrEntryBlocked
		}
	}
	return nil
}

// ParsePrivateNetwork reads the stored form of an entry: a private address or
// network exactly as FormatEntry writes it. Anything else is refused.
func ParsePrivateNetwork(value string) (netip.Prefix, error) {
	entry, err := ReadPrivateEntry(value, 1)
	if err != nil {
		return netip.Prefix{}, err
	}
	if len(entry.Networks) != 1 || FormatEntry(entry.Networks[0]) != value {
		return netip.Prefix{}, ErrEntrySyntax
	}
	return entry.Networks[0], nil
}

// ReadPrivateEntry reads one address, network or range (10.20.0.10-40, or both
// addresses in full). A range becomes the networks that cover exactly it, at
// most limit of them.
func ReadPrivateEntry(line string, limit int) (PrivateEntry, error) {
	line = strings.TrimSpace(line)
	if strings.ContainsRune(line, '%') {
		return PrivateEntry{}, ErrEntryZone
	}
	if a, err := netip.ParseAddr(line); err == nil {
		if a.Is4In6() {
			return PrivateEntry{}, ErrEntryMapped
		}
		p := single(a)
		return PrivateEntry{Networks: []netip.Prefix{p}}, privateNetwork(p)
	}
	if p, err := netip.ParsePrefix(line); err == nil {
		if p.Addr().Is4In6() {
			return PrivateEntry{}, ErrEntryMapped
		}
		if err := privateNetwork(p.Masked()); err != nil {
			return PrivateEntry{}, err
		}
		if p != p.Masked() {
			address := single(p.Addr())
			if privateNetwork(address) != nil {
				address = netip.Prefix{}
			}
			return PrivateEntry{Network: p.Masked(), Address: address}, nil
		}
		return PrivateEntry{Networks: []netip.Prefix{p}}, nil
	}
	if first, last, ok := strings.Cut(line, "-"); ok {
		if from, err := netip.ParseAddr(strings.TrimSpace(first)); err == nil {
			last = strings.TrimSpace(last)
			if from.Is4() && !strings.ContainsAny(last, ".:") {
				// 10.20.0.10-40: only the last number differs.
				text := from.String()
				last = text[:strings.LastIndexByte(text, '.')+1] + last
			}
			to, err := netip.ParseAddr(last)
			if err != nil || from.BitLen() != to.BitLen() {
				return PrivateEntry{}, ErrEntrySyntax
			}
			if from.Is4In6() || to.Is4In6() {
				return PrivateEntry{}, ErrEntryMapped
			}
			if to.Less(from) {
				return PrivateEntry{}, ErrEntryOrder
			}
			if !slices.ContainsFunc(privateNetworks, func(n netip.Prefix) bool { return n.Contains(from) && n.Contains(to) }) {
				return PrivateEntry{}, ErrEntryPublic
			}
			networks, err := rangeNetworks(from, to, limit)
			if err != nil {
				return PrivateEntry{}, err
			}
			for _, p := range networks {
				if err := privateNetwork(p); err != nil {
					return PrivateEntry{}, err
				}
			}
			return PrivateEntry{Networks: networks}, nil
		}
	}
	if hostEntry.MatchString(strings.TrimSuffix(line, ".")) {
		return PrivateEntry{}, ErrEntryHostName
	}
	return PrivateEntry{}, ErrEntrySyntax
}

func lastAddress(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < p.Addr().BitLen(); i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// rangeNetworks covers from..to exactly, with the widest networks that fit.
func rangeNetworks(from, to netip.Addr, limit int) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for {
		if len(out) == limit {
			return nil, ErrTooManyNetworks
		}
		p := single(from)
		for p.Bits() > 0 {
			wider := netip.PrefixFrom(from, p.Bits()-1)
			if wider.Masked().Addr() != from || to.Less(lastAddress(wider)) {
				break
			}
			p = wider
		}
		out = append(out, p)
		end := lastAddress(p)
		if end == to {
			return out, nil
		}
		from = end.Next()
	}
}

// WithoutNetworks returns the networks that cover p except every address of
// remove, in address order. It returns nothing when remove covers p.
func WithoutNetworks(p netip.Prefix, remove []netip.Prefix, limit int) ([]netip.Prefix, error) {
	var out []netip.Prefix
	var visit func(netip.Prefix) error
	visit = func(p netip.Prefix) error {
		overlap := false
		for _, r := range remove {
			if CoversNetwork(r, p) {
				return nil
			}
			overlap = overlap || r.Overlaps(p)
		}
		if !overlap {
			if len(out) == limit {
				return ErrTooManyNetworks
			}
			out = append(out, p)
			return nil
		}
		// An overlap that does not cover p is narrower than p, so p has two halves.
		low := netip.PrefixFrom(p.Addr(), p.Bits()+1)
		if err := visit(low); err != nil {
			return err
		}
		return visit(netip.PrefixFrom(lastAddress(low).Next(), p.Bits()+1))
	}
	if err := visit(p.Masked()); err != nil {
		return nil, err
	}
	return out, nil
}

// WideNetwork reports whether p is larger than one site usually needs: wider
// than /16 for IPv4 or /48 for IPv6. It is allowed, and worth a warning.
func WideNetwork(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < 16
	}
	return p.Bits() < 48
}
