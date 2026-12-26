package netguard

import (
	"fmt"
	"net/netip"
)

// ErrReviewedAddressClaimed is returned by CheckReviewed when the reviewed
// address is in a configured address list: the network that lists it decides,
// and the reviewed association never overrides it.
var ErrReviewedAddressClaimed = fmt.Errorf("%w: the reviewed address belongs to a configured network", ErrRefused)

// CheckReviewed is Check for a source address that an administrator reviewed,
// as exactly this one address, for the one object p belongs to. It is the
// rule for a worker host adopted from a network in no environment.
//
// The address passes if Check passes. Otherwise the reviewed association
// takes the place of exactly one thing, the address list of p's environment
// (Within), and only when all of these hold: p has such a list; addr is the
// reviewed address itself, not another address of its network or another
// encoding of it; and no configured list holds the address, neither p's own
// (a listed address that Check refused is refused for its class) nor that of
// any other environment, which the caller passes as configured. The address is then checked again with every other rule of p
// unchanged: blocked ranges (shared address space, link-local, metadata,
// broadcast), loopback only where p allows it, public addresses refused for a
// private-only (lab) object. p itself is not changed, so nothing reached
// through p, such as a probe, can reach the reviewed address because of it.
func (p Policy) CheckReviewed(host string, addr, reviewed netip.Addr, configured ...*AddressList) error {
	err := p.Check(host, addr)
	if err == nil || !reviewed.IsValid() || p.Within == nil {
		return err
	}
	if addr.Zone() != "" || reviewed.Zone() != "" || addr.Unmap() != reviewed.Unmap() {
		return err
	}
	for _, l := range append([]*AddressList{p.Within}, configured...) {
		if l != nil && l.Allows(host, addr) {
			return fmt.Errorf("%w: %s (%s)", ErrReviewedAddressClaimed, host, addr.Unmap())
		}
	}
	exact := reviewed.Unmap()
	q := p
	q.Within = &AddressList{Prefixes: []netip.Prefix{netip.PrefixFrom(exact, exact.BitLen())}}
	q.ExactIP = exact
	return q.Check(host, addr)
}
