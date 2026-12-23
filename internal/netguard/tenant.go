package netguard

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
)

// Purpose says what a tenant range may be reached for. The values are those of
// the purpose column of the platform table tenant_networks.
type Purpose string

const (
	// PurposeDevice is a connection this server opens to a device, an endpoint
	// or a name it validates.
	PurposeDevice Purpose = "device"
	// PurposeAgent is the source address of a host with an agent. The host is
	// identified by its enrollment and certificate, so several tenants may
	// use the same private range for it. This server never connects there
	// for this purpose. A device range covers it too.
	PurposeAgent        Purpose = "agent"
	PurposeDiscovery    Purpose = "discovery"
	PurposeNotification Purpose = "notification"
	PurposeHeartbeat    Purpose = "heartbeat"
	// PurposeResolver is a DNS server for the validation of ACME names.
	PurposeResolver Purpose = "resolver"
)

// environment reports whether ranges of the purpose belong to one environment.
func (p Purpose) environment() bool { return p == PurposeDevice || p == PurposeAgent }

// ErrTenantNetwork refuses a private destination that is outside the ranges of
// the tenant the object belongs to. It names neither the address nor a range.
var ErrTenantNetwork = fmt.Errorf("%w: outside the networks of this tenant", ErrRefused)

// TenantRange is one row of tenant_networks. Environment is set for device
// and agent ranges only.
type TenantRange struct {
	Purpose     Purpose
	Environment string
	Prefix      netip.Prefix
}

type tenantKey struct {
	purpose     Purpose
	environment string
}

// TenantNetworks is one snapshot of what a tenant may reach at non-public
// addresses. The zero value is a tenant without ranges: it reaches no private
// destination at all.
type TenantNetworks struct {
	unrestricted bool
	// excluded holds, for the default tenant, the ranges in which this server
	// connects for another tenant. One route leads to one device.
	excluded []netip.Prefix
	ranges   map[tenantKey][]netip.Prefix
}

// UnrestrictedNetworks is the default tenant, and the combined installation:
// the tenant check adds nothing to the rules of the policy.
func UnrestrictedNetworks() TenantNetworks { return TenantNetworks{unrestricted: true} }

// UnrestrictedExcept is the default tenant while other tenants have ranges for
// connections from this server. Agents are not affected.
func UnrestrictedExcept(ranges []netip.Prefix) TenantNetworks {
	out := TenantNetworks{unrestricted: true}
	for _, p := range ranges {
		out.excluded = append(out.excluded, p.Masked())
	}
	return out
}

// RestrictedNetworks is every other tenant. A range with an unknown purpose, a
// device range without an environment or another range with one is refused, so
// that a damaged row cannot widen what a purpose reaches.
func RestrictedNetworks(ranges []TenantRange) (TenantNetworks, error) {
	out := TenantNetworks{ranges: map[tenantKey][]netip.Prefix{}}
	for _, r := range ranges {
		switch r.Purpose {
		case PurposeDevice, PurposeAgent:
			switch r.Environment {
			case "lab", "staging", "production":
			default:
				return TenantNetworks{}, fmt.Errorf("netguard: a device or agent range needs the environment lab, staging or production")
			}
		case PurposeDiscovery, PurposeNotification, PurposeHeartbeat, PurposeResolver:
			if r.Environment != "" {
				return TenantNetworks{}, fmt.Errorf("netguard: only a device or agent range has an environment")
			}
		default:
			return TenantNetworks{}, fmt.Errorf("netguard: unknown tenant range purpose")
		}
		if !r.Prefix.IsValid() || r.Prefix.Addr().Zone() != "" {
			return TenantNetworks{}, fmt.Errorf("netguard: invalid tenant range")
		}
		k := tenantKey{r.Purpose, r.Environment}
		out.ranges[k] = append(out.ranges[k], r.Prefix.Masked())
	}
	return out, nil
}

// Unrestricted reports whether this is the default tenant.
func (t TenantNetworks) Unrestricted() bool { return t.unrestricted }

// tenantPrivate is every address that is not plainly public: the space a
// provider's own network, the server itself or a reserved range lives in.
func tenantPrivate(a netip.Addr) bool {
	return !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || cgnat.Contains(a) || destinationSpecialPurpose(a)
}

// Allows decides addr, an address that was resolved and is about to be (or
// already is) pinned, for one purpose. The host name never matters: an answer
// is judged by the address, also after IPv6 translation forms are unwrapped.
// For a restricted tenant, loopback is always refused (the server belongs to
// the platform) and every other non-public address must be inside a range of
// the purpose, and of the environment for devices. Public addresses are left to
// the rest of the policy.
func (t TenantNetworks) Allows(purpose Purpose, environment string, addr netip.Addr) error {
	a := unwrap(addr)
	if t.unrestricted {
		if purpose != PurposeAgent && slices.ContainsFunc(t.excluded, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return ErrTenantNetwork
		}
		return nil
	}
	if !a.IsValid() || addr.Zone() != "" || a.IsLoopback() {
		return ErrTenantNetwork
	}
	if !tenantPrivate(a) {
		return nil
	}
	if purpose == "" || purpose.environment() != (environment != "") {
		return ErrTenantNetwork
	}
	if slices.ContainsFunc(t.Ranges(purpose, environment), func(p netip.Prefix) bool { return p.Contains(a) }) {
		return nil
	}
	return ErrTenantNetwork
}

// Ranges returns what a restricted tenant may use for one purpose. A device
// range admits agents as well.
func (t TenantNetworks) Ranges(purpose Purpose, environment string) []netip.Prefix {
	out := slices.Clone(t.ranges[tenantKey{purpose, environment}])
	if purpose == PurposeAgent {
		out = append(out, t.ranges[tenantKey{PurposeDevice, environment}]...)
	}
	return out
}

// Covers reports whether the tenant may reach every address of the private
// network p for one purpose. It is for reviewing a setting; Allows decides each
// connection.
func (t TenantNetworks) Covers(purpose Purpose, environment string, p netip.Prefix) bool {
	if t.unrestricted {
		return purpose == PurposeAgent || !slices.ContainsFunc(t.excluded, p.Overlaps)
	}
	return slices.ContainsFunc(t.Ranges(purpose, environment), func(r netip.Prefix) bool { return CoversNetwork(r, p) })
}

// Loses reports whether a change from t to next takes any address of p that t
// allowed for the purpose. It is for reviewing the effect of a change.
func (t TenantNetworks) Loses(next TenantNetworks, purpose Purpose, environment string, p netip.Prefix) bool {
	inside := func(a, b netip.Prefix) netip.Prefix {
		if a.Bits() < b.Bits() {
			return b
		}
		return a
	}
	if t.unrestricted {
		return purpose != PurposeAgent && slices.ContainsFunc(next.excluded, func(e netip.Prefix) bool {
			return e.Overlaps(p) && t.Covers(purpose, environment, inside(e, p))
		})
	}
	return slices.ContainsFunc(t.Ranges(purpose, environment), func(r netip.Prefix) bool {
		return r.Overlaps(p) && !next.Covers(purpose, environment, inside(r, p))
	})
}

// Overlaps reports whether the tenant may reach any address of p.
func (t TenantNetworks) Overlaps(purpose Purpose, environment string, p netip.Prefix) bool {
	if t.unrestricted {
		return purpose == PurposeAgent || !slices.ContainsFunc(t.excluded, func(e netip.Prefix) bool { return CoversNetwork(e, p) })
	}
	return slices.ContainsFunc(t.Ranges(purpose, environment), p.Overlaps)
}

// Empty reports a tenant that reaches no private address at all.
func (t TenantNetworks) Empty() bool { return !t.unrestricted && len(t.ranges) == 0 }

// Limited reports whether the tenant rules refuse any private address at all.
func (t TenantNetworks) Limited() bool { return !t.unrestricted || len(t.excluded) > 0 }

// ServerAddress reports whether addr is an address of this server. It belongs
// to the platform, also inside a range that a tenant has. An unreadable
// interface list counts as a match.
func ServerAddress(addr netip.Addr) bool {
	local, err := net.InterfaceAddrs()
	if err != nil || len(local) == 0 {
		return true
	}
	for _, item := range local {
		n, ok := item.(*net.IPNet)
		if !ok {
			return true
		}
		if ip, ok := netip.AddrFromSlice(n.IP); !ok || reaches(addr, ip.Unmap()) {
			return true
		}
	}
	return false
}

// reaches reports whether addr is own or carries it. An own 6to4 or Teredo
// address carries another one and is still this server.
func reaches(addr, own netip.Addr) bool { return addr.Unmap() == own || unwrap(addr) == own }

// TenantScope holds the current ranges of the tenant one cell serves. A cell
// builds one scope and hands the same pointer to every policy it creates, so a
// change of ranges reaches dialers that already pinned an answer. A scope that
// was never set is a tenant without ranges. A nil *TenantScope in a Policy is
// the combined cell, which keeps today's rules.
type TenantScope struct {
	current atomic.Pointer[TenantNetworks]
}

// NewTenantScope starts a scope with n.
func NewTenantScope(n TenantNetworks) *TenantScope {
	s := &TenantScope{}
	s.Set(n)
	return s
}

// Set replaces the ranges. Dialers check the new ranges at their next use.
func (s *TenantScope) Set(n TenantNetworks) {
	c := TenantNetworks{unrestricted: n.unrestricted, excluded: slices.Clone(n.excluded), ranges: make(map[tenantKey][]netip.Prefix, len(n.ranges))}
	for k, v := range n.ranges {
		c.ranges[k] = append([]netip.Prefix(nil), v...)
	}
	s.current.Store(&c)
}

// Networks returns the current snapshot.
func (s *TenantScope) Networks() TenantNetworks {
	if n := s.current.Load(); n != nil {
		return *n
	}
	return TenantNetworks{}
}

// tenantCheck applies the tenant limit of p, if it has one.
func (p Policy) tenantCheck(addr netip.Addr) error {
	if p.Tenant == nil {
		return nil
	}
	networks := p.Tenant.Networks()
	if err := networks.Allows(p.Purpose, p.Environment, addr); err != nil {
		return err
	}
	if !networks.unrestricted && platformOnly(p.Purpose, unwrap(addr)) && ServerAddress(addr) {
		return ErrTenantNetwork
	}
	return nil
}

// platformOnly says whether an address of this server is refused to a tenant.
// A private one always is. A tenant's discovery does not look at the server
// through its public address either.
func platformOnly(purpose Purpose, addr netip.Addr) bool {
	return purpose == PurposeDiscovery || tenantPrivate(addr)
}
