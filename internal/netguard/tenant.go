package netguard

import (
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
)

// Purpose says what a tenant range may be reached for. The values are those of
// the purpose column of the platform table tenant_networks.
type Purpose string

const (
	PurposeDevice       Purpose = "device"
	PurposeDiscovery    Purpose = "discovery"
	PurposeNotification Purpose = "notification"
	PurposeHeartbeat    Purpose = "heartbeat"
)

// ErrTenantNetwork refuses a private destination that is outside the ranges of
// the tenant the object belongs to. It names neither the address nor a range.
var ErrTenantNetwork = fmt.Errorf("%w: outside the networks of this tenant", ErrRefused)

// TenantRange is one row of tenant_networks. Environment is set for device
// ranges only.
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
	ranges       map[tenantKey][]netip.Prefix
}

// UnrestrictedNetworks is the default tenant, and the combined installation:
// the tenant check adds nothing to the rules of the policy.
func UnrestrictedNetworks() TenantNetworks { return TenantNetworks{unrestricted: true} }

// RestrictedNetworks is every other tenant. A range with an unknown purpose, a
// device range without an environment or another range with one is refused, so
// that a damaged row cannot widen what a purpose reaches.
func RestrictedNetworks(ranges []TenantRange) (TenantNetworks, error) {
	out := TenantNetworks{ranges: map[tenantKey][]netip.Prefix{}}
	for _, r := range ranges {
		switch r.Purpose {
		case PurposeDevice:
			switch r.Environment {
			case "lab", "staging", "production":
			default:
				return TenantNetworks{}, fmt.Errorf("netguard: a device range needs the environment lab, staging or production")
			}
		case PurposeDiscovery, PurposeNotification, PurposeHeartbeat:
			if r.Environment != "" {
				return TenantNetworks{}, fmt.Errorf("netguard: only a device range has an environment")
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
	if t.unrestricted {
		return nil
	}
	a := unwrap(addr)
	if !a.IsValid() || addr.Zone() != "" || a.IsLoopback() {
		return ErrTenantNetwork
	}
	if !tenantPrivate(a) {
		return nil
	}
	if purpose == "" || (purpose == PurposeDevice) != (environment != "") {
		return ErrTenantNetwork
	}
	for _, p := range t.ranges[tenantKey{purpose, environment}] {
		if p.Contains(a) {
			return nil
		}
	}
	return ErrTenantNetwork
}

// Covers reports whether the tenant may reach every address of the private
// network p for one purpose. It is for reviewing a setting; Allows decides each
// connection.
func (t TenantNetworks) Covers(purpose Purpose, environment string, p netip.Prefix) bool {
	return t.unrestricted || slices.ContainsFunc(t.ranges[tenantKey{purpose, environment}], func(r netip.Prefix) bool { return CoversNetwork(r, p) })
}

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
	c := TenantNetworks{unrestricted: n.unrestricted, ranges: make(map[tenantKey][]netip.Prefix, len(n.ranges))}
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
	return p.Tenant.Networks().Allows(p.Purpose, p.Environment, addr)
}
