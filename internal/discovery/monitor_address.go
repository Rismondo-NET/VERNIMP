package discovery

import (
	"context"
	"errors"
	"net/netip"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Why VERNIMP does not contact the address of a monitored endpoint.
const (
	// AddressBlocked is an address that no setting allows.
	AddressBlocked = "blocked"
	// AddressOutsideTenant is outside the networks assigned to this tenant.
	AddressOutsideTenant = "tenant"
	// AddressNotAllowed is a private address outside the allowed networks. An
	// administrator can allow it.
	AddressNotAllowed = "networks"
	// ChecksOff is any address after an administrator saved an empty list.
	ChecksOff = "off"
	// ChecksOnHold is any address while the allowed networks wait for a review.
	ChecksOnHold = "review"
)

// stops says why the list stops every check, those of public addresses
// included. It is "" for a list that nobody saved, even when that is empty.
func (p NetworkPolicy) stops() string {
	switch {
	case p.Changed:
		return ChecksOnHold
	case p.Override && p.Allowed.Empty():
		return ChecksOff
	}
	return ""
}

// ChecksStopped says why no endpoint is checked at the moment, "" when they are.
func (s *Service) ChecksStopped(ctx context.Context, q store.Querier) (string, error) {
	policy, err := s.NetworkPolicy(ctx, q)
	return policy.stops(), err
}

// CheckMonitorAddress says why an address cannot be monitored, "" when it can.
// A name is checked again at every probe, against the addresses it has then.
func (s *Service) CheckMonitorAddress(ctx context.Context, q store.Querier, host string) (string, error) {
	policy, err := s.NetworkPolicy(ctx, q)
	if err != nil {
		return "", err
	}
	if why := policy.stops(); why != "" {
		return why, nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", nil
	}
	err = s.Guard.CheckMonitor(host, addr, policy.Allowed, s.TenantNetworks)
	switch {
	case err == nil:
		return "", nil
	case errors.Is(err, netguard.ErrTenantNetwork):
		return AddressOutsideTenant, nil
	case errors.Is(err, netguard.ErrBlockedAddress), errors.Is(err, netguard.ErrLoopback):
		return AddressBlocked, nil
	}
	return AddressNotAllowed, nil
}

// AddressRefused is the refusal of an address in the form of an endpoint.
func AddressRefused(host, reason string) cause.Cause {
	return cause.Cause{Code: cause.MonitorAddressRefused, Evidence: map[string]any{"address": host, "reason": reason}}
}
