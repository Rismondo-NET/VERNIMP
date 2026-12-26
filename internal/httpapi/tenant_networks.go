package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const networksTenantPath = tenantsPath + "/networks"
const reviewNetworksTenantPath = networksTenantPath + "/review"

// tenantNetworks is the assignment of one tenant, in requests and answers.
type tenantNetworks struct {
	Networks   []tenantNetwork `json:"networks"`
	DNSServers []string        `json:"dnsServers"`
}

type tenantNetwork struct {
	Network     string `json:"network"`
	Environment string `json:"environment"`
	// Connections: this server connects there as well. Without it, only
	// hosts with an agent report from the network.
	Connections bool `json:"connections"`
}

func networksView(a store.TenantAssignment) tenantNetworks {
	out := tenantNetworks{Networks: []tenantNetwork{}, DNSServers: []string{}}
	for _, n := range a.Networks {
		out.Networks = append(out.Networks, tenantNetwork{Network: netguard.FormatEntry(n.Prefix), Environment: n.Environment, Connections: n.Connections})
	}
	for _, r := range a.Resolvers {
		out.DNSServers = append(out.DNSServers, r.String())
	}
	return out
}

// assignment names an entry by its position, never by its text.
func (in tenantNetworks) assignment() (store.TenantAssignment, error) {
	var out store.TenantAssignment
	for i, n := range in.Networks {
		value := strings.TrimSpace(n.Network)
		// Accept a full-length prefix here only. Keep the stored form and
		// every other spelling subject to the same strict parser.
		if p, err := netip.ParsePrefix(value); err == nil && p.IsSingleIP() && p.String() == value {
			value = p.Addr().String()
		}
		p, err := netguard.ParsePrivateNetwork(value)
		if err != nil {
			return out, fmt.Errorf("%w: network %d: %v", lifecycle.ErrInvalid, i+1, err)
		}
		out.Networks = append(out.Networks, store.AssignedNetwork{Environment: n.Environment, Prefix: p, Connections: n.Connections})
	}
	for i, value := range in.DNSServers {
		a, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || a.Zone() != "" {
			return out, fmt.Errorf("%w: DNS server %d is not an IP address", lifecycle.ErrInvalid, i+1)
		}
		out.Resolvers = append(out.Resolvers, a.Unmap())
	}
	if err := out.Validate(); err != nil {
		return out, fmt.Errorf("%w: %v", lifecycle.ErrInvalid, err)
	}
	return out, nil
}

func (s *Server) networkAdmin(c *call) error {
	if !s.splitEdge() || s.ReviewTenantNetworks == nil || s.ChangeTenantNetworks == nil {
		return store.ErrNotFound
	}
	if c.token == "" || c.tenant.ActiveTenantID == "" || !c.tenant.PlatformAdmin {
		return errForbidden
	}
	return nil
}

// reviewTenantNetworks changes nothing. Without an ID it is for a tenant that
// is about to be created.
func (s *Server) reviewTenantNetworks(c *call) (int, any, error) {
	if err := s.networkAdmin(c); err != nil {
		return failed(err)
	}
	var in struct {
		ID string `json:"id"`
		// Base is the assignmentRevision of the registry row that was edited.
		Base string `json:"assignmentRevision"`
		tenantNetworks
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.ID != "" && !tenantRegistryID.MatchString(in.ID) || (in.ID == "") != (in.Base == "") {
		return failed(errBadRequest)
	}
	next, err := in.assignment()
	if err != nil {
		return failed(err)
	}
	review, err := s.ReviewTenantNetworks(c.r.Context(), in.ID, in.Base, next)
	if errors.Is(err, lifecycle.ErrTenantNetworksStale) {
		return 409, map[string]string{"error": "The networks of this tenant changed after you opened them. Compare your entries with the networks assigned now, then review again.", "code": "networks_changed"}, nil
	}
	if err != nil {
		return failed(err)
	}
	return ok(struct {
		lifecycle.TenantNetworkReview
		Removed tenantNetworks `json:"removed"`
	}{review, networksView(review.Removed)})
}

func (s *Server) changeTenantNetworks(c *call) (int, any, error) {
	if err := s.networkAdmin(c); err != nil {
		return failed(err)
	}
	var in struct {
		ID       string `json:"id"`
		Revision string `json:"revision"`
		tenantNetworks
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if !tenantRegistryID.MatchString(in.ID) || in.Revision == "" {
		return failed(errBadRequest)
	}
	next, err := in.assignment()
	if err != nil {
		return failed(err)
	}
	ctx := c.r.Context()
	restart, err := s.ChangeTenantNetworks(ctx, in.ID, in.Revision, next, func() error {
		return s.Auth.AssignTenantNetworks(ctx, c.token, c.tenant.ActiveTenantID, in.ID, next)
	})
	if status, body := networkRefusal(err); status != 0 {
		return status, body, nil
	}
	if err != nil {
		return failed(err)
	}
	view := networksView(next)
	return ok(map[string]any{"id": in.ID, "networks": view.Networks, "dnsServers": view.DNSServers, "restartRequired": restart})
}

func networkRefusal(err error) (int, any) {
	switch {
	case errors.Is(err, authn.ErrSession):
		return 401, map[string]string{"error": "sign in required"}
	case errors.Is(err, authn.ErrTenantBusy):
		return 409, map[string]string{"error": "This tenant is being changed. Try again in a moment."}
	case errors.Is(err, store.ErrConflict) && !errors.Is(err, lifecycle.ErrConflict):
		return 409, map[string]string{"error": "The networks or their effect changed since the review. Review them again."}
	}
	return 0, nil
}

// createAssigned creates a tenant together with its reviewed networks.
func (s *Server) createAssigned(ctx context.Context, revision string, next store.TenantAssignment, create func() error) error {
	if len(next.Networks) == 0 {
		return create()
	}
	if s.ChangeTenantNetworks == nil {
		return store.ErrNotFound
	}
	_, err := s.ChangeTenantNetworks(ctx, "", revision, next, create)
	return err
}
