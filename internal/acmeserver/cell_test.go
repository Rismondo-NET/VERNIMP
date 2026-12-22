package acmeserver

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

func tenantRanges(t *testing.T, ranges ...netguard.TenantRange) *netguard.TenantScope {
	t.Helper()
	n, err := netguard.RestrictedNetworks(ranges)
	if err != nil {
		t.Fatal(err)
	}
	return netguard.NewTenantScope(n)
}

// A tenant validates only through the DNS servers and in the networks that a
// platform administrator assigned to it.
func TestTenantValidationStaysInsideAssignedNetworks(t *testing.T) {
	t.Parallel()
	none := proofNetwork{clock: clock.Real(), tenant: tenantRanges(t)}
	if _, err := none.query(t.Context(), "node.example.test.", dns.TypeTXT); err == nil || !strings.Contains(err.Error(), "assigned to this tenant") || strings.Contains(err.Error(), "acme_validation_resolvers") {
		t.Fatalf("tenant without a DNS server: %v", err)
	}
	// A device network does not make its addresses DNS servers.
	device := netguard.TenantRange{Purpose: netguard.PurposeDevice, Environment: "lab", Prefix: netip.MustParsePrefix("10.61.0.0/24")}
	n := proofNetwork{clock: clock.Real(), resolvers: []string{"10.61.0.53:53"}, tenant: tenantRanges(t, device)}
	if _, err := n.query(t.Context(), "node.example.test.", dns.TypeTXT); !errors.Is(err, netguard.ErrTenantNetwork) {
		t.Fatalf("unassigned DNS server: %v", err)
	}
	profile := Profile{ValidationNetworks: []string{"10.61.0.0/16"}, Environment: "lab"}
	proof := Proof{Type: tlsALPN01, Identifier: "node.example.test", KeyAuthorization: "token.key"}
	for name, c := range map[string]struct{ answer, environment string }{
		"another network":     {"10.61.9.10", "lab"},
		"another environment": {"10.61.0.10", "production"},
	} {
		n.guard = netguard.Guard{}
		p := profile
		p.Environment = c.environment
		policy := netguard.ACMEValidationPolicy(netguard.AddressList{Prefixes: []netip.Prefix{netip.MustParsePrefix("10.61.0.0/16")}})
		policy.Tenant, policy.Purpose, policy.Environment = n.tenant, netguard.PurposeDevice, p.Environment
		if err := policy.Check("node.example.test", netip.MustParseAddr(c.answer)); !errors.Is(err, netguard.ErrTenantNetwork) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := n.validate(t.Context(), profile, proof); err == nil || !strings.Contains(err.Error(), "outside the networks of this tenant") {
		t.Fatalf("validation through an unassigned DNS server: %v", err)
	}
}
