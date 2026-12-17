package heartbeat

import (
	"context"
	"net/netip"
	"net/url"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

// A private heartbeat destination of a second tenant must be inside its
// heartbeat ranges, even when the settings list it. Addresses are invented.
func TestHeartbeatPrivateDestinationStaysInTenantRanges(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	ranges, err := netguard.RestrictedNetworks([]netguard.TenantRange{{Purpose: netguard.PurposeHeartbeat, Prefix: netip.MustParsePrefix("10.50.0.0/24")}})
	if err != nil {
		t.Fatal(err)
	}
	target := &url.URL{Scheme: "https", Host: "monitor.example.test"}
	for answer, want := range map[string]string{"10.10.5.5": "heartbeat_policy_refused", "10.50.0.7": "heartbeat_connect_failed"} {
		s := &Service{Clock: clock.Real(), TenantNetworks: netguard.NewTenantScope(ranges),
			Guard: &netguard.Guard{Resolver: heartbeatAnswers{netip.MustParseAddr(answer)}}}
		if _, cause := s.ping(ctx, target, []string{"10.0.0.0/8"}); cause != want {
			t.Errorf("%s: got %q, want %q", answer, cause, want)
		}
		// Without a scope (the combined cell) the settings decide as before.
		s.TenantNetworks = nil
		if _, cause := s.ping(ctx, target, []string{"10.0.0.0/8"}); cause != "heartbeat_connect_failed" {
			t.Errorf("%s: combined cell got %q", answer, cause)
		}
	}
}
