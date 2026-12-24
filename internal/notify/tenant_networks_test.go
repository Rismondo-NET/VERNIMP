package notify

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

// A channel of a tenant reaches only the networks assigned for notifications.
// All addresses are invented.
func TestNotificationPrivateDestinationStaysInTenantRanges(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // the only socket would be a refused one; no I/O is wanted
	ranges, err := netguard.RestrictedNetworks([]netguard.TenantRange{{Purpose: netguard.PurposeNotification, Prefix: netip.MustParsePrefix("10.40.0.0/27")}})
	if err != nil {
		t.Fatal(err)
	}
	scope := netguard.NewTenantScope(ranges)
	p := profile{Channel: Channel{Settings: map[string]json.RawMessage{
		"host": json.RawMessage(`"relay.example.test"`),
		"port": json.RawMessage(`443`),
	}}}
	for answer, allowed := range map[string]bool{"10.10.5.5": false, "10.40.0.9": true} {
		wire := transport{clk: clock.Real(), tenant: scope, guard: &netguard.Guard{Resolver: receiverAnswers{netip.MustParseAddr(answer)}}}
		got := wire.post(ctx, p, "test-message", "https://relay.example.test", nil, map[string][]string{}, "not_required")
		resolved := len(got.Steps) > 0 && got.Steps[0] == (Step{"resolved", "ok"})
		if resolved != allowed {
			t.Errorf("%s: resolved=%v, %+v", answer, resolved, got)
		}
		if !allowed && (got.State != Parked || got.Cause == nil || got.Cause.Code != "notification_address_refused") {
			t.Errorf("%s: want the address refusal, got %+v", answer, got)
		}
		// The combined cell reaches every private network.
		wire.tenant = nil
		if got := wire.post(ctx, p, "test-message", "https://relay.example.test", nil, map[string][]string{}, "not_required"); len(got.Steps) == 0 || got.Steps[0] != (Step{"resolved", "ok"}) {
			t.Errorf("%s: combined cell refused: %+v", answer, got)
		}
	}
}
