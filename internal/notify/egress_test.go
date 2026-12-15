package notify

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

type receiverAnswers []netip.Addr

func (r receiverAnswers) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r, nil
}

func TestNotificationPrivateAnswerNeedsExplicitRange(t *testing.T) {
	t.Parallel()
	// The only possible socket destination is loopback, and cancellation
	// stops I/O even when running this assertion on older code.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	wire := transport{clk: clock.Real(), guard: &netguard.Guard{
		LoopbackForTests: true,
		Resolver:         receiverAnswers{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.99.0.5")},
	}}
	p := profile{Channel: Channel{Settings: map[string]json.RawMessage{
		"host": json.RawMessage(`"relay.example.test"`),
		"port": json.RawMessage(`443`),
		"from": json.RawMessage(`"sender@example.test"`),
		"to":   json.RawMessage(`["receiver@example.test"]`),
	}}}
	m := Message{ID: "test-message"}
	sends := map[string]func(profile) Result{
		"HTTPS": func(p profile) Result {
			return wire.post(ctx, p, m.ID, "https://relay.example.test", nil, map[string][]string{}, "not_required")
		},
		"SMTP":   func(p profile) Result { return (smtpKind{}).send(ctx, wire, p, m) },
		"Syslog": func(p profile) Result { return (syslogKind{}).send(ctx, wire, p, m) },
	}
	for name, send := range sends {
		t.Run(name, func(t *testing.T) {
			delete(p.Settings, "private_addresses")
			if got := send(p); got.State != Parked || got.Cause == nil || got.Cause.Code != "notification_address_refused" {
				t.Fatalf("want private-address refusal, got %+v", got)
			}
			p.Settings["private_addresses"] = json.RawMessage(`["10.99.0.0/16"]`)
			if got := send(p); len(got.Steps) == 0 || got.Steps[0] != (Step{"resolved", "ok"}) {
				t.Fatalf("explicit range did not permit resolution, got %+v", got)
			}
		})
	}
}

func TestNotificationBlockedAddressHasDistinctCause(t *testing.T) {
	t.Parallel()
	wire := transport{clk: clock.Real(), guard: &netguard.Guard{}}
	got := wire.post(t.Context(), profile{}, "test", "https://169.254.169.254", nil, map[string][]string{}, "not_required")
	if got.State != Parked || got.Cause == nil || got.Cause.Code != "notification_address_blocked" {
		t.Fatal("wanted the cause for a permanently blocked address")
	}
}
