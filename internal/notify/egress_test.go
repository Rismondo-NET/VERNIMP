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

func TestNotificationReachesAPrivateServerButNeverItself(t *testing.T) {
	t.Parallel()
	// Cancellation stops every connection attempt.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := profile{Channel: Channel{Settings: map[string]json.RawMessage{
		"host": json.RawMessage(`"relay.example.test"`),
		"port": json.RawMessage(`443`),
		"from": json.RawMessage(`"sender@example.test"`),
		"to":   json.RawMessage(`["receiver@example.test"]`),
	}}}
	m := Message{ID: "test-message"}
	sends := map[string]func(transport) Result{
		"HTTPS": func(w transport) Result {
			return w.post(ctx, p, m.ID, "https://relay.example.test", nil, map[string][]string{}, "not_required")
		},
		"SMTP":   func(w transport) Result { return (smtpKind{}).send(ctx, w, p, m) },
		"Syslog": func(w transport) Result { return (syslogKind{}).send(ctx, w, p, m) },
	}
	for name, send := range sends {
		to := func(addresses ...string) Result {
			var answers receiverAnswers
			for _, a := range addresses {
				answers = append(answers, netip.MustParseAddr(a))
			}
			return send(transport{clk: clock.Real(), guard: &netguard.Guard{Resolver: answers}})
		}
		if got := to("10.99.0.5"); len(got.Steps) == 0 || got.Steps[0] != (Step{"resolved", "ok"}) {
			t.Errorf("%s: a private server was refused: %+v", name, got)
		}
		for _, refused := range [][]string{{"127.0.0.1"}, {"169.254.169.254"}, {"10.99.0.5", "::1"}} {
			if got := to(refused...); got.State != Parked || got.Cause == nil || got.Cause.Code != "notification_address_blocked" {
				t.Errorf("%s: %v: %+v", name, refused, got)
			}
		}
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
