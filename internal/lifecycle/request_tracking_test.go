package lifecycle

import (
	"errors"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestTrackedDeviceRequestsRemainDistinct(t *testing.T) {
	g := newGuest(t)
	ctx := t.Context()
	const host = "wh_guest"
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	send := func(tag string) error {
		return g.s.recordDeviceRequest(ctx, func(store.Querier) (workerchan.Host, error) {
			return workerchan.Host{ID: host, Hostname: guestHost, AgentVersion: "test", Environment: store.EnvLab}, nil
		}, "", "auto", "192.0.2.20", nil, tag, nil)
	}
	check := func(s1, s2 string) {
		t.Helper()
		got := deviceRequestDecisions(ctx, g.db.SQL(), host, a+","+b)
		if got != a+"="+s1+","+b+"="+s2 {
			t.Fatalf("unexpected decisions %q", got)
		}
	}
	if !errors.Is(send("invalid"), workerchan.ErrInvalid) {
		t.Fatal("invalid tag accepted")
	}
	if err := send(a); err != nil {
		t.Fatal(err)
	}
	if err := send(a); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(send(b), ErrConflict) {
		t.Fatal("same destination attached to another pending request")
	}
	check("pending", "unknown")
	g.exec("UPDATE device_requests SET decision='approve', decided_ms=1, decided_by='test' WHERE decision IS NULL")
	check("approved", "unknown")
	if err := send(b); err != nil {
		t.Fatal(err)
	}
	check("approved", "pending")
	g.exec("UPDATE device_requests SET decision='decline', decided_ms=1, decided_by='test' WHERE decision IS NULL")
	if err := send(a); err != nil || g.stored() != 2 {
		t.Fatal("replay after decision created another request", err)
	}
	if err := g.request(guestHost, "auto"); err != nil {
		t.Fatal(err)
	}
	if latestDeviceRequestStatus(ctx, g.db.SQL(), host) != "pending" {
		t.Fatal("missing later browser request")
	}
	check("approved", "declined")
	if got := deviceRequestDecisions(ctx, g.db.SQL(), "wh_other", a); got != a+"=unknown" {
		t.Fatal("another host saw the decision")
	}
	if got := deviceRequestDecisions(ctx, g.db.SQL(), host, a+","+a); got != "" {
		t.Fatal("duplicate tag accepted")
	}
}
