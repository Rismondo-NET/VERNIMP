package lifecycle

import (
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() { registerActionRoles(map[string]authz.Action{"SetPlaceWindow": authz.Manage}) }

func (f series) places() map[string]string {
	f.t.Helper()
	all, err := store.ListConsumerBindings(f.t.Context(), f.db.SQL(), "cons")
	f.must(err)
	out := map[string]string{}
	for _, b := range all {
		out[b.ID] = b.DeliveryWindow
	}
	return out
}

func (f series) rule() Schedule {
	f.t.Helper()
	rule, err := ScheduleIn(f.t.Context(), f.db.SQL(), f.consumer(), "cert")
	f.must(err)
	return rule
}

// A place with its own window keeps to it, not to the one of its system. The
// scheduler, the shown hold and a person's "Deliver now" read the same rule.
func TestAPlaceKeepsToItsOwnWindow(t *testing.T) {
	f := newSeries(t)
	ctx := t.Context()
	admin := f.admin()
	// It is 09:00. The system may be changed from 10:00 to 11:00.
	f.must(admin.SetDeliveryWindow(ctx, "cons", "off", DeliveryWindow{"daily", "10:00", "11:00", ""}))
	f.pass()
	if f.jobs() != 0 {
		t.Fatal("a delivery started outside the window of the system")
	}
	// Its places with this certificate may be changed at any time.
	f.must(admin.SetPlaceWindow(ctx, "cons", "bind", FollowSystem, DeliveryWindow{Days: "off"}))
	if p := f.places(); p["bind"] != `{"days":"off","startUtc":"","endUtc":""}` || p["bind2"] != p["bind"] {
		t.Fatalf("both places of the certificate get the window: %+v", p)
	}
	if rule := f.rule(); rule.Place != "bind" || ConsumerDeliveryHold(rule, f.clk.Now()).Closed {
		t.Fatalf("the rule of the place: %+v", rule)
	}
	if !ConsumerDeliveryHold(SystemSchedule(f.consumer()), f.clk.Now()).Closed {
		t.Fatal("the system's own window changed")
	}
	f.pass()
	if f.jobs() != 1 {
		t.Fatal("the delivery did not start in the window of its place")
	}
}

// The other way round: the system is open, the place waits for its night.
func TestAPlaceWaitsForItsOwnWindow(t *testing.T) {
	f := newSeries(t)
	ctx := t.Context()
	admin := f.admin()
	f.must(admin.SetPlaceWindow(ctx, "cons", "bind2", FollowSystem, DeliveryWindow{"daily", "22:00", "04:00", "Europe/Vienna"}))
	opens, _, closed := OutsideDeliveryWindow(f.rule(), f.clk.Now())
	if !closed || !opens.Equal(time.Date(f.clk.Now().Year(), f.clk.Now().Month(), f.clk.Now().Day(), 21, 0, 0, 0, time.UTC)) {
		t.Fatalf("the window of the place: closed %v, opens %v", closed, opens)
	}
	f.pass()
	if f.jobs() != 0 {
		t.Fatal("a delivery started outside the window of its place")
	}
	// Following the system again lets it start.
	f.must(admin.SetPlaceWindow(ctx, "cons", "bind", "daily 22:00-04:00 Europe/Vienna", DeliveryWindow{Days: FollowSystem}))
	if p := f.places(); p["bind"] != "" || p["bind2"] != "" {
		t.Fatalf("follows the system again: %+v", p)
	}
	f.pass()
	if f.jobs() != 1 {
		t.Fatal("the delivery did not start with the window of the system")
	}
}

// A blackout period holds a place with its own window as well.
func TestAPeriodHoldsAPlaceWithItsOwnWindow(t *testing.T) {
	f := newSeries(t)
	f.must(f.admin().SetPlaceWindow(t.Context(), "cons", "bind", FollowSystem, DeliveryWindow{Days: "off"}))
	f.blackout("Freeze", -time.Hour, 48*time.Hour)
	if h := ConsumerDeliveryHold(f.rule(), f.clk.Now()); !h.Closed || h.Period == nil || h.Period.ID != "Freeze" {
		t.Fatalf("hold: %+v", h)
	}
	f.pass()
	if f.jobs() != 0 {
		t.Fatal("a delivery started in the period")
	}
}

func TestAPlaceWindowIsChecked(t *testing.T) {
	f := newSeries(t)
	ctx := t.Context()
	admin := f.admin()
	night := DeliveryWindow{"daily", "22:00", "04:00", ""}
	if err := admin.SetPlaceWindow(approval.WithMCPToken(ctx, "synthetic", string(authz.Admin)), "cons", "bind", FollowSystem, night); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("an AI assistant: %v", err)
	}
	scoped := f.s.As(Actor{ID: "admin", Role: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "team", Access: authz.TeamManage}}})
	if err := scoped.SetPlaceWindow(ctx, "cons", "bind", FollowSystem, night); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("a team member: %v", err)
	}
	for _, bad := range []DeliveryWindow{{}, {"daily", "10:00", "10:10", ""}, {"weekly", "01:00", "02:00", ""}} {
		if err := admin.SetPlaceWindow(ctx, "cons", "bind", FollowSystem, bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%v: %v", bad, err)
		}
	}
	if err := admin.SetPlaceWindow(ctx, "other", "bind", FollowSystem, night); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another system: %v", err)
	}
	f.must(admin.SetPlaceWindow(ctx, "cons", "bind", FollowSystem, night))
	if err := admin.SetPlaceWindow(ctx, "cons", "bind2", FollowSystem, DeliveryWindow{Days: "off"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a stale edit: %v", err)
	}
	var n int
	f.must(f.db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='binding.delivery_window_changed'`).Scan(&n))
	if n != 1 {
		t.Fatalf("audit events: %d", n)
	}
}

// Two places of one certificate are one change. Should they differ anyway, the
// older one decides, and a place of another certificate does not count.
func TestScheduleOfPlaces(t *testing.T) {
	at := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	c := store.Consumer{ID: "cons", Config: []byte(`{"deliveryWindow":{"days":"daily","startUtc":"10:00","endUtc":"11:00"}}`)}
	night := `{"days":"daily","startUtc":"22:00","endUtc":"23:00"}`
	older := store.Binding{ID: "b", ConsumerID: "cons", CertificateID: "cert", Created: at.Add(-time.Hour), DeliveryWindow: `{"days":"off"}`}
	newer := store.Binding{ID: "a", ConsumerID: "cons", CertificateID: "cert", Created: at, DeliveryWindow: night}
	other := store.Binding{ID: "x", ConsumerID: "cons", CertificateID: "other", Created: at.Add(-2 * time.Hour), DeliveryWindow: night}
	if rule := ScheduleOf(c, []store.Binding{newer, older}); rule.Place != "b" || rule.Window(at) != nil {
		t.Fatalf("the older place: %+v", rule)
	}
	if rule := CertificateSchedule(c, []store.Binding{other}, "cert"); rule.Place != "" || rule.Window(at).StartUTC != "10:00" {
		t.Fatalf("another certificate: %+v", rule)
	}
	if _, _, closed := OutsideDeliveryWindow(ScheduleOf(c, []store.Binding{{ID: "z", ConsumerID: "cons", DeliveryWindow: "{"}}), at); !closed {
		t.Fatal("an unreadable window of a place lets deliveries start")
	}
}
