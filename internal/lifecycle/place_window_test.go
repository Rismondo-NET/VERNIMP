package lifecycle

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func init() { registerActionRoles(map[string]authz.Action{"SetPlaceWindow": authz.Manage}) }

var anyTime = DeliveryWindow{Days: "off"}

const anyTimeStored = `{"days":"off","startUtc":"","endUtc":""}`

func (f *initFixture) ruleFor(certificate string) Schedule {
	f.t.Helper()
	c, err := store.GetConsumer(f.t.Context(), f.db.SQL(), "cons")
	f.must(err)
	rule, err := ScheduleIn(f.t.Context(), f.db.SQL(), c, certificate)
	f.must(err)
	return rule
}

// seen is what the dialog of a place showed.
func (f *initFixture) seen(certificate string) string {
	f.t.Helper()
	places, err := store.ListBindings(f.t.Context(), f.db.SQL(), "cons", certificate)
	f.must(err)
	return PlaceWindowReview(f.ruleFor(certificate), certificate, places)
}

func (f *initFixture) placeWindow(place, certificate string, w DeliveryWindow) {
	f.t.Helper()
	f.must(f.admin().SetPlaceWindow(f.t.Context(), "cons", place, f.seen(certificate), w))
}

func (f *initFixture) windows() int {
	f.t.Helper()
	all, err := store.PairWindows(f.t.Context(), f.db.SQL())
	f.must(err)
	return len(all)
}

// A place with its own window keeps to it, not to the one of its system. The
// scheduler, the shown hold and a person's "Deliver now" read the same rule.
func TestAPlaceKeepsToItsOwnWindow(t *testing.T) {
	f := newSeries(t)
	// It is 09:00. The system may be changed from 10:00 to 11:00.
	f.must(f.admin().SetDeliveryWindow(t.Context(), "cons", "off", DeliveryWindow{"daily", "10:00", "11:00", ""}))
	f.pass()
	if f.jobs() != 0 {
		t.Fatal("a delivery started outside the window of the system")
	}
	f.placeWindow("bind", "cert", anyTime)
	if rule := f.ruleFor("cert"); !rule.Own() || ConsumerDeliveryHold(rule, f.clk.Now()).Closed {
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
	f.placeWindow("bind2", "cert", DeliveryWindow{"daily", "22:00", "04:00", "Europe/Vienna"})
	opens, _, closed := OutsideDeliveryWindow(f.ruleFor("cert"), f.clk.Now())
	if !closed || !opens.Equal(time.Date(f.clk.Now().Year(), f.clk.Now().Month(), f.clk.Now().Day(), 21, 0, 0, 0, time.UTC)) {
		t.Fatalf("the window of the place: closed %v, opens %v", closed, opens)
	}
	f.pass()
	if f.jobs() != 0 {
		t.Fatal("a delivery started outside the window of its place")
	}
	// Following the system again lets it start.
	f.placeWindow("bind", "cert", DeliveryWindow{Days: FollowSystem})
	if f.windows() != 0 {
		t.Fatal("a window is left although the place follows its system")
	}
	f.pass()
	if f.jobs() != 1 {
		t.Fatal("the delivery did not start with the window of the system")
	}
}

// A blackout period holds a place with its own window as well.
func TestAPeriodHoldsAPlaceWithItsOwnWindow(t *testing.T) {
	f := newSeries(t)
	f.placeWindow("bind", "cert", anyTime)
	f.blackout("Freeze", -time.Hour, 48*time.Hour)
	if h := ConsumerDeliveryHold(f.ruleFor("cert"), f.clk.Now()); !h.Closed || h.Period == nil || h.Period.ID != "Freeze" {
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
	admin, night := f.admin(), DeliveryWindow{"daily", "22:00", "04:00", ""}
	seen := f.seen("cert")
	if err := admin.SetPlaceWindow(approval.WithMCPToken(ctx, "synthetic", string(authz.Admin)), "cons", "bind", seen, night); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("an AI assistant: %v", err)
	}
	scoped := f.s.As(Actor{ID: "admin", Role: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "team", Access: authz.TeamManage}}})
	if err := scoped.SetPlaceWindow(ctx, "cons", "bind", seen, night); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("a team member: %v", err)
	}
	for _, bad := range []DeliveryWindow{{}, {"daily", "10:00", "10:10", ""}, {"weekly", "01:00", "02:00", ""}} {
		if err := admin.SetPlaceWindow(ctx, "cons", "bind", seen, bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%v: %v", bad, err)
		}
	}
	if err := admin.SetPlaceWindow(ctx, "other", "bind", seen, night); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another system: %v", err)
	}
	f.must(admin.SetPlaceWindow(ctx, "cons", "bind", seen, night))
	var n int
	f.must(f.db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='binding.delivery_window_changed'`).Scan(&n))
	if n != 1 {
		t.Fatalf("audit events: %d", n)
	}
}

// An edit is of exactly what its dialog showed: the certificate, its places,
// their own window and the one of the system, which "Same as the system" chooses.
func TestAPlaceWindowEditIsBoundToWhatWasShown(t *testing.T) {
	night := DeliveryWindow{"daily", "22:00", "04:00", ""}
	for name, tc := range map[string]struct {
		before, after func(*initFixture)
	}{
		"another place joined": {after: func(f *initFixture) { f.addPlace("late", "cert") }},
		"a place was removed":  {after: func(f *initFixture) { f.must(store.DeleteBinding(f.t.Context(), f.db.SQL(), "bind2")) }},
		"the window changed":   {after: func(f *initFixture) { f.placeWindow("bind2", "cert", night) }},
		"the followed system changed": {after: func(f *initFixture) {
			f.must(f.admin().SetDeliveryWindow(f.t.Context(), "cons", "off", night))
		}},
		"the system changed, which it does not follow": {
			before: func(f *initFixture) { f.placeWindow("bind", "cert", night) },
			after: func(f *initFixture) {
				f.must(f.admin().SetDeliveryWindow(f.t.Context(), "cons", "off", night))
			}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSeries(t)
			if tc.before != nil {
				tc.before(f.initFixture)
			}
			seen := f.seen("cert")
			tc.after(f.initFixture)
			own := f.ruleFor("cert").own
			err := f.admin().SetPlaceWindow(t.Context(), "cons", "bind", seen, anyTime)
			if !errors.Is(err, ErrConflict) || f.ruleFor("cert").own != own {
				t.Fatalf("a stale edit: %v, window %q", err, f.ruleFor("cert").own)
			}
		})
	}
}

// The place has its own window until 23:00. Its dialog says that the system
// opens at 22:00. Somebody removes that window before "Same as the system" is
// saved. Nothing may then start at 09:00.
func TestFollowingASystemThatChangedIsRefused(t *testing.T) {
	f := newSeries(t)
	f.must(f.admin().SetDeliveryWindow(t.Context(), "cons", "off", DeliveryWindow{"daily", "22:00", "23:00", ""}))
	f.placeWindow("bind", "cert", DeliveryWindow{"daily", "21:00", "23:00", ""})
	seen := f.seen("cert")
	f.must(f.admin().SetDeliveryWindow(t.Context(), "cons", SystemWindow(f.consumer()).status(f.clk.Now()).Revision, anyTime))
	if err := f.admin().SetPlaceWindow(t.Context(), "cons", "bind", seen, DeliveryWindow{Days: FollowSystem}); !errors.Is(err, ErrConflict) {
		t.Errorf("a window of the system that is gone was agreed to: %v", err)
	}
	f.pass()
	if f.jobs() != 0 {
		t.Fatal("a delivery started at once")
	}
	f.placeWindow("bind", "cert", DeliveryWindow{Days: FollowSystem})
}

// A new place takes the window of its certificate on the system. The person
// agrees to the one that was shown. A change in between stores nothing and uses
// no approval, and a caller that was shown none is not asked.
func TestAPairingIsOfTheWindowThatWasShown(t *testing.T) {
	night, open := DeliveryWindow{"daily", "22:00", "04:00", ""}, DeliveryWindow{Days: FollowSystem}
	for name, tc := range map[string]struct {
		before, after DeliveryWindow
		system        string // the window that the system gets afterwards
		silent        bool
		loose         bool // the caller names only whose window it is
	}{
		"none, then one":      {before: open, after: night},
		"one, then any":       {before: night, after: anyTime},
		"one, then none":      {before: night, after: open},
		"nothing was shown":   {before: open, after: night, silent: true},
		"the system's hours":  {before: open, after: open, system: `{"deliveryWindow":{"days":"daily","startUtc":"01:00","endUtc":"03:00"}}`},
		"no hours were shown": {before: open, after: open, loose: true, system: `{"deliveryWindow":{"days":"daily","startUtc":"01:00","endUtc":"03:00"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			f := switchFixture(t)
			ctx := t.Context()
			f.placeWindow("bind", "cert", tc.before)
			params := map[string]string{"slot": "new"}
			_, need, err := f.s.WhatApproval(ctx, ApprovalQuestion{Action: approval.ActionPair, ConsumerID: "cons", CertificateID: "cert", BindingKind: "service", BindingParams: params})
			f.must(err)
			grant, err := f.s.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, Action: approval.ActionPair, Objects: need.Named})
			f.must(err)
			in := BindingInput{ConsumerID: "cons", CertificateID: "cert", Kind: "service", Params: params,
				Endpoints: []store.Endpoint{{Host: "10.10.0.10", Port: 443, SNI: initDC}}}
			if !tc.silent {
				in.Window = f.ruleFor("cert").Shown(f.clk.Now())
			}
			if tc.loose {
				in.Window = FollowSystem
			}
			f.placeWindow("bind", "cert", tc.after)
			if tc.system != "" {
				f.exec(`UPDATE consumers SET config=? WHERE id='cons'`, tc.system)
			}
			state := func() string {
				g, err := f.s.Approvals.Get(ctx, f.db.SQL(), grant.ID)
				f.must(err)
				return g.State
			}
			if !tc.silent && !tc.loose {
				if _, err := f.admin().CreateBinding(ctx, in); !errors.Is(err, ErrConflict) || state() != "active" {
					t.Fatalf("the window changed: %v, the approval is %s", err, state())
				}
				in.Window = f.ruleFor("cert").Shown(f.clk.Now())
			}
			if _, err := f.admin().CreateBinding(ctx, in); err != nil || state() != "used" {
				t.Fatalf("the window that applies: %v, the approval is %s", err, state())
			}
		})
	}
}

// An invalid window of the system holds only the certificates that follow it.
func TestAnInvalidSystemWindowNamesWhomItHolds(t *testing.T) {
	f := switchFixture(t)
	ctx := t.Context()
	f.addPlace("there", "next")
	held := false
	f.s.UpdateHold = func() (bool, error) { return held, nil }
	f.exec(`UPDATE consumers SET config='{"deliveryWindow":{"days":"daily","startUtc":"10:00","endUtc":"10:01"}}'`)
	const want = "The maintenance window of this system is shorter than 15 minutes, so no change fits. Make it longer." +
		" Certificates that follow the system's window wait. Certificates with a window of their own are not affected."
	says := func() {
		t.Helper()
		f.clk.Advance(time.Minute)
		held = true // only the local checks run
		f.must(f.s.Schedule(ctx))
		held = false
		if a := expiryAlert(f, windowInvalid, true); a.Message != want {
			t.Fatalf("the alert says %q, want %q", a.Message, want)
		}
	}
	says()
	f.placeWindow("there", "next", anyTime)
	says()
	f.placeWindow("bind", "cert", anyTime)
	says()
	// One that an earlier version stored with a number is read without it.
	old := store.Alert{ObjectType: "consumer", ObjectID: "cons", Condition: windowInvalid,
		Message: "Automatic delivery is blocked for 1 of 2 certificates. The others have a window of their own. The maintenance window of this consumer is shorter than 15 minutes, so no change fits. Make it longer."}
	if got := AlertMessage(old); got != want {
		t.Fatalf("an old message: %q", got)
	}
	old.Message = "Automatic delivery is blocked for 1 of 2 certificates. The others have a window of their own. Correct the maintenance window on this consumer."
	if got := AlertMessage(old); got != systemWindowInvalid(false) || strings.ContainsAny(got, "0123456789") {
		t.Fatalf("an old message: %q", got)
	}
	old.Condition += ":cert"
	if AlertMessage(old) != old.Message {
		t.Fatal("the message about an own window changed")
	}
}

// A window from before the minimum of 15 minutes still opens. Following it
// starts a delivery at once, and so says the preview.
func TestAShortSavedWindowStillOpens(t *testing.T) {
	f := newSeries(t)
	f.exec(`UPDATE consumers SET config='{"deliveryWindow":{"days":"daily","startUtc":"09:00","endUtc":"09:10"}}'`)
	f.placeWindow("bind", "cert", DeliveryWindow{"daily", "22:00", "23:00", ""})
	starts, closes, _, err := SavedDelivery(f.consumer(), f.clk.Now())
	if err != nil || !starts.Equal(f.clk.Now()) || closes == nil || !closes.Equal(f.clk.Now().Add(10*time.Minute)) {
		t.Fatalf("starts %v, closes %v, %v", starts, closes, err)
	}
	f.placeWindow("bind", "cert", DeliveryWindow{Days: FollowSystem})
	f.pass()
	if f.jobs() != 1 {
		t.Fatal("no delivery started")
	}
	f.exec(`UPDATE consumers SET config='{"deliveryWindow":{"days":"daily","startUtc":"09:00","endUtc":"09:01"}}'`)
	if _, _, _, err := SavedDelivery(f.consumer(), f.clk.Now()); !errors.Is(err, ErrConflict) {
		t.Fatalf("a window that never opens: %v", err)
	}
}

func (f *initFixture) addPlace(id, certificate string) {
	f.t.Helper()
	f.must(store.CreateBinding(f.t.Context(), f.db.SQL(), store.Binding{ID: id, ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: certificate,
		Kind: "service", Params: map[string]string{"slot": id}, Endpoints: []store.Endpoint{{Host: "10.10.0.10", Port: 443, SNI: initDC}}, Created: f.clk.Now()}))
}

// The window is of the certificate on the system. A place that joins has it, and
// removing the others changes nothing for the one that stays. The last place
// takes it along.
func TestPlacesComeAndGoWithoutChangingTheWindow(t *testing.T) {
	f := switchFixture(t)
	ctx, admin := t.Context(), f.admin()
	f.placeWindow("bind", "cert", DeliveryWindow{"daily", "22:00", "04:00", ""})
	b, err := admin.CreateBinding(ctx, BindingInput{ConsumerID: "cons", CertificateID: "cert", Kind: "service", Params: map[string]string{"slot": "new"},
		Endpoints: []store.Endpoint{{Host: "10.10.0.10", Port: 443, SNI: initDC}}})
	if err != nil { // the pairing needs an approval of its own here
		b.ID = "new"
		f.addPlace(b.ID, "cert")
	}
	f.must(admin.RemoveBinding(ctx, "cons", "bind"))
	if rule := f.ruleFor("cert"); rule.Window(f.clk.Now()) == nil || rule.Window(f.clk.Now()).StartUTC != "22:00" {
		t.Fatalf("the place that stays lost the window: %+v", rule)
	}
	f.must(admin.RemoveBinding(ctx, "cons", b.ID))
	if f.windows() != 0 {
		t.Fatal("the window outlived its last place")
	}
	f.addPlace("again", "cert")
	if f.ruleFor("cert").Own() {
		t.Fatal("a new place has the window of removed ones")
	}
}

// A place that is switched to a certificate already on the system takes its
// rule. To a certificate that is new there it takes its own window along. The
// review says what changes, and a change of it needs another review.
func TestASwitchTakesTheRightWindow(t *testing.T) {
	night := DeliveryWindow{"daily", "22:00", "23:00", ""}
	for name, tc := range map[string]struct {
		from, to    *DeliveryWindow // own windows, nil follows the system
		there, left bool            // another place of the new, of the old certificate
		want        string          // the start of the rule after it, "any" or "system"
		shown       bool
	}{
		"to one that follows the system": {from: &anyTime, there: true, want: "system", shown: true},
		"to one with a window":           {to: &night, there: true, want: "22:00", shown: true},
		"to one with the same window":    {from: &night, to: &night, there: true, want: "22:00"},
		"to a new certificate":           {from: &night, want: "22:00"},
		"to a new one, others stay":      {from: &anyTime, left: true, want: "any"},
	} {
		t.Run(name, func(t *testing.T) {
			f := switchFixture(t)
			ctx, admin := t.Context(), f.admin()
			f.must(admin.SetDeliveryWindow(ctx, "cons", "off", DeliveryWindow{"daily", "10:00", "11:00", ""}))
			if tc.there {
				f.addPlace("there", "next")
			}
			if tc.left {
				f.addPlace("left", "cert")
			}
			if tc.from != nil {
				f.placeWindow("bind", "cert", *tc.from)
			}
			if tc.to != nil {
				f.placeWindow("there", "next", *tc.to)
			}
			review, err := admin.PreviewBindingSwitch(ctx, "cons", "bind", "next")
			f.must(err)
			if (review.Window != nil) != tc.shown || tc.shown && (review.Window.System != (tc.want == "system") || tc.want == "22:00" && review.Window.StartUTC != "22:00") {
				t.Fatalf("the review shows %+v", review.Window)
			}
			grant := switchGrant(f, review)
			if tc.there {
				// The rule of the other places changes after the review.
				f.placeWindow("there", "next", DeliveryWindow{"daily", "01:00", "02:00", ""})
				if _, err := admin.SwitchBinding(ctx, "cons", "bind", "next", review.ReviewToken); !errors.Is(err, ErrConflict) {
					t.Fatalf("a stale review: %v (%s)", err, grant.ID)
				}
				if tc.to != nil {
					f.placeWindow("there", "next", *tc.to)
				} else {
					f.placeWindow("there", "next", DeliveryWindow{Days: FollowSystem})
				}
			}
			_, err = admin.SwitchBinding(ctx, "cons", "bind", "next", review.ReviewToken)
			f.must(err)
			rule, got := f.ruleFor("next"), "system"
			if rule.Own() {
				got = "any"
				if w := rule.Window(f.clk.Now()); w != nil {
					got = w.StartUTC
				}
			}
			if got != tc.want {
				t.Fatalf("the rule afterwards is %s, want %s", got, tc.want)
			}
			if old := f.ruleFor("cert"); old.Own() != (tc.left && tc.from != nil) {
				t.Fatalf("the rule of the old certificate: %+v", old)
			}
		})
	}
}

// A window of a place that cannot be read holds its deliveries. Somebody hears
// about it, also without a date that a certificate ends, until it is corrected.
func TestAnInvalidPlaceWindowIsReported(t *testing.T) {
	for name, tc := range map[string]struct{ stored, says string }{
		"unreadable": {`{`, "cannot be read"},
		"too short":  {`{"days":"daily","startUtc":"10:00","endUtc":"10:01"}`, "shorter than 15 minutes"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInitFixture(t)
			ctx := t.Context()
			held, dir := true, t.TempDir()
			f.must(os.WriteFile(filepath.Join(dir, updates.HoldFile), nil, 0600))
			f.s.UpdateHold = func() (bool, error) { return held, nil }
			f.s.Updates = &updates.Service{Dir: dir}
			f.exec(`DELETE FROM versions`)
			f.exec(`INSERT INTO delivery_windows VALUES('cons','cert',?)`, tc.stored)
			key := windowInvalid + ":cert"
			f.must(f.s.Schedule(ctx))
			if a := expiryAlert(f, key, true); !strings.Contains(a.Message, tc.says) {
				t.Fatalf("the alert says %q", a.Message)
			}
			expiryAlert(f, windowInvalid, false)
			f.clk.Advance(time.Minute)
			f.must(f.s.Schedule(ctx)) // it stays one alert
			expiryAlert(f, key, true)
			if n := f.s.localWarningCounts(ctx); n == nil || n.WindowInvalid != 1 {
				t.Fatalf("counts during an update: %+v", n)
			}
			if list, err := f.s.HeldExpiryWarnings(ctx); err != nil || len(list.Warnings) != 1 || list.Warnings[0].Kind != heldWindowInvalid || list.Warnings[0].CertificateName == "" || list.Warnings[0].ConsumerName == "" {
				t.Fatalf("the list during an update: %+v, %v", list, err)
			}
			held = false
			f.placeWindow("bind", "cert", DeliveryWindow{Days: FollowSystem})
			f.clk.Advance(time.Minute)
			f.must(f.s.Schedule(ctx))
			expiryAlert(f, key, false)
		})
	}
}

func TestScheduleOf(t *testing.T) {
	at := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	c := store.Consumer{ID: "cons", Config: []byte(`{"deliveryWindow":{"days":"daily","startUtc":"10:00","endUtc":"11:00"}}`)}
	if rule := ScheduleOf(c, anyTimeStored); !rule.Own() || rule.Window(at) != nil || rule.OwnWindow(at).Days != "off" {
		t.Fatalf("any time: %+v", rule)
	}
	if rule := ScheduleOf(c, ""); rule.Own() || rule.OwnWindow(at) != nil || rule.Window(at).StartUTC != "10:00" {
		t.Fatalf("the system's: %+v", rule)
	}
	if _, _, closed := OutsideDeliveryWindow(ScheduleOf(c, "{"), at); !closed {
		t.Fatal("an unreadable window lets deliveries start")
	}
}

// The preview uses the rule that decides later: a window that closes before a
// computer had its lease is closed already.
func TestAProposedWindowFollowsTheRuleThatDecides(t *testing.T) {
	noon := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	starts, closes, period, err := ProposedDelivery(store.Consumer{}, DeliveryWindow{"daily", "11:00", "12:01", ""}, noon)
	if err != nil || period != nil || !starts.Equal(noon.Add(23*time.Hour)) || closes == nil || !closes.Equal(noon.Add(24*time.Hour+time.Minute)) {
		t.Fatalf("starts %v, closes %v, %v", starts, closes, err)
	}
	if starts, closes, _, err = ProposedDelivery(store.Consumer{}, anyTime, noon); err != nil || !starts.Equal(noon) || closes != nil {
		t.Fatalf("any time: %v %v %v", starts, closes, err)
	}
}

func (f *initFixture) schedules() ScheduleReader { return Schedules(f.t.Context(), f.db.SQL()) }
