package serversettings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

type bench struct {
	*testing.T
	db      *store.DB
	journal *audit.Writer
	clk     *clock.Fake
	start   Values
	svc     *Service
	reloads int
	orders  []Order
	// unavailable is what the kind of installation leaves out.
	unavailable map[string]string
}

func raw(s string) json.RawMessage { return json.RawMessage(s) }

func newBench(t *testing.T) *bench {
	t.Helper()
	path := filepath.Join(t.TempDir(), "settings.sqlite")
	dbfixture.Seed(t, path)
	db, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	clk := clock.NewFake(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC))
	b := &bench{T: t, db: db, clk: clk, journal: audit.New(db, clk), start: Values{}}
	for _, d := range Definitions {
		b.start[d.Key] = raw("null")
	}
	b.start["listen"], b.start["allowed_hosts"], b.start["public_url"] = raw(`"10.0.0.5:8443"`), raw(`["vernimp.example.test"]`), raw(`""`)
	b.start["tick_seconds"], b.start["est_listen"] = raw("0"), raw(`""`)
	b.boot()
	return b
}

// boot is a start of the server up to the point where it answers.
func (b *bench) boot() {
	b.Helper()
	row := b.row()
	for _, order := range b.orders {
		row = WithOrder(row, order)
	}
	plan := Decide(b.start, row, b.unavailable, b.clk.Now())
	if plan.Trial {
		b.must(Starting(b.Context(), b.db))
	}
	b.svc = &Service{DB: b.db, Audit: b.journal, Clock: b.clk, Start: b.start, Plan: plan, Unavailable: b.unavailable,
		Normal:    func(_ string, v json.RawMessage) (json.RawMessage, error) { return v, nil },
		Check:     func(context.Context, []string, Values) ([]string, error) { return nil, nil },
		Reload:    func() { b.reloads++ },
		Orders:    func() []Order { return slices.Clone(b.orders) },
		OrderDone: func(done Order) { b.orders = slices.DeleteFunc(b.orders, func(o Order) bool { return o == done }) },
	}
	b.svc.Running = b.svc.with(plan.Values)
	b.svc.PublicURL = text(b.svc.Running, "public_url")
	b.must(b.svc.Settle(b.Context()))
}

func (b *bench) serve() { b.Helper(); b.must(b.svc.Serving(b.Context())) }

func (b *bench) must(err error) {
	b.Helper()
	if err != nil {
		b.Fatal(err)
	}
}

// trial is the revision of the trial that waits, as the page would show it.
func (b *bench) trial() int64 {
	b.Helper()
	view, err := b.svc.View(b.Context())
	b.must(err)
	if view.Trial == nil {
		return 0
	}
	return view.Trial.Revision
}

func (b *bench) row() store.ServerSettings {
	b.Helper()
	row, err := store.GetServerSettings(b.Context(), b.db.SQL())
	b.must(err)
	return row
}

func (b *bench) admin(ctx context.Context, change func(*sql.Tx, string) error) error {
	return b.db.Tx(ctx, func(tx *sql.Tx) error { return change(tx, "admin-1") })
}

func (b *bench) signedIn() context.Context {
	return approval.WithConfirmation(b.Context(), authn.Confirmation{Method: "password", At: b.clk.Now()},
		func(context.Context, store.Querier) error { return nil })
}

func (b *bench) save(values Values) error {
	return b.svc.Save(b.signedIn(), Change{Revision: b.row().Revision, Values: values}, b.admin)
}

func (b *bench) setting(key string) Setting {
	b.Helper()
	view, err := b.svc.View(b.Context())
	b.must(err)
	i := slices.IndexFunc(view.Settings, func(s Setting) bool { return s.Key == key })
	return view.Settings[i]
}

func (b *bench) audited(action string) (n int) {
	b.Helper()
	b.must(b.db.SQL().QueryRowContext(b.Context(), `SELECT count(*) FROM audit_log WHERE action=?`, action).Scan(&n))
	return n
}

func TestSavedValueReplacesTheStartValueAfterARestart(t *testing.T) {
	b := newBench(t)
	if got := b.setting("tick_seconds"); got.Source != "file" || string(got.Value) != "0" {
		t.Fatalf("a new installation shows %+v", got)
	}
	b.must(b.save(Values{"tick_seconds": raw("5")}))
	if b.reloads != 1 {
		t.Fatalf("the server was asked %d times to restart", b.reloads)
	}
	// Until the restart the value in use stays, and the page names the coming one.
	b.svc.Reloading = func() bool { return true }
	if got := b.setting("tick_seconds"); string(got.Value) != "0" || string(got.Pending) != "5" {
		t.Fatalf("before the restart: %+v", got)
	}
	if got := b.setting("listen"); got.Pending != nil {
		t.Fatalf("a value that stays is shown as pending: %+v", got)
	}
	b.boot()
	// A person from a directory is named as people know them, not by the
	// identifier that their account has for a user name.
	b.must(store.CreateUser(t.Context(), b.db.SQL(), store.User{ID: "admin-1", Username: "entra:tenant:subject", IDPTenant: "tenant", IDPSubject: "subject", DisplayName: "Kim Example", Role: "admin", Created: b.clk.Now()}))
	got := b.setting("tick_seconds")
	if got.Pending != nil {
		t.Errorf("still pending after the restart: %+v", got)
	}
	if got.Source != "console" || string(got.Value) != "5" || string(got.Start) != "0" || got.SavedBy != "Kim Example" || got.SavedAt == "" {
		t.Fatalf("after the restart: %+v", got)
	}
	var detail string
	b.must(b.db.SQL().QueryRowContext(t.Context(), `SELECT detail FROM audit_log WHERE action='server_settings.changed'`).Scan(&detail))
	if !strings.Contains(detail, `"before":0`) || !strings.Contains(detail, `"after":5`) {
		t.Errorf("the audit entry lacks the old and new value: %s", detail)
	}
	b.must(b.save(Values{"tick_seconds": nil}))
	b.boot()
	if got := b.setting("tick_seconds"); got.Source != "file" || string(got.Value) != "0" {
		t.Errorf("the start value did not come back: %+v", got)
	}
}

// `vernimp-installer reconfigure`, a restore on another host and an edited
// file all change the start value. The server must not silently prefer a value
// that was saved against another one.
func TestChangedStartValueHoldsTheSavedOne(t *testing.T) {
	b := newBench(t)
	b.must(b.save(Values{"est_listen": raw(`"10.0.0.5:9443"`)}))
	b.start["est_listen"] = raw(`"10.0.0.5:7443"`)
	b.boot()
	got := b.setting("est_listen")
	if got.Source != "file" || string(got.Value) != `"10.0.0.5:7443"` || got.Held != HeldStartChanged || string(got.SavedValue) != `"10.0.0.5:9443"` {
		t.Fatalf("a held value is not explained: %+v", got)
	}
	alerts, err := store.ListAlertsByState(t.Context(), b.db.SQL(), "open")
	b.must(err)
	if len(alerts) != 1 || alerts[0].Condition != ConditionNotApplied {
		t.Fatalf("alerts %+v", alerts)
	}
	// Saving it again is the decision for the console's value.
	b.must(b.save(Values{"est_listen": raw(`"10.0.0.5:9443"`)}))
	b.boot()
	if got := b.setting("est_listen"); got.Source != "console" || got.Held != "" {
		t.Fatalf("the repeated save did not apply: %+v", got)
	}
	if alerts, err = store.ListAlertsByState(t.Context(), b.db.SQL(), "open"); err != nil || len(alerts) != 0 {
		t.Fatalf("the alert stayed open: %+v %v", alerts, err)
	}
}

func TestStaleFormAndMixedChangeAreRefused(t *testing.T) {
	b := newBench(t)
	old := b.row().Revision
	b.must(b.save(Values{"tick_seconds": raw("5")}))
	err := b.svc.Save(b.signedIn(), Change{Revision: old, Values: Values{"tick_seconds": raw("7")}}, b.admin)
	if !errors.Is(err, lifecycle.ErrConflict) {
		t.Fatalf("a stale form was accepted: %v", err)
	}
	for name, values := range map[string]Values{
		"address with another setting": {"listen": raw(`"10.0.0.6:8443"`), "tick_seconds": raw("7")},
		"fixed setting":                {"database": raw(`"/tmp/x"`)},
		"unknown setting":              {"nothing": raw("1")},
		"no change":                    {"tick_seconds": raw("5")},
		"empty":                        {},
	} {
		if err := b.save(values); !errors.Is(err, lifecycle.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if b.reloads != 1 || b.audited("server_settings.changed") != 1 {
		t.Error("a refused change left a trace")
	}
}

func TestSecurityRelevantChangeNeedsAFreshSignIn(t *testing.T) {
	b := newBench(t)
	change := Change{Revision: b.row().Revision, Values: Values{"device_allow_cidrs": raw(`["10.0.0.0/8"]`)}}
	if err := b.svc.Save(t.Context(), change, b.admin); err == nil {
		t.Fatal("a wider device network was saved without a confirmation")
	}
	stale := approval.WithConfirmation(t.Context(), authn.Confirmation{Method: "password", At: b.clk.Now().Add(-time.Hour)},
		func(context.Context, store.Querier) error { return nil })
	if err := b.svc.Save(stale, change, b.admin); err == nil {
		t.Fatal("an old confirmation was accepted")
	}
	if len(b.row().Saved) != 0 {
		t.Fatal("a refused change was stored")
	}
	b.must(b.save(change.Values))
}

func TestTrialIsKeptOnlyWhenConfirmedAtTheNewAddress(t *testing.T) {
	b := newBench(t)
	b.start["public_url"] = raw(`"https://vernimp.example.test:8443"`)
	b.boot()
	b.must(b.save(Values{"public_url": raw(`"https://certs.example.test:8443"`)}))
	if err := b.save(Values{"tick_seconds": raw("5")}); !errors.Is(err, lifecycle.ErrConflict) {
		t.Errorf("another change was accepted during a trial: %v", err)
	}
	if err := b.svc.Confirm(t.Context(), b.trial(), "certs.example.test:8443", b.admin); !errors.Is(err, lifecycle.ErrConflict) {
		t.Errorf("confirmed before the restart: %v", err)
	}
	b.boot()
	b.serve()
	view, err := b.svc.View(t.Context())
	b.must(err)
	if view.Trial == nil || view.Trial.Address != "https://certs.example.test:8443" || view.Trial.Ends != "2030-01-02T03:09:05Z" || b.setting("public_url").Source != "trial" {
		t.Fatalf("trial %+v", view.Trial)
	}
	if err := b.svc.Confirm(t.Context(), b.trial(), "vernimp.example.test:8443", b.admin); !errors.Is(err, lifecycle.ErrConflict) {
		t.Fatalf("confirmed at the old address: %v", err)
	}
	b.must(b.svc.Confirm(t.Context(), b.trial(), "CERTS.example.test:8443", b.admin))
	b.clk.Advance(time.Hour)
	b.must(b.svc.look(t.Context()))
	b.boot()
	if got := b.setting("public_url"); got.Source != "console" || string(got.Value) != `"https://certs.example.test:8443"` {
		t.Fatalf("the confirmed address was lost: %+v", got)
	}
}

func TestTrialWithoutConfirmationGoesBack(t *testing.T) {
	for name, end := range map[string]struct {
		do     func(*bench)
		reason string
	}{
		"while the server runs": {func(b *bench) {
			b.boot()
			b.serve()
			b.clk.Advance(TrialTime - time.Second)
			b.must(b.svc.look(b.Context()))
			if b.reloads != 1 || b.row().Trial == nil {
				b.Fatal("the trial ended early")
			}
			b.clk.Advance(time.Second)
			b.must(b.svc.look(b.Context()))
			if b.reloads != 2 {
				b.Fatal("the server did not restart with the old values")
			}
		}, EndedNotReached},
		"when its time could not be recorded at first": {func(b *bench) {
			b.boot()
			gone, cancel := context.WithCancel(b.Context())
			cancel()
			if b.svc.Serving(gone) == nil {
				b.Fatal("the failure was not reported")
			}
			b.must(b.svc.look(b.Context()))
			if b.row().Trial.State != store.TrialServing {
				b.Fatal("the trial has no end")
			}
			b.clk.Advance(TrialTime)
			b.must(b.svc.look(b.Context()))
			if b.reloads != 2 {
				b.Fatal("the server did not restart with the old values")
			}
		}, EndedNotReached},
		"while the server is off": {func(b *bench) {
			b.boot()
			b.serve()
			b.clk.Advance(time.Hour)
		}, EndedNotReached},
		"after a failed start": {func(b *bench) {
			b.must(Starting(b.Context(), b.db)) // and the process ends here
		}, EndedNoStart},
		"by an administrator": {func(b *bench) {
			b.boot()
			b.serve()
			b.must(b.svc.Undo(b.Context(), b.trial(), b.admin))
		}, EndedByAdmin},
		"by the reset command": {func(b *bench) {
			b.boot()
			b.serve()
			b.orders = []Order{{"listen", "cli:root", "1"}}
			b.must(b.svc.look(b.Context()))
			if len(b.orders) != 0 {
				b.Fatal("the order stayed")
			}
		}, EndedOnServer},
		"after an edit of the file": {func(b *bench) { b.start["listen"] = raw(`"10.0.0.9:8443"`) }, EndedStart},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.must(b.save(Values{"listen": raw(`"10.0.0.6:8443"`)}))
			end.do(b)
			b.boot()
			view, err := b.svc.View(t.Context())
			b.must(err)
			if view.Trial != nil || view.Reverted == nil || view.Reverted.Reason != end.reason || !slices.Equal(view.Reverted.Keys, []string{"listen"}) {
				t.Fatalf("trial %+v, reverted %+v", view.Trial, view.Reverted)
			}
			if got := b.setting("listen"); got.Source != "file" || string(got.Value) != string(b.start["listen"]) {
				t.Fatalf("the address did not go back: %+v", got)
			}
			if b.audited("server_settings.reverted")+b.audited("server_settings.reset") != 1 {
				t.Error("the end of the trial is not in the audit log")
			}
			if err := b.svc.Confirm(t.Context(), b.trial(), "10.0.0.6:8443", b.admin); !errors.Is(err, lifecycle.ErrConflict) {
				t.Errorf("confirmed after the end: %v", err)
			}
		})
	}
}

func TestResetOrderOfAStoppedServer(t *testing.T) {
	b := newBench(t)
	b.must(b.save(Values{"device_allow_cidrs": raw(`["10.0.0.0/8"]`)}))
	b.boot()
	b.must(b.save(Values{"tick_seconds": raw("5")}))
	order := Order{"device_allow_cidrs", "cli:root", "1"}
	plan := Decide(b.start, WithOrder(b.row(), order), nil, b.clk.Now())
	if string(plan.Values["device_allow_cidrs"]) != "null" || string(plan.Values["tick_seconds"]) != "5" {
		t.Fatalf("the order touched more or less than its setting: %v", plan.Values)
	}
	if saved, ok := b.row().Saved["device_allow_cidrs"]; !ok || string(saved.Value) != `["10.0.0.0/8"]` {
		t.Fatal("reading an order changed the stored row")
	}
	changed, err := ApplyOrder(t.Context(), b.db, b.journal, b.clk.Now(), order)
	if err != nil || !changed || b.audited("server_settings.reset") != 1 {
		t.Fatalf("changed %v, %v", changed, err)
	}
	if changed, err := ApplyOrder(t.Context(), b.db, b.journal, b.clk.Now(), order); err != nil || changed {
		t.Fatalf("a repeated order changed something: %v %v", changed, err)
	}
	if _, err := ApplyOrder(t.Context(), b.db, b.journal, b.clk.Now(), Order{"database", "cli:root", "2"}); !errors.Is(err, lifecycle.ErrInvalid) {
		t.Fatalf("a fixed setting was reset: %v", err)
	}
}

// Addresses added in the console are compared with the lists before the
// change. That stays possible until the server started with the new ones.
func TestReviewedChangeKeepsTheValueBefore(t *testing.T) {
	b := newBench(t)
	b.must(b.save(Values{"device_allow_cidrs": raw(`["10.1.0.0/16"]`)}))
	b.must(b.save(Values{"device_allow_cidrs": raw(`["10.2.0.0/16"]`)}))
	if got := string(b.row().Saved["device_allow_cidrs"].From); got != "null" {
		t.Fatalf("two changes before one restart compare with %s", got)
	}
	b.boot()
	b.must(b.save(Values{"tick_seconds": raw("5")}))
	if got := b.row().Saved["device_allow_cidrs"].From; got != nil {
		t.Fatalf("the old value stayed after the start: %s", got)
	}
}

// Two people have the page open. The answer of one belongs to the change that
// person saw, not to the one that another person started since.
func TestADelayedAnswerDoesNotDecideAnotherTrial(t *testing.T) {
	b := newBench(t)
	b.must(b.save(Values{"listen": raw(`"10.0.0.6:8443"`)}))
	b.boot()
	saved := b.trial() // the page can be open since before the server answered
	b.serve()
	first := b.trial()
	if first == 0 || first != saved {
		t.Fatalf("the change is called %d, then %d", saved, first)
	}
	b.must(b.svc.Undo(t.Context(), first, b.admin))
	// The answer was lost and is sent again.
	if err := b.svc.Undo(t.Context(), first, b.admin); !errors.Is(err, lifecycle.ErrConflict) {
		t.Errorf("a repeated answer: %v", err)
	}
	b.boot()
	b.must(b.save(Values{"listen": raw(`"10.0.0.7:8443"`)}))
	b.boot()
	b.serve()
	before, reloads := b.row(), b.reloads
	for name, answer := range map[string]error{
		"keep": b.svc.Confirm(t.Context(), first, "10.0.0.7:8443", b.admin),
		"undo": b.svc.Undo(t.Context(), first, b.admin),
	} {
		if !errors.Is(answer, lifecycle.ErrConflict) || !strings.Contains(answer.Error(), "another change") {
			t.Errorf("%s decided the change of somebody else: %v", name, answer)
		}
	}
	if b.row().Revision != before.Revision || b.reloads != reloads {
		t.Error("a refused answer changed something")
	}
	second := b.trial()
	b.must(b.svc.Confirm(t.Context(), second, "10.0.0.7:8443", b.admin))
	kept := b.row()
	if err := b.svc.Confirm(t.Context(), second, "10.0.0.7:8443", b.admin); !errors.Is(err, lifecycle.ErrConflict) || !strings.Contains(err.Error(), "already kept") {
		t.Errorf("a repeated answer: %v", err)
	}
	if b.row().Revision != kept.Revision || string(kept.Saved["listen"].Value) != `"10.0.0.7:8443"` || b.audited("server_settings.confirmed") != 1 {
		t.Errorf("the repeated answer changed something: %+v", b.row())
	}
}

// The time of day is corrected during a trial. The five minutes stay five.
func TestACorrectedClockDoesNotChangeTheTimeOfATrial(t *testing.T) {
	for name, correct := range map[string]func(*bench){
		"back":  func(b *bench) { b.clk.StepBack(3 * time.Hour) },
		"ahead": func(b *bench) { b.clk.StepAhead(3 * time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.must(b.save(Values{"listen": raw(`"10.0.0.6:8443"`)}))
			b.boot()
			b.serve()
			correct(b)
			b.clk.Advance(TrialTime - time.Second)
			b.must(b.svc.look(t.Context()))
			view, err := b.svc.View(t.Context())
			b.must(err)
			if view.Trial == nil || view.Trial.Ends != b.clk.Now().Add(time.Second).UTC().Format(time.RFC3339) {
				t.Fatalf("a second before the end: %+v at %s", view.Trial, b.clk.Now())
			}
			b.clk.Advance(time.Second)
			if err := b.svc.Confirm(t.Context(), view.Trial.Revision, "10.0.0.6:8443", b.admin); !errors.Is(err, lifecycle.ErrConflict) {
				t.Errorf("kept after the end: %v", err)
			}
			b.must(b.svc.look(t.Context()))
			if row := b.row(); row.Trial != nil || row.Reverted == nil || row.Reverted.Reason != EndedNotReached || b.reloads != 2 {
				t.Errorf("the trial goes on after five minutes: %+v", row.Trial)
			}
		})
	}
}

// A corrected clock does not end a trial early either: it can still be kept.
func TestATrialCanBeKeptAfterACorrectedClock(t *testing.T) {
	b := newBench(t)
	b.must(b.save(Values{"listen": raw(`"10.0.0.6:8443"`)}))
	b.boot()
	b.serve()
	b.clk.StepAhead(24 * time.Hour)
	b.must(b.svc.look(t.Context()))
	b.must(b.svc.Confirm(t.Context(), b.trial(), "10.0.0.6:8443", b.admin))
	b.boot()
	if got := b.setting("listen"); got.Source != "console" {
		t.Errorf("%+v", got)
	}
}

func TestARestartDuringATrial(t *testing.T) {
	for name, tc := range map[string]struct {
		between func(*bench)
		// left is how long the trial goes on. Zero: it is over at once.
		left   time.Duration
		reason string
	}{
		"a minute later":            {func(b *bench) { b.clk.Advance(time.Minute) }, TrialTime - time.Minute, EndedNotReached},
		"after the end":             {func(b *bench) { b.clk.Advance(TrialTime) }, 0, EndedNotReached},
		"with a clock hours behind": {func(b *bench) { b.clk.StepBack(3 * time.Hour) }, 0, EndedClock},
		"with a clock a bit behind": {func(b *bench) { b.clk.StepBack(time.Second) }, 0, EndedClock},
		"with a clock hours ahead":  {func(b *bench) { b.clk.StepAhead(3 * time.Hour) }, 0, EndedNotReached},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.must(b.save(Values{"listen": raw(`"10.0.0.6:8443"`)}))
			b.boot()
			b.serve()
			tc.between(b)
			b.boot()
			b.serve()
			if tc.left > 0 {
				b.clk.StepBack(time.Hour) // also after the restart the time of day does not count
				b.clk.Advance(tc.left - time.Second)
				b.must(b.svc.look(t.Context()))
				if b.row().Trial == nil {
					t.Fatal("the trial ended early")
				}
				b.clk.Advance(time.Second)
				b.must(b.svc.look(t.Context()))
				b.boot()
			}
			row := b.row()
			if got := b.setting("listen"); got.Source != "file" || row.Trial != nil || row.Reverted == nil || row.Reverted.Reason != tc.reason {
				t.Errorf("%+v, %+v", got, row.Reverted)
			}
		})
	}
}

// Every order is carried out, and one that fails does not keep the others
// back. The server restarts once for all of them.
func TestSeveralResetOrdersOfARunningServer(t *testing.T) {
	b := newBench(t)
	b.must(b.save(Values{"tick_seconds": raw("5"), "est_listen": raw(`"10.0.0.5:9443"`)}))
	b.boot()
	b.serve()
	b.orders = []Order{{"database", "cli:root", "1"}, {"tick_seconds", "cli:root", "2"}, {"est_listen", "cli:root", "3"}, {"tick_seconds", "cli:root", "4"}}
	reloads := b.reloads
	if err := b.svc.look(t.Context()); !errors.Is(err, lifecycle.ErrInvalid) {
		t.Errorf("the refused order was not reported: %v", err)
	}
	if row := b.row(); len(row.Saved) != 0 || b.reloads != reloads+1 || b.audited("server_settings.reset") != 2 {
		t.Errorf("saved %v, %d restarts", row.Saved, b.reloads-reloads)
	}
	if len(b.orders) != 1 || b.orders[0].ID != "1" {
		t.Errorf("orders left: %+v", b.orders)
	}
}

// The alert says which listener it is about and why.
func TestTheAlertNamesTheListener(t *testing.T) {
	b := newBench(t)
	b.must(b.save(Values{"est_listen": raw(`"10.0.0.5:9443"`)}))
	b.start["est_listen"] = raw(`"10.0.0.5:7443"`)
	b.boot()
	alerts, err := store.ListAlertsByState(t.Context(), b.db.SQL(), "open")
	b.must(err)
	if len(alerts) != 1 || !strings.Contains(alerts[0].Message, "Listeners > EST: "+HeldStartChanged) {
		t.Fatalf("%+v", alerts)
	}
}
