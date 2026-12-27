package lifecycle

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerActionRoles(map[string]authz.Action{"SaveBlackout": authz.Manage, "DeleteBlackout": authz.Manage})
}

func civil(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse("2006-01-02 15:04", s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func period(t *testing.T, name, starts, ends string) *store.Blackout {
	t.Helper()
	return &store.Blackout{ID: name, Name: name, Starts: civil(t, starts), Ends: civil(t, ends), AllSystems: true}
}

// The next delivery starts in the window and in no period, whatever overlaps.
func TestNextDeliveryWithPeriods(t *testing.T) {
	daily := `{"deliveryWindow":{"days":"daily","startUtc":"22:00","endUtc":"04:00"}}`
	weekly := `{"deliveryWindow":{"days":"Saturday","startUtc":"22:00","endUtc":"02:00"}}`
	xmas := period(t, "Christmas", "2026-12-20 18:00", "2027-01-07 06:00")
	for _, tc := range []struct {
		name, config, at string
		periods          []*store.Blackout
		opens, held      string
	}{
		{"before", `{}`, "2026-12-20 17:57", []*store.Blackout{xmas}, "", ""},
		{"too short before it starts", `{}`, "2026-12-20 17:59", []*store.Blackout{xmas}, "2027-01-07 06:00", "Christmas"},
		{"over the year", `{}`, "2027-01-01 00:00", []*store.Blackout{xmas}, "2027-01-07 06:00", "Christmas"},
		{"the end does not count", `{}`, "2027-01-07 06:00", []*store.Blackout{xmas}, "", ""},
		{"then the window", daily, "2026-12-24 23:00", []*store.Blackout{xmas}, "2027-01-07 22:00", "Christmas"},
		{"ends within the window", daily, "2027-01-08 23:00", []*store.Blackout{period(t, "Stocktaking", "2027-01-08 20:00", "2027-01-09 01:00")}, "2027-01-09 01:00", "Stocktaking"},
		{"covers the next window", weekly, "2027-01-06 12:00", []*store.Blackout{period(t, "Release", "2027-01-09 12:00", "2027-01-10 12:00")}, "2027-01-16 22:00", "Release"},
		{"between two windows", weekly, "2027-01-06 12:00", []*store.Blackout{period(t, "Release", "2027-01-07 12:00", "2027-01-08 12:00")}, "2027-01-09 22:00", ""},
		{"overlapping", `{}`, "2027-01-02 12:00", []*store.Blackout{xmas, period(t, "Audit", "2027-01-02 00:00", "2027-01-12 00:00")}, "2027-01-12 00:00", "Audit"},
		{"one after the other", `{}`, "2027-01-06 12:00", []*store.Blackout{xmas, period(t, "Audit", "2027-01-07 06:00", "2027-01-12 00:00")}, "2027-01-12 00:00", "Christmas"},
	} {
		c := store.Consumer{Config: []byte(tc.config), Blackouts: tc.periods}
		opens, held, short, closed := nextDelivery(SystemSchedule(c), civil(t, tc.at))
		name := ""
		if held != nil {
			name = held.Name
		}
		var want time.Time
		if tc.opens != "" {
			want = civil(t, tc.opens)
		}
		if closed != (tc.opens != "") || short || !opens.Equal(want) || name != tc.held {
			t.Errorf("%s: opens %v closed %v held %q", tc.name, opens, closed, name)
		}
	}
	broken := store.Consumer{Config: []byte(`{"deliveryWindow":null}`), Blackouts: []*store.Blackout{xmas}}
	if opens, _, closed := OutsideDeliveryWindow(SystemSchedule(broken), civil(t, "2026-12-24 12:00")); !closed || !opens.IsZero() {
		t.Errorf("a period hides a broken window: %v %v", opens, closed)
	}
}

func yearEnd(starts, ends string) BlackoutInput {
	return BlackoutInput{Name: "Year end", Reason: "No changes while the accounts are closed.", Starts: starts, Ends: ends, TimeZone: "Europe/Vienna", AllSystems: true}
}

func TestBlackoutIsSaved(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	good := yearEnd("2026-12-20T18:00", "2027-01-07T06:00")
	for _, who := range []Actor{{ID: "admin", Role: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "team", Access: authz.TeamManage}}}, {ID: "demoted", Role: authz.Admin}, {ID: "admin", Role: authz.Operator}} {
		if _, err := f.s.As(who).SaveBlackout(ctx, "", 0, good); !errors.Is(err, authz.ErrRole) {
			t.Fatalf("role: %v", err)
		}
	}
	if _, err := f.admin().SaveBlackout(approval.WithMCPToken(ctx, "synthetic", string(authz.Admin)), "", 0, good); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("MCP: %v", err)
	}
	for name, change := range map[string]func(*BlackoutInput){
		"no name":    func(in *BlackoutInput) { in.Name = " " },
		"no reason":  func(in *BlackoutInput) { in.Reason = "" },
		"line break": func(in *BlackoutInput) { in.Name = "a\nb" },
		"zone":       func(in *BlackoutInput) { in.TimeZone = "Local" },
		"no time":    func(in *BlackoutInput) { in.Starts = "" },
		"ends first": func(in *BlackoutInput) { in.Ends = in.Starts },
		"over":       func(in *BlackoutInput) { in.Starts, in.Ends = "2026-12-01T00:00", "2026-12-02T00:00" },
		"wrong year": func(in *BlackoutInput) { in.Ends = "2037-01-07T06:00" },
		"no system":  func(in *BlackoutInput) { in.AllSystems = false },
	} {
		in := good
		change(&in)
		if _, err := f.admin().SaveBlackout(ctx, "", 0, in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	gone := good
	gone.AllSystems, gone.ConsumerIDs = false, []string{"cons", "gone"}
	if _, err := f.admin().SaveBlackout(ctx, "", 0, gone); !errors.Is(err, ErrConflict) {
		t.Fatalf("a system that is gone: %v", err)
	}
	p, err := f.admin().SaveBlackout(ctx, "", 0, good)
	f.must(err)
	if !p.Starts.Equal(civil(t, "2026-12-20 17:00")) || !p.Ends.Equal(civil(t, "2027-01-07 05:00")) {
		t.Fatalf("the clock of the zone: %+v", p)
	}
	one := good
	one.AllSystems, one.ConsumerIDs = false, []string{"cons", "cons"}
	if _, err := f.admin().SaveBlackout(ctx, p.ID, 7, one); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale edit: %v", err)
	}
	changed, err := f.admin().SaveBlackout(ctx, p.ID, p.Revision, one)
	f.must(err)
	c, err := store.GetConsumer(ctx, f.db.SQL(), "cons")
	f.must(err)
	stored, err := store.GetBlackout(ctx, f.db.SQL(), p.ID)
	f.must(err)
	if len(c.Blackouts) != 1 || c.Blackouts[0].Name != "Year end" || c.Blackouts[0].AllSystems || changed.Revision != 2 || !slices.Equal(stored.ConsumerIDs, []string{"cons"}) {
		t.Fatalf("read back: %+v %+v", c.Blackouts, stored)
	}
	// A period for one system never becomes one for all when that system goes.
	f.exec(`INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms) VALUES('later','Later','inittest','conn','lab',0)`)
	if c, err = store.GetConsumer(ctx, f.db.SQL(), "later"); err != nil || len(c.Blackouts) != 0 {
		t.Fatalf("another system: %+v %v", c.Blackouts, err)
	}
	if err := f.admin().DeleteBlackout(ctx, p.ID, 1); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale deletion: %v", err)
	}
	f.must(f.admin().DeleteBlackout(ctx, p.ID, 2))
	if c, err = store.GetConsumer(ctx, f.db.SQL(), "cons"); err != nil || len(c.Blackouts) != 0 {
		t.Fatalf("after the deletion: %+v %v", c.Blackouts, err)
	}
	var audited int
	f.must(f.db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action IN ('blackout.created','blackout.changed','blackout.deleted') AND object_id=?`, p.ID).Scan(&audited))
	if audited != 3 {
		t.Fatalf("audited %d changes", audited)
	}
}

// A period follows the clock of its zone, also where that clock changes.
func TestBlackoutOverAClockChange(t *testing.T) {
	f := newInitFixture(t)
	for _, tc := range []struct{ starts, ends, from, to string }{
		{"2027-03-27T12:00", "2027-03-28T12:00", "2027-03-27 11:00", "2027-03-28 10:00"},
		{"2027-03-28T02:30", "2027-03-28T04:00", "2027-03-28 01:00", "2027-03-28 02:00"}, // 02:30 does not exist
		{"2027-10-31T02:30", "2027-10-31T03:30", "2027-10-31 00:30", "2027-10-31 02:30"}, // 02:30 comes twice
	} {
		p, err := f.s.DraftBlackout(t.Context(), "draft", yearEnd(tc.starts, tc.ends))
		f.must(err)
		if !p.Starts.Equal(civil(t, tc.from)) || !p.Ends.Equal(civil(t, tc.to)) {
			t.Errorf("%s to %s: %v to %v", tc.starts, tc.ends, p.Starts, p.Ends)
		}
	}
}

func (f series) blackout(name string, from, to time.Duration) {
	f.t.Helper()
	f.must(store.SaveBlackout(f.t.Context(), f.db.SQL(), store.Blackout{ID: name, Name: name, Reason: "test", AllSystems: true, Revision: 1,
		Starts: f.clk.Now().Add(from), Ends: f.clk.Now().Add(to)}))
}

func (f series) effects(draft *store.Blackout) ([]BlackoutEffect, error) {
	f.t.Helper()
	consumers, err := store.ListConsumers(f.t.Context(), f.db.SQL())
	f.must(err)
	return f.s.BlackoutEffects(f.t.Context(), consumers, draft)
}

func (f series) jobs() int {
	f.t.Helper()
	var n int
	f.must(f.db.SQL().QueryRowContext(f.t.Context(), `SELECT count(*) FROM jobs`).Scan(&n))
	return n
}

// Nothing starts by itself in a period, neither the first nor a repeated
// delivery. Shortening or deleting the period lets them go.
func TestNothingStartsByItselfInAPeriod(t *testing.T) {
	f := newSeries(t)
	f.blackout("Freeze", -time.Hour, 48*time.Hour)
	f.pass()
	if f.jobs() != 0 {
		t.Fatal("a delivery started in the period")
	}
	f.blackout("Freeze", -time.Hour, 0)
	f.pass()
	if f.jobs() != 1 {
		t.Fatal("the delivery did not start after the period was shortened")
	}
	f.ended(f.newest(), deploy.StateRolledBack, cause.DeviceUnreachable, "bind", "bind2")
	f.blackout("Freeze", -time.Hour, 48*time.Hour)
	ends := f.clk.Now().Add(48 * time.Hour)
	f.clk.Advance(3 * time.Hour)
	if r := f.status("bind"); r.State != RedeliveryScheduled || !r.Next.Equal(ends) || len(f.due()) != 0 {
		t.Fatalf("a repeated delivery: %+v", r)
	}
	f.must(f.admin().DeleteBlackout(t.Context(), "Freeze", 1))
	if len(f.due()) != 1 {
		t.Fatalf("after the deletion: %+v", f.status("bind"))
	}
}

// The lifetime of 90 days makes the renewal due in 30.
func (f series) renewsIn30Days() {
	f.exec(`UPDATE versions SET created_ms=not_before_ms`)
}

func (f series) minute() {
	f.t.Helper()
	f.clk.Advance(time.Minute)
	f.must(f.s.localExpiry(f.t.Context(), false))
}

// The warning comes while there is time to act, and goes when it is solved.
func TestAWarningBeforeAPeriodOutlivesACertificate(t *testing.T) {
	day := 24 * time.Hour
	f := newSeries(t)
	f.renewsIn30Days()
	key := windowExpiry + "bind"
	renewal := func() time.Time {
		all, err := f.s.plannedRenewals(t.Context(), f.clk.Now())
		f.must(err)
		return all["cert"].at
	}
	if due := renewal(); due.Before(f.clk.Now().Add(20*day)) || due.After(f.clk.Now().Add(40*day)) {
		t.Fatalf("renewal due %v", due)
	}
	// The renewal falls into the period, and the certificate ends in it.
	f.blackout("Summer", 20*day, 70*day)
	f.minute()
	expiryAlert(f.initFixture, key, false)
	effects, err := f.effects(nil)
	f.must(err)
	if len(effects) != 1 || !effects[0].TooLate || effects[0].CertificateID != "cert" || effects[0].BlackoutID != "Summer" {
		t.Fatalf("effects: %+v", effects)
	}
	f.clk.Advance(6*day + time.Hour)
	f.minute()
	a := expiryAlert(f.initFixture, key, true)
	if a.RenewalEvidence["blackout"] != "Summer" || !strings.Contains(a.Message, "“Summer”") {
		t.Fatalf("the warning: %+v", a)
	}
	first := a.Message
	f.minute()
	if a = expiryAlert(f.initFixture, key, true); a.Message != first {
		t.Fatalf("the text moves with the clock: %q", a.Message)
	}
	// Shortened, so that the renewed certificate arrives in time.
	f.blackout("Summer", 10*day, 40*day)
	f.minute()
	expiryAlert(f.initFixture, key, false)
	effects, err = f.effects(nil)
	f.must(err)
	if len(effects) != 1 || effects[0].TooLate {
		t.Fatalf("the delivery waits, no more: %+v", effects)
	}
	// Nobody renews a paused certificate by itself.
	f.exec(`UPDATE certificates SET paused=1`)
	f.blackout("Summer", 10*day, 60*day)
	f.minute()
	expiryAlert(f.initFixture, key, true)
	f.blackout("Summer", 10*day, 11*day)
	f.minute()
	expiryAlert(f.initFixture, key, false)
}

// Before it is saved, a period says what it would mean, also for one system.
func TestADraftSaysWhatItMeans(t *testing.T) {
	day := 24 * time.Hour
	f := newSeries(t)
	f.renewsIn30Days()
	draft := store.Blackout{ID: "draft", Name: "Draft", Starts: f.clk.Now().Add(20 * day), Ends: f.clk.Now().Add(40 * day), ConsumerIDs: []string{"cons"}}
	effects, err := f.effects(&draft)
	f.must(err)
	if len(effects) != 1 || effects[0].TooLate || !effects[0].Resumes.Equal(draft.Ends) {
		t.Fatalf("waits: %+v", effects)
	}
	draft.Ends = f.clk.Now().Add(80 * day)
	if effects, err = f.effects(&draft); err != nil || len(effects) != 1 || !effects[0].TooLate {
		t.Fatalf("too late: %+v %v", effects, err)
	}
	draft.ConsumerIDs = []string{"other"}
	if effects, err = f.effects(&draft); err != nil || len(effects) != 0 {
		t.Fatalf("another system: %+v %v", effects, err)
	}
}

// waits is a delivery of the scheduler that a period held before it started, as
// the engine leaves it, and what a person is shown of its places.
func (f series) waits() (jobID string, shown []string) {
	f.t.Helper()
	f.pass()
	jobID = f.newest().JobID
	f.blackout("Freeze", -time.Hour, 48*time.Hour)
	f.exec(`UPDATE jobs SET cause_code=?,next_run_ms=? WHERE id=?`, cause.DeliveryWindowClosed, store.Ms(f.clk.Now().Add(5*time.Minute)), jobID)
	bindings, err := store.ListBindings(f.t.Context(), f.db.SQL(), "cons", "cert")
	f.must(err)
	for _, b := range bindings {
		shown = append(shown, deploy.BindingReview(b))
	}
	return jobID, shown
}

func (f series) job(id string) engine.Job {
	f.t.Helper()
	j, err := f.s.Engine.Job(f.t.Context(), id)
	f.must(err)
	return j
}

func (f series) deliveredNow() (n int) {
	f.t.Helper()
	f.must(f.db.SQL().QueryRowContext(f.t.Context(), `SELECT count(*) FROM audit_log WHERE action='consumer.delivered_now' AND actor='admin' AND object_id='cons'
		AND json_extract(detail,'$.blackout')='Freeze' AND json_extract(detail,'$.reason')='test' AND json_extract(detail,'$.heldUntil')<>''`).Scan(&n))
	return n
}

// A person lets one waiting delivery go, for the places that were shown. The same
// request later finds a job that waits for something else, runs or is over, and
// changes nothing.
func TestAWaitingDeliveryIsLetGo(t *testing.T) {
	f := newSeries(t)
	id, shown := f.waits()
	f.exec(`UPDATE jobs SET approval_id='its own' WHERE id=?`, id)
	// Only another look at the time, as for any other job.
	j, _, err := f.admin().RunJobNow(t.Context(), id, nil)
	f.must(err)
	if j.Params[deploy.ParamScheduled] != deploy.ForScheduler || f.deliveredNow() != 0 {
		t.Fatalf("Try now started it: %+v", j)
	}
	j, started, err := f.admin().RunJobNow(t.Context(), id, shown)
	f.must(err)
	bindings, err := store.ListBindings(t.Context(), f.db.SQL(), "cons", "cert")
	f.must(err)
	pinned := map[string]string{}
	deploy.PinDeliveryBindings(pinned, bindings, shown)
	if !started || j.ID != id || j.State != engine.JobQueued || j.Params[deploy.ParamScheduled] != "" || j.NextRun.After(f.clk.Now()) || j.ApprovalID != "its own" {
		t.Fatalf("let go %v: %+v", started, j)
	}
	if j.Params["reviewed_bindings"] == "" || j.Params["reviewed_bindings"] != pinned["reviewed_bindings"] {
		t.Fatalf("the plan does not check what was shown: %v", j.Params)
	}
	for _, state := range []string{engine.JobQueued, engine.JobRunning, engine.JobSucceeded} {
		again := f.clk.Now().Add(time.Hour)
		f.exec(`UPDATE jobs SET state=?,cause_code='device_unreachable',next_run_ms=? WHERE id=?`, state, store.Ms(again), id)
		if j, started, err := f.admin().RunJobNow(t.Context(), id, shown); err != nil || started || j.ID != id || j.State != state || !j.NextRun.Equal(again) {
			t.Fatalf("the same request when it is %s: %v %+v %v", state, started, j, err)
		}
	}
	if f.jobs() != 1 || f.deliveredNow() != 1 {
		t.Fatalf("%d deliveries, %d entries in History", f.jobs(), f.deliveredNow())
	}
}

const recordedIntent = `INSERT INTO journal(job_id,step,attempt,event,outcome,idempotency_key,detail,at_ms) SELECT id,'plan',0,'intent','','k','',1 FROM jobs;`

// What has started waits at a single place at most, and is not let go there. Nor
// is what waits for something else by now, although the page still shows the period.
func TestOnlyWhatWaitsForItsTimeIsLetGo(t *testing.T) {
	for name, change := range map[string]string{
		"it has started":                recordedIntent,
		"the period has ended":          `DELETE FROM delivery_blackouts`,
		"it waits for the device":       `DELETE FROM delivery_blackouts; UPDATE jobs SET cause_code='device_unreachable'`,
		"it has started, and so waits":  recordedIntent + `DELETE FROM delivery_blackouts; UPDATE jobs SET cause_code='device_unreachable'`,
		"a person has decided about it": `UPDATE jobs SET params=json_remove(params,'$.scheduled')`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newSeries(t)
			id, shown := f.waits()
			f.exec(change)
			before := f.job(id)
			j, started, err := f.admin().RunJobNow(t.Context(), id, shown)
			if err != nil || started || f.deliveredNow() != 0 || !j.NextRun.Equal(before.NextRun) || j.Params[deploy.ParamScheduled] != before.Params[deploy.ParamScheduled] {
				t.Fatalf("%v %+v %v", started, j, err)
			}
		})
	}
}

// A delivery that is continued for later waits like one that has not started, and
// is let go like it, for the places of its plan.
func TestAContinuedDeliveryIsLetGo(t *testing.T) {
	const plan = `INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,endpoints,state) SELECT d.id,b.id,b.id,b.kind,b.params,b.endpoints,'planned' FROM bindings b, (SELECT id FROM deployments ORDER BY created_ms DESC LIMIT 1) d;`
	for change, want := range map[string]bool{"": true, `UPDATE deployment_bindings SET params='{"port":"1"}' WHERE binding_id='bind2'`: false} {
		f := newSeries(t)
		id, shown := f.waits()
		f.exec(recordedIntent + `UPDATE jobs SET params=json_set(params,'$.scheduled','in_window');` + plan + change)
		_, started, err := f.admin().RunJobNow(t.Context(), id, shown)
		if started != want || want == (err != nil) || (f.deliveredNow() == 1) != want {
			t.Fatalf("%q: started %v, %v", change, started, err)
		}
	}
}

func TestAWaitingDeliveryStaysWhenItsPlacesChanged(t *testing.T) {
	for name, change := range map[string]string{
		"live address": `UPDATE bindings SET endpoints='[{"host":"192.0.2.12","port":443,"sni":""}]' WHERE id='bind2'`,
		"place gone":   `DELETE FROM bindings WHERE id='bind2'`,
		"other review": `UPDATE jobs SET params=json_set(params,'$.reviewed_bindings','of other places')`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newSeries(t)
			id, shown := f.waits()
			f.exec(change)
			_, _, err := f.admin().RunJobNow(t.Context(), id, shown)
			if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "look at them again") {
				t.Fatalf("refusal: %v", err)
			}
			if j := f.job(id); j.Params[deploy.ParamScheduled] != deploy.ForScheduler || !j.NextRun.After(f.clk.Now()) || f.deliveredNow() != 0 {
				t.Fatalf("the refusal let it go: %+v", j)
			}
		})
	}
}

// Deliver and Retry stay what they are. In a period History names the rule, and
// only a person passes it: what the scheduler goes on with for one waits.
func TestHistoryNamesTheRuleAPersonPassed(t *testing.T) {
	f := newSeries(t)
	ctx := t.Context()
	deliver := func(key string) store.Deployment {
		t.Helper()
		d, j, _, err := f.admin().Redeploy(ctx, "ver_new", "cons", key)
		f.must(err)
		if j.Params[deploy.ParamScheduled] != "" {
			t.Fatalf("a delivery that a person started keeps to the period: %+v", j)
		}
		return d
	}
	f.ended(deliver("before"), deploy.StateSucceeded, "", "bind", "bind2")
	if f.deliveredNow() != 0 {
		t.Fatal("History names a rule that did not hold")
	}
	f.blackout("Freeze", -time.Hour, 48*time.Hour)
	d := deliver("during")
	if f.deliveredNow() != 1 {
		t.Fatal("History does not name the delivery")
	}
	f.unanswered(d)
	_, err := f.admin().Retry(audit.ByScheduler(ctx), d.JobID)
	f.must(err)
	if f.job(d.JobID).Params[deploy.ParamScheduled] != deploy.StartsInWindow || f.deliveredNow() != 1 {
		t.Fatalf("a setup that goes on by itself passes the period: %+v", f.job(d.JobID))
	}
	f.unanswered(d)
	_, err = f.admin().Retry(ctx, d.JobID)
	f.must(err)
	if f.job(d.JobID).Params[deploy.ParamScheduled] != "" || f.deliveredNow() != 2 {
		t.Fatalf("a retry by a person: %+v, %d entries", f.job(d.JobID), f.deliveredNow())
	}
	f.unanswered(d)
	_, err = f.s.retry(ctx, "system", f.job(d.JobID), nil)
	f.must(err)
	if f.job(d.JobID).Params[deploy.ParamScheduled] != deploy.StartsInWindow || f.deliveredNow() != 2 {
		t.Fatalf("what the scheduler takes up again passes the period: %+v", f.job(d.JobID))
	}
}

// Without a live check, the certificate that is in place counts until a newer
// one is put there, not the newer one that still waits.
func TestTheCertificateInPlaceCountsWithoutALiveCheck(t *testing.T) {
	day := 24 * time.Hour
	f := newSeries(t)
	f.renewsIn30Days()
	f.exec(`DELETE FROM bindings WHERE id='bind2'`)
	end := f.clk.Now().Add(10 * day)
	f.exec(`UPDATE versions SET not_after_ms=?,created_ms=created_ms-1 WHERE id='ver_served'`, store.Ms(end))
	expiryDeployment(f.initFixture, "delivered", "ver_served", deploy.StateSucceeded)
	expiryPlan(f.initFixture, "delivered", nil)
	f.blackout("Freeze", -time.Hour, 20*day)
	f.minute()
	a := expiryAlert(f.initFixture, windowExpiry+"bind", true)
	if !strings.Contains(a.Message, "last put in place, which was not checked live, expires at "+end.UTC().Format(time.RFC3339)) {
		t.Fatalf("the warning: %s", a.Message)
	}
	effects, err := f.effects(nil)
	f.must(err)
	if len(effects) != 1 || !effects[0].TooLate || !effects[0].Ends.Equal(end) {
		t.Fatalf("effects: %+v", effects)
	}
	f.clk.Advance(time.Minute)
	expiryDeployment(f.initFixture, "replaced", "ver_new", deploy.StateSucceeded)
	expiryPlan(f.initFixture, "replaced", nil)
	f.minute()
	expiryAlert(f.initFixture, windowExpiry+"bind", false)
}

// The warning is told once, also when only a pass without the network saw it
// first, and so are its end and its return.
func TestTheWarningBeforeAPeriodIsSent(t *testing.T) {
	day := 24 * time.Hour
	f := newSeries(t)
	f.renewsIn30Days()
	f.exec(`DELETE FROM bindings WHERE id='bind2'`)
	expiryNotifications(f.initFixture)
	sent := func(what string, warnings, resolved int) {
		t.Helper()
		var w, r int
		f.must(f.db.SQL().QueryRowContext(t.Context(), `SELECT COALESCE(sum(event='warning'),0),COALESCE(sum(event='resolved'),0) FROM notification_outbox`).Scan(&w, &r))
		if w != warnings || r != resolved {
			t.Fatalf("%s: %d warnings and %d resolutions, want %d and %d", what, w, r, warnings, resolved)
		}
	}
	pass := func(offline bool) {
		t.Helper()
		f.clk.Advance(time.Hour)
		f.must(f.s.localExpiry(t.Context(), offline))
	}
	f.blackout("Freeze", 5*day, 70*day)
	pass(true)
	pass(true)
	expiryAlert(f.initFixture, windowExpiry+"bind", true)
	sent("offline", 0, 0)
	pass(false)
	sent("the first pass with the network", 1, 0)
	pass(false)
	pass(true)
	pass(false)
	sent("repeated passes", 1, 0)
	f.must(f.admin().DeleteBlackout(t.Context(), "Freeze", 1))
	pass(false)
	sent("the period is gone", 1, 1)
	f.blackout("Freeze", 5*day, 70*day)
	pass(false)
	pass(false)
	sent("it is back", 2, 1)
	f.must(f.admin().DeleteBlackout(t.Context(), "Freeze", 1))
	pass(false)
	sent("gone again", 2, 2)
	f.blackout("Freeze", 5*day, 70*day)
	pass(true)
	f.must(f.admin().DeleteBlackout(t.Context(), "Freeze", 1))
	pass(false)
	sent("nobody was told of the last one", 2, 2)
	// It ends by itself while nothing can be sent.
	f.blackout("Freeze", 5*day, 70*day)
	pass(false)
	f.blackout("Freeze", 5*day, 6*day)
	pass(true)
	pass(true)
	sent("ended offline", 3, 3)
	expiryAlert(f.initFixture, windowExpiry+"bind", false)
	// It returns before anything could be sent.
	f.blackout("Freeze", 5*day, 70*day)
	pass(true)
	sent("back, still offline", 3, 3)
	pass(false)
	pass(false)
	sent("a return is a new warning", 4, 3)
}

// A saved or deleted period changes its warnings with it. The next pass finds
// nothing left to do.
func TestAChangedPeriodChangesItsWarning(t *testing.T) {
	day := 24 * time.Hour
	f := newSeries(t)
	f.renewsIn30Days()
	f.exec(`DELETE FROM bindings WHERE id='bind2'`)
	in := BlackoutInput{Name: "Freeze", Reason: "test", TimeZone: "UTC", AllSystems: true}
	during := func(from, to time.Duration) BlackoutInput {
		in.Starts, in.Ends = f.clk.Now().Add(from).Format(civilTime), f.clk.Now().Add(to).Format(civilTime)
		return in
	}
	resumes := func(p store.Blackout) {
		t.Helper()
		a := expiryAlert(f.initFixture, windowExpiry+"bind", true)
		if at := p.Ends.Format(time.RFC3339); a.RenewalEvidence["opensAt"] != at || !strings.Contains(a.Message, "start again only at "+at) {
			t.Fatalf("the warning does not say %s: %s %v", at, a.Message, a.RenewalEvidence)
		}
	}
	p, err := f.admin().SaveBlackout(t.Context(), "", 0, during(5*day, 90*day))
	f.must(err)
	resumes(p)
	p, err = f.admin().SaveBlackout(t.Context(), p.ID, p.Revision, during(5*day, 70*day))
	f.must(err)
	resumes(p)
	p, err = f.admin().SaveBlackout(t.Context(), p.ID, p.Revision, during(5*day, 6*day))
	f.must(err)
	expiryAlert(f.initFixture, windowExpiry+"bind", false)
	p, err = f.admin().SaveBlackout(t.Context(), p.ID, p.Revision, during(5*day, 70*day))
	f.must(err)
	resumes(p)
	f.must(f.admin().DeleteBlackout(t.Context(), p.ID, p.Revision))
	expiryAlert(f.initFixture, windowExpiry+"bind", false)
}

// On a clock that is wrong, the renewal and the end of the certificate move
// together onto it.
func TestAPeriodOnAClockThatIsWrong(t *testing.T) {
	day := 24 * time.Hour
	for name, tc := range map[string]struct {
		ahead   time.Duration // of the CA
		ends    time.Duration // of the period, after the date in the certificate
		tooLate bool
	}{
		"ahead":  {8 * day, 4 * day, false},
		"behind": {-8 * day, -4 * day, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSeries(t)
			f.renewsIn30Days()
			f.exec(`DELETE FROM bindings WHERE id='bind2'`)
			now := f.clk.Now()
			f.must(store.AddCATimeObservation(t.Context(), f.db.SQL(), "ca", store.CATimeObservation{Sent: now, Received: now, Date: now.Add(-tc.ahead)}, 1))
			plan := f.plan()
			all, err := f.s.plannedRenewals(t.Context(), now)
			f.must(err)
			if got := all["cert"]; plan.shift == 0 || got.shift != plan.shift || !got.at.Equal(plan.OrderAt()) || got.at.Equal(plan.Starts) {
				t.Fatalf("renewal %v moved by %v, the scheduler orders at %v moved by %v", got.at, got.shift, plan.OrderAt(), plan.shift)
			}
			f.blackout("Freeze", 2*day, f.version().NotAfter.Add(tc.ends).Sub(now))
			effects, err := f.effects(nil)
			f.must(err)
			if len(effects) != 1 || effects[0].TooLate != tc.tooLate {
				t.Fatalf("effects: %+v", effects)
			}
			f.minute()
			expiryAlert(f.initFixture, windowExpiry+"bind", tc.tooLate)
		})
	}
}

// A certificate that has ended by the clock of this server, and not by that of its
// CA, is still in use. That does not depend on a period, or on who renews it.
func TestAnEndThatOnlyThisClockHasPassed(t *testing.T) {
	day := 24 * time.Hour
	for name, paused := range map[string]int{"renewed by itself": 0, "paused": 1} {
		t.Run(name, func(t *testing.T) {
			f := newSeries(t)
			f.renewsIn30Days()
			f.exec(`DELETE FROM bindings WHERE id='bind2'`)
			f.exec(`UPDATE certificates SET paused=?`, paused)
			now := f.clk.Now()
			f.must(store.AddCATimeObservation(t.Context(), f.db.SQL(), "ca", store.CATimeObservation{Sent: now, Received: now, Date: now.Add(-6 * day)}, 1))
			f.exec(`UPDATE versions SET not_after_ms=? WHERE id='ver_new'`, store.Ms(now.Add(-day)))
			e, err := f.effects(&store.Blackout{ID: "draft", Name: "Draft", AllSystems: true, Starts: now.Add(-time.Hour), Ends: now.Add(10 * day)})
			if err != nil || len(e) != 1 || !e[0].TooLate {
				t.Fatalf("it ends within the period: %+v %v", e, err)
			}
			// Without a period: the next opening of the window is before the end, or after it.
			for days, late := range map[int]bool{4: false, 6: true} {
				opens := now.Add(time.Duration(days) * day)
				f.exec(`UPDATE consumers SET config=json_object('deliveryWindow',json_object('days',?,'startUtc','00:00','endUtc','01:00'))`, opens.Weekday().String())
				f.minute()
				if opens, _, closed := OutsideDeliveryWindow(SystemSchedule(f.consumer()), f.clk.Now()); !closed || opens.Before(now.Add(3*day)) {
					t.Fatalf("the fixture opens at %v", opens)
				}
				expiryAlert(f.initFixture, windowExpiry+"bind", late)
			}
		})
	}
}

func (f series) plan() RenewalPlan {
	f.t.Helper()
	c, err := store.GetCertificate(f.t.Context(), f.db.SQL(), "cert")
	f.must(err)
	heads, err := store.CertificateVersionHeads(f.t.Context(), f.db.SQL(), []string{"cert"})
	f.must(err)
	plans, err := f.s.RenewalPlansForReport(f.t.Context(), []store.Certificate{c}, heads, f.clk.Now())
	f.must(err)
	return plans["cert"]
}
