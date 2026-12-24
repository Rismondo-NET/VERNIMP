package lifecycle

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func expiryAlert(f *initFixture, condition string, want bool) store.Alert {
	f.t.Helper()
	all, err := store.ListAlertsByState(f.t.Context(), f.db.SQL(), "open")
	f.must(err)
	for _, a := range all {
		if a.Condition == condition {
			if !want {
				f.t.Fatalf("unexpected %s: %s", condition, a.Message)
			}
			return a
		}
	}
	if want {
		f.t.Fatalf("missing %s: %+v", condition, all)
	}
	return store.Alert{}
}

func expiryCount(f *initFixture, table string, want int) {
	f.t.Helper()
	var got int
	f.must(f.db.SQL().QueryRowContext(f.t.Context(), "SELECT count(*) FROM "+table).Scan(&got))
	if got != want {
		f.t.Fatalf("%s: got %d, want %d", table, got, want)
	}
}

func expiryNotifications(f *initFixture) {
	f.t.Helper()
	n, err := notify.New(f.db, f.clk, f.s.Audit, nil, nil, "")
	f.must(err)
	f.s.Audit.Observe(n.Observe)
	f.exec(`INSERT INTO notification_channels(id,name,kind,settings) VALUES ('ch','Synthetic','webhook','{}')`)
	f.exec(`INSERT INTO notification_rules(id,name,spec,since_ms) VALUES ('rule','Every change','{"events":["failure","warning","resolved"],"delivery":"immediately"}',0)`)
	f.exec(`INSERT INTO notification_rule_channels(rule_id,channel_id) VALUES ('rule','ch')`)
}

func TestLocalExpiryUnavailableCounts(t *testing.T) {
	f := newInitFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if f.s.localWarningCounts(ctx) != nil {
		t.Fatal("an interrupted warning read reported counts")
	}
	if counts := f.s.localWarningCounts(t.Context()); counts == nil || counts.Expiring != 0 {
		t.Fatal("the next read should report no certificate expiry warnings")
	}
}

func TestLocalExpiryHolds(t *testing.T) {
	for _, hold := range []string{"restore", "update"} {
		t.Run(hold, func(t *testing.T) {
			f := newInitFixture(t)
			ctx := t.Context()
			if hold == "restore" {
				f.must(f.s.Audit.RaiseAlert(ctx, f.db.SQL(), "system", "restore", backup.ConditionRestored, "test"))
				// Record the unrelated missing-backup warning before subscribing.
				f.must(backup.CheckStaleness(ctx, f.db, f.s.Audit, f.clk, 1))
				expiryAlert(f, backup.ConditionStale, true)
			} else {
				f.s.UpdateHold = func() (bool, error) { return true, nil }
			}
			expiryNotifications(f)
			f.exec("UPDATE certificates SET paused=1")
			f.exec("UPDATE versions SET not_after_ms=? WHERE id='ver_served'", store.Ms(f.clk.Now()))
			f.clk.Advance(46 * 24 * time.Hour)
			f.must(f.s.Schedule(ctx))
			expiryAlert(f, ConditionExpiring, false)
			f.clk.Advance(time.Minute)
			f.must(f.s.Schedule(ctx))
			a := expiryAlert(f, ConditionExpiring, true)
			if a.ObjectID != "cert" || a.ObjectType != "certificate" {
				t.Fatal(a)
			}
			if counts := f.s.localWarningCounts(ctx); counts == nil || counts.Expiring != 1 {
				t.Fatal("missing locally evaluated certificate warning")
			}
			f.clk.Advance(time.Minute)
			f.must(f.s.Schedule(ctx))
			if next := expiryAlert(f, ConditionExpiring, true); next.ID != a.ID || next.Occurrences != 1 {
				t.Fatal(next)
			}
			f.exec("UPDATE versions SET not_after_ms=? WHERE id='ver_new'", store.Ms(f.clk.Now().Add(60*24*time.Hour)))
			f.clk.Advance(time.Minute)
			f.must(f.s.Schedule(ctx))
			expiryAlert(f, ConditionExpiring, false)
			f.exec("UPDATE certificates SET archived=1")
			f.clk.Advance(61 * 24 * time.Hour)
			f.must(f.s.Schedule(ctx))
			expiryAlert(f, ConditionExpiring, false)
			for _, table := range []string{"jobs", "deployments", "observations", "notification_outbox", "notification_collected"} {
				expiryCount(f, table, 0)
			}
			// A normal event outside this pass still reaches the configured rule.
			f.must(f.s.Audit.RaiseAlert(ctx, f.db.SQL(), "certificate", "cert", ConditionExpiring, "test"))
			expiryCount(f, "notification_outbox", 1)
		})
	}
}

func TestLocalExpiryStoredClockAndWriteFailure(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	f.s.UpdateHold = func() (bool, error) { return true, nil }
	f.clk.Advance(46*24*time.Hour - time.Hour)
	now := f.clk.Now()
	f.must(store.AddCATimeObservation(ctx, f.db.SQL(), "ca", store.CATimeObservation{Sent: now, Received: now, Date: now.Add(2 * time.Hour)}, 1))
	// A failed alert write rolls back locally. The independent consumer
	// warning can still open, and the next scan can recover.
	f.exec(`CREATE TRIGGER reject_expiry BEFORE INSERT ON alerts WHEN NEW.condition='expiring'
		BEGIN SELECT RAISE(ABORT,'test failure'); END`)
	f.exec(`UPDATE consumers SET config='{"deliveryWindow":null}'`)
	if err := f.s.Schedule(ctx); err == nil {
		t.Fatal("alert write failure hidden")
	}
	expiryAlert(f, ConditionExpiring, false)
	expiryAlert(f, windowInvalid, true)
	f.exec("DROP TRIGGER reject_expiry")
	f.clk.Advance(time.Minute)
	f.must(f.s.Schedule(ctx))
	expiryAlert(f, ConditionExpiring, true)
	expiryCount(f, "ca_time_observations", 1)
	expiryCount(f, "jobs", 0)
}

type oneExpiryPass struct{ clock.Clock }

func (oneExpiryPass) Sleep(context.Context, time.Duration) error { return context.Canceled }

func TestLocalExpiryRunDeniedAdmission(t *testing.T) {
	f := newInitFixture(t)
	f.s.Clock = oneExpiryPass{f.clk}
	f.s.UpdateWork = func() (func(), bool) { return nil, false }
	f.s.UpdateHold = func() (bool, error) { return true, nil }
	f.s.SchedulerResult = func(bool) { t.Fatal("normal scheduler ran while held") }
	f.clk.Advance(59 * 24 * time.Hour)
	f.s.Run(t.Context(), time.Second)
	expiryAlert(f, ConditionExpiring, true)
	expiryCount(f, "jobs", 0)
	expiryCount(f, "deployments", 0)
	f.s.UpdateHold = func() (bool, error) { return false, errors.New("unreadable") }
	if err := f.s.Schedule(t.Context()); err == nil {
		t.Fatal("unreadable hold was ignored")
	}
}

func TestLocalExpiryWindow(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	f.s.UpdateHold = func() (bool, error) { return true, nil }
	f.exec(`UPDATE consumers SET config='{"deliveryWindow":{"days":"invalid-value","startUtc":"10:00","endUtc":"11:00"}}'`)
	f.must(f.s.Schedule(ctx))
	if a := expiryAlert(f, windowInvalid, true); strings.Contains(a.Message, "invalid-value") {
		t.Fatal("stored config exposed")
	}
	f.exec(`UPDATE consumers SET config='{"deliveryWindow":{"days":"daily","startUtc":"10:00","endUtc":"11:00"}}'`)
	open := f.clk.Now().Add(time.Hour)
	for _, delta := range []time.Duration{time.Second, 0, -time.Second} {
		f.exec("UPDATE versions SET not_after_ms=? WHERE id='ver_new'", store.Ms(open.Add(delta)))
		f.clk.Advance(time.Minute)
		f.must(f.s.Schedule(ctx))
		expiryAlert(f, windowInvalid, false)
		expiryAlert(f, windowExpiry+"bind", delta <= 0)
	}
	f.clk.Set(open)
	f.must(f.s.Schedule(ctx))
	expiryAlert(f, windowExpiry+"bind", false)
	expiryCount(f, "jobs", 0)
}

func expiryDeployment(f *initFixture, id, version, state string) {
	f.t.Helper()
	f.must(store.CreateDeployment(f.t.Context(), f.db.SQL(), store.Deployment{ID: id, VersionID: version, ConsumerID: "cons", CertificateID: "cert", State: state, Created: f.clk.Now(), Updated: f.clk.Now()}))
}

func expiryPlan(f *initFixture, id string, ep []store.Endpoint) {
	f.t.Helper()
	f.must(store.CreateDeploymentBinding(f.t.Context(), f.db.SQL(), store.DeploymentBinding{DeploymentID: id, Key: "place", BindingID: "bind", Kind: "ldaps", Endpoints: ep, State: store.BindBound}))
}

func expirySeen(f *initFixture, dep, id string, ep store.Endpoint, end time.Time) {
	f.t.Helper()
	o := store.Observation{ID: id, DeploymentID: dep, BindingID: "bind", Checked: f.clk.Now(), Host: ep.Host, Port: ep.Port, SNI: ep.SNI, ServedLeafFP: initServed, ServedNotAfter: end}
	if end.IsZero() {
		o.Error = "unreachable"
		o.ServedLeafFP = ""
	}
	f.must(store.CreateObservation(f.t.Context(), f.db.SQL(), o))
}

func TestLocalExpirySeparateDeliveryAttempts(t *testing.T) {
	f := newInitFixture(t)
	ctx, q := t.Context(), f.db.SQL()
	ep := f.init.endpoints[0]
	f.must(store.SetBindingEndpoints(ctx, q, "bind", []store.Endpoint{ep}))
	expiryDeployment(f, "old", "ver_served", deploy.StateSucceeded)
	f.exec("UPDATE deployments SET stage='bound' WHERE id='old'")
	expiryPlan(f, "old", []store.Endpoint{ep})
	expirySeen(f, "old", "fresh", ep, f.clk.Now().Add(40*24*time.Hour))
	state := deploy.StateSucceeded
	check := func(wantStale bool) {
		t.Helper()
		f.clk.Advance(time.Minute)
		f.must(f.s.localExpiry(ctx, true))
		expiryAlert(f, liveStale+"bind", wantStale)
		due, err := f.s.dueManagedChecks(ctx)
		f.must(err)
		// The attempt that stopped is checked some minutes later. Until it has a
		// plan of its own, the check belongs to the plan before it.
		want := "old"
		if state == deploy.StateRolledBack {
			want = "next"
		}
		if waiting := wantStale && state == deploy.StateFailed; waiting && len(due) != 0 || !waiting && (len(due) != 1 || due[0].deployment != want) {
			t.Fatalf("unexpected managed checks for stale=%v: %+v", wantStale, due)
		}
		b, err := store.GetBinding(ctx, q, "bind")
		f.must(err)
		d, err := store.LatestBindingAttempt(ctx, q, b, deploy.ModeImport)
		f.must(err)
		if wantStale && d.ID != "next" || !wantStale && d.ID != "old" {
			t.Fatalf("binding view returned %q for stale=%v", d.ID, wantStale)
		}
	}
	// A mismatched reading is due for a recheck after half an hour, but
	// its expiry is still current for the six-hour local freshness window.
	f.clk.Advance(managedRetry)
	check(false)
	state = deploy.StateFailed
	expiryDeployment(f, "next", "ver_new", state)
	f.exec("UPDATE deployments SET job_id='newjob' WHERE id='next'")
	f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms)
		VALUES('newjob','deploy','newjob','deployment','next','failed',json_object('delivery_targets','bind2'),0,0,0)`)
	check(false)
	f.exec("UPDATE jobs SET params=json_object('delivery_targets','')")
	check(false)
	f.exec("UPDATE jobs SET params=json_object('delivery_targets','before,bind,after')")
	check(true)
	// A recorded plan supersedes the earlier snapshot of the requested IDs.
	f.must(store.CreateDeploymentBinding(ctx, q, store.DeploymentBinding{DeploymentID: "next", Key: "other", BindingID: "bind2", Kind: "other", State: store.BindPlanned}))
	check(false)
	expiryPlan(f, "next", []store.Endpoint{ep})
	state = deploy.StateRolledBack
	f.exec("UPDATE deployments SET state=? WHERE id='next'", state)
	f.clk.Advance(managedFirst)
	check(true)
	f.must(store.CreateDeployment(ctx, q, store.Deployment{ID: "upload", Mode: deploy.ModeImport,
		VersionID: "ver_new", ConsumerID: "cons", CertificateID: "cert", Created: f.clk.Now()}))
	check(true)
	b, err := store.GetBinding(ctx, q, "bind")
	f.must(err)
	d, err := store.LatestBindingAttempt(ctx, q, b, "")
	f.must(err)
	if d.ID != "upload" {
		t.Fatal("import lost in attempt history")
	}
	b.CertificateID = "elsewhere"
	if _, err := store.LatestBindingAttempt(ctx, q, b, ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("attempt returned after pairing changed: %v", err)
	}
}

func TestLocalExpiryFailedDelivery(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	expiryNotifications(f)
	ep := f.init.endpoints[0]
	expiryDeployment(f, "old", "ver_served", deploy.StateSucceeded)
	expiryPlan(f, "old", []store.Endpoint{ep})
	end := f.clk.Now().Add(30 * time.Minute)
	expirySeen(f, "old", "seen", ep, end)
	f.exec(`UPDATE consumers SET config='{"deliveryWindow":{"days":"daily","startUtc":"10:00","endUtc":"11:00"}}'`)
	// The attempted replacement stops before a plan or observation exists.
	expiryDeployment(f, "failed", "ver_new", deploy.StateFailed)
	f.must(f.s.localExpiry(ctx, false))
	expiryAlert(f, liveStale+"bind", true)
	for _, key := range []string{windowExpiry + "bind", liveExpiring + "bind"} {
		a := expiryAlert(f, key, true)
		if !strings.Contains(a.Message, end.Format(time.RFC3339)) || !strings.Contains(a.Message, ep.Host) {
			t.Fatal(a.Message)
		}
	}
	var classified int
	f.must(f.db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM notification_alert_state
		WHERE object_id='cons' AND severity='warning' AND json_extract(payload,'$.certificate_ids[0]')='cert'`).Scan(&classified))
	if classified != 3 {
		t.Fatal("local warnings lost their certificate scope")
	}
	expiryPlan(f, "failed", []store.Endpoint{ep})
	expirySeen(f, "failed", "error", ep, time.Time{})
	f.clk.Advance(time.Minute)
	f.must(f.s.localExpiry(ctx, false))
	expiryAlert(f, liveExpiring+"bind", true)
	expiryAlert(f, liveStale+"bind", true)
	expirySeen(f, "failed", "fresh", ep, end.Add(40*24*time.Hour))
	f.clk.Advance(time.Minute)
	f.must(f.s.localExpiry(ctx, false))
	for _, key := range []string{windowExpiry, liveStale, liveExpiring} {
		expiryAlert(f, key+"bind", false)
	}
	expiryCount(f, "observations", 3)
	// Only that the window opens too late, and its end: a live check tells the rest.
	expiryCount(f, "notification_outbox", 2)
	expiryCount(f, "jobs", 0)
	d, err := store.GetDeployment(ctx, f.db.SQL(), "failed")
	f.must(err)
	if d.State != deploy.StateFailed || d.Stage != "issued" {
		t.Fatal("local evaluation changed delivery")
	}
}

// A check that failed after an answer leaves no current reading, also when no
// delivery has a plan yet. The expiry of the last answer is kept.
func TestLocalExpiryFailedCheckAfterAnAnswerWithoutAPlan(t *testing.T) {
	f := newInitFixture(t)
	ctx, ep := t.Context(), f.init.endpoints[0]
	f.must(store.SetBindingEndpoints(ctx, f.db.SQL(), "bind", []store.Endpoint{ep}))
	f.s.Adapters = adapters.NewRegistry(expiryAdapter{})
	expiryDeployment(f, "failed", "ver_new", deploy.StateFailed)
	pass := func(stale bool) {
		t.Helper()
		f.must(f.s.localExpiry(ctx, false))
		expiryAlert(f, liveStale+"bind", stale)
		f.clk.Advance(time.Minute)
	}
	pass(true)
	expirySeen(f, "failed", "answer", ep, f.clk.Now().Add(40*24*time.Hour))
	expirySeen(f, "failed", "timeout", ep, time.Time{})
	pass(true)
	expirySeen(f, "failed", "again", ep, f.clk.Now().Add(40*24*time.Hour))
	pass(false)
	// The next attempt has only failed checks. The answer belongs to the one before.
	expiryDeployment(f, "next", "ver_new", deploy.StateFailed)
	pass(true)
	expirySeen(f, "next", "nothing", ep, time.Time{})
	pass(true)
	expirySeen(f, "next", "served", ep, f.clk.Now().Add(expiringWithin-time.Hour))
	expirySeen(f, "next", "gone", ep, time.Time{})
	pass(true)
	expiryAlert(f, liveExpiring+"bind", true)
}

type expiryAdapter struct {
	adapters.Adapter
	readOnly bool
}

func (a expiryAdapter) Manifest() adapters.Manifest {
	return adapters.Manifest{Type: "inittest", BindingKinds: []adapters.BindingKind{{Kind: "ldaps", ReadBackOnly: a.readOnly}}}
}

func TestLocalExpiryUsesOnlyCurrentProbeEndpoints(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	f.s.Adapters = adapters.NewRegistry(expiryAdapter{})
	f.s.UpdateHold = func() (bool, error) { return true, nil }
	ep := f.init.endpoints[0]
	ep.SNI = ""
	f.must(store.SetBindingEndpoints(ctx, f.db.SQL(), "bind", []store.Endpoint{ep}))
	expiryDeployment(f, "attempt", "ver_new", deploy.StateNeedsAttention)
	expiryPlan(f, "attempt", []store.Endpoint{ep})
	f.must(f.s.Schedule(ctx))
	expiryAlert(f, liveStale+"bind", true)
	expiryAlert(f, liveExpiring+"bind", false)
	ep.SNI = ep.Host // The probe normalized an omitted SNI.
	expirySeen(f, "attempt", "read", ep, f.clk.Now().Add(time.Hour))
	f.clk.Advance(time.Minute)
	f.must(f.s.Schedule(ctx))
	expiryAlert(f, liveExpiring+"bind", true)
	expiryAlert(f, liveStale+"bind", false)
	f.exec("UPDATE deployment_bindings SET configured_read_ms=?", store.Ms(f.clk.Now()))
	f.clk.Advance(time.Minute)
	f.must(f.s.Schedule(ctx))
	expiryAlert(f, liveStale+"bind", true)
	f.s.Adapters = adapters.NewRegistry(expiryAdapter{readOnly: true})
	f.clk.Advance(time.Minute)
	f.must(f.s.Schedule(ctx))
	expiryAlert(f, liveStale+"bind", false)
	expiryAlert(f, liveExpiring+"bind", false)
	expiryCount(f, "observations", 1)
}

func TestLocalExpiryPausedEndpoints(t *testing.T) {
	for _, table := range []string{"certificates", "consumers"} {
		t.Run(table, func(t *testing.T) {
			f := newInitFixture(t)
			ctx := t.Context()
			f.s.Issuer = &acme.Issuer{DB: f.db, Clock: f.clk, Audit: f.s.Audit}
			f.exec("UPDATE ca_profiles SET source=?", store.CASourceManual)
			f.must(backup.CheckStaleness(ctx, f.db, f.s.Audit, f.clk, 1))
			f.exec("UPDATE " + table + " SET paused=1")
			expiryNotifications(f)
			ep := f.init.endpoints[0]
			other := ep
			other.SNI = "other.lab.example.test"
			expiryDeployment(f, "old", "ver_served", deploy.StateSucceeded)
			f.exec("UPDATE deployments SET stage='bound' WHERE id='old'")
			expiryPlan(f, "old", []store.Endpoint{ep, other})
			expirySeen(f, "old", "seen", ep, f.clk.Now().Add(expiringWithin+time.Hour))
			expirySeen(f, "old", "other", other, f.clk.Now().Add(40*24*time.Hour))
			f.must(f.s.Schedule(ctx))
			expiryAlert(f, liveExpiring+"bind", false)
			expiryAlert(f, liveStale+"bind", false)
			f.clk.Advance(managedHealthy)
			f.must(f.s.Schedule(ctx))
			expiryAlert(f, liveExpiring+"bind", true)
			expiryAlert(f, liveStale+"bind", true)
			due, err := f.s.dueManagedChecks(ctx)
			f.must(err)
			if len(due) != 0 {
				t.Fatal("paused binding selected for a live check")
			}
			expiryCount(f, "observations", 2)
			expiryCount(f, "jobs", 0)
			expiryCount(f, "notification_outbox", 0)
			f.exec("UPDATE " + table + " SET paused=0")
			f.clk.Advance(time.Minute)
			f.must(f.s.localExpiry(ctx, false))
			expiryAlert(f, liveStale+"bind", true)
			f.exec("UPDATE deployment_bindings SET endpoints=?", store.JSONString([]store.Endpoint{other}))
			f.clk.Advance(time.Minute)
			f.must(f.s.localExpiry(ctx, false))
			expiryAlert(f, liveExpiring+"bind", false)
			expiryAlert(f, liveStale+"bind", true)
			f.exec("DELETE FROM bindings")
			f.clk.Advance(time.Minute)
			f.must(f.s.localExpiry(ctx, false))
			expiryAlert(f, liveStale+"bind", false)
		})
	}
}

func TestLocalExpiryBeforeFirstDelivery(t *testing.T) {
	for _, mode := range []string{"paused", "held", "active", "readback"} {
		t.Run(mode, func(t *testing.T) {
			f := newInitFixture(t)
			ctx := t.Context()
			f.s.Adapters = adapters.NewRegistry(expiryAdapter{readOnly: mode == "readback"})
			f.must(store.SetBindingEndpoints(ctx, f.db.SQL(), "bind", f.init.endpoints))
			if mode == "paused" {
				f.exec("UPDATE consumers SET paused=1")
			}
			f.must(f.s.localExpiry(ctx, mode == "held" || mode == "readback"))
			expiryAlert(f, liveStale+"bind", mode == "held" || mode == "paused")
			expiryAlert(f, liveExpiring+"bind", false)
			for _, table := range []string{"jobs", "deployments", "observations"} {
				expiryCount(f, table, 0)
			}
		})
	}
}

func TestLocalExpiryLiveWarningScope(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	expiryNotifications(f)
	f.exec(`UPDATE notification_rules SET spec=json_set(spec,'$.certificate_ids',json_array('cert'))`)
	f.must(store.CreateCertificate(ctx, f.db.SQL(), store.Certificate{ID: "other", Name: "Other", Names: []string{"other.test"},
		CAProfileID: "ca", Environment: store.EnvLab, KeyPolicy: "ecdsa-p256", Created: f.clk.Now()}))
	f.must(store.CreateBinding(ctx, f.db.SQL(), store.Binding{ID: "other-bind", ConsumerID: "cons", CertificateID: "other",
		ConnectionProfileID: "conn", Kind: "other", Created: f.clk.Now()}))
	ep := f.init.endpoints[0]
	end := f.clk.Now().Add(time.Hour)
	expiryDeployment(f, "delivered", "ver_served", deploy.StateSucceeded)
	expiryPlan(f, "delivered", []store.Endpoint{ep})
	expirySeen(f, "delivered", "seen", ep, end)
	f.must(f.s.localExpiry(ctx, true))
	expiryAlert(f, liveExpiring+"bind", true)
	expiryCount(f, "notification_outbox", 0)
	probe := deploy.BindingProbe{
		Deployment:   store.Deployment{ConsumerID: "cons", CertificateID: "cert"},
		Place:        store.DeploymentBinding{BindingID: "bind"},
		Observations: []store.Observation{{Host: ep.Host, Port: ep.Port, SNI: ep.SNI, ServedLeafFP: initServed, ServedNotAfter: end}},
	}
	// Only the first live confirmation routes the warning, including when
	// a subsequent check is outside the notification throttle interval.
	for range 2 {
		f.must(f.s.checkServedExpiry(ctx, probe))
		var severity, scope string
		f.must(f.db.SQL().QueryRowContext(ctx, `SELECT severity,json_extract(payload,'$.certificate_ids')
			FROM notification_alert_state WHERE condition='live_expiring:bind'`).Scan(&severity, &scope))
		if severity != "warning" || scope != `["cert"]` {
			t.Fatalf("live warning changed the summary: severity=%q scope=%q", severity, scope)
		}
		expiryCount(f, "notification_outbox", 1)
		f.clk.Advance(time.Hour)
	}
	probe.Observations[0].ServedNotAfter = end.Add(30 * 24 * time.Hour)
	f.must(f.s.checkServedExpiry(ctx, probe))
	expiryAlert(f, liveExpiring+"bind", false)
	expiryCount(f, "notification_outbox", 2)
	var matched int
	f.must(f.db.SQL().QueryRowContext(ctx, `SELECT count(DISTINCT event) FROM notification_outbox
		WHERE event IN ('warning','resolved') AND json_extract(payload,'$.certificate_ids')='["cert"]'`).Scan(&matched))
	if matched != 2 {
		t.Fatal("warning and resolution must name only the binding's certificate")
	}
}

// expiringWithin is the installed warning time.
const expiringWithin = 14 * 24 * time.Hour

func TestServedExpiryFollowsTheLifetimeOfTheServedLeaf(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	ep := f.init.endpoints[0]
	start, end := f.clk.Now().Add(-time.Hour), f.clk.Now().Add(6*24*time.Hour)
	f.exec(`UPDATE versions SET not_before_ms=?,not_after_ms=?`, store.Ms(start), store.Ms(end))
	expiryDeployment(f, "delivered", "ver_served", deploy.StateSucceeded)
	expiryPlan(f, "delivered", []store.Endpoint{ep})
	expirySeen(f, "delivered", "seen", ep, end)
	probe := deploy.BindingProbe{
		Deployment:   store.Deployment{ConsumerID: "cons", CertificateID: "cert"},
		Place:        store.DeploymentBinding{BindingID: "bind"},
		Observations: []store.Observation{{Host: ep.Host, Port: ep.Port, SNI: ep.SNI, ServedLeafFP: initServed, ServedNotAfter: end}},
	}
	check := func(want bool) {
		t.Helper()
		f.clk.Advance(time.Minute)
		f.must(f.s.localExpiry(ctx, true))
		expiryAlert(f, ConditionExpiring, want)
		expiryAlert(f, liveExpiring+"bind", want)
		f.must(f.s.checkServedExpiry(ctx, probe))
		expiryAlert(f, liveExpiring+"bind", want)
	}
	check(false) // healthy: most of its six days are left
	// A leaf that is not one of this certificate's versions has no known
	// lifetime, so the configured days apply.
	serve := func(fingerprint string) {
		f.exec(`UPDATE observations SET served_leaf_fp=?`, fingerprint)
		probe.Observations[0].ServedLeafFP = fingerprint
	}
	serve("foreign")
	f.clk.Advance(time.Minute)
	f.must(f.s.localExpiry(ctx, true))
	expiryAlert(f, liveExpiring+"bind", true)
	f.must(f.s.checkServedExpiry(ctx, probe))
	expiryAlert(f, liveExpiring+"bind", true)
	serve(initServed)
	f.clk.Set(end.Add(-25 * time.Hour))
	check(false)
	// Nobody but a person renews a manually signed one: it warns with a third left.
	f.exec("UPDATE ca_profiles SET source=?", store.CASourceManual)
	check(true)
	f.exec("UPDATE ca_profiles SET source=?", store.CASourceACME)
	check(false)
	f.clk.Set(end.Add(-23 * time.Hour))
	check(true)
}
