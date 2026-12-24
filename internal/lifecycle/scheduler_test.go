package lifecycle

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/monitor"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestSchedulerPairingsAndAdmission(t *testing.T) {
	f := newInitFixture(t)
	ctx, s := t.Context(), f.s
	s.Engine.Register(deploy.Kind, idleInitialization{})
	f.exec(`INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,paused,created_ms)
        VALUES('free','Free','inittest','conn','lab',0,0),('paused','A','inittest','conn','lab',1,0)`)
	f.exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms)
        VALUES('second','cons','conn','cert','second',0),('held','paused','conn','cert','held',0)`)
	c, err := store.GetCertificate(ctx, f.db.SQL(), "cert")
	f.must(err)
	v, err := store.LatestVersion(ctx, f.db.SQL(), "cert")
	f.must(err)
	paired, err := store.ListCertificateConsumers(ctx, f.db.SQL(), c.ID)
	f.must(err)
	if len(paired) != 2 || paired[0].ID != "paused" || paired[1].ID != "cons" {
		t.Fatalf("paired: %+v", paired)
	}
	for preview, want := range map[bool]int{false: 2, true: 3} {
		_, bindings, err := s.renewalChecks(ctx, f.db.SQL(), c, preview)
		f.must(err)
		if len(bindings) != want {
			t.Fatalf("preview %v: got %d bindings", preview, len(bindings))
		}
	}
	attempt := func(v store.Version, consumer string, want error) {
		t.Helper()
		_, _, _, err := s.deliverVersion(ctx, "system", "scheduled", v, consumer, "", approval.ActionDeliver, nil, false, nil)
		if !errors.Is(err, want) {
			t.Fatalf("admission: %v, want %v", err, want)
		}
	}
	old, err := store.GetVersion(ctx, f.db.SQL(), "ver_served")
	f.must(err)
	attempt(old, "cons", errDeliveryChanged)
	attempt(v, "paused", errDeliveryChanged)
	f.exec(`UPDATE certificates SET paused=1`)
	attempt(v, "cons", errDeliveryChanged)
	f.exec(`UPDATE certificates SET paused=0`)
	f.must(store.CreateDeployment(ctx, f.db.SQL(), store.Deployment{ID: "manual", VersionID: v.ID, ConsumerID: "cons", CertificateID: c.ID, JobID: "job", State: "failed", Created: f.clk.Now(), Updated: f.clk.Now()}))
	attempt(v, "cons", errAlreadyDelivered)
	pass, err := s.beginApprovalPass(ctx)
	f.must(err)
	f.must(s.deliverAll(ctx, pass, c, v))
	jobs, err := s.Engine.Jobs(ctx)
	f.must(err)
	if len(jobs) != 0 {
		t.Fatal("failed manual delivery repeated or paused pairing admitted")
	}
	f.exec(`UPDATE deployments SET mode='import'`)
	f.must(s.deliverAll(ctx, pass, c, v))
	jobs, err = s.Engine.Jobs(ctx)
	f.must(err)
	if len(jobs) != 1 || jobs[0].IdempotencyKey != "deploy:ver_new:cons" {
		t.Fatalf("wanted one delivery after import: %+v", jobs)
	}
	f.exec(`UPDATE jobs SET params='invalid'`)
	if err := s.deliverAll(ctx, pass, c, v); err == nil {
		t.Fatal("job read failure treated as missing job")
	}
}

func TestABrokenDeliveryDoesNotHoldBackTheOtherConsumers(t *testing.T) {
	f := newInitFixture(t)
	ctx, s := t.Context(), f.s
	s.Engine.Register(deploy.Kind, idleInitialization{})
	c, err := store.GetCertificate(ctx, f.db.SQL(), "cert")
	f.must(err)
	v, err := store.LatestVersion(ctx, f.db.SQL(), "cert")
	f.must(err)
	pass, err := s.beginApprovalPass(ctx)
	f.must(err)
	f.must(s.deliverAll(ctx, pass, c, v))
	// The job of the first consumer cannot be read any more.
	f.exec(`UPDATE jobs SET params='invalid'`)
	f.exec(`INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,paused,created_ms)
        VALUES('next','Z','inittest','conn','lab',0,0)`)
	f.exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms)
        VALUES('second','next','conn','cert','second',0)`)
	if err := s.deliverAll(ctx, pass, c, v); err == nil {
		t.Fatal("the unreadable job was not reported")
	}
	if _, err := s.Engine.JobByKey(ctx, "deploy:"+v.ID+":next"); err != nil {
		t.Fatalf("the second consumer got no delivery: %v", err)
	}
}

func TestSchedulerExpiryOnlyChangesWhenNeeded(t *testing.T) {
	for _, source := range []string{store.CASourceACME, store.CASourceManual} {
		t.Run(source, func(t *testing.T) {
			f := newInitFixture(t)
			ctx, s := t.Context(), f.s
			s.Deployer = nil
			s.Issuer = &acme.Issuer{DB: f.db, Clock: f.clk, Audit: s.Audit}
			s.Monitor = &monitor.Service{DB: f.db, Clock: f.clk, Audit: s.Audit, Engine: s.Engine}
			f.exec(`UPDATE ca_profiles SET source=?`, source)
			f.exec(`UPDATE certificates SET paused=1`)
			f.exec(`UPDATE connection_profiles SET credential_certificate_pem='unreadable'`)
			f.exec(`UPDATE versions SET not_before_ms=?,not_after_ms=?`, store.Ms(f.clk.Now().Add(-76*24*time.Hour)), store.Ms(f.clk.Now().Add(expiringWithin)))
			pass := func() {
				t.Helper()
				f.must(s.Schedule(ctx))
				f.must(s.CheckConnectionCertificateExpiry(ctx))
			}
			read := func(condition string) store.Alert {
				t.Helper()
				alerts, err := store.ListAlerts(ctx, f.db.SQL())
				f.must(err)
				for _, a := range alerts {
					if a.Condition == condition {
						return a
					}
				}
				return store.Alert{}
			}
			pass()
			if a := read(ConditionExpiring); a.ID != "" {
				t.Fatal("opened at exact boundary")
			}
			f.clk.Advance(time.Second)
			pass()
			first, credential := read(ConditionExpiring), read(connectionCertificateExpiry)
			if first.State != "open" || credential.State != "open" {
				t.Fatal("missing warnings on paused certificate or credential")
			}
			f.clk.Advance(time.Hour)
			pass()
			if a := read(ConditionExpiring); a.ID != first.ID || a.Occurrences != 1 || !a.Updated.Equal(first.Updated) {
				t.Fatalf("rewritten warning: %+v", a)
			}
			if a := read(connectionCertificateExpiry); a.Occurrences != 1 || !a.Updated.Equal(credential.Updated) {
				t.Fatalf("rewritten credential warning: %+v", a)
			}
			f.exec(`UPDATE versions SET not_after_ms=?`, store.Ms(f.clk.Now().Add(time.Hour)))
			pass()
			if a := read(ConditionExpiring); source == store.CASourceACME && (a.ID != first.ID || a.Message == first.Message) {
				t.Fatal("new expiry date was ignored")
			}
			f.exec(`UPDATE versions SET not_after_ms=?`, store.Ms(f.clk.Now().Add(60*testDay)))
			pass()
			if a := read(ConditionExpiring); a.State != "closed" {
				t.Fatal("expiry warning not closed")
			}
			f.exec(`UPDATE versions SET not_after_ms=?`, store.Ms(f.clk.Now()))
			pass()
			if a := read(ConditionExpiring); a.State != "open" || a.ID != first.ID || a.Occurrences < 2 {
				t.Fatal("expiry warning not reopened")
			}
		})
	}
}

// Signal each armed timer so that advancing the fake clock never races a tick.
type schedulerClock struct {
	*clock.Fake
	armed chan struct{}
}

func (c schedulerClock) After(d time.Duration) <-chan time.Time {
	ch := c.Fake.After(d)
	c.armed <- struct{}{}
	return ch
}

func TestSchedulerSlowPassDispatchesUnderLocks(t *testing.T) {
	f := newInitFixture(t)
	s := f.s
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	clk := schedulerClock{f.clk, make(chan struct{}, 4)}
	s.Clock = clk
	s.Log = slog.New(slog.DiscardHandler)
	s.Engine.Log = s.Log
	s.Engine.Concurrency = 1
	s.Issuer = &acme.Issuer{DB: f.db, Clock: clk, Audit: s.Audit}
	s.Deployer = nil
	f.exec(`UPDATE certificates SET paused=1`)
	submit := func(key string) {
		_, _, err := s.Engine.Submit(ctx, engine.JobSpec{Kind: "initialize_binding", SubjectType: "test", SubjectID: key, LockKey: key, IdempotencyKey: key})
		f.must(err)
	}
	submit("busy")
	submit("free")
	unlock, ok := s.Engine.TryReadLock("busy")
	if !ok {
		t.Fatal("could not reserve read lock")
	}
	entered, unblock, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	results := make(chan bool, 2)
	s.SchedulerResult = func(ok bool) { results <- ok }
	s.UpdateWork = func() (func(), bool) { return cancel, true }
	s.UpdateHold = func() (bool, error) {
		close(entered)
		<-unblock
		return false, nil
	}
	ticks := 0
	s.Engine.CanRun = func(context.Context) (bool, error) {
		ticks++
		if ticks == 1 {
			return false, errors.New("gate unavailable")
		}
		return true, nil
	}
	go func() { defer close(returned); s.Run(ctx, time.Second) }()
	defer func() {
		select {
		case <-unblock:
		default:
			close(unblock)
		}
		<-returned
	}()
	<-entered
	<-clk.armed
	tick := func() { clk.Advance(time.Second); <-clk.armed }
	state := func(key string) string {
		j, err := s.Engine.JobByKey(t.Context(), key)
		f.must(err)
		return j.State
	}
	tick()
	if state("free") != engine.JobQueued {
		t.Fatal("dispatch bypassed failed engine gate")
	}
	tick()
	if state("busy") != engine.JobQueued || state("free") != engine.JobSucceeded {
		t.Fatal("engine stalled or bypassed read lock")
	}
	if len(results) != 0 || ctx.Err() != nil {
		t.Fatal("published heartbeat or released admission during unfinished pass")
	}
	unlock()
	close(unblock)
	<-returned
	if state("busy") != engine.JobSucceeded || len(results) != 1 || <-results {
		t.Fatal("final dispatch missing or interim failure lost")
	}
}

func TestSchedulerCancellationDrainsBeforeRelease(t *testing.T) {
	f := newInitFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered, finished, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	f.s.UpdateWork = func() (func(), bool) {
		return func() {
			select {
			case <-finished:
			default:
				t.Error("update gate released before scheduling ended")
			}
		}, true
	}
	f.s.UpdateHold = func() (bool, error) {
		close(entered)
		<-ctx.Done()
		close(finished)
		return true, ctx.Err()
	}
	f.s.SchedulerResult = func(bool) { t.Error("published heartbeat during shutdown") }
	f.s.Engine.CanRun = func(context.Context) (bool, error) {
		t.Error("dispatched after shutdown")
		return false, nil
	}
	go func() { defer close(returned); f.s.Run(ctx, time.Second) }()
	<-entered
	cancel()
	<-returned
}

func TestSchedulerEndsOnlyCurrentClockPause(t *testing.T) {
	f := newInitFixture(t)
	ctx := t.Context()
	for _, tc := range []struct{ id, version, code string }{
		{"current", "ver_new", cause.ClockOffset},
		{"older", "ver_served", cause.ClockOffset},
		{"approval", "ver_new", cause.ApprovalMissing},
	} {
		f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,cause_code,next_run_ms,created_ms,updated_ms)
			VALUES(?, 'issue', ?, 'certificate','cert','needs_attention',?,0,0,0)`,
			tc.id, "issue:cert:after:"+tc.version+":"+tc.id, tc.code)
	}
	f.must(f.s.endClockPause(ctx, "cert", "ver_new"))
	for id, want := range map[string]string{"current": engine.JobCancelled, "older": engine.JobNeedsAttention, "approval": engine.JobNeedsAttention} {
		job, err := f.s.Engine.Job(ctx, id)
		f.must(err)
		if job.State != want {
			t.Fatalf("%s: got %s want %s", id, job.State, want)
		}
	}
}

func TestSchedulerCleanupRespectsIssueLock(t *testing.T) {
	ctx := t.Context()
	s, _, j := recoveryRenewal(t)
	s.Issuer.Approvals = s.Approvals
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='failed';
        UPDATE dns_profiles SET status='credential_rejected';
        INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
        VALUES('order','cert',?,'ca','failed','key',0,0);
        INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms)
        VALUES('record','order','dns','name.test','value','created',0,0)`, j.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Audit.RaiseAlert(ctx, q, "job", j.ID, cause.ApprovalMissing, "waiting"); err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		t.Helper()
		if err := s.Issuer.SweepWithEngine(ctx, s.Engine); err != nil {
			t.Fatal(err)
		}
		open, err := store.HasOpenAlert(ctx, q, cause.ApprovalMissing)
		if err != nil || open != want {
			t.Fatalf("cleanup approval alert open %v, want %v: %v", open, want, err)
		}
	}
	release, ok := s.Engine.TryReadLock(j.LockKey)
	if !ok {
		t.Fatal("could not reserve issue lock")
	}
	check(true)
	release()
	check(false)
	if release, ok := s.Engine.TryReadLock(j.LockKey); !ok {
		t.Fatal("cleanup leaked lock")
	} else {
		release()
	}
}
