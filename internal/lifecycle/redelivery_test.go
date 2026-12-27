package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// resetDelivery stands for the deliver side: like it, a retry forgets how the
// delivery stopped before the admission is asked.
type resetDelivery struct{ idleInitialization }

func (resetDelivery) Retrying(ctx context.Context, tx *sql.Tx, j engine.Job) ([]string, error) {
	_, err := tx.ExecContext(ctx, `UPDATE deployments SET state='pending',failure_code='',last_error='' WHERE id=?`, j.SubjectID)
	return nil, err
}

// series is a consumer with two bindings of one certificate. Steps never run:
// each case writes how a delivery ended.
type series struct{ *initFixture }

func newSeries(t *testing.T) series {
	t.Helper()
	f := series{newInitFixture(t)}
	f.s.Engine.Register(deploy.Kind, resetDelivery{})
	f.exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms)
		SELECT 'bind2',consumer_id,connection_profile_id,certificate_id,'other','{}',endpoints,created_ms+1 FROM bindings WHERE id='bind'`)
	return f
}

func (f series) version() store.Version {
	f.t.Helper()
	v, err := store.GetVersion(f.t.Context(), f.db.SQL(), "ver_new")
	f.must(err)
	return v
}

func (f series) consumer() store.Consumer {
	f.t.Helper()
	c, err := store.GetConsumer(f.t.Context(), f.db.SQL(), "cons")
	f.must(err)
	return c
}

// pass is one pass of the scheduler for the certificate.
func (f series) pass() {
	f.t.Helper()
	c, err := store.GetCertificate(f.t.Context(), f.db.SQL(), "cert")
	f.must(err)
	pass, err := f.s.beginApprovalPass(f.t.Context())
	f.must(err)
	f.must(f.s.deliverAll(f.t.Context(), pass, c, f.version()))
}

func (f series) due() []*Redelivery {
	f.t.Helper()
	c, err := store.GetCertificate(f.t.Context(), f.db.SQL(), "cert")
	f.must(err)
	due, err := f.s.dueRedeliveries(f.t.Context(), f.consumer(), c, f.version())
	f.must(err)
	return due
}

func (f series) newest() store.Deployment {
	f.t.Helper()
	all, err := store.ListDeployments(f.t.Context(), f.db.SQL(), "cons")
	f.must(err)
	if len(all) == 0 {
		f.t.Fatal("no delivery")
	}
	newest := all[0]
	for _, d := range all {
		if d.Created.After(newest.Created) {
			newest = d
		}
	}
	return newest
}

// unanswered ends the delivery before anything was written: no answer.
func (f series) unanswered(d store.Deployment) {
	now := f.clk.Now().UnixMilli()
	f.exec(`UPDATE deployments SET state='needs_attention',failure_code=?,last_error='no answer',updated_ms=? WHERE id=?`, cause.DeviceUnreachable, now, d.ID)
	f.exec(`UPDATE jobs SET state='needs_attention',updated_ms=? WHERE id=?`, now, d.JobID)
}

// ended writes the result of a delivery at the bindings.
func (f series) ended(d store.Deployment, state, code string, bindings ...string) {
	now, place := f.clk.Now().UnixMilli(), store.BindRestored
	if state == deploy.StateSucceeded {
		place = store.BindVerified
	}
	for _, b := range bindings {
		f.exec(`INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,endpoints,replaces,replaces_fp,replaces_not_after_ms,state)
			VALUES(?,?,?,'k','[{"host":"10.10.0.10","port":443,"sni":""}]','old',?,?,?)`, d.ID, "key-"+b, b, initServed, f.version().NotAfter.UnixMilli(), place)
	}
	f.exec(`UPDATE deployments SET state=?,failure_code=?,updated_ms=? WHERE id=?`, state, code, now, d.ID)
	f.exec(`UPDATE jobs SET state='succeeded',updated_ms=? WHERE id=?`, now, d.JobID)
}

// window sets a daily maintenance window around now.
func (f series) window(from, to time.Duration) {
	f.exec(`UPDATE consumers SET config=json_set(config,'$.deliveryWindow',json_object('days','daily','startUtc',?,'endUtc',?))`,
		f.clk.Now().UTC().Add(from).Format("15:04"), f.clk.Now().UTC().Add(to).Format("15:04"))
}

func (f series) status(binding string) *Redelivery {
	f.t.Helper()
	all, err := f.s.RedeliveryStatus(f.t.Context(), f.consumer(), f.version(), f.schedules())
	f.must(err)
	for _, r := range all {
		for _, p := range r.Places {
			if p == binding {
				return r
			}
		}
	}
	return nil
}

// The judgement of one pair runs also in the transaction that starts the
// attempt. It reads the window of this pair, not those of the installation.
func TestAnAttemptReadsOnlyItsOwnWindow(t *testing.T) {
	f := newSeries(t)
	f.pass()
	f.unanswered(f.newest())
	f.placeWindow("bind", "cert", DeliveryWindow{"daily", "02:00", "03:00", ""})
	var reads []string
	all, err := f.s.redeliveries(t.Context(), watchedQuerier{f.db.SQL(), func(query string) {
		if strings.Contains(query, "delivery_windows") {
			reads = append(reads, query)
		}
	}}, f.consumer(), f.version())
	if err != nil || len(all) != 1 || all[0].Next.Hour() != 2 {
		t.Fatalf("judged %+v, %v", all, err)
	}
	if len(reads) != 1 || !strings.Contains(reads[0], "WHERE consumer_id=? AND certificate_id=?") {
		t.Fatalf("read %q", reads)
	}
	var plan, rest string
	f.must(f.db.SQL().QueryRowContext(t.Context(), "EXPLAIN QUERY PLAN "+reads[0], "cons", "cert").Scan(&rest, &rest, &rest, &plan))
	if !strings.HasPrefix(plan, "SEARCH delivery_windows") {
		t.Fatalf("the plan is %q", plan)
	}
}

// What the scheduler chose may be over by the time it starts. Whatever happens
// between the two is found in the transaction that starts the attempt.
func TestAnAttemptIsDecidedAgainWhenItStarts(t *testing.T) {
	type stop struct {
		name string
		end  func(series, store.Deployment)
	}
	stops := []stop{
		{"no answer", func(f series, d store.Deployment) { f.unanswered(d) }},
		{"rolled back", func(f series, d store.Deployment) {
			f.ended(d, deploy.StateRolledBack, cause.DeviceUnreachable, "bind", "bind2")
		}},
	}
	between := map[string]func(series, store.Deployment, stop){
		"another pass was faster and stopped again": func(f series, d store.Deployment, how stop) {
			f.pass()
			f.clk.Advance(time.Minute)
			if next := f.newest(); next.ID != d.ID {
				how.end(f, next)
			} else {
				f.unanswered(d)
			}
		},
		"a newer version": func(f series, _ store.Deployment, _ stop) {
			f.must(store.CreateVersion(f.t.Context(), f.db.SQL(), store.Version{ID: "newer", CertificateID: "cert", OrderID: "o3", LeafPEM: "-", ChainPEM: "-",
				Fingerprint: "ff", NotBefore: f.clk.Now(), NotAfter: f.clk.Now().Add(90 * 24 * time.Hour), Serial: "03", Created: f.clk.Now()}))
		},
		"turned off": func(f series, _ store.Deployment, _ stop) { f.exec(`UPDATE policy SET redelivery=0`) },
		"limit lowered": func(f series, _ store.Deployment, _ stop) {
			f.exec(`UPDATE jobs SET params=json_set(params,'$.resumed','1')`)
			f.exec(`UPDATE policy SET redelivery_attempts=1`)
		},
		"consumer paused":    func(f series, _ store.Deployment, _ stop) { f.exec(`UPDATE consumers SET paused=1`) },
		"certificate paused": func(f series, _ store.Deployment, _ stop) { f.exec(`UPDATE certificates SET paused=1`) },
		"credential": func(f series, _ store.Deployment, _ stop) {
			f.exec(`UPDATE connection_profiles SET status='credential_rejected'`)
		},
		"window closed": func(f series, _ store.Deployment, _ stop) {
			f.exec(`UPDATE consumers SET config='{"deliveryWindow":{"days":"daily","startUtc":"02:00","endUtc":"03:00"}}'`)
		},
		"window too short for a change": func(f series, _ store.Deployment, _ stop) { f.window(-time.Minute, time.Minute) },
		"window closes too soon":        func(f series, _ store.Deployment, _ stop) { f.window(-time.Hour, time.Minute) },
		"window unreadable": func(f series, _ store.Deployment, _ stop) {
			f.exec(`UPDATE consumers SET config='{"deliveryWindow":null}'`)
		},
		"key leaked": func(f series, _ store.Deployment, _ stop) {
			switchVersion(f.initFixture, "cert", "real", initDC)
			real, err := store.GetVersion(f.t.Context(), f.db.SQL(), "real")
			f.must(err)
			f.exec(`DELETE FROM versions WHERE id='real'`)
			f.exec(`UPDATE versions SET leaf_pem=? WHERE id='ver_new'`, real.LeafPEM)
			key, err := store.LeafKey(real.LeafPEM)
			f.must(err)
			f.must(store.MarkLeaked(f.t.Context(), f.db.SQL(), "cert", key, "admin", f.clk.Now()))
		},
		"something was written": func(f series, d store.Deployment, _ stop) {
			f.exec(`INSERT OR REPLACE INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,state) VALUES(?,'key-bind','bind','k','binding')`, d.ID)
		},
	}
	for _, how := range stops {
		for name, change := range between {
			t.Run(how.name+"/"+name, func(t *testing.T) {
				t.Parallel()
				f := newSeries(t)
				f.pass()
				d := f.newest()
				how.end(f, d)
				f.clk.Advance(3 * time.Hour)
				due := f.due()
				if len(due) != 1 {
					t.Fatalf("due: %+v", f.status("bind"))
				}
				change(f, d, how)

				count := func() (n int) {
					f.must(f.db.SQL().QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM deployments)*1000+(SELECT sum(attempt) FROM jobs)`).Scan(&n))
					return n
				}
				before := count()
				c, err := store.GetCertificate(t.Context(), f.db.SQL(), "cert")
				f.must(err)
				v, err := store.GetVersion(t.Context(), f.db.SQL(), "ver_new")
				f.must(err)
				f.must(f.s.deliverNow(t.Context(), &approvalPass{}, c, v, f.consumer(), false, redeliveryPrefix+d.ID, due[0]))
				if after := count(); after != before {
					t.Fatalf("the attempt started although it was over: %d, then %d", before, after)
				}
				// The refused attempt leaves the delivery as it stopped.
				if now, err := store.GetDeployment(t.Context(), f.db.SQL(), d.ID); err != nil || now.State == deploy.StatePending {
					t.Fatalf("delivery: %s, %v", now.State, err)
				}
			})
		}
	}
}

// Without a change the same attempt starts, once.
func TestAChosenAttemptStartsOnce(t *testing.T) {
	f := newSeries(t)
	f.pass()
	d := f.newest()
	f.unanswered(d)
	f.clk.Advance(3 * time.Hour)
	r := f.due()[0]
	f.must(f.s.resumeDelivery(t.Context(), r))
	if err := f.s.resumeDelivery(t.Context(), r); !errors.Is(err, errDeliveryChanged) {
		t.Fatalf("started twice: %v", err)
	}
	j, err := f.s.Engine.Job(t.Context(), d.JobID)
	f.must(err)
	if j.State != engine.JobQueued || j.Params[paramResumed] != "1" {
		t.Fatalf("job: %s, %v", j.State, j.Params)
	}
}

// A series belongs to the binding that was not served.
func TestAnotherBindingNeitherEndsNorUsesUpASeries(t *testing.T) {
	for name, end := range map[string]struct{ state, code string }{
		"succeeds":    {deploy.StateSucceeded, ""},
		"rolled back": {deploy.StateRolledBack, cause.RolledBackByAdmin},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSeries(t)
			f.pass()
			first := f.newest()
			f.ended(first, deploy.StateRolledBack, cause.DeviceUnreachable, "bind", "bind2")
			f.clk.Advance(time.Minute)
			// Another delivery concerns the second binding only.
			other, job, _, err := f.s.deliverVersion(t.Context(), "admin", "by-hand", f.version(), "cons", "", "deliver", nil, false, nil)
			f.must(err)
			f.exec(`UPDATE jobs SET params=json_set(params,'$.delivery_targets','bind2') WHERE id=?`, job.ID)
			f.ended(other, end.state, end.code, "bind2")

			r := f.status("bind")
			if r == nil || r.State != RedeliveryScheduled || r.DeploymentID != first.ID || r.Attempts != 0 {
				t.Fatalf("the series of the first binding: %+v", r)
			}
			if r := f.status("bind2"); end.state == deploy.StateSucceeded && r != nil || end.state != deploy.StateSucceeded && (r == nil || r.State != RedeliveryStopped) {
				t.Fatalf("the second binding: %+v", r)
			}
			if about, _, err := store.UnresolvedDeliveryFailure(t.Context(), f.db.SQL(), "cons", "cert"); err != nil || about != first.ID {
				t.Fatalf("the failure at the first binding is not reported any more: %q, %v", about, err)
			}
			f.clk.Advance(3 * time.Hour)
			f.pass()
			again := f.newest()
			job, err = f.s.Engine.Job(t.Context(), again.JobID)
			f.must(err)
			if again.ID == first.ID || again.ID == other.ID || job.Params[deploy.ParamDeliveryTargets] != "bind" {
				t.Fatalf("the first binding was not delivered alone: %+v, %v", again, job.Params)
			}
			f.ended(again, deploy.StateRolledBack, cause.DeviceUnreachable, "bind")
			if r := f.status("bind"); r == nil || r.Attempts != 1 {
				t.Fatalf("attempts of the first binding: %+v", r)
			}
		})
	}
}

// Without a running series a person's delivery stays the person's own.
func TestAPersonsDeliveryIsFollowedOnlyWithinASeries(t *testing.T) {
	f := newSeries(t)
	d, _, _, err := f.s.deliverVersion(t.Context(), "admin", "by-hand", f.version(), "cons", "", "deliver", nil, false, nil)
	f.must(err)
	f.ended(d, deploy.StateRolledBack, cause.DeviceUnreachable, "bind", "bind2")
	if r := f.status("bind"); r == nil || r.State != RedeliveryStopped || r.Reason != redeliveryEarlier {
		t.Fatalf("a person's delivery: %+v", r)
	}

	f = newSeries(t)
	f.pass()
	f.ended(f.newest(), deploy.StateRolledBack, cause.DeviceUnreachable, "bind", "bind2")
	f.clk.Advance(time.Minute)
	d, _, _, err = f.s.deliverVersion(t.Context(), "admin", "by-hand", f.version(), "cons", "", "deliver", nil, false, nil)
	f.must(err)
	f.ended(d, deploy.StateRolledBack, cause.DeviceUnreachable, "bind", "bind2")
	if r := f.status("bind"); r == nil || r.State != RedeliveryScheduled || r.Attempts != 0 {
		t.Fatalf("within a series: %+v", r)
	}
}

// VERNIMP continues a person's delivery as well. Each time counts, so the limit
// holds.
func TestContinuingAPersonsDeliveryCounts(t *testing.T) {
	f := newSeries(t)
	f.must(f.s.As(Actor{ID: "admin", Role: "admin"}).SetPolicy(t.Context(), func(p *store.Policy) error { p.RedeliveryAttempts = 1; return nil }))
	f.pass()
	f.ended(f.newest(), deploy.StateRolledBack, cause.DeviceUnreachable, "bind", "bind2")
	f.clk.Advance(time.Minute)
	d, _, _, err := f.s.deliverVersion(t.Context(), "admin", "by-hand", f.version(), "cons", "", "deliver", nil, false, nil)
	f.must(err)
	f.unanswered(d)
	if r := f.status("bind"); r == nil || r.State != RedeliveryScheduled || r.Attempts != 0 {
		t.Fatalf("the person's own attempt: %+v", r)
	}
	f.clk.Advance(3 * time.Hour)
	f.pass()
	if job, err := f.s.Engine.Job(t.Context(), d.JobID); err != nil || job.State != engine.JobQueued || job.Params[paramResumed] != "1" {
		t.Fatalf("not continued: %+v, %v", job, err)
	}
	f.unanswered(d)
	if r := f.status("bind"); r == nil || r.State != RedeliveryExhausted || r.Attempts != 1 {
		t.Fatalf("after the only attempt: %+v", r)
	}
	f.clk.Advance(30 * time.Hour)
	f.pass()
	if job, err := f.s.Engine.Job(t.Context(), d.JobID); err != nil || job.State != engine.JobNeedsAttention || job.Params[paramResumed] != "1" {
		t.Fatalf("continued past the limit: %+v, %v", job, err)
	}
	if n := f.newest(); n.ID != d.ID {
		t.Fatalf("another delivery past the limit: %s", n.ID)
	}
}

func TestTheWaitFollowsTheServedCertificate(t *testing.T) {
	left := func(d time.Duration) *time.Duration { return &d }
	for _, c := range []struct {
		attempts int
		left     *time.Duration
		want     time.Duration
	}{
		{0, nil, time.Hour},
		{1, nil, 6 * time.Hour},
		{2, nil, 24 * time.Hour},
		{9, left(30 * 24 * time.Hour), 24 * time.Hour},
		{9, left(12 * time.Hour), 3 * time.Hour},
		{9, left(time.Hour), time.Hour},
		{9, left(0), time.Hour},
		{9, left(-48 * time.Hour), time.Hour}, // it is down: every hour counts
	} {
		if got := redeliveryWait(c.attempts, c.left); got != c.want {
			t.Errorf("after %d attempts with %v left: %s, want %s", c.attempts, c.left, got, c.want)
		}
	}
}

// Two administrators change different settings at the same time.
func TestAPartialPolicyChangeKeepsWhatWasSavedMeanwhile(t *testing.T) {
	f := newInitFixture(t)
	admin := f.s.As(Actor{ID: "admin", Role: "admin"})
	f.must(admin.SetPolicy(t.Context(), func(p *store.Policy) error { p.RedeliveryAttempts = 3; return nil }))
	f.must(admin.SetPolicy(t.Context(), func(p *store.Policy) error { p.ExpiryAlertDays = 20; return nil }))
	p, err := f.s.Policy(t.Context())
	if err != nil || p.RedeliveryAttempts != 3 || p.ExpiryAlertDays != 20 {
		t.Fatalf("policy: %+v, %v", p, err)
	}
	if err := admin.SetPolicy(t.Context(), func(p *store.Policy) error { p.RedeliveryAttempts = 31; return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("out of range: %v", err)
	}
}

// What repeats a delivery keeps to the same window as what continues one.
func TestARepeatedDeliveryKeepsToTheWindow(t *testing.T) {
	f := newSeries(t)
	f.pass()
	f.ended(f.newest(), deploy.StateRolledBack, cause.DeviceUnreachable, "bind", "bind2")
	f.clk.Advance(3 * time.Hour)
	f.window(-time.Hour, time.Minute)
	opens, _, _ := OutsideDeliveryWindow(SystemSchedule(f.consumer()), f.clk.Now())
	if r := f.status("bind"); r.State != RedeliveryScheduled || !r.Next.Equal(opens) || opens.Before(f.clk.Now().Add(20*time.Hour)) {
		t.Fatalf("a window that closes in a minute: %+v, opens %v", r, opens)
	}
	f.window(-time.Minute, time.Minute)
	r := f.status("bind")
	if r.State != RedeliveryHeld || r.Reason != redeliveryShortWindow || !r.Next.IsZero() || cause.RedeliveryNote(r.State, r.Reason) == "" {
		t.Fatalf("a window that is too short: %+v", r)
	}
	f.must(f.s.localExpiry(t.Context(), false))
	expiryAlert(f.initFixture, windowInvalid, true)
	f.window(-time.Hour, time.Hour)
	f.clk.Advance(time.Minute)
	f.must(f.s.localExpiry(t.Context(), false))
	expiryAlert(f.initFixture, windowInvalid, false)
	if len(f.due()) != 1 {
		t.Fatalf("an open window: %+v", f.status("bind"))
	}
}

// A service that its host holds has a delivery of its own. It holds up no other
// place, and an attempt counts once for each.
func TestAHeldServiceAndTheSeriesOfTheOthers(t *testing.T) {
	f := newSeries(t)
	f.pass()
	first := f.newest()
	f.ended(first, deploy.StateRolledBack, cause.DeviceUnreachable, "bind", "bind2")
	f.clk.Advance(3 * time.Hour)
	f.pass()
	again := f.newest()
	f.ended(again, deploy.StateRolledBack, cause.DeviceUnreachable, "bind")
	job, err := f.s.Engine.Job(t.Context(), again.JobID)
	f.must(err)
	// The second place left this delivery with a copy of its job.
	f.exec(`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,state,mode,created_ms,updated_ms,separated_from)
		SELECT 'dep_held',version_id,consumer_id,certificate_id,'pending',mode,created_ms,updated_ms,id FROM deployments WHERE id=?`, again.ID)
	held, _, err := f.s.Engine.Submit(t.Context(), engine.JobSpec{Kind: deploy.Kind, IdempotencyKey: "held", SubjectType: "deployment", SubjectID: "dep_held",
		Params: map[string]string{deploy.ParamDeployment: "dep_held", deploy.ParamDeliveryTargets: "bind2", deploy.ParamFollows: job.Params[deploy.ParamFollows], deploy.ParamScheduled: "true"}})
	f.must(err)
	f.exec(`UPDATE deployments SET job_id=? WHERE id='dep_held'`, held.ID)
	for _, id := range []string{"bind", "bind2"} {
		if n, err := redeliveryAttempts(t.Context(), f.db.SQL(), "cons", "ver_new", []string{id}); err != nil || n != 1 {
			t.Fatalf("attempts at %s: %d, %v", id, n, err)
		}
	}
	if r := f.status("bind"); r == nil || r.State != RedeliveryScheduled {
		t.Fatalf("the other place waits for the held service: %+v", r)
	}

	f.exec(`UPDATE deployments SET state='needs_attention',failure_code='binding_service_down' WHERE id='dep_held'`)
	f.exec(`UPDATE jobs SET state='needs_attention',cause_code='binding_service_down',updated_ms=? WHERE id=?`, f.clk.Now().UnixMilli(), held.ID)
	next := func() time.Time {
		t.Helper()
		all, err := f.s.HeldDeliveries(t.Context(), f.schedules())
		if err != nil || len(all) != 1 || all[0].JobID != held.ID || all[0].ConsumerID != "cons" || all[0].CertificateID != "cert" {
			t.Fatalf("held: %+v, %v", all, err)
		}
		return all[0].Next
	}
	if at := next(); !at.Equal(f.clk.Now().Truncate(time.Millisecond).Add(heldWait)) {
		t.Fatalf("asks again at %v", at)
	}
	f.window(-time.Hour, 10*time.Minute) // closed when it would ask again
	if opens, _, _ := OutsideDeliveryWindow(SystemSchedule(f.consumer()), f.clk.Now().Add(heldWait)); !next().Equal(opens) {
		t.Fatalf("asks again at %v, the window opens %v", next(), opens)
	}
	f.window(-time.Minute, time.Minute)
	if at := next(); !at.IsZero() {
		t.Fatalf("asks again at %v in a window that is too short", at)
	}
	f.exec(`UPDATE policy SET continue_held=0`)
	if all, err := f.s.HeldDeliveries(t.Context(), f.schedules()); err != nil || len(all) != 0 {
		t.Fatalf("turned off: %+v, %v", all, err)
	}
}
