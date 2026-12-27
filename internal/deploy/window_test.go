package deploy

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type windowFixture struct {
	t    *testing.T
	db   *store.DB
	clk  *clock.Fake
	jobs *engine.Engine
	d    *Deployer
	s    subject
}

func (f windowFixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func newWindowFixture(t *testing.T, window func(store.Consumer, time.Time) (time.Time, bool, bool)) windowFixture {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "window.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC))
	f := windowFixture{t: t, db: db, clk: clk, jobs: engine.New(db, clk, audit.New(db, clk), nil)}
	f.d = &Deployer{DB: db, Clock: clk, Jobs: f.jobs}
	if window != nil {
		f.d.DeliveryWindow = func(c store.Consumer, _ []store.Binding, at time.Time) (time.Time, bool, bool) { return window(c, at) }
	}
	q, now := db.SQL(), clk.Now()
	f.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "CA", Environment: store.EnvLab, Created: now}))
	f.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "cert", Name: "web", Names: []string{"web.example.test"}, CAProfileID: "ca", Environment: store.EnvLab, KeyPolicy: "ecdsa-p256", Created: now}))
	f.must(store.CreateVersion(ctx, q, store.Version{ID: "ver", CertificateID: "cert", OrderID: "order", LeafPEM: "-", ChainPEM: "-", KeySecretID: "key", Fingerprint: "f", NotBefore: now, NotAfter: now.Add(time.Hour), Serial: "01", Created: now}))
	f.must(store.CreateConnectionProfile(ctx, q, store.ConnectionProfile{ID: "conn", Name: "gate", Adapter: "a", Host: "192.0.2.10", Port: 443, Environment: store.EnvLab, Created: now}))
	f.must(store.CreateConsumer(ctx, q, store.Consumer{ID: "cons", Name: "gate", Adapter: "a", ConnectionProfileID: "conn", Environment: store.EnvLab, Created: now}))
	f.s.dep = store.Deployment{ID: "dep", VersionID: "ver", ConsumerID: "cons", CertificateID: "cert", State: StatePending, Created: now, Updated: now}
	f.must(store.CreateDeployment(ctx, q, f.s.dep))
	return f
}

func (f *windowFixture) period(from, to time.Duration) {
	f.t.Helper()
	now := f.clk.Now()
	f.must(store.SaveBlackout(f.t.Context(), f.db.SQL(), store.Blackout{ID: "p", Name: "Freeze", Reason: "r", Starts: now.Add(from), Ends: now.Add(to), AllSystems: true, Revision: 1}))
	f.read()
}

func (f *windowFixture) read() {
	f.t.Helper()
	var err error
	f.s.consumer, err = store.GetConsumer(f.t.Context(), f.db.SQL(), "cons")
	f.must(err)
}

func (f windowFixture) submit(key string, params map[string]string) engine.Job {
	f.t.Helper()
	params[ParamDeployment] = "dep"
	job, _, err := f.jobs.Submit(f.t.Context(), engine.JobSpec{Kind: Kind, IdempotencyKey: key, Params: params})
	f.must(err)
	return job
}

// The rule as the service sets it: a period, then the window.
func closedUntil(opens *time.Time) func(store.Consumer, time.Time) (time.Time, bool, bool) {
	return func(c store.Consumer, now time.Time) (time.Time, bool, bool) {
		if p := c.BlackoutAt(now, 0); p != nil {
			return p.Ends, false, true
		}
		return *opens, false, now.Before(*opens)
	}
}

func (f windowFixture) mark(id string) string {
	f.t.Helper()
	j, err := f.jobs.Job(f.t.Context(), id)
	f.must(err)
	return j.Params[ParamScheduled]
}

// starts asks the question of the engine, in its transaction.
func (f windowFixture) starts(id string) error {
	f.t.Helper()
	var wait error
	f.must(f.db.Tx(f.t.Context(), func(tx *sql.Tx) error {
		j, err := engine.JobIn(f.t.Context(), tx, id)
		if err != nil {
			return err
		}
		wait, err = f.d.Starts(f.t.Context(), tx, j)
		return err
	}))
	return wait
}

func (f windowFixture) intent(id string) {
	f.t.Helper()
	_, err := f.db.SQL().ExecContext(f.t.Context(), `INSERT INTO journal(job_id,step,attempt,event,outcome,idempotency_key,detail,at_ms) VALUES(?,'plan',0,'intent','','k','',1)`, id)
	f.must(err)
}

// A delivery that has not started waits for the end of a period, and then for
// the window. Its first intent is the start, no mark: neither holds it then,
// unless somebody continues it for later. One of a person goes at once.
func TestABlackoutHoldsWhatHasNotStarted(t *testing.T) {
	var windowOpens time.Time
	f := newWindowFixture(t, closedUntil(&windowOpens))
	at := f.clk.Now()
	windowOpens = at.Add(50 * time.Hour)
	// The mark that every earlier release writes when it queues a delivery.
	job := f.submit("scheduled", map[string]string{ParamScheduled: "true"}).ID
	later := f.submit("continued", map[string]string{ParamScheduled: StartsInWindow}).ID
	f.intent(later)
	f.period(-time.Hour, 48*time.Hour)
	if err := f.starts(f.submit("person", map[string]string{}).ID); err != nil {
		t.Fatalf("a delivery that a person started: %v", err)
	}
	for _, id := range []string{job, later} {
		err := f.starts(id)
		var wait *engine.Wait
		if !errors.As(err, &wait) || !engine.Yields(err) || !wait.Free || wait.Fresh || cause.Of(err).Code != cause.DeliveryWindowClosed || cause.Of(err).Evidence["blackout"] != "Freeze" || wait.After > windowCheck {
			t.Fatalf("in the period: %v", err)
		}
	}
	// Meanwhile the period ended, but the window is closed.
	f.clk.Set(at.Add(49 * time.Hour))
	if err := f.starts(job); cause.Of(err).Code != cause.DeliveryWindowClosed || cause.Of(err).Evidence["blackout"] != nil {
		t.Fatalf("after the period, before the window: %v", err)
	}
	f.clk.Set(windowOpens)
	for _, id := range []string{job, later} {
		if err := f.starts(id); err != nil || f.mark(id) != ForScheduler {
			t.Fatalf("in the window: %v, the mark %q", err, f.mark(id))
		}
	}
	// The clock was wrong and goes back into the period. Nothing has an intent yet.
	f.clk.StepBack(50 * time.Hour)
	if err := f.starts(job); cause.Of(err).Evidence["blackout"] != "Freeze" {
		t.Fatalf("the clock goes back: %v", err)
	}
	f.intent(job)
	for _, id := range []string{job, later} {
		if err := f.starts(id); err != nil {
			t.Fatalf("a delivery that has started: %v", err)
		}
	}
}

// A place that waits apart goes on with the delivery it comes from.
func TestASeparatedPlaceHasStarted(t *testing.T) {
	f := newWindowFixture(t, closedUntil(new(time.Time)))
	f.period(-time.Hour, 48*time.Hour)
	job := f.submit("apart", map[string]string{ParamScheduled: ForScheduler}).ID
	if f.starts(job) == nil {
		t.Fatal("the delivery is not held")
	}
	_, err := f.db.SQL().ExecContext(t.Context(), `UPDATE deployments SET separated_from='root'`)
	f.must(err)
	if err := f.starts(job); err != nil {
		t.Fatal(err)
	}
}

// An agent that was away takes the first operation of a delivery only when it may
// start. Whatever it takes after that belongs to a delivery that has started.
func TestTheFirstOperationOfAnAgentIsTheStart(t *testing.T) {
	const taken = `INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease) SELECT 'op','key',id,?,'dep','reported','{}',1,'lease' FROM worker_hosts`
	const planned = `INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,endpoints,state) SELECT 'dep','k','b','k','[]','planned' WHERE ?<>''`
	for name, tc := range map[string]struct {
		from, to time.Duration
		mark     string
		before   string
		held     bool
	}{
		"in a period":            {-time.Hour, time.Hour, ForScheduler, "", true},
		"after it":               {-time.Hour, 0, ForScheduler, "", false},
		"it is continued later":  {-time.Hour, time.Hour, StartsInWindow, planned, true},
		"a person started it":    {-time.Hour, time.Hour, "", "", false},
		"the agent took a read":  {-time.Hour, time.Hour, ForScheduler, taken, false},
		"its places are planned": {-time.Hour, time.Hour, ForScheduler, planned, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWindowFixture(t, closedUntil(new(time.Time)))
			_, err := f.db.SQL().ExecContext(t.Context(), `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,connection_id) VALUES('host','agent.example.test','192.0.2.11','lab','f','active',1,x'','conn')`)
			f.must(err)
			f.period(tc.from, tc.to)
			params := map[string]string{}
			if tc.mark != "" {
				params[ParamScheduled] = tc.mark
			}
			job := f.submit("job", params)
			if tc.before != "" {
				_, err := f.db.SQL().ExecContext(t.Context(), tc.before, job.ID)
				f.must(err)
			}
			var wait error
			f.must(f.db.Tx(t.Context(), func(tx *sql.Tx) (err error) {
				wait, err = f.d.AgentWindow(t.Context(), tx, job.ID, workerchan.Operation{Kind: workerchan.PreflightBinding})
				return err
			}))
			if held := cause.Of(wait).Code == cause.DeliveryWindowClosed && engine.Yields(wait); held != tc.held || !tc.held && wait != nil {
				t.Fatalf("held %v, want %v: %v", held, tc.held, wait)
			}
			if mark := f.mark(job.ID); tc.held != (mark == StartsInWindow) || !tc.held && mark != tc.mark {
				t.Fatalf("the delivery then has the mark %q", mark)
			}
		})
	}
}

// The deployer asks the rule with the places of its certificate on the system,
// so that a place with its own window decides when the delivery starts.
func TestTheRuleGetsThePlacesOfTheCertificate(t *testing.T) {
	f := newWindowFixture(t, nil)
	ctx, q, now := t.Context(), f.db.SQL(), f.clk.Now()
	f.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "other", Name: "mail", Names: []string{"mail.example.test"}, CAProfileID: "ca", Environment: store.EnvLab, KeyPolicy: "ecdsa-p256", Created: now}))
	f.must(store.CreateBinding(ctx, q, store.Binding{ID: "site", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert", Kind: "web", Created: now, DeliveryWindow: `{"days":"off"}`}))
	f.must(store.CreateBinding(ctx, q, store.Binding{ID: "mail", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "other", Kind: "smtp", Created: now}))
	f.read()
	var asked []string
	f.d.DeliveryWindow = func(c store.Consumer, places []store.Binding, at time.Time) (time.Time, bool, bool) {
		asked = nil
		for _, p := range places {
			asked = append(asked, p.ID+"="+p.DeliveryWindow)
		}
		// The system is closed; the place of this certificate may be changed at any time.
		own := len(places) == 1 && places[0].DeliveryWindow != ""
		return at.Add(time.Hour), false, !own
	}
	job := f.submit("scheduled", map[string]string{ParamScheduled: ForScheduler}).ID
	if err := f.starts(job); err != nil {
		t.Fatalf("the own window of the place: %v", err)
	}
	if len(asked) != 1 || asked[0] != `site={"days":"off"}` {
		t.Fatalf("the places asked about: %v", asked)
	}
	_, err := q.ExecContext(ctx, `UPDATE bindings SET delivery_window='' WHERE id='site'`)
	f.must(err)
	if err := f.starts(job); err == nil {
		t.Fatal("started although the place follows its closed system again")
	}
}
