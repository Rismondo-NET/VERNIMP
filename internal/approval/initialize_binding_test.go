package approval

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

var (
	servedFP = strings.Repeat("a", 64)
	targetFP = strings.Repeat("b", 64)
	otherFP  = strings.Repeat("c", 64)
)

var ldapsParams = map[string]string{"dc_fqdn": "dc01.lab.example.test"}

// fakePreflights stands in for the worker channel's explicit preflights.
type fakePreflights struct {
	mu   sync.Mutex
	byID map[string]PreflightEvidence
}

func (p *fakePreflights) Preflight(_ context.Context, _ store.Querier, id string) (PreflightEvidence, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byID[id]
	if !ok {
		return PreflightEvidence{}, ErrNoPreflight
	}
	e.Params = maps.Clone(e.Params)
	return e, nil
}

type initFixture struct {
	t          *testing.T
	ctx        context.Context
	db         *store.DB
	clk        *clock.Fake
	service    *Service
	preflights *fakePreflights
	ops        int
}

// newInitFixture stores, all in the lab: a certificate with a valid version
// and a version that is the served leaf, a consumer on a device managed by an
// active, delivering worker host, an LDAPS binding of that certificate on that
// consumer, and decoys around them.
func newInitFixture(t *testing.T) *initFixture {
	t.Helper()
	ctx := t.Context()
	// A copy of the migrated empty schema: these cases test admission, not
	// migrations, and a fresh migration per case dominates the race suite.
	path := filepath.Join(t.TempDir(), "init.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	pf := &fakePreflights{byID: map[string]PreflightEvidence{}}
	f := &initFixture{t: t, ctx: ctx, db: db, clk: clk, preflights: pf,
		service: &Service{DB: db, Clock: clk, Audit: audit.New(db, clk), Preflights: pf}}
	q := db.SQL()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []store.User{
		{ID: "admin", Username: "admin", Role: string(authz.Admin)},
		{ID: "operator", Username: "operator", Role: string(authz.Operator)},
		{ID: "scoped", Username: "scoped", Role: string(authz.Scoped)},
		{ID: "gone", Username: "gone", Role: string(authz.Admin), Disabled: true},
	} {
		u.Created = clk.Now()
		must(store.CreateUser(ctx, q, u))
	}
	must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "Lab CA", DirectoryURL: "https://ca.example.test/directory",
		Environment: store.EnvLab, Created: clk.Now()}))
	for _, id := range []string{"cert", "cert2"} {
		must(store.CreateCertificate(ctx, q, store.Certificate{ID: id, Name: id, Names: []string{"dc01.lab.example.test"}, CAProfileID: "ca",
			Environment: store.EnvLab, KeyPolicy: "ecdsa-p256", Created: clk.Now()}))
	}
	for _, id := range []string{"conn", "conn2"} {
		must(store.CreateConnectionProfile(ctx, q, store.ConnectionProfile{ID: id, Name: id, Adapter: "hostagent", Host: id + ".lab.example.test",
			Port: 443, Environment: store.EnvLab, Created: clk.Now()}))
	}
	must(store.CreateConsumer(ctx, q, store.Consumer{ID: "cons", Name: "DC01", Adapter: "hostagent", ConnectionProfileID: "conn", Environment: store.EnvLab, Created: clk.Now()}))
	must(store.CreateConsumer(ctx, q, store.Consumer{ID: "cons2", Name: "DC02", Adapter: "hostagent", ConnectionProfileID: "conn2", Environment: store.EnvLab, Created: clk.Now()}))
	must(store.CreateBinding(ctx, q, store.Binding{ID: "bind", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert", Kind: "ldaps", Params: ldapsParams, Created: clk.Now()}))
	must(store.CreateBinding(ctx, q, store.Binding{ID: "bind_rdgw", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert", Kind: "rdgw", Created: clk.Now()}))
	must(store.CreateBinding(ctx, q, store.Binding{ID: "bind_other", ConsumerID: "cons2", ConnectionProfileID: "conn2", CertificateID: "cert", Kind: "ldaps",
		Params: map[string]string{"dc_fqdn": "dc02.lab.example.test"}, Created: clk.Now()}))
	for _, h := range []struct{ id, conn string }{{"host", "conn"}, {"host2", "conn2"}} {
		_, err := q.ExecContext(ctx, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,connection_id,mode,expires_ms) VALUES(?,?,?,?,?,'active',?,?,?,'deliver',?)`,
			h.id, h.id, "192.0.2.10", store.EnvLab, otherFP, store.Ms(clk.Now()), []byte{1}, h.conn, store.Ms(clk.Now().Add(365*24*time.Hour)))
		must(err)
	}
	for _, v := range []struct {
		id, cert, fp string
		notAfter     time.Time
	}{
		{"ver", "cert", targetFP, clk.Now().Add(90 * 24 * time.Hour)},
		{"ver_served", "cert", servedFP, clk.Now().Add(60 * 24 * time.Hour)},
		{"ver_cert2", "cert2", otherFP, clk.Now().Add(90 * 24 * time.Hour)},
		{"ver_expired", "cert", strings.Repeat("d", 64), clk.Now().Add(-time.Minute)},
	} {
		must(store.CreateVersion(ctx, q, store.Version{ID: v.id, CertificateID: v.cert, OrderID: "order_" + v.id, LeafPEM: "-", ChainPEM: "-",
			KeySecretID: "key", Fingerprint: v.fp, NotBefore: clk.Now().Add(-time.Hour), NotAfter: v.notAfter, Serial: "01", Created: clk.Now()}))
	}
	return f
}

// preflight records an explicit preflight of the LDAPS place on the host, as
// the worker channel would report it, and returns its ID.
func (f *initFixture) preflight(e PreflightEvidence) string {
	f.t.Helper()
	f.ops++
	id := fmt.Sprintf("wop_%04d", f.ops)
	if e.HostID == "" {
		e.HostID = "host"
	}
	if e.Kind == "" {
		e.Kind = "ldaps"
	}
	if e.Params == nil {
		e.Params = maps.Clone(ldapsParams)
	}
	if e.ObservedAt.IsZero() {
		e.ObservedAt = f.clk.Now()
	}
	f.preflights.mu.Lock()
	f.preflights.byID[id] = e
	f.preflights.mu.Unlock()
	return id
}

// nothingServed: a preflight that positively established that nothing is
// served or selectable, evaluated for the version "ver".
func (f *initFixture) nothingServed() string {
	return f.preflight(PreflightEvidence{Target: targetFP, Mode: InitializeFirstActivation})
}

// served: a preflight that established that the served leaf can be adopted.
func (f *initFixture) served() string {
	return f.preflight(PreflightEvidence{Target: servedFP, Mode: InitializeAdoptServed, Baseline: servedFP})
}

func (f *initFixture) supersede(id string) {
	f.preflights.mu.Lock()
	defer f.preflights.mu.Unlock()
	e := f.preflights.byID[id]
	e.Superseded = true
	f.preflights.byID[id] = e
}

func (f *initFixture) confirmedAt(at time.Time) context.Context {
	return WithConfirmation(f.ctx, authn.Confirmation{Method: "password", At: at}, func(context.Context, store.Querier) error { return nil })
}

func (f *initFixture) confirmed() context.Context { return f.confirmedAt(f.clk.Now()) }

func firstActivation(obs string) Scope {
	return InitializeBindingScope("cert", "ver", "cons", "host", "bind",
		BindingInitialization{Observation: obs, Mode: InitializeFirstActivation, Target: targetFP})
}

func adoption(obs string) Scope {
	return InitializeBindingScope("cert", "ver_served", "cons", "host", "bind",
		BindingInitialization{Observation: obs, Mode: InitializeAdoptServed, Baseline: servedFP, Target: servedFP})
}

func (f *initFixture) give(sc Scope) (Approval, error) {
	return f.service.CreateInitializeBinding(f.confirmed(), "admin", "first LDAPS setup", 0, sc)
}

// admit admits the scope for job and records the job as queued, in one
// transaction, as the console does.
func (f *initFixture) admit(sc Scope, job string) (string, error) {
	var id string
	err := f.db.Tx(f.ctx, func(tx *sql.Tx) error {
		var err error
		if id, err = f.service.Admit(f.ctx, tx, sc, "admin", job); err != nil {
			return err
		}
		_, err = tx.ExecContext(f.ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms)
			VALUES(?,'deploy',?,'certificate','cert','queued','{"action":"initialize_binding"}',0,0,0)`, job, job)
		return err
	})
	return id, err
}

func (f *initFixture) jobState(job, state string) {
	f.t.Helper()
	f.exec(`UPDATE jobs SET state=? WHERE id=?`, state, job)
}

func initJob(id, approvalID string) engine.Job {
	return engine.Job{ID: id, Params: map[string]string{"action": ActionInitializeBinding}, ApprovalID: approvalID}
}

func parked(err error) bool {
	var p *engine.Parked
	return errors.As(err, &p)
}

func (f *initFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.SQL().ExecContext(f.ctx, query, args...); err != nil {
		f.t.Fatal(err)
	}
}

// deliver records a delivery by job to a place on consumer "cons" in the given
// state of its binding row, updated now. job "" is a delivery without a job.
func (f *initFixture) deliver(deployment, job, binding, params, state string) {
	f.t.Helper()
	f.exec(`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,job_id,created_ms,updated_ms) VALUES(?,'ver','cons','cert',?,?,?)`,
		deployment, job, store.Ms(f.clk.Now()), store.Ms(f.clk.Now()))
	f.exec(`INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state) VALUES(?,'k',?,'ldaps',?,?)`, deployment, binding, params, state)
}

const ldapsParamsJSON = `{"dc_fqdn":"dc01.lab.example.test"}`

// manage records that this server selects a certificate in the binding,
// from a delivery made before any preflight.
func (f *initFixture) manage(binding, job string) {
	f.t.Helper()
	f.clk.Advance(-time.Minute)
	f.deliver("dep_"+binding+"_"+job, job, binding, ldapsParamsJSON, store.BindVerified)
	f.clk.Advance(time.Minute)
}

func TestInitializeBindingFirstActivationIsApprovedSpentOnceAndGated(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	obs := f.nothingServed()
	sc := firstActivation(obs)
	n, err := f.service.Need(f.ctx, f.db.SQL(), sc)
	if err != nil || n.Production || n.Required != "single_use" || n.Covered() {
		t.Fatalf("a lab first setup must need its own single-use approval: %+v, %v", n, err)
	}
	a, err := f.give(sc)
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind != SingleUse || a.Action != ActionInitializeBinding || len(a.Objects) != 6 || !slices.Equal(a.Objects, sc.Named()) {
		t.Fatalf("approval does not name the six objects: %+v", a.Objects)
	}
	n, err = f.service.Need(f.ctx, f.db.SQL(), sc)
	if err != nil || n.Covering == nil || n.Covering.ID != a.ID {
		t.Fatalf("the approval must cover its own scope: %+v, %v", n, err)
	}
	id, err := f.admit(sc, "job_init")
	if err != nil || id != a.ID {
		t.Fatalf("admission = %q, %v", id, err)
	}
	// Replay: the same scope cannot be admitted again: the place is held by
	// the admitted job, and the approval is spent.
	if _, err := f.admit(sc, "job_again"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a second first setup was admitted: %v", err)
	}
	if got, err := f.service.Check(f.ctx, f.db.SQL(), initJob("job_init", a.ID), sc); err != nil || got != a.ID {
		t.Fatalf("the admitted job must run under its approval: %q, %v", got, err)
	}
	// Another job cannot run on the approval spent for this one.
	if _, err := f.service.Check(f.ctx, f.db.SQL(), initJob("job_again", a.ID), sc); !parked(err) {
		t.Fatalf("another job ran on a spent approval: %v", err)
	}
	// The job's own work supersedes the preflight and plans and selects in the
	// place; the job still resumes under its approval.
	f.supersede(obs)
	f.deliver("dep_own", "job_init", "bind", ldapsParamsJSON, store.BindWriting)
	if got, err := f.service.Check(f.ctx, f.db.SQL(), initJob("job_init", a.ID), sc); err != nil || got != a.ID {
		t.Fatalf("the running job must keep its approval after its own work: %q, %v", got, err)
	}
	f.clk.Advance(RetryWindow + time.Minute)
	if _, err := f.service.CheckRetry(f.ctx, f.db.SQL(), initJob("job_init", a.ID), sc); !parked(err) {
		t.Fatalf("a retry after the window ran on the old approval: %v", err)
	}
}

func TestInitializeBindingAdoptsExactlyTheServedBaseline(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	sc := adoption(f.served())
	a, err := f.give(sc)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := f.admit(sc, "job_adopt"); err != nil || id != a.ID {
		t.Fatalf("admission = %q, %v", id, err)
	}
	// The same preflight under the other intent is another approval.
	other := firstActivation(sc.Initialization.Observation)
	if a.names(other) {
		t.Fatal("an adoption approval names a first activation")
	}
	// The approval selects exactly the served baseline, over itself.
	init := sc.Initialization
	if init.Pins() != servedFP || !init.Selects(servedFP, servedFP) || init.Selects(servedFP, "") || init.Selects(targetFP, servedFP) {
		t.Fatal("an adoption selects something other than its baseline")
	}
}

// An adoption that names another version than the leaf it pins is refused in
// this release, even with evidence that says so: the first setup's deployment
// would show that version as delivered. The shape itself never selects that
// version either.
func TestInitializeBindingAdoptionNeverSelectsItsStagedVersion(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	init := BindingInitialization{Observation: f.preflight(PreflightEvidence{Target: targetFP, Mode: InitializeAdoptServed, Baseline: servedFP}),
		Mode: InitializeAdoptServed, Baseline: servedFP, Target: targetFP}
	sc := InitializeBindingScope("cert", "ver", "cons", "host", "bind", init)
	if _, err := f.give(sc); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an adoption naming another version was approved: %v", err)
	}
	if init.Pins() != servedFP || !init.Selects(servedFP, servedFP) {
		t.Fatal("the adoption does not pin its baseline")
	}
	for _, w := range [][2]string{{targetFP, servedFP}, {targetFP, ""}, {targetFP, targetFP}, {servedFP, ""}, {otherFP, servedFP}} {
		if init.Selects(w[0], w[1]) {
			t.Fatalf("the adoption allows selecting %s over %q", w[0][:4], w[1])
		}
	}
	activation := BindingInitialization{Observation: "wop_0001", Mode: InitializeFirstActivation, Target: targetFP}
	if activation.Pins() != targetFP || !activation.Selects(targetFP, "") || activation.Selects(targetFP, servedFP) || activation.Selects(servedFP, "") {
		t.Fatal("a first activation selects something other than its target over nothing")
	}
	if (BindingInitialization{Mode: InitializeAdoptServed, Baseline: servedFP}).Selects(servedFP, servedFP) {
		t.Fatal("an incomplete initialization allows a selection")
	}
}

func TestInitializeBindingRefusesWhatIsNotOneConsistentFirstSetup(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		setup func(f *initFixture) Scope
		want  error
	}{
		{"missing version", func(f *initFixture) Scope { sc := firstActivation(f.nothingServed()); sc.Version = ""; return sc }, ErrInvalid},
		{"missing consumer", func(f *initFixture) Scope { sc := firstActivation(f.nothingServed()); sc.Consumer = ""; return sc }, ErrInvalid},
		{"missing host", func(f *initFixture) Scope { sc := firstActivation(f.nothingServed()); sc.WorkerHost = ""; return sc }, ErrInvalid},
		{"missing binding", func(f *initFixture) Scope { sc := firstActivation(f.nothingServed()); sc.Bindings = nil; return sc }, ErrInvalid},
		{"missing preflight", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			sc.Initialization = BindingInitialization{}
			return sc
		}, ErrInvalid},
		{"an additional binding", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			sc.Bindings = append(sc.Bindings, "bind_rdgw")
			return sc
		}, ErrInvalid},
		{"another action", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			sc.Action = ActionDeliver
			return sc
		}, ErrInvalid},
		{"a binding of another consumer", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			sc.Bindings = []string{"bind_other"}
			return sc
		}, ErrInvalid},
		{"the consumer of another device", func(f *initFixture) Scope { sc := firstActivation(f.nothingServed()); sc.Consumer = "cons2"; return sc }, ErrInvalid},
		{"a host that does not manage the device", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			sc.WorkerHost = "host2"
			return sc
		}, ErrInvalid},
		{"a version of another certificate", func(f *initFixture) Scope {
			sc := firstActivation(f.preflight(PreflightEvidence{Target: otherFP, Mode: InitializeFirstActivation}))
			sc.Version, sc.Initialization.Target = "ver_cert2", otherFP
			return sc
		}, ErrInvalid},
		{"a target that is not the version", func(f *initFixture) Scope {
			sc := firstActivation(f.preflight(PreflightEvidence{Target: otherFP, Mode: InitializeFirstActivation}))
			sc.Initialization.Target = otherFP
			return sc
		}, ErrInvalid},
		{"an expired version", func(f *initFixture) Scope {
			fp := strings.Repeat("d", 64)
			sc := firstActivation(f.preflight(PreflightEvidence{Target: fp, Mode: InitializeFirstActivation}))
			sc.Version, sc.Initialization.Target = "ver_expired", fp
			return sc
		}, ErrUnavailable},
		{"a preflight on another host", func(f *initFixture) Scope {
			return firstActivation(f.preflight(PreflightEvidence{HostID: "host2", Target: targetFP, Mode: InitializeFirstActivation}))
		}, ErrInvalid},
		{"a preflight of another place", func(f *initFixture) Scope {
			return firstActivation(f.preflight(PreflightEvidence{Params: map[string]string{"dc_fqdn": "dc09.lab.example.test"}, Target: targetFP, Mode: InitializeFirstActivation}))
		}, ErrInvalid},
		{"a preflight of another kind of place", func(f *initFixture) Scope {
			return firstActivation(f.preflight(PreflightEvidence{Kind: "rdgw", Target: targetFP, Mode: InitializeFirstActivation}))
		}, ErrInvalid},
		{"a preflight of another target", func(f *initFixture) Scope {
			return firstActivation(f.preflight(PreflightEvidence{Target: otherFP, Mode: InitializeFirstActivation}))
		}, ErrInvalid},
		{"a preflight that only looked", func(f *initFixture) Scope {
			return firstActivation(f.preflight(PreflightEvidence{Mode: InitializeFirstActivation}))
		}, ErrInvalid},
		{"a generic read or an inventory, which is no explicit preflight", func(f *initFixture) Scope { return firstActivation("wop_read_binding") }, ErrInvalid},
		{"a preflight that established nothing", func(f *initFixture) Scope {
			return firstActivation(f.preflight(PreflightEvidence{Target: targetFP}))
		}, ErrInvalid},
		{"first activation where a certificate is served", func(f *initFixture) Scope {
			return firstActivation(f.preflight(PreflightEvidence{Target: targetFP, Mode: InitializeAdoptServed, Baseline: servedFP}))
		}, ErrInvalid},
		{"adoption where nothing is served", func(f *initFixture) Scope {
			return adoption(f.preflight(PreflightEvidence{Target: servedFP, Mode: InitializeFirstActivation}))
		}, ErrInvalid},
		{"adoption of another baseline", func(f *initFixture) Scope {
			return adoption(f.preflight(PreflightEvidence{Target: servedFP, Mode: InitializeAdoptServed, Baseline: otherFP}))
		}, ErrInvalid},
		{"adoption without a baseline", func(f *initFixture) Scope {
			sc := adoption(f.served())
			sc.Initialization.Baseline = ""
			return sc
		}, ErrInvalid},
		{"adoption whose preflight evaluated another version", func(f *initFixture) Scope {
			sc := adoption(f.served())
			sc.Version, sc.Initialization.Target = "ver", targetFP
			return sc
		}, ErrInvalid},
		{"an unknown mode", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			sc.Initialization.Mode = "replace"
			return sc
		}, ErrInvalid},
		{"a superseded preflight", func(f *initFixture) Scope {
			obs := f.nothingServed()
			f.supersede(obs)
			return firstActivation(obs)
		}, ErrUnavailable},
		{"an old preflight", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			f.clk.Advance(InitializeObservationMaxAge + time.Second)
			return sc
		}, ErrUnavailable},
		{"a preflight from the future", func(f *initFixture) Scope {
			return firstActivation(f.preflight(PreflightEvidence{Target: targetFP, Mode: InitializeFirstActivation, ObservedAt: f.clk.Now().Add(time.Second)}))
		}, ErrUnavailable},
		{"a preflight from before a restore", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			f.clk.Advance(time.Second)
			if err := f.service.Audit.Append(f.ctx, audit.Event{Actor: "system:restore", Action: "backup.restored", ObjectType: "instance", ObjectID: "i"}); err != nil {
				f.t.Fatal(err)
			}
			return sc
		}, ErrUnavailable},
		{"a place that is already managed", func(f *initFixture) Scope {
			f.manage("bind", "")
			return firstActivation(f.nothingServed())
		}, ErrUnavailable},
		{"a recreated binding of a managed place", func(f *initFixture) Scope {
			f.manage("bind_removed", "")
			return firstActivation(f.nothingServed())
		}, ErrUnavailable},
		{"a place planned by an unfinished job", func(f *initFixture) Scope {
			f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('job_other','deploy','job_other','certificate','cert','needs_attention',0,0,0)`)
			f.clk.Advance(-time.Minute)
			f.deliver("dep_planned", "job_other", "bind", ldapsParamsJSON, store.BindPlanned)
			f.clk.Advance(time.Minute)
			return firstActivation(f.nothingServed())
		}, ErrUnavailable},
		{"a rollback of the place after the preflight", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			f.deliver("dep_rolled_back", "", "bind", ldapsParamsJSON, store.BindRestored)
			return sc
		}, ErrUnavailable},
		{"a host that is not active", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			f.exec(`UPDATE worker_hosts SET state='revoked' WHERE id='host'`)
			return sc
		}, ErrUnavailable},
		{"a host whose identity expired", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			f.exec(`UPDATE worker_hosts SET expires_ms=? WHERE id='host'`, store.Ms(f.clk.Now()))
			return sc
		}, ErrUnavailable},
		{"an inspect-only host", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			f.exec(`UPDATE worker_hosts SET mode='inspect' WHERE id='host'`)
			return sc
		}, ErrUnavailable},
		{"a suspended host", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			f.exec(`UPDATE worker_hosts SET suspension_reason='restored' WHERE id='host'`)
			return sc
		}, ErrUnavailable},
		{"an adoption request in no configured environment", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			f.exec(`UPDATE worker_hosts SET state='pending',enrollment_method='adoption',environment='production',environment_unassigned=1 WHERE id='host'`)
			return sc
		}, ErrUnavailable},
		{"a server without preflight evidence", func(f *initFixture) Scope {
			sc := firstActivation(f.nothingServed())
			f.service.Preflights = nil
			return sc
		}, ErrPreflightEvidenceUnavailable},
		{"an adoption on a server without preflight evidence", func(f *initFixture) Scope {
			sc := adoption(f.served())
			f.service.Preflights = nil
			return sc
		}, ErrPreflightEvidenceUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newInitFixture(t)
			if strings.Contains(c.name, "recreated") {
				// The binding of a managed place was removed and paired again.
				f.exec(`DELETE FROM bindings WHERE id='bind'`)
				if err := store.CreateBinding(f.ctx, f.db.SQL(), store.Binding{ID: "bind", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert",
					Kind: "ldaps", Params: ldapsParams, Created: f.clk.Now()}); err != nil {
					t.Fatal(err)
				}
			}
			sc := c.setup(f)
			if _, err := f.give(sc); !errors.Is(err, c.want) {
				t.Fatalf("approval given or refused for the wrong reason: %v, want %v", err, c.want)
			}
			if err := f.service.CheckInitializeBinding(f.ctx, f.db.SQL(), "admin", "", 0, sc); !errors.Is(err, c.want) {
				t.Fatalf("the dry run disagrees: %v", err)
			}
			// The age of the preflight is checked when the approval is given only.
			if _, err := f.service.Need(f.ctx, f.db.SQL(), sc); err == nil && sc.Action == ActionInitializeBinding && c.name != "an old preflight" {
				t.Fatal("a preview accepted the scope")
			}
			var n int
			if err := f.db.SQL().QueryRowContext(f.ctx, `SELECT COUNT(*) FROM approvals`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("%d approvals stored (%v)", n, err)
			}
		})
	}
}

func TestInitializeBindingApprovalNeedsAFreshConsoleAdministrator(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	sc := firstActivation(f.nothingServed())
	if _, err := f.service.CreateInitializeBinding(f.ctx, "admin", "", 0, sc); !errors.Is(err, ErrInvalid) {
		t.Fatalf("given without a confirmation: %v", err)
	}
	for _, method := range []string{"session_login", "password"} {
		reused := WithConfirmation(f.ctx, authn.Confirmation{Method: method, At: f.clk.Now(), Reused: true}, func(context.Context, store.Querier) error { return nil })
		if _, err := f.service.CreateInitializeBinding(reused, "admin", "", 0, sc); !errors.Is(err, ErrInvalid) {
			t.Fatalf("given on a %s confirmation reused from the session: %v", method, err)
		}
	}
	unchecked := WithConfirmation(f.ctx, authn.Confirmation{Method: "password", At: f.clk.Now()}, nil)
	if _, err := f.service.CreateInitializeBinding(unchecked, "admin", "", 0, sc); !errors.Is(err, ErrInvalid) {
		t.Fatalf("given on a confirmation without its session check: %v", err)
	}
	for name, at := range map[string]time.Time{
		"too old":     f.clk.Now().Add(-InitializeConfirmationMaxAge - time.Millisecond),
		"from later":  f.clk.Now().Add(time.Millisecond),
		"much older":  f.clk.Now().Add(-authn.RecentConfirmationLifetime),
		"in the year": f.clk.Now().Add(365 * 24 * time.Hour),
	} {
		if _, err := f.service.CreateInitializeBinding(f.confirmedAt(at), "admin", "", 0, sc); !errors.Is(err, ErrInvalid) {
			t.Fatalf("given on a confirmation %s: %v", name, err)
		}
	}
	// The confirmation's own check (the approver's session) runs in the
	// transaction and refuses there.
	revoked := WithConfirmation(f.ctx, authn.Confirmation{Method: "password", At: f.clk.Now()}, func(context.Context, store.Querier) error { return authz.ErrRole })
	if _, err := f.service.CreateInitializeBinding(revoked, "admin", "", 0, sc); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("given although the session check refused: %v", err)
	}
	for _, actor := range []string{"operator", "scoped", "nobody"} {
		if _, err := f.service.CreateInitializeBinding(f.confirmed(), actor, "", 0, sc); !errors.Is(err, authz.ErrRole) {
			t.Fatalf("%s gave the approval: %v", actor, err)
		}
	}
	if _, err := f.service.CreateInitializeBinding(f.confirmed(), "gone", "", 0, sc); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a disabled administrator gave the approval: %v", err)
	}
	mcp := WithMCPToken(f.confirmed(), "token", string(authz.Admin))
	if _, err := f.service.CreateInitializeBinding(mcp, "admin", "", 0, sc); !errors.Is(err, ErrInitializeBindingMCP) {
		t.Fatalf("given over MCP: %v", err)
	}
	portal := WithPortalGrant(f.confirmed(), "request", "approval")
	if _, err := f.service.CreateInitializeBinding(portal, "admin", "", 0, sc); !errors.Is(err, ErrInitializeBindingMCP) {
		t.Fatalf("given in a portal grant: %v", err)
	}
	if _, err := f.service.CreateInitializeBinding(f.confirmed(), "admin", "", MaxSingleUseTTL+time.Minute, sc); !errors.Is(err, ErrInvalid) {
		t.Fatalf("given for longer than a single-use approval lives: %v", err)
	}
	if _, err := f.service.CreateInitializeBinding(f.confirmed(), "admin", strings.Repeat("x", 501), 0, sc); !errors.Is(err, ErrInvalid) {
		t.Fatalf("given with an overlong reason: %v", err)
	}
	if RuleFor(ActionInitializeBinding) != (ConfirmationRule{Fresh: true}) {
		t.Fatal("the console must ask for a fresh confirmation")
	}
	var n int
	if err := f.db.SQL().QueryRowContext(f.ctx, `SELECT COUNT(*) FROM approvals`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d approvals stored by refused requests (%v)", n, err)
	}
	// A confirmation made within the bound is accepted.
	a, err := f.service.CreateInitializeBinding(f.confirmedAt(f.clk.Now().Add(-InitializeConfirmationMaxAge)), "admin", "", 0, sc)
	if err != nil {
		t.Fatal(err)
	}
	// One unspent approval per place.
	if _, err := f.give(sc); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "revoke it first") {
		t.Fatalf("a second approval for the same place: %v", err)
	}
	// Neither a preview nor an admission over MCP or in a portal grant.
	if _, err := f.service.Need(mcp, f.db.SQL(), sc); !errors.Is(err, ErrInitializeBindingMCP) {
		t.Fatalf("MCP preview: %v", err)
	}
	preview := sc
	preview.MCPPreview = true
	if _, err := f.service.Need(f.ctx, f.db.SQL(), preview); !errors.Is(err, ErrInitializeBindingMCP) {
		t.Fatalf("MCP console preview: %v", err)
	}
	err = f.db.Tx(mcp, func(tx *sql.Tx) error {
		_, err := f.service.Admit(mcp, tx, sc, "admin", "job_mcp")
		return err
	})
	if !errors.Is(err, ErrInitializeBindingMCP) {
		t.Fatalf("MCP admission: %v", err)
	}
	if got, _ := f.service.Get(f.ctx, f.db.SQL(), a.ID); got.State != StateActive {
		t.Fatalf("the approval was spent by a refused admission: %s", got.State)
	}
}

func TestGenericApprovalsNeitherCreateNorCoverAFirstSetup(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('inspect','worker_inspection','inspect','worker_host','host','succeeded',0,0,0)`)
	sc := firstActivation(f.nothingServed())
	// The generic route cannot create one, nor name the preflight object.
	if _, err := f.service.Create(f.confirmed(), "admin", CreateInput{Kind: SingleUse, Action: ActionInitializeBinding, Objects: sc.Named()}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("generic create of a first setup: %v", err)
	}
	if _, err := f.service.Create(f.ctx, "admin", CreateInput{Kind: SingleUse, Action: ActionPair,
		Objects: []Ref{{"certificate", "cert"}, {"consumer", "cons"}, sc.Initialization.Ref()}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a preflight named in another approval: %v", err)
	}
	if _, err := f.service.Create(f.ctx, "admin", CreateInput{Kind: Standing, CertificateID: "cert", BindingIDs: []string{"bind"},
		Actions: []string{ActionInitializeBinding}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a standing approval allowing a first setup: %v", err)
	}
	// What other actions approve does not cover it.
	given := []CreateInput{
		{Kind: Standing, CertificateID: "cert", BindingIDs: []string{"bind"}, Actions: []string{ActionDeliver, ActionRenew, ActionRetry}},
		{Kind: SingleUse, Action: ActionDeliver, Objects: []Ref{{"certificate", "cert"}, {"consumer", "cons"}}},
		{Kind: SingleUse, Action: ActionPair, Objects: []Ref{{"certificate", "cert"}, {"consumer", "cons"}, {"worker_host", "host"}, PairRef("ldaps", ldapsParams)}},
		{Kind: SingleUse, Action: ActionConfirmWorker, Objects: []Ref{{"worker_host", "host"}}},
		{Kind: SingleUse, Action: ActionEnableWorkerDelivery, Objects: []Ref{{"worker_host", "host"}}},
		{Kind: SingleUse, Action: ActionRetry, Objects: []Ref{{"job", "inspect"}}},
	}
	for _, in := range given {
		if _, err := f.service.Create(f.ctx, "admin", in); err != nil {
			t.Fatalf("%s %s: %v", in.Kind, in.Action, err)
		}
	}
	n, err := f.service.Need(f.ctx, f.db.SQL(), sc)
	if err != nil || n.Covered() {
		t.Fatalf("another approval covers a first setup: %+v, %v", n.Covering, err)
	}
	var required *RequiredError
	if _, err := f.admit(sc, "job_init"); !errors.As(err, &required) {
		t.Fatalf("admitted without its own approval: %v", err)
	}
	// A retry approval for the job of a first setup does not cover its retry.
	retry := Scope{Action: ActionRetry, Job: "inspect", JobAction: ActionInitializeBinding}
	for _, a := range mustActive(t, f) {
		if a.names(retry) {
			t.Fatalf("retry approval %s names the retry of a first setup", a.ID)
		}
	}
	// A job of a first setup never runs on a spent approval of another action.
	var deliver Approval
	for _, a := range mustActive(t, f) {
		if a.Action == ActionDeliver {
			deliver = a
		}
	}
	f.exec(`UPDATE approvals SET state='used',used_ms=?,used_by='job_init' WHERE id=?`, store.Ms(f.clk.Now()), deliver.ID)
	if _, err := f.service.Check(f.ctx, f.db.SQL(), initJob("job_init", deliver.ID), sc); !parked(err) {
		t.Fatalf("a first setup ran on a delivery approval: %v", err)
	}
}

func mustActive(t *testing.T, f *initFixture) []Approval {
	t.Helper()
	list, err := f.service.active(f.ctx, f.db.SQL())
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestFirstSetupApprovalAllowsNothingElse(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	f.exec(`UPDATE consumers SET environment='production' WHERE id='cons'`)
	sc := firstActivation(f.nothingServed())
	a, err := f.give(sc)
	if err != nil {
		t.Fatal(err)
	}
	others := []Scope{
		{Action: ActionDeliver, Certificate: "cert", Consumer: "cons", Bindings: []string{"bind"}},
		{Action: ActionPair, Certificate: "cert", Consumer: "cons", WorkerHost: "host", ForcePair: true, PairKind: "ldaps", PairParams: ldapsParams},
		{Action: ActionConfirmWorker, WorkerHost: "host", RequireSingleUse: true},
		{Action: ActionEnableWorkerDelivery, WorkerHost: "host", RequireSingleUse: true},
		{Action: ActionImportOnly, Certificate: "cert", Consumer: "cons"},
		{Action: ActionRetry, Job: "job_init", JobAction: ActionInitializeBinding, Certificate: "cert", Consumer: "cons"},
	}
	for _, other := range others {
		n, err := f.service.Need(f.ctx, f.db.SQL(), other)
		if err != nil {
			t.Fatalf("%s: %v", other.Action, err)
		}
		if n.Covering != nil && n.Covering.ID == a.ID {
			t.Fatalf("the first setup approval covers %s", other.Action)
		}
	}
	if _, err := f.admit(sc, "job_init"); err != nil {
		t.Fatal(err)
	}
	// A delivery job carrying the spent approval does not run on it.
	deliverJob := engine.Job{ID: "job_init", Params: map[string]string{"action": ActionDeliver}, ApprovalID: a.ID}
	if _, err := f.service.Check(f.ctx, f.db.SQL(), deliverJob, Scope{Certificate: "cert", Consumer: "cons", Bindings: []string{"bind"}}); !parked(err) {
		t.Fatalf("a delivery ran on the first setup approval: %v", err)
	}
}

// The approval is required in every environment; production is flagged when
// any involved object is production, including the device of the binding.
func TestFirstSetupIsGatedInEveryEnvironment(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name       string
		change     string
		production string
	}{
		{"lab", ``, ""},
		{"staging", `UPDATE consumers SET environment='staging' WHERE id='cons'`, ""},
		{"production host", `UPDATE worker_hosts SET environment='production' WHERE id='host'`, "worker host host"},
		{"production consumer", `UPDATE consumers SET environment='production' WHERE id='cons'`, "consumer cons"},
		{"production certificate", `UPDATE certificates SET environment='production' WHERE id='cert'`, "certificate cert"},
		{"production device", `UPDATE connection_profiles SET environment='production' WHERE id='conn'`, "connection profile conn"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newInitFixture(t)
			if c.change != "" {
				f.exec(c.change)
			}
			sc := adoption(f.served())
			n, err := f.service.Need(f.ctx, f.db.SQL(), sc)
			if err != nil {
				t.Fatal(err)
			}
			if n.Required != "single_use" || n.Covered() || n.Production != (c.production != "") {
				t.Fatalf("need: %+v", n)
			}
			if c.production != "" && (!slices.Contains(n.ProductionObjects, c.production) || !strings.Contains(n.Message, "production")) {
				t.Fatalf("production objects %v, message %q", n.ProductionObjects, n.Message)
			}
			var required *RequiredError
			if _, err := f.admit(sc, "job_none"); !errors.As(err, &required) {
				t.Fatalf("admitted without approval: %v", err)
			}
			if _, err := f.service.Check(f.ctx, f.db.SQL(), initJob("job_none", ""), sc); !parked(err) {
				t.Fatalf("ran without its approval: %v", err)
			}
			a, err := f.give(sc)
			if err != nil {
				t.Fatal(err)
			}
			if id, err := f.admit(sc, "job_init"); err != nil || id != a.ID {
				t.Fatalf("admission = %q, %v", id, err)
			}
			if got, err := f.service.Check(f.ctx, f.db.SQL(), initJob("job_init", a.ID), sc); err != nil || got != a.ID {
				t.Fatalf("gate = %q, %v", got, err)
			}
		})
	}
}

func TestFirstSetupAdmissionRechecksTheState(t *testing.T) {
	t.Parallel()
	for _, change := range []struct {
		name string
		do   func(f *initFixture, obs string)
	}{
		{"a newer preflight or write", func(f *initFixture, obs string) { f.supersede(obs) }},
		{"the place became managed", func(f *initFixture, _ string) { f.deliver("dep_x", "", "bind", ldapsParamsJSON, store.BindVerified) }},
		{"the place was rolled back", func(f *initFixture, _ string) { f.deliver("dep_x", "", "bind", ldapsParamsJSON, store.BindRestored) }},
		{"the binding was paired with another certificate", func(f *initFixture, _ string) { f.exec(`UPDATE bindings SET certificate_id='cert2' WHERE id='bind'`) }},
		{"the host was revoked", func(f *initFixture, _ string) { f.exec(`UPDATE worker_hosts SET state='revoked' WHERE id='host'`) }},
		{"the host went back to inspection", func(f *initFixture, _ string) { f.exec(`UPDATE worker_hosts SET mode='inspect' WHERE id='host'`) }},
		{"the server was restored", func(f *initFixture, _ string) {
			f.clk.Advance(time.Second)
			if err := f.service.Audit.Append(f.ctx, audit.Event{Actor: "system:restore", Action: "backup.restored", ObjectType: "instance", ObjectID: "i"}); err != nil {
				f.t.Fatal(err)
			}
		}},
	} {
		t.Run(change.name, func(t *testing.T) {
			f := newInitFixture(t)
			obs := f.nothingServed()
			sc := firstActivation(obs)
			a, err := f.give(sc)
			if err != nil {
				t.Fatal(err)
			}
			change.do(f, obs)
			if _, err := f.admit(sc, "job_init"); !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrUnavailable) {
				t.Fatalf("admitted after %s: %v", change.name, err)
			}
			if got, _ := f.service.Get(f.ctx, f.db.SQL(), a.ID); got.State != StateActive {
				t.Fatalf("the approval was spent by a refused admission: %s", got.State)
			}
		})
	}
}

// After admission the job's own work changes the place; the gate still
// refuses what another job, a restore or a changed pairing did.
func TestFirstSetupRunGateResumesItsOwnJobOnly(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		do   func(f *initFixture)
	}{
		{"another job selects in the place", func(f *initFixture) { f.deliver("dep_other", "job_other", "bind", ldapsParamsJSON, store.BindBound) }},
		{"another job plans the place", func(f *initFixture) {
			f.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('job_other','deploy','job_other','certificate','cert','queued',0,0,0)`)
			f.deliver("dep_other", "job_other", "bind", ldapsParamsJSON, store.BindPlanned)
		}},
		{"another delivery rolled the place back", func(f *initFixture) { f.deliver("dep_other", "", "bind", ldapsParamsJSON, store.BindRestored) }},
		{"the binding was re-paired", func(f *initFixture) { f.exec(`UPDATE bindings SET certificate_id='cert2' WHERE id='bind'`) }},
		{"the host went back to inspection", func(f *initFixture) { f.exec(`UPDATE worker_hosts SET mode='inspect' WHERE id='host'`) }},
		{"the server was restored", func(f *initFixture) {
			f.clk.Advance(time.Second)
			if err := f.service.Audit.Append(f.ctx, audit.Event{Actor: "system:restore", Action: "backup.restored", ObjectType: "instance", ObjectID: "i"}); err != nil {
				f.t.Fatal(err)
			}
		}},
		{"the evidence source is gone", func(f *initFixture) { f.service.Preflights = nil }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newInitFixture(t)
			obs := f.nothingServed()
			sc := firstActivation(obs)
			a, err := f.give(sc)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.admit(sc, "job_init"); err != nil {
				t.Fatal(err)
			}
			f.clk.Advance(time.Minute)
			// Its own work: the preflight is superseded and its delivery selects.
			f.supersede(obs)
			f.deliver("dep_own", "job_init", "bind", ldapsParamsJSON, store.BindVerified)
			if got, err := f.service.Check(f.ctx, f.db.SQL(), initJob("job_init", a.ID), sc); err != nil || got != a.ID {
				t.Fatalf("the job's own work stopped it: %q, %v", got, err)
			}
			c.do(f)
			if _, err := f.service.Check(f.ctx, f.db.SQL(), initJob("job_init", a.ID), sc); !parked(err) {
				t.Fatalf("ran after %s: %v", c.name, err)
			}
		})
	}
}

// Only one first setup holds a place: an approval spent by a job that has not
// finished counts, so does its place under a recreated binding, and a finished
// job releases it.
func TestCompetingFirstSetupsOfOnePlace(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	sc := firstActivation(f.nothingServed())
	a, err := f.give(sc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.admit(sc, "job_first"); err != nil {
		t.Fatal(err)
	}
	// The first job has not planned anything yet; a fresh, unsuperseded
	// preflight of the same place does not let a second setup in.
	f.clk.Advance(time.Minute)
	second := firstActivation(f.nothingServed())
	for _, state := range []string{"queued", "running", "needs_attention"} {
		f.jobState("job_first", state)
		if _, err := f.give(second); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), a.ID) {
			t.Fatalf("a second approval while the first job is %s: %v", state, err)
		}
		if _, err := f.service.Need(f.ctx, f.db.SQL(), second); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("a second preview while the first job is %s: %v", state, err)
		}
	}
	// The same place under a binding removed and paired again.
	f.exec(`DELETE FROM bindings WHERE id='bind'`)
	if err := store.CreateBinding(f.ctx, f.db.SQL(), store.Binding{ID: "bind_new", ConsumerID: "cons", ConnectionProfileID: "conn", CertificateID: "cert",
		Kind: "ldaps", Params: ldapsParams, Created: f.clk.Now()}); err != nil {
		t.Fatal(err)
	}
	recreated := InitializeBindingScope("cert", "ver", "cons", "host", "bind_new", second.Initialization)
	if _, err := f.give(recreated); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), a.ID) {
		t.Fatalf("a recreated binding of a held place: %v", err)
	}
	// Without the evidence source the removed binding's place cannot be
	// resolved: it counts as this place.
	f.service.Preflights = nil
	if err := f.service.checkPlaceReservations(f.ctx, f.db.SQL(), "bind_new", place{"conn", "ldaps", ldapsParams}, initializationCreate, ""); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("an unresolvable held place was released: %v", err)
	}
	f.service.Preflights = f.preflights
	// A finished job releases the place.
	for _, state := range []string{"failed", "cancelled"} {
		f.jobState("job_first", state)
		f.clk.Advance(time.Second)
		ok := InitializeBindingScope("cert", "ver", "cons", "host", "bind_new", BindingInitialization{Observation: f.nothingServed(), Mode: InitializeFirstActivation, Target: targetFP})
		if err := f.service.CheckInitializeBinding(f.ctx, f.db.SQL(), "admin", "", 0, ok); err != nil {
			t.Fatalf("a %s first job still holds the place: %v", state, err)
		}
	}
	// A successful one leaves the place managed.
	f.jobState("job_first", "succeeded")
	f.deliver("dep_first", "job_first", "bind", ldapsParamsJSON, store.BindVerified)
	f.clk.Advance(time.Second)
	after := InitializeBindingScope("cert", "ver", "cons", "host", "bind_new", BindingInitialization{Observation: f.nothingServed(), Mode: InitializeFirstActivation, Target: targetFP})
	if _, err := f.give(after); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "already managed") {
		t.Fatalf("a first setup of a place managed under its old binding: %v", err)
	}
}

func TestSimultaneousFirstSetupsOfOnePlace(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	sc := firstActivation(f.nothingServed())
	const n = 8
	var wg sync.WaitGroup
	results := make([]error, n)
	for i := range n {
		wg.Go(func() {
			_, results[i] = f.give(sc)
		})
	}
	wg.Wait()
	var given []error
	for _, err := range results {
		if err == nil {
			given = append(given, err)
		} else if !errors.Is(err, ErrInvalid) {
			t.Fatalf("a competing approval failed for another reason: %v", err)
		}
	}
	if len(given) != 1 {
		t.Fatalf("%d approvals given for one place", len(given))
	}
	// Competing admissions: one job wins; the others are refused and record
	// nothing.
	admitted := make([]error, n)
	for i := range n {
		wg.Go(func() {
			_, admitted[i] = f.admit(sc, fmt.Sprintf("job_%d", i))
		})
	}
	wg.Wait()
	wins := 0
	for _, err := range admitted {
		if err == nil {
			wins++
		}
	}
	var jobs int
	if err := f.db.SQL().QueryRowContext(f.ctx, `SELECT COUNT(*) FROM jobs`).Scan(&jobs); err != nil {
		t.Fatal(err)
	}
	if wins != 1 || jobs != 1 {
		t.Fatalf("%d admissions and %d jobs for one place: %v", wins, jobs, admitted)
	}
}

// What the first setup adds does not weaken ordinary delivery: a managed
// place with a proven baseline is still rotated under the standing grant that
// covers it, while a first setup of it is refused.
func TestOrdinaryRotationOfAManagedPlaceIsUnchanged(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	f.manage("bind", "")
	standing, err := f.service.Create(f.ctx, "admin", CreateInput{Kind: Standing, CertificateID: "cert", BindingIDs: []string{"bind"},
		Actions: []string{ActionDeliver, ActionRenew}})
	if err != nil {
		t.Fatal(err)
	}
	deliver := Scope{Action: ActionDeliver, Certificate: "cert", Consumer: "cons", Bindings: []string{"bind"}, RequireSingleUse: false}
	before, err := f.service.Need(f.ctx, f.db.SQL(), deliver)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.give(firstActivation(f.nothingServed())); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a first setup of a managed place: %v", err)
	}
	after, err := f.service.Need(f.ctx, f.db.SQL(), deliver)
	if err != nil {
		t.Fatal(err)
	}
	if before.Required != after.Required || (before.Covering == nil) != (after.Covering == nil) ||
		(after.Covering != nil && after.Covering.ID != standing.ID) {
		t.Fatalf("ordinary delivery changed: before %+v, after %+v", before, after)
	}
}

func TestAdoptionEnvironmentOnlyStandsInForAnUnassignedHost(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	f.exec(`UPDATE worker_hosts SET environment='production' WHERE id='host'`)
	confirm := Scope{Action: ActionConfirmWorker, WorkerHost: "host", AdoptionEnvironment: store.EnvLab, RequireSingleUse: true}
	// An assigned production host stays production, whatever a caller passes.
	if _, err := ProductionObjects(f.ctx, f.db.SQL(), confirm); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an assigned host took a chosen environment: %v", err)
	}
	if _, err := f.service.Need(f.ctx, f.db.SQL(), confirm); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a preview took a chosen environment for an assigned host: %v", err)
	}
	for _, env := range []string{"", store.EnvProduction} {
		same := confirm
		same.AdoptionEnvironment = env
		if prod, err := ProductionObjects(f.ctx, f.db.SQL(), same); err != nil || !slices.Equal(prod, []string{"worker host host"}) {
			t.Fatalf("assigned production host with %q: %v, %v", env, prod, err)
		}
	}
	// The confirmation stores the choice before it admits, in one transaction:
	// a host just assigned to exactly the chosen environment keeps it.
	f.exec(`UPDATE worker_hosts SET environment='lab' WHERE id='host'`)
	if prod, err := ProductionObjects(f.ctx, f.db.SQL(), confirm); err != nil || len(prod) != 0 {
		t.Fatalf("a host just assigned to the lab: %v, %v", prod, err)
	}
	for _, env := range []string{store.EnvStaging, store.EnvProduction} {
		other := confirm
		other.AdoptionEnvironment = env
		if _, err := ProductionObjects(f.ctx, f.db.SQL(), other); !errors.Is(err, ErrInvalid) {
			t.Fatalf("an assigned lab host took %s: %v", env, err)
		}
	}
	f.exec(`UPDATE worker_hosts SET environment='production' WHERE id='host'`)
	// Only on confirm_worker, and only a known environment.
	for _, sc := range []Scope{
		{Action: ActionEnableWorkerDelivery, WorkerHost: "host", AdoptionEnvironment: store.EnvLab},
		{Action: ActionInitializeBinding, WorkerHost: "host", AdoptionEnvironment: store.EnvLab},
		{Action: ActionConfirmWorker, AdoptionEnvironment: store.EnvLab},
	} {
		if _, err := ProductionObjects(f.ctx, f.db.SQL(), sc); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s took a chosen environment: %v", sc.Action, err)
		}
	}
	// A host still requesting adoption from no configured environment: its
	// stored environment is a placeholder, and the choice decides.
	f.exec(`UPDATE worker_hosts SET state='pending',enrollment_method='adoption',environment_unassigned=1 WHERE id='host'`)
	for env, want := range map[string][]string{store.EnvLab: nil, store.EnvStaging: nil, store.EnvProduction: {"worker host host"}} {
		sc := confirm
		sc.AdoptionEnvironment = env
		if prod, err := ProductionObjects(f.ctx, f.db.SQL(), sc); err != nil || !slices.Equal(prod, want) {
			t.Fatalf("unassigned host adopted into %s: %v, %v", env, prod, err)
		}
	}
	bad := confirm
	bad.AdoptionEnvironment = "nowhere"
	if _, err := ProductionObjects(f.ctx, f.db.SQL(), bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an unknown environment: %v", err)
	}
	n, err := f.service.Need(f.ctx, f.db.SQL(), confirm)
	if err != nil || n.Required != "single_use" || n.Production {
		t.Fatalf("unassigned adoption into the lab: %+v, %v", n, err)
	}
}

func TestParseBindingInitializationIsStrict(t *testing.T) {
	t.Parallel()
	good := BindingInitialization{Observation: "wop_0001", Mode: InitializeAdoptServed, Baseline: servedFP, Target: servedFP}
	if got, ok := ParseBindingInitialization(good.Ref().ID); !ok || got != good {
		t.Fatalf("canonical form refused: %v", ok)
	}
	for _, other := range []BindingInitialization{
		{Observation: "wop_0001", Mode: InitializeFirstActivation, Target: targetFP},
		{Observation: "wop_0001", Mode: InitializeAdoptServed, Baseline: servedFP, Target: targetFP},
	} {
		if got, ok := ParseBindingInitialization(other.Ref().ID); !ok || got != other {
			t.Fatalf("canonical %s refused", other.Mode)
		}
	}
	for _, id := range []string{
		``,
		`{}`,
		`{"observation":"wop_0001","mode":"adopt_served","baseline":"` + servedFP + `","target":"` + servedFP + `","extra":1}`,
		`{"mode":"adopt_served","observation":"wop_0001","baseline":"` + servedFP + `","target":"` + servedFP + `"}`,
		`{"observation":"wop_0001","mode":"adopt_served","baseline":"` + strings.ToUpper(servedFP) + `","target":"` + strings.ToUpper(servedFP) + `"}`,
		`{"observation":"WOP 1","mode":"first_activation","baseline":"","target":"` + targetFP + `"}`,
		`{"observation":"wop_0001","mode":"first_activation","baseline":"` + servedFP + `","target":"` + targetFP + `"}`,
		good.Ref().ID + ` {}`,
	} {
		if _, ok := ParseBindingInitialization(id); ok {
			t.Fatalf("accepted %q", id)
		}
	}
}

// CreateInitializeBindingTx gives the approval in the caller's transaction and
// spends it there: until the caller commits, nobody else sees it, and a
// rollback leaves neither the approval nor an audit row of it.
func TestAnInitializationApprovalGivenInATransactionIsGoneWithItsRollback(t *testing.T) {
	t.Parallel()
	f := newInitFixture(t)
	sc := firstActivation(f.nothingServed())
	auditRows := func() int {
		var n int
		if err := f.db.SQL().QueryRowContext(f.ctx, `SELECT COUNT(*) FROM audit_log`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := auditRows()
	rollback := errors.New("synthetic failure before commit")
	var given Approval
	err := f.db.Tx(f.ctx, func(tx *sql.Tx) error {
		var err error
		if given, err = f.service.CreateInitializeBindingTx(f.confirmed(), tx, "admin", "first LDAPS setup", 0, sc); err != nil {
			return err
		}
		if used, err := f.service.Admit(f.ctx, tx, sc, "admin", "job_tx"); err != nil || used != given.ID {
			t.Fatalf("admitted under %q, want %s: %v", used, given.ID, err)
		}
		var actions []string
		rows, err := tx.QueryContext(f.ctx, `SELECT action FROM audit_log WHERE object_id=? ORDER BY seq`, given.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a string
			if err := rows.Scan(&a); err != nil {
				return err
			}
			actions = append(actions, a)
		}
		if strings.Join(actions, ",") != "approval.created,approval.used" {
			t.Fatalf("audit in the transaction: %v", actions)
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("transaction: %v", err)
	}
	if _, err := f.service.Get(f.ctx, f.db.SQL(), given.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the approval outlived its rollback: %v", err)
	}
	if n := auditRows(); n != before {
		t.Fatalf("%d audit rows after the rollback, want %d", n, before)
	}
	if v, err := f.service.Audit.Verify(f.ctx); err != nil || !v.OK {
		t.Fatalf("audit chain after the rollback: %+v, %v", v, err)
	}
	// Every refusal of the separate method holds here too.
	err = f.db.Tx(f.ctx, func(tx *sql.Tx) error {
		_, err := f.service.CreateInitializeBindingTx(f.ctx, tx, "admin", "", 0, sc)
		return err
	})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("given in a transaction without a fresh confirmation: %v", err)
	}
	if _, err := f.service.CreateInitializeBindingTx(f.confirmed(), nil, "admin", "", 0, sc); err == nil {
		t.Fatal("given without a transaction")
	}
	// The place is free again.
	if _, err := f.give(sc); err != nil {
		t.Fatal(err)
	}
}
