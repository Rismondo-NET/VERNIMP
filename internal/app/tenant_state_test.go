package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

func stateCommit(ctx context.Context, a *App, id, from, to string) func() error {
	return func() error {
		return a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
			if err := store.ChangeTenantState(ctx, tx, id, from, to, a.Service.Clock.Now()); err != nil {
				return err
			}
			return a.Platform.Audit.AppendTx(ctx, tx, audit.Event{Actor: "test", Action: "test.state", ObjectType: "tenant", ObjectID: id})
		})
	}
}

func refuseState(t *testing.T, a *App, id, from, to string) {
	t.Helper()
	restart, err := a.changeTenantState(t.Context(), id, from, to, func() error {
		t.Fatal("unsafe state change reached the writer")
		return nil
	})
	if restart || (!errors.Is(err, tenancy.ErrUnavailable) && !errors.Is(err, store.ErrConflict)) {
		t.Fatal("expected a closed transition")
	}
}

func TestTenantStateRestart(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const id = "cell-001"
	for _, intermediate := range []bool{false, true} {
		s, opt := splitSite(t, 2)
		a, err := New(ctx, s.cfg, opt)
		splitCheck(t, err)
		child := a.splitCells[1]
		checkClosed := func() {
			t.Helper()
			if a.API.SessionCell(ctx, id) != nil || a.API.SessionCell(ctx, "cell-000") == nil {
				t.Fatal("wrong tenant routing")
			}
			if child.Available() || child.enterBackground(t.Context()) {
				t.Fatal("stopped generation admitted background work")
			}
			if ok, err := child.Engine.CanRun(ctx); ok || err != nil {
				t.Fatal("stopped generation admitted engine work")
			}
			splitCheck(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
				if a.Platform.Audit.MatchesTenant(ctx, tx, id, child.DB, child.Audit) {
					t.Fatal("stopped journal still admitted a session")
				}
				return nil
			}))
		}
		restart, err := a.tenantTransition(ctx, id, "active", "suspended", func() error {
			checkClosed() // before the platform transaction
			if a.lifecycle(id).TryLock() {
				t.Fatal("another change could start meanwhile")
			}
			return stateCommit(ctx, a, id, "active", "suspended")()
		})
		splitCheck(t, err)
		if restart {
			t.Fatal("suspension deferred")
		}
		checkClosed()
		if intermediate {
			splitCheck(t, a.Close())
			a, err = New(ctx, s.cfg, opt)
			splitCheck(t, err)
			if len(a.splitCells) != 1 || a.API.SessionCell(ctx, id) != nil {
				t.Fatal("suspended generation opened at startup")
			}
		}
		restart, err = a.changeTenantState(ctx, id, "suspended", "active", stateCommit(ctx, a, id, "suspended", "active"))
		splitCheck(t, err)
		if restart || a.API.SessionCell(ctx, id) != nil || a.API.SessionCell(ctx, "cell-000") == nil {
			t.Fatal("reactivation bypassed the opening checks or blocked a peer")
		}
		if !intermediate {
			checkClosed()
		}
		splitCheck(t, a.Close())
		a, err = New(ctx, s.cfg, opt)
		splitCheck(t, err)
		if len(a.splitCells) != 2 || a.API.SessionCell(ctx, id) == nil || a.API.SessionCell(ctx, "cell-000") == nil {
			t.Fatal("fresh generation not available after restart")
		}
		splitCheck(t, a.Close())
	}
}

func TestTenantStateAdmissions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 3)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	const id = "cell-001"
	b := a.splitCells[1]
	if !b.enterBackground(t.Context()) {
		t.Fatal("active scheduler refused")
	}
	refuseState(t, a, id, "active", "suspended")
	b.admission.leave()
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	var saved context.Context
	h := a.splitRequest(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		saved = context.WithoutCancel(r.Context())
		if a.API.SessionCell(r.Context(), id) != b.API || a.API.SessionCell(r.Context(), id) != b.API || a.API.SessionCell(r.Context(), "cell-002") != nil {
			t.Fatal("incorrect request binding")
		}
		cancel()
		refuseState(t, a, id, "active", "suspended")
		_, err := a.changeTenantState(ctx, "cell-002", "active", "suspended", stateCommit(ctx, a, "cell-002", "active", "suspended"))
		splitCheck(t, err)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil).WithContext(request))
	if a.API.SessionCell(saved, id) != nil || a.API.SessionCell(ctx, id) != b.API {
		t.Fatal("finished request reused or live cell blocked")
	}
	_, err = a.changeTenantState(ctx, id, "active", "suspended", stateCommit(ctx, a, id, "active", "suspended"))
	splitCheck(t, err)
}

func TestTenantStateHTTPHooks(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	combined := newInitializedSite(t).open()
	defer func() { splitCheck(t, combined.Close()) }()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	const id = "cell-001"
	child := a.splitCells[1]
	for _, other := range []*App{combined, child} {
		if other.API.SplitRequest != nil || other.API.TenantTransition != nil {
			t.Fatal("platform hooks installed outside the split root")
		}
	}
	wrap, transition := a.API.SplitRequest, a.API.TenantTransition
	if wrap == nil || transition == nil {
		t.Fatal("missing split root hooks")
	}
	// Select a synthetic cell inside each real listener wrapper, independently
	// of route authentication. The writer cannot run until ServeHTTP returns.
	var saved context.Context
	a.API.SplitRequest = func(next http.Handler) http.Handler {
		return wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			saved = context.WithoutCancel(r.Context())
			if a.API.SessionCell(r.Context(), id) != child.API {
				t.Fatal("listener did not admit the selected cell")
			}
			next.ServeHTTP(w, r)
			restart, err := transition(ctx, id, "active", "suspended", func() error {
				t.Fatal("listener still holds the cell")
				return nil
			})
			if restart || err != store.ErrConflict {
				t.Fatal("busy cell was not a precommit conflict")
			}
		}))
	}
	for _, h := range []http.Handler{a.API.Handler(), a.API.WorkerHandler()} {
		saved = nil
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil).WithContext(ctx))
		if saved == nil || a.API.SessionCell(saved, id) != nil {
			t.Fatal("missing or reusable listener scope")
		}
	}
	restart, err := transition(ctx, id, "active", "suspended", stateCommit(ctx, a, id, "active", "suspended"))
	if restart || err != nil {
		t.Fatal("listener did not release the cell")
	}
}

type stateResponseConn struct {
	net.Conn
	onWrite func()
}

func (c stateResponseConn) Write(p []byte) (int, error) {
	c.onWrite()
	return len(p), nil
}

func TestTenantStatePlainPKI(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	const id, ca = "cell-001", "ca_000000000000000000000001"
	splitCheck(t, store.CreateTenantRoute(ctx, a.Platform.DB.SQL(), store.TenantRoute{
		Kind: "issuing_ca", TenantID: id, Digest: sha256.Sum256([]byte(ca)), Created: s.clk.Now(),
	}))
	// Even the not-found response for an unpublished generation must hold
	// the selected cell through Write, after plainPKI cancelled its timeout.
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	wrote := false
	conn := stateResponseConn{server, func() {
		wrote = true
		refuseState(t, a, id, "active", "suspended")
	}}
	c := sniffConn{Conn: conn, l: &httpRedirector{
		match: func(host string) (string, bool) { return host, true }, pki: a.plainPKI,
	}}
	c.answer([]byte("GET /pki/" + ca + "-g1.crt HTTP/1.1\r\nHost: test.invalid\r\n\r\n"))
	if !wrote {
		t.Fatal("no PKI response")
	}
	_, err = a.changeTenantState(ctx, id, "active", "suspended", stateCommit(ctx, a, id, "active", "suspended"))
	splitCheck(t, err)
}

func TestTenantStateGenerationChange(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	const id = "cell-001"
	child := a.splitCells[1]
	before, err := store.GetTenant(ctx, a.Platform.DB.SQL(), id)
	splitCheck(t, err)
	restart, err := a.API.TenantTransition(ctx, id, "active", "suspended", func() error {
		return a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
			return store.PublishTenantGeneration(ctx, tx, id, before.Generation, before.Generation+1, before.SchemaVersion)
		})
	})
	if restart || err != tenancy.ErrUnavailable || child.admission.open() || a.API.SessionCell(ctx, "cell-000") == nil {
		t.Fatal("unexpected read-back reopened a stale generation or stopped a peer")
	}
	refuseState(t, a, id, "active", "suspended")
}

func TestTenantStateTransitionErrors(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	const id = "cell-001"
	transition := a.API.TenantTransition
	if restart, err := transition(ctx, id, "active", "suspended", nil); restart || err != store.ErrConflict {
		t.Fatal("accepted missing writer")
	}
	if restart, err := transition(ctx, id, "active", "deleting", func() error {
		t.Fatal("unsupported transition reached the writer")
		return nil
	}); restart || err != store.ErrConflict {
		t.Fatal("invalid transition was not a conflict")
	}
	for _, outcome := range []string{"unchanged", "rollback", "lost response"} {
		calls := 0
		restart, err := transition(ctx, id, "active", "suspended", func() error {
			calls++
			switch outcome {
			case "unchanged":
				return nil
			case "lost response":
				splitCheck(t, stateCommit(ctx, a, id, "active", "suspended")())
			}
			return tenancy.ErrUnavailable
		})
		if calls != 1 || restart || err != tenancy.ErrUnavailable || (a.API.SessionCell(ctx, id) == nil) != (outcome == "lost response") {
			t.Fatalf("incorrect adapter outcome: %s", outcome)
		}
	}
}

func TestTenantStateConcurrentLookup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	const id = "cell-001"
	child := a.splitCells[1]
	// Pause a request after its check of Available, but before the resolved
	// pointer returns to the edge. Closing admission must win that race.
	checked, resume, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	available := child.Available
	var first sync.Once
	child.Available = func() bool {
		ok := available()
		pause := false
		first.Do(func() { pause = true })
		if pause {
			close(checked)
			<-resume
		}
		return ok
	}
	var admitted bool
	h := a.splitRequest(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		admitted = a.API.SessionCell(r.Context(), id) != nil
	}))
	go func() {
		defer close(finished)
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil).WithContext(ctx))
	}()
	select {
	case <-checked:
	case <-finished:
		t.Fatal("request never checked availability")
	}
	_, err = a.changeTenantState(ctx, id, "active", "suspended", stateCommit(ctx, a, id, "active", "suspended"))
	close(resume)
	<-finished
	splitCheck(t, err)
	if admitted || a.API.SessionCell(ctx, "cell-000") == nil {
		t.Fatal("stale resolution admitted or peer blocked")
	}
}

func TestTenantStateOutcomes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	const id = "cell-001"
	failed := errors.New("test write failed")
	for _, committed := range []bool{false, true} {
		restart, err := a.changeTenantState(ctx, id, "active", "suspended", func() error {
			if committed {
				splitCheck(t, stateCommit(ctx, a, id, "active", "suspended")())
			}
			return failed
		})
		if restart || !errors.Is(err, failed) || (a.API.SessionCell(ctx, id) == nil) != committed {
			t.Fatal("failed response confused with rollback")
		}
	}
	_, err = a.changeTenantState(ctx, id, "suspended", "active", func() error { return nil })
	if !errors.Is(err, tenancy.ErrUnavailable) || a.API.SessionCell(ctx, id) != nil {
		t.Fatal("accepted a successful response without a durable change")
	}
}

func TestTenantStateRefusals(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	const id = "cell-001"
	b := a.splitCells[1]
	for _, bad := range []string{"", "combined", "cell-000", "unknown"} {
		refuseState(t, a, bad, "active", "suspended")
	}
	refuseState(t, b, id, "active", "suspended")
	refuseState(t, a, id, "suspended", "active")
	refuseState(t, a, id, "active", "deleting")
	a.chainAlert.Store(true)
	refuseState(t, a, id, "active", "suspended")
	a.chainAlert.Store(false)
	splitCheck(t, store.ChangeTenantState(ctx, a.Platform.DB.SQL(), id, "active", "suspended", s.clk.Now()))
	refuseState(t, a, id, "suspended", "active") // no proof of a prior drain
	splitCheck(t, store.ChangeTenantState(ctx, a.Platform.DB.SQL(), id, "suspended", "active", s.clk.Now()))
	// A tenant whose own history does not verify can still be suspended.
	b.chainAlert.Store(true)
	_, err = a.changeTenantState(ctx, id, "active", "suspended", stateCommit(ctx, a, id, "active", "suspended"))
	splitCheck(t, err)
}

func TestTenantStateDurableWork(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	const id = "cell-001"
	b := a.splitCells[1]
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := b.DB.SQL().ExecContext(ctx, query, args...)
		splitCheck(t, err)
	}
	exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr) VALUES('h','test','192.0.2.1','staging','test','active',1,x'')`)
	exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('j','test','test','host','h','succeeded',1,1,1)`)
	exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,state,operation,offered_ms) VALUES('op','key','h','j','leased','{}',1)`)
	exec(`UPDATE worker_operations SET state='unknown'`)
	exec(`INSERT INTO worker_agent_updates(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms) VALUES('u','h','test','test','test','test',0,'downloaded',1,1)`)
	exec(`INSERT INTO notification_channels(id,name,kind,settings) VALUES('c','test','test','{}')`)
	exec(`INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms) VALUES('n','c','test','test','event','{}','test','sending',1,1)`)
	exec(`INSERT INTO steps(job_id,seq,name,state,idempotency_key) VALUES('j',0,'test','unknown','test')`)
	exec(`UPDATE jobs SET state='running'`)
	states := func(db *store.DB) (s string) {
		t.Helper()
		splitCheck(t, db.SQL().QueryRowContext(ctx, `SELECT (SELECT state FROM jobs)||' '||(SELECT state FROM steps)||' '||(SELECT state FROM worker_operations)||' '||
			(SELECT state FROM worker_agent_updates)||' '||(SELECT state FROM notification_outbox)`).Scan(&s))
		return s
	}
	before := states(b.DB)
	// An outcome nobody knows does not hold a suspension up, and a suspension
	// does not turn it into anything else.
	_, err = a.changeTenantState(ctx, id, "active", "suspended", stateCommit(ctx, a, id, "active", "suspended"))
	splitCheck(t, err)
	a.TenantsPass(ctx)
	row, err := store.GetTenant(ctx, a.Platform.DB.SQL(), id)
	splitCheck(t, err)
	if a.child(withID(id)) != nil {
		t.Fatal("a suspended tenant kept its database open")
	}
	splitCheck(t, a.readClosedTenant(ctx, row, func(db *store.DB) error {
		if after := states(db); after != before {
			t.Fatalf("the suspension changed the durable work: %s, then %s", before, after)
		}
		return nil
	}))
}

type tenantStateJob struct {
	started chan struct{}
	done    chan struct{}
}

func (j tenantStateJob) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "local", Do: func(context.Context, engine.Job) error {
		close(j.started)
		<-j.done
		return nil
	}}}
}

func (tenantStateJob) Gate(context.Context, engine.Job, string) error { return nil }
func (tenantStateJob) Rejected(context.Context, engine.Job, string, *remote.Error) error {
	return nil
}
func (tenantStateJob) Finished(context.Context, engine.Job, string, error) error { return nil }
func (tenantStateJob) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error) {
	return nil, nil
}

func TestTenantStateEngine(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	const id = "cell-001"
	b := a.splitCells[1]
	job := tenantStateJob{make(chan struct{}), make(chan struct{})}
	b.Engine.Register("local", job)
	_, _, err = b.Engine.Submit(ctx, engine.JobSpec{Kind: "local", IdempotencyKey: "test"})
	splitCheck(t, err)
	func() {
		defer close(job.done)
		n, err := b.Engine.Tick(ctx)
		splitCheck(t, err)
		if n != 1 {
			t.Fatal("local job not started")
		}
		eventually(t, "local job", func() bool {
			select {
			case <-job.started:
				return true
			default:
				return false
			}
		})
		refuseState(t, a, id, "active", "suspended")
	}()
	b.Engine.Wait()
	_, err = a.changeTenantState(ctx, id, "active", "suspended", stateCommit(ctx, a, id, "active", "suspended"))
	splitCheck(t, err)
}
