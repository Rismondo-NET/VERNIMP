package app

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"modernc.org/sqlite"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/serverstop"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Admission belongs to one open generation. Never hold its mutex across I/O:
// journal readiness is also called from inside a platform transaction.
type tenantAdmission struct {
	mu       sync.Mutex
	active   int
	closed   bool
	requests map[*tenantRequest]struct{}
}

// fence admits nothing new. What was admitted before goes on.
func (g *tenantAdmission) fence() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
}

func (g *tenantAdmission) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active
}

// cancelRequests ends the admitted requests. Each one leaves by itself.
func (g *tenantAdmission) cancelRequests() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for r := range g.requests {
		r.cancel()
	}
}

func (g *tenantAdmission) enterRequest(r *tenantRequest) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.active++
	if g.requests == nil {
		g.requests = make(map[*tenantRequest]struct{})
	}
	g.requests[r] = struct{}{}
	return true
}

func (g *tenantAdmission) leaveRequest(r *tenantRequest) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active--
	delete(g.requests, r)
}

func (g *tenantAdmission) open() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.closed
}

func (g *tenantAdmission) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.active++
	return true
}

func (g *tenantAdmission) leave() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active--
}

// Do not cancel or wait on a request that might itself need the platform
// writer. A busy generation stays fully usable; the caller must retry later.
func (g *tenantAdmission) closeIdle() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.active != 0 {
		return false
	}
	g.closed = true
	return true
}

// closeWaited is closeIdle for a caller without the platform writer. Agents and
// devices that only wait for something to do end their requests when the tenant
// closes. An agent of an AD CS CA waits nearly all the time, so without this
// there would be hardly a moment without a request.
func (g *tenantAdmission) closeWaited(ctx context.Context) bool {
	g.mu.Lock()
	closed := g.closed
	g.closed = true
	g.mu.Unlock()
	if closed {
		return false
	}
	ctx, cancel := clock.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for g.count() != 0 {
		if clock.Real().Sleep(ctx, 50*time.Millisecond) != nil {
			g.reopen()
			return false
		}
	}
	return true
}

func (g *tenantAdmission) reopen() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = false
}

// A protocol selects a cell only after authentication or a route lookup.
// Keep its admission until ServeHTTP returns, not until context cancellation:
// a disconnected client does not imply the handler has stopped working.
type splitRequestKey struct{}

type tenantRequest struct {
	mu       sync.Mutex
	gate     *tenantAdmission
	cancel   context.CancelFunc
	finished bool
}

func (r *tenantRequest) bind(g *tenantAdmission) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finished {
		return false
	}
	if r.gate != nil {
		return r.gate == g
	}
	if !g.enterRequest(r) {
		return false
	}
	r.gate = g
	return true
}

// closing says that the tenant of the request takes no more of them.
func (r *tenantRequest) closing() bool {
	r.mu.Lock()
	gate := r.gate
	r.mu.Unlock()
	return gate != nil && !gate.open()
}

func (r *tenantRequest) finish() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.finished = true
	if r.gate != nil {
		r.gate.leaveRequest(r)
		r.gate = nil
	}
	r.cancel()
}

func withTenantRequest(r *http.Request) (*http.Request, func()) {
	ctx, cancel := context.WithCancel(r.Context())
	scope := &tenantRequest{cancel: cancel}
	return r.WithContext(serverstop.With(context.WithValue(ctx, splitRequestKey{}, scope), scope.closing)), scope.finish
}

func (a *App) splitRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, finish := withTenantRequest(r)
		defer finish()
		next.ServeHTTP(w, r)
	})
}

// admitPeer admits another tenant than the request's own, for account changes
// that end access in every tenant an account can enter. A tenant that is not
// open is nil: catchUpTenant runs before it opens. One that is being changed at
// this moment is busy instead. The caller releases the admission.
func (a *App) admitPeer(ctx context.Context, id string) (*httpapi.Server, func(), error) {
	for _, child := range a.cells() {
		if string(child.ID) != id {
			continue
		}
		if child.admission.enter() {
			if child.Available() {
				return child.API, child.admission.leave, nil
			}
			child.admission.leave()
			return nil, nil, nil
		}
		// A failed restore keeps its tenant closed until the next start. While
		// one runs, it holds stateChange and may have caught up already.
		if child.stateChange.TryLock() {
			failed := child.chainAlert.Load()
			child.stateChange.Unlock()
			if failed {
				return nil, nil, nil
			}
		}
		t, err := store.GetTenant(ctx, a.Platform.DB.SQL(), id)
		if err != nil {
			return nil, nil, err
		}
		if t.State != "active" {
			continue
		}
		// One that is being suspended serves nobody. It catches up before it
		// opens, also when its suspension is taken back (reopenAfterUndo).
		held, err := store.TenantSuspendingNow(ctx, a.Platform.DB.SQL(), id)
		if err != nil {
			return nil, nil, err
		}
		if !held {
			return nil, nil, authn.ErrTenantBusy
		}
	}
	return nil, nil, nil
}

// Only the edge resolves a cell. Never choose one using a request parameter
// here. The association is by the exact server the edge returned.
func (a *App) admitSession(resolve func(context.Context, string) *httpapi.Server) func(context.Context, string) *httpapi.Server {
	return func(ctx context.Context, id string) *httpapi.Server {
		cell := resolve(ctx, id)
		if cell == nil {
			return nil
		}
		child := a.child(func(b *App) bool { return b.API == cell })
		if child == nil {
			return nil
		}
		if scope, ok := ctx.Value(splitRequestKey{}).(*tenantRequest); ok {
			if !scope.bind(&child.admission) {
				return nil
			}
		} else if !child.admission.open() {
			return nil
		}
		if !child.settled(ctx) {
			return nil
		}
		return cell
	}
}

// settled lets a tenant follow what the platform has committed for it before
// it serves a request or runs a background pass: withdrawn access must not be
// used, and not come back to life with the next sign-in. The caller holds no
// transaction.
func (b *App) settled(ctx context.Context) bool {
	if b.Platform == nil || b.Platform.Auth == nil {
		return true
	}
	if b.Platform.Auth.Owed(string(b.ID)) {
		if err := b.Platform.Auth.SettleTenant(ctx, b.accountDatabase()); err != nil {
			if !errors.Is(err, authn.ErrTenantBusy) && !b.following.wait(err, b.Platform.Auth.Clock.Now()) {
				b.cannotFollow(ctx, err)
			}
			return false
		}
	}
	b.follows(ctx)
	return true
}

// followAlert remembers what the platform alert about a tenant that cannot
// follow says, and since when. After a restart, the start of the tenant closes
// or renews that alert.
type followAlert struct {
	mu     sync.Mutex
	reason string
	at     time.Time

	busy atomic.Int64 // since when something else holds the database, in ms
}

// wait reports whether the failure is only a database that something else has
// held for less than followAlertEvery. The request is refused, but a backup or
// a long write is no fault to report.
func (f *followAlert) wait(err error, now time.Time) bool {
	if !errors.Is(err, store.ErrBusy) {
		f.busy.Store(0)
		return false
	}
	f.busy.CompareAndSwap(0, store.Ms(now))
	return now.Sub(store.T(f.busy.Load())) < followAlertEvery
}

// followAlertEvery is how often a lasting failure is reported again. Each
// request and each background pass tries to follow.
const followAlertEvery = time.Minute

// cannotFollow shows the tenant as closed, like one that did not start. It
// never waits for another request that is reporting the same.
func (b *App) cannotFollow(ctx context.Context, cause error) {
	if !b.following.mu.TryLock() {
		return
	}
	defer b.following.mu.Unlock()
	p, now, reason := b.Platform, b.Platform.Auth.Clock.Now(), followFault(cause)
	if reason == b.following.reason && now.Sub(b.following.at) < followAlertEvery {
		return
	}
	b.Log.Error("the tenant stays closed until it has ended the access that was withdrawn", "error", cause)
	if err := p.Audit.RaiseAlert(context.WithoutCancel(ctx), p.DB.SQL(), "tenant", string(b.ID), cellUnavailable, reason); err != nil {
		b.Log.Error("the alert about the closed tenant could not be saved", "error", err)
		return
	}
	b.following.reason, b.following.at = reason, now
}

func (b *App) follows(ctx context.Context) {
	b.following.busy.Store(0)
	if !b.following.mu.TryLock() {
		return
	}
	defer b.following.mu.Unlock()
	if b.following.reason == "" {
		return
	}
	p := b.Platform
	if err := p.Audit.CloseAlert(context.WithoutCancel(ctx), p.DB.SQL(), "tenant", string(b.ID), cellUnavailable); err != nil {
		b.Log.Error("the alert about the closed tenant could not be closed; the next request tries again", "error", err)
		return
	}
	b.following.reason = ""
}

// followFault says why a tenant cannot follow, for the tenant list.
func followFault(err error) string {
	why := "The log of the service has the cause."
	var fault *sqlite.Error
	if errors.As(err, &fault) {
		switch fault.Code() & 0xff { // SQLite's primary result code
		case 5, 6: // SQLITE_BUSY, SQLITE_LOCKED
			why = "Another operation holds the database."
		case 8: // SQLITE_READONLY
			why = "The database is read-only. Check the file permissions."
		case 10: // SQLITE_IOERR
			why = "The database could not be read or written. Check the storage."
		case 11, 26: // SQLITE_CORRUPT, SQLITE_NOTADB
			why = "The database is damaged. Check the storage."
		case 13: // SQLITE_FULL
			why = "The disk is full. Free space on the server."
		}
	}
	return "The tenant is closed because it could not end access that was taken away. " + why + " VERNIMP tries again every few seconds, and the tenant then opens by itself."
}
