package app

import (
	"context"
	"net/http"
	"sync"

	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
)

// Admission belongs to one open generation. Never hold its mutex across I/O:
// journal readiness is also called from inside a platform transaction.
type tenantAdmission struct {
	mu     sync.Mutex
	active int
	closed bool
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
	if !g.enter() {
		return false
	}
	r.gate = g
	return true
}

func (r *tenantRequest) finish() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.finished = true
	if r.gate != nil {
		r.gate.leave()
		r.gate = nil
	}
}

func withTenantRequest(r *http.Request) (*http.Request, func()) {
	scope := new(tenantRequest)
	return r.WithContext(context.WithValue(r.Context(), splitRequestKey{}, scope)), scope.finish
}

func (a *App) splitRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, finish := withTenantRequest(r)
		defer finish()
		next.ServeHTTP(w, r)
	})
}

// Only the edge resolves a cell. Never choose one using a request parameter
// here. The immutable association is by the exact server the edge returned.
func (a *App) admitSession(resolve func(context.Context, string) *httpapi.Server) func(context.Context, string) *httpapi.Server {
	gates := make(map[*httpapi.Server]*tenantAdmission, len(a.splitCells))
	for _, child := range a.splitCells {
		gates[child.API] = &child.admission
	}
	return func(ctx context.Context, id string) *httpapi.Server {
		cell := resolve(ctx, id)
		g := gates[cell]
		if g == nil {
			return nil
		}
		if scope, ok := ctx.Value(splitRequestKey{}).(*tenantRequest); ok {
			if !scope.bind(g) {
				return nil
			}
		} else if !g.open() {
			return nil
		}
		return cell
	}
}
