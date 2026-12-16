package app

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func TestUpdatePendingRefusesRenewalDeliveryNotificationsAndWorkerRequests(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	defer a.Close()
	// Use the real app wiring but replace its marker read with a temporary
	// logical hold, never opening the production directory on the workstation.
	if err := a.wireUpdates(Options{Clock: s.clk, ManagedUpdates: true}, &netguard.Guard{}); err != nil {
		t.Fatal(err)
	}
	var held atomic.Bool
	a.updateGate.hold = func() (bool, error) { return held.Load(), nil }
	a.Service.UpdateHold = a.updateGate.hold
	finish, ok := a.updateGate.enter()
	if !ok {
		t.Fatal("normal work was refused")
	}
	held.Store(true)
	if a.API.UpdateDrained(t.Context()) {
		t.Fatal("declared drained while a request was active")
	}
	finish()
	if !a.API.UpdateDrained(t.Context()) {
		t.Fatal("idle pending instance did not drain")
	}
	ctx := t.Context()
	actor := a.Service.As(lifecycle.Actor{ID: "admin", Role: authz.Admin})
	t.Run("renewal", func(t *testing.T) {
		if _, _, err := actor.ForceRenew(ctx, "test-cert", "key"); err == nil || err.Error() != "conflict: platform update holds outbound work" {
			t.Fatalf("renewal bypassed hold: %v", err)
		}
	})
	t.Run("delivery", func(t *testing.T) {
		if _, _, _, err := actor.Redeploy(ctx, "test-version", "consumer", "key"); err == nil || err.Error() != "conflict: platform update holds outbound work" {
			t.Fatalf("delivery bypassed hold: %v", err)
		}
	})
	if _, err := actor.TestNotificationChannel(ctx, "test-channel"); err == nil || err.Error() != "conflict: platform update holds outbound work" {
		t.Fatalf("notification bypassed hold: %v", err)
	}
	for _, route := range []string{"/worker/v1/poll", "/worker/v1/artifact", "/api/v1/consumers/example/preview"} {
		rr := httptest.NewRecorder()
		a.updateGate.handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("pending request reached its handler") }), true).ServeHTTP(rr, httptest.NewRequest(http.MethodPost, route, nil))
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s: %d", route, rr.Code)
		}
	}
}

// The hold stays visible while it lasts: the console's update view and the
// health check answer, everything else is refused, and the hold-stuck message
// is the one notification that goes out.
func TestTheHoldStaysVisibleAndItsStuckAlertGoesOut(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	defer a.Close()
	if err := a.wireUpdates(Options{Clock: s.clk, ManagedUpdates: true}, &netguard.Guard{}); err != nil {
		t.Fatal(err)
	}
	a.updateGate.hold = func() (bool, error) { return true, nil }
	reached := map[string]bool{}
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { reached[r.Method+" "+r.URL.Path] = true })
	for _, tc := range []struct {
		method, path string
		health, want bool
	}{
		{http.MethodGet, "/api/v1/health", true, true},
		{http.MethodGet, "/api/v1/updates", true, true},
		{http.MethodPost, "/api/v1/updates", true, false},
		{http.MethodPost, "/api/v1/updates/prepare", true, false},
		{http.MethodGet, "/api/v1/consumers", true, false},
		{http.MethodGet, "/api/v1/alerts", true, false},
		{http.MethodPost, "/api/v1/alerts/clear", true, false},
		{http.MethodGet, "/api/v1/updates", false, false}, // the worker listener serves neither
		{http.MethodGet, "/api/v1/health", false, false},
	} {
		rr := httptest.NewRecorder()
		a.updateGate.handler(next, tc.health).ServeHTTP(rr, httptest.NewRequest(tc.method, tc.path, nil))
		if got := reached[tc.method+" "+tc.path]; got != tc.want && tc.health {
			t.Fatalf("%s %s: reached=%t, want %t (status %d)", tc.method, tc.path, got, tc.want, rr.Code)
		}
		if !tc.want && rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s (health=%t): %d", tc.method, tc.path, tc.health, rr.Code)
		}
		delete(reached, tc.method+" "+tc.path)
	}
	dir := t.TempDir()
	a.Service.Updates.Dir = dir
	a.updateGate.hold = func() (bool, error) { return updates.Hold(dir) }
	a.Service.UpdateHold = a.updateGate.hold
	hold := filepath.Join(dir, updates.HoldFile)
	if err := os.WriteFile(hold, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	setAge := func(age time.Duration) {
		at := s.clk.Now().Add(-age)
		if err := os.Chtimes(hold, at, at); err != nil {
			t.Fatal(err)
		}
	}
	setAge(30 * time.Minute)
	if _, ok := a.Service.Notifications.UpdateWork(); ok {
		t.Fatal("a notification went out during an ordinary hold")
	}
	setAge(updates.HoldAlertAfter + time.Minute)
	release, ok := a.Service.Notifications.UpdateWork()
	if !ok {
		t.Fatal("the hold-stuck notification is held by the hold it reports")
	}
	release()
	if _, _, _, err := a.Service.As(lifecycle.Actor{ID: "admin", Role: authz.Admin}).Redeploy(t.Context(), "test-version", "consumer", "key"); err == nil || err.Error() != "conflict: platform update holds outbound work" {
		t.Fatalf("a stuck hold let a delivery through: %v", err)
	}
}
