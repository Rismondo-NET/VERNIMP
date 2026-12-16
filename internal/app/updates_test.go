package app

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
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

// During a hold the console listener answers exactly three reads and the worker
// listener none. The walk covers every registered route, so a new one is closed
// until it is named here on purpose.
func TestOnlyThreeReadsAnswerDuringAHold(t *testing.T) {
	t.Parallel()
	s := newInitializedSite(t)
	a := s.open()
	defer a.Close()
	if err := a.wireUpdates(Options{Clock: s.clk, ManagedUpdates: true}, &netguard.Guard{}); err != nil {
		t.Fatal(err)
	}
	for _, marker := range []error{nil, errors.New("unreadable marker")} {
		a.updateGate.hold = func() (bool, error) { return marker == nil, marker }
		a.Service.UpdateHold = a.updateGate.hold
		reaches := func(console bool, method, target string) bool {
			t.Helper()
			reached := false
			rr := httptest.NewRecorder()
			a.updateGate.handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				reached = true
				// The open reads are not work: a drain does not wait for them.
				if marker == nil && !a.API.UpdateDrained(t.Context()) {
					t.Errorf("%s %s holds up the drain", method, target)
				}
			}), console).ServeHTTP(rr, httptest.NewRequest(method, target, nil))
			if !reached && (rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "") {
				t.Errorf("%s %s was refused with %d", method, target, rr.Code)
			}
			return reached
		}
		var open []string
		routes := httpapi.Routes()
		if len(routes) < 100 {
			t.Fatalf("only %d registered routes", len(routes))
		}
		for _, route := range routes {
			path := regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(route.Path, "x")
			if reaches(true, route.Method, path) {
				open = append(open, route.Method+" "+route.Path)
			}
			if reaches(false, route.Method, path) {
				t.Errorf("the worker listener answers %s %s", route.Method, route.Path)
			}
		}
		slices.Sort(open)
		want := []string{"GET /api/v1/health", "GET /api/v1/updates", "GET /api/v1/updates/expiry-warnings"}
		if !slices.Equal(open, want) {
			t.Fatalf("open during a hold: %v, want %v", open, want)
		}
		for _, route := range want {
			path := strings.TrimPrefix(route, "GET ")
			if !reaches(true, http.MethodGet, path+"?anything=1") {
				t.Errorf("a query closes %s", path)
			}
			for _, method := range []string{http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
				if reaches(true, method, path) {
					t.Errorf("%s %s is open", method, path)
				}
			}
			last := strings.LastIndex(path, "/")
			for _, near := range []string{path + "/", path + "/x", path + "x", "/" + path, strings.ToUpper(path), path[:last] + "%2F" + path[last+1:],
				path[:last+1] + "%" + fmt.Sprintf("%x", path[last+1]) + path[last+2:], path[:last] + "/./" + path[last+1:]} {
				r := httptest.NewRequest(http.MethodGet, "/", nil)
				var err error
				if r.URL, err = url.ParseRequestURI("https://console.test" + near); err != nil {
					t.Fatal(err)
				}
				rr := httptest.NewRecorder()
				a.updateGate.handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Errorf("%s is open", near) }), true).ServeHTTP(rr, r)
			}
		}
		for _, target := range []string{"/", "/index.html", "/app.js", "/brand/logo.svg", "/mcp", "/metrics", "/acme/x/directory"} {
			if reaches(true, http.MethodGet, target) {
				t.Errorf("%s is open", target)
			}
		}
	}
	// Once the hold ends every route is reached again, on both listeners.
	a.updateGate.hold = func() (bool, error) { return false, nil }
	for _, console := range []bool{true, false} {
		reached := 0
		h := a.updateGate.handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached++ }), console)
		for _, route := range httpapi.Routes() {
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(route.Method, route.Path, nil))
		}
		if reached != len(httpapi.Routes()) {
			t.Fatalf("%d of %d routes answer after the hold", reached, len(httpapi.Routes()))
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
		{http.MethodGet, "/api/v1/updates/expiry-warnings", true, true},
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
