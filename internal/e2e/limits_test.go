package e2e_test

import (
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
)

func (w *world) refusalRows() (rows, counted int) {
	w.t.Helper()
	if err := w.app.Audit.Flush(w.ctx, true); err != nil {
		w.t.Fatal(err)
	}
	for _, e := range objects(w.admin().must(200, "GET", "/api/v1/audit", nil)["entries"]) {
		switch e["action"] {
		case "request.denied", "session.sign_in.repeated", "request.denied.repeated":
		default:
			continue
		}
		rows++
		if d, ok := e["detail"].(map[string]any); ok && d["count"] != nil {
			counted += int(d["count"].(float64))
		} else {
			counted++
		}
	}
	return rows, counted
}

// A source that keeps failing to sign in is stopped before any password is
// hashed, and gets its turn again with the clock, not by trying other names.
func TestSignInFloodIsStoppedBeforeThePasswordWork(t *testing.T) {
	w := newWorld(t)
	w.app.API.Limits = httpapi.Limits{SignInBurst: 3, SignInEvery: 6 * time.Second}
	w.admin() // creates the administrator; its sign-in succeeds and costs nothing
	c := w.newClient()
	attempt := func(name, password string) int {
		status, _ := c.do("POST", "/api/v1/session", map[string]any{"username": name, "password": password}, nil)
		return status
	}
	for i := 0; i < 3; i++ {
		if got := attempt("nobody", "wrong password 1"); got != 401 {
			t.Fatalf("attempt %d: %d", i, got)
		}
	}
	// Other names do not give a fresh allowance, and the right password is not
	// tried while the source is over its limit.
	for _, name := range []string{"other", "admin", "x-1", "x-2"} {
		if got := attempt(name, "wrong password 1"); got != 429 {
			t.Errorf("%s: %d, want 429", name, got)
		}
	}
	w.clk.Advance(7 * time.Second)
	if got := attempt("nobody", "wrong password 1"); got != 401 {
		t.Errorf("after the wait: %d, want 401", got)
	}
	if got := attempt("nobody", "wrong password 1"); got != 429 {
		t.Errorf("one token regained, two attempts: %d, want 429", got)
	}
	// A sign-in that succeeds gives its token back.
	w.clk.Advance(60 * time.Second)
	for i := 0; i < 6; i++ {
		if got := attempt("admin", adminPassword); got != 200 {
			t.Fatalf("sign-in %d: %d", i, got)
		}
	}
}

// Anonymous requests are answered, then limited, and they cost a few audit
// rows however many there are.
func TestAnonymousFloodIsLimitedAndAuditedInAggregate(t *testing.T) {
	w := newWorld(t)
	w.app.API.Limits = httpapi.Limits{AnonymousBurst: 5, AnonymousEvery: time.Second}
	c := w.newClient()
	var statuses []int
	for i := 0; i < 300; i++ {
		status, _ := c.do("GET", "/api/v1/certificates", nil, nil)
		statuses = append(statuses, status)
	}
	if n := len(slices.DeleteFunc(slices.Clone(statuses), func(s int) bool { return s != 401 })); n != 5 {
		t.Errorf("%d answered 401, want the burst of 5", n)
	}
	if n := len(slices.DeleteFunc(slices.Clone(statuses), func(s int) bool { return s != 429 })); n != 295 {
		t.Errorf("%d answered 429, want 295", n)
	}
	rows, counted := w.refusalRows()
	if rows > 4 {
		t.Errorf("%d audit rows for 300 refused requests", rows)
	}
	if counted != 300 {
		t.Errorf("the rows account for %d refusals, want 300", counted)
	}
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}
