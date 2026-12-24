package e2e_test

import (
	"fmt"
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

// An account that keeps failing is stopped before any password is hashed, and
// gets its turn again with the clock. One address that tries many names has a
// wider limit, and the people who signed in there before are not part of it.
func TestSignInFloodIsStoppedBeforeThePasswordWork(t *testing.T) {
	w := newWorld(t)
	w.app.API.Limits = httpapi.Limits{SignInBurst: 3, SignInEvery: 6 * time.Second}
	admin := w.admin() // creates the administrator; its sign-in succeeds and costs nothing
	c := w.newClient()
	attempt := func(name, password string) int {
		status, _ := c.do("POST", "/api/v1/session", map[string]any{"username": name, "password": password}, nil)
		return status
	}
	for i := range 3 {
		if got := attempt("nobody", "wrong password 1"); got != 401 {
			t.Fatalf("attempt %d: %d", i, got)
		}
	}
	if got := attempt("Nobody ", "wrong password 1"); got != 429 {
		t.Errorf("the same account once more: %d, want 429", got)
	}
	// The same sign-in in other words is no other account.
	for _, words := range []map[string]any{{"source": "local"}, {"source": "local", "directory": "ldp_1"}, {"directory": "ldp_2"}} {
		words["username"], words["password"] = "nobody", "wrong password 1"
		if got, _ := c.do("POST", "/api/v1/session", words, nil); got != 429 {
			t.Errorf("%v: %d, want 429", words, got)
		}
	}
	w.clk.Advance(7 * time.Second)
	if got := attempt("nobody", "wrong password 1"); got != 401 {
		t.Errorf("after the wait: %d, want 401", got)
	}
	if got := attempt("nobody", "wrong password 1"); got != 429 {
		t.Errorf("one try regained, two made: %d, want 429", got)
	}
	// One try for each of many names reaches the limit of the address.
	tried := 0
	for ; tried < 100 && attempt(fmt.Sprintf("x-%d", tried), "wrong password 1") == 401; tried++ {
	}
	if tried < 6 || tried > 18 {
		t.Errorf("%d names were tried from one address, want the wide limit of 18", tried)
	}
	if got := attempt("operator", adminPassword); got != 429 {
		t.Errorf("a name that is new to this address: %d, want 429", got)
	}
	// The administrator signed in from here before.
	for i := range 6 {
		if got := attempt("admin", adminPassword); got != 200 {
			t.Fatalf("sign-in %d: %d", i, got)
		}
	}
	// And confirms actions, whose wrong passwords are counted apart.
	confirm := func(password string) int {
		status, _ := admin.do("PUT", "/api/v1/settings/mcp", map[string]any{"enabled": true, "labApprovalRequired": true, "productionApprovalRequired": true, "ownPassword": password}, nil)
		return status
	}
	for i := range 3 {
		if got := confirm("wrong password 1"); got != 403 {
			t.Fatalf("wrong confirmation %d: %d", i, got)
		}
	}
	if got := confirm(adminPassword); got != 429 {
		t.Errorf("a confirmation over the limit: %d, want 429", got)
	}
	if got := attempt("admin", adminPassword); got != 200 {
		t.Errorf("a sign-in after wrong confirmations: %d", got)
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
