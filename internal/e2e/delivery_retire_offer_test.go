package e2e_test

import (
	"strings"
	"testing"
)

// Retire is offered only where the route and the service's action would
// retire the delivery now: not to an operator (the route takes a global
// administrator; no team grant covers it), and not while a
// platform update holds outbound work, when the action refuses. The offer
// says why, and comes back once the hold ends.
func TestRetireIsOfferedOnlyWhereTheActionWouldRun(t *testing.T) {
	w, dep := orphanedParkedDelivery(t)
	path := "/api/v1/deployments/" + dep["id"].(string)
	retire := func(c *client) map[string]any {
		t.Helper()
		actions, _ := c.must(200, "GET", path, nil)["actions"].(map[string]any)
		r, _ := actions["retire"].(map[string]any)
		if r == nil {
			t.Fatalf("the delivery view has no retire action: %v", actions)
		}
		return r
	}
	admin := w.admin()
	if r := retire(admin); r["allowed"] != true {
		t.Fatalf("the administrator is not offered retire: %v", r)
	}
	operator := w.user("operator")
	if r := retire(operator); r["allowed"] != false {
		t.Fatalf("an operator is offered retire: %v", r)
	}
	operator.must(403, "POST", path+"/retire", nil)

	w.app.Service.UpdateHold = func() (bool, error) { return true, nil }
	r := retire(admin)
	if r["allowed"] != false || !strings.Contains(str(r["reason"]), "platform update") {
		t.Fatalf("retire offered during an update hold: %v", r)
	}
	writes := len(w.dev.Writes())
	admin.must(409, "POST", path+"/retire", nil)
	w.app.Service.UpdateHold = nil

	if r := retire(admin); r["allowed"] != true {
		t.Fatalf("retire not offered again after the hold: %v", r)
	}
	admin.must(200, "POST", path+"/retire", nil)
	w.requireRetired(dep, writes)
}
