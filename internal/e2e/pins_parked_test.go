package e2e_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// Review item 2. A delivery that is parked after the management binding was
// written and before it was proved leaves the pins as the only way back in: they
// are not replaced until it is settled. A job that is parked for any other
// reason does not stand in the way, since repairing the pins can be its cure.
func TestPinsAreNotReplacedWhileAParkedDeliveryHoldsAnUnprovedManagementBinding(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.setPolicy(false)
	w.dev.SetFaults(fortiosdouble.Faults{StaleListeners: true})
	w.issue()
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	job, _ := dep["jobId"].(string)

	c := w.admin()
	path := "/api/v1/connection-profiles/" + w.connID + "/pins"
	before := stringsOf(c.must(200, "GET", path, nil)["pins"])
	want := append([]string{strings.Repeat("ab", 32)}, before...)
	status, out := c.do("PUT", path, map[string]any{"pins": want}, nil)
	msg, _ := out["error"].(string)
	if status != 409 || !strings.Contains(msg, job) || !strings.Contains(msg, "parked") {
		t.Fatalf("replacing the pins with the management binding unproved: %d %v, want a 409 that names job %s", status, out, job)
	}
	if now := stringsOf(c.must(200, "GET", path, nil)["pins"]); !slices.Equal(now, before) {
		t.Errorf("the refused change changed the pins: %v", now)
	}

	// Settled by the administrator's rollback: the same request goes through.
	w.dev.SetFaults(fortiosdouble.Faults{})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingID})
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	c = w.admin()
	c.must(200, "PUT", path, map[string]any{"pins": want})
}

func TestPinsCanBeRepairedWhileAnyOtherJobIsParked(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	// Parked before anything was written: the device refused the token.
	w.dev.SetFaults(fortiosdouble.Faults{Status: 401})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "needs_attention")

	c := w.admin()
	path := "/api/v1/connection-profiles/" + w.connID + "/pins"
	before := stringsOf(c.must(200, "GET", path, nil)["pins"])
	c.must(200, "PUT", path, map[string]any{"pins": append([]string{strings.Repeat("ab", 32)}, before...)})
}
