package e2e_test

import (
	"strings"
	"testing"
	"time"
)

// The days before expiry of an existing certificate move its schedule. The
// change places no order by itself, and the scheduler follows it.
func TestChangingTheRenewalTimingMovesTheSchedule(t *testing.T) {
	w := newWorld(t)
	w.ca.DisableARI()
	w.configure(options{})
	w.issue()
	w.drive()
	c := w.admin()
	path := "/api/v1/certificates/" + w.certID
	before := w.get(path)
	ca, device := w.outbound()
	w.expect(before, "renewBeforeDays", 0.0)
	set := func(status, current, days int) map[string]any {
		t.Helper()
		return c.must(status, "PUT", path+"/renewal-timing", map[string]any{"renewBeforeDays": days, "currentRenewBeforeDays": current})
	}

	w.user("operator").must(403, "PUT", path+"/renewal-timing", map[string]any{"renewBeforeDays": 20, "currentRenewBeforeDays": 0})
	c.must(400, "PUT", path+"/renewal-timing", map[string]any{"renewBeforeDays": 20})
	c.must(404, "PUT", "/api/v1/certificates/crt_missing/renewal-timing", map[string]any{"renewBeforeDays": 20, "currentRenewBeforeDays": 0})
	if msg, _ := set(400, 0, 1)["error"].(string); !strings.Contains(msg, "days before expiry. This certificate is valid for") {
		t.Fatalf("refusal: %q", msg)
	}
	w.expect(w.get(path), "renewalStartsAt", before["renewalStartsAt"])

	set(204, 0, 20)
	after := w.get(path)
	w.expect(after, "renewBeforeDays", 20.0)
	w.expect(after, "renewalSource", "override")
	expires, err := time.Parse(time.RFC3339, after["notAfter"].(string))
	if err != nil {
		t.Fatal(err)
	}
	starts, err := time.Parse(time.RFC3339, after["renewalStartsAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if got := expires.Sub(starts); got != 20*24*time.Hour {
		t.Fatalf("renewal starts %s before expiry", got)
	}
	set(409, 0, 25)
	if ca2, device2 := w.outbound(); ca2 != ca || device2 != device || w.versionCount() != 1 {
		t.Fatal("changing the timing ordered or delivered something")
	}
	if n := w.auditActions()["certificate.renewal_timing_set"]; n != 1 {
		t.Fatalf("want one audit event, got %d", n)
	}
	set(204, 20, 0)
	w.expect(w.get(path), "renewalStartsAt", before["renewalStartsAt"])

	// The scheduler orders at the new time and not before it.
	set(204, 0, 20)
	w.clk.Set(starts.Add(-time.Hour))
	scheduleRenewal(w)
	if n := len(w.jobsOfKind("issue")); n != 1 {
		t.Fatalf("%d orders before the chosen day", n)
	}
	w.clk.Set(starts.Add(time.Minute))
	scheduleRenewal(w)
	if n := len(w.jobsOfKind("issue")); n != 2 {
		t.Fatalf("%d orders on the chosen day, want the renewal as the second", n)
	}
}
