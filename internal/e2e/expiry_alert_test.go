package e2e_test

import (
	"testing"
	"time"
)

// A healthy certificate of a short-lived profile carries no warning, and the
// warning still comes while there is time left to act.
func TestExpiryAlertFollowsTheLifetime(t *testing.T) {
	w := newWorldWith(t, worldOptions{caValidity: 6 * renewalDay})
	w.ca.DisableARI()
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	v := renewalVersion(w)
	c := w.admin()
	c.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]bool{"paused": true})
	at := func(left time.Duration, want bool) {
		t.Helper()
		w.clk.Set(v.NotAfter.Add(-left))
		scheduleRenewal(w)
		if a := renewalAlert(w, "expiring"); (a != nil) != want {
			t.Fatalf("%s before expiry: alert %v, want %v", left, a, want)
		}
	}
	at(v.NotAfter.Sub(v.NotBefore)-2*time.Hour, false)
	at(25*time.Hour, false)
	at(23*time.Hour, true)
}

func TestExpiryAlertDaysAreConfigurable(t *testing.T) {
	w := newWorldWith(t, worldOptions{caValidity: 90 * renewalDay})
	w.ca.DisableARI()
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	v := renewalVersion(w)
	c := w.admin()
	c.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]bool{"paused": true})
	policy := map[string]any{"autoRollback": true, "renewalAttempts": 5, "renewalSpacingMinutes": 720}
	if got := c.must(200, "GET", "/api/v1/policy", nil)["expiryAlertDays"]; got != float64(14) {
		t.Fatalf("installed warning time: %v", got)
	}
	w.clk.Set(v.NotAfter.Add(-10 * renewalDay))
	c = w.admin() // the session ended meanwhile
	scheduleRenewal(w)
	if renewalAlert(w, "expiring") == nil {
		t.Fatal("no warning at the installed 14 days")
	}
	for _, days := range []int{0, -1, 366} {
		policy["expiryAlertDays"] = days
		c.must(400, "PUT", "/api/v1/policy", policy)
	}
	policy["expiryAlertDays"] = 7
	c.must(204, "PUT", "/api/v1/policy", policy)
	scheduleRenewal(w)
	if a := renewalAlert(w, "expiring"); a != nil {
		t.Fatalf("still warned after the change to 7 days: %v", a)
	}
	// Discovery shows and changes the same warning time.
	if got := c.must(200, "GET", discoveryAPI+"/policy", nil)["expiringDays"]; got != float64(7) {
		t.Fatalf("discovery warning time: %v", got)
	}
	c.must(204, "PUT", discoveryAPI+"/policy", map[string]any{"expiringDays": 12})
	delete(policy, "expiryAlertDays")
	c.must(204, "PUT", "/api/v1/policy", policy) // omitted: unchanged
	if got := c.must(200, "GET", "/api/v1/policy", nil)["expiryAlertDays"]; got != float64(12) {
		t.Fatalf("an omitted warning time changed the setting: %v", got)
	}
	scheduleRenewal(w)
	if renewalAlert(w, "expiring") == nil {
		t.Fatal("no warning at 12 days")
	}
}
