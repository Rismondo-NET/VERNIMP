package workerchan

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// An agent renews its identity with 20 days left. One that has not done so for
// ten days is reported while the identity still works, and once more when it
// is lost. A renewal closes the alert.
func TestIdentityExpiryIsReportedBeforeAndAfterTheLoss(t *testing.T) {
	c, clk, _ := newTestChannel(t)
	ctx := t.Context()
	set := func(state string, left time.Duration) {
		t.Helper()
		reason := ""
		if state == "suspended" { // stored as an active host with a reason
			state, reason = "active", cause.HostSuspended
		}
		if _, err := c.DB.SQL().ExecContext(ctx, `UPDATE worker_hosts SET state=?,suspension_reason=?,last_seen_ms=?,expires_ms=?`, state, reason,
			store.Ms(clk.Now()), store.Ms(clk.Now().Add(left))); err != nil {
			t.Fatal(err)
		}
	}
	check := func(expiring, expired int) {
		t.Helper()
		if err := c.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		if a, b := openHostAlerts(t, c, cause.HostIdentityExpiring), openHostAlerts(t, c, cause.HostIdentityExpired); a != expiring || b != expired {
			t.Fatalf("open alerts: %d expiring, %d expired; want %d and %d", a, b, expiring, expired)
		}
	}
	set("active", IdentityNotice+time.Minute)
	check(0, 0)
	clk.Advance(2 * time.Minute)
	check(1, 0)
	check(1, 0)
	var occurrences int
	if err := c.DB.SQL().QueryRowContext(ctx, `SELECT occurrences FROM alerts WHERE condition=?`, cause.HostIdentityExpiring).Scan(&occurrences); err != nil || occurrences != 1 {
		t.Fatalf("a repeated check rewrote the alert: %d (%v)", occurrences, err)
	}
	clk.Advance(IdentityNotice)
	check(0, 1)
	set("active", 30*24*time.Hour)
	check(0, 0)
	set("suspended", time.Hour) // its own alert says to reinstate it first
	check(0, 0)
	set("revoked", time.Hour)
	check(0, 0)
	set("pending", 0)
	check(0, 0)
}
