package e2e_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// renewalJobs is the number of jobs the scheduler has submitted for the
// certificate, issuance and renewal alike.
func renewalJobs(w *world) int {
	w.t.Helper()
	var n int
	if err := w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM jobs WHERE subject_type='certificate' AND subject_id=?`, w.certID).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func clockFlags(w *world, id string) (disagreement, setback bool) {
	w.t.Helper()
	if err := w.app.DB.SQL().QueryRow(`SELECT clock_disagreement_ms IS NOT NULL,clock_setback_ms IS NOT NULL FROM versions WHERE id=?`, id).Scan(&disagreement, &setback); err != nil {
		w.t.Fatal(err)
	}
	return
}

// Order time and CA date agree, and the clock is set back only later. The alert
// names that, not two equal times that it calls different.
func TestClockSetBackAfterTheOrderIsNamed(t *testing.T) {
	w := newWorld(t)
	w.ca.DisableARI()
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	scheduleRenewal(w)
	if a := renewalAlert(w, "clock_skew"); a != nil {
		t.Fatalf("clock alert with clocks that agree: %v", a)
	}
	w.clk.StepBack(time.Hour)
	scheduleRenewal(w)
	if disagreed, setback := clockFlags(w, renewalVersion(w).ID); disagreed || !setback {
		t.Fatalf("disagreement=%t setback=%t, want only the clock that was set back", disagreed, setback)
	}
	a := renewalAlert(w, "clock_skew")
	if a == nil {
		t.Fatal("no alert about a clock that was set back")
	}
	if m := a["message"].(string); !strings.Contains(m, "Afterwards its clock read more than 5 minutes before that time.") || strings.Contains(m, "The CA dated") {
		t.Fatalf("the alert does not name the clock that was set back: %s", m)
	}
}

// A clock that stays ahead of the CA's must never renew a version soon after it
// was issued, whatever the offset (review of M5-S2, finding 1: with an offset
// between a third and two thirds of the lifetime each new version was renewed
// after a few hours of true age). Each row is a constant offset: the version is
// issued, `wait` of a lifetime passes, and nothing may be ordered; the order then
// goes out once the hold is over and always within the last sixth of the lifetime.
func TestClockAheadOfTheCAHoldsEveryOffset(t *testing.T) {
	for _, tc := range []struct {
		days        int
		ahead, wait float64
	}{
		{90, 0.34, 0.02}, {90, 0.90, 0.02}, {6, 0.90, 0.02}, {90, 0.45, 0.05}, {90, 0.50, 0.05}, {90, 0.60, 0.07}, {90, 0.65, 0.02}, {90, 0.70, 0.02},
		{6, 0.20, 0.02}, {6, 0.30, 0.05}, {6, 0.45, 0.06}, {6, 0.49, 0.015}, {6, 0.60, 0.02},
	} {
		t.Run(fmt.Sprintf("%dd-ahead%.3f-wait%.3f", tc.days, tc.ahead, tc.wait), func(t *testing.T) {
			validity := time.Duration(tc.days) * renewalDay
			w := newWorldWith(t, worldOptions{caValidity: validity, noDev: true})
			w.ca.DisableARI()
			w.configureCA(options{noBinding: true})
			w.clk.Advance(time.Duration(float64(validity) * tc.ahead))
			w.issue()
			if err := w.driveUntil(func() bool { return w.versionCount() == 1 }); err != nil {
				t.Fatal(err)
			}
			first := renewalVersion(w)
			ordered := orderedAt(w, first)
			before := renewalJobs(w)
			w.clk.Advance(time.Duration(float64(validity) * tc.wait))
			scheduleRenewal(w)
			if renewalJobs(w) != before {
				t.Fatalf("renewal ordered when the version is %.1f%% of its lifetime old and the clock runs %.0f%% ahead", tc.wait*100, tc.ahead*100)
			}
			// The CA-dated plan does not move; the hold is separate from it.
			plan, err := w.app.Service.RenewalPlan(w.ctx, mustRenewalCertificate(w), first)
			if err != nil {
				t.Fatal(err)
			}
			latest := first.NotAfter.Add(-validity / 6)
			if spaced := ordered.Add(validity / 12); spaced.After(latest) {
				latest = spaced // a clock that already read past the latest time: spaced orders
			}
			if plan.Starts.After(first.NotAfter.Add(-max(validity/6, 3*renewalDay))) || plan.OrderAt().After(latest) || plan.OrderAt().Before(plan.Starts) {
				t.Fatalf("plan starts %v, order from %v; the order must fall between the plan and %v (expiry %v)", plan.Starts, plan.OrderAt(), latest, first.NotAfter)
			}
			// Walk the clock on in small steps until the renewal is ordered.
			step := validity / 144
			var at time.Time
			for w.clk.Now().Before(first.NotAfter) {
				w.clk.Advance(step)
				scheduleRenewal(w)
				if renewalJobs(w) > before {
					at = w.clk.Now()
					break
				}
			}
			if at.IsZero() {
				t.Fatalf("no renewal before expiry %v", first.NotAfter)
			}
			if at.After(latest.Add(step)) {
				t.Fatalf("renewal ordered at %v, after the latest time %v (expiry %v)", at, latest, first.NotAfter)
			}
			earliest := ordered.Add(validity / 3)
			if latest.Before(earliest) {
				earliest = latest
			}
			if at.Add(step).Before(earliest) {
				t.Fatalf("renewal ordered at %v, before a third of a lifetime had passed on the clock that ordered it (%v)", at, earliest)
			}
		})
	}
}

// A renewal is never planned later than the time computed from the CA's dates,
// even when the correction of a clock that ran two thirds of a lifetime ahead
// is never seen: the server is down, the instance is in restore quarantine or
// the certificate is paused, so nothing measures the clock against the order
// time (review of M5-S2, finding 2: the hold ran to NotBefore+93 days of 90).
func TestRenewalIsNeverPlannedPastTheBoundWhenTheCorrectionIsNotSeen(t *testing.T) {
	for _, days := range []int{90, 6} {
		for _, mode := range []string{"restart", "paused", "quarantine"} {
			t.Run(fmt.Sprintf("%dd-%s", days, mode), func(t *testing.T) {
				validity := time.Duration(days) * renewalDay
				w := newWorldWith(t, worldOptions{caValidity: validity, noDev: true})
				w.ca.DisableARI()
				w.configureCA(options{noBinding: true})
				start := w.clk.Now()
				w.clk.Advance(validity * 7 / 10)
				w.issue()
				if err := w.driveUntil(func() bool { return w.versionCount() == 1 }); err != nil {
					t.Fatal(err)
				}
				v := renewalVersion(w)
				ordered := orderedAt(w, v)
				before := renewalJobs(w)
				switch mode {
				case "paused":
					w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]bool{"paused": true})
				case "quarantine":
					if err := w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "system", "restore", backup.ConditionRestored, "restored"); err != nil {
						t.Fatal(err)
					}
				}
				// The clock is corrected without the server noticing: it is not
				// looking at the certificate until it has passed the order time.
				w.clk.StepBack(w.clk.Now().Sub(start))
				w.clk.Set(ordered.Add(validity / 18))
				switch mode {
				case "restart":
					w.restart()
				default:
					scheduleRenewal(w)
				}
				if renewalJobs(w) != before {
					t.Fatal("renewal ordered while the certificate was not being looked at")
				}
				switch mode {
				case "paused":
					w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]bool{"paused": false})
				case "quarantine":
					w.admin().must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
				}
				latest := v.NotAfter.Add(-validity / 6)
				step := validity / 180
				var at time.Time
				for w.clk.Now().Before(v.NotAfter) {
					scheduleRenewal(w)
					if renewalJobs(w) > before {
						at = w.clk.Now()
						break
					}
					w.clk.Advance(step)
				}
				if at.IsZero() {
					plan, _ := w.app.Service.RenewalPlan(w.ctx, mustRenewalCertificate(w), v)
					t.Fatalf("no renewal before expiry %v; plan starts %v, order from %v, latest %v", v.NotAfter, plan.Starts, plan.OrderAt(), latest)
				}
				if at.After(latest.Add(step)) {
					t.Fatalf("renewal ordered at %v, after the latest time %v (expiry %v)", at, latest, v.NotAfter)
				}
			})
		}
	}
}

// The set-back is remembered (review of M5-S2, finding 5): a clock far ahead
// (beyond two thirds of the lifetime) at order time, corrected and seen to be
// corrected, and then moved past the order time, must renew when the CA's
// dates say so, not when the offset it carried would have. Without the stored
// flag the decision recomputes "set back" from the clock, finds it is not, and
// holds the order until the latest time.
func TestRememberedSetBackReleasesTheHoldBeyondTwoThirds(t *testing.T) {
	for _, days := range []int{90, 6} {
		t.Run(fmt.Sprintf("%dd", days), func(t *testing.T) {
			validity := time.Duration(days) * renewalDay
			w := newWorldWith(t, worldOptions{caValidity: validity, noDev: true})
			w.ca.DisableARI()
			w.configureCA(options{noBinding: true})
			w.issue()
			w.drive()
			start := w.clk.Now()
			w.clk.Advance(validity * 8 / 10)
			w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
			w.drive()
			v := renewalVersion(w)
			w.clk.StepBack(w.clk.Now().Sub(start.Add(time.Minute)))
			scheduleRenewal(w) // observes the set-back
			if _, setback := clockFlags(w, v.ID); !setback {
				t.Fatal("the set-back was not recorded")
			}
			orders := w.ca.Requests(pebbletest.PathNewOrder)
			w.clk.Set(orderedAt(w, v).Add(validity / 100)) // past the order time, long past the CA-dated plan
			scheduleRenewal(w)
			w.drive()
			if got := w.ca.Requests(pebbletest.PathNewOrder); got != orders+1 {
				t.Fatalf("orders %d, want %d: the observed correction did not release the hold", got, orders+1)
			}
		})
	}
}

// A step back of seconds is ordinary time synchronisation and must not open
// clock_skew (review of M5-S2, finding 3); a correction of minutes or more is
// a set-back. The boundary is clockStepTolerance, five minutes.
func TestSmallClockStepBackDoesNotOpenClockSkew(t *testing.T) {
	for _, tc := range []struct {
		below   time.Duration // how far below the order time the clock reads
		setback bool
	}{
		{500 * time.Millisecond, false}, {2 * time.Second, false}, {5 * time.Minute, false},
		{5*time.Minute + time.Second, true}, {time.Hour, true},
	} {
		t.Run(tc.below.String(), func(t *testing.T) {
			w := newWorldWith(t, worldOptions{noDev: true})
			w.ca.DisableARI()
			w.configureCA(options{noBinding: true})
			w.issue()
			w.drive()
			v := renewalVersion(w)
			w.clk.StepBack(w.clk.Now().Sub(orderedAt(w, v).Add(-tc.below)))
			scheduleRenewal(w)
			w.clk.Advance(time.Hour)
			scheduleRenewal(w)
			_, setback := clockFlags(w, v.ID)
			alert := renewalAlert(w, "clock_skew")
			if setback != tc.setback || (alert != nil) != tc.setback {
				t.Fatalf("clock %v below the order time: set-back recorded %t, clock_skew open %t; want %t", tc.below, setback, alert != nil, tc.setback)
			}
		})
	}
}

// A version received while the server's clock ran ahead is shown as issued when
// the CA dated it, also after the corrected clock has passed the receipt time
// (review of M5-S2, nit 8: the console showed "issued" a lifetime fraction too late).
func TestIssuedAtOfAVersionReceivedOnAFastClockIsTheCAsDate(t *testing.T) {
	w := newWorldWith(t, worldOptions{noDev: true})
	w.ca.DisableARI()
	w.configureCA(options{noBinding: true})
	w.issue()
	w.drive()
	first := renewalVersion(w)
	start := w.clk.Now()
	w.clk.Advance(first.NotAfter.Sub(first.NotBefore) * 7 / 9)
	scheduleRenewal(w)
	w.drive()
	second := renewalVersion(w)
	scheduleRenewal(w) // observes the disagreement
	if disagreement, _ := clockFlags(w, second.ID); !disagreement || second.ID == first.ID {
		t.Fatalf("setup: no disagreement recorded for the second version %s (first %s)", second.ID, first.ID)
	}
	w.clk.StepBack(w.clk.Now().Sub(start.Add(time.Hour)))
	w.clk.Set(second.Received.Add(time.Hour)) // the corrected clock has caught up with the receipt
	versions := objects(w.get("/api/v1/certificates/" + w.certID)["versions"])
	issued, err := time.Parse(time.RFC3339Nano, versions[0]["issuedAt"].(string))
	if err != nil || issued.Sub(second.NotBefore).Abs() > time.Second {
		t.Fatalf("issuedAt %v (CA date %v, received %v): %v", versions[0]["issuedAt"], second.NotBefore, second.Received, err)
	}
}

// A clock that is wrong by more than five sixths of a lifetime, and stays so,
// cannot be told from an expired certificate. The hold cannot stretch to the
// latest time then. Here the CA's Date follows this server's clock while its
// certificates do not, so the header is not used and the versions' dates speak:
// one unattended order, a twelfth of a lifetime after the first, then a pause.
func TestClockFarAheadDoesNotChainOrders(t *testing.T) {
	validity := 90 * renewalDay
	w := newWorldWith(t, worldOptions{caValidity: validity, noDev: true})
	w.ca.DisableARI()
	w.configureCA(options{noBinding: true})
	w.clk.Advance(validity * 9 / 10)
	w.issue()
	if err := w.driveUntil(func() bool { return w.versionCount() == 1 }); err != nil {
		t.Fatal(err)
	}
	for range 40 * 4 { // forty days in passes six hours apart
		w.clk.Advance(6 * time.Hour)
		scheduleRenewal(w)
		if active, err := w.app.Engine.Active(w.ctx); err != nil {
			t.Fatal(err)
		} else if len(active) > 0 {
			w.drive()
		}
	}
	if n := w.versionCount(); n != 2 || w.ca.Requests(pebbletest.PathNewOrder) != 2 {
		t.Fatalf("%d versions in forty days on a clock 81 days ahead; want one renewal and a pause\n%s", n, w.jobs())
	}
	open := false
	for _, a := range objects(w.get("/api/v1/alerts")["alerts"]) {
		open = open || (a["condition"] == "clock_offset" && a["state"] == "open")
	}
	if !open {
		t.Fatalf("no alert for the pause\n%s", w.jobs())
	}
}
