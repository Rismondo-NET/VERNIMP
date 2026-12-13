package e2e_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func TestRenewalAllowsOneEarlyReplacementAcrossRestart(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	first := renewalVersion(w)
	w.clk.Advance(6 * time.Hour)
	setARIWindow(w, first, w.clk.Now().Add(-2*time.Hour), w.clk.Now().Add(-time.Hour))
	w.drive()
	second := renewalVersion(w)
	if second.ID == first.ID || w.ca.Requests(pebbletest.PathNewOrder) != 2 {
		t.Fatalf("early replacement did not issue exactly once: %s", w.jobs())
	}
	w.clk.Advance(6 * time.Hour)
	setARIWindow(w, second, w.clk.Now().Add(-2*time.Hour), w.clk.Now().Add(-time.Hour))
	w.restart()
	w.drive()
	alert := renewalAlert(w, "renewal_too_soon")
	if alert == nil || !strings.Contains(alert["message"].(string), second.Created.UTC().Format("2006-01-02")) || w.ca.Requests(pebbletest.PathNewOrder) != 2 || w.versionCount() != 2 {
		t.Fatalf("expected the repeated early request to wait for a person, got alert=%v jobs=%s", alert, w.jobs())
	}
	w.expect(w.get("/api/v1/certificates/"+w.certID), "renewalProblem", "renewal_too_soon")
	w.clk.Advance(6 * time.Hour)
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathRenewalInfo, Mode: pebbletest.RespondUnavailable})
	scheduleRenewal(w)
	if again := renewalAlert(w, "renewal_too_soon"); again == nil || again["id"] != alert["id"] {
		t.Fatalf("the block did not survive a failed read: %v", again)
	}
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	if w.versionCount() != 3 || renewalAlert(w, "renewal_too_soon") != nil {
		t.Fatalf("force renewal did not clear the block: %s", w.jobs())
	}
}

func TestRenewalCeilingClampsARIAndRejectsOutsideOverrides(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	v := renewalVersion(w)
	setARIWindow(w, v, v.NotAfter.Add(-2*time.Hour), v.NotAfter.Add(-time.Hour))
	w.clk.Advance(6 * time.Hour)
	scheduleRenewal(w)
	at, _ := renewalAt(w)
	ceiling := v.NotAfter.Add(-max(v.NotAfter.Sub(v.NotBefore)/6, 3*renewalDay))
	if !at.Equal(ceiling) {
		t.Fatalf("late ARI pick %v, want ceiling %v", at, ceiling)
	}
	for _, days := range []int{1, 89} {
		if _, err := w.app.DB.SQL().Exec(`UPDATE certificates SET renew_before_days=? WHERE id=?`, days, w.certID); err != nil {
			t.Fatal(err)
		}
		_, view := renewalAt(w)
		w.expect(view, "renewalSource", "fraction")
		w.expect(view, "renewalOverrideDoesNotFit", true)
	}
}

func TestVeryShortRenewalBoundsPreferFloor(t *testing.T) {
	w := newWorldWith(t, worldOptions{caValidity: 3 * renewalDay})
	w.ca.DisableARI()
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	v := renewalVersion(w)
	at, view := renewalAt(w)
	floor := v.NotBefore.Add(v.NotAfter.Sub(v.NotBefore) / 3)
	if !at.Equal(floor) {
		t.Fatalf("crossed bounds did not select the CA-dated floor %v: %v", floor, at)
	}
	w.expect(view, "renewalProblem", "renewal_bounds_cross")
}

func TestSchedulerSendsApprovalNoticeWithDeadline(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true, certEnvironment: "production"})
	w.ca.DisableARI()
	c := w.admin()
	c.must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": true, "renewalAttempts": 5, "renewalSpacingMinutes": 720, "backupMaxAgeDays": 0})
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	at, _ := renewalAt(w)
	w.clk.Set(at.Add(-2 * renewalDay))
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	w.admin().must(201, "POST", channelPath, webhookInput("Deadline", h, ""))
	scheduleRenewal(w)
	notifyTick(w)
	reqs := h.Requests()
	if len(reqs) != 1 {
		t.Fatalf("got %d requests", len(reqs))
	}
	var m notify.Message
	if err := json.Unmarshal(reqs[0].Body, &m); err != nil {
		t.Fatal(err)
	}
	stamp := at.UTC().Format(time.RFC3339)
	if m.Event != notify.ApprovalDue || m.Object == nil || m.Object.ID != w.certID || m.Cause == nil || m.Cause.Evidence["due_at"] != stamp || m.Cause.Evidence["renewal_starts_at"] != stamp || m.Cause.Evidence["approvalKind"] != "standing" {
		t.Fatalf("missing approval deadline: %+v, cause=%+v", m, m.Cause)
	}
}

// orderedAt is when this server sent the order for a version, on its own clock.
func orderedAt(w *world, v store.Version) time.Time {
	w.t.Helper()
	var ms int64
	if err := w.app.DB.SQL().QueryRow(`SELECT finalize_sent_ms FROM acme_orders WHERE id=?`, v.OrderID).Scan(&ms); err != nil {
		w.t.Fatal(err)
	}
	return time.UnixMilli(ms).UTC()
}

// renewalFloor is the earliest ordinary renewal time of a version, as the
// scheduler measures it: a third of the lifetime after this server ordered it,
// on this server's clock.
func renewalFloor(w *world, v store.Version) time.Time {
	from := v.NotBefore
	if at := orderedAt(w, v); at.After(from) {
		from = at
	}
	return from.Add(v.NotAfter.Sub(v.NotBefore) / 3)
}

func earlyReplacements(w *world) int {
	w.t.Helper()
	var n int
	if err := w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM versions WHERE certificate_id=? AND early_replacement=1`, w.certID).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// A server clock that runs ahead of the CA's must not make every new version
// due the moment it exists (found by the review of the M4 fixes: 501 orders in
// 1500 passes). The CA stamps notBefore with its own time; the floor is
// measured from when the version arrived here.
func TestClockAheadOfTheCADoesNotChainRenewals(t *testing.T) {
	w := newWorld(t)
	w.ca.DisableARI()
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	first := renewalVersion(w)
	w.clk.Advance(first.NotAfter.Sub(first.NotBefore) * 7 / 9) // well past the renewal time, before expiry
	for range 40 {
		scheduleRenewal(w)
		w.drive()
	}
	if w.versionCount() != 2 || w.ca.Requests(pebbletest.PathNewOrder) != 2 {
		t.Fatalf("a clock ahead of the CA's ordered %d times and made %d versions, want one renewal\n%s", w.ca.Requests(pebbletest.PathNewOrder), w.versionCount(), w.jobs())
	}
	second := renewalVersion(w)
	cert, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := w.app.Service.RenewalPlan(w.ctx, cert, second)
	if err != nil {
		t.Fatal(err)
	}
	// The CA-dated plan stays in the past on this clock. Reporting shows the
	// scheduler's effective order time, which accounts for the pacing guard.
	if plan.Starts.After(second.NotAfter.Add(-15*renewalDay)) || !plan.Starts.Before(w.clk.Now()) {
		t.Fatalf("skew changed the CA-dated plan: renewal %v, expiry %v, now %v", plan.Starts, second.NotAfter, w.clk.Now())
	}
	if at, _ := renewalAt(w); !at.Equal(plan.OrderAt()) || !at.After(w.clk.Now()) {
		t.Fatalf("certificate view showed %v, want the effective order time %v after %v", at, plan.OrderAt(), w.clk.Now())
	}
}

// A version that may not be replaced early again keeps its ordinary renewal
// time and is renewed then: it is never left to expire.
func TestBlockedEarlyReplacementIsRenewedAtTheOrdinaryTime(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	first := renewalVersion(w)
	w.clk.Advance(6 * time.Hour)
	setARIWindow(w, first, w.clk.Now().Add(-2*time.Hour), w.clk.Now().Add(-time.Hour))
	w.drive()
	second := renewalVersion(w)
	if second.ID == first.ID || earlyReplacements(w) != 1 {
		t.Fatalf("no early replacement: %s", w.jobs())
	}
	w.clk.Advance(6 * time.Hour)
	setARIWindow(w, second, w.clk.Now().Add(-2*time.Hour), w.clk.Now().Add(-time.Hour))
	scheduleRenewal(w)
	w.drive()
	at, view := renewalAt(w)
	w.expect(view, "renewalProblem", "renewal_too_soon")
	ceiling := second.NotAfter.Add(-max(second.NotAfter.Sub(second.NotBefore)/6, 3*renewalDay))
	if at.Before(renewalFloor(w, second)) || at.After(ceiling) || w.versionCount() != 2 {
		t.Fatalf("a blocked version has renewal time %v, want one between %v and %v, and no order yet\n%s", at, renewalFloor(w, second), ceiling, w.jobs())
	}
	alert := renewalAlert(w, "renewal_too_soon")
	if alert == nil || !strings.Contains(alert["message"].(string), at.UTC().Format("2006-01-02")) {
		t.Fatalf("the alert does not say when the ordinary renewal is: %v", alert)
	}
	w.clk.Set(at.Add(time.Minute))
	scheduleRenewal(w)
	w.drive()
	if w.versionCount() != 3 || w.ca.Requests(pebbletest.PathNewOrder) != 3 || earlyReplacements(w) != 1 {
		t.Fatalf("the blocked version was not renewed at its ordinary time (versions %d, orders %d, early %d)\n%s",
			w.versionCount(), w.ca.Requests(pebbletest.PathNewOrder), earlyReplacements(w), w.jobs())
	}
}

// "Early" is recorded only when the order really goes out before the floor. A
// window in the past that is acted on after the floor is an ordinary renewal,
// and does not use up the one early replacement.
func TestOrderAfterTheFloorIsNotAnEarlyReplacement(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	first := renewalVersion(w)
	floor := renewalFloor(w, first)
	setARIWindow(w, first, floor.Add(-2*time.Hour), floor.Add(-time.Hour))
	w.clk.Set(floor.Add(3 * time.Hour))
	scheduleRenewal(w)
	w.drive()
	if w.versionCount() != 2 || earlyReplacements(w) != 0 {
		t.Fatalf("versions %d, early replacements %d, want 2 and 0\n%s", w.versionCount(), earlyReplacements(w), w.jobs())
	}
}

// A CA that alternates early and ordinary windows gets one early replacement
// per lifetime, not one for every second version.
func TestOneEarlyReplacementPerLifetimeEvenWhenTheCAAlternates(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	first := renewalVersion(w)
	w.clk.Advance(6 * time.Hour)
	setARIWindow(w, first, w.clk.Now().Add(-2*time.Hour), w.clk.Now().Add(-time.Hour))
	w.drive()
	second := renewalVersion(w)
	// Let the cached default window become due for a refresh before using
	// this deliberately earlier ordinary window.
	w.clk.Advance(6 * time.Hour)
	ordinary := renewalFloor(w, second).Add(renewalDay)
	setARIWindow(w, second, ordinary, ordinary.Add(time.Hour))
	scheduleRenewal(w)
	at, _ := renewalAt(w)
	if at.Before(ordinary.Truncate(time.Millisecond)) || !at.Before(ordinary.Add(time.Hour)) {
		t.Fatalf("CA window not refreshed before moving the clock: plan %v, window begins %v", at, ordinary)
	}
	w.clk.Set(at.Add(time.Minute))
	// Stop once the third leaf is stored, before the scheduler can read a
	// randomly chosen default window for it from the test CA.
	if err := w.driveUntil(func() bool { return w.versionCount() == 3 }); err != nil {
		t.Fatal(err)
	}
	third := renewalVersion(w)
	if third.ID == second.ID || earlyReplacements(w) != 1 {
		t.Fatalf("the ordinary renewal did not happen as one: early %d\n%s", earlyReplacements(w), w.jobs())
	}
	// The CA asks early again for the third. Express its window in the
	// CA's dates: the fake server clock advanced weeks to renew the second,
	// but the test CA clock did not. A window relative to the fast server
	// clock could now be ordinary under the CA-dated floor.
	w.clk.Advance(6 * time.Hour)
	setARIWindow(w, third, third.NotBefore.Add(time.Hour), third.NotBefore.Add(2*time.Hour))
	for range 5 {
		scheduleRenewal(w)
		w.drive()
	}
	if w.versionCount() != 3 || w.ca.Requests(pebbletest.PathNewOrder) != 3 || renewalAlert(w, "renewal_too_soon") == nil {
		t.Fatalf("a second early replacement within one lifetime: versions %d, orders %d, alert %v\n%s",
			w.versionCount(), w.ca.Requests(pebbletest.PathNewOrder), renewalAlert(w, "renewal_too_soon"), w.jobs())
	}
}

// A clock that ran ahead when a version was ordered and was corrected afterwards
// must not push that version's renewal past its expiry (review of the renewal
// timing, R1): the order time lies in the future of the corrected clock and
// cannot be measured from, so the CA's dates decide. A person is told.
func TestClockCorrectedAfterRunningAheadStillRenewsInTime(t *testing.T) {
	w := newWorld(t)
	w.ca.DisableARI()
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	first := renewalVersion(w)
	start := w.clk.Now()
	if renewalAlert(w, "clock_skew") != nil {
		t.Fatalf("clock alert with clocks that agree: %v", renewalAlert(w, "clock_skew"))
	}
	w.clk.Advance(first.NotAfter.Sub(first.NotBefore) * 7 / 9)
	scheduleRenewal(w)
	w.drive()
	second := renewalVersion(w)
	if second.ID == first.ID {
		t.Fatalf("no renewal while the clock was ahead\n%s", w.jobs())
	}
	scheduleRenewal(w)
	alert := renewalAlert(w, "clock_skew")
	if alert == nil || !strings.Contains(alert["message"].(string), "time synchronisation") || alert["title"] != "Server clock and CA dates disagree" || alert["severity"] != "warning" {
		t.Fatalf("a version ordered %v away from the CA's date raised no clock alert: %v", orderedAt(w, second).Sub(second.NotBefore), alert)
	}
	w.clk.StepBack(w.clk.Now().Sub(start.Add(time.Hour))) // the clock is corrected
	scheduleRenewal(w)
	at, _ := renewalAt(w)
	validity := second.NotAfter.Sub(second.NotBefore)
	ceiling := second.NotAfter.Add(-max(validity/6, 3*renewalDay))
	if at.After(ceiling) || at.Before(second.NotBefore.Add(validity/3)) {
		t.Fatalf("after the correction the renewal is planned for %v, want between %v and %v (expiry %v)", at, second.NotBefore.Add(validity/3), ceiling, second.NotAfter)
	}
	if again := renewalAlert(w, "clock_skew"); again == nil || again["id"] != alert["id"] {
		t.Fatalf("the clock alert did not stay open as one alert: %v", again)
	}
	w.clk.Set(at.Add(time.Minute))
	for range 5 {
		scheduleRenewal(w)
		w.drive()
	}
	third := renewalVersion(w)
	if w.versionCount() != 3 || w.ca.Requests(pebbletest.PathNewOrder) != 3 || third.ID == second.ID || third.ID == first.ID {
		t.Fatalf("versions %d, orders %d, newest %s (second %s): want exactly one renewal, and its version the newest\n%s",
			w.versionCount(), w.ca.Requests(pebbletest.PathNewOrder), third.ID, second.ID, w.jobs())
	}
}

func TestCorrectedClockCatchesUpWithOrderTime(t *testing.T) {
	for _, days := range []int{90, 6} {
		for _, ahead := range []int{50, 55, 60} {
			t.Run(fmt.Sprintf("%dd-ahead-%d/90", days, ahead), func(t *testing.T) {
				validity := time.Duration(days) * renewalDay
				w := newWorldWith(t, worldOptions{caValidity: validity})
				w.ca.DisableARI()
				w.configure(options{noBinding: true})
				w.issue()
				w.drive()
				start := w.clk.Now()
				w.clk.Advance(validity * time.Duration(ahead) / 90)
				w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
				w.drive()
				v := renewalVersion(w)
				if w.versionCount() != 2 {
					t.Fatalf("forced order did not issue once: %s", w.jobs())
				}
				w.clk.StepBack(w.clk.Now().Sub(start.Add(time.Minute)))
				scheduleRenewal(w)
				var disagreed, setback bool
				if err := w.app.DB.SQL().QueryRow(`SELECT clock_disagreement_ms IS NOT NULL,clock_setback_ms IS NOT NULL FROM versions WHERE id=?`, v.ID).Scan(&disagreed, &setback); err != nil || !disagreed || !setback {
					t.Fatalf("clock observation not durable: disagreement=%t setback=%t: %v", disagreed, setback, err)
				}
				w.restart()
				deadline := v.NotAfter.Add(-max(validity/6, 3*renewalDay))
				// Catch up almost to the order first, without passing the ordinary
				// deadline for the short certificate. Even within the one-hour
				// correction tolerance, the plan must not move.
				catchUp := orderedAt(w, v).Add(-30 * time.Minute)
				if catchUp.Before(deadline) {
					w.clk.Set(catchUp)
					scheduleRenewal(w)
				}
				w.clk.Set(deadline)
				scheduleRenewal(w)
				w.drive()
				if w.versionCount() != 3 || w.ca.Requests(pebbletest.PathNewOrder) != 3 {
					at, _ := renewalAt(w)
					t.Fatalf("no renewal by safety deadline %v; planned %v (expiry %v)", deadline, at, v.NotAfter)
				}
				w.clk.Set(orderedAt(w, v).Add(time.Hour))
				at, err := w.app.Service.RenewalPlan(w.ctx, mustRenewalCertificate(w), v)
				if err != nil || at.Starts.After(deadline) {
					t.Fatalf("old version plan after passing original order time: %v (deadline %v), %v", at.Starts, deadline, err)
				}
			})
		}
	}
}

func mustRenewalCertificate(w *world) store.Certificate {
	w.t.Helper()
	c, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

// A version issued after the clock was corrected is the newest one, although
// the clock then shows an earlier time than when its predecessor was stored;
// and the clock alert closes with a version whose order time agrees with the CA.
func TestVersionIssuedAfterAClockCorrectionIsTheNewest(t *testing.T) {
	w := newWorld(t)
	w.ca.DisableARI()
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	first := renewalVersion(w)
	start := w.clk.Now()
	w.clk.Advance(first.NotAfter.Sub(first.NotBefore) * 7 / 9)
	scheduleRenewal(w)
	w.drive()
	second := renewalVersion(w)
	scheduleRenewal(w)
	if second.ID == first.ID || renewalAlert(w, "clock_skew") == nil {
		t.Fatalf("no renewal or no clock alert while the clock was ahead\n%s", w.jobs())
	}
	w.clk.StepBack(w.clk.Now().Sub(start.Add(time.Hour)))
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	third := renewalVersion(w)
	if w.versionCount() != 3 || third.ID == second.ID || !third.Created.After(second.Created) {
		t.Fatalf("versions %d; newest %s stored %v, the one before %s stored %v\n%s", w.versionCount(), third.ID, third.Created, second.ID, second.Created, w.jobs())
	}
	for i, version := range objects(w.get("/api/v1/certificates/" + w.certID)["versions"]) {
		issued, err := time.Parse(time.RFC3339Nano, version["issuedAt"].(string))
		if err != nil || issued.After(w.clk.Now()) || (i == 0 && !issued.Equal(third.Received)) {
			t.Fatalf("display issue time %q (newest receipt %v, now %v): %v", version["issuedAt"], third.Received, w.clk.Now(), err)
		}
	}
	scheduleRenewal(w)
	if open := renewalAlert(w, "clock_skew"); open != nil {
		t.Fatalf("the clock alert stayed open for a version ordered on a corrected clock: %v", open)
	}
}

// A version that was stored late (a slow download, or an order that waited for
// a person) is as old as its order, not as its arrival: the floor counts from
// the order, so a late arrival cannot move the renewal towards the expiry.
func TestLateStoredVersionCountsFromItsOrder(t *testing.T) {
	w := newWorldWith(t, worldOptions{caValidity: 6 * renewalDay})
	w.ca.DisableARI()
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	v := renewalVersion(w)
	want, _ := renewalAt(w)
	if left := v.NotAfter.Sub(want); left < 2*renewalDay {
		t.Fatalf("the ordinary renewal of a six-day certificate is planned %v before expiry", left)
	}
	for _, late := range []time.Duration{2 * renewalDay, 3 * renewalDay, 4 * renewalDay} {
		if _, err := w.app.DB.SQL().Exec(`UPDATE versions SET created_ms=? WHERE id=?`, v.NotBefore.Add(late).UnixMilli(), v.ID); err != nil {
			t.Fatal(err)
		}
		w.clk.Set(v.NotBefore.Add(late)) // it arrived just now
		if at, _ := renewalAt(w); !at.Equal(want) {
			t.Fatalf("stored %v late: renewal planned for notBefore+%v, want notBefore+%v (expiry at +%v)", late, at.Sub(v.NotBefore), want.Sub(v.NotBefore), v.NotAfter.Sub(v.NotBefore))
		}
	}
}

// A CA window that starts early but reaches past the floor says "any time in
// here". It is an ordinary renewal held to the floor: it neither goes out
// before the floor nor uses up the one early replacement (R2).
func TestWindowReachingPastTheFloorIsAnOrdinaryRenewal(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	first := renewalVersion(w)
	floor := renewalFloor(w, first)
	w.clk.Advance(6 * time.Hour)
	setARIWindow(w, first, first.NotBefore.Add(time.Hour), floor.Add(time.Hour))
	scheduleRenewal(w)
	at, view := renewalAt(w)
	w.expect(view, "renewalSource", "ari")
	if at.Before(floor) || at.After(floor.Add(time.Hour)) {
		t.Fatalf("renewal planned for %v, want it held to the floor %v", at, floor)
	}
	w.clk.Set(floor.Add(-time.Minute))
	scheduleRenewal(w)
	w.drive()
	if w.versionCount() != 1 || renewalAlert(w, "renewal_too_soon") != nil {
		t.Fatalf("an order went out before the floor, or an alert opened: versions %d\n%s", w.versionCount(), w.jobs())
	}
	w.clk.Set(at.Add(time.Minute))
	scheduleRenewal(w)
	w.drive()
	if w.versionCount() != 2 || earlyReplacements(w) != 0 {
		t.Fatalf("versions %d, early replacements %d, want 2 and 0\n%s", w.versionCount(), earlyReplacements(w), w.jobs())
	}
}
