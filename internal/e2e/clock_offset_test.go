package e2e_test

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// clockSim is a world with one CA clock and a server clock that is a set
// distance from it. Pebble dates certificates with the real time, so each new
// version is dated again as a CA on the simulated clock would have: an hour
// before the moment it was issued. The CA's Date header runs on the same clock.
type clockSim struct {
	*world
	validity time.Duration
	// backdate is how long before the moment of issue a version is dated.
	backdate time.Duration
	dated    map[string]bool
	// issued lists, per version in order, the CA's time it was issued.
	issued []time.Time
}

func newClockSim(t *testing.T, validity time.Duration) *clockSim {
	t.Helper()
	w := newWorldWith(t, worldOptions{caValidity: validity, noDev: true})
	w.ca.DisableARI()
	w.configureCA(options{noBinding: true})
	return &clockSim{world: w, validity: validity, backdate: time.Hour, dated: map[string]bool{}}
}

func newClockSimWithDevice(t *testing.T, validity time.Duration) *clockSim {
	t.Helper()
	w := newWorldWith(t, worldOptions{caValidity: validity})
	w.ca.DisableARI()
	w.configure(options{noBinding: true})
	return &clockSim{world: w, validity: validity, backdate: time.Hour, dated: map[string]bool{}}
}

func (s *clockSim) caNow() time.Time { return s.clk.Now().Add(-time.Duration(s.ahead.Load())) }

// setAhead steps the server's clock so that it is d ahead of the CA's (negative:
// behind). The CA's time does not change.
func (s *clockSim) setAhead(d time.Duration) {
	step := d - time.Duration(s.ahead.Swap(int64(d)))
	if step >= 0 {
		s.clk.Advance(step)
		return
	}
	s.clk.StepBack(-step)
}

// work runs what has been submitted, without scheduling anything new, and then
// dates the versions it produced: no pass may see Pebble's own dates.
func (s *clockSim) work() {
	s.t.Helper()
	ran := false
	for range 600 {
		if !ran {
			active, err := s.app.Engine.Active(s.ctx)
			if err != nil {
				s.t.Fatal(err)
			}
			if len(active) == 0 {
				if len(s.dated) == 0 {
					s.date()
				}
				return
			}
		}
		n, err := s.app.Engine.Tick(s.ctx)
		if err != nil {
			s.t.Fatalf("tick: %v", err)
		}
		if n > 0 {
			ran = true
		}
		active, err := s.app.Engine.Active(s.ctx)
		if err != nil {
			s.t.Fatal(err)
		}
		if len(active) == 0 {
			if ran || len(s.dated) == 0 {
				s.date()
			}
			return
		}
		if n == 0 && s.app.Engine.Running() == 0 {
			if next, ok := nextDueFrom(active); ok && next.After(s.clk.Now()) {
				s.clk.Set(next)
			}
		}
		_ = clock.Real().Sleep(s.ctx, 5*time.Millisecond)
	}
	s.t.Fatalf("the jobs did not settle\n%s", s.jobs())
}

func (s *clockSim) date() {
	s.t.Helper()
	rows, err := s.app.DB.SQL().Query(`SELECT id FROM versions ORDER BY rowid`)
	if err != nil {
		s.t.Fatal(err)
	}
	var fresh []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			s.t.Fatal(err)
		}
		if !s.dated[id] {
			fresh = append(fresh, id)
		}
	}
	rows.Close()
	for _, id := range fresh {
		nb := s.caNow().Add(-s.backdate).Truncate(time.Second)
		if _, err := s.app.DB.SQL().Exec(`UPDATE versions SET not_before_ms=?,not_after_ms=? WHERE id=?`,
			nb.UnixMilli(), nb.Add(s.validity).UnixMilli(), id); err != nil {
			s.t.Fatal(err)
		}
		s.dated[id] = true
		s.issued = append(s.issued, s.caNow())
	}
}

func (s *clockSim) issueFirst() {
	s.t.Helper()
	s.issue()
	s.work()
	if len(s.issued) != 1 {
		s.t.Fatalf("no first version\n%s", s.jobs())
	}
}

func (s *clockSim) pass() {
	s.t.Helper()
	scheduleRenewal(s.world)
	s.work()
}

// run lets total pass on both clocks, one scheduler pass every step.
func (s *clockSim) run(total, step time.Duration) {
	s.t.Helper()
	for range int(total / step) {
		s.clk.Advance(step)
		s.pass()
	}
}

func (s *clockSim) orders() int { return s.ca.Requests(pebbletest.PathNewOrder) }

// parked returns the renewal jobs that wait for a person, as the API shows them.
func (s *clockSim) parked() []map[string]any {
	s.t.Helper()
	var out []map[string]any
	for _, j := range s.jobsOfKind("issue") {
		if j["state"] == "needs_attention" {
			out = append(out, j)
		}
	}
	return out
}

func (s *clockSim) clockAlert() map[string]any {
	s.t.Helper()
	var out []map[string]any
	for _, a := range objects(s.get("/api/v1/alerts")["alerts"]) {
		if a["condition"] == "clock_offset" && a["state"] == "open" {
			if a["objectId"] != s.caID {
				s.t.Errorf("clock_offset on %v, want the CA profile %s", a["objectId"], s.caID)
			}
			out = append(out, a)
		}
	}
	if len(out) > 1 {
		s.t.Fatalf("%d open clock alerts: %v", len(out), out)
	}
	if len(out) == 0 {
		return nil
	}
	return out[0]
}

func (s *clockSim) onePausedRenewal(reason string) map[string]any {
	s.t.Helper()
	parked := s.parked()
	if len(parked) != 1 {
		s.t.Fatalf("%d parked renewals, want 1\n%s", len(parked), s.jobs())
	}
	why, _ := parked[0]["cause"].(map[string]any)
	evidence, _ := why["evidence"].(map[string]any)
	if why["code"] != "clock_offset" || evidence["reason"] != reason {
		s.t.Fatalf("parked for %v, want clock_offset because of %s", why, reason)
	}
	if s.clockAlert() == nil {
		s.t.Fatal("no clock_offset alert")
	}
	return parked[0]
}

func healthOffset(s *clockSim) (float64, bool) {
	s.t.Helper()
	o, ok := s.get("/api/v1/health")["clockOffset"].(map[string]any)
	if !ok {
		return 0, false
	}
	return o["seconds"].(float64), true
}

// checkOffsetAlert checks the same single open alert at every simulated step.
// A step exceeds the session idle limit. Cross-check the API on the first
// and last steps and at every issuance, without signing in for every tick.
func (s *clockSim) checkOffsetAlert(previous string, checkAPI bool) string {
	s.t.Helper()
	alerts, err := store.ListAlertsByState(s.ctx, s.app.DB.SQL(), "open")
	if err != nil {
		s.t.Fatal(err)
	}
	var id string
	for _, a := range alerts {
		if a.Condition != "clock_offset" {
			continue
		}
		if id != "" || a.ObjectID != s.caID || a.ID == "" {
			s.t.Fatalf("unexpected clock alert %q on %q, first %q", a.ID, a.ObjectID, id)
		}
		id = a.ID
	}
	if id == "" || (previous != "" && id != previous) {
		s.t.Fatalf("clock alert %q, want one updated in place (previous %q)", id, previous)
	}
	if previous == "" || checkAPI {
		if a := s.clockAlert(); a == nil || a["id"] != id {
			s.t.Fatalf("API clock alert %v, want %q", a, id)
		}
	}
	return id
}

// newestOutlives fails when the newest version has expired on the CA's clock.
func (s *clockSim) newestOutlives() {
	s.t.Helper()
	var notAfter int64
	if err := s.app.DB.SQL().QueryRow(`SELECT MAX(not_after_ms) FROM versions`).Scan(&notAfter); err != nil {
		s.t.Fatal(err)
	}
	if ends := store.T(notAfter); !s.caNow().Before(ends) {
		s.t.Fatalf("the newest version expired at %v, CA time %v, %d versions\n%s", ends, s.caNow(), s.versionCount(), s.jobs())
	}
}

// agesAre checks each version after the first against the age, on the CA's
// clock, that the one before had reached when it was replaced.
func (s *clockSim) agesAre(from int, want, slack time.Duration) {
	s.t.Helper()
	for i := max(from, 1); i < len(s.issued); i++ {
		if age := s.issued[i].Sub(s.issued[i-1].Add(-time.Hour)); age < want-slack || age > want+slack {
			s.t.Errorf("version %d came %v after the one before was dated, want %v", i+1, age, want)
		}
	}
}

// A server whose clock is ahead of the CA's by less than the room between the
// ordinary renewal time and the last sixth of the lifetime, which the CA's Date
// header shows, renews on the CA's time: at the age a right clock would, never letting a
// certificate expire, with one alert for as long as the clock is wrong. Neither
// eight hours nor several lifetimes make a difference.
func TestAClockThatIsAheadRenewsOnTheCAsTime(t *testing.T) {
	for _, tc := range []struct {
		days        int
		ahead       time.Duration
		renewBefore int // days; zero: by the lifetime
		step        time.Duration
	}{
		{6, 8 * time.Hour, 0, 2 * time.Hour},
		{6, 40 * time.Hour, 0, 2 * time.Hour},
		{6, 8 * time.Hour, 3, 2 * time.Hour},
		{6, 40 * time.Hour, 3, 2 * time.Hour},
		{90, 10 * renewalDay, 0, 12 * time.Hour},
	} {
		t.Run(fmt.Sprintf("%dd-%v-before%d", tc.days, tc.ahead, tc.renewBefore), func(t *testing.T) {
			validity := time.Duration(tc.days) * renewalDay
			s := newClockSim(t, validity)
			if _, err := s.app.DB.SQL().Exec(`UPDATE certificates SET renew_before_days=?`, tc.renewBefore); err != nil {
				t.Fatal(err)
			}
			s.setAhead(tc.ahead)
			s.issueFirst()
			want := validity / 2
			if tc.days >= 10 {
				want = validity * 2 / 3
			}
			if tc.renewBefore > 0 {
				want = validity - time.Duration(tc.renewBefore)*renewalDay
			}
			var alertID string
			reads := s.ca.Requests(pebbletest.PathDirectory)
			total := 3*want + validity/3
			steps := int(total / tc.step)
			for i := range steps {
				before := len(s.issued)
				s.clk.Advance(tc.step)
				s.pass()
				s.newestOutlives()
				alertID = s.checkOffsetAlert(alertID, i == steps-1 || len(s.issued) != before)
			}
			if s.versionCount() != 4 || s.orders() != 4 {
				t.Errorf("%d versions, %d orders, want 4", s.versionCount(), s.orders())
			}
			s.agesAre(1, want, 2*tc.step+time.Hour)
			if len(s.parked()) != 0 {
				t.Errorf("parked: %v", s.parked())
			}
			message, _ := s.clockAlert()["message"].(string)
			if !strings.Contains(message, "This server is ahead; renewal runs on the CA's time until the clock is corrected.") {
				t.Errorf("alert: %q", message)
			}
			if seconds, ok := healthOffset(s); !ok || (time.Duration(seconds)*time.Second-tc.ahead).Abs() > time.Minute {
				t.Errorf("health offset %v %v, want about %v ahead", seconds, ok, tc.ahead)
			}
			ca := objects(s.get("/api/v1/ca-profiles")["caProfiles"])[0]
			if o, ok := ca["clockOffset"].(map[string]any); !ok || o["seconds"].(float64) <= 0 {
				t.Errorf("CA profile: %v", ca)
			}
			// Asking the CA its time costs a few reads a version, not one a pass.
			if n, most := s.ca.Requests(pebbletest.PathDirectory)-reads, int(total/renewalDay)+8*s.versionCount(); n > most {
				t.Errorf("the CA's directory was read %d times in %v, want at most %d", n, total, most)
			}

			s.admin().must(202, "POST", "/api/v1/certificates/"+s.certID+"/force-renew", nil)
			s.work()
			if s.versionCount() != 5 {
				t.Fatalf("force renewal: %d versions", s.versionCount())
			}
			// The clock is corrected: the alert closes and nothing else changes.
			s.setAhead(0)
			s.pass()
			if a := s.clockAlert(); a != nil {
				t.Fatalf("alert still open after the correction: %v", a)
			}
			for range int((want + want/2) / tc.step) {
				s.clk.Advance(tc.step)
				s.pass()
				s.newestOutlives()
			}
			if s.versionCount() != 6 || s.clockAlert() != nil || len(s.parked()) != 0 {
				t.Fatalf("%d versions, parked %v, alert %v", s.versionCount(), s.parked(), s.clockAlert())
			}
			s.agesAre(5, want, 2*tc.step+time.Hour)
		})
	}
}

// Further ahead than that, the CA's time would put a renewal past the last sixth
// of the lifetime on this server's own clock, and the header is not believed that
// far: it may have gone wrong since the last certificate. Renewal comes early on
// this clock, no more often than the bound on orders allows, and nothing expires.
func TestAClockFarAheadRenewsEarlyWithinTheBound(t *testing.T) {
	for _, tc := range []struct {
		days  int
		ahead time.Duration
		step  time.Duration
	}{
		{6, 6 * renewalDay * 8 / 10, 2 * time.Hour},
		{6, 9 * renewalDay, 2 * time.Hour},
		{90, 72 * renewalDay, 12 * time.Hour},
	} {
		t.Run(fmt.Sprintf("%dd-%v", tc.days, tc.ahead), func(t *testing.T) {
			validity := time.Duration(tc.days) * renewalDay
			s := newClockSim(t, validity)
			s.setAhead(tc.ahead)
			s.issueFirst()
			var alertID string
			steps := int(3 * validity / tc.step)
			for i := range steps {
				before := len(s.issued)
				s.run(tc.step, tc.step)
				s.newestOutlives()
				alertID = s.checkOffsetAlert(alertID, i == steps-1 || len(s.issued) != before)
			}
			// Two in each half of a lifetime, over six of them.
			if n := s.orders() - 1; n < 6 || n > 13 {
				t.Errorf("%d renewals in three lifetimes\n%s", n, s.jobs())
			}
		})
	}
}

// pausedByDates is a clock far ahead of a CA that sends no usable Date header:
// one unattended order, then the pause.
func pausedByDates(t *testing.T) *clockSim {
	t.Helper()
	validity := 6 * renewalDay
	s := newClockSim(t, validity)
	s.ca.OmitDate(true)
	s.setAhead(validity * 8 / 10)
	s.issueFirst()
	s.run(28*time.Hour, validity/72)
	s.onePausedRenewal("repeated_orders")
	return s
}

// A renewal paused for the dates waits for a person: retrying it would only
// pause it again, and a manual issue or a force renewal replaces it.
func TestAPersonReplacesARenewalPausedForTheClock(t *testing.T) {
	for _, action := range []string{"issue", "force-renew"} {
		t.Run(action, func(t *testing.T) {
			s := pausedByDates(t)
			job := s.parked()[0]
			s.expect(s.get("/api/v1/certificates/"+s.certID), "renewalProblem", "clock_offset")
			s.admin().must(409, "POST", "/api/v1/jobs/"+job["id"].(string)+"/retry", nil)
			if action == "issue" {
				s.run(5*renewalDay, 2*time.Hour) // past NotAfter on this clock
				s.issue()
			} else {
				s.admin().must(202, "POST", "/api/v1/certificates/"+s.certID+"/force-renew", nil)
			}
			s.work()
			if s.versionCount() != 3 {
				t.Fatalf("%s: %d versions, parked %v", action, s.versionCount(), s.parked())
			}
		})
	}
}

// While a renewal is paused the CA is asked its time about once an hour, not at
// every pass of the scheduler.
func TestAPausedRenewalAsksTheCAOnceAnHour(t *testing.T) {
	s := pausedByDates(t)
	if _, err := s.app.DB.SQL().Exec(`UPDATE certificates SET renew_before_days=3`); err != nil {
		t.Fatal(err)
	}
	reads := s.ca.Requests(pebbletest.PathDirectory)
	s.run(6*time.Hour, 5*time.Minute)
	if n := s.ca.Requests(pebbletest.PathDirectory) - reads; n < 5 || n > 7 {
		t.Errorf("the CA was asked %d times in six hours", n)
	}
}

// A pause that rests on the dates ends by itself once the CA says what time it
// is: the CA is asked while the renewal waits. With a clock that is right by
// then, the parked job is withdrawn before the renewal is due and resumed after;
// with a clock still wrong, renewal goes on, on the CA's time.
func TestAPauseEndsWhenTheCAsTimeIsHeard(t *testing.T) {
	for _, tc := range []struct {
		name      string
		corrected bool
		wait      time.Duration // true time before the CA sends its time again
		versions  int
		jobs      int
		// renewBefore, in days, leaves the certificate without ARI polls: only
		// the paused renewal itself asks the CA.
		renewBefore int
	}{
		{"right again, not yet due", true, 0, 2, 3, 0},
		{"right again, not yet due, no polls", true, 0, 2, 3, 3},
		{"right again, due", true, 4 * renewalDay, 3, 3, 0},
		{"still ahead", false, 4 * renewalDay, 3, 3, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := pausedByDates(t)
			if _, err := s.app.DB.SQL().Exec(`UPDATE certificates SET renew_before_days=?`, tc.renewBefore); err != nil {
				t.Fatal(err)
			}
			s.run(tc.wait, time.Hour)
			s.onePausedRenewal("repeated_orders")
			if s.orders() != 2 {
				t.Fatalf("%d orders while paused", s.orders())
			}
			s.ca.OmitDate(false)
			if tc.corrected {
				s.setAhead(0)
			}
			s.clk.Advance(2 * time.Hour)
			s.pass()
			if len(s.parked()) != 0 || s.versionCount() != tc.versions {
				t.Fatalf("%d versions, parked %v; want %d and no pause\n%s", s.versionCount(), s.parked(), tc.versions, s.jobs())
			}
			if a := s.clockAlert(); (a == nil) != tc.corrected {
				t.Errorf("alert %v with the clock corrected=%t", a, tc.corrected)
			}
			var jobs int
			if err := s.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM jobs WHERE kind='issue'`).Scan(&jobs); err != nil || jobs != tc.jobs {
				t.Errorf("%d issue jobs, want %d (%v)\n%s", jobs, tc.jobs, err, s.jobs())
			}
		})
	}
}

// A CA whose responses carry no usable Date header leaves the versions' own
// dates. A clock far ahead places one unattended order and stops (review of
// M5-S3, finding 1: fifteen versions of a 6-day certificate in a week).
func TestClockFarAheadWithoutADateHeaderDoesNotChain(t *testing.T) {
	for _, tc := range []struct {
		days     int
		ahead    float64
		reason   string
		versions int
		total    time.Duration
	}{
		{6, 0.80, "repeated_orders", 2, 7 * renewalDay},
		{6, 1.50, "repeated_orders", 2, 7 * renewalDay},
		{90, 0.80, "repeated_orders", 2, 40 * renewalDay},
		// Here orders are more than a sixth of a lifetime apart, and the two
		// late ones in a row are what stops them.
		{6, 0.60, "late_orders", 3, 7 * renewalDay},
		{90, 0.60, "late_orders", 3, 100 * renewalDay},
	} {
		t.Run(fmt.Sprintf("%dd-ahead%.2f", tc.days, tc.ahead), func(t *testing.T) {
			validity := time.Duration(tc.days) * renewalDay
			s := newClockSim(t, validity)
			s.ca.OmitDate(true)
			s.setAhead(time.Duration(float64(validity) * tc.ahead))
			s.issueFirst()
			s.run(tc.total, validity/72)
			if s.versionCount() != tc.versions || s.orders() != tc.versions {
				t.Fatalf("%d versions, %d orders, want %d", s.versionCount(), s.orders(), tc.versions)
			}
			s.onePausedRenewal(tc.reason)
			if _, ok := healthOffset(s); ok {
				t.Error("an offset is reported although the CA never said its time")
			}
		})
	}
}

// newProductionClockSim is a simulation whose certificate needs an approval for
// every issuance, with the first version issued under one on a clock 80 % ahead
// of a CA that sends no usable Date header.
func newProductionClockSim(t *testing.T) (*clockSim, func(action string) string) {
	t.Helper()
	validity := 6 * renewalDay
	w := newWorldWith(t, worldOptions{caValidity: validity, noDev: true})
	w.ca.DisableARI()
	w.configureCA(options{noBinding: true, certEnvironment: "production"})
	s := &clockSim{world: w, validity: validity, backdate: time.Hour, dated: map[string]bool{}}
	approve := func(action string) string {
		t.Helper()
		return s.approve(s.admin(), map[string]any{"kind": "single_use", "action": action, "reason": "test", "expiresInMinutes": 1440,
			"objects": []map[string]any{{"type": "certificate", "id": s.certID}}})["id"].(string)
	}
	s.ca.OmitDate(true)
	s.setAhead(validity * 8 / 10)
	approve("issue")
	s.issueFirst()
	return s, approve
}

func (s *clockSim) approvalState(id string) any {
	s.t.Helper()
	return s.approvals(s.admin())[id]["state"]
}

// Unattended renewal can run on a single-use approval. A renewal paused for the
// clock does not spend one, and neither does withdrawing the paused job.
func TestAPauseForTheClockSpendsNoSingleUseApproval(t *testing.T) {
	s, approve := newProductionClockSim(t)
	first := approve("renew")
	s.run(14*time.Hour, time.Hour)
	if s.versionCount() != 2 || s.approvalState(first) != "used" {
		t.Fatalf("%d versions, approval %v; want the renewal to have spent it\n%s", s.versionCount(), s.approvalState(first), s.jobs())
	}
	second := approve("renew")
	s.run(14*time.Hour, time.Hour)
	s.onePausedRenewal("repeated_orders")
	if s.orders() != 2 || s.approvalState(second) != "active" {
		t.Fatalf("%d orders, approval %v while paused", s.orders(), s.approvalState(second))
	}
	// The clock is corrected and the CA says its time: the paused job is
	// withdrawn, nothing being due.
	s.setAhead(0)
	s.ca.OmitDate(false)
	s.clk.Advance(2 * time.Hour)
	s.pass()
	if len(s.parked()) != 0 || s.approvalState(second) != "active" {
		t.Fatalf("parked %v, approval %v after the pause ended", s.parked(), s.approvalState(second))
	}
}

// A pause withdraws nothing that is already there: an attempt that was admitted
// under a single-use approval keeps its job, and the approval stays with it.
func TestAPauseForTheClockWithdrawsNoEarlierAttempt(t *testing.T) {
	s, approve := newProductionClockSim(t)
	approve("renew")
	s.run(14*time.Hour, time.Hour)
	// With the CA's time known, the next renewal is due on it.
	s.ca.OmitDate(false)
	s.clk.Advance(2 * time.Hour)
	s.pass()
	due := s.issued[1].Add(-time.Hour + s.validity/2) // the CA's time
	s.clk.Set(due.Add(time.Duration(s.ahead.Load()) - 30*time.Minute))
	s.pass()
	s.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondUnavailable, Times: 100})
	spent := approve("renew")
	s.clk.Advance(time.Hour)
	s.pass()
	jobs := s.jobsOfKind("issue")
	if s.versionCount() != 2 || s.approvalState(spent) != "used" || jobs[0]["state"] == "succeeded" {
		t.Fatalf("approval %v, newest job %v\n%s", s.approvalState(spent), jobs[0], s.jobs())
	}
	// The CA stops sending its time, and what it said grows old: only the dates
	// are left, and they pause. The spacing between attempts has passed by then.
	s.ca.OmitDate(true)
	s.clk.Advance(30 * time.Hour)
	s.pass()
	s.run(3*time.Hour, time.Hour)
	after := s.jobsOfKind("issue")
	if len(after) != len(jobs) || after[0]["id"] != jobs[0]["id"] || after[0]["state"] != jobs[0]["state"] {
		t.Fatalf("the paused certificate's jobs changed: %v, then %v\n%s", jobs[0], after[0], s.jobs())
	}
	s.expect(s.get("/api/v1/certificates/"+s.certID), "renewalProblem", "clock_offset")
}

// A reading of a clock that was behind, older than a version lives, is not
// planned on, and the slow clock says nothing is due while the certificate has
// expired: the CA is asked again.
func TestAnOldReadingOfASlowClockIsRefreshed(t *testing.T) {
	validity := 6 * renewalDay
	s := newClockSim(t, validity)
	if _, err := s.app.DB.SQL().Exec(`UPDATE certificates SET renew_before_days=3`); err != nil {
		t.Fatal(err)
	}
	s.setAhead(-5 * renewalDay)
	s.issueFirst()
	// The server is down for longer than the certificate lives.
	s.clk.Advance(validity + 12*time.Hour)
	s.pass()
	if s.versionCount() != 2 {
		t.Fatalf("%d versions: the expired certificate was not renewed at once\n%s", s.versionCount(), s.jobs())
	}
}

// A CA that stops sending its time does not send a slow clock back to its own
// reading while the certificate lives.
func TestASlowClockStaysOnTheCAsTimeWithoutNewReadings(t *testing.T) {
	validity := 6 * renewalDay
	s := newClockSim(t, validity)
	s.setAhead(-3 * renewalDay)
	s.issueFirst()
	s.ca.OmitDate(true)
	s.run(validity*3/4, 2*time.Hour)
	if s.versionCount() != 2 {
		t.Fatalf("%d versions after three quarters of a lifetime", s.versionCount())
	}
	s.agesAre(1, validity/2, 5*time.Hour)
}

// A clock that swings forward and back does not order on every swing (review of
// M5-S3, finding 3: seven versions of a 6-day certificate within six hours).
// With the CA's Date header none is ordered. Without it one is, because the
// first swing cannot be told from time that passed, and one more after the clock
// has been seen to go back, which lifts the pause the dates asked for. There the
// bound on orders holds, whatever any clock says. A certificate with
// renewBeforeDays has no ARI polls, so nothing has heard from the CA between a
// swing and the scheduler's pass: the CA is asked its time before anything is
// submitted.
func TestSwingingClockIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name        string
		noDate      bool
		renewBefore int
		versions    int
	}{{"with a date header", false, 0, 1}, {"with a date header and no polls", false, 3, 1}, {"without", true, 0, 3}} {
		t.Run(tc.name, func(t *testing.T) {
			validity := 6 * renewalDay
			s := newClockSim(t, validity)
			s.ca.OmitDate(tc.noDate)
			if _, err := s.app.DB.SQL().Exec(`UPDATE certificates SET renew_before_days=?`, tc.renewBefore); err != nil {
				t.Fatal(err)
			}
			s.issueFirst()
			for range 6 {
				s.clk.Advance(30 * time.Minute)
				s.setAhead(validity * 6 / 10)
				s.pass()
				s.clk.Advance(30 * time.Minute)
				s.setAhead(0)
				s.pass()
			}
			if s.versionCount() != tc.versions || s.orders() != tc.versions {
				t.Fatalf("%d versions, %d orders in six hours of a swinging clock, want %d\n%s", s.versionCount(), s.orders(), tc.versions, s.jobs())
			}
		})
	}
}

// A clock behind the CA's renews on the CA's time instead of late by its offset
// (review of M5-S3, finding 2: at three days behind a 6-day certificate expired).
func TestClockBehindRenewsOnTheCAsTime(t *testing.T) {
	validity := 6 * renewalDay
	for _, tc := range []struct {
		behind      time.Duration
		renewBefore int // days; zero: by the lifetime
	}{{36 * time.Hour, 0}, {2 * renewalDay, 0}, {3 * renewalDay, 0}, {3 * renewalDay, 3}} {
		t.Run(fmt.Sprintf("%v-before%d", tc.behind, tc.renewBefore), func(t *testing.T) {
			s := newClockSim(t, validity)
			if _, err := s.app.DB.SQL().Exec(`UPDATE certificates SET renew_before_days=?`, tc.renewBefore); err != nil {
				t.Fatal(err)
			}
			s.setAhead(-tc.behind)
			s.issueFirst()
			s.run(12*renewalDay, 2*time.Hour)
			want := validity / 2
			if tc.renewBefore > 0 {
				want = validity - time.Duration(tc.renewBefore)*renewalDay
			}
			if len(s.issued) < 3 {
				t.Fatalf("%d versions in twelve days", len(s.issued))
			}
			for i := 1; i < len(s.issued); i++ {
				// Measured on the CA's clock, from the version before.
				if age := s.issued[i].Sub(s.issued[i-1].Add(-time.Hour)); age < want-3*time.Hour || age > want+3*time.Hour {
					t.Errorf("version %d came %v after the one before was dated, want %v", i+1, age, want)
				}
			}
			if len(s.parked()) != 0 {
				t.Errorf("parked: %v", s.parked())
			}
			a := s.clockAlert()
			if a == nil || !strings.Contains(a["message"].(string), "behind; renewal runs on the CA's time") {
				t.Errorf("alert: %v", a)
			}
			if seconds, ok := healthOffset(s); !ok || seconds >= 0 {
				t.Errorf("health offset %v %v, want behind", seconds, ok)
			}
		})
	}
}

// Nothing changes for a clock that is right, or wrong by less than matters, with
// or without a Date header: a 90-day certificate renews at two thirds, a 6-day
// one at half, and nothing is parked or alerted.
func TestClockThatIsRightIsNotParked(t *testing.T) {
	for _, tc := range []struct {
		days   int
		ahead  time.Duration
		noDate bool
		total  time.Duration
		every  time.Duration
	}{
		{90, 0, false, 200 * renewalDay, 60 * renewalDay},
		{90, 0, true, 200 * renewalDay, 60 * renewalDay},
		{90, renewalDay, false, 200 * renewalDay, 60 * renewalDay},
		{90, -renewalDay, false, 200 * renewalDay, 60 * renewalDay},
		{6, 0, false, 14 * renewalDay, 3 * renewalDay},
		{6, time.Hour, true, 14 * renewalDay, 3 * renewalDay},
	} {
		t.Run(fmt.Sprintf("%dd-%v-nodate=%t", tc.days, tc.ahead, tc.noDate), func(t *testing.T) {
			s := newClockSim(t, time.Duration(tc.days)*renewalDay)
			s.ca.OmitDate(tc.noDate)
			s.setAhead(tc.ahead)
			s.issueFirst()
			step := tc.every / 120
			s.run(tc.total, step)
			if want := 1 + int((tc.total-step)/tc.every); len(s.issued) != want {
				t.Fatalf("%d versions, want %d", len(s.issued), want)
			}
			for i := 1; i < len(s.issued); i++ {
				if gap := s.issued[i].Sub(s.issued[i-1]); gap < tc.every-2*step-tc.ahead.Abs() || gap > tc.every+2*step+tc.ahead.Abs() {
					t.Errorf("version %d after %v, want about %v", i+1, gap, tc.every)
				}
			}
			if len(s.parked()) != 0 || s.clockAlert() != nil || renewalAlert(s.world, "clock_skew") != nil {
				t.Errorf("parked %v, alerts %v", s.parked(), s.openAlerts())
			}
		})
	}
}

// Delivery is not enabled on a suspended host, and the approval for it is not
// spent: reinstating would put the host in inspect and lose it.
func TestDeliveryIsNotEnabledOnASuspendedHost(t *testing.T) {
	w := workerSetup(t, true)
	path := "/api/v1/hosts/" + w.worker.ID
	_, archive := w.copyBackup()
	w.close()
	w.cfg.Database = filepath.Join(t.TempDir(), "restored.sqlite")
	_, err := (&lifecycle.Service{}).As(lifecycle.Actor{ID: "cli", Role: authz.Admin}).Restore(w.ctx, backup.RestoreOptions{Database: w.cfg.Database, KEKFile: w.cfg.KEKFile, From: archive, Clock: w.clk})
	backupOK(t, err)
	w.open()
	w.worker.URL = workerServer(t, w.world).URL
	c := w.admin()
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	w.singleUse(c, approval.ActionEnableWorkerDelivery, [2]string{"worker_host", w.worker.ID})
	out := c.must(409, "POST", path+"/mode", map[string]string{"mode": "deliver"})
	if text := fmt.Sprint(out); !strings.Contains(text, "suspended after a restore") {
		t.Errorf("refusal: %v", out)
	}
	w.singleUse(c, approval.ActionConfirmWorker, [2]string{"worker_host", w.worker.ID})
	c.must(200, "POST", path+"/reinstate", map[string]string{"fingerprint": w.worker.Fingerprint()})
	// The approval given before is still there to be used.
	w.expect(c.must(200, "POST", path+"/mode", map[string]string{"mode": "deliver"}), "mode", "deliver")
}
