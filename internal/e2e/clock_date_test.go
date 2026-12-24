package e2e_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// The CA's Date header is not the CA's word on its own: these are the cases in
// which it is wrong while this server's clock is right, or the CA's own dating
// of its certificates is odd.

// dateSays makes the CA's Date header read the CA's time plus d. Certificates
// are still dated on the CA's time.
func (s *clockSim) dateSays(d time.Duration) {
	s.ca.SetDate(func() time.Time { return s.caNow().Add(d) })
}

// renews passes total on the clocks and fails if the certificate expires, or if
// it was ordered more often than about once for each half of its lifetime.
func (s *clockSim) renews(total, step time.Duration) {
	s.t.Helper()
	before := s.orders()
	for range int(total / step) {
		s.run(step, step)
		s.newestOutlives()
	}
	got, want := s.orders()-before, int(total/(s.validity/2))
	if got < want-1 || got > want+1 {
		s.t.Errorf("%d orders in %v, want about %d\n%s", got, total, want, s.jobs())
	}
}

func (s *clockSim) alertSays(parts ...string) {
	s.t.Helper()
	a := s.clockAlert()
	if a == nil {
		s.t.Errorf("no clock alert, want one that says %q", parts)
		return
	}
	message, _ := a["message"].(string)
	for _, p := range parts {
		if !strings.Contains(message, p) {
			s.t.Errorf("alert %q does not say %q", message, p)
		}
	}
}

// A Date header that reads days later than the certificates the CA issues would
// have every new certificate due the moment it arrived. The certificates' dates
// contradict the header, so it is not used.
func TestADateFarAheadOfTheCertificatesPlacesNoStormOfOrders(t *testing.T) {
	s := newClockSim(t, 6*renewalDay)
	s.dateSays(5 * renewalDay)
	s.issueFirst()
	s.run(2*renewalDay, 2*time.Hour)
	if s.orders() != 1 || len(s.parked()) != 0 {
		t.Fatalf("%d orders, parked %v; the certificate is two days old\n%s", s.orders(), s.parked(), s.jobs())
	}
	s.alertSays("not used", "behind by about 5 days")
	// Twenty-four passes have said it once.
	if a := s.clockAlert(); a != nil && a["occurrences"] != float64(1) {
		t.Errorf("occurrences %v, want the alert left as it is while it says the same", a["occurrences"])
	}
	s.renews(12*renewalDay, 2*time.Hour)
}

// Whatever the CA's dating, one unattended order that followed the version
// before within a sixth of its lifetime stops the next.
func TestCertificatesThatAreDueOnArrivalAreNotOrderedAgainAndAgain(t *testing.T) {
	s := newClockSim(t, 6*renewalDay)
	s.backdate = 5 * renewalDay
	s.issueFirst()
	s.run(2*renewalDay, 2*time.Hour)
	if s.orders() != 2 {
		t.Fatalf("%d orders, want the first and one renewal\n%s", s.orders(), s.jobs())
	}
	s.onePausedRenewal("repeated_orders")
	s.alertSays("Certificates paused for this: 1", "dated that certificate from")
}

// A header that is wrong by less than a CA may date a certificate back cannot
// be told from a true one. On a certificate short enough to be due on arrival by
// it, the bound on orders holds, and lifts itself.
func TestOrdersAreBoundedWhateverTheCAsTimeSays(t *testing.T) {
	s := newClockSim(t, renewalDay)
	s.dateSays(20 * time.Hour)
	s.issueFirst()
	s.run(3*time.Hour, time.Hour)
	if s.orders() != 3 {
		t.Fatalf("%d orders, want the first and two renewals\n%s", s.orders(), s.jobs())
	}
	s.onePausedRenewal("order_limit")
	s.alertSays("twice within half its lifetime", "Certificates paused for this: 1")
	for range 2 * 24 {
		s.run(time.Hour, time.Hour)
		s.newestOutlives()
	}
	// Two in each half day, over a little more than two days.
	if n := s.orders(); n < 8 || n > 12 {
		t.Errorf("%d orders in two days\n%s", n, s.jobs())
	}
}

// A date no clock can mean must not wrap into its opposite, and neither clock is
// believed while it is the last thing heard.
func TestADateBeyondBeliefPausesRenewalWithAnAlert(t *testing.T) {
	for _, year := range []int{9999, 1970} {
		t.Run(time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC).Format("2006"), func(t *testing.T) {
			s := newClockSim(t, 6*renewalDay)
			s.issueFirst()
			s.ca.SetDate(func() time.Time { return time.Date(year, 12, 31, 12, 0, 0, 0, time.UTC) })
			s.run(4*renewalDay, 2*time.Hour)
			if s.orders() != 1 {
				t.Fatalf("%d orders on a Date that says %d\n%s", s.orders(), year, s.jobs())
			}
			s.onePausedRenewal("implausible_time")
			s.alertSays("more than 400 days", "paused")
			offset, ok := healthOffset(s)
			if !ok || (year > 2000) != (offset < 0) {
				t.Errorf("offset %v %t: wrong direction for the year %d", offset, ok, year)
			}
			s.ca.SetDate(s.caNow)
			s.run(2*time.Hour, time.Hour)
			if s.orders() != 2 || len(s.parked()) != 0 || s.clockAlert() != nil {
				t.Fatalf("%d orders, parked %v, alert %v after the Date was right again\n%s", s.orders(), s.parked(), s.clockAlert(), s.jobs())
			}
			s.newestOutlives()
		})
	}
}

// A Date header a month behind says that this server is a month ahead. Planning
// on it would postpone every renewal past expiry.
func TestADateAMonthBehindDoesNotLetACertificateExpire(t *testing.T) {
	s := newClockSim(t, 6*renewalDay)
	s.issueFirst()
	s.dateSays(-30 * renewalDay)
	s.renews(12*renewalDay, 2*time.Hour)
	s.alertSays("not used", "ahead by about 30 days")
	if len(s.parked()) != 0 {
		t.Errorf("parked %v", s.parked())
	}
}

// The expiry warning does not depend on which of the two clocks is right.
func TestTheExpiryWarningFiresOnEitherClock(t *testing.T) {
	s := newClockSim(t, 90*renewalDay)
	s.issueFirst()
	s.clk.Advance(80 * renewalDay)
	// The Date says this server is 30 days ahead: on it the certificate has 40
	// days left, on this server's clock 10.
	s.dateSays(-30 * renewalDay)
	// The renewal these passes submit is not run: it would end the warning.
	scheduleRenewal(s.world)
	scheduleRenewal(s.world)
	for _, a := range objects(s.get("/api/v1/alerts")["alerts"]) {
		if a["condition"] == "expiring" && a["state"] == "open" {
			return
		}
	}
	t.Fatalf("no expiry warning\n%s", s.jobs())
}

// The CA's time alone says that a certificate is about to end: the server's
// clock is eighty days behind.
func TestTheExpiryWarningFiresOnTheCAsClockAlone(t *testing.T) {
	s := newClockSim(t, 90*renewalDay)
	s.setAhead(-80 * renewalDay)
	s.issueFirst()
	s.clk.Advance(80 * renewalDay)
	// The renewal this pass submits is not run: it would end the warning.
	scheduleRenewal(s.world)
	for _, a := range objects(s.get("/api/v1/alerts")["alerts"]) {
		if a["condition"] == "expiring" && a["state"] == "open" {
			return
		}
	}
	t.Fatalf("no expiry warning\n%s", s.jobs())
}

// A pause ends when the CA is heard again, also before any renewal is due: the
// CA is asked while the pause is on.
func TestAnImplausiblePauseEndsBeforeTheRenewalIsDue(t *testing.T) {
	s := newClockSim(t, 90*renewalDay)
	// No renewal information is polled for this certificate, so only the pause
	// itself asks the CA.
	if _, err := s.app.DB.SQL().Exec(`UPDATE certificates SET renew_before_days=10`); err != nil {
		t.Fatal(err)
	}
	s.ca.SetDate(func() time.Time { return time.Date(9999, 12, 31, 12, 0, 0, 0, time.UTC) })
	s.issueFirst()
	s.pass()
	s.alertSays("more than 400 days")
	s.ca.SetDate(s.caNow)
	s.run(2*time.Hour, time.Hour)
	if a := s.clockAlert(); a != nil || len(s.parked()) != 0 || s.orders() != 1 {
		t.Fatalf("alert %v, parked %v, %d orders after the Date was right again", a, s.parked(), s.orders())
	}
}

// The same for a pause that rests on the versions' dates, before the next
// renewal is due.
func TestAPauseByDatesEndsBeforeTheRenewalIsDue(t *testing.T) {
	validity := 6 * renewalDay
	s := newClockSim(t, validity)
	// No renewal information is polled, so only the pause asks the CA.
	if _, err := s.app.DB.SQL().Exec(`UPDATE certificates SET renew_before_days=3`); err != nil {
		t.Fatal(err)
	}
	s.ca.OmitDate(true)
	s.setAhead(validity * 8 / 10)
	s.issueFirst()
	for range 24 {
		if s.versionCount() == 2 {
			break
		}
		s.run(time.Hour, time.Hour)
	}
	s.run(time.Hour, time.Hour)
	if s.versionCount() != 2 || len(s.parked()) != 0 {
		t.Fatalf("%d versions, parked %v; want one renewal and none due\n%s", s.versionCount(), s.parked(), s.jobs())
	}
	s.alertSays("paused", "has not been heard")
	s.ca.OmitDate(false)
	s.run(2*time.Hour, time.Hour)
	if a := s.clockAlert(); a == nil || strings.Contains(a["message"].(string), "paused") {
		t.Fatalf("alert %v; want one for a clock ahead and no pause", a)
	}
}

// A request that is refused leaves the pause as it was: nothing was ordered in
// its place.
func TestARefusedIssueLeavesThePausedRenewal(t *testing.T) {
	s, approve := newProductionClockSim(t)
	approve("renew")
	s.run(14*time.Hour, time.Hour)
	approve("renew")
	s.run(14*time.Hour, time.Hour)
	paused := s.onePausedRenewal("repeated_orders")
	s.clk.Advance(7 * renewalDay) // past NotAfter, so that an issue may be asked for
	status, out := s.admin().do("POST", "/api/v1/certificates/"+s.certID+"/issue", nil, nil)
	if status < 400 {
		t.Fatalf("issue without an approval: %d %v", status, out)
	}
	if left := s.parked(); len(left) != 1 || left[0]["id"] != paused["id"] {
		t.Fatalf("the paused renewal is gone after a refused issue: %v\n%s", left, s.jobs())
	}
}

// leftAtLeast passes total on the clocks and fails if the newest version of the
// certificate ever has less than want left on the CA's time.
func (s *clockSim) leftAtLeast(want, total, step time.Duration) {
	s.t.Helper()
	for range int(total / step) {
		s.run(step, step)
		var notAfter int64
		if err := s.app.DB.SQL().QueryRow(`SELECT MAX(not_after_ms) FROM versions`).Scan(&notAfter); err != nil {
			s.t.Fatal(err)
		}
		if left := store.T(notAfter).Sub(s.caNow()); left < want {
			s.t.Fatalf("%v left after %d versions, want at least %v\n%s", left, s.versionCount(), want, s.jobs())
		}
	}
}

// A Date that goes wrong after a certificate was issued correctly is not
// contradicted by it. Saying that this server is ahead, it may bring a renewal
// no later than the last sixth of the lifetime on this server's own clock.
func TestADateThatGoesBehindLaterDoesNotPostponeRenewalPastExpiry(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		validity, after, behind time.Duration
		total, step             time.Duration
	}{
		{"90 days, 50 days behind on day 20", 90 * renewalDay, 20 * renewalDay, 50 * renewalDay, 100 * renewalDay, 6 * time.Hour},
		{"6 days, 70 hours behind", 6 * renewalDay, renewalDay, 70 * time.Hour, 12 * renewalDay, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newClockSim(t, tc.validity)
			s.issueFirst()
			s.run(tc.after, tc.step)
			s.dateSays(-tc.behind)
			// A sixth of the lifetime, less the backdating and a pass.
			s.leftAtLeast(tc.validity/6-time.Hour-tc.step, tc.total, tc.step)
			if len(s.issued) < 2 {
				t.Fatalf("no renewal\n%s", s.jobs())
			}
		})
	}
}

// pausedByTheBound is a certificate that has had its two unattended orders
// within half a lifetime, on a Date that has them due on arrival.
func pausedByTheBound(t *testing.T) *clockSim {
	t.Helper()
	s := newClockSim(t, renewalDay)
	s.dateSays(20 * time.Hour)
	s.issueFirst()
	s.run(3*time.Hour, time.Hour)
	s.onePausedRenewal("order_limit")
	if s.orders() != 3 {
		t.Fatalf("%d orders\n%s", s.orders(), s.jobs())
	}
	return s
}

// Setting the clock back puts the orders that were made in its future. They
// still count, so that the bound does not start over.
func TestSettingTheClockBackDoesNotResetTheBound(t *testing.T) {
	s := pausedByTheBound(t)
	s.setAhead(-4 * time.Hour)
	s.run(3*time.Hour, time.Hour)
	if s.orders() != 3 {
		t.Fatalf("%d orders after the clock was set back\n%s", s.orders(), s.jobs())
	}
	s.onePausedRenewal("order_limit")
}

// An order recorded more than half a lifetime ahead was made on a clock that was
// wrong by more than that. Counting it would stop renewal for as long as the
// clock had been ahead.
func TestACorrectionLargerThanTheWindowDoesNotStopRenewal(t *testing.T) {
	s := pausedByTheBound(t)
	s.setAhead(-3 * renewalDay)
	s.run(time.Hour, time.Hour)
	if s.orders() < 4 {
		t.Fatalf("%d orders after a clock three lifetimes ahead was corrected\n%s", s.orders(), s.jobs())
	}
}

// An early replacement the CA asked for is an order like any other to the
// bound.
func TestAnEarlyReplacementCountsAgainstTheBound(t *testing.T) {
	s := newClockSim(t, renewalDay)
	s.dateSays(20 * time.Hour)
	s.issueFirst()
	for range 6 {
		if s.versionCount() == 2 {
			break
		}
		s.run(time.Hour, time.Hour)
	}
	// As the order of an early replacement is recorded.
	if _, err := s.app.DB.SQL().Exec(`UPDATE versions SET early_replacement=1 WHERE rowid=2`); err != nil {
		t.Fatal(err)
	}
	s.run(3*time.Hour, time.Hour)
	if s.orders() != 3 {
		t.Fatalf("%d orders, want the first and two unattended ones, one of them early\n%s", s.orders(), s.jobs())
	}
	s.onePausedRenewal("order_limit")
}

// Public CAs allow five certificates a week for one exact set of names, however
// many entries here ask for them.
func TestOrdersForOneSetOfNamesAreBoundedAcrossCertificates(t *testing.T) {
	for _, tc := range []struct {
		name  string
		names []string
		same  bool
	}{
		{"the same names, in another order and case", []string{"LAB.example.test", "*.lab.example.test"}, true},
		{"other names", []string{"other.example.test"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			validity := 6 * renewalDay
			s := newClockSim(t, validity)
			s.issueFirst()
			first := s.certID
			// A second entry is issued and twice forced: four orders for its names.
			s.certID = id(s.world, s.admin().must(201, "POST", "/api/v1/certificates", map[string]any{"name": "second", "names": tc.names,
				"caProfileId": s.caID, "dnsProfileId": s.dnsID}))
			s.issue()
			s.work()
			for range 2 {
				s.clk.Advance(time.Minute)
				s.admin().must(202, "POST", "/api/v1/certificates/"+s.certID+"/force-renew", nil)
				s.work()
			}
			s.certID = first
			if s.orders() != 4 {
				t.Fatalf("%d orders\n%s", s.orders(), s.jobs())
			}
			renewed := func() bool {
				var n int
				if err := s.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM versions WHERE certificate_id=?`, first).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n > 1
			}
			// Nothing is due yet, so nothing is paused and nothing is said.
			s.pass()
			if a := s.clockAlert(); a != nil {
				t.Fatalf("alert before any renewal is due: %v", a)
			}
			s.run(validity/2+2*time.Hour, 2*time.Hour)
			if !tc.same {
				if !renewed() {
					t.Fatalf("the first certificate was not renewed\n%s", s.jobs())
				}
				return
			}
			if renewed() {
				t.Fatalf("ordered a fifth time for the same names\n%s", s.jobs())
			}
			s.alertSays("four times in the last seven days", "paused")
			if title := s.clockAlert()["title"]; title != "Renewal paused after recent orders" {
				t.Errorf("no clock is wrong, but the alert is called %q", title)
			}
			// A person still has the fifth.
			s.admin().must(202, "POST", "/api/v1/certificates/"+first+"/force-renew", nil)
			s.work()
			if !renewed() {
				t.Fatalf("force renewal did not order\n%s", s.jobs())
			}
		})
	}
}

// A version that either clock says has ended is not written anywhere, while
// renewal fails and the CA's Date, right or not, is still believed.
func TestAnExpiredVersionIsNotDelivered(t *testing.T) {
	for _, tc := range []struct {
		name string
		says time.Duration // the Date, against the CA's time
		wait time.Duration
	}{
		// The server's clock says valid, the CA's that it has ended.
		{"ended by the CA's time", 10 * renewalDay, 3 * renewalDay},
		// The CA's time says valid, this server's that it has ended.
		{"ended by this server's clock", -5 * renewalDay, 7 * renewalDay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newClockSimWithDevice(t, 6*renewalDay)
			s.bind(nil)
			s.issueFirst()
			before := s.dev.ServedFingerprint()
			s.dateSays(tc.says)
			s.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondUnavailable, Times: 1000})
			s.clk.Advance(tc.wait)
			s.pass()
			s.pass()
			// A person asking for it is told no, at once or by the delivery job.
			s.admin().do("POST", "/api/v1/consumers/"+s.consumerID+"/redeploy", map[string]any{"bindingId": s.bindingID, "versionNumber": 1}, nil)
			s.work()
			if s.versionCount() != 1 {
				t.Fatalf("renewal did not fail: %d versions\n%s", s.versionCount(), s.jobs())
			}
			if now := s.dev.ServedFingerprint(); now != before {
				t.Fatalf("an expired version was written\n%s", s.jobs())
			}
			refused := 0
			for _, j := range s.jobsOfKind("deploy") {
				why, _ := j["cause"].(map[string]any)
				if why["code"] == "version_expired" && j["state"] != "succeeded" {
					refused++
				}
			}
			if refused == 0 {
				t.Fatalf("no delivery refused as expired\n%s", s.jobs())
			}
			if alerts := s.openAlerts(); !slices.ContainsFunc(alerts, func(c string) bool { return strings.HasPrefix(c, "deploy") }) {
				t.Errorf("open alerts %v, want one for the refused delivery", alerts)
			}
		})
	}
}

// The limit Let's Encrypt sets is its own: orders at another ACME server for the
// same names do not count against it.
func TestOrdersAtAnotherCADoNotCountAgainstTheNames(t *testing.T) {
	for _, tc := range []struct {
		name      string
		directory string
		renews    bool
	}{
		{"another directory", "https://other.invalid/dir", true},
		{"the same directory under a second profile", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			validity := 6 * renewalDay
			s := newClockSim(t, validity)
			s.issueFirst()
			first := s.certID
			s.certID = id(s.world, s.admin().must(201, "POST", "/api/v1/certificates", map[string]any{"name": "second",
				"names": []string{"*.lab.example.test", "lab.example.test"}, "caProfileId": s.caID, "dnsProfileId": s.dnsID}))
			s.issue()
			s.work()
			for range 2 {
				s.clk.Advance(time.Minute)
				s.admin().must(202, "POST", "/api/v1/certificates/"+s.certID+"/force-renew", nil)
				s.work()
			}
			// Record the second entry and its three orders under another profile.
			ca, err := store.GetCAProfile(s.ctx, s.app.DB.SQL(), s.caID)
			if err != nil {
				t.Fatal(err)
			}
			ca.ID, ca.Name = "ca_second", "second"
			if tc.directory != "" {
				ca.DirectoryURL = tc.directory
			}
			if err := store.CreateCAProfile(s.ctx, s.app.DB.SQL(), ca); err != nil {
				t.Fatal(err)
			}
			if _, err := s.app.DB.SQL().Exec(`UPDATE acme_orders SET ca_profile_id=? WHERE certificate_id=?`, ca.ID, s.certID); err != nil {
				t.Fatal(err)
			}
			if _, err := s.app.DB.SQL().Exec(`UPDATE certificates SET ca_profile_id=?, paused=1 WHERE id=?`, ca.ID, s.certID); err != nil {
				t.Fatal(err)
			}
			s.certID = first
			s.run(validity/2+2*time.Hour, 2*time.Hour)
			var n int
			if err := s.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM versions WHERE certificate_id=?`, first).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if (n > 1) != tc.renews {
				t.Fatalf("%d versions of the first certificate, renews %t\n%s", n, tc.renews, s.jobs())
			}
		})
	}
}
