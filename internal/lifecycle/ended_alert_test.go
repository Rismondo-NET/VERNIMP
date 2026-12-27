package lifecycle

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (f *initFixture) alertWords(condition, title string) {
	f.t.Helper()
	a := expiryAlert(f, condition, true)
	if condition == ConditionExpiring && a.RenewalEvidence["expires_at"] == nil {
		f.t.Error("the expiry summary has no date")
	}
	got, summary := notify.Words(a)
	if got != title || strings.Contains(title, "ended") && (strings.Contains(a.Message, "expires") || strings.Contains(summary, "soon") || strings.Contains(summary, "close to")) {
		f.t.Fatalf("%s: title %q, summary %q, message %q, want the title %q", condition, got, summary, a.Message, title)
	}
	// The same words go out by mail and stand in the daily summary.
	var stored string
	f.must(f.db.SQL().QueryRowContext(f.t.Context(), `SELECT payload FROM notification_alert_state WHERE condition=?`, condition).Scan(&stored))
	if !strings.Contains(stored, `"`+title+`"`) {
		f.t.Fatalf("the message is not titled %q: %s", title, stored)
	}
}

// An alert about a certificate that ends soon says so only until it has ended.
func TestAlertsSayThatACertificateHasEnded(t *testing.T) {
	f := newInitFixture(t)
	expiryNotifications(f)
	end := f.clk.Now().Add(5 * 24 * time.Hour)
	seenAt(f, "one", npsInventory(end, npsLeaf))
	f.exec(`UPDATE versions SET not_before_ms=?,not_after_ms=? WHERE id='ver_new'`, store.Ms(end.AddDate(-1, 0, 0)), store.Ms(end))
	ep := f.init.endpoints[0]
	expiryDeployment(f, "old", "ver_served", deploy.StateSucceeded)
	expiryPlan(f, "old", []store.Endpoint{ep})
	expirySeen(f, "old", "seen", ep, end)

	policy, err := f.s.Policy(t.Context())
	f.must(err)
	check := func(manual bool) {
		t.Helper()
		v, err := store.LatestVersion(t.Context(), f.db.SQL(), "cert")
		f.must(err)
		open, err := f.s.openScheduledAlerts(t.Context())
		f.must(err)
		f.must(f.s.checkExpiry(t.Context(), open, policy, v, v.NotAfter.Sub(f.clk.Now()), manual))
	}
	f.watch()
	f.must(f.s.localExpiry(t.Context(), true))
	f.alertWords(unmanagedExpiring+npsLeaf, "Certificate outside VERNIMP expires soon")
	f.alertWords(ConditionExpiring, "Certificate expires soon")
	f.alertWords(liveExpiring+"bind", "Served certificate near expiry")
	check(false)
	f.alertWords(ConditionExpiring, "Certificate expires soon")

	f.clk.Set(end.Add(time.Minute))
	f.watch()
	f.must(f.s.localExpiry(t.Context(), true))
	f.alertWords(unmanagedExpiring+npsLeaf, "Certificate outside VERNIMP has ended")
	f.alertWords(ConditionExpiring, "Certificate has ended")
	f.alertWords(liveExpiring+"bind", "Served certificate has ended")
	check(false)
	f.alertWords(ConditionExpiring, "Certificate has ended")
	check(true)
	f.alertWords(ConditionExpiring, "Certificate has ended")

	// Its successor also ends soon. The alert stays open and is right again.
	f.exec(`UPDATE versions SET not_after_ms=? WHERE id='ver_new'`, store.Ms(f.clk.Now().Add(3*24*time.Hour)))
	check(false)
	f.alertWords(ConditionExpiring, "Certificate expires soon")
	// An uploaded certificate has the same sentence for every version, but its
	// date is the one of the newest.
	check(true)
	next := f.clk.Now().Add(4 * 24 * time.Hour)
	f.exec(`UPDATE versions SET not_after_ms=? WHERE id='ver_new'`, store.Ms(next))
	count := func() (n int) {
		f.must(f.db.SQL().QueryRowContext(t.Context(), `SELECT count(*) FROM notification_outbox`).Scan(&n))
		return n
	}
	messages := count()
	check(true)
	if got := expiryAlert(f, ConditionExpiring, true); got.RenewalEvidence["expires_at"] != next.UTC().Format(time.RFC3339) {
		t.Errorf("the date of the former version stays: %v", got.RenewalEvidence)
	}
	if n := count(); n != messages {
		t.Errorf("a new date sent %d more messages", n-messages)
	}
	updated := expiryAlert(f, ConditionExpiring, true).Updated
	f.clk.Advance(time.Minute)
	check(true)
	if again := expiryAlert(f, ConditionExpiring, true).Updated; !again.Equal(updated) {
		t.Error("the alert is written again although nothing changed")
	}
}

// An older version said "expired" in the alert, but kept the title "expires soon"
// and did not store that the certificate has ended. Nobody is told again.
func TestEndedAlertOfAnOlderVersionGetsItsTitle(t *testing.T) {
	f := newInitFixture(t)
	expiryNotifications(f)
	condition := unmanagedExpiring + npsLeaf
	end := f.clk.Now().Add(5 * 24 * time.Hour)
	seenAt(f, "one", npsInventory(end, npsLeaf))
	f.watch()
	var soon string
	f.must(f.db.SQL().QueryRowContext(t.Context(), `SELECT payload FROM notification_alert_state WHERE condition=?`, condition).Scan(&soon))
	f.clk.Set(end.Add(time.Hour))
	f.watch()
	f.exec(`UPDATE alerts SET renewal_evidence=json_remove(renewal_evidence,'$.ended') WHERE condition=?`, condition)
	f.exec(`UPDATE notification_alert_state SET payload=? WHERE condition=?`, soon, condition)
	f.alertWords(condition, "Certificate outside VERNIMP expires soon")
	f.watch()
	f.alertWords(condition, "Certificate outside VERNIMP has ended")
	expiryCount(f, "notification_outbox", 1)
	expiryCount(f, "audit_log WHERE action='alert.opened'", 1)
	updated := expiryAlert(f, condition, true).Updated
	f.watch()
	if again := expiryAlert(f, condition, true).Updated; !again.Equal(updated) {
		t.Error("the alert is written again every minute")
	}
}
