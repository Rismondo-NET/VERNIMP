package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// Pebble signs on its real clock with a fixed lifetime. Run both orders against
// Pebble, then model a product expiring on a fixed date in the scheduler's
// version dates. The second version has a shorter lifetime, starting at its
// actual order time on the test clock.
func fixedExpiryRenewal(t *testing.T, shorterBy time.Duration) (*world, store.Version) {
	t.Helper()
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	first := renewalVersion(w)
	due, _ := renewalAt(w)
	w.clk.Set(due.Add(time.Minute))
	w.drive()
	second := renewalVersion(w)
	if first.ID == second.ID || w.versionCount() != 2 {
		t.Fatalf("expected one unattended renewal: %s", w.jobs())
	}
	expiry := first.NotAfter.Add(-renewalDay)
	if _, err := w.app.DB.SQL().Exec(`UPDATE versions SET not_after_ms=? WHERE id=?`, expiry.UnixMilli(), first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.DB.SQL().Exec(`UPDATE versions SET not_before_ms=?, not_after_ms=?, clock_disagreement_ms=NULL WHERE id=?`,
		orderedAt(w, second).UnixMilli(), expiry.Add(-shorterBy).UnixMilli(), second.ID); err != nil {
		t.Fatal(err)
	}
	second = renewalVersion(w)
	// Replace Pebble's default window too. It is based on the unadjusted
	// lifetime and would appear to ask for an immediate early replacement.
	setARIWindow(w, second, second.NotAfter.Add(-9*renewalDay), second.NotAfter.Add(-8*renewalDay))
	w.clk.Advance(6 * time.Hour)
	scheduleRenewal(w)
	return w, second
}

func TestRenewalFixedExpirySurvivesRestartAndResumesAfterRepair(t *testing.T) {
	w, second := fixedExpiryRenewal(t, 0)
	scheduleRenewal(w)
	alert := renewalAlert(w, "renewal_not_extended")
	if alert == nil {
		t.Fatal("automatic renewal at the same expiry did not warn the operator")
	}
	w.restart()
	w.clk.Set(second.NotAfter.Add(-renewalDay))
	for range 3 {
		scheduleRenewal(w)
	}
	if got := renewalAlert(w, "renewal_not_extended"); got == nil || got["id"] != alert["id"] {
		t.Fatalf("lost or duplicated alert after restart: %v", got)
	}
	if renewalJobs(w) != 2 || w.ca.Requests(pebbletest.PathNewOrder) != 2 || renewalVersion(w).ID != second.ID {
		t.Fatalf("automatic order after no gain in validity: %s", w.jobs())
	}
	view := w.get("/api/v1/certificates/" + w.certID)
	w.expect(view, "renewalSource", "held")
	w.expect(view, "renewalProblem", "renewal_not_extended")
	if view["renewalStartsAt"] != nil {
		t.Fatalf("held certificate has a next order: %v", view["renewalStartsAt"])
	}
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	third := renewalVersion(w)
	if !third.NotAfter.After(second.NotAfter) || w.versionCount() != 3 || renewalAlert(w, "renewal_not_extended") != nil {
		t.Fatalf("manual renewal did not restore automatic scheduling: %s", w.jobs())
	}
	renewalAt(w)
}

func TestRenewalFixedExpiryAllowsEarlyARIReplacement(t *testing.T) {
	w, second := fixedExpiryRenewal(t, 0)
	w.setRenewalPolicy(5, 120)
	w.clk.Advance(6 * time.Hour)
	setARIWindow(w, second, w.clk.Now().Add(-2*time.Hour), w.clk.Now().Add(-time.Hour))
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathFinalize, Mode: pebbletest.DropAfterServing})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondUnavailable, Times: engine.DefaultPolicy.MaxAttempts})
	w.drive()
	jobs := objects(w.get("/api/v1/jobs")["jobs"])
	if jobs[0]["state"] != "needs_attention" || w.versionCount() != 2 {
		t.Fatalf("expected the early replacement to park pending collection: %s", w.jobs())
	}
	w.admin().must(409, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.ca.ClearFaults()
	w.restart()
	// The early exception no longer applies. Collect the already issued
	// certificate even though a new automatic order would be on hold.
	w.clk.Set(second.NotAfter.Add(-7 * renewalDay))
	// Stop at collection. Pebble signs on its real clock, so this new leaf
	// already appears due on the advanced clock (see review_fixes_test.go).
	if err := w.driveUntil(func() bool {
		recovered, err := w.app.Engine.Job(w.ctx, jobs[0]["id"].(string))
		return err == nil && recovered.State == engine.JobSucceeded
	}); err != nil {
		t.Fatal(err)
	}
	if renewalJobs(w) != 3 ||
		w.ca.Requests(pebbletest.PathNewOrder) != 3 || w.ca.Requests(pebbletest.PathFinalize) != 3 {
		t.Fatalf("the finalized replacement was lost or reordered: %s", w.jobs())
	}
	var early bool
	if err := w.app.DB.SQL().QueryRow(`SELECT early_replacement FROM versions WHERE id=?`, renewalVersion(w).ID).Scan(&early); err != nil {
		t.Fatal(err)
	}
	if !early || w.versionCount() != 3 {
		t.Fatalf("CA-requested early replacement did not run exactly once: %s", w.jobs())
	}
}

// A CA that shortens its lifetimes, or a template with a shorter one, gives a
// new certificate that ends before the one it replaces. That alone does not
// stop renewal. The CA has to do it again before automatic orders are held.
func TestRenewalShorterExpiryContinuesUntilItRepeats(t *testing.T) {
	w, second := fixedExpiryRenewal(t, renewalDay)
	if alert := renewalAlert(w, "renewal_not_extended"); alert != nil {
		t.Fatalf("one shorter certificate stopped automatic renewal: %v", alert)
	}
	due, view := renewalAt(w)
	source := view["renewalSource"]
	if source == "held" || !due.Before(second.NotAfter) {
		t.Fatalf("renewal is planned for %s by %v; the certificate ends at %s", due, source, second.NotAfter)
	}
	w.clk.Set(due.Add(time.Minute))
	w.drive()
	third := renewalVersion(w)
	if third.ID == second.ID || w.versionCount() != 3 {
		t.Fatalf("the shorter certificate was not renewed: %s", w.jobs())
	}
	if _, err := w.app.DB.SQL().Exec(`UPDATE versions SET not_before_ms=?, not_after_ms=?, clock_disagreement_ms=NULL WHERE id=?`,
		orderedAt(w, third).UnixMilli(), second.NotAfter.Add(-renewalDay).UnixMilli(), third.ID); err != nil {
		t.Fatal(err)
	}
	third = renewalVersion(w)
	jobs := renewalJobs(w)
	w.clk.Set(third.NotAfter.Add(time.Hour))
	scheduleRenewal(w)
	alert := renewalAlert(w, "renewal_not_extended")
	if renewalJobs(w) != jobs || alert == nil || renewalAlert(w, "expiring") == nil {
		t.Fatalf("expiry bypassed the hold or suppressed the expiry alert: %s", w.jobs())
	}
	cause, _ := alert["cause"].(map[string]any)
	evidence, _ := cause["evidence"].(map[string]any)
	w.expect(evidence, "action", "force_renew")
	w.expect(evidence, "expires_at", third.NotAfter.UTC().Format(time.RFC3339))
	w.expect(evidence, "previous_expires_at", second.NotAfter.UTC().Format(time.RFC3339))
	// A template with a shorter lifetime explains the earlier end.
	setTemplate := func(version string) {
		t.Helper()
		if _, err := w.app.DB.SQL().Exec(`UPDATE jobs SET params=json_set(params,'$.template_version',?) WHERE id=(SELECT job_id FROM acme_orders WHERE id=?)`, version, third.OrderID); err != nil {
			t.Fatal(err)
		}
	}
	setTemplate("tplv_shorter")
	if view := w.get("/api/v1/certificates/" + w.certID); view["renewalSource"] == "held" {
		t.Fatal("a certificate from another template version is held")
	}
	setTemplate("")
	w.expect(w.get("/api/v1/certificates/"+w.certID), "renewalSource", "held")
	// A replacement account must get its own chance to renew. Simulate the
	// orders from the old account without changing Pebble's active credentials.
	if _, err := w.app.DB.SQL().Exec(`UPDATE acme_orders SET account_url=account_url||'/old' WHERE certificate_id=?`, w.certID); err != nil {
		t.Fatal(err)
	}
	scheduleRenewal(w)
	if renewalJobs(w) != jobs+1 || renewalAlert(w, "renewal_not_extended") != nil {
		t.Fatalf("account replacement did not restore scheduling: %s", w.jobs())
	}
}
