package e2e_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

func TestNotificationApprovalDueCauseAndScope(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.cfg.PublicURL = "https://console.example.test:8443"
	w.restart()
	w.configure(options{})
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	c := w.admin()
	ch := id(w, c.must(201, "POST", channelPath, webhookInput("Approvals", h, "")))
	rules := objects(c.must(200, "GET", rulePath, nil)["rules"])
	for _, r := range rules {
		c.must(204, "DELETE", rulePath+"/"+r["id"].(string), nil)
	}
	c.must(201, "POST", rulePath, map[string]any{"name": "One certificate", "delivery": notify.Immediately,
		"events": []string{notify.ApprovalDue}, "certificate_ids": []string{w.certID}, "channel_ids": []string{ch}})
	raiseNotify(w, "not-my-certificate", notify.ApprovalDue)
	if err := w.app.Audit.RaiseAlertWithEvidence(w.ctx, w.app.DB.SQL(), "certificate", w.certID, notify.ApprovalDue, "response body excluded", map[string]any{
		"action": "renew", "approval_kind": "standing", "due_at": w.clk.Now().Add(time.Hour).Format(time.RFC3339), "endpoint": "https://secret.invalid/token",
	}); err != nil {
		t.Fatal(err)
	}
	notifyTick(w)
	requests := h.Requests()
	if len(requests) != 1 {
		t.Fatalf("expected one routed approval, got %d", len(requests))
	}
	var m notify.Message
	if err := json.Unmarshal(requests[0].Body, &m); err != nil {
		t.Fatal(err)
	}
	if m.Event != notify.ApprovalDue || m.Object == nil || m.Object.ID != w.certID || m.Object.Name == w.certID ||
		m.Cause == nil || m.Cause.Code != notify.ApprovalDue || m.Cause.Evidence["approvalKind"] != "standing" || m.Cause.Evidence["action"] != "renew" ||
		m.URL != "https://console.example.test:8443/#certificates/"+w.certID || m.NextAction == "" {
		t.Fatalf("wrong approval notification: %+v", m)
	}
	if strings.Contains(string(requests[0].Body), "token") || strings.Contains(string(requests[0].Body), "response body") {
		t.Fatal("notification copied unsafe input")
	}
}

func TestNotificationRenewalDidNotExtendExpiry(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	c := w.admin()
	ch := id(w, c.must(201, "POST", channelPath, webhookInput("Renewals", h, "")))
	for _, r := range objects(c.must(200, "GET", rulePath, nil)["rules"]) {
		c.must(204, "DELETE", rulePath+"/"+r["id"].(string), nil)
	}
	c.must(201, "POST", rulePath, map[string]any{"name": "Warnings only", "delivery": notify.Immediately,
		"events": []string{notify.Warning}, "certificate_ids": []string{w.certID}, "channel_ids": []string{ch}})
	const condition = "renewal_not_extended"
	before := w.clk.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	after := before.Add(-time.Hour)
	err := w.app.Audit.RaiseAlertEpisode(w.ctx, w.app.DB.SQL(), "certificate", w.certID, condition, "excluded text", map[string]any{
		"previous_expires_at": before.Format(time.RFC3339), "expires_at": after.Format(time.RFC3339), "action": "force_renew",
	})
	if err != nil {
		t.Fatal(err)
	}
	notifyTick(w)
	requests := h.Requests()
	if len(requests) != 1 {
		t.Fatalf("expected one warning, got %d", len(requests))
	}
	var m notify.Message
	if err := json.Unmarshal(requests[0].Body, &m); err != nil {
		t.Fatal(err)
	}
	if m.Event != notify.Warning || m.Cause == nil || m.Cause.Code != condition || m.Cause.Severity != "warning" ||
		m.Cause.Evidence["action"] != "force_renew" || m.Cause.Evidence["previous_expires_at"] == "" || m.Cause.Evidence["expires_at"] == "" ||
		m.NextAction == "" || strings.Contains(string(requests[0].Body), "excluded text") {
		t.Fatal("renewal warning missing, incomplete or contains unsafe detail")
	}
}

func TestNotificationAlertChangesAndFlapping(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	c := w.admin()
	ch := id(w, c.must(201, "POST", channelPath, webhookInput("Alerts", h, "")))
	m14KeepImmediateRules(c)
	c.must(201, "POST", rulePath, map[string]any{"name": "Resolutions", "events": []string{notify.Resolved}, "channel_ids": []string{ch}, "delivery": notify.Immediately})
	raiseNotify(w, "same", "test_alert")
	notifyTick(w)
	raiseNotify(w, "same", "test_alert")
	notifyTick(w)
	closeAlert := func() {
		t.Helper()
		if err := w.app.Audit.CloseAlert(w.ctx, w.app.DB.SQL(), "system", "same", "test_alert"); err != nil {
			t.Fatal(err)
		}
	}
	closeAlert()
	notifyTick(w)
	raiseNotify(w, "same", "test_alert")
	notifyTick(w)
	closeAlert()
	notifyTick(w)
	if n := len(h.Requests()); n != 2 {
		t.Fatalf("flapping produced %d messages; want failure and resolution", n)
	}
	w.clk.Advance(time.Hour)
	notifyTick(w)
	if n := len(h.Requests()); n != 2 {
		t.Fatalf("closed alert sent its deferred reopening: %d messages", n)
	}
	raiseNotify(w, "same", "test_alert")
	// A producer may report a changed classification for the same condition.
	if err := w.app.Audit.RaiseAlertWithEvidence(w.ctx, w.app.DB.SQL(), "system", "same", "test_alert", "severity changed", map[string]any{"cause_code": "device_unreachable", "severity": "error"}); err != nil {
		t.Fatal(err)
	}
	notifyTick(w)
	if n := len(h.Requests()); n != 3 {
		t.Fatalf("new cause after the throttle window did not send: %d messages", n)
	}
}

func TestNotificationRenewalSuccessOnlyInScheduledSummary(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	// Leave at least one full hour for issuance and renewal before the
	// first weekly summary, even when the test starts just before 09:00.
	w.clk.Set(w.clk.Now().UTC().Truncate(time.Hour).Add(time.Hour))
	w.configure(options{})
	h := notifydouble.StartWebhook(t, w.clk.Now(), func(resp http.ResponseWriter, _ *http.Request, _ int) { resp.WriteHeader(204) })
	c := w.admin()
	id(w, c.must(201, "POST", channelPath, webhookInput("Weekly", h, "")))
	// A first issuance without any backup opens the "no backup" warning, which
	// is sent like any other alert. This test is about renewals, so the warning
	// is switched off here; backup_roundtrip_test covers it.
	c.must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": true, "renewalAttempts": 5, "renewalSpacingMinutes": 720, "backupMaxAgeDays": 0})
	w.issue()
	w.drive()
	if got := notificationOutbox(w); len(got) != 0 {
		t.Fatalf("first issuance is not a renewal: %+v", got)
	}
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	if err := w.driveUntil(func() bool {
		var n int
		if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM versions`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 2
	}); err != nil {
		t.Fatal(err)
	}
	var complete int
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM notification_renewals WHERE completed_ms IS NOT NULL`).Scan(&complete); err != nil {
		t.Fatal(err)
	}
	if complete != 0 {
		t.Fatal("renewal succeeded before any delivery verified")
	}
	w.drive()
	raiseNotify(w, "failure-before-digest", "test_condition")
	notifyTick(w)
	if len(h.Requests()) != 1 {
		t.Fatal("failure did not send immediately, or success sent immediately")
	}
	rules, err := w.app.Service.Notifications.Rules(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var due time.Time
	for _, r := range rules {
		if r.NextAt != nil {
			due = *r.NextAt
		}
	}
	if due.IsZero() {
		t.Fatal("no default summary rule")
	}
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE versions SET not_after_ms=? WHERE id=?`, store.Ms(due.Add(24*time.Hour)), v.ID); err != nil {
		t.Fatal(err)
	}
	w.approve(w.admin(), map[string]any{"kind": "single_use", "action": "force_renew", "objects": []map[string]any{{"type": "certificate", "id": w.certID}}})
	// Move the approval deadline into the summary window without crossing the
	// approval API's real lifetime policy in this digest-only fixture.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE approvals SET expires_ms=? WHERE state='active'`, store.Ms(due.Add(2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	w.clk.Set(due.Add(-time.Second))
	notifyTick(w)
	if len(h.Requests()) != 1 {
		t.Fatal("summary arrived before its due time")
	}
	w.clk.Set(due)
	notifyTick(w)
	requests := h.Requests()
	if len(requests) != 2 {
		t.Fatalf("expected one immediate message and one digest, got %d", len(requests))
	}
	var m notify.Message
	if err := json.Unmarshal(requests[1].Body, &m); err != nil {
		t.Fatal(err)
	}
	d := m.Summary
	if m.Event != notify.Summary || d == nil || len(d.Renewals) != 1 || len(d.Deliveries) < 2 || len(d.OpenAlerts) == 0 ||
		len(d.UpcomingExpiries) != 1 || len(d.UpcomingApprovals) != 1 || len(d.CollectedEvents) != 1 {
		t.Fatalf("summary incomplete: %+v", d)
	}
	if err := w.app.Audit.CheckAnchor(w.ctx, d.AuditHead.Seq, d.AuditHead.Hash); err != nil {
		t.Fatal(err)
	}
}

func TestNotificationWeeklyScheduleAcrossDaylightSaving(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	// Begin in the future relative to the harness's bootstrap so no sessions
	// move backwards; the fixed test date crosses the March 2028 US DST change.
	c := w.admin()
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	// Find the next spring change in the zone rather than relying on today's year.
	year := w.clk.Now().Year() + 1
	firstSunday := time.Date(year, time.March, 1, 9, 0, 0, 0, loc)
	firstSunday = firstSunday.AddDate(0, 0, (7-int(firstSunday.Weekday()))%7)
	base := firstSunday.Add(-time.Hour)
	w.clk.Set(base)
	c = w.admin()
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	ch := id(w, c.must(201, "POST", channelPath, webhookInput("Local weekly", h, "")))
	for _, r := range objects(c.must(200, "GET", rulePath, nil)["rules"]) {
		c.must(204, "DELETE", rulePath+"/"+r["id"].(string), nil)
	}
	c.must(201, "POST", rulePath, map[string]any{"name": "New York Sunday", "delivery": notify.Collected, "events": []string{notify.Summary}, "channel_ids": []string{ch},
		"schedule": map[string]any{"frequency": "weekly", "weekday": 0, "hour": 9, "time_zone": "America/New_York"}})
	for i, at := range []time.Time{firstSunday, firstSunday.Add(167 * time.Hour)} {
		w.clk.Set(at.Add(-time.Second))
		notifyTick(w)
		if len(h.Requests()) != i {
			t.Fatal("digest sent before the local hour")
		}
		w.clk.Set(at)
		notifyTick(w)
		if n := len(h.Requests()); n != i+1 {
			t.Fatalf("digest did not send at %s; received %d", at, n)
		}
	}
}
