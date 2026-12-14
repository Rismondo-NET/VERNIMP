package e2e_test

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

func TestReopenedAlertIsSentOnceWithCurrentCauseAfterThrottle(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	c := w.admin()
	ch := id(w, c.must(201, "POST", channelPath, webhookInput("Transitions", h, "")))
	m14KeepImmediateRules(c)
	c.must(201, "POST", rulePath, map[string]any{"name": "Resolution", "events": []string{notify.Resolved}, "channel_ids": []string{ch}, "delivery": notify.Immediately})
	const cond = "test_alert"
	raiseNotify(w, "object", cond)
	notifyTick(w)
	if err := w.app.Audit.CloseAlert(w.ctx, w.app.DB.SQL(), "system", "object", cond); err != nil {
		t.Fatal(err)
	}
	notifyTick(w)
	w.clk.Advance(10 * time.Minute)
	raiseNotify(w, "object", cond)
	deadline := w.clk.Now().Add(15 * time.Minute).UTC().Format(time.RFC3339)
	// This same-code update must refresh the deferred payload without itself
	// generating a transition. A restart must not lose it.
	if err := w.app.Audit.RaiseAlertWithEvidence(w.ctx, w.app.DB.SQL(), "system", "object", cond, "updated", map[string]any{"due_at": deadline}); err != nil {
		t.Fatal(err)
	}
	w.restart()
	w.clk.Advance(50*time.Minute - time.Millisecond)
	notifyTick(w)
	if len(h.Requests()) != 2 {
		t.Fatalf("throttled message sent before due: %d", len(h.Requests()))
	}
	w.clk.Advance(time.Millisecond)
	notifyTick(w)
	for range 6 {
		w.clk.Advance(time.Hour)
		raiseNotify(w, "object", cond)
		notifyTick(w)
	}
	reqs := h.Requests()
	if len(reqs) != 3 {
		t.Fatalf("expected one deferred failure after resolved; got %d requests", len(reqs))
	}
	var m notify.Message
	if err := json.Unmarshal(reqs[2].Body, &m); err != nil {
		t.Fatal(err)
	}
	if m.Event != notify.Failure || m.Cause == nil || m.Cause.Evidence["due_at"] != deadline {
		t.Fatalf("deferred cause was stale: %+v", m.Cause)
	}
}

func TestRestoredNotificationOutboxStaysSilentUntilAcknowledged(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	c := w.admin()
	ch := id(w, c.must(201, "POST", channelPath, webhookInput("Restored channel", h, "")))
	raiseNotify(w, "pending-before-restore", "test_alert")
	_, archive := w.copyBackup()
	w.close()
	w.cfg.Database = filepath.Join(t.TempDir(), "restored")
	_, err := backup.Restore(w.ctx, backup.RestoreOptions{Database: w.cfg.Database, From: archive, KEKFile: w.cfg.KEKFile, Clock: w.clk})
	backupOK(t, err)
	w.open()
	var state, reason string
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT state,json_extract(result,'$.cause.code') FROM notification_outbox`).Scan(&state, &reason))
	if state != "cancelled" || reason != "notification_cancelled_by_restore" {
		t.Fatalf("restored row was %s/%s", state, reason)
	}
	c = w.admin()
	c.must(409, "POST", channelPath+"/"+ch+"/test", nil)
	raiseNotify(w, "during-quarantine", "test_alert")
	notifyTick(w)
	if len(h.Requests()) != 0 {
		t.Fatal("quarantined instance sent traffic")
	}
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	raiseNotify(w, "after-acknowledgement", "test_alert")
	for range 3 {
		notifyTick(w)
	}
	reqs := h.Requests()
	if len(reqs) != 2 {
		t.Fatalf("expected only new events (during and after quarantine), got %d", len(reqs))
	}
}

func TestChannelDestinationChangeDoesNotReuseStoredCredentials(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := w.admin()
	pass := newNotificationSecret()
	opts := notifydouble.SMTPOptions{Mode: "starttls", Username: "relay", Password: pass}
	a, b := notifydouble.StartSMTP(t, w.clk.Now(), opts), notifydouble.StartSMTP(t, w.clk.Now(), opts)
	ch := id(w, c.must(201, "POST", channelPath, smtpInput("Relay", a, "starttls", opts.Username, pass)))
	in := smtpInput("Relay", b, "starttls", opts.Username, pass)
	delete(in, "secrets")
	c.must(400, "PUT", channelPath+"/"+ch, in)
	c.must(200, "POST", channelPath+"/"+ch+"/test", nil)
	_, oldAuth, _ := a.Snapshot()
	_, newAuth, _ := b.Snapshot()
	if oldAuth != 1 || newAuth != 0 {
		t.Fatal("refused edit did not preserve original SMTP destination")
	}
	c.must(200, "PUT", channelPath+"/"+ch, smtpInput("Relay", b, "starttls", opts.Username, pass))
	c.must(200, "POST", channelPath+"/"+ch+"/test", nil)
	_, newAuth, _ = b.Snapshot()
	if newAuth != 1 {
		t.Fatal("explicit replacement password not used")
	}
	ha, hb := notifydouble.StartWebhook(t, w.clk.Now(), nil), notifydouble.StartWebhook(t, w.clk.Now(), nil)
	key := newNotificationSecret()
	wh := id(w, c.must(201, "POST", channelPath, webhookInput("Webhook", ha, key)))
	changed := webhookInput("Webhook", hb, key)
	delete(changed["secrets"].(map[string]any), "secret")
	c.must(400, "PUT", channelPath+"/"+wh, changed)
	c.must(200, "POST", channelPath+"/"+wh+"/test", nil)
	if len(ha.Requests()) != 1 || len(hb.Requests()) != 0 {
		t.Fatal("refused edit did not preserve the original webhook")
	}
}

func TestSummaryCollapsesMissedSlotsIntoOneDigest(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	w.admin().must(201, "POST", channelPath, webhookInput("Weekly", h, ""))
	rules, err := w.app.Service.Notifications.Rules(w.ctx)
	backupOK(t, err)
	var first time.Time
	for _, r := range rules {
		if r.NextAt != nil {
			first = *r.NextAt
		}
	}
	if first.IsZero() {
		t.Fatal("no summary rule")
	}
	w.clk.Set(first)
	notifyTick(w)
	now := first.Add(4*7*24*time.Hour + time.Hour)
	w.clk.Set(now)
	for range 5 {
		notifyTick(w)
	}
	reqs := h.Requests()
	if len(reqs) != 2 {
		t.Fatalf("sent %d summaries, want one normal and one catch-up", len(reqs))
	}
	var m notify.Message
	backupOK(t, json.Unmarshal(reqs[1].Body, &m))
	if d := m.Summary; d == nil || !d.From.Equal(first) || !d.Through.Equal(now) || !d.Next.After(now) {
		t.Fatalf("wrong catch-up time range: %+v", d)
	}
}

func TestSummaryCatchupUsesLastAcceptedPeriod(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), func(r http.ResponseWriter, _ *http.Request, n int) {
		if n == 2 {
			r.WriteHeader(503)
			return
		}
		r.WriteHeader(204)
	})
	w.admin().must(201, "POST", channelPath, webhookInput("Weekly", h, ""))
	rules, err := w.app.Service.Notifications.Rules(w.ctx)
	backupOK(t, err)
	var first time.Time
	for _, r := range rules {
		if r.NextAt != nil {
			first = *r.NextAt
		}
	}
	if first.IsZero() {
		t.Fatal("no summary schedule")
	}
	const week = 7 * 24 * time.Hour
	w.clk.Set(first)
	notifyTick(w)
	w.clk.Set(first.Add(week))
	notifyTick(w)
	// The second summary was not accepted, and its retry was pending when
	// the process went down. Only the newer catch-up should now be sent.
	w.restart()
	now := first.Add(4*week + time.Hour)
	w.clk.Set(now)
	for range 5 {
		notifyTick(w)
	}
	reqs := h.Requests()
	if len(reqs) != 3 {
		t.Fatalf("sent %d requests; want one accepted, one failed and just one catch-up", len(reqs))
	}
	var m notify.Message
	backupOK(t, json.Unmarshal(reqs[2].Body, &m))
	if d := m.Summary; d == nil || !d.From.Equal(first) || !d.Through.Equal(now) {
		t.Fatalf("catch-up starts at the wrong boundary: %+v", d)
	}
}

func TestNotificationHistoryPrunesInBoundedBatches(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	c := w.admin()
	ch := id(w, c.must(201, "POST", channelPath, webhookInput("History", h, "")))
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	v := renewalVersion(w)
	now, old := store.Ms(w.clk.Now()), store.Ms(w.clk.Now().Add(-91*24*time.Hour))
	db := w.app.DB.SQL()
	_, err := db.Exec(`WITH RECURSIVE rows(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM rows WHERE i<101)
 INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms)
 SELECT 'row'||i,?,'History','test','event'||i,'{}','system',CASE WHEN i=101 THEN 'cancelled' ELSE 'sent' END,?,? FROM rows`, ch, old, old)
	backupOK(t, err)
	_, err = db.Exec(`INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms)
 VALUES('recent',?,'History','test','recent','{}','system','sent',?,?),('parked',?,'History','test','parked','{}','system','parked',?,?)`, ch, now, now, ch, old, old)
	backupOK(t, err)
	_, err = db.Exec(`INSERT INTO notification_alert_throttle VALUES('system','old','condition',?),('system','recent','condition',?)`, old, now)
	backupOK(t, err)
	_, err = db.Exec(`INSERT INTO notification_renewals VALUES(?,?,?); INSERT INTO notification_renewal_bindings VALUES(?, 'test-binding')`, v.ID, w.certID, old, v.ID)
	backupOK(t, err)
	notifyTick(w)
	check := func(query string, want int) {
		t.Helper()
		var n int
		backupOK(t, db.QueryRow(query).Scan(&n))
		if n != want {
			t.Fatalf("query %s: got %d, want %d", query, n, want)
		}
	}
	check(`SELECT count(*) FROM notification_outbox WHERE id LIKE 'row%'`, 1)
	check(`SELECT count(*) FROM notification_alert_throttle WHERE object_id IN ('old','recent')`, 1)
	check(`SELECT count(*) FROM notification_renewals`, 0)
	check(`SELECT count(*) FROM notification_renewal_bindings`, 0)
	notifyTick(w)
	check(`SELECT count(*) FROM notification_outbox WHERE id LIKE 'row%'`, 0)
	check(`SELECT count(*) FROM notification_outbox WHERE id IN ('recent','parked')`, 2)
}
