package e2e_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

func TestM14NotificationVendorRefusalIsSafe(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	credential := newNotificationSecret()
	h := notifydouble.StartWebhook(t, w.clk.Now(), func(resp http.ResponseWriter, _ *http.Request, n int) {
		status := http.StatusBadRequest
		if n == 2 {
			status = http.StatusForbidden
		}
		resp.WriteHeader(status)
		_, _ = resp.Write([]byte(credential))
	})
	admin := w.admin()
	ch := id(w, admin.must(201, "POST", channelPath, map[string]any{
		"name": "Vendor refusal", "kind": "gotify",
		"settings": map[string]string{"url": h.URL, "roots_pem": h.Roots},
		"secrets":  map[string]string{"token": credential},
	}))
	for _, want := range []string{"notification_rejected", "notification_auth_failed"} {
		result := admin.must(200, "POST", channelPath+"/"+ch+"/test", nil)
		why, _ := result["cause"].(map[string]any)
		if result["state"] != notify.Parked || why["code"] != want {
			t.Fatalf("vendor refusal did not park with %s", want)
		}
	}
	admin.must(200, "GET", "/api/v1/audit", nil)
	admin.must(200, "GET", outboxPath, nil)
	if strings.Contains(w.answers.String()+w.logs.String(), credential) {
		t.Fatal("vendor refusal body reached an API response, audit entry or log")
	}
}

func TestM14NotificationExpiryDigestIncludesExpiredAndRenewalAttention(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	admin := w.admin()
	ch := id(w, admin.must(201, "POST", channelPath, webhookInput("Expiry review", h, "")))
	for _, rule := range objects(admin.must(200, "GET", rulePath, nil)["rules"]) {
		admin.must(204, "DELETE", rulePath+"/"+rule["id"].(string), nil)
	}
	due := m14DailyExpiryRule(t, admin, ch, false)
	expired := m14AddCertificate(w, "Expired yesterday", "expired.lab.example.test")
	m14Version(w, expired, due.AddDate(0, 0, -1))
	want := map[string]bool{}
	for _, condition := range []string{"expiring", cause.IssuingCARetired} {
		cert := m14AddCertificate(w, condition, strings.ReplaceAll(condition, "_", "-")+".lab.example.test")
		m14Version(w, cert, due.AddDate(0, 0, 60))
		if err := w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "certificate", cert, condition, "fixture attention"); err != nil {
			t.Fatal(err)
		}
		want[cert] = true
	}

	w.clk.Set(due)
	notifyTick(w)
	reqs := h.Requests()
	if len(reqs) != 1 {
		t.Fatalf("digest delivery count = %d, want 1", len(reqs))
	}
	var message struct {
		Window struct {
			Expired   []notify.DigestItem `json:"expired"`
			Upcoming  []notify.DigestItem `json:"upcoming_expiries"`
			Attention []notify.DigestItem `json:"renewal_attention"`
		} `json:"expiry_window"`
	}
	if err := json.Unmarshal(reqs[0].Body, &message); err != nil {
		t.Fatal(err)
	}
	if len(message.Window.Expired) != 1 || message.Window.Expired[0].Object.ID != expired ||
		!message.Window.Expired[0].At.Equal(due.AddDate(0, 0, -1)) || len(message.Window.Upcoming) != 0 {
		t.Error("yesterday's expired certificate was not reported separately")
	}
	for _, entry := range message.Window.Attention {
		delete(want, entry.Object.ID)
		condition := entry.Object.Name
		if err := w.app.Audit.CloseAlert(w.ctx, w.app.DB.SQL(), "certificate", entry.Object.ID, condition); err != nil {
			t.Fatal(err)
		}
	}
	if len(message.Window.Attention) != 2 || len(want) != 0 {
		t.Error("renewal attention omitted an expiring or issuing CA retired alert")
	}
	w.clk.Set(due.AddDate(0, 0, 1))
	notifyTick(w)
	if msg := m14Digest(t, h, 1); len(msg.Expired) != 1 || msg.Expired[0].Object.ID != expired || len(msg.RenewalAttention) != 0 {
		t.Fatal("an expired certificate alone did not trigger a digest")
	}
}

func TestM14NotificationDigestSupersedesPendingRetry(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), func(resp http.ResponseWriter, _ *http.Request, n int) {
		if n == 1 {
			resp.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		resp.WriteHeader(http.StatusNoContent)
	})
	admin := w.admin()
	ch := id(w, admin.must(201, "POST", channelPath, webhookInput("Expiry retry", h, "")))
	m14KeepImmediateRules(admin)
	firstDue := m14DailyExpiryRule(t, admin, ch, true)
	w.clk.Set(firstDue)
	notifyTick(w)
	items := notificationOutbox(w)
	if len(items) != 1 || items[0].State != notify.Retrying {
		t.Fatal("first digest did not enter the retry queue")
	}
	oldID := items[0].ID
	w.clk.Set(firstDue.AddDate(0, 0, 1))
	notifyTick(w)
	reqs := h.Requests()
	if len(reqs) != 2 || reqs[1].Header.Get("X-Vernimp-Message-Id") == oldID {
		t.Fatal("a stale digest was replayed after its next calendar slot")
	}
	states := map[string]notify.OutboxEntry{}
	for _, item := range notificationOutbox(w) {
		states[item.ID] = item
	}
	old := states[oldID]
	if old.State != notify.Cancelled || old.NextAt != nil || old.Result == nil || old.Result.Cause == nil ||
		old.Result.Cause.Code != "notification_summary_superseded" || states[reqs[1].Header.Get("X-Vernimp-Message-Id")].State != notify.Sent {
		t.Fatal("the old digest was not cancelled with the superseded cause")
	}
}

func m14DailyExpiryRule(t *testing.T, admin *client, ch string, sendEmpty bool) time.Time {
	t.Helper()
	rule := admin.must(201, "POST", rulePath, map[string]any{
		"name": "Daily expiry", "events": []string{notify.ExpiryDigest},
		"channel_ids": []string{ch}, "delivery": "summary", "send_empty": sendEmpty,
		"schedule": map[string]any{"frequency": "daily", "time_zone": "UTC", "hour": 9},
	})
	due, err := time.Parse(time.RFC3339, rule["next_at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return due
}

func TestM14NotificationPlaintextAcknowledgementAudited(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	settings := map[string]any{"host": "collector.example.test", "port": 6514, "format": "cef"}
	in := map[string]any{"name": "Collector", "kind": "syslog", "settings": settings}
	ch := id(w, admin.must(201, "POST", channelPath, in))
	settings["transport"] = "tcp"
	admin.must(400, "PUT", channelPath+"/"+ch, in)
	settings["plaintext_ack"] = true
	admin.must(200, "PUT", channelPath+"/"+ch, in)
	in["name"] = "Collector renamed"
	admin.must(200, "PUT", channelPath+"/"+ch, in)
	delete(settings, "transport")
	delete(settings, "plaintext_ack")
	admin.must(200, "PUT", channelPath+"/"+ch, in)
	settings["transport"], settings["plaintext_ack"] = "tcp", true
	admin.must(200, "PUT", channelPath+"/"+ch, in)
	in["name"] = "Collector plain from creation"
	plain := id(w, admin.must(201, "POST", channelPath, in))

	rows, _, err := w.app.Audit.Recent(w.ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var created, updated, ack, createdAck int
	for _, row := range rows {
		if row.ObjectID == plain && row.Action == "notification.channel.plaintext_acknowledged" {
			createdAck++
		}
		if row.ObjectID != ch {
			continue
		}
		switch row.Action {
		case "notification.channel.created", "notification.channel.updated", "notification.channel.plaintext_acknowledged":
			d := row.Detail
			if len(d) != 6 || d["kind"] != "syslog" || d["host"] != "collector.example.test" ||
				d["port"] != float64(6514) || d["format"] != "cef" {
				t.Fatalf("audit settings missing or contain unexpected keys for %s", row.Action)
			}
			on := d["transport"] == "tcp"
			if d["plaintext_ack"] != on || (!on && d["transport"] != "tls") {
				t.Fatalf("incorrect transport and acknowledgement for %s", row.Action)
			}
			switch row.Action {
			case "notification.channel.created":
				created++
			case "notification.channel.updated":
				updated++
			default:
				if !on {
					t.Fatal("plaintext acknowledgement was audited for TLS")
				}
				ack++
			}
		}
	}
	if created != 1 || updated != 4 || ack != 2 || createdAck != 1 {
		t.Fatalf("audit counts: created %d, updated %d, update acknowledgements %d, create acknowledgements %d", created, updated, ack, createdAck)
	}
}

func TestM14NotificationFailureUpdatesItsOpenAlert(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), func(resp http.ResponseWriter, _ *http.Request, n int) {
		if n == 1 {
			resp.WriteHeader(http.StatusForbidden)
			return
		}
		resp.WriteHeader(http.StatusBadRequest)
	})
	admin := w.admin()
	ch := id(w, admin.must(201, "POST", channelPath, webhookInput("Channel alert", h, "")))
	m14KeepImmediateRules(admin)
	alert := func() store.Alert {
		t.Helper()
		rows, err := store.ListAlerts(w.ctx, w.app.DB.SQL())
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.ObjectType == "notification_channel" && row.ObjectID == ch && row.Condition == notify.ConditionFailed {
				return row
			}
		}
		t.Fatal("no channel failure alert appeared")
		return store.Alert{}
	}
	raiseNotify(w, "channel-first-failure", "test_alert")
	notifyTick(w)
	first := alert()
	if first.State != "open" || !strings.Contains(first.Message, "refused authentication") {
		t.Fatal("first failure did not open an authentication alert")
	}
	w.clk.Advance(time.Minute)
	raiseNotify(w, "channel-repeated-failure", "test_alert")
	notifyTick(w)
	latest := alert()
	if latest.State != "open" || latest.ID != first.ID || latest.Occurrences != 1 ||
		!strings.Contains(latest.Message, "rejected the request") {
		t.Fatal("later failure did not update the cause in the same alert episode")
	}
}
