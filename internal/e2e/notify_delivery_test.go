package e2e_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

func notifyTick(w *world) {
	w.t.Helper()
	if err := w.app.Service.Notifications.Tick(w.ctx); err != nil {
		w.t.Fatal(err)
	}
}

func notificationOutbox(w *world) []notify.OutboxEntry {
	w.t.Helper()
	rows, err := w.app.Service.Notifications.Outbox(w.ctx, 500)
	if err != nil {
		w.t.Fatal(err)
	}
	return rows
}

func raiseNotify(w *world, objectID, condition string) {
	w.t.Helper()
	if err := w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "system", objectID, condition, "A raw remote error must never land in a notification."); err != nil {
		w.t.Fatal(err)
	}
}

func TestNotificationSMTPTLSAndHeaderInjection(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := w.admin()
	for _, tc := range []struct {
		mode, clientMode string
		auth, reject     bool
		want             string
	}{
		{"starttls", "starttls", false, false, notify.Sent}, {"starttls", "starttls", true, false, notify.Sent},
		{"implicit", "implicit", false, false, notify.Sent}, {"implicit", "implicit", true, false, notify.Sent},
		{"implicit", "implicit", true, true, notify.Parked}, {"plaintext-only", "starttls", false, false, notify.Parked},
	} {
		t.Run(tc.mode+"/"+tc.clientMode, func(t *testing.T) {
			var user, password string
			if tc.auth {
				user, password = "relay", newNotificationSecret()
			}
			smtp := notifydouble.StartSMTP(t, w.clk.Now(), notifydouble.SMTPOptions{Mode: tc.mode, Username: user, Password: password, Reject: tc.reject})
			in := smtpInput("Mail relay", smtp, tc.clientMode, user, password)
			ch := id(w, c.must(201, "POST", channelPath, in))
			r := c.must(200, "POST", channelPath+"/"+ch+"/test", nil)
			if r["state"] != tc.want {
				t.Fatalf("result: %+v", r)
			}
			_, authenticated, messages := smtp.Snapshot()
			if tc.auth && authenticated != 1 {
				t.Fatal("SMTP AUTH did not run over verified TLS")
			}
			if tc.want == notify.Sent {
				if len(messages) != 1 {
					t.Fatal("server did not record the message")
				}
				msg, err := mail.ReadMessage(strings.NewReader(messages[0]))
				if err != nil {
					t.Fatal(err)
				}
				at, err := msg.Header.Date()
				if err != nil || !at.Equal(w.clk.Now().Truncate(time.Second)) {
					t.Fatal("Date does not come from the injected clock")
				}
				if msg.Header.Get("Message-ID") == "" || strings.Count(messages[0], "charset=UTF-8") != 2 {
					t.Fatal("required mail headers are missing")
				}
				if subject, text, page := overviewParts(t, messages[0]); subject != "VERNIMP TEST: Mail relay" || !strings.Contains(text, "This is a test notification.") || !strings.Contains(page, "This is a test notification.") {
					t.Fatalf("%s\n%s\n%s", subject, text, page)
				}
				tos, err := msg.Header.AddressList("To")
				if err != nil || len(tos) != 2 {
					t.Fatal("recipient header is malformed")
				}
			} else if len(messages) != 0 {
				t.Fatal("server accepted a rejected message")
			}
			settings := in["settings"].(map[string]any)
			settings["from"] = "sender@example.test\r\nBcc: injected@example.test"
			c.must(400, "PUT", channelPath+"/"+ch, in)
			settings["from"] = "sender@example.test"
			settings["to"] = []string{"recipient@example.test\nBcc: injected@example.test"}
			c.must(400, "PUT", channelPath+"/"+ch, in)
			c.must(204, "DELETE", channelPath+"/"+ch, nil)
		})
	}
}

func TestNotificationSMTPUnknownKeepsMessageID(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := w.admin()
	smtp := notifydouble.StartSMTP(t, w.clk.Now(), notifydouble.SMTPOptions{Mode: "starttls", DropFirst: true})
	c.must(201, "POST", channelPath, smtpInput("Mail", smtp, "starttls", "", ""))
	m14KeepImmediateRules(c)
	raiseNotify(w, "disappeared", "issuance_failed")
	notifyTick(w)
	entries := notificationOutbox(w)
	if len(entries) != 1 || entries[0].State != notify.Unknown || entries[0].NextAt == nil {
		t.Fatalf("outbox: %+v", entries)
	}
	w.clk.Set(*entries[0].NextAt)
	notifyTick(w)
	_, _, messages := smtp.Snapshot()
	if got := notificationOutbox(w); len(got) != 1 || got[0].State != notify.Sent || got[0].Attempts != 2 || len(messages) != 2 {
		t.Fatalf("retry: %+v; messages %d", got, len(messages))
	}
	first, err := mail.ReadMessage(strings.NewReader(messages[0]))
	if err != nil {
		t.Fatal(err)
	}
	second, err := mail.ReadMessage(strings.NewReader(messages[1]))
	if err != nil {
		t.Fatal(err)
	}
	if first.Header.Get("Message-ID") != second.Header.Get("Message-ID") {
		t.Fatal("retry changed Message-ID")
	}
}

func TestNotificationWebhookSignatureRedirectAndLoopback(t *testing.T) {
	for _, seam := range []bool{false, true} {
		t.Run(map[bool]string{false: "production policy", true: "explicit test seam"}[seam], func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: seam})
			h := notifydouble.StartWebhook(t, w.clk.Now(), func(r http.ResponseWriter, req *http.Request, _ int) {
				if req.URL.Path == "/redirect" {
					r.Header().Set("Location", "/target")
					r.WriteHeader(307)
					return
				}
				r.WriteHeader(204)
			})
			c := w.admin()
			secret := newNotificationSecret()
			in := webhookInput("Webhook", h, secret)
			ch := id(w, c.must(201, "POST", channelPath, in))
			r := c.must(200, "POST", channelPath+"/"+ch+"/test", nil)
			requests := h.Requests()
			if !seam {
				if got := r["cause"].(map[string]any)["code"]; got != "notification_address_blocked" || len(requests) != 0 {
					t.Fatal("production policy did not refuse loopback before sending")
				}
				return
			}
			if r["state"] != notify.Sent || len(requests) != 1 {
				t.Fatalf("test send: %v; requests: %d", r, len(requests))
			}
			req := requests[0]
			hmacValue := hmac.New(sha256.New, []byte(secret))
			hmacValue.Write([]byte(req.Header.Get("X-Vernimp-Timestamp") + "."))
			hmacValue.Write(req.Body)
			if req.Header.Get("X-Vernimp-Signature") != "sha256="+hex.EncodeToString(hmacValue.Sum(nil)) {
				t.Fatal("incorrect signature")
			}
			var m notify.Message
			if err := json.Unmarshal(req.Body, &m); err != nil {
				t.Fatal(err)
			}
			if m.Version != 1 || m.Event != notify.Test || m.ID != req.Header.Get("X-Vernimp-Message-Id") {
				t.Fatal("webhook id, event, or version not recorded")
			}
			in["secrets"] = map[string]any{"url": h.URL + "/redirect", "secret": secret}
			c.must(200, "PUT", channelPath+"/"+ch, in)
			r = c.must(200, "POST", channelPath+"/"+ch+"/test", nil)
			after := h.Requests()
			why, _ := r["cause"].(map[string]any)
			if len(after) != 2 || why["code"] != "notification_redirect_refused" {
				t.Fatalf("redirect was not refused: %d requests, state %v", len(after), r["state"])
			}
		})
	}
}

func TestNotificationWebhookSlowIsUnknownAndRetried(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	started := make(chan struct{})
	h := notifydouble.StartWebhook(t, w.clk.Now(), func(r http.ResponseWriter, req *http.Request, n int) {
		if n == 1 {
			close(started)
			<-req.Context().Done()
			return
		}
		r.WriteHeader(200)
	})
	c := w.admin()
	c.must(201, "POST", channelPath, webhookInput("Slow receiver", h, newNotificationSecret()))
	m14KeepImmediateRules(c)
	raiseNotify(w, "test-slow", "issuance_failed")
	ctx, stop := context.WithCancel(w.ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- w.app.Service.Notifications.Tick(ctx) }()
	select {
	case <-started:
		stop()
	case err := <-done:
		t.Fatalf("no request reached the slow receiver: %v", err)
	case <-clock.Real().After(10 * time.Second):
		t.Fatal("request never reached the slow receiver")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	rows := notificationOutbox(w)
	if len(rows) != 1 || rows[0].State != notify.Unknown || rows[0].NextAt == nil {
		t.Fatalf("slow receiver: %+v", rows)
	}
	w.clk.Set(*rows[0].NextAt)
	notifyTick(w)
	reqs := h.Requests()
	if len(reqs) != 2 || reqs[0].Header.Get("X-Vernimp-Message-Id") != reqs[1].Header.Get("X-Vernimp-Message-Id") || string(reqs[0].Body) != string(reqs[1].Body) {
		t.Fatal("ambiguous webhook was not repeated with its original message")
	}
}

func TestNotificationRestartAndAtomicOutbox(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	w.admin().must(201, "POST", channelPath, webhookInput("Restart safe", h, ""))
	abort := errors.New("force the event transaction to roll back")
	err := w.app.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		if err := w.app.Audit.RaiseAlert(w.ctx, tx, "system", "rolled-back", "test_alert", "never committed"); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(w.ctx, `SELECT COUNT(*) FROM notification_outbox`).Scan(&n); err != nil {
			return err
		}
		if n != 1 {
			t.Fatalf("outbox not written inside the event transaction: %d", n)
		}
		return abort
	})
	if !errors.Is(err, abort) || len(notificationOutbox(w)) != 0 {
		t.Fatal("outbox did not follow the producer rollback")
	}
	raiseNotify(w, "restart-me", "test_alert")
	if len(notificationOutbox(w)) != 1 || len(h.Requests()) != 0 {
		t.Fatal("event was not committed before calling the network")
	}
	w.restart()
	notifyTick(w)
	w.restart()
	notifyTick(w)
	if got := notificationOutbox(w); len(got) != 1 || got[0].State != notify.Sent || len(h.Requests()) != 1 {
		t.Fatalf("restarted outbox = %+v; requests = %d", got, len(h.Requests()))
	}
}

func TestNotificationAcceptedSendRetriesOnlyTheOutcomeWrite(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	w.admin().must(201, "POST", channelPath, webhookInput("Durable result", h, ""))
	raiseNotify(w, "database-write-fails", "test_alert")
	// Model a database error only when the acceptance is saved. The intent and
	// network call still succeed, so a subsequent tick must not send again.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER test_notification_outcome BEFORE UPDATE OF state ON notification_outbox
		WHEN NEW.state='sent' BEGIN SELECT RAISE(ABORT,'test outcome write failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := w.app.Service.Notifications.Tick(w.ctx); err == nil || len(h.Requests()) != 1 {
		t.Fatalf("wanted one accepted request and a failed outcome write: %v", err)
	}
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `DROP TRIGGER test_notification_outcome`); err != nil {
		t.Fatal(err)
	}
	notifyTick(w)
	rows := notificationOutbox(w)
	if len(h.Requests()) != 1 || len(rows) != 1 || rows[0].State != notify.Sent || rows[0].Attempts != 1 {
		t.Fatalf("outcome write recovery: requests=%d rows=%+v", len(h.Requests()), rows)
	}
}

func TestNotificationExhaustionOpensOneAlertWithoutLoop(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), func(r http.ResponseWriter, _ *http.Request, _ int) { r.WriteHeader(500) })
	other := notifydouble.StartWebhook(t, w.clk.Now(), func(r http.ResponseWriter, _ *http.Request, _ int) { r.WriteHeader(500) })
	c := w.admin()
	a := id(w, c.must(201, "POST", channelPath, webhookInput("Broken", h, "")))
	b := id(w, c.must(201, "POST", channelPath, webhookInput("Also broken", other, "")))
	m14KeepImmediateRules(c)
	c.must(201, "POST", rulePath, map[string]any{"name": "Route all failures", "delivery": notify.Immediately, "events": []string{notify.Failure}, "channel_ids": []string{a, b}})
	raiseNotify(w, "break-this", "test_alert")
	for range 30 {
		notifyTick(w)
		if len(h.Requests()) >= 24 && len(other.Requests()) >= 24 {
			break
		}
		w.clk.Advance(time.Hour)
	}
	for range 8 {
		notifyTick(w)
		w.clk.Advance(10 * time.Minute)
	}
	entries := notificationOutbox(w)
	if len(entries) != 4 {
		t.Fatalf("wanted two failures and two cross-channel alerts, got %+v", entries)
	}
	alerts, err := store.ListAlerts(w.ctx, w.app.DB.SQL())
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, alert := range alerts {
		if alert.Condition == notify.ConditionFailed {
			count++
			if alert.Occurrences != 1 || alert.State != "open" {
				t.Errorf("duplicate channel alert: %+v", alert)
			}
		}
	}
	if count != 2 || len(h.Requests()) != 24 || len(other.Requests()) != 24 {
		t.Fatalf("count: %d; requests: %d/%d", count, len(h.Requests()), len(other.Requests()))
	}
	for _, r := range entries {
		if r.State != notify.Parked || r.Attempts != 12 || r.NextAt != nil {
			t.Errorf("unparked message: %+v", r)
		}
	}
}
