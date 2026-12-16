package e2e_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/syslogdouble"
)

func TestM14SyslogTLSAndCEF(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	admin := w.admin()
	receiver := syslogdouble.Start(t, w.clk.Now(), true, true)
	wrong := syslogdouble.Start(t, w.clk.Now(), true, false)
	settings := map[string]any{"host": receiver.Host, "port": receiver.Port, "roots_pem": wrong.Roots, "format": "cef"}
	secrets := map[string]string{"client_cert_pem": receiver.ClientPEM, "client_key_pem": receiver.KeyPEM}
	in := map[string]any{"name": "Log collector", "kind": "syslog", "settings": settings, "secrets": secrets}
	ch := id(w, admin.must(201, "POST", channelPath, in))
	m14KeepImmediateRules(admin)
	result := admin.must(200, "POST", channelPath+"/"+ch+"/test", nil)
	cause, _ := result["cause"].(map[string]any)
	if result["state"] != notify.Parked || cause["code"] != "notification_tls_failed" {
		t.Fatal("wrong root did not fail before send")
	}
	settings["roots_pem"] = receiver.Roots
	admin.must(200, "PUT", channelPath+"/"+ch, in)
	result = admin.must(200, "POST", channelPath+"/"+ch+"/test", nil)
	steps := objects(result["steps"])
	if result["state"] != notify.Sent || steps[len(steps)-1]["name"] != "written" {
		t.Fatalf("wire result %v", result)
	}
	stamp := w.clk.Now().UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.999999Z")
	want := "<134>1 " + stamp + " - VERNIMP - test - CEF:0|VERNIMP|VERNIMP|1|test|VERNIMP TEST: Log collector|1|msg=This is a test notification. No action is required. cs1Label=Object cs1=Log collector cs2Label=Console cs2=/#settings/notifications externalId="
	frame := m14Frame(t, receiver)
	if !strings.HasPrefix(frame, want+"nmsg_") {
		t.Fatalf("CEF wire payload did not match: %q", frame)
	}
	admin.must(200, "GET", "/api/v1/audit", nil)
	admin.must(200, "GET", outboxPath, nil)
	evidence := w.answers.String() + w.logs.String() + frame
	for _, secret := range []string{receiver.ClientPEM, receiver.KeyPEM} {
		encoded, err := json.Marshal(secret)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(evidence, secret) || strings.Contains(evidence, string(encoded)[1:len(encoded)-1]) {
			t.Fatal("syslog credential reached a message, response, log or audit entry")
		}
	}
	receiver.Close()
	raiseNotify(w, "syslog-failure", "test_alert")
	const attemptLimit = 12
	w.clk.Advance(15 * time.Minute)
	for i := 1; i <= attemptLimit; i++ {
		notifyTick(w)
		var message *notify.OutboxEntry
		for _, item := range notificationOutbox(w) {
			if item.Event == notify.Failure {
				message = &item
				break
			}
		}
		want := notify.Retrying
		if i == attemptLimit {
			want = notify.Parked
		}
		if message == nil || message.State != want || message.Attempts != i {
			t.Fatalf("syslog attempt %d did not reach %s", i, want)
		}
		if i < attemptLimit {
			if message.NextAt == nil || !message.NextAt.After(w.clk.Now()) {
				t.Fatal("missing syslog retry time")
			}
			w.clk.Set(*message.NextAt)
		} else if message.NextAt != nil {
			t.Fatal("parked syslog send still scheduled")
		}
	}
	w.clk.Advance(time.Hour)
	notifyTick(w)
	for _, item := range notificationOutbox(w) {
		if item.Event == notify.Failure && (item.Attempts != attemptLimit || item.State != notify.Parked) {
			t.Fatal("parked syslog send was retried")
		}
	}
}

func TestM14SyslogPlainRequiresAcknowledgement(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	admin := w.admin()
	receiver := syslogdouble.Start(t, w.clk.Now(), false, false)
	settings := map[string]any{"host": receiver.Host, "port": receiver.Port, "transport": "tcp"}
	in := map[string]any{"name": "Plain syslog", "kind": "syslog", "settings": settings}
	admin.must(400, "POST", channelPath, in)
	settings["plaintext_ack"] = true
	ch := id(w, admin.must(201, "POST", channelPath, in))
	if result := admin.must(200, "POST", channelPath+"/"+ch+"/test", nil); result["state"] != notify.Sent {
		t.Fatalf("test send state = %v", result["state"])
	}
	frame := m14Frame(t, receiver)
	header, body, ok := strings.Cut(frame, " [meta language=\"en\"] \ufeff")
	if !ok || !strings.HasPrefix(header, "<134>1 ") || !strings.HasSuffix(header, " - VERNIMP - test") {
		t.Fatalf("RFC 5424 header did not match: %q", header)
	}
	var message map[string]any
	if err := json.Unmarshal([]byte(body), &message); err != nil || message["subject"] != "VERNIMP TEST: Plain syslog" || message["url"] != "/#settings/notifications" {
		t.Fatal("RFC 5424 message did not match")
	}
}

func m14Frame(t *testing.T, receiver *syslogdouble.Receiver) string {
	t.Helper()
	ctx, cancel := clock.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	select {
	case frame := <-receiver.Frames:
		return frame
	case <-ctx.Done():
		t.Fatal("the collector did not receive an octet-counted message")
		return ""
	}
}
