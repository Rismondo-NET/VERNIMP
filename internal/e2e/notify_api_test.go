package e2e_test

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

const channelPath = "/api/v1/notification-channels"
const rulePath = "/api/v1/notification-rules"
const outboxPath = "/api/v1/notification-outbox"

func newNotificationSecret() string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func webhookInput(name string, h *notifydouble.Webhook, secret string) map[string]any {
	return map[string]any{"name": name, "kind": "webhook", "settings": map[string]any{"roots_pem": h.Roots}, "secrets": map[string]any{"url": h.URL + "/ingest", "secret": secret}}
}

func exerciseNotificationRoutes(w *world, c *client) {
	h := notifydouble.StartWebhook(w.t, w.clk.Now(), nil)
	c.must(200, "GET", "/api/v1/notification-channel-kinds", nil)
	in := webhookInput("Ops webhook", h, newNotificationSecret())
	ch := id(w, c.must(201, "POST", channelPath, in))
	c.must(200, "GET", channelPath, nil)
	c.must(200, "GET", channelPath+"/"+ch, nil)
	delete(in, "secrets")
	c.must(200, "PUT", channelPath+"/"+ch, in)
	c.must(200, "POST", channelPath+"/"+ch+"/test", nil)
	listed := c.must(200, "GET", rulePath, nil)
	defaults := objects(listed["rules"])
	if len(defaults) != 2 {
		w.t.Fatalf("default rule count: %d", len(defaults))
	}
	options := listed["event_options"].(map[string]any)
	events := options[notify.Immediately].([]any)
	if len(events) != 7 || len(options[notify.Collected].([]any)) != 8 {
		w.t.Fatal("incorrect notification event choices")
	}
	inRule := map[string]any{"name": "Lab events", "events": events, "channel_ids": []string{ch}, "delivery": notify.Immediately,
		"environment": "lab", "reminder_hours": 6}
	r := id(w, c.must(201, "POST", rulePath, inRule))
	if saved := c.must(200, "GET", rulePath+"/"+r, nil); saved["environment"] != "lab" || len(saved["events"].([]any)) != 7 || saved["reminder_hours"] == nil {
		w.t.Fatal("notification routing did not round-trip")
	}
	inRule["events"] = options[notify.Collected]
	c.must(400, "PUT", rulePath+"/"+r, inRule)
	inRule["events"] = events
	c.must(200, "PUT", rulePath+"/"+r, inRule)
	c.must(200, "GET", outboxPath+"?limit=10", nil)
	c.must(204, "DELETE", rulePath+"/"+r, nil)
	c.must(204, "DELETE", channelPath+"/"+ch, nil)
	c.must(404, "GET", channelPath+"/"+ch, nil)
}

func TestNotificationRolesAndSecretSurfaces(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	admin := w.admin()
	secret, urlToken, password := newNotificationSecret(), newNotificationSecret(), newNotificationSecret()
	wh := notifydouble.StartWebhook(t, w.clk.Now(), func(r http.ResponseWriter, _ *http.Request, _ int) {
		r.WriteHeader(500)
		_, _ = r.Write([]byte(secret + urlToken))
	})
	input := webhookInput("Signed channel", wh, secret)
	input["secrets"].(map[string]any)["url"] = wh.URL + "/" + urlToken
	settings := input["settings"].(map[string]any)
	settings["private_addresses"] = []string{"0.0.0.0/0"}
	refused := admin.must(400, "POST", channelPath, input)["error"].(string)
	if !strings.Contains(refused, "private_addresses") || !strings.Contains(refused, "entry 1") {
		t.Fatal("address refusal did not identify the field and bad entry")
	}
	settings["private_addresses"] = []string{"10.2.3.4/8"}
	created := admin.must(201, "POST", channelPath, input)
	if got, _ := created["settings"].(map[string]any)["private_addresses"].([]any); len(got) != 1 || got[0] != "10.0.0.0/8" {
		t.Fatal("notification CIDR was not normalized on save")
	}
	ch := id(w, created)
	delete(input, "secrets")
	delete(settings, "private_addresses")
	if s := admin.must(200, "PUT", channelPath+"/"+ch, input)["secret_set"].(map[string]any); s["secret"] != true || s["url"] != true {
		t.Fatal("omitted secrets were not retained")
	}
	smtp := notifydouble.StartSMTP(t, w.clk.Now(), notifydouble.SMTPOptions{Mode: "implicit", Username: "relay", Password: password})
	mailID := id(w, admin.must(201, "POST", channelPath, smtpInput("Mail", smtp, "implicit", "relay", password)))
	smtpResult := admin.must(200, "POST", channelPath+"/"+mailID+"/test", nil)
	if smtpResult["state"] != notify.Sent {
		t.Fatalf("SMTP result %v", smtpResult)
	}
	if r := admin.must(200, "POST", channelPath+"/"+ch+"/test", nil); r["state"] != notify.Parked {
		t.Fatalf("webhook result %v", r)
	}
	for _, role := range []string{"operator", "viewer"} {
		c := w.user(role)
		for _, p := range []string{channelPath, channelPath + "/" + ch, rulePath, outboxPath, "/api/v1/notification-channel-kinds"} {
			c.must(200, "GET", p, nil)
		}
		for _, v := range []struct {
			method, path string
			body         any
		}{
			{"POST", channelPath, input}, {"PUT", channelPath + "/" + ch, input}, {"DELETE", channelPath + "/" + ch, nil}, {"POST", channelPath + "/" + ch + "/test", nil},
			{"POST", rulePath, map[string]any{}}, {"PUT", rulePath + "/none", map[string]any{}}, {"DELETE", rulePath + "/none", nil},
		} {
			c.must(403, v.method, v.path, v.body)
		}
	}
	admin.must(200, "GET", "/api/v1/audit", nil)
	auditRows, _, err := w.app.Audit.Recent(w.ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	_, authenticated, mails := smtp.Snapshot()
	if authenticated != 1 || len(mails) != 1 || !strings.Contains(mails[0], "VERNIMP TEST") {
		t.Fatal("SMTP double did not accept one authenticated test message")
	}
	out := w.answers.String() + w.logs.String() + strings.Join(mails, "")
	var addressesAdded, addressesCleared bool
	for _, r := range wh.Requests() {
		out += string(r.Body)
	}
	for _, r := range auditRows {
		if r.ObjectID == ch {
			entries, ok := r.Detail["private_addresses"].([]any)
			if ok && r.Action == "notification.channel.created" && len(entries) == 1 && entries[0] == "10.0.0.0/8" {
				addressesAdded = true
			}
			if ok && r.Action == "notification.channel.updated" && len(entries) == 0 {
				addressesCleared = true
			}
		}
		out += r.Action + r.ObjectID
		for _, v := range r.Detail {
			if value, ok := v.(string); ok {
				out += value
			}
		}
	}
	if !addressesAdded || !addressesCleared {
		t.Fatal("adding and removing allowed private addresses must be audited")
	}
	for _, secret := range []string{secret, urlToken, password} {
		if strings.Contains(out, secret) {
			t.Fatal("a notification secret reached a message, log, audit row or response")
		}
	}
	input["secrets"] = map[string]any{"secret": ""}
	if s := admin.must(200, "PUT", channelPath+"/"+ch, input)["secret_set"].(map[string]any); s["secret"] != nil || s["url"] != true {
		t.Fatal("optional secret was not cleared")
	}
}

func smtpInput(name string, s *notifydouble.SMTP, mode, user, password string) map[string]any {
	settings := map[string]any{"host": s.Host, "port": s.Port, "tls_mode": mode, "roots_pem": s.Roots, "from": "Sender <sender@example.test>", "to": []string{"first@example.test", "second@example.test"}}
	in := map[string]any{"name": name, "kind": "smtp", "settings": settings}
	if user != "" {
		settings["username"] = user
		in["secrets"] = map[string]any{"password": password}
	}
	return in
}
