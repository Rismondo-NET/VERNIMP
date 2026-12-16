package e2e_test

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

func TestM14HTTPChannels(t *testing.T) {
	for _, kind := range []string{"teams", "slack", "ntfy", "gotify"} {
		t.Run(kind, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true})
			admin := w.admin()
			credential := newNotificationSecret()
			receiver := notifydouble.StartWebhook(t, w.clk.Now(), func(resp http.ResponseWriter, _ *http.Request, n int) {
				if n == 1 {
					resp.WriteHeader(http.StatusAccepted)
					return
				}
				resp.WriteHeader(http.StatusServiceUnavailable)
				_, _ = resp.Write([]byte(credential))
			})
			settings := map[string]any{"roots_pem": receiver.Roots}
			secrets := map[string]string{}
			path, contentType, header, auth := "/"+credential, "application/json", "", ""
			switch kind {
			case "ntfy":
				path, contentType, header, auth = "/certificates", "text/plain; charset=utf-8", "Authorization", "Bearer "+credential
				secrets["url"], secrets["token"] = receiver.URL+path, credential
			case "gotify":
				path, contentType, header, auth = "/push/message", "application/x-www-form-urlencoded", "X-Gotify-Key", credential
				settings["url"], secrets["token"] = receiver.URL+"/push", credential
			default:
				secrets["url"] = receiver.URL + path
			}
			input := map[string]any{"name": kind, "kind": kind, "settings": settings, "secrets": secrets}
			ch := id(w, admin.must(201, "POST", channelPath, input))
			m14KeepImmediateRules(admin)
			result := admin.must(200, "POST", channelPath+"/"+ch+"/test", nil)
			if result["state"] != notify.Sent {
				t.Fatalf("test send state = %v", result["state"])
			}
			steps := objects(result["steps"])
			if len(steps) != 5 || steps[0]["name"] != "resolved" || steps[2]["name"] != "tls" || steps[4]["name"] != "accepted" {
				t.Fatalf("test steps = %v", steps)
			}
			req := receiver.Requests()[0]
			if req.Path != path || req.Header.Get("Content-Type") != contentType || (header != "" && req.Header.Get(header) != auth) ||
				req.Header.Get("X-Vernimp-Message-Id") == "" {
				t.Fatal("wire path, content type, authentication or message ID did not match")
			}
			plain := "notification_channel: " + kind + "\nThis is a test notification. No action is required.\n\nConsole: /#settings/notifications\n"
			switch kind {
			case "teams":
				assertM14JSON(t, req.Body, `{"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","contentUrl":null,"content":{"$schema":"http://adaptivecards.io/schemas/adaptive-card.json","type":"AdaptiveCard","version":"1.2","body":[{"type":"TextBlock","text":"VERNIMP TEST: teams","weight":"Bolder","wrap":true},{"type":"TextBlock","text":"Info · teams","wrap":true},{"type":"TextBlock","text":"This is a test notification. No action is required.","wrap":true},{"type":"TextBlock","text":"Console: /#settings/notifications","wrap":true}]}}]}`)
			case "slack":
				assertM14JSON(t, req.Body, `{"text":"Info · slack — VERNIMP TEST: slack","mrkdwn":false,"link_names":false,"unfurl_links":false,"unfurl_media":false,"blocks":[{"type":"header","text":{"type":"plain_text","text":"VERNIMP TEST: slack"}},{"type":"section","text":{"type":"plain_text","text":"Info · slack\nThis is a test notification. No action is required."}},{"type":"section","text":{"type":"plain_text","text":"Console: /#settings/notifications"}}]}`)
			case "ntfy":
				if string(req.Body) != plain || req.Header.Get("Title") != "VERNIMP TEST: ntfy" || req.Header.Get("Priority") != "3" {
					t.Fatal("ntfy text or metadata did not match")
				}
			case "gotify":
				const want = "message=notification_channel%3A+gotify%0AThis+is+a+test+notification.+No+action+is+required.%0A%0AConsole%3A+%2F%23settings%2Fnotifications%0A&priority=3&title=VERNIMP+TEST%3A+gotify"
				if string(req.Body) != want {
					t.Fatal("Gotify form did not match")
				}
			}

			raiseNotify(w, kind+"-failed", "test_failure")
			const attemptLimit = 12
			for i := 1; i <= attemptLimit; i++ {
				notifyTick(w)
				var pair *notify.OutboxEntry
				for _, item := range notificationOutbox(w) {
					if item.ChannelID == ch && item.Event == notify.Failure {
						pair = &item
						break
					}
				}
				want := notify.Retrying
				if i == attemptLimit {
					want = notify.Parked
				}
				if pair == nil || pair.State != want || pair.Attempts != i {
					t.Fatalf("attempt %d did not reach %s", i, want)
				}
				requests := receiver.Requests()
				// Request zero was the successful channel test.
				if len(requests) != i+1 || requests[i].Header.Get("X-Vernimp-Message-Id") != pair.ID ||
					requests[i].Header.Get("X-Vernimp-Message-Id") != requests[1].Header.Get("X-Vernimp-Message-Id") {
					t.Fatalf("attempt %d did not send exactly once with the original message ID", i)
				}
				if strings.Contains(string(requests[i].Body), credential) {
					t.Fatalf("credential reached failure notification on attempt %d", i)
				}
				if want == notify.Parked {
					if pair.NextAt != nil {
						t.Fatal("parked send still has a scheduled retry")
					}
					break
				}
				base := min(30*time.Second<<(i-1), 32*time.Minute)
				if pair.NextAt == nil || pair.NextAt.Before(pair.UpdatedAt.Add(base)) || pair.NextAt.After(pair.UpdatedAt.Add(base+base/4)) {
					t.Fatalf("attempt %d did not schedule a retry within %v to %v", i, base, base+base/4)
				}
				w.clk.Set(pair.NextAt.Add(-time.Millisecond))
				notifyTick(w)
				if len(receiver.Requests()) != i+1 {
					t.Fatalf("attempt %d retried before its scheduled time", i)
				}
				w.clk.Set(*pair.NextAt)
			}
			w.clk.Advance(time.Hour)
			notifyTick(w)
			if len(receiver.Requests()) != attemptLimit+1 {
				t.Fatal("parked send was attempted again")
			}
			admin = w.admin()
			admin.must(200, "GET", "/api/v1/audit", nil)
			admin.must(200, "GET", outboxPath, nil)
			if strings.Contains(w.answers.String()+w.logs.String(), credential) || strings.Contains(string(req.Body), credential) {
				t.Fatal("credential reached a message, response, log or audit entry")
			}
		})
	}
}

func assertM14JSON(t *testing.T, data []byte, want string) {
	t.Helper()
	var got, expected any
	if json.Unmarshal(data, &got) != nil || json.Unmarshal([]byte(want), &expected) != nil || !reflect.DeepEqual(got, expected) {
		t.Fatalf("wire JSON did not match the fixture: %s", data)
	}
}

// Keep clock advances for retry tests independent of the weekday they run.
func m14KeepImmediateRules(admin *client) {
	for _, rule := range objects(admin.must(200, "GET", rulePath, nil)["rules"]) {
		if rule["delivery"] == notify.Collected {
			admin.must(204, "DELETE", rulePath+"/"+rule["id"].(string), nil)
		}
	}
}

func TestM14HTTPNotificationAmbiguityAndRetryAfter(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	now := w.clk.Now()
	receiver := notifydouble.StartWebhook(t, now, func(resp http.ResponseWriter, _ *http.Request, n int) {
		switch n {
		case 1:
			resp.Header().Set("Retry-After", "180")
			resp.WriteHeader(http.StatusTooManyRequests)
		default:
			conn, _, err := resp.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		}
	})
	admin := w.admin()
	id(w, admin.must(201, "POST", channelPath, map[string]any{
		"name": "Slack retries", "kind": "slack",
		"settings": map[string]string{"roots_pem": receiver.Roots},
		"secrets":  map[string]string{"url": receiver.URL},
	}))
	m14KeepImmediateRules(admin)
	raiseNotify(w, "retry-notification", "test_alert")
	notifyTick(w)
	items := notificationOutbox(w)
	if len(items) != 1 || items[0].State != notify.Retrying || items[0].NextAt == nil ||
		!items[0].NextAt.Equal(now.Add(3*time.Minute).Truncate(time.Millisecond)) {
		t.Fatal("notification ignored the receiver's Retry-After")
	}
	w.clk.Advance(2 * time.Minute)
	notifyTick(w)
	if len(receiver.Requests()) != 1 {
		t.Fatal("notification retried before Retry-After")
	}
	w.clk.Advance(time.Minute)
	notifyTick(w)
	items = notificationOutbox(w)
	if len(items) != 1 || items[0].State != notify.Unknown || items[0].NextAt != nil {
		t.Fatal("unconfirmed write did not park without replay")
	}
	w.clk.Advance(time.Hour)
	notifyTick(w)
	if len(receiver.Requests()) != 2 {
		t.Fatal("unconfirmed notification was replayed")
	}
}
