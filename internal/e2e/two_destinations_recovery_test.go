package e2e_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// One version goes to two devices. The first one selects the certificate, its
// answer is lost, and the server stops at that moment. After the restart the
// server reads the device instead of writing again, leaves the other device
// alone and orders nothing.
//
// "back at once": the device answers again after the restart. "away": it stays
// away until the delivery stops. A person hears of that once, retries the
// delivery, and hears once more when it is over.
func TestTwoDestinationsSurviveALostAnswerAndARestart(t *testing.T) {
	for _, mode := range []string{"back at once", "away"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true})
			hook := notifydouble.StartWebhook(t, w.clk.Now(), nil)
			w.configure(options{endpoints: []endpoint{{w.dev.Port, "fw.lab.example.test"}}})
			c := w.admin()
			channel := id(w, c.must(201, "POST", channelPath, webhookInput("Failures", hook, "")))
			for _, r := range objects(c.must(200, "GET", rulePath, nil)["rules"]) {
				c.must(204, "DELETE", rulePath+"/"+r["id"].(string), nil)
			}
			c.must(201, "POST", rulePath, map[string]any{"name": "Failures", "events": []string{notify.Failure, notify.Resolved},
				"installation_wide": true, "channel_ids": []string{channel}, "delivery": notify.Immediately})

			other := fortiosdouble.Start(t)
			conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "second fw", "adapter": fortios.Type,
				"host": other.Host, "port": other.Port, "environment": "lab", "pins": []string{other.FactoryPin()}, "token": other.Token, "allowLoopback": true}))
			otherConsumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "second fw", "adapter": fortios.Type,
				"connectionProfileId": conn, "environment": "lab"}))
			w.approvePair(c, w.certID, otherConsumer, fortios.KindAdminServerCert, nil)
			c.must(201, "POST", "/api/v1/consumers/"+otherConsumer+"/bindings", map[string]any{"certificateId": w.certID, "kind": fortios.KindAdminServerCert,
				"endpoints": []map[string]any{{"host": other.Host, "port": other.Port, "sni": "fw.lab.example.test"}}})

			// The device applies every change and never answers. The server stops
			// after the first bind that the device made.
			w.issue()
			w.app.Engine.Crash = func(kind, _ string, at engine.CrashPoint) bool {
				if kind != "deploy" || at != engine.BeforeOutcome {
					return false
				}
				if w.dev.Calls(fortiosdouble.CallImport) == 1 {
					w.dev.SetFaults(fortiosdouble.Faults{DropAfterApply: true})
				}
				return w.dev.Calls(fortiosdouble.CallBind) == 1
			}
			if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
				t.Fatalf("the server did not stop at the bind: %v\n%s", err, w.jobs())
			}
			fp := w.fingerprint()
			if w.dev.ServedFingerprint() != fp {
				t.Fatal("the device did not apply the change before the answer was lost")
			}
			if states := deliveryStates(w, fp); states[w.consumerID] == "verified/succeeded" {
				t.Fatalf("a delivery without an answer counts as done: %v", states)
			}
			w.dev.SetFaults(fortiosdouble.Faults{})
			if mode == "away" {
				w.dev.SetFaults(fortiosdouble.Faults{Status: http.StatusServiceUnavailable})
			}
			w.restart()
			w.drive()

			if mode == "away" {
				states := deliveryStates(w, fp)
				if states[otherConsumer] != "verified/succeeded" || states[w.consumerID] == "verified/succeeded" {
					t.Fatalf("states while the device is away: %v\n%s", states, w.jobs())
				}
				// Time passes with further attempts. It stays one message.
				for range 3 {
					notifyTick(w)
					w.wait(time.Hour)
				}
				notifyTick(w)
				if got := messagesAbout(t, hook, w.consumerID); len(got) != 1 || got[0] != notify.Failure {
					t.Fatalf("messages while the device is away: %v", got)
				}
				w.dev.SetFaults(fortiosdouble.Faults{})
				// The result of the change is unknown, so a person decides. The
				// retry reads the device first and finds the change in place.
				dep := deliveryOf(w, w.consumerID)
				failure, _ := dep["failure"].(map[string]any)
				w.expect(dep, "state", "needs_attention")
				w.expect(failure, "code", "delivery_outcome_unknown")
				w.admin().must(202, "POST", "/api/v1/jobs/"+dep["jobId"].(string)+"/retry", nil)
				w.drive()
			}

			states := deliveryStates(w, fp)
			if states[w.consumerID] != "verified/succeeded" || states[otherConsumer] != "verified/succeeded" {
				t.Fatalf("states after recovery: %v\n%s", states, w.jobs())
			}
			for name, dev := range map[string]*fortiosdouble.Double{"interrupted": w.dev, "other": other} {
				if n := dev.Calls(fortiosdouble.CallImport); n != 1 {
					t.Errorf("%s device: %d imports, want 1", name, n)
				}
				if n := dev.Calls(fortiosdouble.CallBind); n != 1 {
					t.Errorf("%s device: %d binding changes, want 1", name, n)
				}
				if got := w.probe(dev.Port).ServedLeafFingerprint; got != fp {
					t.Errorf("%s device serves %s, want %s", name, got, fp)
				}
			}
			if o, f := w.ca.Requests(pebbletest.PathNewOrder), w.ca.Requests(pebbletest.PathFinalize); o != 1 || f != 1 || w.versionCount() != 1 {
				t.Errorf("%d orders, %d finalizations and %d versions, want one each", o, f, w.versionCount())
			}
			if a := openFailureAlert(w, w.consumerID); a != nil {
				t.Errorf("the alert stays open after recovery: %v", a)
			}
			notifyTick(w)
			want := 0
			if mode == "away" {
				want = 2
			}
			if got := messagesAbout(t, hook, w.consumerID); len(got) != want || want == 2 && got[1] != notify.Resolved {
				t.Errorf("messages about the interrupted device: %v, want %d", got, want)
			}
			if got := messagesAbout(t, hook, otherConsumer); len(got) != 0 {
				t.Errorf("messages about the other device: %v", got)
			}
			w.expect(w.get("/api/v1/audit/verify"), "ok", true)
		})
	}
}

// messagesAbout lists the events that the webhook received about one object.
func messagesAbout(t *testing.T, hook *notifydouble.Webhook, object string) []string {
	t.Helper()
	var events []string
	for _, r := range hook.Requests() {
		var m notify.Message
		if err := json.Unmarshal(r.Body, &m); err != nil {
			t.Fatal(err)
		}
		if m.Object.ID == object {
			events = append(events, m.Event)
		}
	}
	return events
}
