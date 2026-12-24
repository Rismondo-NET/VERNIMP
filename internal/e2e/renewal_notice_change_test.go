package e2e_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

func TestApprovalAheadFollowsConsumerPauseAndResume(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{certEnvironment: "production"})
	hook := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	c := w.admin()
	ch := id(w, c.must(201, "POST", channelPath, webhookInput("Approvals", hook, "")))
	for _, r := range objects(c.must(200, "GET", rulePath, nil)["rules"]) {
		c.must(204, "DELETE", rulePath+"/"+r["id"].(string), nil)
	}
	c.must(201, "POST", rulePath, map[string]any{"name": "Approvals", "events": []string{notify.ApprovalDue}, "certificate_ids": []string{w.certID},
		"channel_ids": []string{ch}, "delivery": notify.Immediately})
	w.ca.DisableARI()
	w.standingFor(w.admin(), 0, nil, "renew")
	issueForApprovalParking(w)
	at, _ := renewalAt(w)
	w.clk.Set(at.Add(-time.Hour))
	scheduleRenewal(w)
	first := renewalAlert(w, "approval_due")
	if first == nil || !strings.Contains(first["message"].(string), " for delivery to ") {
		t.Fatal("expected advance notice for the uncovered delivery")
	}
	// Only the delivery lacks an approval. The console and the message say
	// that in the same words, from the evidence that each of them has.
	for range 3 { // one message each
		notifyTick(w)
	}
	requests := hook.Requests()
	var m notify.Message
	if err := json.Unmarshal(requests[len(requests)-1].Body, &m); err != nil {
		t.Fatal(err)
	}
	if m.Cause == nil || m.Cause.Code != notify.ApprovalDue {
		t.Fatalf("the last of %d messages is about another alert: %+v", len(requests), m)
	}
	why := first["cause"].(map[string]any)
	if m.Title != "Automatic delivery needs approval" || !strings.HasPrefix(m.Cause.Summary, "Renewal can proceed.") || !strings.Contains(m.NextAction, "delivery") {
		t.Errorf("the message mixes renewal and delivery: %q, %q, %q", m.Title, m.Cause.Summary, m.NextAction)
	}
	if first["title"] != m.Title || why["summary"] != m.Cause.Summary || why["nextStep"] != m.NextAction || first["nextStep"] != m.NextAction {
		t.Errorf("the console says %q, %q, %q; the message %q, %q, %q", first["title"], why["summary"], why["nextStep"], m.Title, m.Cause.Summary, m.NextAction)
	}

	// Both changes happen inside the scheduler's normal recheck delay. Even
	// a paused consumer must still be watched so resuming it wakes the notice.
	c = w.admin()
	for _, paused := range []bool{true, false} {
		c.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": paused})
		w.clk.Advance(time.Second)
		scheduleRenewal(w)
		_, cert := renewalAt(w)
		alert := renewalAlert(w, "approval_due")
		if paused {
			w.expect(cert, "approvalNeededBy", nil)
			if alert != nil {
				t.Fatal("delivery notice remained open for a paused consumer")
			}
		} else {
			w.expect(cert, "approvalNeededBy", at.Format(time.RFC3339Nano))
			w.expect(cert, "approvalGap", "deliver")
			w.expect(alert, "id", first["id"])
			w.expect(alert, "title", "Automatic delivery needs approval")
		}
	}
	if w.versionCount() != 1 || w.hasDeployment() {
		t.Fatal("rechecking the notice should not renew or admit an unapproved delivery")
	}
}
