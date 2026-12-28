package notify

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func groupFixture(t *testing.T, hosts int) (*Service, *clock.Fake, *routingReceiver, Rule) {
	t.Helper()
	s, clk, rec := routingFixture(t)
	ctx := t.Context()
	for i := range hosts {
		_, err := s.db.SQL().ExecContext(ctx, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr) VALUES(?,?,'192.0.2.10','lab',?,'active',0,'')`,
			fmt.Sprintf("h%03d", i), fmt.Sprintf("web-%03d.example.test", i), fmt.Sprintf("f%d", i))
		checkRouting(t, err)
	}
	r, err := s.SaveRule(ctx, "admin", "", RuleInput{Name: "Lab", ChannelIDs: []string{"relay"}, Events: []string{Failure, Warning, Resolved}, Environment: "lab", ReminderHours: 2, Delivery: Immediately})
	checkRouting(t, err)
	return s, clk, rec, r
}

// raiseSilent opens the alerts and lets the time pass that their messages wait.
func (s *Service) raiseSilent(ctx context.Context, t *testing.T, hosts int) {
	t.Helper()
	for i := range hosts {
		checkRouting(t, s.aud.RaiseAlertWithEvidence(ctx, s.db.SQL(), "worker_host", fmt.Sprintf("h%03d", i), "host_silent", "excluded", map[string]any{"lastSeen": fmt.Sprintf("2025-12-31T23:%02d:00Z", i%60)}))
	}
	s.clk.(*clock.Fake).Advance(silenceHeld)
}

func TestManyAlertsOfOneKindShareAMessage(t *testing.T) {
	s, clk, rec, _ := groupFixture(t, 60)
	ctx := t.Context()
	s.raiseSilent(ctx, t, 60)
	checkRouting(t, s.aud.RaiseAlert(ctx, s.db.SQL(), "certificate", "a", "issuance_failed", "excluded"))
	for range 3 {
		checkRouting(t, s.Tick(ctx))
	}
	if len(rec.messages) != 2 {
		t.Fatalf("%d messages, want one for the hosts and one for the certificate", len(rec.messages))
	}
	m := rec.messages[1]
	if m.Group == nil {
		m = rec.messages[0]
	}
	if m.Group == nil || m.Subject != "Failure: 60 computers do not contact VERNIMP" || m.Event != Failure || m.Group.Count != 60 || len(m.Group.Alerts) != groupShown || !m.Group.Truncated {
		t.Fatalf("group %+v", m)
	}
	html, err := m.html()
	checkRouting(t, err)
	if _, body, _ := strings.Cut(html, "<body"); strings.Count(body, "60 computers do not contact VERNIMP") != 1 {
		t.Error("the mail does not have its headline once")
	}
	text := m.plainText()
	for _, want := range []string{"All are in 192.0.2.0/24.", m.NextAction, "- web-000.example.test", "Last contact: 31 December 2025, 23:07 UTC.", "#hosts/h007", "And 10 more."} {
		if !strings.Contains(text, want) {
			t.Errorf("the message does not contain %q", want)
		}
	}
	entries, err := s.Outbox(ctx, 500)
	checkRouting(t, err)
	for _, e := range entries {
		if e.State != Sent || e.NextAt != nil {
			t.Fatalf("%s is %s after its group was sent", e.EventID, e.State)
		}
	}

	// Reminders of the open failures share a message in the same way.
	rec.messages = nil
	clk.Advance(2 * time.Hour)
	for range 3 {
		checkRouting(t, s.Tick(ctx))
	}
	if len(rec.messages) != 2 || rec.messages[0].Subject != "Still open: 60 computers do not contact VERNIMP" && rec.messages[1].Subject != "Still open: 60 computers do not contact VERNIMP" {
		t.Fatalf("reminders: %d messages, first %q", len(rec.messages), rec.messages[0].Subject)
	}

	// So do the alerts that resolve together.
	rec.messages = nil
	for i := range 60 {
		checkRouting(t, s.aud.CloseAlert(ctx, s.db.SQL(), "worker_host", fmt.Sprintf("h%03d", i), "host_silent"))
	}
	clk.Advance(returnHeld)
	for range 3 {
		checkRouting(t, s.Tick(ctx))
	}
	if len(rec.messages) != 1 || rec.messages[0].Subject != "Resolved: 60 computers contact VERNIMP again" || rec.messages[0].Cause.Severity != "info" {
		t.Fatalf("resolved: %d messages, first %+v", len(rec.messages), rec.messages[0])
	}
}

func TestFewAlertsAreSentOnTheirOwn(t *testing.T) {
	s, _, rec, _ := groupFixture(t, groupFrom-1)
	ctx := t.Context()
	s.raiseSilent(ctx, t, groupFrom-1)
	for range groupFrom {
		checkRouting(t, s.Tick(ctx))
	}
	if len(rec.messages) != groupFrom-1 || rec.messages[0].Group != nil {
		t.Fatalf("%d messages", len(rec.messages))
	}
}

// A group is retried like any message. It is split up again when one of its
// alerts no longer qualifies for the channel, and a message is never lost.
func TestGroupRetriesAndSplits(t *testing.T) {
	s, clk, rec, _ := groupFixture(t, 6)
	ctx := t.Context()
	rec.result = Result{}.failed(Retrying, "test", "test_retry", "Try later.")
	s.raiseSilent(ctx, t, 6)
	checkRouting(t, s.Tick(ctx))
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 1 || rec.messages[0].Group == nil {
		t.Fatalf("%d messages before the retry", len(rec.messages))
	}
	clk.Advance(time.Hour)
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 2 || rec.messages[1].ID != rec.messages[0].ID {
		t.Fatal("the group was not retried with its ID")
	}
	_, err := s.db.SQL().ExecContext(ctx, `UPDATE worker_hosts SET environment='production' WHERE id='h000'`)
	checkRouting(t, err)
	rec.result, rec.messages = Result{}.accepted(), nil
	clk.Advance(time.Hour)
	for range 4 {
		checkRouting(t, s.Tick(ctx))
	}
	if len(rec.messages) != 1 || rec.messages[0].Group == nil || rec.messages[0].Group.Count != 5 || strings.Contains(rec.messages[0].plainText(), "web-000") {
		t.Fatalf("messages after the scope change: %+v", rec.messages)
	}
	entries, err := s.Outbox(ctx, 100)
	checkRouting(t, err)
	states := map[string]int{}
	for _, e := range entries {
		states[e.State]++
	}
	if states[Sent] != 6 || states[Cancelled] != 2 || len(entries) != 8 {
		t.Fatalf("states %v", states)
	}
}

func TestGroupThatFailsReportsOnce(t *testing.T) {
	s, _, rec, _ := groupFixture(t, 5)
	ctx := t.Context()
	rec.result = Result{}.failed(Parked, "test", "test_refused", "Refused.")
	s.raiseSilent(ctx, t, 5)
	checkRouting(t, s.Tick(ctx))
	checkRouting(t, s.Tick(ctx))
	entries, err := s.Outbox(ctx, 100)
	checkRouting(t, err)
	for _, e := range entries {
		if e.State != Parked || e.Result == nil || e.Result.Cause.Code != "test_refused" {
			t.Fatalf("%+v", e)
		}
	}
	if len(rec.messages) != 1 || len(entries) != 6 {
		t.Fatalf("%d messages, %d entries", len(rec.messages), len(entries))
	}
	// Removing the channel leaves nothing waiting.
	s, _, rec, _ = groupFixture(t, 5)
	rec.result = Result{}.failed(Retrying, "test", "test_retry", "Try later.")
	s.raiseSilent(ctx, t, 5)
	checkRouting(t, s.Tick(ctx))
	checkRouting(t, s.DeleteChannel(ctx, "admin", "relay"))
	var waiting int
	checkRouting(t, s.db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM notification_outbox WHERE state<>'cancelled'`).Scan(&waiting))
	if waiting != 0 {
		t.Fatalf("%d messages wait for a removed channel", waiting)
	}
}
