package notify

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Every channel says what to do, for one alert and for a group.
func TestEveryChannelSaysWhatToDo(t *testing.T) {
	m := Message{Version: 1, ID: "m", Event: Failure, Subject: "Failure: Web 01", Object: &Object{Type: "worker_host", ID: "h", Name: "Web 01"},
		Cause: &MessageCause{Code: "host_silent", Severity: "error", Summary: "The agent is silent."}, NextAction: "Start the agent.", URL: "https://console.example.test/#hosts/h"}
	grouped := m
	grouped.Group = &AlertGroup{Count: 1, Alerts: []DigestItem{{Object: *m.Object, Detail: "Detail", URL: m.URL}}}
	for name, m := range map[string]Message{"single": m, "grouped": grouped} {
		rfc, err := syslogMessage(m, "rfc5424", 0)
		checkRouting(t, err)
		cef, err := syslogMessage(m, "cef", 0)
		checkRouting(t, err)
		slack, err := json.Marshal(slackPayload(m))
		checkRouting(t, err)
		teams, err := json.Marshal(teamsPayload(m))
		checkRouting(t, err)
		for channel, text := range map[string]string{"text": m.plainText(), "slack": string(slack), "teams": string(teams), "syslog": rfc, "cef": cef} {
			if strings.Count(text, "Start the agent.") != 1 || !strings.Contains(text, "The agent is silent.") {
				t.Errorf("%s, %s: %s", name, channel, text)
			}
		}
	}
}

// The oldest message gives a group nothing if it no longer qualifies.
func TestGroupTakesNothingFromAnExcludedMessage(t *testing.T) {
	s, clk, rec, _ := groupFixture(t, 6)
	ctx := t.Context()
	checkRouting(t, s.aud.RaiseAlertWithEvidence(ctx, s.db.SQL(), "worker_host", "h000", "host_silent", "excluded", map[string]any{"lastSeen": "2025-12-01T00:00:00Z"}))
	clk.Advance(time.Minute)
	s.raiseSilent(ctx, t, 6)
	excluded := clk.Now().Add(-time.Minute)
	_, err := s.db.SQL().ExecContext(ctx, `UPDATE worker_hosts SET environment='production' WHERE id='h000'`)
	checkRouting(t, err)
	for range 3 {
		checkRouting(t, s.Tick(ctx))
	}
	if len(rec.messages) != 1 || rec.messages[0].Group == nil || rec.messages[0].Group.Count != 5 {
		t.Fatalf("messages %+v", rec.messages)
	}
	if at := rec.messages[0].OccurredAt; at.Equal(excluded) {
		t.Fatalf("the group carries the time of the excluded alert: %v", at)
	}
}

// Splitting a group does not start its attempts again.
func TestSplitGroupKeepsItsAttempts(t *testing.T) {
	s, clk, rec, _ := groupFixture(t, 7)
	ctx := t.Context()
	rec.result = Result{}.failed(Retrying, "test", "test_retry", "Try later.")
	s.raiseSilent(ctx, t, 7)
	for range transientAttemptLimit - 3 {
		checkRouting(t, s.Tick(ctx))
		clk.Advance(2 * time.Hour)
	}
	made := len(rec.messages)
	for _, leaving := range []string{"h000", "h001", "h002", "h003"} {
		// The last two splits leave too few for a group.
		_, err := s.db.SQL().ExecContext(ctx, `UPDATE worker_hosts SET environment='production' WHERE id=?`, leaving)
		checkRouting(t, err)
	}
	for range 60 {
		checkRouting(t, s.Tick(ctx))
		clk.Advance(2 * time.Hour)
	}
	tries := map[string]int{}
	for _, m := range rec.messages[made:] {
		if m.Event == Failure && m.Group == nil && m.Object.Type == "worker_host" {
			tries[m.Object.ID]++
		}
	}
	if len(tries) != 3 {
		t.Fatalf("attempts after the split: %v", tries)
	}
	for id, n := range tries {
		if n != 3 {
			t.Errorf("%s had %d more attempts, want the 3 that were left", id, n)
		}
	}
}

func TestSplitGroupIsGroupedAgainWithItsAttempts(t *testing.T) {
	s, clk, rec, _ := groupFixture(t, 6)
	ctx := t.Context()
	rec.result = Result{}.failed(Retrying, "test", "test_retry", "Try later.")
	s.raiseSilent(ctx, t, 6)
	for range 3 {
		checkRouting(t, s.Tick(ctx))
		clk.Advance(2 * time.Hour)
	}
	_, err := s.db.SQL().ExecContext(ctx, `UPDATE worker_hosts SET environment='production' WHERE id='h000'`)
	checkRouting(t, err)
	for range 4 {
		checkRouting(t, s.Tick(ctx))
	}
	last := rec.messages[len(rec.messages)-1]
	var attempts int
	checkRouting(t, s.db.SQL().QueryRowContext(ctx, `SELECT attempts FROM notification_outbox WHERE id=?`, last.ID).Scan(&attempts))
	if last.Group == nil || last.Group.Count != 5 || attempts != 4 {
		t.Fatalf("attempt %d of %+v", attempts, last)
	}
}

// A standing grant for an ACME profile has no certificate to name it by.
func TestApprovalOfAnEnrollmentGrantIsNamed(t *testing.T) {
	s, _, _ := routingFixture(t)
	ctx := t.Context()
	_, err := s.db.SQL().ExecContext(ctx, `
 INSERT INTO issuing_ca_profiles(ca_profile_id,kind,policy) VALUES('ca','root','{}');
 INSERT INTO acmes_profiles(id,name,ca_id,environment,policy,created_by) VALUES('enroll','Lab enrollment','ca','lab','{}','requester');
 INSERT INTO approvals(id,kind,certificate_id,objects,state,created_by,created_ms,expires_ms) VALUES('grant','standing','','[{"type":"acme_profile","id":"enroll"}]','active','requester',0,1),
  ('bare','standing','','[]','active','requester',0,1);`)
	checkRouting(t, err)
	for id, want := range map[string]string{"grant": "Lab enrollment", "bare": "Approval"} {
		m, err := s.alert(ctx, s.db.SQL(), "approval", id, "approver_disabled", map[string]any{"certificate": ""})
		checkRouting(t, err)
		if m.Object.Name != want || m.Subject != "Warning: "+want {
			t.Errorf("%s: %q", id, m.Subject)
		}
	}
}

// An alert opened before names were stored gets its name, and keeps its text.
func TestOlderAlertWithItsOwnTextGetsItsName(t *testing.T) {
	s, _, _, _ := groupFixture(t, 1)
	old := `{"version":1,"event":"failure","subject":"Failure: h000","object":{"type":"worker_host","id":"h000","name":"h000"},"cause":{"code":"host_suspended","severity":"error","summary":"The host is suspended after a restore."},"url":"/#alerts"}`
	m, err := s.storedAlert(t.Context(), s.db.SQL(), old, "host_suspended")
	checkRouting(t, err)
	if m.Subject != "Failure: web-000.example.test" || m.Cause.Summary != "The host is suspended after a restore." || !strings.HasSuffix(m.URL, "#hosts/h000") {
		t.Fatalf("%+v %+v", m, m.Cause)
	}
}

// Removing a channel does not call a message cancelled that may have arrived.
func TestDeletedChannelKeepsTheOutcomeOfAGroup(t *testing.T) {
	for _, state := range []string{Unknown, "sending"} {
		s, _, rec, _ := groupFixture(t, 5)
		ctx := t.Context()
		rec.result = Result{}.failed(Retrying, "test", "test_retry", "Try later.")
		s.raiseSilent(ctx, t, 5)
		checkRouting(t, s.Tick(ctx))
		// The process ended during a repeated send, or a replay is due.
		_, err := s.db.SQL().ExecContext(ctx, `UPDATE notification_outbox SET state=?,next_ms=CASE WHEN ?='unknown' THEN next_ms END WHERE instr(event_id,'group:')=1`, state, state)
		checkRouting(t, err)
		checkRouting(t, s.DeleteChannel(ctx, "admin", "relay"))
		checkRouting(t, s.recover(ctx))
		entries, err := s.Outbox(ctx, 20)
		checkRouting(t, err)
		if len(entries) != 6 {
			t.Fatalf("%d entries", len(entries))
		}
		for _, e := range entries {
			if e.State != Unknown || e.NextAt != nil {
				t.Errorf("group %s: %s is %s", state, e.EventID, e.State)
			}
		}
	}
}
