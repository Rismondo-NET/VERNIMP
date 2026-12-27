package notify

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Only the failing step is simulated. The engine calls the real issuer's
// Finished while the job in the database still says running.
type stoppedOrder struct {
	*acme.Issuer
	step, code string
}

func (h stoppedOrder) Gate(context.Context, engine.Job, string) error { return nil }
func (h stoppedOrder) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: h.step, Do: func(context.Context, engine.Job) error {
		facts := map[string]any{"storePath": "private", "record": "private"}
		if h.code == cause.DNSProviderAuth {
			facts["dnsProfileId"] = "dns"
			facts["dnsProfile"] = "Example zone"
		}
		if h.code == cause.DeviceRefused {
			facts["challengeRefused"] = true
		}
		return cause.With(remote.Errorf(remote.Terminal, "private"), h.code, facts)
	}}}
}

func TestOrderFailureFromEngineToOutbox(t *testing.T) {
	for _, tc := range []struct{ code, step, page string }{
		{cause.CAAForbidden, "order", "certificates/a"},
		{cause.DeviceRefused, "validate", "certificates/a"},
		{cause.DeviceRateLimited, "order", "certificates/a"},
		{cause.SecretStoreUnreachable, "authorize", "settings/secret-stores"},
		{cause.DNSProviderAuth, "authorize", "settings/dns?profile=dns"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			ctx := t.Context()
			s, clk, _, _ := groupFixture(t, 0)
			s.publicURL = "https://console.example.test"
			h := stoppedOrder{&acme.Issuer{DB: s.db, Clock: clk, Audit: s.aud}, tc.step, tc.code}
			e := engine.New(s.db, clk, s.aud, slog.New(slog.DiscardHandler))
			e.Concurrency = 1
			e.Register(acme.Kind, h)
			job, _, err := e.Submit(ctx, engine.JobSpec{Kind: acme.Kind, SubjectType: "certificate", SubjectID: "a", IdempotencyKey: "issue", Actor: "system", LockKey: "cert:a", Params: map[string]string{acme.ParamCertificate: "a"}})
			checkRouting(t, err)
			_, err = e.Tick(ctx)
			checkRouting(t, err)
			var body string
			checkRouting(t, s.db.SQL().QueryRowContext(ctx, "SELECT payload FROM notification_outbox WHERE event='failure'").Scan(&body))
			var m Message
			checkRouting(t, json.Unmarshal([]byte(body), &m))
			if m.Cause == nil || m.Cause.Code != tc.code || !strings.HasSuffix(m.URL, "#"+tc.page) || strings.Contains(body, "private") {
				t.Errorf("first notification: %s", body)
			}
			alerts, err := store.ListAlerts(ctx, s.db.SQL())
			checkRouting(t, err)
			if len(alerts) != 1 {
				t.Fatalf("alerts: %d", len(alerts))
			}
			a := alerts[0]
			if a.RenewalEvidence["orderJob"] != job.ID || cmp.Or(a.RenewalEvidence["orderCause"], a.RenewalEvidence["profileCause"]) != any(tc.code) || strings.Contains(store.JSONString(a.RenewalEvidence), "private") {
				t.Errorf("stored facts: %v", a.RenewalEvidence)
			}
			_, err = s.db.SQL().ExecContext(ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms,cause_code) VALUES('later','issue','later','certificate','a','failed',0,?1,?1,'secret_store_unreachable')`, store.Ms(clk.Now())+1)
			checkRouting(t, err)
			words, err := s.Explain(ctx, s.db.SQL(), a)
			checkRouting(t, err)
			if words.Page != tc.page || words.NextStep != m.NextAction {
				t.Errorf("wrong job supplied the advice: %+v", words)
			}
			// A count for another job cannot replace this failure's Details.
			checkRouting(t, s.aud.RefreshIssuanceFailure(ctx, s.db.SQL(), "a", "later", "unrelated failure"))
			alerts, err = store.ListAlerts(ctx, s.db.SQL())
			checkRouting(t, err)
			if len(alerts) != 1 || alerts[0].Message != a.Message || store.JSONString(alerts[0].RenewalEvidence) != store.JSONString(a.RenewalEvidence) {
				t.Errorf("another job changed the open alert: %+v", alerts)
			}
			// The same job can still add its attempt count.
			checkRouting(t, s.aud.RefreshIssuanceFailure(ctx, s.db.SQL(), "a", job.ID, "renewal attempt limit"))
			var code string
			checkRouting(t, s.db.SQL().QueryRowContext(ctx, "SELECT code FROM notification_alert_state WHERE object_id='a'").Scan(&code))
			if code != tc.code {
				t.Errorf("scheduler lost %s, got %s", tc.code, code)
			}
			alerts, err = store.ListAlerts(ctx, s.db.SQL())
			checkRouting(t, err)
			if len(alerts) != 1 || alerts[0].Message != "renewal attempt limit" || store.JSONString(alerts[0].RenewalEvidence) != store.JSONString(a.RenewalEvidence) {
				t.Errorf("the refresh changed the facts: %+v", alerts)
			}
		})
	}
}

func TestHistoricalOrderDoesNotConsultJobs(t *testing.T) {
	s := alertFixture(t)
	ctx := t.Context()
	_, err := s.db.SQL().ExecContext(ctx, "UPDATE jobs SET cause_code='secret_store_unreachable' WHERE id='issue-a'")
	checkRouting(t, err)
	a := store.Alert{ObjectType: "certificate", ObjectID: "a", State: "open", Condition: cause.IssuanceFailed}
	words, err := s.Explain(ctx, s.db.SQL(), a)
	checkRouting(t, err)
	if words.Page != "certificates/a" || strings.Contains(words.Summary, "store") {
		t.Errorf("legacy alert took a later cause: %+v", words)
	}
	// Simulate a reader that has no access to the jobs table.
	conn, err := s.db.SQL().Conn(ctx)
	checkRouting(t, err)
	defer conn.Close()
	_, err = conn.ExecContext(ctx, "CREATE TEMP TABLE jobs(id TEXT)")
	checkRouting(t, err)
	a.RenewalEvidence = map[string]any{"orderCause": cause.CAAForbidden, "orderStep": "order", "orderJob": "first"}
	words, err = s.Explain(ctx, conn, a)
	if err != nil || !strings.Contains(words.Summary, "CAA") {
		t.Errorf("order evidence must stand alone: %+v %v", words, err)
	}
}

func TestDeliveryAdviceSurvivesRollbackAndGrouping(t *testing.T) {
	for _, first := range []bool{false, true} {
		t.Run(fmt.Sprint("rollbackFirst=", first), func(t *testing.T) {
			s, _, rec, _ := groupFixture(t, 0)
			ctx := t.Context()
			_, err := s.db.SQL().ExecContext(ctx, `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES('v','b','v','','','','',0,9,'',0)`)
			checkRouting(t, err)
			for i := range 5 {
				id := fmt.Sprintf("target%d", i)
				state := "needs_attention"
				if (first && i == 0) || (!first && i == 4) {
					state = "rolling_back"
				}
				_, err = s.db.SQL().ExecContext(ctx, `INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,owner_team_id,created_ms) VALUES(?1,?1,'test','p','lab','blue',0)`, id)
				checkRouting(t, err)
				_, err = s.db.SQL().ExecContext(ctx, `INSERT INTO deployments(id,consumer_id,certificate_id,version_id,object_name,mode,state,created_ms,updated_ms,failure_code) VALUES(?1,?1,'b','v','x','deploy',?2,5,5,?3)`, id, state, cause.DeviceRefused)
				checkRouting(t, err)
				checkRouting(t, s.aud.RaiseAlert(ctx, s.db.SQL(), "consumer", id, "deploy_failed:b", "failure"))
				if state == "rolling_back" {
					checkRouting(t, store.CreateDeploymentBinding(ctx, s.db.SQL(), store.DeploymentBinding{DeploymentID: id, BindingID: id, Key: "place", Kind: "test", State: store.BindRestored}))
					_, err = s.db.SQL().ExecContext(ctx, "UPDATE deployments SET state='rolled_back' WHERE id=?", id)
					checkRouting(t, err)
					checkRouting(t, s.aud.RaiseAlert(ctx, s.db.SQL(), "consumer", id, "deploy_failed:b", "new status"))
					var title string
					checkRouting(t, s.db.SQL().QueryRowContext(ctx, `SELECT json_extract(payload,'$.title') FROM notification_alert_state WHERE object_id=?`, id).Scan(&title))
					if !strings.Contains(title, "could not be verified") {
						t.Fatal(title)
					}
					var queued string
					checkRouting(t, s.db.SQL().QueryRowContext(ctx, `SELECT payload FROM notification_outbox WHERE json_extract(payload,'$.object.id')=?`, id).Scan(&queued))
					if strings.Contains(queued, "in progress") || strings.Contains(queued, "Wait for") || !strings.Contains(queued, "previous certificate") {
						t.Errorf("stale queued rollback advice for %s", id)
					}
				}
			}
			for range 3 {
				checkRouting(t, s.Tick(ctx))
			}
			if len(rec.messages) != 2 {
				t.Fatalf("mixed actions in %d messages", len(rec.messages))
			}
			for _, m := range rec.messages {
				if m.Group != nil {
					if m.Group.Count != 4 || strings.Contains(m.NextAction, "previous certificate") {
						t.Errorf("group: %s", m.plainText())
					}
					continue
				}
				if !strings.Contains(m.NextAction, "previous certificate") || !strings.Contains(m.NextAction, "Open the system") {
					t.Errorf("stale rollback advice: %s", m.plainText())
				}
			}
		})
	}
}

func TestGroupRequiresSameTitleAndAction(t *testing.T) {
	for _, field := range []string{"title", "next_action"} {
		for _, owner := range []string{"h000", "h004"} {
			s, _, rec, _ := groupFixture(t, 5)
			ctx := t.Context()
			s.raiseSilent(ctx, t, 5)
			_, err := s.db.SQL().ExecContext(ctx, `UPDATE notification_outbox SET payload=json_set(payload,?,'Different') WHERE json_extract(payload,'$.object.id')=?`, "$."+field, owner)
			checkRouting(t, err)
			for range 3 {
				checkRouting(t, s.Tick(ctx))
			}
			if len(rec.messages) != 2 {
				t.Errorf("%s on %s: %d messages", field, owner, len(rec.messages))
			}
		}
	}
}

func TestMailKeepsDecisionFacts(t *testing.T) {
	s := alertFixture(t)
	for code, want := range map[string]string{"notification_auth_failed": "authentication", "notification_outcome_unknown": "duplicate"} {
		m, err := s.alert(t.Context(), s.db.SQL(), "notification_channel", "relay", ConditionFailed, map[string]any{"delivery_cause": code})
		checkRouting(t, err)
		if !strings.Contains(m.plainText(), want) || strings.Contains(m.plainText(), code) {
			t.Errorf("%s: %s", code, m.plainText())
		}
	}
	id := "crt_0123456789abcdef01234567"
	for kind, want := range map[string]string{"single_use": "Single-use", "standing": "Standing", "standing_or_single_use": "Standing or single-use"} {
		m, err := s.alert(t.Context(), s.db.SQL(), "consumer", "target", "approval_missing", map[string]any{"action": "deliver", "approval_kind": kind, "certificate": id, "certificateName": "Payroll\r\nservice"})
		checkRouting(t, err)
		if body := m.plainText(); !strings.Contains(body, "Payroll") || !strings.Contains(body, want) || strings.Contains(body, id) || strings.Contains(body, "\nservice") || m.Cause.Evidence["certificate"] != id {
			t.Errorf("%s: %s", kind, body)
		}
	}
}

func TestTeamStoreAlertHasReadableLink(t *testing.T) {
	s, _, _ := routingFixture(t)
	s.publicURL = "https://console.example.test"
	s.SetMessageHint("north")
	m := Message{Object: &Object{Type: "certificate", ID: "a"}, CertificateIDs: []string{"a"}, Cause: &MessageCause{Code: cause.SecretStoreUnreachable}, URL: s.consoleLink("settings/secret-stores"), NextAction: "Open Secret stores."}
	got, ok, err := (Rule{RuleInput: RuleInput{TeamID: "red"}}).limit(t.Context(), s.db.SQL(), m)
	checkRouting(t, err)
	if !ok || !strings.HasSuffix(got.URL, "#certificates/a?linkHint=north") || !strings.Contains(got.NextAction, "administrator") {
		t.Fatalf("team: %+v", got)
	}
}
