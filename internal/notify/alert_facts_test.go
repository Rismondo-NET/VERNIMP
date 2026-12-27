package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adcs"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// storedMessage is what reminders, summaries and the console use.
func storedMessage(t *testing.T, s *Service, id string) (m Message) {
	t.Helper()
	var payload string
	checkRouting(t, s.db.SQL().QueryRowContext(t.Context(), `SELECT payload FROM notification_alert_state WHERE object_id=? AND condition='issuance_failed'`, id).Scan(&payload))
	checkRouting(t, json.Unmarshal([]byte(payload), &m))
	return m
}

// An alert can outlive the order that raised it, and its certificate can move
// to another issuer. What the next failure did not record is not true for it.
func TestFailedOrderReplacesTheFactsOfThePreviousOne(t *testing.T) {
	type finisher interface {
		Finished(context.Context, engine.Job, string, error) error
	}
	for _, first := range []map[string]any{
		{"orderCause": cause.SecretStoreUnreachable},
		{"profileCause": cause.DNSProviderAuth, "profileEvidence": map[string]any{"dnsProfileId": "dns", "dnsProfile": "Example zone"}},
	} {
		for _, issuer := range []string{"acme", "vernimp", "adcs"} {
			for _, reopened := range []bool{false, true} {
				name := issuer + "/open"
				if reopened {
					name = issuer + "/again"
				}
				t.Run(name, func(t *testing.T) {
					s := alertFixture(t)
					ctx := t.Context()
					facts := map[string]any{"orderJob": "first"}
					for k, v := range first {
						facts[k] = v
					}
					checkRouting(t, s.db.Tx(ctx, func(tx *sql.Tx) error {
						if err := s.aud.RaiseAlertWithEvidence(ctx, tx, "certificate", "a", cause.IssuanceFailed, "first", facts); err != nil {
							return err
						}
						return store.SetAlertEvidence(ctx, tx, "certificate", "a", cause.IssuanceFailed, facts)
					}))
					if m := storedMessage(t, s, "a"); !strings.Contains(m.URL, "#settings/") {
						t.Fatalf("the first failure leads to %s", m.URL)
					}
					if reopened {
						checkRouting(t, s.aud.CloseAlert(ctx, s.db.SQL(), "certificate", "a", cause.IssuanceFailed))
					}
					h := map[string]finisher{
						"acme":    &acme.Issuer{DB: s.db, Clock: s.clk, Audit: s.aud},
						"vernimp": &issuingca.Authority{DB: s.db, Clock: s.clk, Audit: s.aud},
						"adcs":    &adcs.Issuer{DB: s.db, Clock: s.clk, Audit: s.aud},
					}[issuer]
					checkRouting(t, h.Finished(ctx, engine.Job{ID: "second", SubjectID: "a", State: engine.JobFailed, Params: map[string]string{acme.ParamCertificate: "a"}}, "sign", errors.New("the key policy is not supported")))
					alerts, err := store.ListAlerts(ctx, s.db.SQL())
					checkRouting(t, err)
					i := slices.IndexFunc(alerts, func(a store.Alert) bool { return a.ObjectID == "a" && a.State == "open" })
					if i < 0 {
						t.Fatal("no open alert")
					}
					if got := store.JSONString(alerts[i].RenewalEvidence); got != `{"orderJob":"second"}` {
						t.Errorf("stored facts of the second failure: %s", got)
					}
					words, err := s.Explain(ctx, s.db.SQL(), alerts[i])
					checkRouting(t, err)
					m := storedMessage(t, s, "a")
					if words.Page != "certificates/a" || !strings.HasSuffix(m.URL, "#certificates/a") || m.Cause.Code != cause.IssuanceFailed {
						t.Errorf("the second failure leads to %s in the console and %s in messages, code %s", words.Page, m.URL, m.Cause.Code)
					}
					if all := words.Summary + words.NextStep + m.plainText(); strings.Contains(all, "secret store") || strings.Contains(all, "Example zone") {
						t.Errorf("the second failure is explained with the first: %s", all)
					}
				})
			}
		}
	}
}

type brokenOrder struct {
	*acme.Issuer
	gate, do error
}

func (h brokenOrder) Gate(context.Context, engine.Job, string) error { return h.gate }
func (h brokenOrder) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "validate", Do: func(context.Context, engine.Job) error { return h.do }}}
}

// The name of the step says how far the order came, not that the certificate
// authority checked anything.
func TestOnlyARejectedChallengeGetsValidationAdvice(t *testing.T) {
	refused := remote.Errorf(remote.Terminal, "private")
	for name, tc := range map[string]struct {
		h        brokenOrder
		rejected bool
	}{
		"gate":     {brokenOrder{gate: refused}, false},
		"local":    {brokenOrder{do: refused}, false},
		"rejected": {brokenOrder{do: cause.With(refused, cause.DeviceRefused, map[string]any{"challengeRefused": true})}, true},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s, clk, _, _ := groupFixture(t, 0)
			tc.h.Issuer = &acme.Issuer{DB: s.db, Clock: clk, Audit: s.aud}
			e := engine.New(s.db, clk, s.aud, slog.New(slog.DiscardHandler))
			e.Concurrency = 1
			e.Register(acme.Kind, tc.h)
			_, _, err := e.Submit(ctx, engine.JobSpec{Kind: acme.Kind, SubjectType: "certificate", SubjectID: "a", IdempotencyKey: "issue", Actor: "system", LockKey: "cert:a", Params: map[string]string{acme.ParamCertificate: "a"}})
			checkRouting(t, err)
			_, err = e.Tick(ctx)
			checkRouting(t, err)
			alerts, err := store.ListAlerts(ctx, s.db.SQL())
			checkRouting(t, err)
			if len(alerts) != 1 {
				t.Fatalf("alerts: %d", len(alerts))
			}
			words, err := s.Explain(ctx, s.db.SQL(), alerts[0])
			checkRouting(t, err)
			m := storedMessage(t, s, "a")
			for at, text := range map[string]string{"console": words.Summary + " " + words.NextStep, "message": m.Cause.Summary + " " + m.NextAction} {
				if strings.Contains(text, "validation") != tc.rejected || strings.Contains(text, "TXT") != tc.rejected {
					t.Errorf("%s: %s", at, text)
				}
			}
			if (m.Cause.Code == cause.DeviceRefused) != tc.rejected {
				t.Errorf("webhook code %s", m.Cause.Code)
			}
		})
	}
}

// twoRules saves both, the first with the lower ID. Rules are asked in that
// order.
func twoRules(t *testing.T, s *Service, first, second RuleInput) {
	t.Helper()
	var ids []string
	for _, in := range []RuleInput{first, second} {
		r, err := s.SaveRule(t.Context(), "admin", "", in)
		checkRouting(t, err)
		ids = append(ids, r.ID)
	}
	slices.Sort(ids)
	name := first.Name
	first.Name = "Moved"
	for i, in := range []RuleInput{first, second} {
		_, err := s.SaveRule(t.Context(), "admin", ids[i], in)
		checkRouting(t, err)
	}
	first.Name = name
	_, err := s.SaveRule(t.Context(), "admin", ids[0], first)
	checkRouting(t, err)
}

// A channel gets one message. If one of its rules is for a team, the message
// has to be useful for the team, whichever rule is asked first.
func TestTeamOnAChannelGetsTheCertificateLink(t *testing.T) {
	everyone := RuleInput{Name: "Everyone", ChannelIDs: []string{"relay"}, Events: []string{Failure}, Environment: "lab", ReminderHours: 2, Delivery: Immediately}
	for problem, facts := range map[string]map[string]any{
		"secret store": {"orderJob": "first", "orderCause": cause.SecretStoreUnreachable},
		"DNS provider": {"orderJob": "first", "orderCause": cause.DNSProviderAuth, "profileCause": cause.DNSProviderAuth, "profileEvidence": map[string]any{"dnsProfileId": "dns", "dnsProfile": "Example zone"}},
	} {
		for _, teamFirst := range []bool{false, true} {
			// The rule of the team can send reminders later, or none.
			for _, hours := range []int{0, 6} {
				order := map[bool]string{false: "/everyone first", true: "/team first"}[teamFirst]
				t.Run(problem+order+map[int]string{0: "/no reminder", 6: "/later reminder"}[hours], func(t *testing.T) {
					s, clk, rec := routingFixture(t)
					ctx := t.Context()
					s.publicURL = "https://console.example.test"
					s.SetMessageHint("north")
					team := routingInput()
					team.ReminderHours = hours
					if teamFirst {
						twoRules(t, s, team, everyone)
					} else {
						twoRules(t, s, everyone, team)
					}
					raise := func(id string) {
						checkRouting(t, s.aud.RaiseAlertWithEvidence(ctx, s.db.SQL(), "certificate", id, cause.IssuanceFailed, "excluded", facts))
					}
					raise("a")
					for range 2 {
						checkRouting(t, s.Tick(ctx))
					}
					clk.Advance(3 * time.Hour)
					for range 2 {
						checkRouting(t, s.Tick(ctx))
					}
					if len(rec.messages) != 2 || !strings.HasPrefix(rec.messages[1].EventID, "reminder:") {
						t.Fatalf("%d messages, want the failure once and its reminder once", len(rec.messages))
					}
					for i, m := range rec.messages {
						if !strings.HasSuffix(m.URL, "#certificates/a?linkHint=north") || !strings.Contains(m.NextAction, "Ask an administrator") {
							t.Errorf("message %d leads the team to %s: %s", i, m.URL, m.NextAction)
						}
					}
					// The certificate of another team is not theirs. The others
					// keep the direct way.
					raise("b")
					checkRouting(t, s.Tick(ctx))
					if m := rec.messages[len(rec.messages)-1]; len(rec.messages) != 3 || !strings.Contains(m.URL, "#settings/") || strings.Contains(m.NextAction, "Ask an administrator") {
						t.Errorf("%d messages, the last leads to %s: %s", len(rec.messages), m.URL, m.NextAction)
					}
				})
			}
		}
	}
}

func TestTeamSubsetAffectsLinkOnly(t *testing.T) {
	s, _, rec := routingFixture(t)
	ctx := t.Context()
	s.SetMessageHint("north east")
	team := routingInput()
	team.Events, team.Environment, team.CertificateIDs = []string{Warning}, "staging", []string{"c"}
	everyone := RuleInput{Name: "Failures", ChannelIDs: []string{"relay"}, Events: []string{Failure}, Delivery: Immediately}
	twoRules(t, s, everyone, team)
	// Red's staging rule must not send a warning for its lab certificate.
	checkRouting(t, s.aud.RaiseAlert(ctx, s.db.SQL(), "certificate", "a", cause.Expiring, "warning"))
	checkRouting(t, s.aud.RaiseIssuanceFailure(ctx, s.db.SQL(), "a", "job", "failure", map[string]any{"orderCause": cause.SecretStoreUnreachable}))
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 1 || rec.messages[0].Event != Failure {
		t.Fatalf("delivery filters changed: %v", rec.messages)
	}
	if m := rec.messages[0]; m.URL != s.consoleLink("certificates/a") || m.NextAction != StoreHandoff {
		t.Errorf("team received %s, %s", m.URL, m.NextAction)
	}
}

func TestUnavailableStoreOrderSummary(t *testing.T) {
	s := alertFixture(t)
	ctx := t.Context()
	h := &acme.Issuer{DB: s.db, Clock: s.clk, Audit: s.aud}
	job := engine.Job{ID: "issue-a", State: engine.JobNeedsAttention, Params: map[string]string{acme.ParamCertificate: "a"},
		CauseCode: cause.SecretStoreUnreachable, CauseEvidence: map[string]any{"status": "503"}}
	checkRouting(t, h.Finished(ctx, job, "authorize", errors.New("unavailable")))
	alerts, err := store.ListAlerts(ctx, s.db.SQL())
	checkRouting(t, err)
	if len(alerts) != 1 {
		t.Fatalf("alerts: %d", len(alerts))
	}
	words, err := s.Explain(ctx, s.db.SQL(), alerts[0])
	checkRouting(t, err)
	const want = "The secret store was unavailable. The order could not continue."
	if got := storedMessage(t, s, "a").Cause.Summary; words.Summary != want || got != want {
		t.Errorf("console %q, message %q", words.Summary, got)
	}
}

func TestExpiryWithoutDelivery(t *testing.T) {
	s := alertFixture(t)
	ctx := t.Context()
	q := s.db.SQL()
	for ended, want := range map[bool]string{false: "The newest certificate version was close to expiry.", true: "The newest certificate version had expired."} {
		end := s.clk.Now().Add(time.Hour)
		if ended {
			end = s.clk.Now().Add(-time.Hour)
		}
		_, err := q.ExecContext(ctx, `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
			VALUES('v','a','v','','','','',0,?,'',0) ON CONFLICT(id) DO UPDATE SET not_after_ms=excluded.not_after_ms`, store.Ms(end))
		checkRouting(t, err)
		a := store.Alert{ObjectType: "certificate", ObjectID: "a", Condition: cause.Expiring, State: "open", RenewalEvidence: map[string]any{"ended": ended}}
		words, err := s.Explain(ctx, q, a)
		checkRouting(t, err)
		m, err := s.alert(ctx, q, a.ObjectType, a.ObjectID, a.Condition, a.RenewalEvidence)
		checkRouting(t, err)
		fallback := cause.Sentence(cause.Cause{Code: cause.Expiring, Evidence: a.RenewalEvidence}, false)
		if words.Summary != want || m.Cause.Summary != want || fallback != want {
			t.Errorf("ended %v: console %q, message %q, fallback %q", ended, words.Summary, m.Cause.Summary, fallback)
		}
	}
}

// The summary of everybody goes to the same channel as the failures of a team.
func TestTeamOnAChannelGetsTheCertificateLinkInASummary(t *testing.T) {
	s, clk, rec := routingFixture(t)
	ctx := t.Context()
	s.publicURL = "https://console.example.test"
	s.SetMessageHint("north")
	summary := weeklyInput("relay")
	summary.Events, summary.Environment = []string{Failure}, "lab"
	twoRules(t, s, summary, routingInput())
	facts := map[string]any{"orderJob": "first", "orderCause": cause.SecretStoreUnreachable}
	for _, id := range []string{"a", "b"} {
		checkRouting(t, s.aud.RaiseAlertWithEvidence(ctx, s.db.SQL(), "certificate", id, cause.IssuanceFailed, "excluded", facts))
	}
	clk.Set(time.Date(2026, 1, 5, 6, 1, 0, 0, time.UTC))
	for range 3 {
		checkRouting(t, s.Tick(ctx))
	}
	i := slices.IndexFunc(rec.messages, func(m Message) bool { return m.Summary != nil })
	if i < 0 {
		t.Fatalf("no summary in %d messages", len(rec.messages))
	}
	d := rec.messages[i].Summary
	for part, items := range map[string][]DigestItem{"open": d.OpenAlerts, "collected": d.CollectedEvents} {
		got := map[string]string{}
		for _, item := range items {
			_, got[item.Object.ID], _ = strings.Cut(item.URL, "#")
		}
		if got["a"] != "certificates/a?linkHint=north" || got["b"] != "settings/secret-stores?linkHint=north" {
			t.Errorf("%s: %v", part, got)
		}
	}
}

// The sentence of a profile has its kind and its name, never its ID.
func TestOrderFailureNamesTheProfile(t *testing.T) {
	for name, tc := range map[string]struct {
		code    string
		profile map[string]any
		want    []string
		never   string
	}{
		"CA credential":  {cause.CredentialRejected, map[string]any{"caProfileId": "cap_0123456789ab", "caProfile": "Example CA"}, []string{"Example CA", "credential"}, "DNS"},
		"DNS credential": {cause.CredentialRejected, map[string]any{"dnsProfileId": "dnp_0123456789ab", "dnsProfile": "Example zone"}, []string{"DNS provider Example zone"}, ""},
		"DNS address":    {cause.IssuanceAddressRefused, map[string]any{"dnsProfileId": "dnp_0123456789ab", "dnsProfile": "Example zone", "reason": "public_only"}, []string{"DNS provider"}, "The CA "},
	} {
		t.Run(name, func(t *testing.T) {
			s := alertFixture(t)
			ctx := t.Context()
			facts := map[string]any{"orderJob": "issue-a", "orderCause": tc.code, "profileCause": tc.code, "profileEvidence": tc.profile}
			m, err := s.alert(ctx, s.db.SQL(), "certificate", "a", cause.IssuanceFailed, facts)
			checkRouting(t, err)
			for _, want := range tc.want {
				if !strings.Contains(m.Cause.Summary, want) {
					t.Errorf("no %q in %q", want, m.Cause.Summary)
				}
			}
			if tc.never != "" && strings.Contains(m.Cause.Summary, tc.never) {
				t.Errorf("wrong kind: %q", m.Cause.Summary)
			}
			body, err := json.Marshal(m.Cause)
			checkRouting(t, err)
			text := strings.ReplaceAll(m.plainText(), m.URL, "") // a link needs its target
			if strings.Contains(text+string(body), "_0123456789ab") {
				t.Errorf("an internal ID in the words of the message: %s %s", text, body)
			}
			words, err := s.Explain(ctx, s.db.SQL(), store.Alert{ObjectType: "certificate", ObjectID: "a", Condition: cause.IssuanceFailed, State: "open", RenewalEvidence: facts})
			checkRouting(t, err)
			if words.Summary != m.Cause.Summary {
				t.Errorf("console %q, message %q", words.Summary, m.Cause.Summary)
			}
		})
	}
}

// A message is read later than it is sent. It says what was found, not what is.
func TestMessagesSayWhatWasFound(t *testing.T) {
	s := alertFixture(t)
	ctx := t.Context()
	summary := func(kind, id, condition string, facts map[string]any) string {
		t.Helper()
		m, err := s.alert(ctx, s.db.SQL(), kind, id, condition, facts)
		checkRouting(t, err)
		return m.Cause.Summary
	}
	if got := summary("consumer", "target", "not_serving:b", nil); !strings.Contains(got, "No failed comparison is available for this alert") {
		t.Errorf("without a comparison: %q", got)
	}
	_, err := s.db.SQL().ExecContext(ctx, `
	INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES('v','b','v','','','','',0,9,'',0);
	INSERT INTO deployments(id,consumer_id,certificate_id,version_id,object_name,mode,state,created_ms,updated_ms) VALUES('d','target','b','v','x','deploy','needs_attention',5,5);
	INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,params,state,endpoints) VALUES('d','key','bind','test','{}','bound','[{"host":"web.example.test","port":443}]');`)
	checkRouting(t, err)
	checkRouting(t, store.CreateObservation(ctx, s.db.SQL(), store.Observation{ID: "first", DeploymentID: "d", BindingID: "bind", Checked: s.clk.Now(), Host: "web.example.test", Port: 443, Expected: strings.Repeat("a", 64), ServedLeafFP: strings.Repeat("b", 64)}))
	if got := summary("consumer", "target", "not_serving:b", nil); !strings.Contains(got, "A live check found a different certificate") {
		t.Errorf("after a comparison: %q", got)
	}
	// SMTP without authentication ends here too.
	if got := summary("notification_channel", "relay", ConditionFailed, map[string]any{"delivery_cause": "notification_auth_failed"}); !strings.Contains(got, "refused authentication or access") {
		t.Errorf("refused delivery: %q", got)
	}
	for _, cases := range raisedAlerts {
		for _, c := range cases {
			got := summary(c.kind, c.id, c.condition, c.evidence())
			for _, word := range []string{"latest", "current failed"} {
				if strings.Contains(strings.ToLower(got), word) {
					t.Errorf("%s says %q: %s", c.condition, word, got)
				}
			}
		}
	}
}
