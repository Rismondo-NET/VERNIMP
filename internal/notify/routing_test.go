package notify

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

type routingReceiver struct {
	Kind
	mu       sync.Mutex // two channels are served at the same time
	messages []Message
	result   Result
}

func (r *routingReceiver) send(_ context.Context, _ transport, _ profile, m Message) Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.messages = append(r.messages, m)
	return r.result
}

func checkRouting(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func routingFixture(t *testing.T) (*Service, *clock.Fake, *routingReceiver) {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "routes.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	checkRouting(t, err)
	t.Cleanup(func() { db.Close() })
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	aud := audit.New(db, clk)
	s, err := New(db, clk, aud, nil, nil, "")
	checkRouting(t, err)
	aud.Observe(s.Observe)
	rec := &routingReceiver{Kind: syslogKind{}, result: Result{}.accepted()}
	s.kinds = []Kind{rec}
	_, err = db.SQL().ExecContext(ctx, `
 INSERT INTO notification_channels(id,name,kind,settings) VALUES ('relay','Relay','syslog','{"host":"relay.example.test","port":6514}');
 INSERT INTO teams(id,name) VALUES ('red','Red'),('blue','Blue');
 INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES ('ca','Test','','lab',0);
 INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,owner_team_id,created_ms)
 VALUES ('a','Alpha','[]','ca','{}','lab','red',0),('b','Bravo','[]','ca','{}','lab','blue',0),
 ('c','Charlie','[]','ca','{}','staging','red',0),('d','Delta','[]','ca','{}','lab',NULL,0);
 INSERT INTO users(id,username,password_hash,role,created_ms) VALUES('requester','Requester','','viewer',0);
 INSERT INTO certificate_requests(id,requester_id,team_id,kind,state,environment,production,input,created_ms,updated_ms)
 VALUES ('one','requester','red','new_certificate','submitted','lab',0,'{"certificateId":"reserved-one"}',0,0),
 ('two','requester','blue','new_certificate','submitted','lab',0,'{"certificateId":"reserved-two"}',0,0);
 INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('p','Profile','test','example.test',443,'lab',0);
 INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,owner_team_id,created_ms)
 VALUES('target','Target','test','p','lab','blue',0);`)
	checkRouting(t, err)
	return s, clk, rec
}

func routingInput() RuleInput {
	return RuleInput{Name: "Lab errors", ChannelIDs: []string{"relay"}, Events: []string{Failure}, TeamID: "red", Environment: "lab", Delivery: Immediately}
}

func TestDeviceWarningTeamLink(t *testing.T) {
	s, _, _ := routingFixture(t)
	s.linkHint = "test tenant"
	msg, err := s.alert(t.Context(), s.db.SQL(), "certificate", "a", "expiring", map[string]any{"deviceRenewal": "est", "scepProfileId": "est_0123456789abcdef01234567"})
	checkRouting(t, err)
	limited, ok, err := (Rule{TeamID: "red"}).limit(t.Context(), s.db.SQL(), msg)
	checkRouting(t, err)
	if !ok || limited.URL != s.consoleLink("certificates/a") || !strings.Contains(msg.URL, "#settings/scep/") {
		t.Fatalf("links: %q, %q", limited.URL, msg.URL)
	}
}

func TestRuleEventSetsAndFilters(t *testing.T) {
	s, _, _ := routingFixture(t)
	ctx := t.Context()
	in := routingInput()
	in.Events = []string{Failure, Warning, ApprovalDue, Resolved, Success, RequestSubmitted, RequestUpdated}
	in.ReminderHours = 6
	r, err := s.SaveRule(ctx, "admin", "", in)
	checkRouting(t, err)
	if r.ReminderHours != 6 || r.TeamID != "red" || r.Environment != "lab" || len(r.Events) != 7 {
		t.Fatalf("rule: %+v", r)
	}
	for _, change := range []func(*RuleInput){
		func(i *RuleInput) { i.Events = append(i.Events, Summary) },
		func(i *RuleInput) { i.Events = append(i.Events, ExpiryDigest) },
		func(i *RuleInput) { i.Events = append(i.Events, Warning) },
		func(i *RuleInput) { i.Events = append(i.Events, "unsupported") },
		func(i *RuleInput) { i.TeamID = "missing" },
		func(i *RuleInput) { i.Environment = "other" },
		func(i *RuleInput) { i.ReminderHours = 169 },
		func(i *RuleInput) { i.ReminderHours = -1 },
		func(i *RuleInput) { i.Events = []string{Warning} },
	} {
		bad := in
		change(&bad)
		if _, err := s.SaveRule(ctx, "admin", r.ID, bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	in.Delivery = Collected
	in.Events = append(in.Events, Summary)
	day := 1
	in.Schedule = &Schedule{Frequency: "monthly", Day: &day, TimeZone: "UTC"}
	if err := in.validate(); err == nil {
		t.Fatal("collected reminders allowed")
	}
	in.ReminderHours = 0
	_, err = s.SaveRule(ctx, "admin", r.ID, in)
	checkRouting(t, err)
}

func TestNotificationIntersectionAndDigestIsolation(t *testing.T) {
	s, clk, rec := routingFixture(t)
	ctx := t.Context()
	in := routingInput()
	in.Events = append(in.Events, RequestSubmitted)
	r, err := s.SaveRule(ctx, "admin", "", in)
	checkRouting(t, err)
	for _, m := range []Message{
		{Object: &Object{Type: "consumer", ID: "target"}, CertificateIDs: []string{"a"}},
		{Object: &Object{Type: "certificate", ID: "a"}, CertificateIDs: []string{"a", "b"}},
		{Object: &Object{Type: "request", ID: "two"}, CertificateIDs: []string{"a"}},
		{Object: &Object{Type: "request", ID: "one"}, CertificateIDs: []string{"b"}},
		{Object: &Object{Type: "request", ID: "one"}, CertificateIDs: []string{"reserved-two"}},
		{Object: &Object{Type: "system", ID: "server"}},
	} {
		got, err := r.covers(ctx, s.db.SQL(), m)
		checkRouting(t, err)
		if got {
			t.Fatalf("leaked %+v", m)
		}
	}
	day := 1
	in.Name = "Summary"
	in.Delivery = Collected
	in.Schedule = &Schedule{Frequency: "monthly", TimeZone: "UTC", Day: &day}
	summary, err := s.SaveRule(ctx, "admin", "", in)
	checkRouting(t, err)
	now := clk.Now()
	for _, id := range []string{"a", "b", "c", "d"} {
		checkRouting(t, s.aud.RaiseAlert(ctx, s.db.SQL(), "certificate", id, "issuance_failed", "private input"))
		_, err = s.db.SQL().ExecContext(ctx, `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES(?,?,?,'','','','',0,?,'',0)`, id, id, id, store.Ms(now.Add(48*time.Hour)))
		checkRouting(t, err)
	}
	checkRouting(t, s.db.Tx(ctx, func(tx *sql.Tx) error {
		for _, id := range []string{"one", "two"} {
			if err := s.observeCertificateRequest(ctx, tx, audit.Event{ObjectID: id, Action: "request.submitted", Detail: map[string]any{"certificateId": "reserved-" + id}}, now); err != nil {
				return err
			}
		}
		return nil
	}))
	checkRouting(t, s.Tick(ctx))
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 2 || rec.messages[0].Object.ID != "a" || rec.messages[1].Object.ID != "one" {
		t.Fatalf("routing %+v", rec.messages)
	}
	due := now.Add(time.Hour)
	digest, err := s.digest(ctx, s.db.SQL(), summary, now, due, now.Add(7*24*time.Hour))
	checkRouting(t, err)
	if len(digest.OpenAlerts) != 1 || digest.OpenAlerts[0].Object.ID != "a" || len(digest.CollectedEvents) != 2 || len(digest.UpcomingExpiries) != 1 || digest.UpcomingExpiries[0].Object.ID != "a" {
		t.Fatalf("summary %+v", digest)
	}
	w := ExpiryWindow{From: now, Through: now.Add(72 * time.Hour)}
	checkRouting(t, s.expiryItems(ctx, s.db.SQL(), r, &w))
	if len(w.UpcomingExpiries) != 1 || w.UpcomingExpiries[0].Object.ID != "a" || len(w.RenewalAttention) != 1 {
		t.Fatalf("expiry %+v", w)
	}
	r.CertificateIDs = []string{"b"}
	empty := ExpiryWindow{From: w.From, Through: w.Through}
	checkRouting(t, s.expiryItems(ctx, s.db.SQL(), r, &empty))
	if len(empty.UpcomingExpiries)+len(empty.RenewalAttention) != 0 {
		t.Fatal("empty scope widened")
	}
	checkRouting(t, s.db.Tx(ctx, func(tx *sql.Tx) error {
		_, err := s.queueRule(ctx, tx, summary, "relay", Message{Event: Summary, EventID: "snapshot", Summary: &digest})
		return err
	}))
	_, err = s.db.SQL().ExecContext(ctx, `UPDATE certificates SET owner_team_id='blue' WHERE id='a'`)
	checkRouting(t, err)
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 2 {
		t.Fatal("queued digest survived ownership transfer")
	}
	digest, err = s.digest(ctx, s.db.SQL(), summary, now, due, now.Add(7*24*time.Hour))
	checkRouting(t, err)
	if len(digest.OpenAlerts) != 0 || len(digest.CollectedEvents) != 1 || digest.CollectedEvents[0].Object.ID != "one" {
		t.Fatalf("stale collection %+v", digest)
	}
}

// A summary and an expiry digest end after some entries. A server that ends
// after hundreds of phones is still among them.
func TestSummaryKeepsServersBeforeDevices(t *testing.T) {
	s, clk, _ := routingFixture(t)
	ctx, now := t.Context(), clk.Now()
	exec := func(query string, args ...any) {
		_, err := s.db.SQL().ExecContext(ctx, query, args...)
		checkRouting(t, err)
	}
	const phones = `WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<299) `
	exec(`INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) SELECT 'phones','Phones',ca_profile_id,'lab','{}','',0,0 FROM certificates LIMIT 1`)
	exec(phones + `INSERT INTO certificates(id,name,names,ca_profile_id,environment,key_policy,renew_before_days,paused,created_ms)
		SELECT 'phone'||i,'phone'||i,'[]',(SELECT ca_profile_id FROM certificates LIMIT 1),'lab','ecdsa-p256',0,1,0 FROM n`)
	exec(phones+`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms,purpose)
		SELECT 'phone'||i,'phone'||i,'phone'||i,'','','','phone'||i,0,?,i,0,'client' FROM n`, store.Ms(now.Add(24*time.Hour)))
	exec(phones + `INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,certificate_id,version_id,created_ms,updated_ms)
		SELECT 'r'||i,'phones',i,'19',i,i,'{}','ecdsa-p256','issued','phone'||i,'phone'||i,0,0 FROM n`)
	exec(`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES('a','a','a','','','','a',0,?,'',0)`, store.Ms(now.Add(48*time.Hour)))
	digest, err := s.digest(ctx, s.db.SQL(), Rule{}, now.Add(-time.Hour), now, now.Add(72*time.Hour))
	checkRouting(t, err)
	window := ExpiryWindow{From: now, Through: now.Add(72 * time.Hour)}
	checkRouting(t, s.expiryItems(ctx, s.db.SQL(), Rule{}, &window))
	for name, items := range map[string][]DigestItem{"summary": digest.UpcomingExpiries, "expiry digest": window.UpcomingExpiries} {
		if len(items) != sectionLimit || !slices.ContainsFunc(items, func(i DigestItem) bool { return i.Object.ID == "a" }) || !digest.Truncated || !window.Truncated {
			t.Errorf("%s: %d entries without the server", name, len(items))
		}
	}
}

func TestReminderAcceptedOnlyDeduplicatedAndClosed(t *testing.T) {
	s, clk, rec := routingFixture(t)
	ctx := t.Context()
	in := routingInput()
	_, err := s.SaveRule(ctx, "admin", "", in)
	checkRouting(t, err)
	checkRouting(t, s.aud.RaiseAlert(ctx, s.db.SQL(), "certificate", "a", "issuance_failed", "excluded"))
	checkRouting(t, s.Tick(ctx))
	clk.Advance(3 * time.Hour)
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 1 {
		t.Fatal("reminder without opt-in")
	}
	for _, hours := range []int{6, 2} {
		in.Name += " extra"
		in.ReminderHours = hours
		_, err := s.SaveRule(ctx, "admin", "", in)
		checkRouting(t, err)
	}
	checkRouting(t, s.Tick(ctx))
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 2 || !strings.HasPrefix(rec.messages[1].EventID, "reminder:") {
		t.Fatalf("overlap %+v", rec.messages)
	}
	clk.Advance(119 * time.Minute)
	// A new scheduler must resume the persisted interval without replaying
	// a reminder. An evidence-only update must not reset its deadline.
	restarted, err := New(s.db, clk, s.aud, nil, nil, "")
	checkRouting(t, err)
	restarted.kinds = []Kind{rec}
	s = restarted
	checkRouting(t, s.aud.RaiseAlertWithEvidence(ctx, s.db.SQL(), "certificate", "a", "issuance_failed", "excluded", map[string]any{"action": "renew"}))
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 2 {
		t.Fatal("early reminder")
	}
	clk.Advance(time.Minute)
	rec.result = Result{}.failed(Retrying, "test", "test_retry", "Transient failure.")
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 3 || rec.messages[2].EventID == rec.messages[1].EventID || rec.messages[2].Cause.Evidence["action"] != "renew" {
		t.Fatal("missing recurring reminder")
	}
	checkRouting(t, s.aud.CloseAlert(ctx, s.db.SQL(), "certificate", "a", "issuance_failed"))
	clk.Advance(24 * time.Hour)
	checkRouting(t, s.Tick(ctx))
	checkRouting(t, s.Tick(ctx))
	out, err := s.Outbox(ctx, 10)
	checkRouting(t, err)
	if len(rec.messages) != 3 || len(out) != 3 || out[0].State != Cancelled || out[1].State != Sent || out[2].State != Sent {
		t.Fatalf("close %+v", out)
	}
}

type replayReceiver struct{ *routingReceiver }

func (*replayReceiver) replaysUnknown() {}

func TestNotificationUnknownReplayRechecksScope(t *testing.T) {
	for _, change := range []string{"team", "environment", "unchanged"} {
		t.Run(change, func(t *testing.T) {
			s, clk, rec := routingFixture(t)
			s.kinds = []Kind{&replayReceiver{rec}}
			ctx := t.Context()
			_, err := s.SaveRule(ctx, "admin", "", routingInput())
			checkRouting(t, err)
			rec.result = Result{}.failed(Unknown, "test", "test_unknown", "Unknown.")
			checkRouting(t, s.aud.RaiseAlert(ctx, s.db.SQL(), "certificate", "a", "issuance_failed", "excluded"))
			checkRouting(t, s.Tick(ctx))
			rows, err := s.Outbox(ctx, 10)
			checkRouting(t, err)
			if len(rows) != 1 || rows[0].State != Unknown || rows[0].NextAt == nil {
				t.Fatal("expected one scheduled replay")
			}
			switch change {
			case "team":
				_, err = s.db.SQL().ExecContext(ctx, "UPDATE certificates SET owner_team_id='blue' WHERE id='a'")
			case "environment":
				_, err = s.db.SQL().ExecContext(ctx, "UPDATE certificates SET environment='staging' WHERE id='a'")
			}
			checkRouting(t, err)
			rec.result = Result{}.accepted()
			clk.Advance(time.Hour)
			checkRouting(t, s.Tick(ctx))
			rows, err = s.Outbox(ctx, 10)
			checkRouting(t, err)
			if len(rows) != 1 || rows[0].NextAt != nil {
				t.Fatal("replay remained scheduled")
			}
			if change == "unchanged" {
				if len(rec.messages) != 2 || rows[0].State != Sent || rec.messages[0].ID != rec.messages[1].ID {
					t.Fatal("eligible replay lost its original ID")
				}
			} else if len(rec.messages) != 1 || rows[0].State != Unknown || rows[0].Attempts != 1 || rows[0].Result.Cause.Code != "test_unknown" {
				t.Fatal("replayed across a scope change or overwrote the uncertain outcome")
			}
		})
	}
}

func TestReminderRejectsExpiredUnknownAndMoved(t *testing.T) {
	for _, mode := range []string{"expired", "unknown", "transfer", "retry"} {
		t.Run(mode, func(t *testing.T) {
			s, clk, rec := routingFixture(t)
			ctx := t.Context()
			in := routingInput()
			in.ReminderHours = 1
			_, err := s.SaveRule(ctx, "admin", "", in)
			checkRouting(t, err)
			condition := "issuance_failed"
			switch mode {
			case "expired":
				condition = "version_expired"
			case "unknown":
				rec.result = Result{}.failed(Unknown, "test", "test_unknown", "Unknown.")
			case "retry":
				rec.result = Result{}.failed(Retrying, "test", "test_retry", "Try later.")
			}
			checkRouting(t, s.aud.RaiseAlert(ctx, s.db.SQL(), "certificate", "a", condition, "excluded"))
			checkRouting(t, s.Tick(ctx))
			if mode == "transfer" || mode == "retry" {
				_, err = s.db.SQL().ExecContext(ctx, `UPDATE certificates SET owner_team_id='blue' WHERE id='a'`)
				checkRouting(t, err)
			}
			clk.Advance(10 * time.Hour)
			checkRouting(t, s.Tick(ctx))
			rows, err := s.Outbox(ctx, 10)
			checkRouting(t, err)
			if len(rec.messages) != 1 || len(rows) != 1 || (mode == "unknown" && rows[0].State != Unknown) || (mode == "retry" && rows[0].State != Cancelled) {
				t.Fatalf("unexpected outbox %+v", rows)
			}
		})
	}
}

func TestTransientRetryBudget(t *testing.T) {
	s, clk, rec := routingFixture(t)
	ctx := t.Context()
	rec.result = Result{}.failed(Retrying, "test", "test_retry", "Try later.")
	_, err := s.SaveRule(ctx, "admin", "", routingInput())
	checkRouting(t, err)
	checkRouting(t, s.aud.RaiseAlert(ctx, s.db.SQL(), "certificate", "a", "issuance_failed", "excluded"))
	for i := 1; i <= 12; i++ {
		checkRouting(t, s.Tick(ctx))
		rows, err := s.Outbox(ctx, 10)
		checkRouting(t, err)
		if len(rows) != 1 || rows[0].Attempts != i || rec.messages[i-1].ID != rec.messages[0].ID {
			t.Fatalf("retry %d: %+v", i, rows)
		}
		if i == 12 {
			if rows[0].State != Parked || rows[0].NextAt != nil {
				t.Fatal("did not park")
			}
			break
		}
		wait := rows[0].NextAt.Sub(clk.Now())
		if wait < 30*time.Second || wait > 40*time.Minute || (i >= 7 && wait < 32*time.Minute) {
			t.Fatalf("retry %d waited %s", i, wait)
		}
		clk.Advance(wait)
	}
}
