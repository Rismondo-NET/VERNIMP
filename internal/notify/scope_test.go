package notify

import (
	"slices"
	"testing"
	"time"
)

// scopeFixture adds the shared parts of an installation to the routing
// fixture: a host with a connection of its own for the blue team, a host that
// serves two teams, one without services, and profiles in two environments.
func scopeFixture(t *testing.T) *Service {
	t.Helper()
	s, _, _ := routingFixture(t)
	_, err := s.db.SQL().ExecContext(t.Context(), `
 INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('shared','Shared','test','shared.example.test',443,'lab',0);
 INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,owner_team_id,created_ms) VALUES('red-site','Red site','test','shared','lab','red',0),('blue-site','Blue site','test','shared','lab','blue',0);
 INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,connection_id) VALUES('blue-host','blue.example.test','192.0.2.10','lab','f1','active',0,'','p'),
  ('shared-host','shared.example.test','192.0.2.11','lab','f2','active',0,'','shared'),('new-host','new.example.test','192.0.2.12','production','f3','active',0,'',NULL);
 INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('live-ca','Live','','production',0);
 INSERT INTO dns_profiles(id,name,provider,credential_secret_id,environment,created_ms) VALUES('dns','Example zone','test','','lab',0);`)
	checkRouting(t, err)
	return s
}

// A rule limited to a team or an environment receives the alerts of the
// agents, CAs and DNS providers that belong there. What has no team or
// environment goes only to rules that ask for it.
func TestScopedRulesMatchSharedObjects(t *testing.T) {
	s := scopeFixture(t)
	ctx := t.Context()
	lab, live, blue, red := RuleInput{Environment: "lab"}, RuleInput{Environment: "production"}, RuleInput{TeamID: "blue"}, RuleInput{TeamID: "red"}
	blueLive := RuleInput{TeamID: "blue", Environment: "production"}
	onlyA := RuleInput{CertificateIDs: []string{"a"}}
	wide := func(r RuleInput) RuleInput { r.InstallationWide = true; return r }
	for _, c := range []struct {
		kind, id, condition string
		yes, no             []RuleInput
	}{
		{"worker_host", "blue-host", "host_silent", []RuleInput{lab, blue, wide(blue)}, []RuleInput{live, red, blueLive, onlyA, wide(red), wide(live)}},
		{"worker_host", "shared-host", "host_silent", []RuleInput{lab, wide(red), wide(blue)}, []RuleInput{live, red, blue}},
		{"worker_host", "new-host", "host_silent", []RuleInput{live, wide(blue), wide(blueLive)}, []RuleInput{lab, blue, wide(lab)}},
		{"connection_profile", "p", "credential_rejected", []RuleInput{lab, blue}, []RuleInput{live, red}},
		{"ca_profile", "ca", "clock_offset", []RuleInput{lab, wide(blue)}, []RuleInput{live, blue, wide(live)}},
		{"ca_profile", "live-ca", "clock_offset", []RuleInput{live, wide(blueLive)}, []RuleInput{lab, blueLive}},
		{"dns_profile", "dns", "credential_rejected", []RuleInput{lab}, []RuleInput{live, blue}},
		{"agent_release", "1.4.0 sha256:0123", "agent_update_release_halted", []RuleInput{live}, []RuleInput{lab, blue}},
		{"system", "backup", "backup_stale", []RuleInput{wide(lab), wide(blueLive), wide(onlyA), {}}, []RuleInput{lab, blue, onlyA}},
		{"system", "backup", "backup_retention:0123456789abcdef", []RuleInput{wide(lab), wide(blueLive), wide(onlyA), {}}, []RuleInput{lab, blue, onlyA}},
		{"sign_in", "sign-in", "sign_in_certificate_expiry", []RuleInput{wide(lab), {}}, []RuleInput{lab, blue}},
		{"notification_channel", "relay", "notification_failed", []RuleInput{wide(blue)}, []RuleInput{lab, blue}},
		// The option never widens what has an owner.
		{"certificate", "b", "issuance_failed", []RuleInput{lab, blue}, []RuleInput{wide(red), wide(live), wide(onlyA)}},
		{"certificate", "d", "issuance_failed", []RuleInput{lab}, []RuleInput{blue, wide(blue)}},
		{"consumer", "target", "deploy_failed:b", []RuleInput{lab, blue}, []RuleInput{wide(red), wide(live)}},
	} {
		m, err := s.alert(ctx, s.db.SQL(), c.kind, c.id, c.condition, map[string]any{})
		checkRouting(t, err)
		if c.kind == "system" && len(m.CertificateIDs) != 0 {
			t.Errorf("%s names certificates: %v", c.condition, m.CertificateIDs)
		}
		for want, set := range map[bool][]RuleInput{true: c.yes, false: c.no} {
			for _, r := range set {
				got, err := Rule{RuleInput: r}.covers(ctx, s.db.SQL(), m)
				checkRouting(t, err)
				if got != want {
					t.Errorf("%s/%s with %+v: covered=%v, want %v", c.kind, c.id, r, got, want)
				}
			}
		}
	}
	// Requests are not alerts of the installation.
	got, err := Rule{RuleInput: wide(blue)}.covers(ctx, s.db.SQL(), Message{Event: RequestSubmitted, Object: &Object{Type: "request", ID: "one"}})
	checkRouting(t, err)
	if got {
		t.Error("a request of another team was sent")
	}
}

func TestInstallationWideOption(t *testing.T) {
	s, _, rec := routingFixture(t)
	ctx := t.Context()
	in := routingInput()
	in.InstallationWide = true
	r, err := s.SaveRule(ctx, "admin", "", in)
	checkRouting(t, err)
	if !r.InstallationWide {
		t.Fatal("the option was not saved")
	}
	checkRouting(t, s.aud.RaiseAlert(ctx, s.db.SQL(), "system", "backup", "backup_stale", "excluded"))
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 1 || rec.messages[0].Object.Name != "Backup" {
		t.Fatalf("messages %+v", rec.messages)
	}
	// A message that waits is dropped when the option is turned off.
	rec.result = Result{}.failed(Retrying, "test", "test_retry", "Try later.")
	checkRouting(t, s.aud.RaiseAlert(ctx, s.db.SQL(), "system", "erasures", "erasure_ledger_invalid", "excluded"))
	checkRouting(t, s.Tick(ctx))
	in.InstallationWide = false
	_, err = s.SaveRule(ctx, "admin", r.ID, in)
	checkRouting(t, err)
	s.clk.(interface{ Advance(time.Duration) }).Advance(time.Hour)
	checkRouting(t, s.Tick(ctx))
	out, err := s.Outbox(ctx, 10)
	checkRouting(t, err)
	if len(out) != 2 || out[0].State != Cancelled {
		t.Fatalf("outbox %+v", out)
	}
	// Without a filter the rule already receives everything.
	in = RuleInput{Name: "All", ChannelIDs: []string{"relay"}, Events: []string{Failure}, Delivery: Immediately, InstallationWide: true}
	r, err = s.SaveRule(ctx, "admin", "", in)
	checkRouting(t, err)
	if r.InstallationWide {
		t.Error("the option was kept on a rule without a filter")
	}
	in = RuleInput{Name: "Digest", ChannelIDs: []string{"relay"}, Events: []string{ExpiryDigest}, Delivery: Collected, TeamID: "red", InstallationWide: true, Schedule: &Schedule{Frequency: "daily", TimeZone: "UTC"}}
	if _, err := s.SaveRule(ctx, "admin", "", in); err == nil {
		t.Error("an expiry digest accepted the option")
	}
}

// The invalid window of a system is about the certificates that follow it, and
// an own one about its certificate: a rule of another team gets neither.
func TestInvalidWindowsAreOfWhomTheyHold(t *testing.T) {
	s := scopeFixture(t)
	ctx, q := t.Context(), s.db.SQL()
	_, err := q.ExecContext(ctx, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms)
		SELECT 'w-'||c.id,'target',(SELECT connection_profile_id FROM consumers WHERE id='target'),c.id,'w-'||c.id,'{}','[]',1 FROM certificates c WHERE c.id IN ('a','b','d')
		ON CONFLICT DO NOTHING; INSERT INTO delivery_windows VALUES('target','b','{"days":"off"}')`)
	checkRouting(t, err)
	about := func(condition string) []string {
		m, err := s.alert(ctx, q, "consumer", "target", condition, map[string]any{})
		checkRouting(t, err)
		return m.CertificateIDs
	}
	if got := about("delivery_window_invalid"); slices.Contains(got, "b") || !slices.Contains(got, "a") || !slices.Contains(got, "d") {
		t.Errorf("the window of the system is about %v", got)
	}
	if got := about("delivery_window_invalid:b"); !slices.Equal(got, []string{"b"}) {
		t.Errorf("the own window is about %v", got)
	}
	m, err := s.alert(ctx, q, "consumer", "target", "delivery_window_invalid", map[string]any{})
	checkRouting(t, err)
	if got, err := (Rule{RuleInput: RuleInput{CertificateIDs: []string{"b"}}}).covers(ctx, q, m); err != nil || got {
		t.Errorf("a rule for the certificate with its own window: %v, %v", got, err)
	}
	// Of the system and of the certificate: both have to be of the team.
	for team, want := range map[string]bool{"blue": true, "red": false} {
		for _, certificate := range []string{"b", "d", "gone"} {
			m, err := s.alert(ctx, q, "consumer", "target", "delivery_window_invalid:"+certificate, map[string]any{})
			checkRouting(t, err)
			if got, err := (Rule{RuleInput: RuleInput{TeamID: team}}).covers(ctx, q, m); err != nil || got != (want && certificate == "b") {
				t.Errorf("team %s, certificate %s: %v, %v", team, certificate, got, err)
			}
		}
	}
}

// The followers of a system's window change without a new message about it: one
// certificate gets its own window and another gives its own up. Reminders and
// summaries of an open alert go by the ones that follow it now.
func TestAnOpenInvalidWindowIsOfItsPresentFollowers(t *testing.T) {
	s := scopeFixture(t)
	ctx, q := t.Context(), s.db.SQL()
	exec := func(query string) {
		t.Helper()
		_, err := q.ExecContext(ctx, query)
		checkRouting(t, err)
	}
	exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms)
		SELECT 'w-'||c.id,'target','p',c.id,'w-'||c.id,'{}','[]',1 FROM certificates c WHERE c.id IN ('a','b') ON CONFLICT DO NOTHING`)
	exec(`INSERT INTO delivery_windows VALUES('target','b','{"days":"off"}')`)
	checkRouting(t, s.aud.RaiseAlert(ctx, q, "consumer", "target", "delivery_window_invalid", "The window has to be corrected."))
	checkRouting(t, s.Tick(ctx))
	kept := func() (payload string) {
		t.Helper()
		checkRouting(t, q.QueryRowContext(ctx, `SELECT payload FROM notification_alert_state WHERE condition='delivery_window_invalid'`).Scan(&payload))
		return payload
	}
	told := func(want string) {
		t.Helper()
		for _, id := range []string{"a", "b"} {
			var cut bool
			items, err := s.openDigestAlerts(ctx, q, Rule{RuleInput: RuleInput{CertificateIDs: []string{id}}}, &cut)
			checkRouting(t, err)
			if got := len(items) == 1; got != (id == want) {
				t.Errorf("%s follows the window, and the summary for %s has %d entries", want, id, len(items))
			}
		}
	}
	before := kept()
	told("a")
	exec(`DELETE FROM delivery_windows`)
	exec(`INSERT INTO delivery_windows VALUES('target','a','{"days":"off"}')`)
	checkRouting(t, s.Tick(ctx)) // the text is the same, so nothing raises the alert again
	if kept() != before {
		t.Fatal("the stored message changed, so this does not test the swap")
	}
	told("b")
}
