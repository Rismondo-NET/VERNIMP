package notify

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// connectionFixture binds a certificate of each team to one connection.
func connectionFixture(t *testing.T) (*Service, *routingReceiver) {
	t.Helper()
	s, _, rec := routingFixture(t)
	_, err := s.db.SQL().ExecContext(t.Context(), `
 INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('shared','Shared','test','shared.example.test',443,'lab',0),
  ('shared2','Shared 2','test','shared2.example.test',443,'lab',0),('shared3','Shared 3','test','shared3.example.test',443,'lab',0),('shared4','Shared 4','test','shared4.example.test',443,'lab',0);
 INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,owner_team_id,created_ms) SELECT 'red-'||id,'Red '||id,'test',id,'lab','red',0 FROM connection_profiles WHERE id<>'p';
 INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,owner_team_id,created_ms) SELECT 'blue-'||id,'Blue '||id,'test',id,'lab','blue',0 FROM connection_profiles WHERE id<>'p';
 INSERT INTO bindings(id,certificate_id,consumer_id,connection_profile_id,kind,params,created_ms) SELECT 'bind-'||id,CASE owner_team_id WHEN 'red' THEN 'a' ELSE 'b' END,id,connection_profile_id,'test',json_object('site',id),0 FROM consumers WHERE id<>'target';`)
	checkRouting(t, err)
	return s, rec
}

// raiseConnection opens an alert whose evidence names the certificate of the
// red team, as a future producer could.
func raiseConnection(t *testing.T, s *Service, id string) {
	t.Helper()
	checkRouting(t, s.aud.RaiseAlertWithEvidence(t.Context(), s.db.SQL(), "connection_profile", id, "credential_rejected", "excluded", map[string]any{"version": "ver_0123456789abcdef01234567"}))
}

func noForeignCertificate(t *testing.T, where string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	checkRouting(t, err)
	for _, secret := range []string{`"certificate_ids"`, "Alpha", "certificates/a", "ver_0123456789abcdef01234567", "red-shared", "Red shared"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("%s shows %s to the other team: %s", where, secret, raw)
		}
	}
}

// Every path of an alert about a shared connection keeps the certificates of
// the other team to itself: at once, grouped, as a reminder and in a summary.
func TestSharedConnectionAlertsDoNotNameForeignCertificates(t *testing.T) {
	blue := func(name, delivery string) RuleInput {
		in := RuleInput{Name: name, ChannelIDs: []string{"relay"}, Events: []string{Failure, Resolved}, TeamID: "blue", InstallationWide: true, Delivery: delivery}
		if delivery == Immediately {
			in.ReminderHours = 2
		} else {
			in.Events = append(in.Events, Summary)
			in.Schedule = &Schedule{Frequency: "monthly", Day: new(int), TimeZone: "UTC"}
			*in.Schedule.Day = 1
		}
		return in
	}
	for _, count := range []int{1, 4} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			s, rec := connectionFixture(t)
			ctx := t.Context()
			_, err := s.SaveRule(ctx, "admin", "", blue("Blue", Immediately))
			checkRouting(t, err)
			ids := []string{"shared", "shared2", "shared3", "shared4"}[:count]
			for _, id := range ids {
				raiseConnection(t, s, id)
			}
			checkRouting(t, s.Tick(ctx))
			s.clk.(interface{ Advance(time.Duration) }).Advance(3 * time.Hour)
			checkRouting(t, s.Tick(ctx))
			for _, id := range ids {
				checkRouting(t, s.aud.CloseAlert(ctx, s.db.SQL(), "connection_profile", id, "credential_rejected"))
			}
			checkRouting(t, s.Tick(ctx))
			if len(rec.messages) != 3 {
				t.Fatalf("%d messages, want the failure, its reminder and the resolution", len(rec.messages))
			}
			for i, m := range rec.messages {
				if (m.Group != nil) != (count > 1) {
					t.Fatalf("message %d: %+v", i, m)
				}
				noForeignCertificate(t, fmt.Sprintf("message %d", i), m)
				if !strings.Contains(m.plainText(), "Shared") {
					t.Errorf("message %d does not name the connection", i)
				}
			}
		})
	}

	s, _ := connectionFixture(t)
	ctx := t.Context()
	r, err := s.SaveRule(ctx, "admin", "", blue("Blue summary", Collected))
	checkRouting(t, err)
	raiseConnection(t, s, "shared")
	now := s.clk.Now()
	d, err := s.digest(ctx, s.db.SQL(), r, now, now.Add(time.Hour), now.Add(48*time.Hour))
	checkRouting(t, err)
	if len(d.OpenAlerts) != 1 || len(d.CollectedEvents) != 1 {
		t.Fatalf("summary %+v", d)
	}
	noForeignCertificate(t, "summary", d)
	var stored string
	checkRouting(t, s.db.SQL().QueryRowContext(ctx, `SELECT payload FROM notification_collected`).Scan(&stored))
	noForeignCertificate(t, "collected event", json.RawMessage(stored))

	// A rule without a team still gets the full list, and the alert's own copy
	// is not changed by the rules before it.
	s, rec := connectionFixture(t)
	_, err = s.SaveRule(ctx, "admin", "", blue("Blue", Immediately))
	checkRouting(t, err)
	_, err = s.db.SQL().ExecContext(ctx, `INSERT INTO notification_channels(id,name,kind,settings) VALUES ('all','All','syslog','{"host":"all.example.test","port":6514}')`)
	checkRouting(t, err)
	_, err = s.SaveRule(ctx, "admin", "", RuleInput{Name: "All", ChannelIDs: []string{"all"}, Events: []string{Failure}, Delivery: Immediately})
	checkRouting(t, err)
	raiseConnection(t, s, "shared")
	checkRouting(t, s.Tick(ctx))
	full := 0
	for _, m := range rec.messages {
		if slices.Equal(m.CertificateIDs, []string{"a", "b"}) {
			full++
		} else {
			noForeignCertificate(t, "message", m)
		}
	}
	if len(rec.messages) != 2 || full != 1 {
		t.Fatalf("messages %+v", rec.messages)
	}
}

// A list of certificates does not open the systems of every team.
func TestCertificateRuleWithSharedSystemsStaysNarrow(t *testing.T) {
	s := scopeFixture(t)
	ctx := t.Context()
	only := Rule{RuleInput: RuleInput{CertificateIDs: []string{"a"}, InstallationWide: true}}
	inLab := only
	inLab.Environment = "lab"
	for _, c := range []struct {
		kind, id, condition string
		only, inLab         bool
	}{
		{"worker_host", "blue-host", "host_silent", false, true},
		{"worker_host", "new-host", "host_silent", false, false},
		{"connection_profile", "p", "credential_rejected", false, true},
		{"ca_profile", "live-ca", "clock_offset", false, false},
		{"ca_profile", "ca", "clock_offset", false, true},
		{"dns_profile", "dns", "credential_rejected", false, true},
		{"system", "backup", "backup_stale", true, true},
		{"sign_in", "sign-in", "sign_in_certificate_expiry", true, true},
		{"certificate", "a", "issuance_failed", true, true},
	} {
		m, err := s.alert(ctx, s.db.SQL(), c.kind, c.id, c.condition, map[string]any{})
		checkRouting(t, err)
		for r, want := range map[*Rule]bool{&only: c.only, &inLab: c.inLab} {
			got, err := r.covers(ctx, s.db.SQL(), m)
			checkRouting(t, err)
			if got != want {
				t.Errorf("%s/%s, environment %q: covered=%v, want %v", c.kind, c.id, r.Environment, got, want)
			}
		}
	}
}

// A queued summary is stale once the shared systems of its rule change.
func TestSummaryScopeFollowsSharedSystems(t *testing.T) {
	for change, rules := range map[string][2]RuleInput{ // the rule that is affected and one that is not
		`INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,owner_team_id,created_ms) VALUES('red-too','Red too','test','p','lab','red',0)`: {{TeamID: "blue"}, {Environment: "production"}},
		`UPDATE worker_hosts SET environment='production' WHERE id='blue-host'`:                                                                                  {{Environment: "lab"}, {TeamID: "red"}},
		`UPDATE connection_profiles SET environment='production' WHERE id='shared'`:                                                                              {{Environment: "lab"}, {TeamID: "blue"}},
		`UPDATE ca_profiles SET environment='production' WHERE id='ca'`:                                                                                          {{Environment: "lab"}, {TeamID: "blue"}},
		`UPDATE dns_profiles SET environment='production' WHERE id='dns'`:                                                                                        {{Environment: "lab"}, {TeamID: "blue"}},
	} {
		s := scopeFixture(t)
		ctx := t.Context()
		var before [2]string
		var err error
		for i, r := range rules {
			before[i], err = Rule{RuleInput: r}.digestScope(ctx, s.db.SQL())
			checkRouting(t, err)
		}
		_, err = s.db.SQL().ExecContext(ctx, change)
		checkRouting(t, err)
		for i, r := range rules {
			after, err := Rule{RuleInput: r}.digestScope(ctx, s.db.SQL())
			checkRouting(t, err)
			if (after != before[i]) != (i == 0) {
				t.Errorf("%s: scope of %+v changed=%v", change, r, after != before[i])
			}
		}
	}
}
