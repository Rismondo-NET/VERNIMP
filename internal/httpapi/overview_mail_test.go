package httpapi

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func mailWindow(s *Server) notify.OverviewWindow {
	now := s.Service.Clock.Now()
	return notify.OverviewWindow{From: now.Add(-7 * day), Through: now, Next: now.Add(7 * day), Zone: time.UTC}
}

func titles(p notify.OverviewPart) (out []string) {
	for _, i := range p.Items {
		out = append(out, i.Title+" "+i.Text)
	}
	return out
}

// The mail counts what the Overview counts, in the same order.
func TestOverviewMailCountsLikeTheOverview(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	now := s.Service.Clock.Now()
	run(t, s, `UPDATE versions SET not_after_ms=? WHERE certificate_id='0'`, store.Ms(now.Add(3*day)))
	run(t, s, `UPDATE certificates SET name='app.example.test' WHERE id='0'`)
	raise(t, s, "certificate", "0", "issuance_failed", nil)
	raise(t, s, "connection_profile", "1", "device_identity", nil)
	_, body, err := s.listIncidents(factCall(t.Context(), everybody, ""))
	if err != nil {
		t.Fatal(err)
	}
	shown := body.(map[string]any)
	rows := shown["incidents"].([]*incidentView)
	got := s.Overview(t.Context(), mailWindow(s))
	if n := shown["count"].(int); n < 2 || got.Needs.Count != n || len(got.Needs.Items) != n || got.Needs.Unread {
		t.Fatalf("the Overview counts %d, the mail %+v", n, got.Needs)
	}
	for i, row := range rows {
		if title, _ := row.heading(); got.Needs.Items[i].Title != title {
			t.Errorf("row %d is %q in the mail, want %q", i, got.Needs.Items[i].Title, title)
		}
	}
	if !slices.ContainsFunc(titles(got.Needs), func(s string) bool { return strings.HasPrefix(s, "app.example.test could not be renewed It ends on ") }) ||
		got.FirstEnd == nil || !got.FirstEnd.Equal(now.Add(3*day)) {
		t.Fatalf("%v, %v", titles(got.Needs), got.FirstEnd)
	}
	// What is wrong with the channel of the mail is over when it arrives.
	raise(t, s, "notification_channel", "mail", "notification_failed", nil)
	w := mailWindow(s)
	if n := s.Overview(t.Context(), w).Needs.Count; n != got.Needs.Count+1 {
		t.Fatalf("%d with a broken channel", n)
	}
	w.Channel = "mail"
	if n := s.Overview(t.Context(), w).Needs.Count; n != got.Needs.Count {
		t.Fatalf("%d through the broken channel", n)
	}
	// What a team may see is no mail of its own, and a cell of a tenant says
	// nothing about the backup of the installation.
	s.CellID = "ten_1"
	if slices.ContainsFunc(s.Overview(t.Context(), w).Needs.Items, func(i notify.OverviewItem) bool { return i.URL == "settings/backup" }) {
		t.Fatal("a tenant hears about the backup of the installation")
	}
}

// A source without an answer never looks like good news.
func TestOverviewMailNamesWhatItCouldNotRead(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		broken string
		unread func(notify.Overview) []bool // unread, and read all the same
	}{
		"the audit log": {"audit_log", func(o notify.Overview) []bool { return []bool{o.Done.Unread, o.Needs.Unread, !o.Solved.Unread} }},
		"certificates": {"certificates", func(o notify.Overview) []bool {
			return []bool{o.Needs.Unread, o.Coming.Unread, o.Unplanned.Unread, o.Done.Unread}
		}},
		"alerts": {"alerts", func(o notify.Overview) []bool { return []bool{o.Needs.Unread, o.Solved.Unread, !o.Done.Unread} }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := servedServer(t)
			for _, ok := range []bool{s.Overview(t.Context(), mailWindow(s)).Needs.Unread, s.Overview(t.Context(), mailWindow(s)).Done.Unread} {
				if ok {
					t.Fatal("unread before anything broke")
				}
			}
			run(t, s, `PRAGMA legacy_alter_table=ON`)
			run(t, s, `ALTER TABLE `+tc.broken+` RENAME TO gone`)
			o := s.Overview(t.Context(), mailWindow(s))
			if slices.Contains(tc.unread(o), false) {
				t.Fatalf("%+v", o)
			}
			if mail, err := s.Service.Notifications.PreviewOverview(t.Context(), notify.Rule{}, o); err != nil || strings.Contains(mail.Subject, "nothing needs you") || !strings.Contains(mail.Text, "Not read: ") {
				t.Fatalf("%q, %v", mail.Subject, err)
			}
		})
	}
}

func TestOverviewMailSaysWhatIsDoneSolvedNextAndUnplanned(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	automatic(t, s)
	run(t, s, `DELETE FROM alerts`)
	run(t, s, `UPDATE deployments SET state='succeeded',failure_code=''`)
	run(t, s, `UPDATE certificates SET name='cert-'||id||'.example.test'`)
	now := s.Service.Clock.Now()
	// Two jobs of one version are one line. An order of a person that has not
	// become a renewal is none.
	run(t, s, `UPDATE deployments SET version_id='0-1' WHERE certificate_id='0'`)
	run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,attempt,next_run_ms,created_ms,updated_ms)
		SELECT 'auto','deploy','auto','deployment',id,'','succeeded','{}',1,?1,?1,?1 FROM deployments WHERE certificate_id='0' LIMIT 1`, store.Ms(now.Add(-day)))
	run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,attempt,next_run_ms,created_ms,updated_ms)
		VALUES('hand','issue','hand','certificate','1','','succeeded','{}',1,?1,?1,?1),('old','issue','old','certificate','2','','succeeded','{}',1,?2,?2,?2)`, store.Ms(now.Add(-day)), store.Ms(now.Add(-8*day)))
	for job, actor := range map[string]string{"auto": "system", "hand": "admin", "old": "system"} {
		run(t, s, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
			SELECT created_ms,?,'job.submitted','job',id,'ok','{}','',id FROM jobs WHERE id=?`, actor, job)
	}
	// Solved within the week, before it, and still open.
	for i, closed := range []time.Duration{-day, -8 * day} {
		id := []string{"3", "4"}[i]
		raise(t, s, "certificate", id, "issuance_failed", nil)
		run(t, s, `UPDATE alerts SET state='closed',closed_ms=? WHERE object_id=?`, store.Ms(now.Add(closed)), id)
	}
	// Paused certificates renew by nobody.
	run(t, s, `UPDATE certificates SET paused=1 WHERE id IN ('5','6')`)
	run(t, s, `UPDATE versions SET not_before_ms=?1,not_after_ms=?2 WHERE certificate_id='5'`, store.Ms(now.Add(-10*day)), store.Ms(now.Add(35*day)))
	run(t, s, `UPDATE versions SET not_before_ms=?1,not_after_ms=?2 WHERE certificate_id='6'`, store.Ms(now.Add(-10*day)), store.Ms(now.Add(80*day)))
	views := certificatesOf(t, s, t.Context(), everybody)
	next := instant(views["0"].Next.At)
	w := mailWindow(s)
	w.Next = next.Add(time.Minute)
	got := s.Overview(t.Context(), w)
	if v := titles(got.Done); !slices.Equal(v, []string{"cert-0.example.test was delivered to " + views["0"].Systems[0].Name}) {
		t.Errorf("done %q", v)
	}
	if v := titles(got.Solved); len(v) != 1 || !strings.Contains(v[0], "cert-3.example.test") || !strings.HasSuffix(v[0], " was solved") {
		t.Errorf("solved %q", v)
	}
	if v := titles(got.Coming); !slices.Contains(v, "cert-0.example.test renews by itself") {
		t.Errorf("coming %q", v)
	}
	w.Next = next.Add(-time.Minute)
	got = s.Overview(t.Context(), w)
	if v := titles(got.Coming); slices.Contains(v, "cert-0.example.test renews by itself") {
		t.Errorf("too early: %q", v)
	}
	w.Next = now.Add(7 * day)
	if v := titles(s.Overview(t.Context(), w).Unplanned); !slices.Equal(v, []string{"cert-5.example.test is paused and ends"}) {
		t.Errorf("unplanned %q", v)
	}
}

// A reader gets what the Overview shows a reader.
func TestOverviewMailPreviewFollowsTheRole(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	for _, role := range []authz.Role{authz.Admin, authz.Viewer} {
		user := store.User{ID: "u", Role: string(role)}
		_, body, err := s.overviewMail(factCall(t.Context(), user, ""))
		if err != nil {
			t.Fatal(role, err)
		}
		n := s.overviewFor(t.Context(), string(role), mailWindow(s)).Needs.Count
		_, incidents, err := s.listIncidents(factCall(t.Context(), user, ""))
		if err != nil || incidents.(map[string]any)["count"] != n {
			t.Fatalf("%s: %d in the mail, %v", role, n, err)
		}
		if mail := body.(map[string]any)["mail"].(map[string]string); mail["subject"] == "" || mail["html"] == "" || mail["text"] == "" {
			t.Fatalf("%s: %+v", role, mail)
		}
	}
}

// What a person started was done as well, and the mail says who began it.
func TestOverviewMailHasEveryProvenRenewalAndDelivery(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	run(t, s, `UPDATE certificates SET name='cert-'||id||'.example.test'`)
	now := s.Service.Clock.Now()
	w := mailWindow(s)
	if n := s.Overview(t.Context(), w).Done.Count; n != 0 {
		t.Fatalf("%d done before anything was", n)
	}
	at := store.Ms(now.Add(-day))
	run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,attempt,next_run_ms,created_ms,updated_ms)
		SELECT x.value,x.value,x.value,'deployment','0','','succeeded','{}',1,?1,?1,?1 FROM json_each('["deploy","issue"]') x`, at)
	run(t, s, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
		SELECT created_ms,'admin','job.submitted','job',id,'ok','{}','',id FROM jobs`)
	run(t, s, `UPDATE deployments SET job_id='deploy',version_id='0-1',mode='deploy',stage='verified',state='succeeded',verified_ms=? WHERE id='0'`, at)
	views := certificatesOf(t, s, t.Context(), everybody)
	system := views["0"].Systems[0].Name
	if v := titles(s.Overview(t.Context(), w).Done); !slices.Equal(v, []string{"cert-0.example.test was delivered to " + system + ", started by a person"}) {
		t.Fatalf("a delivery by hand: %q", v)
	}
	observe(t, s, "seen", "0", "0-1", "", day)
	run(t, s, `UPDATE observations SET purpose='deploy',fingerprint_match=1 WHERE id='seen'`)
	run(t, s, `INSERT INTO notification_renewals(version_id,certificate_id,completed_ms) VALUES('0-1','0',?1),('1-1','1',?1),('2-1','2',?2)`, at, store.Ms(now.Add(-8*day)))
	run(t, s, `UPDATE versions SET order_id='issue' WHERE id='0-1'`)
	want := []string{"cert-0.example.test was renewed and delivered to " + system + ", seen live, started by a person", "cert-1.example.test was renewed"}
	if v := titles(s.Overview(t.Context(), w).Done); !slices.Equal(v, want) {
		t.Fatalf("renewals: %q, want %q", v, want)
	}
}

// A renewal counts once, when it is complete: issued on Sunday and delivered
// on Tuesday, it is in none of the two mails between and in one after.
func TestOverviewMailTellsOneRenewalOnce(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	run(t, s, `UPDATE certificates SET name='cert-'||id||'.example.test'`)
	monday := s.Service.Clock.Now().Add(-3 * day)
	mail := func(days int) []string {
		at := monday.Add(time.Duration(days) * day)
		return titles(s.Overview(t.Context(), notify.OverviewWindow{From: at.Add(-day), Through: at, Next: at.Add(day), Zone: time.UTC}).Done)
	}
	job := func(id, kind, subject, object string, at time.Time) {
		run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,lock_key,state,params,attempt,next_run_ms,created_ms,updated_ms)
			VALUES(?1,?2,?1,?3,?4,'','succeeded','{}',1,?5,?5,?5)`, id, kind, subject, object, store.Ms(at))
		run(t, s, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash) VALUES(?1,'system','job.submitted','job',?2,'ok','{}','',?2)`, store.Ms(at), id)
	}
	// Certificate 0 has a system to go to, certificate 1 has none.
	sunday, tuesday := monday.Add(-day/2), monday.Add(day+day/2)
	for _, id := range []string{"0", "1"} {
		job("issue-"+id, "issue", "certificate", id, sunday)
		run(t, s, `UPDATE versions SET order_id=? WHERE id=?`, "issue-"+id, id+"-1")
	}
	run(t, s, `INSERT INTO notification_renewals(version_id,certificate_id,completed_ms) VALUES('0-1','0',NULL),('1-1','1',?)`, store.Ms(sunday))
	if v := mail(0); !slices.Equal(v, []string{"cert-1.example.test was renewed"}) {
		t.Errorf("the mail of Monday: %q", v)
	}
	if v := mail(1); len(v) != 0 {
		t.Errorf("the mail of Tuesday morning: %q", v)
	}
	run(t, s, `UPDATE deployments SET job_id='deploy',version_id='0-1',mode='deploy',stage='verified',state='succeeded',verified_ms=? WHERE id='0'`, store.Ms(tuesday))
	job("deploy", "deploy", "deployment", "0", tuesday)
	run(t, s, `UPDATE notification_renewals SET completed_ms=? WHERE version_id='0-1'`, store.Ms(tuesday))
	system := certificatesOf(t, s, t.Context(), everybody)["0"].Systems[0].Name
	if v := mail(2); !slices.Equal(v, []string{"cert-0.example.test was renewed and delivered to " + system}) {
		t.Errorf("the mail of Wednesday: %q", v)
	}
	if v := mail(3); len(v) != 0 {
		t.Errorf("the mail of Thursday: %q", v)
	}
}

// Whatever was open and is not any more has its line.
func TestOverviewMailHasEveryAlertThatEnded(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	run(t, s, `DELETE FROM alerts`)
	run(t, s, `UPDATE certificates SET name='cert-'||id||'.example.test'`)
	raise(t, s, "certificate", "4", "expiring", nil)
	raise(t, s, "certificate", "3", "issuance_failed", nil)
	raise(t, s, "monitored_endpoint", "gone", "live_expiring", nil)
	run(t, s, `UPDATE alerts SET state='closed',closed_ms=?`, store.Ms(s.Service.Clock.Now().Add(-day)))
	v := titles(s.Overview(t.Context(), mailWindow(s)).Solved)
	if len(v) != 3 || !strings.HasSuffix(v[0], " was solved") || !strings.Contains(v[0], "cert-3") {
		t.Fatalf("%q", v)
	}
	for _, end := range []string{" was cleared", " ended because it was removed"} {
		if !slices.ContainsFunc(v, func(s string) bool { return strings.HasSuffix(s, end) }) {
			t.Errorf("none%s: %q", end, v)
		}
	}
}

// One repair can be about many certificates. The mail names the first end, and
// the others keep their own line.
func TestOverviewMailKeepsTheOtherEndsOfOneFailure(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	automatic(t, s)
	run(t, s, `DELETE FROM alerts`)
	run(t, s, `UPDATE deployments SET state='succeeded',failure_code=''`)
	run(t, s, `UPDATE certificates SET name='cert-'||id||'.example.test'`)
	run(t, s, `UPDATE certificates SET paused=1 WHERE id IN ('1','2')`)
	run(t, s, `UPDATE consumers SET connection_profile_id='1' WHERE id='2'`)
	now := s.Service.Clock.Now()
	for id, end := range map[string]time.Duration{"1": 10 * day, "2": 20 * day} {
		run(t, s, `UPDATE versions SET not_before_ms=?,not_after_ms=? WHERE certificate_id=?`, store.Ms(now.Add(-10*day)), store.Ms(now.Add(end)), id)
	}
	raise(t, s, "connection_profile", "1", "device_identity", nil)
	o := s.Overview(t.Context(), mailWindow(s))
	i := slices.IndexFunc(o.Needs.Items, func(i notify.OverviewItem) bool {
		return strings.Contains(i.Text, "2 certificates depend on it. The first one, cert-1.example.test, ends on ")
	})
	if i < 0 {
		t.Fatalf("needs %q", titles(o.Needs))
	}
	if v := titles(o.Unplanned); !slices.Contains(v, "cert-2.example.test is paused and ends") || slices.ContainsFunc(v, func(s string) bool { return strings.HasPrefix(s, "cert-1.") }) {
		t.Fatalf("unplanned %q", v)
	}
}

// The mail goes to a channel, and a rule for a team can use the same one. Team
// access opens no settings.
func TestOverviewMailLeadsATeamToItsCertificate(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		team string
		want bool
	}{"no team": {"", false}, "its team": {"red", true}, "another team": {"blue", false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := servedServer(t)
			ctx := t.Context()
			run(t, s, `DELETE FROM alerts`)
			run(t, s, `INSERT OR IGNORE INTO teams(id,name) VALUES('red','Red'),('blue','Blue')`)
			run(t, s, `UPDATE certificates SET name='app.example.test',owner_team_id='red' WHERE id='0'`)
			run(t, s, `INSERT INTO notification_channels(id,name,kind,settings) VALUES('relay','Relay','syslog','{"host":"relay.example.test","port":6514}')`)
			n := s.Service.Notifications
			monday := 1
			weekly, err := n.SaveRule(ctx, "admin", "", notify.RuleInput{Name: "Weekly", Events: []string{notify.Summary}, ChannelIDs: []string{"relay"}, Delivery: notify.Collected,
				Schedule: &notify.Schedule{Frequency: "weekly", TimeZone: "UTC", Weekday: &monday, Hour: 7}})
			if err != nil {
				t.Fatal(err)
			}
			if tc.team != "" {
				if _, err := n.SaveRule(ctx, "admin", "", notify.RuleInput{Name: "Team", Events: []string{notify.Failure}, ChannelIDs: []string{"relay"}, TeamID: tc.team, Delivery: notify.Immediately}); err != nil {
					t.Fatal(err)
				}
			}
			raise(t, s, "certificate", "0", "issuance_failed", map[string]any{"orderJob": "first", "orderCause": "secret_store_unreachable"})
			w := mailWindow(s)
			w.Channel = "relay"
			mail := func() string {
				t.Helper()
				m, err := n.PreviewOverview(ctx, weekly, s.Overview(ctx, w))
				if err != nil {
					t.Fatal(err)
				}
				return m.HTML + m.Text
			}
			check := func(state string) {
				t.Helper()
				if m := mail(); strings.Contains(m, "#certificates/0") != tc.want || strings.Contains(m, "#settings/secret-stores") == tc.want {
					t.Errorf("%s: %s", state, m[strings.Index(m, "app.example.test"):])
				}
			}
			check("open")
			run(t, s, `UPDATE alerts SET state='closed',closed_ms=?,renewal_evidence=?`, store.Ms(w.Through.Add(-time.Hour)),
				`{"orderJob":"first","profileCause":"dns_provider_authentication_failed","profileEvidence":{"dnsProfileId":"dns","dnsProfile":"Example zone"}}`)
			if m := mail(); !strings.Contains(m, "was solved") || strings.Contains(m, "#settings/dns") == tc.want {
				t.Errorf("solved: %s", m[strings.Index(m, "app.example.test"):])
			}
			// While open, failures are grouped by the DNS profile that blocks them.
			n.SetMessageHint("north east")
			run(t, s, `UPDATE alerts SET state='open',closed_ms=NULL`)
			if m := mail(); strings.Contains(m, "#settings/dns") == tc.want || strings.Contains(m, "#certificates/0?linkHint=north+east") != tc.want {
				t.Errorf("one certificate, team %q: DNS settings %v, certificate %v", tc.team, strings.Contains(m, "#settings/dns"), strings.Contains(m, "#certificates/0"))
			}
			run(t, s, `UPDATE certificates SET owner_team_id='red' WHERE id='1'`)
			raise(t, s, "certificate", "1", "issuance_failed", map[string]any{"orderJob": "second", "profileCause": "dns_provider_authentication_failed",
				"profileEvidence": map[string]any{"dnsProfileId": "dns", "dnsProfile": "Example zone"}})
			if m := mail(); strings.Contains(m, "#settings/dns") == tc.want || tc.want && !strings.Contains(m, "#alerts?linkHint=north+east") {
				t.Errorf("group, team %q: DNS settings %v, alerts %v", tc.team, strings.Contains(m, "#settings/dns"), strings.Contains(m, "#alerts"))
			}
		})
	}
}
