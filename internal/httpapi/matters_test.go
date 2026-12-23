package httpapi

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type matter struct {
	ID, Level, Title, Summary, NextStep, Page, PageName, ClearToken string
	Urgent, Hidden, Installation                                    bool
	NextAttemptAt                                                   *string
	Alerts                                                          []struct{ ID string }
}

type matters struct {
	Count     *int
	Incidents []matter
}

func (m matters) ids() (ids []string) {
	for _, row := range m.Incidents {
		ids = append(ids, row.ID)
	}
	return ids
}

func (m matters) row(id string) (found matter) {
	for _, row := range m.Incidents {
		if row.ID == id {
			found = row
		}
	}
	return found
}

// mattersOf reads the answer as the console does and holds its number to the rows.
func mattersOf(t *testing.T, s *Server, c *call) (out matters) {
	t.Helper()
	_, body, err := s.listIncidents(c)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	shown := 0
	for i, row := range out.Incidents {
		if !row.Hidden {
			shown++
			if i > 0 && out.Incidents[i-1].Hidden {
				t.Errorf("%s comes after a hidden row", row.ID)
			}
		}
	}
	if out.Count == nil || *out.Count != shown {
		t.Errorf("the number %v is not that of the %d rows %v", out.Count, shown, out.ids())
	}
	return out
}

// calmServer has certificates that need nobody, and everything else that can.
func calmServer(t *testing.T) *Server {
	t.Helper()
	s := factServer(t)
	automatic(t, s)
	run(t, s, `INSERT INTO users(id,username,password_hash,role,created_ms) VALUES('admin','admin','','admin',0),('u','u','','viewer',0),('other','other','','viewer',0)`)
	return s
}

func TestTheNumberCountsEveryMatterOnce(t *testing.T) {
	t.Parallel()
	s := calmServer(t)
	admin := func() matters { return mattersOf(t, s, factCall(t.Context(), everybody, "")) }
	if got := admin(); len(got.Incidents) != 0 {
		t.Fatalf("a calm server: %v", got.ids())
	}
	request := func(id, person, team, state string, production int) {
		run(t, s, `INSERT INTO certificate_requests(id,requester_id,team_id,kind,state,environment,production,input,created_ms,updated_ms)
			VALUES(?,?,?,'new_certificate',?,'lab',?,'{}',0,0)`, id, person, team, state, production)
	}
	request("waits", "other", "a", "submitted", 0)
	request("production", "other", "a", "submitted", 1)
	request("own", "admin", "a", "submitted", 0)
	request("decided", "other", "a", "approved", 0)
	run(t, s, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr) VALUES('h1','web-01.example.test','192.0.2.10','lab','f1','active',0,''),('h2','web-02.example.test','192.0.2.11','lab','f2','active',0,'')`)
	run(t, s, `INSERT INTO device_requests(id,host_id,destination,created_ms) VALUES('d1','h1','',0)`)
	run(t, s, `INSERT INTO device_requests(id,host_id,destination,created_ms,decision,decided_ms,decided_by) VALUES('d2','h2','',0,'approve',1,'admin')`)
	run(t, s, `INSERT INTO notification_channels(id,name,kind,settings,private_addresses_unusable) VALUES('c1','One','webhook','{}',1),('c2','Two','webhook','{}',1),('c3','Three','webhook','{}',0)`)
	raise(t, s, "notification_channel", "c2", "notification_failed", nil)

	got := admin()
	if row := got.row("requests"); !strings.HasPrefix(row.Title, "3 requests wait") || row.Page != "requests" || row.Level != levelAmber {
		t.Errorf("requests: %+v", row)
	}
	if row := got.row("channels"); !strings.HasPrefix(row.Title, "1 notification channel ") || row.Page != "settings/notifications" {
		t.Errorf("a channel with an alert of its own is counted twice, or not at all: %+v", row)
	}
	if len(got.Incidents) != 3 {
		t.Errorf("rows %v", got.ids())
	}

	// Who may not decide, or may not read the settings, is not told about them.
	viewer := mattersOf(t, s, factCall(t.Context(), store.User{ID: "v", Role: string(authz.Viewer)}, ""))
	if slices.Contains(viewer.ids(), "requests") || !slices.Contains(viewer.ids(), "channels") {
		t.Errorf("a viewer: %v", viewer.ids())
	}
	for access, want := range map[string]string{authz.TeamRead: "", authz.TeamManage: "2 requests wait for a decision"} {
		grants := []store.TeamGrant{{TeamID: "a", Access: access}}
		ctx := authz.WithReadScope(t.Context(), authz.Scope{Global: authz.Scoped, Teams: grants})
		team := mattersOf(t, s, factCall(ctx, store.User{ID: "u", Role: string(authz.Scoped), TeamGrants: grants}, ""))
		if team.row("requests").Title != want || slices.Contains(team.ids(), "channels") {
			t.Errorf("%s in one team: %v %q", access, team.ids(), team.row("requests").Title)
		}
	}
}

func TestANewComputerNeedsAnAdministrator(t *testing.T) {
	t.Parallel()
	s := calmServer(t)
	s.Service.Workers = &workerchan.Channel{DB: s.Service.DB, Clock: s.Service.Clock}
	ask := func(id, name string) {
		run(t, s, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr) VALUES(?,?,'192.0.2.10','lab',?,'pending',?,'')`, id, name, id, s.Service.Clock.Now().UnixMilli())
	}
	ask("h1", "web-01.example.test")
	if row := mattersOf(t, s, factCall(t.Context(), everybody, "")).row("computers"); row.Title != "web-01.example.test asks to join" || row.Page != "systems/h1" || row.Level != levelAmber {
		t.Errorf("one computer: %+v", row)
	}
	ask("h2", "web-02.example.test")
	if row := mattersOf(t, s, factCall(t.Context(), everybody, "")).row("computers"); row.Title != "2 computers ask to join" || row.Page != "systems?show=agents" {
		t.Errorf("two computers: %+v", row)
	}
	// Who cannot confirm it is not told about it.
	if ids := mattersOf(t, s, factCall(t.Context(), store.User{ID: "v", Role: string(authz.Viewer)}, "")).ids(); slices.Contains(ids, "computers") {
		t.Errorf("a viewer: %v", ids)
	}
}

func TestABackupNobodyConfirmedNeedsSomebodyOnce(t *testing.T) {
	t.Parallel()
	s := calmServer(t)
	s.Service.ConsoleBackup = lifecycle.NewConsoleBackup("state.sqlite", "key", 1, "1.0.0", func() bool { return false })
	run(t, s, `INSERT INTO instance(id,instance_id,created_ms) VALUES(1,'inst_test',0)`)
	record := func(action string, detail map[string]any) {
		t.Helper()
		if err := s.Audit.Append(t.Context(), audit.Event{Actor: "admin", Action: action, ObjectType: "instance", ObjectID: "inst_test", Outcome: "ok", Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}
	record("backup.requested", nil)
	c := factCall(t.Context(), everybody, "")
	if row := mattersOf(t, s, c).row("backup"); row.Title != "The last manual backup is not confirmed" || row.Page != "settings/backup" {
		t.Fatalf("an unconfirmed backup: %+v", row)
	}
	// The alert about backups says it, with the same repair.
	raise(t, s, "system", "backup", cause.BackupStale, nil)
	if got := mattersOf(t, s, c); len(got.Incidents) != 1 || got.Incidents[0].ID == "backup" {
		t.Fatalf("with the alert: %v", got.ids())
	}
	// A tenant cannot do anything about the backup of the server.
	run(t, s, `UPDATE alerts SET state='closed'`)
	c.edge = &Server{}
	if got := mattersOf(t, s, c); len(got.Incidents) != 0 {
		t.Fatalf("in a tenant: %v", got.ids())
	}
}

func TestAHiddenWarningIsListedAndNotCounted(t *testing.T) {
	t.Parallel()
	s := calmServer(t)
	raise(t, s, "discovery_ct_watch", "watch", cause.DiscoveryCTExternal, nil)
	raise(t, s, "discovery_ct_watch", "watch", cause.DiscoveryCTPollFailed, nil)
	c := factCall(t.Context(), everybody, "")
	got := mattersOf(t, s, c)
	var open matter
	for _, row := range got.Incidents {
		if row.ClearToken != "" {
			open = row
		}
	}
	if len(got.Incidents) != 2 || *got.Count != 2 || open.ID == "" {
		t.Fatalf("only the warning about unknown issuances can be hidden: %+v", got.Incidents)
	}
	clear := func(person, token string) {
		run(t, s, `INSERT INTO alert_clearances(user_id,alert_id,revision) VALUES(?,?,?)`, person, open.Alerts[0].ID, token)
	}
	clear("other", open.ClearToken)
	if got := mattersOf(t, s, c); *got.Count != 2 {
		t.Error("another person has hidden it")
	}
	clear("admin", open.ClearToken)
	if got = mattersOf(t, s, c); *got.Count != 1 || len(got.Incidents) != 2 || !got.row(open.ID).Hidden {
		t.Errorf("hidden: %+v", got)
	}
	run(t, s, `UPDATE alerts SET message='Two more certificates.'`)
	if got := mattersOf(t, s, c); *got.Count != 2 {
		t.Error("a warning that has changed stays hidden")
	}
}

// What a person has hidden comes back when it gets worse, and only then.
func TestAHiddenWarningReturnsWhenItGetsWorse(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change string
		hidden bool
	}{
		"seen again":          {`UPDATE alerts SET occurrences=occurrences+1,updated_ms=updated_ms+1`, true},
		"another certificate": {`UPDATE alerts SET message='2 unknown issuances.'`, false},
		"another cause":       {`UPDATE alerts SET renewal_evidence='{"unknown":2}'`, false},
		"closed and open":     {`UPDATE alerts SET state='closed'; UPDATE alerts SET state='open'`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := calmServer(t)
			raise(t, s, "discovery_ct_watch", "watch", cause.DiscoveryCTExternal, nil)
			c := factCall(t.Context(), everybody, "")
			row := mattersOf(t, s, c).Incidents[0]
			run(t, s, `INSERT INTO alert_clearances(user_id,alert_id,revision) VALUES('admin',?,?)`, row.Alerts[0].ID, row.ClearToken)
			if got := mattersOf(t, s, c); *got.Count != 0 {
				t.Fatalf("not hidden: %+v", got)
			}
			run(t, s, tc.change)
			if got := mattersOf(t, s, c); got.Incidents[0].Hidden != tc.hidden {
				t.Errorf("hidden is %v", !tc.hidden)
			}
		})
	}
	s := calmServer(t)
	raise(t, s, "discovery_ct_watch", "watch", cause.DiscoveryCTExternal, nil)
	rows := incidentsOf(t, s, t.Context(), everybody)
	rows[0].Level, rows[0].ClearToken = levelRed, ""
	if err := s.markHidden(factCall(t.Context(), everybody, ""), rows); err != nil || rows[0].ClearToken != "" || rows[0].Hidden {
		t.Errorf("a red row can be hidden: %+v %v", rows[0], err)
	}
}

// The alerts of the platform are never said to anybody but its administrators.
func TestInstallationAlertsNeedPlatformAdministratorsOnly(t *testing.T) {
	t.Parallel()
	s, installation := calmServer(t), calmServer(t)
	raise(t, installation, "system", "storage", cause.DiskSpace, nil)
	raise(t, installation, "tenant", "north", cause.TenantFilesRemain, nil)
	raise(t, installation, "system", "old", cause.ConsoleCertificate, nil)
	run(t, installation, `UPDATE alerts SET state='closed' WHERE object_id='old'`)
	at := func(token string, edge *Server, tenant authn.TenantSession, role authz.Role) matters {
		c := factCall(t.Context(), store.User{ID: "admin", Role: string(role)}, "")
		c.token, c.edge, c.tenant = token, edge, tenant
		return mattersOf(t, s, c)
	}
	edge := &Server{Installation: installation}
	// The role in the tenant does not matter.
	for _, role := range []authz.Role{authz.Admin, authz.Viewer} {
		got := at("session", edge, authn.TenantSession{ActiveTenantID: "south", PlatformAdmin: true}, role)
		if len(got.Incidents) != 2 {
			t.Fatalf("%s: %v", role, got.ids())
		}
		disk := got.Incidents[0]
		if !disk.Installation || !disk.Urgent || disk.Level != levelRed || disk.Title != "Server disk space is low" || disk.Page != "alerts" || len(disk.Alerts) != 1 || disk.NextStep == "" {
			t.Errorf("%s: %+v", role, disk)
		}
	}
	for name, got := range map[string]matters{
		"no platform administrator": at("session", edge, authn.TenantSession{ActiveTenantID: "south"}, authz.Admin),
		"a token":                   at("", edge, authn.TenantSession{ActiveTenantID: "south", PlatformAdmin: true}, authz.Admin),
		"one installation":          at("session", nil, authn.TenantSession{}, authz.Admin),
	} {
		if len(got.Incidents) != 0 {
			t.Errorf("%s: %v", name, got.ids())
		}
	}
}

func TestLowDiskSpaceNamesWhoCanAct(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	raise(t, s, "system", "storage", cause.DiskSpace, nil)
	for role, want := range map[authz.Role]string{authz.Admin: "Free space on the server", authz.Operator: "Ask the server administrator", authz.Viewer: "Ask the server administrator"} {
		if _, body, err := s.listIncidents(factCall(t.Context(), store.User{ID: "admin", Role: string(role)}, "")); err != nil || !strings.HasPrefix(body.(map[string]any)["incidents"].([]*incidentView)[0].NextStep, want) {
			t.Errorf("%s: %v %v", role, body, err)
		}
	}
}

// "It has not been renewed yet" helps nobody. The row says why, or when.
// A near end is no matter while VERNIMP has the next attempt planned, however
// short the life of the certificate is.
func TestANearEndNeedsSomebodyOnlyWithoutAPlan(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	lives := func(days int) string {
		return fmt.Sprintf(`UPDATE versions SET not_before_ms=not_after_ms-%d*86400000;`, days)
	}
	for name, tc := range map[string]struct {
		life, left int
		change     string
		want       string // the row of certificate 0
		level      string
	}{
		"6 days, planned":                {6, 5, ``, "", ""},
		"6 days, no window from its CA":  {6, 5, `INSERT INTO renewal_info(version_id,next_read_ms,problem) SELECT id,0,'ari_unavailable' FROM versions`, "", ""},
		"4 days, limits that cross":      {4, 3, ``, "", ""},
		"6 days, running":                {6, 1, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('j','issue','j','certificate','0','running',0,0,0)`, "", ""},
		"6 days, overdue":                {6, 1, ``, "overdue", levelRed},
		"6 days, paused, enough left":    {6, 5, `UPDATE certificates SET paused=1`, "", ""},
		"6 days, paused, under a third":  {6, 1, `UPDATE certificates SET paused=1`, "paused", levelRed},
		"90 days, planned":               {90, 60, ``, "", ""},
		"90 days, tried again in time":   {90, 5, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('j','issue','j','certificate','0','queued',(SELECT MAX(not_after_ms) FROM versions)-1,0,0)`, "", ""},
		"90 days, just queued":           {90, 5, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('j','issue','j','certificate','0','queued',(SELECT MAX(not_after_ms) FROM versions)-5*86400000-1800000,0,0)`, "", ""},
		"90 days, the queue stands":      {90, 5, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('j','issue','j','certificate','0','queued',(SELECT MAX(not_after_ms) FROM versions)-5*86400000-7200000,0,0)`, "overdue", levelRed},
		"90 days, tried again too late":  {90, 5, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('j','issue','j','certificate','0','queued',(SELECT MAX(not_after_ms) FROM versions),0,0)`, "overdue", levelRed},
		"90 days, overdue":               {90, 5, ``, "overdue", levelRed},
		"90 days, overdue before that":   {90, 25, ``, "overdue", levelAmber},
		"90 days, paused, enough left":   {90, 31, `UPDATE certificates SET paused=1`, "", ""},
		"90 days, paused, under a third": {90, 29, `UPDATE certificates SET paused=1`, "paused", levelAmber},
		"90 days, by hand":               {90, 5, `UPDATE ca_profiles SET source='manual',directory_url=''`, "by_hand", levelRed},
		"90 days, needs an approval":     {90, 5, `UPDATE certificates SET environment='production' WHERE id='0'`, "approval", levelRed},
		"90 days, during a restore":      {90, 5, `INSERT INTO alerts(id,object_type,object_id,condition,state,message,occurrences,opened_ms,updated_ms) VALUES('r','system','restore','restored','open','',1,0,0)`, "on_hold", levelRed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := factServer(t)
			automatic(t, s)
			run(t, s, lives(tc.life))
			s.Service.Clock.(*clock.Fake).Advance(time.Duration(90-tc.left) * day)
			run(t, s, tc.change)
			var got, level string
			for _, row := range mattersOf(t, s, factCall(t.Context(), everybody, "")).Incidents {
				if code, mine := strings.CutPrefix(row.ID, "certificate:0:"); mine {
					got, level = got+code, row.Level
					if row.Summary == "" || row.NextStep == "" || strings.Contains(row.Summary, "itself") {
						t.Errorf("incomplete row %+v", row)
					}
				}
			}
			if got != tc.want || level != tc.level {
				t.Errorf("row %q %q, want %q %q", got, level, tc.want, tc.level)
			}
		})
	}
}

// What keeps a certificate from being renewed is said whatever is delivered or
// rolled back meanwhile. Only an order takes away that its renewal is overdue.
// An alert that repeats the near end joins the row with the reason.
func TestARenewalNeedStandsBesideOtherWork(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	job := func(kind, subject, state string) string {
		return fmt.Sprintf(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('work','%s','work','%s','0','%s',0,0,0)`, kind, subject, state)
	}
	work := map[string]string{"nothing": ``, "queued delivery": job("deploy", "deployment", "queued"), "running rollback": job("rollback", "deployment", "running"),
		"running order": job("issue", "certificate", "running"), "order at the CA": job("issue", "certificate", "queued") + `; UPDATE jobs SET cause_code='adcs_request_pending'`}
	needs := map[string]string{"paused": `UPDATE certificates SET paused=1 WHERE id='0'`, "overdue": ``, "by_hand": `UPDATE ca_profiles SET source='manual',directory_url=''`,
		"approval": `UPDATE certificates SET environment='production' WHERE id='0'`, "no_renewal": `UPDATE ca_profiles SET environment='staging'`,
		"by_client": `INSERT INTO csr_enrollments(certificate_id,source,csr_der) VALUES('0','csr',x'00')`, "on_hold": `INSERT INTO alerts(id,object_type,object_id,condition,state,message,occurrences,opened_ms,updated_ms) VALUES('r','system','restore','restored','open','',1,0,0)`}
	for code, change := range needs {
		for name, runs := range work {
			for _, warned := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, %s, warned %v", code, name, warned), func(t *testing.T) {
					t.Parallel()
					s := factServer(t)
					automatic(t, s)
					run(t, s, `UPDATE certificates SET paused=1,archived=1 WHERE id<>'0'`)
					s.Service.Clock.(*clock.Fake).Advance(89 * day) // of 90
					run(t, s, change)
					run(t, s, runs)
					if warned {
						raise(t, s, "certificate", "0", "expiring", nil)
						raise(t, s, "consumer", "0", "live_expiring:0", nil)
					}
					want := []string{"certificate:0:" + code}
					if name == "order at the CA" {
						want[0] = "certificate:0:ca_decides"
					} else if name == "running order" && code == "overdue" {
						want = nil
					}
					got := mattersOf(t, s, factCall(t.Context(), everybody, ""))
					var ids []string
					alerts := 0
					for _, row := range got.Incidents {
						if strings.HasPrefix(row.ID, "certificate:0:") {
							ids, alerts = append(ids, row.ID), alerts+len(row.Alerts)
						}
					}
					if !slices.Equal(ids, want) {
						t.Errorf("rows %v, want %v", got.ids(), want)
					}
					if warned && want != nil && alerts != 2 {
						t.Errorf("%d of 2 warnings are in the row of the reason: %+v", alerts, got.Incidents)
					}
					if warned && want == nil && len(got.Incidents) == 0 {
						t.Error("the warnings are gone although no row says more")
					}
				})
			}
		}
	}
}

// A fault of a delivery says nothing about the renewal, and a fault of an order
// nothing about a pause.
func TestAFaultHidesNoOtherNeed(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		objectType, condition, change string
		want                          []string
	}{
		"delivery failed, paused":  {"consumer", "deploy_failed:0", `UPDATE certificates SET paused=1`, []string{"certificate:0:paused", "consumer:0:0:failed"}},
		"delivery failed, overdue": {"consumer", "deploy_failed:0", ``, []string{"certificate:0:overdue", "consumer:0:0:failed"}},
		"order failed, paused":     {"certificate", "issuance_failed", `UPDATE certificates SET paused=1`, []string{"certificate:0:failed", "certificate:0:paused"}},
		"order failed, overdue":    {"certificate", "issuance_failed", ``, []string{"certificate:0:failed"}},
		// It renews without the change, so a renewal that is late has another cause.
		"change stopped, overdue": {"certificate", "issuance_failed", `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms)
			VALUES('change','issue','change','certificate','0','needs_attention','{"change":"{}"}',0,9000000000000,9000000000000)`, []string{"certificate:0:failed", "certificate:0:overdue"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := factServer(t)
			automatic(t, s)
			run(t, s, `UPDATE certificates SET paused=1,archived=1 WHERE id<>'0'`)
			s.Service.Clock.(*clock.Fake).Advance(89 * 24 * time.Hour)
			if tc.change != "" {
				run(t, s, tc.change)
			}
			raise(t, s, tc.objectType, "0", tc.condition, nil)
			raise(t, s, "certificate", "0", "expiring", nil)
			got := mattersOf(t, s, factCall(t.Context(), everybody, ""))
			ids := got.ids()
			if slices.Sort(ids); !slices.Equal(ids, tc.want) {
				t.Errorf("rows %v, want %v", ids, tc.want)
			}
		})
	}
}

// The newest version helps nobody where it was never put, also at places that
// cannot be seen.
func TestAVersionThatIsNotDeliveredIsAMatter(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change string
		want   bool
	}{
		"delivered":              {``, false},
		"an old one, ends soon":  {`UPDATE deployments SET version_id='0-0' WHERE id='0'; UPDATE versions SET not_after_ms=not_after_ms-80*86400000,not_before_ms=not_before_ms-80*86400000 WHERE id='0-0'`, true},
		"an old one, ends later": {`UPDATE deployments SET version_id='0-0' WHERE id='0'`, false},
		"paused meanwhile":       {`UPDATE deployments SET version_id='0-0' WHERE id='0'; UPDATE versions SET not_after_ms=not_after_ms-80*86400000,not_before_ms=not_before_ms-80*86400000 WHERE id='0-0'; UPDATE certificates SET paused=1`, true},
		"nowhere":                {`DELETE FROM deployment_bindings WHERE deployment_id='0'; DELETE FROM deployments WHERE id='0'`, true},
		"without a place":        {`DELETE FROM deployment_bindings WHERE deployment_id='0'; DELETE FROM deployments WHERE id='0'; DELETE FROM bindings WHERE id='0'`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := calmServer(t)
			run(t, s, tc.change)
			row := mattersOf(t, s, factCall(t.Context(), everybody, "")).row("certificate:0:not_delivered")
			if (row.ID != "") != tc.want {
				t.Errorf("row %+v", row)
			}
		})
	}
}

// One clock is one row for all certificates of a CA, and says which of them
// ends first.
func TestOneClockNamesEveryCertificate(t *testing.T) {
	t.Parallel()
	f := &fleet{now: clock.Real().Now(), versions: map[string][]servedVersion{}, incidents: []*incidentView{{ID: "clock", Level: levelAmber,
		members: []member{{kind: cause.ClockOffset, object: incidentObject{ID: "ca"}}}}}}
	var all []certificateView
	for i, id := range []string{"a", "b"} {
		f.versions[id] = []servedVersion{{id, id, f.now.Add(time.Duration(30-28*i) * 24 * time.Hour), 1, 90 * 24 * time.Hour}}
		all = append(all, certificateView{ID: id, Name: id, CAProfileID: "ca", RenewalProblem: cause.ClockOffset})
	}
	rows := f.needSomebody(all)
	if len(rows) != 1 || len(rows[0].Certificates) != 2 || rows[0].Certificates[0].ID != "b" || rows[0].Level != levelRed || value(rows[0].FirstEnd) != *stamp(f.now.Add(2 * 24 * time.Hour)) {
		t.Errorf("rows %+v", rows[0])
	}
}

// The same words for the same thing everywhere: a place serves an older
// version, or another certificate.
func TestWhatAPlaceServesInsteadIsSaidInOneWay(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	automatic(t, s)
	run(t, s, `UPDATE deployments SET state='succeeded',failure_code=''`)
	c := factCall(t.Context(), everybody, "")
	observe(t, s, "seen", "0", "0-0", "", time.Hour)
	if row := mattersOf(t, s, c).row("certificate:0:not_right"); row.Title != "0 still serves an older version of Cert 7" {
		t.Errorf("an older version: %+v", row)
	}
	run(t, s, `UPDATE versions SET not_after_ms=? WHERE id='0-0'`, store.Ms(s.Service.Clock.Now().Add(3*day)))
	if row := mattersOf(t, s, c).row("certificate:0:not_right"); row.Level != levelRed || row.Title != "0 still serves an older version of Cert 7" {
		t.Errorf("renewed and not delivered: %+v", row)
	}
	run(t, s, `UPDATE observations SET served_leaf_fp='another'`)
	if row := mattersOf(t, s, c).row("certificate:0:not_right"); row.Title != "0 serves another certificate than Cert 7" {
		t.Errorf("another certificate: %+v", row)
	}
}

// A setup that a person has to help on is a matter of its own. One that goes on
// by itself, and a draft that nobody started, are not.
func TestASetupThatWaitsForAPersonIsAMatter(t *testing.T) {
	t.Parallel()
	s := calmServer(t)
	setup := func(id, state, connection string) {
		run(t, s, `INSERT INTO system_setups(id,author_id,connection_profile_id,plan,state,created_ms,updated_ms) VALUES(?,'admin',?,'{"places":[],"names":["new.example.test"]}',?,0,0)`, id, connection, state)
	}
	setup("draft", store.SetupDraft, "gone")
	read := func() matters { return mattersOf(t, s, factCall(t.Context(), everybody, "")) }
	if got := read(); len(got.Incidents) != 0 {
		t.Fatalf("a draft needs nobody: %v", got.ids())
	}
	setup("stopped", store.SetupOpen, "gone")
	if row := read().row("setup:stopped"); row.Page != "secure/stopped" || row.PageName != "setup" || row.Level != levelAmber || row.Summary == "" || row.NextStep == "" || *read().Count != 1 {
		t.Errorf("a setup that cannot go on: %+v", row)
	}
}

// No reason to wait is said to be VERNIMP's own work unless it is known to be.
func TestAnUnknownReasonNeedsAPerson(t *testing.T) {
	t.Parallel()
	if row := setupMatter(lifecycle.SetupStatus{Needs: "something_new"}, nameRef{Name: "Gateway"}); row == nil || strings.Contains(row.Summary+row.NextStep, "itself") {
		t.Errorf("an unknown need of a setup: %+v", row)
	}
	if setupMatter(lifecycle.SetupStatus{}, nameRef{Name: "Gateway"}) != nil {
		t.Error("a setup that needs nothing is no matter")
	}
	for _, code := range []string{"not_accepted", "not_seen"} {
		if certificateNeeds[code].title == "" {
			t.Errorf("no words for the status %s", code)
		}
	}
}
