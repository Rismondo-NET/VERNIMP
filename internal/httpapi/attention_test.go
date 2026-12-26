package httpapi

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const day = 24 * time.Hour

// aboutCertificate are the rows of one certificate itself, in the order of the page.
func aboutCertificate(rows []*incidentView, id string) (ids []string) {
	for _, row := range rows {
		if strings.HasPrefix(row.ID, "certificate:"+id+":") {
			ids = append(ids, row.ID)
		}
	}
	return ids
}

// automatic makes VERNIMP renew certificate 0, whose newest version ends in 90
// days and is delivered.
func automatic(t *testing.T, s *Server) {
	t.Helper()
	run(t, s, `UPDATE ca_profiles SET source='acme',directory_url='https://ca.example.test/directory'`)
	run(t, s, `UPDATE deployments SET version_id=certificate_id||'-1'`)
}

func revoke(t *testing.T, s *Server, version string) {
	t.Helper()
	run(t, s, `INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms) VALUES(?1,?1,4,'revoked',0)`, version)
}

// An incident of a connection names all its certificates, with the end date at
// its own places. It never stands for one that has ended somewhere else.
func TestAnotherIncidentNeverHidesACertificate(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change  func(t *testing.T, s *Server, now time.Time)
		want    string // the row of the certificate itself
		ends    time.Duration
		covered bool // an alert already says exactly this
		all     bool // it has ended at the place of the connection too
	}{
		"ended elsewhere": {change: func(t *testing.T, s *Server, now time.Time) {
			run(t, s, `UPDATE versions SET not_after_ms=? WHERE id='0-0'`, store.Ms(now.Add(-day)))
		}, want: "certificate:0:ended", ends: -day},
		"ends within a week elsewhere": {change: func(t *testing.T, s *Server, now time.Time) {
			run(t, s, `UPDATE versions SET not_after_ms=? WHERE id='0-0'`, store.Ms(now.Add(3*day)))
		}, want: "certificate:0:not_right", ends: 3 * day},
		"revoked": {change: func(t *testing.T, s *Server, now time.Time) { revoke(t, s, "0-0") }, want: "certificate:0:revoked", ends: 20 * day},
		"another version is served": {change: func(t *testing.T, s *Server, now time.Time) {
			run(t, s, `UPDATE deployments SET state='succeeded',failure_code=''`)
		}, want: "certificate:0:not_right", ends: 20 * day},
		"its renewal has failed": {change: func(t *testing.T, s *Server, now time.Time) {
			run(t, s, `UPDATE versions SET not_after_ms=? WHERE certificate_id='0'`, store.Ms(now.Add(-day)))
			run(t, s, `UPDATE observations SET served_leaf_fp='0-1'`)
			raise(t, s, "certificate", "0", "issuance_failed", nil)
		}, want: "certificate:0:failed", ends: -day, covered: true, all: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := servedServer(t)
			now := s.Service.Clock.Now()
			observe(t, s, "seen", "0", "0-0", "", time.Hour)
			// The second place of certificate 0, where nobody has looked yet.
			run(t, s, `UPDATE bindings SET certificate_id='0' WHERE id='1'`)
			raise(t, s, "connection_profile", "1", "connection_certificate_expiry", nil)
			tc.change(t, s, now)
			rows := incidentsOf(t, s, t.Context(), everybody)
			if ids := aboutCertificate(rows, "0"); !slices.Equal(ids, []string{tc.want}) {
				t.Fatalf("rows of the certificate: %v, want %s", ids, tc.want)
			}
			other := 90 * day
			if tc.all { // the same end date: either row can be first
				other = tc.ends
				slices.SortFunc(rows, func(a, b *incidentView) int { return strings.Compare(b.ID, a.ID) })
			}
			row := rows[0]
			if row.ID != tc.want || value(row.FirstEnd) != *stamp(now.Add(tc.ends)) || len(row.Alerts) > 0 != tc.covered {
				t.Fatalf("first row %+v", row)
			}
			if row.Title == "" || row.Cause == nil || row.NextStep == "" || row.Page != "certificates/0" || row.Alerts == nil || row.Jobs == nil {
				t.Fatalf("incomplete row %+v", row)
			}
			if len(rows) != 2 || len(rows[1].Certificates) != 1 || value(rows[1].FirstEnd) != *stamp(now.Add(other)) {
				t.Fatalf("%d rows, the connection says %+v", len(rows), rows[len(rows)-1])
			}
		})
	}
}

// Which approval is missing is judged now. The alert about it comes later and
// goes later, so neither its absence nor its presence says anything.
func TestAnApprovalIsDueWithoutAnAlertAndGivenDespiteOne(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	automatic(t, s)
	run(t, s, `UPDATE certificates SET environment='production' WHERE id='0'`)
	s.Service.Clock.(*clock.Fake).Advance(80 * day)
	rows := incidentsOf(t, s, t.Context(), everybody)
	if ids := aboutCertificate(rows, "0"); !slices.Equal(ids, []string{"certificate:0:approval"}) || rows[0].Level != levelAmber || value(rows[0].FirstEnd) != *stamp(s.Service.Clock.Now().Add(10 * day)) {
		t.Fatalf("an overdue approval without an alert: %v, needed by %s", ids, value(certificatesOf(t, s, t.Context(), everybody)["0"].ApprovalNeededBy))
	}
	raise(t, s, "certificate", "0", "approval_missing", nil)
	rows = incidentsOf(t, s, t.Context(), everybody)
	if ids := aboutCertificate(rows, "0"); !slices.Equal(ids, []string{"certificate:0:approval"}) || len(rows[0].Alerts) != 1 {
		t.Fatalf("with its alert: %v", ids)
	}
	// Far away, nobody has to do anything yet.
	run(t, s, `UPDATE alerts SET state='closed'`)
	run(t, s, `UPDATE versions SET not_after_ms=? WHERE certificate_id='0'`, store.Ms(s.Service.Clock.Now().Add(200*day)))
	if v := certificatesOf(t, s, t.Context(), everybody)["0"]; v.Next.Kind != "approve" || v.Renewal != "approve" {
		t.Fatalf("next %+v, renewal %q", v.Next, v.Renewal)
	}
	if ids := aboutCertificate(incidentsOf(t, s, t.Context(), everybody), "0"); len(ids) != 0 {
		t.Fatalf("an approval that is due in months: %v", ids)
	}
	// The alert is still open, but nothing waits for it any more.
	raise(t, s, "certificate", "0", "approval_due", nil)
	for name, change := range map[string]string{
		"paused": `UPDATE certificates SET paused=%d WHERE id='0'`,
		"given":  `UPDATE certificates SET environment=iif(%d,'lab','production') WHERE id='0'`,
	} {
		run(t, s, fmt.Sprintf(change, 1))
		if ids := aboutCertificate(incidentsOf(t, s, t.Context(), everybody), "0"); len(ids) != 0 {
			t.Errorf("%s: %v", name, ids)
		}
		if v := certificatesOf(t, s, t.Context(), everybody)["0"]; v.Status.Code == "act" {
			t.Errorf("%s: still waits for a person", name)
		}
		run(t, s, fmt.Sprintf(change, 0))
	}
}

// By which rule a certificate renews does not change while something runs.
func TestTheRenewalRuleIsNotWhatRunsNow(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	rule := func(want string) {
		t.Helper()
		if v := certificatesOf(t, s, t.Context(), everybody)["0"]; v.Renewal != want {
			t.Errorf("renewal %q, want %q; next %+v", v.Renewal, want, v.Next)
		}
	}
	rule("by_hand")
	run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('running','deploy','running','deployment','0','running',0,0,0)`)
	if v := certificatesOf(t, s, t.Context(), everybody)["0"]; v.Next.Kind != "running" {
		t.Fatalf("next %+v", v.Next)
	}
	rule("by_hand")
	automatic(t, s)
	rule("renew")
	run(t, s, `UPDATE certificates SET environment='production' WHERE id='0'`)
	rule("approve")
	run(t, s, `UPDATE certificates SET environment='lab',paused=1 WHERE id='0'`)
	rule("paused")
	run(t, s, `UPDATE certificates SET paused=0 WHERE id='0'`)
	// The environments no longer allow this CA, and the scheduler passes it over without an alert.
	run(t, s, `UPDATE ca_profiles SET environment='staging'`)
	rule("none")
	run(t, s, `UPDATE jobs SET state='succeeded'`)
	if ids := aboutCertificate(incidentsOf(t, s, t.Context(), everybody), "0"); !slices.Equal(ids, []string{"certificate:0:no_renewal"}) {
		t.Errorf("a certificate that nothing renews: %v", ids)
	}
	run(t, s, `UPDATE ca_profiles SET environment='lab'`)
	run(t, s, `DELETE FROM deployment_bindings`)
	run(t, s, `DELETE FROM deployments`)
	run(t, s, `DELETE FROM versions WHERE certificate_id='0'`)
	rule("none")
	if ids := aboutCertificate(incidentsOf(t, s, t.Context(), everybody), "0"); !slices.Equal(ids, []string{"certificate:0:not_issued"}) {
		t.Errorf("a certificate without a version: %v", ids)
	}
}

// Until somebody has reviewed a restore, nothing renews, whatever was planned.
func TestARestoreComesFirstAndHoldsEveryRenewal(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	automatic(t, s)
	now := s.Service.Clock.Now()
	observe(t, s, "seen", "0", "0-0", "", time.Hour)
	run(t, s, `UPDATE versions SET not_after_ms=? WHERE id='0-0'`, store.Ms(now.Add(-day)))
	raise(t, s, "system", "restore", "restored", nil)
	team, member := inTeam(t.Context(), "a")
	for name, who := range map[string]struct {
		ctx  context.Context
		user store.User
	}{"administrator": {t.Context(), everybody}, "reader of one team": {team, member}} {
		rows := incidentsOf(t, s, who.ctx, who.user)
		if len(rows) < 2 || !strings.Contains(strings.ToLower(rows[0].Title+rows[0].Summary), "restore") || !rows[0].Urgent {
			t.Fatalf("%s: the first of %d rows is not the restore: %+v", name, len(rows), rows[0])
		}
		if name != "administrator" && (rows[0].Page != "" || len(rows[0].Alerts) > 0) {
			t.Errorf("%s: %+v", name, rows[0])
		}
		for id, v := range certificatesOf(t, s, who.ctx, who.user) {
			if v.Renewal != "on_hold" {
				t.Errorf("%s: certificate %s renews %q", name, id, v.Renewal)
			}
		}
	}
	// Without a certificate it is still the first thing to do.
	run(t, s, `UPDATE certificates SET archived=1,paused=1`)
	if rows := incidentsOf(t, s, t.Context(), everybody); len(rows) != 1 {
		t.Fatalf("%d rows without a certificate", len(rows))
	}
}

// What has no date must not wait behind a reminder with one.
func TestUrgentRowsComeBeforeDates(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	run(t, s, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,connection_id) VALUES('host','web-01.example.test','192.0.2.10','lab','f','active',0,'','3')`)
	run(t, s, `UPDATE versions SET not_after_ms=not_after_ms-? WHERE certificate_id='1'`, (70 * day).Milliseconds())
	raise(t, s, "certificate", "1", "expiring", nil)
	raise(t, s, "worker_host", "host", cause.HostIdentityExpired, nil)
	raise(t, s, "system", "storage", cause.DiskSpace, nil)
	raise(t, s, "certificate", "2", cause.LeakedKey, nil)
	raise(t, s, "consumer", "4", "delivery_window_invalid", nil)
	run(t, s, `DELETE FROM bindings WHERE id='4'`)
	var got []string
	for _, row := range incidentsOf(t, s, t.Context(), everybody) {
		got = append(got, fmt.Sprintf("%s %v", row.Alerts[0].Condition, row.Urgent))
	}
	last := len(got) - 2
	if len(got) != 5 || got[last] != "expiring false" || got[last+1] != "delivery_window_invalid false" {
		t.Fatalf("order: %v", got)
	}
}

// "Renewed and delivered" is about one version. The answer names it for each
// step, and it is the whole period, not the first page of it.
func TestFinishedJobsNameTheirVersion(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	now := s.Service.Clock.Now()
	run(t, s, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms) VALUES('order','0','issue-acme','ca','valid','',0,0)`)
	run(t, s, `UPDATE versions SET order_id='order' WHERE id='0-1'`)
	run(t, s, `UPDATE versions SET order_id='issue-own' WHERE id='1-1'`)
	add := func(id, kind, subjectType, subject string) {
		run(t, s, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES(?1,?2,?1,?3,?4,'succeeded',0,?5,?5)`, id, kind, subjectType, subject, store.Ms(now))
		run(t, s, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash) VALUES(?,'system','job.submitted','job',?,'ok','','')`, store.Ms(now), id)
	}
	add("issue-acme", "issue", "certificate", "0")
	add("issue-own", "issue", "certificate", "1")
	add("issue-lost", "issue", "certificate", "2")
	for i := range 250 {
		add(fmt.Sprintf("deploy-%03d", i), "deploy", "deployment", "0")
	}
	run(t, s, `UPDATE deployments SET version_id='0-0' WHERE id='0'`)
	period := "finished=automatic&since=" + now.Add(-day).Format(time.RFC3339)
	got, err := askList(t, s.listJobs, t.Context(), everybody, period)
	if err != nil || len(got.ids) != 253 || got.next != "" {
		t.Fatalf("%d jobs, next %q, %v", len(got.ids), got.next, err)
	}
	for _, j := range got.body["jobs"].([]jobView) {
		if want := map[string]string{"issue-acme": "0-1", "issue-own": "1-1", "issue-lost": ""}[j.ID]; j.Kind == "issue" && j.Result.VersionID != want || j.Kind == "deploy" && j.Result.VersionID != "0-0" {
			t.Errorf("%s is about version %q", j.ID, j.Result.VersionID)
		}
	}
	if got, err = askList(t, s.listJobs, t.Context(), everybody, period+"&limit=10"); err != nil || len(got.ids) != 10 || got.next == "" {
		t.Errorf("a page of ten: %d, next %q, %v", len(got.ids), got.next, err)
	}
	if _, err = askList(t, s.listJobs, t.Context(), everybody, "finished=automatic"); err == nil {
		t.Error("everything that ever finished is given without a period")
	}
}

// A certificate that VERNIMP replaces in time is not red in its last week, on
// no page. As soon as somebody has to act, it is.
func TestAPlannedRenewalIsNotRedInTheLastWeek(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	s := servedServer(t)
	automatic(t, s)
	now := s.Service.Clock.Now()
	run(t, s, `UPDATE deployments SET state='succeeded',failure_code=''`)
	run(t, s, `UPDATE certificates SET environment='lab'`)
	run(t, s, `UPDATE versions SET not_before_ms=?,not_after_ms=? WHERE certificate_id='0'`, store.Ms(now), store.Ms(now.Add(6*day)))
	observe(t, s, "seen", "new", "0-1", "", 0)
	run(t, s, `UPDATE observations SET chain_result='trusted',name_match=1`)
	is := func(step string, want statusView) {
		t.Helper()
		v, system := certificatesOf(t, s, t.Context(), everybody)["0"], systemsOf(t, s, t.Context(), everybody)["0"]
		if *v.Status != want || system.Status != want {
			t.Errorf("%s: certificate %+v (renews %v by %q), system %+v, want %+v", step, *v.Status, value(v.RenewalStartsAt), v.Renewal, system.Status, want)
		}
		if ids := aboutCertificate(incidentsOf(t, s, t.Context(), everybody), "0"); (len(ids) > 0) != (want.Level == levelRed) {
			t.Errorf("%s: the overview has %v", step, ids)
		}
	}
	is("it renews in time", statusView{levelGreen, "ok"})
	run(t, s, `UPDATE observations SET served_leaf_fp='0-0'`)
	is("an older version is served", statusView{levelRed, "ends_soon"})
	run(t, s, `UPDATE observations SET served_leaf_fp='0-1'`)
	s.Service.Clock.(*clock.Fake).Advance(5 * day)
	run(t, s, `UPDATE observations SET checked_ms=?`, store.Ms(now.Add(5*day)))
	is("its renewal is overdue", statusView{levelRed, "ends_soon"})
}

// The alert about a chain that cannot be verified and the certificate that
// clients can refuse for it are one fault, so they are one row.
func TestAChainThatClientsRefuseIsOneRow(t *testing.T) {
	t.Parallel()
	s := servedServer(t)
	automatic(t, s)
	run(t, s, `UPDATE deployments SET state='succeeded',failure_code=''`)
	observe(t, s, "seen", "new", "0-1", "", 0)
	run(t, s, `UPDATE observations SET chain_result='untrusted',name_match=1`)
	if ids := aboutCertificate(incidentsOf(t, s, t.Context(), everybody), "0"); !slices.Equal(ids, []string{"certificate:0:not_accepted"}) {
		t.Fatalf("without an alert: %v", ids)
	}
	raise(t, s, "consumer", "0", cause.ChainProblem+":0", nil)
	rows := incidentsOf(t, s, t.Context(), everybody)
	if len(rows) != 1 || len(rows[0].Alerts) != 1 || !slices.ContainsFunc(rows[0].Certificates, func(c incidentCertificate) bool { return c.ID == "0" }) {
		t.Fatalf("with its alert: %d rows, first %+v", len(rows), rows[0])
	}
}

// An alert that is only about a computer says nothing about the certificates
// that VERNIMP delivers to it. One that stops deliveries does.
func TestAComputersOwnMatterIsOfNoOtherCertificate(t *testing.T) {
	t.Parallel()
	s := factServer(t)
	s.Service.Workers = &workerchan.Channel{DB: s.Service.DB, Clock: s.Service.Clock}
	now := s.Service.Clock.Now()
	run(t, s, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,last_seen_ms,csr,connection_id) VALUES('host','web-01.example.test','192.0.2.10','lab','f','active',0,?,'','3')`, store.Ms(now))
	before := certificatesOf(t, s, t.Context(), everybody)["3"]
	found := now.Add(2 * day).UTC().Format(time.RFC3339)
	for _, c := range []struct {
		condition string
		evidence  map[string]any
		own       bool
		end       string
	}{
		{cause.UnmanagedExpiring + ":ab", map[string]any{"service": "IIS", "certificateName": "old.example.test", "expires_at": found, "ended": false}, true, found},
		{cause.UnmanagedExpiring + ":cd", nil, true, ""}, // from before the evidence was kept
		{cause.RenewalUnseen, map[string]any{"expires_at": found, "ended": false}, true, ""},
		{workerchan.TrustRootsCondition, nil, true, ""},
		{cause.AgentUpdateRetriesExhausted, nil, true, ""},
		{cause.AgentUpdateSlotStalled, nil, true, ""},
		{cause.HostIdentityReturned, nil, true, ""},
		{cause.HostSuspended, nil, false, *before.NotAfter},
		{workerchan.SilentCondition, nil, false, *before.NotAfter},
	} {
		t.Run(c.condition, func(t *testing.T) {
			raise(t, s, "worker_host", "host", c.condition, c.evidence)
			defer run(t, s, `DELETE FROM alerts`)
			rows := incidentsOf(t, s, t.Context(), everybody)
			i := slices.IndexFunc(rows, func(row *incidentView) bool { return len(row.Alerts) == 1 && row.Alerts[0].Condition == c.condition })
			if i < 0 {
				t.Fatalf("the Overview has no row for it: %+v", rows)
			}
			row := rows[i]
			if (len(row.Certificates) == 0) != c.own || !instant(row.FirstEnd).Equal(instant(&c.end)) || row.Level != levelAmber || len(row.Systems) != 1 || row.Systems[0].ID != "3" {
				t.Errorf("row: certificates %v, end %q, level %s, systems %v", row.Certificates, value(row.FirstEnd), row.Level, row.Systems)
			}
			_, body, err := s.getSystem(factCall(t.Context(), everybody, "3"))
			if err != nil {
				t.Fatal(err)
			}
			if v := body.(systemDetail); len(v.Incidents) != 1 || v.Incidents[0].ID != row.ID || v.Status.Code != "act" {
				t.Errorf("the page of the system: %+v, %+v", v.Incidents, v.Status)
			}
			after := certificatesOf(t, s, t.Context(), everybody)["3"]
			same := reflect.DeepEqual(after.Status, before.Status) && reflect.DeepEqual(after.Trouble, before.Trouble) && reflect.DeepEqual(after.Next, before.Next)
			if same != c.own {
				t.Errorf("the certificate: %+v, trouble %+v, next %+v, before %+v, %+v, %+v", after.Status, after.Trouble, after.Next, before.Status, before.Trouble, before.Next)
			}
		})
	}
}
