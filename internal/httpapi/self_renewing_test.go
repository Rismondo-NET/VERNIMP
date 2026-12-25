package httpapi

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/metrics"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// app01Server has one computer. VERNIMP manages the certificate of its RDP listener,
// and a live check saw the right one there. `services` is what the inspection an
// hour ago found besides. The agent reported a minute ago.
func app01Server(t *testing.T, services ...workerchan.ServiceCertificates) *Server {
	t.Helper()
	s := calmServer(t)
	s.Service.Audit = s.Audit
	now := s.Service.Clock.Now()
	s.Service.Workers = &workerchan.Channel{DB: s.Service.DB, Clock: s.Service.Clock, Audit: s.Audit, Started: now.Add(-day)}
	run(t, s, `UPDATE bindings SET endpoints='[{"host":"app01.example.test","port":3389,"sni":""}]' WHERE id='0'`)
	run(t, s, `UPDATE deployment_bindings SET endpoints='[{"host":"app01.example.test","port":3389,"sni":""}]' WHERE deployment_id='0'`)
	if err := store.CreateObservation(t.Context(), s.db(), store.Observation{ID: "rdp", DeploymentID: "0", BindingID: "0", Host: "app01.example.test", Port: 3389, SNI: "app01.example.test",
		Checked: now.Add(-time.Hour), ServedLeafFP: "0-1", Expected: "0-1"}); err != nil {
		t.Fatal(err)
	}
	run(t, s, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,last_seen_ms,expires_ms,agent_version,csr,connection_id) VALUES('app01','app01.example.test','192.0.2.10','lab','f','active',0,?,?,'1.1.43','','0')`,
		store.Ms(now.Add(-time.Minute)), store.Ms(now.Add(90*day)))
	inspected(t, s, "one", "succeeded", services...)
	return s
}

func inspected(t *testing.T, s *Server, id, state string, services ...workerchan.ServiceCertificates) {
	t.Helper()
	at := store.Ms(s.Service.Clock.Now().Add(-time.Hour))
	result, err := json.Marshal(workerchan.InventoryResult{Certificates: []workerchan.Installed{}, Discovery: &workerchan.Discovery{Coverage: map[string]string{}, Uses: []workerchan.CertificateUse{}, Services: services}})
	if err != nil {
		t.Fatal(err)
	}
	run(t, s, `INSERT INTO jobs(id,kind,subject_type,subject_id,state,idempotency_key,next_run_ms,created_ms,updated_ms) VALUES(?1,?2,'worker_host','app01',?3,?1,0,?4,?4)`, id, workerchan.InspectionKind, state, at)
	run(t, s, `INSERT INTO worker_operations(id,call_key,host_id,job_id,operation,state,offered_ms) VALUES(?1,?1,'app01',?1,'{}','reported',?2)`, id, at)
	run(t, s, `INSERT INTO worker_observations(operation_id,host_id,job_id,observed_ms,kind,result) VALUES(?1,'app01',?1,?2,'inventory',?3)`, id, at, string(result))
	if err := s.Service.DB.Tx(t.Context(), func(tx *sql.Tx) error {
		return workerchan.KeepCertificatesInUse(t.Context(), tx, "app01")
	}); err != nil {
		t.Fatal(err)
	}
}

func service(name, place, letter string, end time.Time) workerchan.ServiceCertificates {
	return workerchan.ServiceCertificates{Service: name, State: "read", Uses: []workerchan.ServiceUseSeen{{Place: place, Fingerprint: strings.Repeat(letter, 64), NotAfter: &end}}}
}

// choose is what the console sends. The alerts follow at once, as with the next pass.
func choose(t *testing.T, s *Server, user store.User, body string) error {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/api/v1/certificates-elsewhere", strings.NewReader(body))
	_, _, err := s.setCertificatesElsewhere(&call{r: r, user: user})
	return err
}

// pass lets the warnings follow the inspections, through a choice about something else.
func pass(t *testing.T, s *Server) {
	t.Helper()
	for _, elsewhere := range []string{"true", "false"} {
		if err := choose(t, s, everybody, `{"covers":"service","value":"veeam","elsewhere":`+elsewhere+`}`); err != nil {
			t.Fatal(err)
		}
	}
}

// everywhere is what the system, the list, the Overview, the weekly mail and the
// metrics say about app01: its state, and how often it needs somebody.
func everywhere(t *testing.T, s *Server) (systemDetail, int) {
	t.Helper()
	_, body, err := s.getSystem(factCall(t.Context(), everybody, "0"))
	if err != nil {
		t.Fatal(err)
	}
	v, row := body.(systemDetail), systemsOf(t, s, t.Context(), everybody)["0"]
	if row.Status != v.Status || (row.Reason == nil) != (v.Reason == nil) || v.Reason != nil && *row.Reason != *v.Reason {
		t.Errorf("the list says %+v %+v, the page %+v %+v", row.Status, row.Reason, v.Status, v.Reason)
	}
	n := *mattersOf(t, s, factCall(t.Context(), everybody, "")).Count
	if mail := s.Overview(t.Context(), mailWindow(s)).Needs.Count; mail != n {
		t.Errorf("the Overview counts %d, the mail %d", n, mail)
	}
	scrape := &metrics.Service{DB: s.Service.DB, Clock: s.Service.Clock, Audit: s.Audit}
	token, err := scrape.Rotate(t.Context(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	r, w := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil), httptest.NewRecorder()
	r.Header.Set("Authorization", "Bearer "+string(token.Reveal()))
	scrape.ServeHTTP(w, r)
	if said := strings.Contains(w.Body.String(), "vernimp_open_alerts{"); w.Code != http.StatusOK || said != slices.ContainsFunc(v.Incidents, func(i *incidentView) bool { return len(i.Alerts) > 0 }) {
		t.Errorf("status %d, the metrics count open alerts: %v", w.Code, said)
	}
	if len(v.Incidents) > n {
		t.Errorf("the page has %d rows, the Overview %d", len(v.Incidents), n)
	}
	return v, n
}

// The certificate of the RDP listener is right and VERNIMP manages it. The connector
// renews its own, of which this agent cannot read which one is in use. Nothing is
// wrong with the computer, so nothing anywhere says so, until somebody watches the
// connector.
func TestACertificateRenewedByItsServiceIsNoMatter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		place, warning, reason string
	}{
		"cannot be seen": {"Connector identity", cause.RenewalUnseen, "Microsoft Entra private network connector: renewal cannot be seen"},
		"ended in use":   {"Connector certificate", cause.UnmanagedExpiring + ":" + strings.Repeat("a", 64), "Microsoft Entra private network connector: certificate has ended"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := app01Server(t, service("entra_connector", c.place, "a", now.Add(-20*day)))
			quiet := func(when string) {
				t.Helper()
				if v, n := everywhere(t, s); v.Status != (statusView{levelGreen, "ok"}) || v.Reason != nil || n != 0 {
					t.Errorf("%s: %+v, reason %+v, %d matters", when, v.Status, v.Reason, n)
				}
			}
			pass(t, s)
			quiet("without a choice")
			// The version before warned. The first pass after the update ends that.
			raise(t, s, "worker_host", "app01", c.warning, map[string]any{"expires_at": now.Add(-20 * day).Format(time.RFC3339), "ended": true})
			if _, n := everywhere(t, s); n != 1 {
				t.Fatalf("the old warning is counted %d times", n)
			}
			pass(t, s)
			quiet("after the update")
			for _, where := range []string{`"hostId":"app01",`, ``} {
				if err := choose(t, s, everybody, `{`+where+`"covers":"service","value":"entra_connector","elsewhere":false}`); err != nil {
					t.Fatal(err)
				}
				if v, n := everywhere(t, s); v.Status != (statusView{levelAmber, "act"}) || v.Reason == nil || v.Reason.Text != c.reason || n != 1 {
					t.Errorf("watched: %+v, %+v, %d matters", v.Status, v.Reason, n)
				}
				if err := choose(t, s, everybody, `{`+where+`"covers":"service","value":"entra_connector","elsewhere":true}`); err != nil {
					t.Fatal(err)
				}
				quiet("not watched any more")
			}
		})
	}
}

// Everything that somebody has to renew warns as before, and the state names it.
func TestOtherCertificatesOnTheSameComputerStillWarn(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s := app01Server(t, service("entra_connector", "Connector identity", "a", now.Add(-20*day)), service("sql_server", "MSSQLSERVER", "b", now.Add(5*day)))
	pass(t, s)
	if v, n := everywhere(t, s); v.Status != (statusView{levelAmber, "act"}) || v.Reason == nil || v.Reason.Text != "SQL Server: certificate ends soon" || n != 1 {
		t.Errorf("SQL Server: %+v, %+v, %d matters", v.Status, v.Reason, n)
	}
	// Also where nobody knows what a place serves now: that is not the reason.
	run(t, s, `UPDATE observations SET checked_ms=?`, store.Ms(now.Add(-40*day)))
	if v, _ := everywhere(t, s); v.Status.Code != "act" || v.Reason == nil || v.Reason.Text != "SQL Server: certificate ends soon" {
		t.Errorf("SQL Server beside an old check: %+v, %+v", v.Status, v.Reason)
	}
	// The certificate that VERNIMP manages: another one is served, and the right one has ended.
	run(t, s, `UPDATE alerts SET state='closed'`)
	run(t, s, `UPDATE observations SET checked_ms=?,served_leaf_fp='other'`, store.Ms(now.Add(-time.Hour)))
	if v, _ := everywhere(t, s); v.Status != (statusView{levelAmber, "not_right"}) {
		t.Errorf("another certificate at the RDP listener: %+v", v.Status)
	}
	run(t, s, `UPDATE observations SET served_leaf_fp='0-1'`)
	run(t, s, `UPDATE versions SET not_after_ms=? WHERE certificate_id='0'`, store.Ms(now.Add(-time.Hour)))
	if v, n := everywhere(t, s); v.Status != (statusView{levelRed, "ended"}) || n == 0 {
		t.Errorf("an ended certificate at the RDP listener: %+v, %d matters", v.Status, n)
	}
}

// hostAnswer is what the page of a computer reads.
type hostAnswer struct {
	SelfRenewing []struct {
		Service, Name, State string
		Watched, Warns       bool
		BlockedBy            []certificateElsewhereView
		Last                 *struct {
			Fingerprint, NotAfter string
			SeenAt                *time.Time
			Leftover              bool
		}
	}
	CertificateStates []struct{ State string }
}

// What was found stays visible, with what is not known about it. An inspection
// that could not read everything neither removes nor confirms an entry.
func TestTheComputerShowsWhatRenewsItself(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s := app01Server(t, service("entra_connector", "Connector certificate", "a", now.Add(100*day)))
	host := func(user store.User) (out hostAnswer) {
		t.Helper()
		_, body, err := s.workerHost(factCall(t.Context(), user, "app01"))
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
		return out
	}
	viewer := store.User{ID: "u", Role: string(authz.Viewer)}
	if got := host(viewer); len(got.SelfRenewing) != 1 || got.SelfRenewing[0].State != "read" || got.SelfRenewing[0].Watched || got.SelfRenewing[0].Last == nil || len(got.CertificateStates) != 1 || got.CertificateStates[0].State != "renews_itself" {
		t.Fatalf("a viewer reads %+v", got)
	}
	first := s.Service.Clock.Now().Add(-time.Hour)
	run(t, s, `UPDATE worker_observations SET observed_ms=observed_ms-?`, (24 * time.Hour).Milliseconds())
	inspected(t, s, "two", "failed", workerchan.ServiceCertificates{Service: "entra_connector", State: "unavailable"})
	if got := host(viewer).SelfRenewing; len(got) != 1 || got[0].State != "unsure" || got[0].Last == nil || got[0].Last.Fingerprint != strings.Repeat("a", 64) || got[0].Last.SeenAt == nil || got[0].Last.SeenAt.After(first) {
		t.Fatalf("after an inspection that could not read it: %+v", got)
	}
	// An inspection without any services proves nothing, so the entry and its choice stay.
	run(t, s, `UPDATE worker_observations SET observed_ms=observed_ms-?`, (24 * time.Hour).Milliseconds())
	inspected(t, s, "nothing", "succeeded")
	if err := choose(t, s, everybody, `{"covers":"certificate","value":"`+strings.Repeat("a", 64)+`","elsewhere":true}`); err != nil {
		t.Fatal(err)
	}
	if err := choose(t, s, everybody, `{"hostId":"app01","covers":"service","value":"entra_connector","elsewhere":false}`); err != nil {
		t.Fatal(err)
	}
	if got := host(viewer).SelfRenewing; len(got) != 1 || got[0].State != "unsure" || got[0].Last == nil || got[0].Last.Leftover || !got[0].Watched || got[0].Warns || len(got[0].BlockedBy) != 1 || got[0].BlockedBy[0].Covers != store.CoversCertificate {
		t.Fatalf("after an inspection that says nothing about services: %+v", got)
	}
	inspected(t, s, "three", "succeeded", workerchan.ServiceCertificates{Service: "entra_connector", State: "absent"})
	if got := host(viewer); len(got.SelfRenewing) != 0 || len(got.CertificateStates) != 0 {
		t.Fatalf("after the connector was removed: %+v", got)
	}
}

// Only an administrator chooses. Everybody who reads sees the choice.
func TestWhoMayWatchAService(t *testing.T) {
	t.Parallel()
	s := app01Server(t)
	const watch = `{"covers":"service","value":"entra_connector","elsewhere":false}`
	for _, role := range []string{string(authz.Viewer), string(authz.Operator)} {
		if err := choose(t, s, store.User{ID: "u", Role: role}, watch); err == nil {
			t.Errorf("%s changed what VERNIMP warns about", role)
		}
	}
	list := func() (watched bool, services []selfRenewingView) {
		_, body, err := s.certificatesElsewhere(factCall(t.Context(), store.User{ID: "u", Role: string(authz.Viewer)}, ""))
		if err != nil {
			t.Fatal(err)
		}
		all := body.(map[string]any)
		return slices.ContainsFunc(all["choices"].([]certificateElsewhereView), func(c certificateElsewhereView) bool {
			return c.Watched && c.HostID == "" && c.Value == "entra_connector"
		}), all["selfRenewing"].([]selfRenewingView)
	}
	if watched, services := list(); watched || len(services) != 1 || services[0].Name != "Microsoft Entra private network connector" {
		t.Fatalf("before: %v, %+v", watched, services)
	}
	if err := choose(t, s, everybody, watch); err != nil {
		t.Fatal(err)
	}
	if watched, services := list(); !watched || len(services[0].QuietOn) != 0 {
		t.Errorf("the list after the choice: %v, %+v", watched, services)
	}
	// All computers but one, with the reason.
	if err := choose(t, s, everybody, `{"hostId":"app01","covers":"computer","value":"","elsewhere":true}`); err != nil {
		t.Fatal(err)
	}
	if _, services := list(); len(services[0].QuietOn) != 1 || services[0].QuietOn[0].Host != "app01.example.test" || len(services[0].QuietOn[0].BlockedBy) != 1 || services[0].QuietOn[0].BlockedBy[0].Covers != store.CoversComputer {
		t.Errorf("the computer that stays quiet: %+v", services)
	}
}
