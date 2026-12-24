package httpapi

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// silentFleet adds n computers, of which the first `quiet` are silent. The
// first eight have the systems and certificates of the fixture.
func silentFleet(t testing.TB, n, quiet int) *Server {
	t.Helper()
	s := servedServer(t)
	s.Service.Workers = &workerchan.Channel{DB: s.Service.DB, Clock: s.Service.Clock}
	now := s.Service.Clock.Now()
	run(t, s, `WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<?-1)
		INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,last_seen_ms,csr,connection_id)
		SELECT 'host-'||i,printf('web-%04d.example.test',i),printf('192.0.2.%d',i%250+1),'lab','f'||i,'active',0,iif(i<?,?,?),'',iif(i<8,''||i,NULL) FROM n`,
		n, quiet, store.Ms(now.Add(-6*time.Minute)), store.Ms(now))
	run(t, s, `INSERT INTO alerts(id,object_type,object_id,condition,state,message,occurrences,opened_ms,updated_ms)
		SELECT 'silent-'||id,'worker_host',id,'host_silent','open','silent',1,?,? FROM worker_hosts WHERE last_seen_ms<?`, store.Ms(now), store.Ms(now), store.Ms(now))
	return s
}

func silentRows(rows []*incidentView) (out []*incidentView) {
	for _, row := range rows {
		if slices.ContainsFunc(row.Alerts, func(a incidentAlert) bool { return a.Condition == "host_silent" }) {
			out = append(out, row)
		}
	}
	return out
}

func TestSilentComputersAreOneRow(t *testing.T) {
	t.Parallel()
	for _, n := range []int{5, 300} {
		s := silentFleet(t, n, n)
		rows := silentRows(incidentsOf(t, s, t.Context(), everybody))
		if len(rows) != 1 {
			t.Fatalf("%d computers are %d rows", n, len(rows))
		}
		row := rows[0]
		if row.Title != fmt.Sprintf("%d computers do not contact VERNIMP", n) || len(row.Alerts) != n || len(row.Systems) != n ||
			row.Page != "settings/server/listeners?setting=worker_listen" || row.PageName != "server settings" || row.Cause.Code != "computers_silent" || row.Level != levelAmber ||
			!strings.Contains(row.Summary, "probably at this server") || instant(row.Since) != s.Service.Clock.Now().Add(-6*time.Minute).Truncate(time.Second) {
			t.Errorf("%d computers: %+v", n, row)
		}
		// The page and the list of a system speak of that system alone.
		v := systemsOf(t, s, t.Context(), everybody)["0"]
		if v.Incident == nil || len(v.Incident.Alerts) != 1 || v.Incident.Alerts[0].ObjectID != "host-0" || v.Incident.Title != "Agent does not contact VERNIMP" ||
			!strings.HasSuffix(v.Incident.Summary, fmt.Sprintf("%d more computers went silent at about the same time.", n-1)) {
			t.Errorf("one of %d: %+v", n, v.Incident)
		}
		viewer := silentRows(incidentsOf(t, s, t.Context(), store.User{ID: "reader", Role: string(authz.Viewer)}))
		if len(viewer) != 1 || !strings.HasPrefix(viewer[0].Page, "systems") || !strings.Contains(viewer[0].NextStep, "ask the server administrator") {
			t.Errorf("a viewer has %+v", viewer)
		}
	}
}

func TestThreeSilentComputersAreThreeRows(t *testing.T) {
	t.Parallel()
	s := silentFleet(t, 20, 3)
	rows := silentRows(incidentsOf(t, s, t.Context(), everybody))
	if len(rows) != 3 || strings.Contains(rows[0].Summary, "at about the same time") {
		t.Fatalf("%d rows, first %+v", len(rows), rows[0])
	}
}

// A computer that has been away for long is not part of today's outage.
func TestLongSilentComputersStayApart(t *testing.T) {
	t.Parallel()
	s := silentFleet(t, 20, 10)
	run(t, s, `UPDATE alerts SET opened_ms=opened_ms-86400000 WHERE object_id='host-9'`)
	rows := silentRows(incidentsOf(t, s, t.Context(), everybody))
	if len(rows) != 2 || len(rows[0].Alerts)+len(rows[1].Alerts) != 10 || max(len(rows[0].Alerts), len(rows[1].Alerts)) != 9 {
		t.Fatalf("%d rows", len(rows))
	}
}

// What a silent computer holds up keeps its own date and comes first.
func TestEndingCertificateIsNotLostInTheCrowd(t *testing.T) {
	t.Parallel()
	for _, soon := range []int{1, 3, 5} {
		s := silentFleet(t, 60, 40)
		clk := s.Service.Clock.(*clock.Fake)
		run(t, s, `UPDATE versions SET not_after_ms=?`, store.Ms(clk.Now().Add(60*24*time.Hour)))
		run(t, s, `UPDATE versions SET not_after_ms=? WHERE CAST(certificate_id AS INTEGER)<?`, store.Ms(clk.Now().Add(3*24*time.Hour)), soon)
		rows := silentRows(incidentsOf(t, s, t.Context(), everybody))
		alerts, red := 0, 0
		for _, row := range rows {
			alerts += len(row.Alerts)
			if row.Level == levelRed {
				red++
				if row.FirstEnd == nil {
					t.Errorf("%d: a red row has no date", soon)
				}
			}
		}
		want := soon + 1
		if soon > 3 {
			want = 2
		}
		last := rows[len(rows)-1]
		if alerts != 40 || len(rows) != want || red != want-1 || last.Level != levelAmber || !strings.Contains(last.Summary, "listed separately") {
			t.Errorf("%d end soon: %d rows, %d red, %d alerts, last %q", soon, len(rows), red, alerts, last.Summary)
		}
		if soon == 5 && rows[0].Title != "5 silent computers have a certificate that ends within a week" {
			t.Errorf("title %q", rows[0].Title)
		}
	}
}

// Members of a team get no alert of a computer and learn nothing of the crowd.
func TestSilentCrowdStaysOutOfTheTeam(t *testing.T) {
	t.Parallel()
	s := silentFleet(t, 40, 40)
	ctx, user := inTeam(t.Context(), "a")
	text := store.JSONString([]any{incidentsOf(t, s, ctx, user), systemsOf(t, s, ctx, user)})
	for _, hidden := range []string{"web-00", "computers do not contact", "more computers"} {
		if strings.Contains(text, hidden) {
			t.Errorf("a team reads %q", hidden)
		}
	}
}

func TestTwoThousandSilentComputersAnswerInTime(t *testing.T) {
	t.Parallel()
	s := silentFleet(t, 2000, 2000)
	if rows := silentRows(incidentsOf(t, s, t.Context(), everybody)); len(rows) != 1 || len(rows[0].Systems) != 2000 {
		t.Fatalf("%d rows", len(rows))
	}
}
