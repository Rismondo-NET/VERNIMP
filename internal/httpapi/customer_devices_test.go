package httpapi

import (
	"cmp"
	"context"
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/reports/customer"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var deviceName = regexp.MustCompile(`device-\d+`)

// customerFiles is a report with everything that leaves for the customer.
type customerFiles struct {
	*customer.Report
	page, table, mail string
	kinds             map[string]int // the rows of the CSV file
}

func customerReport(t testing.TB, s *Server, spec customer.Spec) customerFiles {
	t.Helper()
	now := s.Service.Clock.Now()
	spec.Language, spec.TimeZone, spec.Paper = cmp.Or(spec.Language, "en"), "UTC", "a4"
	r, err := customer.Build(t.Context(), s.Service.CustomerReportSource(now), customer.Definition{ID: "crp_test", Customer: "Harbor Example Ltd", Spec: spec},
		customer.Period{From: now.AddDate(0, 0, -30), To: now})
	if err != nil {
		t.Fatal(err)
	}
	out := customerFiles{Report: r, kinds: map[string]int{}}
	var page, table strings.Builder
	if err := r.WriteHTML(&page, customer.Layout{}); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteCSV(&table); err != nil {
		t.Fatal(err)
	}
	mail, err := r.Mail(false)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(table.String(), "\ufeff"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		out.kinds[row[0]]++
	}
	out.page, out.table, out.mail = page.String(), table.String(), mail.Subject+mail.Text+mail.HTML
	return out
}

func TestCustomerReportWithThousandsOfDevices(t *testing.T) {
	t.Parallel()
	const devices = 3000
	s := deviceServer(t, 52, devices)
	admin := store.User{ID: "admin", Role: string(authz.Admin)}
	counts := listed(t, s, t.Context(), admin, "category=services").Counts
	run(t, s, `UPDATE scep_requests SET report_state=CASE CAST(substr(certificate_id,4) AS INTEGER)%4 WHEN 0 THEN 'sent' WHEN 1 THEN 'pending' WHEN 2 THEN 'failed' ELSE '' END WHERE profile_id='phones'`)
	all := customerReport(t, s, customer.Spec{Scope: customer.ScopeAll, Annex: true})
	d := all.Devices
	if counts.Devices != devices || d.Total != devices || all.Total != counts.Services || all.Total+d.Total != counts.Total ||
		d.States["in_order"] != 2550 || d.States["ending"] != 180 || d.States["ended"] != 180 || d.States["waiting"] != 90 || sum(d.States) != devices {
		t.Fatalf("%d servers and devices %+v, the console counts %+v", all.Total, d, counts)
	}
	if d.Reports["sent"] != 250 || d.Reports["pending"] != 250 || d.Reports["failed"] != 250 || d.Reports[""] != 2250 {
		t.Errorf("the reports to Intune are %v", d.Reports)
	}
	for _, words := range []string{"3,000 certificates belong to clients and devices", `<td class="count">2,550</td><td>In order</td>`, `<td class="count">180</td><td>Ending soon</td>`,
		`<td class="count">180</td><td>Ended</td>`, `<td class="count">90</td><td>Waiting for us</td>`, "Reports to Intune: 250 accepted, 250 still to be sent, 250 failed.", "Check 360 clients and devices that did not renew."} {
		if !strings.Contains(all.page, words) {
			t.Errorf("the page lacks %q", words)
		}
	}
	// One request and one point for all of them, and not a line for each.
	if named := deviceName.FindString(all.page + all.mail); len(all.Asks) != 1 || len(all.Open) != 2 || named != "" || len(all.page) > 30_000 {
		t.Errorf("%d requests, %d points, %d bytes, the document names %q", len(all.Asks), len(all.Open), len(all.page), named)
	}
	if all.kinds["Client or device"] != devices || all.kinds["Certificate"] != all.Total {
		t.Errorf("the CSV file has %v", all.kinds)
	}
	t.Logf("%d services, %d devices %v: page %d bytes, mail %d, CSV %d", all.Total, d.Total, d.States, len(all.page), len(all.mail), len(all.table))

	// The customer with a few of them learns nothing about the others.
	run(t, s, `INSERT INTO teams(id,name) VALUES('team','Network'),('rival','Rival')`)
	run(t, s, `UPDATE certificates SET owner_team_id='rival'`)
	run(t, s, `UPDATE certificates SET owner_team_id='team' WHERE id IN ('dev00000','dev00001','dev00085','dev00097','l100')`)
	few := customerReport(t, s, customer.Spec{Scope: customer.ScopeTeam, TeamID: "team", Annex: true})
	d = few.Devices
	if few.Total != 1 || d.Total != 4 || d.States["in_order"] != 2 || d.States["ending"] != 1 || d.States["waiting"] != 1 || sum(d.Reports) != 4 ||
		few.kinds["Client or device"] != 4 || few.kinds["Certificate"] != 1 {
		t.Errorf("%d servers and devices %+v, CSV %v", few.Total, d, few.kinds)
	}
	for _, name := range deviceName.FindAllString(few.table, -1) {
		if !slices.Contains([]string{"device-0", "device-1", "device-85", "device-97"}, name) {
			t.Fatalf("the CSV file names %s of somebody else", name)
		}
	}
	if !strings.Contains(few.page, "this report covers 5.") || strings.Contains(few.page+few.mail, "3,0") {
		t.Error("the page of the team has other numbers")
	}
	for _, of := range []customerFiles{all, few} {
		for _, hidden := range []string{"Phones", "Laptops", "Switches", "switches", "Rival", "rival"} {
			if strings.Contains(of.page+of.table+of.mail, hidden) {
				t.Errorf("the customer reads %q", hidden)
			}
		}
	}
	// Who may see only some teams gets no customer report at all.
	s.AllowedHosts = []string{"console.invalid"}
	member := store.User{ID: "reader", Role: string(authz.Scoped), TeamGrants: []store.TeamGrant{{TeamID: "team", Access: authz.TeamRead}}}
	for _, path := range []string{"/api/v1/customer-reports", "/api/v1/customer-reports/own/report", "/api/v1/customer-reports/own/document?format=csv"} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(context.WithValue(t.Context(), mcpCallerKey{}, member), http.MethodGet, "https://console.invalid"+path, nil))
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s answers a team member with %d", path, rec.Code)
		}
	}
}
