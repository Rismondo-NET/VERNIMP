package customer

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func render(t *testing.T, r *Report) (html, table string) {
	t.Helper()
	var a, b bytes.Buffer
	if err := r.WriteHTML(&a, Layout{Style: "body{}"}); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteCSV(&b); err != nil {
		t.Fatal(err)
	}
	return a.String(), b.String()
}

func TestReportShowsOnlyTheCustomer(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.story()
	for _, scope := range []string{ScopeNames, ScopeTeam} {
		for _, language := range []string{"en", "de"} {
			d := f.definition(scope)
			d.Language = language
			html, table := render(t, f.build(d, "2026-11"))
			for _, out := range []string{html, table} {
				if !strings.Contains(out, "shop.harbor.example.test") {
					t.Fatalf("%s %s: the customer's own certificate is missing", scope, language)
				}
				// Provider labels, addresses, IDs, and the other customer.
				for _, leak := range []string{"internal label", "internal team", "internal device", "internal connection", "internal CA", "internal monitor", "internal message", "internal probe",
					"rival", "shared.", "192.0.2.", "dep_", "ver_", "ord_", "obs_", "b_shop", "dev_a", "mon_", "job_", "crp_", "team_a", "deploy_failed", "brand_new_condition", "approval"} {
					if strings.Contains(out, leak) {
						t.Errorf("%s %s: the report contains %q", scope, language, leak)
					}
				}
			}
		}
	}
	d := f.definition(ScopeNames)
	d.ShowTargets = true
	if html, table := render(t, f.build(d, "2026-11")); !strings.Contains(table, "internal device dev_a") || strings.Contains(html+table, "dev_b") {
		t.Error("server names must follow the setting and stay with their customer")
	}
	counts, err := Counts(t.Context(), f.db.SQL(), []Definition{d})
	if err != nil || counts[d.ID] != [2]int{5, 1} {
		t.Errorf("counts = %v, %v; want 5 matching and 1 with names of two customers", counts, err)
	}
}

func TestReportFacts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.story()
	r := f.build(f.definition(ScopeNames), "2026-11")
	var got []string
	for _, d := range r.Deliveries {
		got = append(got, d.Certificate.id+" "+d.Result)
	}
	if want := []string{"shop failed", "shop live", "vpn nocheck", "mail checkfailed"}; !slices.Equal(got, want) {
		t.Errorf("deliveries = %v, want %v", got, want)
	}
	got = nil
	for _, i := range r.Issues {
		got = append(got, i.Certificate.id+" "+i.Kind)
	}
	if want := []string{"shop renewed", "vpn first", "mail first", "legacy added"}; !slices.Equal(got, want) {
		t.Errorf("issues = %v, want %v", got, want)
	}
	got = nil
	for _, i := range r.Incidents {
		end := "open"
		if i.Closed != nil {
			end = i.Resolution
		}
		got = append(got, i.Subject+" "+i.Kind+" "+end)
	}
	if want := []string{"*.legacy.harbor.example.test issuance cleared", "shop.harbor.example.test delivery live", "mail.harbor.example.test serving open",
		"shop.harbor.example.test unreachable cleared", "vpn.harbor.example.test other ended"}; !slices.Equal(got, want) {
		t.Errorf("incidents = %q, want %q", got, want)
	}
	if !r.Incidents[0].Before || !r.Incidents[0].Opened.Equal(r.Period.From) {
		t.Error("an incident from before the period must say so")
	}
	got = nil
	for _, s := range r.Services {
		got = append(got, s.Name+" "+s.Result)
	}
	if want := []string{"mail.harbor.example.test unreachable", "shop.harbor.example.test expected", "status.harbor.example.test observed"}; !slices.Equal(got, want) {
		t.Errorf("services = %q, want %q", got, want)
	}
	got = nil
	for _, x := range r.Rows {
		days, _ := x.Spare()
		got = append(got, fmt.Sprintf("%s %s seen %t tried %t %d", x.Name, x.At.Format("2 Jan"), x.Seen, x.Tried != nil, days))
	}
	if want := []string{"shop.harbor.example.test 3 Nov seen true tried true 27"}; !slices.Equal(got, want) {
		t.Errorf("replacements = %q, want %q", got, want)
	}
	if len(r.Down)+len(r.Lapsed) != 0 || r.Total != 5 || r.New != 2 || r.Seen != 2 || r.Checkable != 6 {
		t.Errorf("down %d, lapsed %d, total %d, new %d, seen %d of %d", len(r.Down), len(r.Lapsed), r.Total, r.New, r.Seen, r.Checkable)
	}
	if len(r.Asks) != 1 || r.Asks[0].What != "Renew the certificate for api.harbor.example.test." || !r.Asks[0].By.Equal(day(12, 9, 9)) {
		t.Errorf("asked of the customer: %+v", r.Asks)
	}
	if len(r.Open) != 2 || r.Open[0].Subject != "*.legacy.harbor.example.test" || r.Open[1].Subject != "mail.harbor.example.test" {
		t.Errorf("open points: %+v", r.Open)
	}
	// The period decides what happened, not the state on the report's date.
	october := f.build(f.definition(ScopeNames), "2026-10")
	if len(october.Deliveries) != 0 || len(october.Issues) != 1 || len(october.Incidents) != 1 || len(october.Certificates) != 5 {
		t.Errorf("October = %d deliveries, %d issues, %d incidents, %d certificates", len(october.Deliveries), len(october.Issues), len(october.Incidents), len(october.Certificates))
	}
}

// A recorded step called verified is not a live check. Only a probe that saw
// this certificate is.
func TestConfirmedLiveNeedsAProbe(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.consumer("dev", "")
	f.certificate("c", "", "app.example.test")
	v := f.version("c", "ord_", day(11, 1, 1), day(12, 30, 1), "app.example.test")
	places := append(endpoint("192.0.2.1", "app.example.test"), endpoint("192.0.2.2", "app.example.test")...)
	f.binding("b", "dev", "c", places...)
	d := delivery{id: "d", version: v, consumer: "dev", certificate: "c", binding: "b", at: day(11, 2, 1), state: "succeeded", place: store.BindVerified, endpoints: places}
	f.deliver(d)
	f.clk.Set(day(12, 1, 1))
	check := func(want string) *Report {
		t.Helper()
		r := f.build(f.definition(ScopeAll), "2026-11")
		if got := r.Deliveries[0].Result; got != want {
			t.Fatalf("result = %s, want %s", got, want)
		}
		html, table := render(t, r)
		if confirmed := strings.Contains(html, "saw the new certificate") || strings.Contains(table, ",Confirmed live,"); confirmed != (want == "live") {
			t.Fatalf("the text %q does not match the result %s", "Confirmed live", want)
		}
		return r
	}
	check("unconfirmed")
	one := d
	one.endpoints = places[:1]
	f.probe(one, day(11, 2, 2), true, "")
	check("checkfailed")
	two := d
	two.endpoints = places[1:]
	f.probe(two, day(11, 2, 4), false, "")
	check("checkfailed")
	f.probe(two, day(11, 2, 5), true, "")
	if r := check("live"); !r.Deliveries[0].Checked.Equal(day(11, 2, 5)) {
		t.Errorf("confirmed at %v, want the check that completed all addresses", r.Deliveries[0].Checked)
	}
	// Facts recorded after the cut-off do not exist yet for the report.
	f.clk.StepBack(day(12, 1, 1).Sub(day(11, 2, 3)))
	check("checkfailed")
}

// Page 1 and the list of all certificates read the same fact, whether a
// delivery or a monitor saw the certificate.
func TestSeenLiveIsOneFact(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.consumer("dev", "")
	versions := map[string]string{}
	for _, id := range []string{"checked", "watched", "blind", "pending"} {
		name := id + ".example.test"
		f.certificate(id, "", name)
		f.version(id, "ord_", day(9, 1, 1), day(12, 5, 1), name)
		versions[id] = f.version(id, "ord_", day(11, 2, 1), day(12, 30, 1), name)
		var places []store.Endpoint
		if id == "checked" || id == "pending" {
			places = endpoint("192.0.2.1", name)
		}
		f.binding("b_"+id, "dev", id, places...)
		d := delivery{id: "d_" + id, version: versions[id], consumer: "dev", certificate: id, binding: "b_" + id, at: day(11, 2, 2), state: "succeeded", place: store.BindBound, endpoints: places}
		f.deliver(d)
		f.probe(d, day(11, 2, 3), true, "")
	}
	f.monitor("m", "watched", versions["watched"], "watched.example.test", day(11, 20, 3), "observed", day(12, 30, 1))
	// A newer version is still on its way: the one in use counts.
	next := f.version("pending", "ord_", day(11, 30, 1), day(12, 31, 1), "pending.example.test")
	f.deliver(delivery{id: "d_next", version: next, consumer: "dev", certificate: "pending", binding: "b_pending", at: day(11, 30, 2), state: "running", place: store.BindPlanned, endpoints: endpoint("192.0.2.1", "pending.example.test")})
	f.clk.Set(day(12, 1, 1))
	def := f.definition(ScopeAll)
	def.Annex = true
	r := f.build(def, "2026-11")
	if len(r.Rows) != 4 || r.Seen != 3 || r.Checkable != 4 {
		t.Fatalf("%d replacements, %d of %d seen", len(r.Rows), r.Seen, r.Checkable)
	}
	for _, x := range r.Rows {
		if x.Seen != (x.Certificate.LastLive != nil) || x.Seen == (x.Name == "blind.example.test") {
			t.Errorf("%s: page 1 says %t, the list %v", x.Name, x.Seen, x.Certificate.LastLive)
		}
	}
	var page strings.Builder
	if err := r.WriteHTML(&page, Layout{}); err != nil {
		t.Fatal(err)
	}
	if text := page.String(); strings.Count(text, ">not seen live<") != 1 || !strings.Contains(text, "except at blind.example.test") || !strings.Contains(text, "20 Nov 2026") || strings.Contains(text, "31 Dec 2026") {
		t.Errorf("the page contradicts its list:\n%s", text)
	}
}

func (f *fixture) chain(monitor, result string) {
	f.exec(`UPDATE monitor_observations SET facts=json_set(facts,'$.chainResult',?) WHERE endpoint_id=?`, result, monitor)
}

// A problem that changes the status must be named in the open points, once.
func TestServiceProblemsAreOpenPoints(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.certificate("shop", "", "shop.harbor.example.test")
	shop := f.version("shop", "ord_", day(9, 1, 9), day(12, 1, 9).AddDate(0, 3, 0), "shop.harbor.example.test")
	f.monitor("mon_shop", "shop", shop, "shop.harbor.example.test", day(11, 30, 6), "observed", day(12, 1, 9).AddDate(0, 3, 0))
	f.monitor("mon_loose", "", "", "status.harbor.example.test", day(11, 30, 6), "observed", day(12, 1, 9).AddDate(0, 3, 0))
	f.clk.Set(day(12, 1, 7))
	check := func(want ...string) {
		t.Helper()
		r := f.build(f.definition(ScopeNames), "2026-11")
		var got []string
		for _, p := range r.ForProvider() {
			got = append(got, p.Subject+": "+p.Text)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("points %q, want %q", got, want)
		}
		if html, _ := render(t, r); strings.Contains(html, "What we still have to finish") != (len(want) > 0) {
			t.Fatal("the document and its open points differ")
		}
	}
	check()
	f.chain("mon_loose", "untrusted")
	f.chain("mon_shop", "incomplete")
	check("shop.harbor.example.test: Expected certificate in use, chain incomplete or not trusted (last check on 30 Nov 2026)",
		"status.harbor.example.test: Reachable, certificate chain incomplete or not trusted (last check on 30 Nov 2026)")
	f.chain("mon_loose", "trusted")
	f.exec(`UPDATE monitor_observations SET fingerprint='other' WHERE endpoint_id='mon_shop'`)
	check("shop.harbor.example.test: Different certificate in use (last check on 30 Nov 2026)")
	f.exec(`UPDATE monitor_observations SET status='needs_attention' WHERE endpoint_id='mon_shop'`)
	// VERNIMP did not ask a system that its network list blocks. That is no fault of the service.
	f.exec(`UPDATE monitor_observations SET cause_code='monitor_address_refused' WHERE endpoint_id='mon_shop'`)
	f.alert("monitored_endpoint", "mon_shop", "monitor_address_refused", day(11, 30, 7), day(12, 1, 7), "")
	check()
	if r := f.build(f.definition(ScopeNames), "2026-11"); len(r.Incidents) != 0 || slices.ContainsFunc(r.Services, func(s Service) bool { return s.id == "mon_shop" && (s.Result != "unknown" || s.Checked != nil) }) {
		t.Errorf("a refused check is reported as a fault: %+v %+v", r.Incidents, r.Services)
	}
	f.exec(`UPDATE monitor_observations SET cause_code='device_unreachable' WHERE endpoint_id='mon_shop'`)
	f.alert("monitored_endpoint", "mon_shop", "device_unreachable", day(12, 1, 8), time.Time{}, "")
	f.clk.Set(day(12, 1, 9))
	r := f.build(f.definition(ScopeNames), "2026-12")
	if points := r.ForProvider(); len(points) != 1 || !strings.Contains(points[0].Text, "since 1 Dec 2026") {
		t.Errorf("an open incident is repeated or missing: %v", points)
	}
}

// Nobody entered these host names, and the certificate does not reveal them.
func TestWildcardHidesHostNames(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.consumer("dev", "")
	f.certificate("wild", "", "*.corp.harbor.example.test", "www.corp.harbor.example.test")
	v := f.version("wild", "ord_", day(11, 2, 1), day(12, 30, 1), "*.corp.harbor.example.test", "www.corp.harbor.example.test")
	places := append(endpoint("192.0.2.1", "fw01-mgmt.corp.harbor.example.test"), endpoint("fw02-mgmt.corp.harbor.example.test", "")...)
	places = append(places, endpoint("192.0.2.1", "www.corp.harbor.example.test")...)
	f.binding("b", "dev", "wild", places...)
	f.deliver(delivery{id: "d", version: v, consumer: "dev", certificate: "wild", binding: "b", at: day(11, 2, 2), state: "succeeded", place: store.BindBound, endpoints: places})
	f.monitor("mon_1", "wild", v, "fw03-mgmt.corp.harbor.example.test", day(11, 30, 6), "observed", day(12, 30, 1))
	f.monitor("mon_2", "", "", "fw04-mgmt.corp.harbor.example.test", day(11, 30, 6), "observed", day(12, 30, 1))
	f.exec(`UPDATE monitor_observations SET facts=json_set(facts,'$.names',json('["*.corp.harbor.example.test"]')) WHERE endpoint_id='mon_2'`)
	f.monitor("mon_3", "", "", "fw05-mgmt.corp.harbor.example.test", day(11, 30, 6), "needs_attention", time.Time{})
	f.alert("monitored_endpoint", "mon_1", "device_unreachable", day(11, 22, 3), day(11, 22, 4), "")
	f.clk.Set(day(12, 1, 7))
	r := f.build(f.definition(ScopeNames), "2026-11")
	html, table := render(t, r)
	if strings.Contains(html+table, "-mgmt") {
		t.Error("the report names a host that only a wildcard covers")
	}
	if got := r.Deliveries[0].Places; !slices.Equal(got, []string{"*.corp.harbor.example.test", "www.corp.harbor.example.test"}) || len(r.Services) != 3 || len(r.Incidents) != 1 {
		t.Errorf("places %q, %d services, %d incidents", got, len(r.Services), len(r.Incidents))
	}
}

// A client that renews a 10-day certificate itself does nothing wrong.
func TestShortLivedClientCertificates(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.certificate("client", "", "api.harbor.example.test")
	f.version("client", "ord_", day(11, 20, 9), day(11, 30, 9), "api.harbor.example.test")
	f.exec(`INSERT INTO csr_enrollments(certificate_id,source,csr_der) VALUES('client','csr',x'00')`)
	for at, want := range map[int]int{21: 0, 26: 0, 28: 1} {
		f.clk.Set(day(11, 20, 9))
		f.clk.Advance(day(11, at, 9).Sub(f.clk.Now()))
		if got := f.build(f.definition(ScopeNames), "2026-11").Asks; len(got) != want {
			t.Errorf("on day %d the customer is asked %v", at, got)
		}
	}
}

// Only a period in which a deleted version can have been issued has numbers
// that can be too low.
func TestNumbersAfterRetention(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.certificate("c", "", "app.harbor.example.test")
	for month := time.September; month < time.December; month++ {
		v := f.version("c", "ord_", day(month, 5, 1), day(month, 5, 1).AddDate(0, 2, 0), "app.harbor.example.test")
		f.exec(`UPDATE versions SET deleted_before=? WHERE id=?`, int(month)/10, v) // the one between September and October is gone
	}
	f.clk.Set(day(12, 1, 1))
	for period, want := range map[string]bool{"2026-09": true, "2026-10": true, "2026-11": false} {
		r := f.build(f.definition(ScopeNames), period)
		if got := r.Incomplete; got != want || len(r.Issues) != 1 {
			t.Errorf("%s: reservation %v with %d issues, want %v", period, got, len(r.Issues), want)
		}
	}
}

// The team at the time must be recorded. Otherwise the report says that it
// leaves something out.
func TestUnprovenOwnership(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.story() // certificates exist from September, records from 20 October
	names, team := f.build(f.definition(ScopeNames), "2026-10"), f.build(f.definition(ScopeTeam), "2026-10")
	html, _ := render(t, team)
	if len(names.Issues) != 1 || len(team.Issues) != 0 || team.Unproven != 5 || !strings.Contains(html, "As far as we recorded") {
		t.Errorf("%d issues by name, %d by team, %d unproven", len(names.Issues), len(team.Issues), team.Unproven)
	}
	// A record that contradicts the present team proves nothing after it.
	f.tx(func(tx *sql.Tx) error {
		return f.audit.AppendTx(t.Context(), tx, audit.Event{Actor: "test", Action: "certificate.owner_team_changed", ObjectType: "certificate", ObjectID: "rival", Detail: map[string]any{"from": "team_b", "to": "team_a"}})
	})
	f.clk.Set(day(12, 2, 7))
	r := f.build(f.definition(ScopeTeam), "2026-12")
	if html, table := render(t, r); r.Unproven != 1 || strings.Contains(html+table, "rival") {
		t.Errorf("%d unproven", r.Unproven)
	}
}

func TestIncidentOfABindingNamesItsResolution(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.consumer("dev", "")
	f.certificate("c", "", "app.harbor.example.test")
	f.binding("b", "dev", "c", endpoint("192.0.2.1", "app.harbor.example.test")...)
	f.alert("consumer", "dev", "live_expiring:b", day(11, 2, 1), day(11, 4, 1), "")
	f.version("c", "ord_", day(11, 3, 1), day(12, 30, 1), "app.harbor.example.test")
	r := f.build(f.definition(ScopeNames), "2026-11")
	if len(r.Incidents) != 1 || r.Incidents[0].Subject != "app.harbor.example.test" || r.Incidents[0].Resolution != "issued" {
		t.Errorf("incidents = %+v", r.Incidents)
	}
}

func TestReportStopsWithoutItsTeam(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.story()
	d := f.definition(ScopeTeam)
	d.TeamID = "team_gone"
	p, err := d.ParsePeriod("2026-11", "", "", f.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if r, err := Build(t.Context(), f.source(), d, p); !errors.Is(err, ErrTeamMissing) || r != nil {
		t.Fatalf("Build = %v, %v; want %v", r, err, ErrTeamMissing)
	}
}

func TestEmptyReport(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.clk.Set(day(12, 1, 1))
	d := f.definition(ScopeNames)
	r := f.build(d, "2026-12")
	html, _ := render(t, r)
	if !strings.Contains(html, "No certificate is assigned to this report.") || strings.Contains(html, "in order") || strings.Contains(html, "<svg") {
		t.Error("an empty report must say so and must not look healthy")
	}
}

func TestPeriods(t *testing.T) {
	t.Parallel()
	now := day(12, 1, 7)
	s := Spec{TimeZone: "Europe/Vienna"}
	for _, tc := range []struct{ period, from, to, start, end string }{
		{"2026-10", "", "", "2026-09-30T22:00:00Z", "2026-10-31T23:00:00Z"},
		{"2026-Q4", "", "", "2026-09-30T22:00:00Z", "2026-12-31T23:00:00Z"},
		{"", "2026-11-02", "2026-11-02", "2026-11-01T23:00:00Z", "2026-11-02T23:00:00Z"},
	} {
		p, err := s.ParsePeriod(tc.period, tc.from, tc.to, now)
		if err != nil || p.From.UTC().Format(time.RFC3339) != tc.start || p.To.UTC().Format(time.RFC3339) != tc.end {
			t.Errorf("%v = %v to %v, %v", tc, p.From.UTC(), p.To.UTC(), err)
		}
	}
	// Havana skips the first hour of 8 March 2026.
	p, err := Spec{TimeZone: "America/Havana"}.ParsePeriod("", "2026-03-08", "2026-03-08", now)
	if err != nil || p.From.Format(time.DateTime) != "2026-03-08 01:00:00" || p.To.Format(time.DateTime) != "2026-03-09 00:00:00" {
		t.Errorf("Havana = %v to %v, %v", p.From, p.To, err)
	}
	for _, bad := range [][3]string{{"2026-13"}, {"2026-Q5"}, {"2026-Q0"}, {"2027-01"}, {""}, {"2026-11", "2026-11-01", "2026-11-02"}, {"", "2026-11-03", "2026-11-02"}, {"", "2025-11-01", "2026-11-30"}, {"", "2026-11-01", ""}} {
		if _, err := s.ParsePeriod(bad[0], bad[1], bad[2], now); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: err = %v", bad, err)
		}
	}
}

func TestDefinitionsAndProvider(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	good := Definition{Customer: "  Harbor Example Ltd ", Spec: Spec{Scope: ScopeNames, Domains: []string{"*.Harbor.example.test", "harbor.example.test."}, Language: "de", TimeZone: "UTC"}}
	save := func(d Definition) (out Definition, err error) {
		err = f.db.Tx(t.Context(), func(tx *sql.Tx) error { out, err = Save(t.Context(), tx, d, f.clk.Now()); return err })
		return out, err
	}
	d, err := save(good)
	if err != nil || d.Customer != "Harbor Example Ltd" || !slices.Equal(d.Domains, []string{"harbor.example.test"}) {
		t.Fatalf("saved %+v, %v", d, err)
	}
	if got, err := Get(t.Context(), f.db.SQL(), d.ID); err != nil || got.Customer != d.Customer || got.Revision != 1 || got.Language != "de" {
		t.Fatalf("read %+v, %v", got, err)
	}
	stale := d
	if _, err := save(d); err != nil {
		t.Fatal(err)
	}
	if _, err := save(stale); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale revision: %v", err)
	}
	for name, change := range map[string]func(*Definition){
		"no customer": func(d *Definition) { d.Customer = " " }, "two lines": func(d *Definition) { d.Customer = "a\nb" }, "reversed text": func(d *Definition) { d.Customer = "a\u202eb" },
		"no scope": func(d *Definition) { d.Scope = "" }, "no domain": func(d *Definition) { d.Domains = nil }, "bad domain": func(d *Definition) { d.Domains = []string{"https://harbor.example.test"} },
		"top level": func(d *Definition) { d.Domains = []string{"test"} }, "unknown team": func(d *Definition) { d.Scope, d.TeamID = ScopeTeam, "team_x" },
		"language": func(d *Definition) { d.Language = "fr" }, "host zone": func(d *Definition) { d.TimeZone = "Local" }, "zone": func(d *Definition) { d.TimeZone = "Mars/Base" },
		"paper": func(d *Definition) { d.Paper = "a5" },
	} {
		bad := good
		change(&bad)
		if _, err := save(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	provider := func(p Provider, logo *string) (out Provider, err error) {
		err = f.db.Tx(t.Context(), func(tx *sql.Tx) error { out, err = SaveProvider(t.Context(), tx, p, logo); return err })
		return out, err
	}
	svg := base64.StdEncoding.EncodeToString([]byte(`<svg viewBox="0 0 2 2"><path d="M0 0h2"/></svg>`))
	p, err := provider(Provider{Name: "Example Services", Email: "desk@provider.example.test", Website: "https://provider.example.test"}, &svg)
	if err != nil || p.LogoType != "image/svg+xml" {
		t.Fatalf("provider %+v, %v", p, err)
	}
	if p, err = provider(p, nil); err != nil || p.Logo == "" || p.Revision != 2 {
		t.Errorf("a save without an upload must keep the logo: %+v, %v", p, err)
	}
	if _, err := provider(Provider{Revision: 1, Name: "x"}, nil); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale provider: %v", err)
	}
	for _, bad := range []Provider{{}, {Name: "x", Email: "Name <a@example.test>"}, {Name: "x", Website: "javascript:alert(1)"}, {Name: "x", Website: "http://example.test"}} {
		bad.Revision = 2
		if _, err := provider(bad, nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: err = %v", bad, err)
		}
	}
	none := ""
	if p, err = provider(p, &none); err != nil || p.Logo != "" || p.LogoType != "" {
		t.Errorf("removing the logo: %+v, %v", p, err)
	}
	if err := f.db.Tx(t.Context(), func(tx *sql.Tx) error { return Delete(t.Context(), tx, d.ID) }); err != nil {
		t.Fatal(err)
	}
	if _, err := Get(t.Context(), f.db.SQL(), d.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("after deletion: %v", err)
	}
}

func TestLogo(t *testing.T) {
	t.Parallel()
	encode := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	picture := image.NewNRGBA(image.Rect(0, 0, 40, 20))
	picture.Set(1, 1, color.White)
	var asPNG, asJPEG, wide bytes.Buffer
	if err := errors.Join(png.Encode(&asPNG, picture), jpeg.Encode(&asJPEG, picture, nil), png.Encode(&wide, image.NewGray(image.Rect(0, 0, logoMaxWidth+1, 1)))); err != nil {
		t.Fatal(err)
	}
	hidden := append(slices.Clone(asPNG.Bytes()), "<script>alert(1)</script>"...)
	for _, in := range [][]byte{asPNG.Bytes(), asJPEG.Bytes(), hidden} {
		kind, out, err := cleanLogo(encode(in))
		raw, _ := base64.StdEncoding.DecodeString(out)
		if err != nil || kind != "image/png" || bytes.Contains(raw, []byte("script")) {
			t.Errorf("raster logo = %s, %v", kind, err)
		}
	}
	kind, out, err := cleanLogo(encode([]byte(`<?xml version="1.0"?><!-- made with an editor --><svg xmlns="http://www.w3.org/2000/svg" xmlns:e="urn:editor" width="100px" height="40" e:tool="x">
		<metadata><script>alert(1)</script></metadata><e:view/><defs><linearGradient id="a"><stop offset="0" style="stop-color:#123456;-x:y"/></linearGradient></defs>
		<title>A &amp; B</title><path class="k" d="M0 0h10" style="fill:url(#a);stroke-width:2"/></svg>`)))
	raw, _ := base64.StdEncoding.DecodeString(out)
	want := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 40"><defs><linearGradient id="logo-a"><stop offset="0" stop-color="#123456"></stop></linearGradient></defs><title>A &amp; B</title><path d="M0 0h10" fill="url(#logo-a)" stroke-width="2"></path></svg>`
	if err != nil || kind != "image/svg+xml" || string(raw) != want {
		t.Errorf("SVG = %s, %v\n%s", kind, err, raw)
	}
	shape := func(inner string) string { return `<svg viewBox="0 0 1 1"><path d="M0 0"/>` + inner + `</svg>` }
	for name, in := range map[string]string{
		"script": shape(`<script>alert(1)</script>`), "handler": `<svg viewBox="0 0 1 1" onload="alert(1)"><path d="M0 0"/></svg>`, "link": shape(`<a href="https://example.test"><path d="M0 0"/></a>`),
		"image": shape(`<image href="https://example.test/x.png"/>`), "foreign object": shape(`<foreignObject/>`), "style element": shape(`<style>@import "x"</style>`), "use": shape(`<use href="#a"/>`),
		"remote paint": shape(`<path d="M0 0" fill="url(https://example.test/a)"/>`), "remote style": shape(`<path d="M0 0" style="fill:URL(//example.test)"/>`), "animation": shape(`<animate/>`),
		"entities": `<!DOCTYPE svg [<!ENTITY a "b">]><svg viewBox="0 0 1 1"><path d="M0 0"/></svg>`, "no size": `<svg><path d="M0 0"/></svg>`, "nothing drawn": `<svg viewBox="0 0 1 1"/>`,
		"two roots": shape("") + shape(""), "other root": `<html><path d="M0 0"/></html>`, "cut off": `<svg viewBox="0 0 1 1"><path d="M0 0"/>`, "text": "hello", "deep": strings.Repeat("<g>", 40),
	} {
		if kind, _, err := cleanLogo(encode([]byte(in))); !errors.Is(err, ErrInvalid) || kind != "" {
			t.Errorf("%s: %s, %v", name, kind, err)
		}
	}
	for name, in := range map[string]string{"wide": encode(wide.Bytes()), "large": encode(make([]byte, logoUploadLimit+1)), "not base64": "%%%", "damaged": encode(asPNG.Bytes()[:40])} {
		if _, _, err := cleanLogo(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTextsAreComplete(t *testing.T) {
	t.Parallel()
	verbs := regexp.MustCompile(`%[sd]`)
	for key, english := range texts["en"] {
		german, ok := texts["de"][key]
		a, b := verbs.FindAllString(english, -1), verbs.FindAllString(german, -1)
		if !ok || !slices.Equal(a, b) {
			t.Errorf("%s: %q and %q", key, english, german)
		}
	}
	if len(texts["en"]) != len(texts["de"]) {
		t.Errorf("%d English and %d German texts", len(texts["en"]), len(texts["de"]))
	}
	// Results are looked up by name, so every one needs a text.
	r := &Report{Definition: Definition{Spec: Spec{Language: "en"}}}
	for prefix, names := range map[string]string{
		"delivery.": "live nocheck checkfailed failed restored stopped progress unconfirmed",
		"service.":  "expected expectedchain observed chain expired different name unreachable unknown before joined",
		"incident.": "issuance expiring expired delivery serving chain name unreachable weak leaked revoked shown other",
		"resolved.": "live delivered restored issued cleared ended open moved lost repaired", "next.": "planned due late client paused manual held unplanned revoked issue",
		"do.": "paused manual held unplanned late service missing revoked expired failed unconfirmed incident", "cert.": "valid attention expired missing", "issue.": "renewed first added",
	} {
		for name := range strings.FieldsSeq(names) {
			r.T(prefix + name)
		}
	}
}

func TestScheduleSendsCompletedPeriods(t *testing.T) {
	t.Parallel()
	zone := "America/New_York"
	for _, tc := range []struct {
		frequency  string
		day        int
		now        time.Time
		next, want string
	}{
		{"monthly", 1, day(12, 1, 7), "2026-12-01T13:00:00Z", "2026-11"},
		{"monthly", 1, day(12, 1, 13), "2027-01-01T13:00:00Z", "2026-12"},
		{"monthly", 28, day(12, 1, 13), "2026-12-28T13:00:00Z", "2026-11"},
		{"quarterly", 5, day(12, 1, 7), "2027-01-05T13:00:00Z", "2026-Q4"},
		{"quarterly", 5, day(1, 5, 7), "2026-01-05T13:00:00Z", "2025-Q4"},
		{"quarterly", 5, day(1, 5, 14), "2026-04-05T12:00:00Z", "2026-Q1"},
	} {
		s := Spec{TimeZone: zone, Delivery: &Schedule{Frequency: tc.frequency, Day: tc.day}}
		next, err := s.nextSend(tc.now)
		if err != nil || next.UTC().Format(time.RFC3339) != tc.next {
			t.Errorf("%v: next %v, %v", tc, next.UTC(), err)
			continue
		}
		period, err := s.Completed(next, tc.frequency == "quarterly")
		if err != nil || period != tc.want {
			t.Errorf("%v: period %s, %v", tc, period, err)
		}
		if p, err := s.ParsePeriod(period, "", "", next); err != nil || p.To.After(next) {
			t.Errorf("%v: %s has not ended at %v: %v", tc, period, next, err)
		}
	}
}

// Nobody checked the service for these: the report must not say that a live check found it.
func TestIncidentsWithoutALiveCheck(t *testing.T) {
	for _, condition := range []string{cause.LeakedKey, cause.RevokedInUse} {
		if got := incidentKind("certificate", condition); got != "leaked" && got != "revoked" {
			t.Errorf("%s: %s", condition, got)
		}
	}
	if got := incidentKind("deployment", "not_serving"); got != "serving" {
		t.Errorf("not_serving: %s", got)
	}
}
