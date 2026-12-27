package httpapi

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type categoryAnswer struct {
	Certificates []certificateView `json:"certificates"`
	Devices      []deviceRow       `json:"devices"`
	Counts       listCounts        `json:"counts"`
	size         int
}

// listed asks as the console does and reads the answer from the wire.
func listed(t testing.TB, s *Server, ctx context.Context, user store.User, query string) (out categoryAnswer) {
	t.Helper()
	c := &call{r: httptest.NewRequestWithContext(ctx, "GET", "/api/v1/certificates?"+query, nil), user: user}
	_, body, err := s.listCertificates(c)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(wire, &out); err != nil {
		t.Fatal(err)
	}
	out.size = len(wire)
	return out
}

func sum(m map[string]int) (n int) {
	for _, v := range m {
		n += v
	}
	return n
}

// The Overview and the lists of a server with 3,000 devices beside 60 others:
// every number has its rows, the parts add up, and one broken server is not
// lost in the crowd. deviceServer says how many are in which state.
func TestDashboardWithThousandsOfDevices(t *testing.T) {
	const devices, others = 3000, 60
	s := deviceServer(t, others-8, devices)
	admin := store.User{Role: string(authz.Admin)}
	raise(t, s, "certificate", "l100", "issuance_failed", nil)

	services := listed(t, s, t.Context(), admin, "category=services")
	byProfile, states := 0, map[string]int{}
	for _, p := range services.Counts.DeviceProfiles {
		byProfile += p.Devices
		for state, n := range p.States {
			states[state] += n
		}
		if p.Devices != devices/3 || sum(p.States) != p.Devices || p.Profile == nil {
			t.Errorf("a profile counts %+v", *p)
		}
	}
	if len(services.Counts.DeviceProfiles) != 3 || byProfile != devices || fmt.Sprint(states) != fmt.Sprint(services.Counts.DeviceStates) {
		t.Errorf("%d profiles with %d devices, %v", len(services.Counts.DeviceProfiles), byProfile, states)
	}
	services.Counts.DeviceProfiles = nil
	want := listCounts{Total: devices + others, Services: others, Devices: devices, DeviceStates: map[string]int{
		deviceInOrder: 2550, deviceEnding: 180, deviceEnded: 180, deviceWaiting: 90, deviceRevoked: 0}}
	if fmt.Sprint(services.Counts) != fmt.Sprint(want) {
		t.Errorf("the counts are %+v, want %+v", services.Counts, want)
	}
	if len(services.Certificates) != others || services.Devices != nil || sum(services.Counts.DeviceStates) != devices {
		t.Errorf("%d servers and services, %d devices beside them", len(services.Certificates), len(services.Devices))
	}
	only := listed(t, s, t.Context(), admin, "category=devices")
	all := listed(t, s, t.Context(), admin, "")
	only.Counts.DeviceProfiles, all.Counts.DeviceProfiles = nil, nil
	if len(only.Devices) != devices || len(only.Certificates) != 0 || len(all.Certificates) != devices+others || fmt.Sprint(only.Counts, all.Counts) != fmt.Sprint(want, want) {
		t.Errorf("%d devices, %d in the complete list, counts %+v and %+v", len(only.Devices), len(all.Certificates), only.Counts, all.Counts)
	}
	in := map[string]store.Category{}
	for _, v := range services.Certificates {
		in[v.ID] = v.Category
	}
	for _, v := range only.Devices {
		if in[v.ID] != "" {
			t.Fatalf("%s is in both lists", v.ID)
		}
		in[v.ID] = store.Devices
	}
	for _, v := range all.Certificates {
		if in[v.ID] != v.Category {
			t.Fatalf("%s is %q in the complete list and %q in its own", v.ID, v.Category, in[v.ID])
		}
	}
	// What the Overview reads must not grow with the devices.
	if services.size > 250_000 {
		t.Errorf("the answer for the Overview has %d bytes", services.size)
	}
	if perRow := only.size / devices; perRow > 420 {
		t.Errorf("a row of a device has %d bytes", perRow)
	}

	_, body, err := s.listIncidents(factCall(t.Context(), admin, ""))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(body)
	if err != nil || len(wire) > 400_000 {
		t.Errorf("the answer about what needs somebody has %d bytes: %v", len(wire), err)
	}
	t.Logf("bytes: services %d, devices %d, all %d, incidents %d", services.size, only.size, all.size, len(wire))
	var grouped, server int
	for _, row := range body.(map[string]any)["incidents"].([]*incidentView) {
		if slices.ContainsFunc(row.Certificates, func(c incidentCertificate) bool { return c.ID == "l100" }) {
			server++
			if row.Devices != 0 {
				t.Errorf("the row of the server counts %d devices", row.Devices)
			}
			continue
		}
		if row.Devices == 0 {
			continue
		}
		// The number in the row, and the rows of the list that it leads to.
		_, query, _ := strings.Cut(row.Page, "?")
		asked, err := url.ParseQuery(query)
		if err != nil || asked.Get("list") != "devices" {
			t.Fatalf("%q leads to %q", row.Title, row.Page)
		}
		there := 0
		for _, v := range only.Devices {
			if v.Profile.ID == asked.Get("profile") && v.State == asked.Get("state") && v.Reason == asked.Get("reason") {
				there++
			}
		}
		if there != row.Devices || len(row.Certificates) != row.Devices || !strings.HasPrefix(row.Title, fmt.Sprint(row.Devices, " device certificates of ")) {
			t.Errorf("%q has %d certificates and leads to %d rows", row.Title, len(row.Certificates), there)
		}
		grouped += row.Devices
	}
	if server == 0 || grouped != 450 {
		t.Errorf("%d rows about the server, %d devices in groups", server, grouped)
	}
}

// Exports keep every row, printouts, the calendar and the mail have a few lines
// for all devices, and each of them has the numbers of the list.
func TestReportsWithThousandsOfDevices(t *testing.T) {
	const devices, others = 1200, 12
	s := deviceServer(t, others-8, devices)
	now := s.Service.Clock.Now()
	admin := store.User{ID: "admin", Role: string(authz.Admin)}
	counts := listed(t, s, t.Context(), admin, "category=services").Counts
	inventory, err := reports.Inventory(t.Context(), s.db(), now, s.reportRenewal, s.Service.Adapters)
	if err != nil {
		t.Fatal(err)
	}
	compliance, err := reports.Compliance(t.Context(), s.db(), now, s.reportRenewal, s.Service.Adapters)
	if err != nil {
		t.Fatal(err)
	}
	for name, write := range map[string]func(io.Writer) error{
		"inventory": func(w io.Writer) error { return reports.WriteInventoryCSV(w, inventory) }, "compliance": compliance.WriteCSV} {
		var out bytes.Buffer
		if err := write(&out); err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(&out).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		last := len(rows[0])
		if !slices.Equal(rows[0][last-2:], []string{"category", "origin"}) {
			t.Fatalf("%s: the last columns are %v", name, rows[0][last-2:])
		}
		id, seen, origins := slices.Index(rows[0], map[string]string{"inventory": "id", "compliance": "certificate_id"}[name]), map[string]map[string]bool{}, map[string]int{}
		for _, row := range rows[1:] {
			if seen[row[last-2]] == nil {
				seen[row[last-2]] = map[string]bool{}
			}
			if !seen[row[last-2]][row[id]] {
				origins[row[last-1]]++
			}
			seen[row[last-2]][row[id]] = true
		}
		if len(seen["services"]) != counts.Services || len(seen["devices"]) != counts.Devices || len(seen) != 2 ||
			origins["est"] != devices/3 || origins["scep"] != devices*2/3 || origins["vernimp"] != others {
			t.Errorf("%s: %d and %d certificates, origins %v", name, len(seen["services"]), len(seen["devices"]), origins)
		}
	}

	var calendar bytes.Buffer
	if err := reports.WriteCalendar(&calendar, inventory, now); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(calendar.String(), "UID:devices-"); n != 3 || !strings.Contains(calendar.String(), "SUMMARY:Expiry: 24 device certificates of Phones") || strings.Contains(calendar.String(), "device-5.example") {
		t.Errorf("%d events for devices in the calendar", n)
	}

	s.Audit, s.Log = audit.New(s.Service.DB, s.Clock), slog.New(slog.NewTextHandler(io.Discard, nil))
	s.AllowedHosts = []string{"console.invalid"}
	team := store.User{ID: "reader", Role: string(authz.Scoped), TeamGrants: []store.TeamGrant{{TeamID: "team", Access: authz.TeamRead}}}
	run(t, s, `INSERT INTO teams(id,name) VALUES('team','Network')`)
	run(t, s, `UPDATE certificates SET owner_team_id='team' WHERE id IN ('dev00000','dev00001','dev00003','l100')`)
	mine, err := reports.Inventory(authz.WithReadScope(t.Context(), authz.Scope{Global: authz.Scoped, Teams: team.TeamGrants}), s.db(), now, s.reportRenewal, s.Service.Adapters)
	if err != nil {
		t.Fatal(err)
	}
	calendar.Reset()
	if err := reports.WriteCalendar(&calendar, mine, now.AddDate(0, 0, 150)); err != nil {
		t.Fatal(err)
	}
	if v := calendar.String(); strings.Count(v, "UID:devices-scep-") != 1 || strings.Contains(v, "phones") || strings.Contains(v, "laptops") {
		t.Errorf("the calendar of a team member names a profile:\n%s", v)
	}
	for name, reader := range map[string]struct {
		user     store.User
		has, not []string
	}{
		"administrator": {admin, []string{"Servers and services (12) · Clients and devices (1200)", "<bdi>Phones</bdi>", `<td data-label="In order">340</td>`}, []string{"device-5.example"}},
		"team member":   {team, []string{"Servers and services (1) · Clients and devices (3)", "<bdi>SCEP</bdi>", `<td data-label="In order">3</td>`}, []string{"Phones", "Laptops", "device-5.example"}},
	} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(context.WithValue(t.Context(), mcpCallerKey{}, reader.user), "GET", "https://console.invalid/api/v1/reports/certificates?view=compliance&format=html", nil))
		page := rec.Body.String()
		for _, words := range reader.has {
			if !strings.Contains(page, words) {
				t.Errorf("%s: the printout lacks %q", name, words)
			}
		}
		for _, words := range reader.not {
			if strings.Contains(page, words) {
				t.Errorf("%s: the printout has %q", name, words)
			}
		}
		if len(page) > 60_000 {
			t.Errorf("%s: the printout has %d bytes", name, len(page))
		}
	}

	// Two got one in the week, one of them for the second time.
	at := store.Ms(now.Add(-day))
	run(t, s, `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms,purpose)
		SELECT 'again',certificate_id,'again',leaf_pem,'','','again',not_before_ms,not_after_ms,'77',?,'client' FROM versions WHERE id='vdev00000'`, at)
	run(t, s, `INSERT INTO notification_renewals(version_id,certificate_id,completed_ms) VALUES('again','dev00000',?1),('vdev00001','dev00001',?1)`, at)
	got := s.Overview(t.Context(), mailWindow(s))
	if d := got.Devices; d == nil || d.Total != devices || d.InOrder != counts.DeviceStates[deviceInOrder] || d.Ending != counts.DeviceStates[deviceEnding] || d.Issued != 2 || d.Renewed != 1 || d.Profiles.Count != 3 {
		t.Fatalf("the mail counts %+v", got.Devices)
	}
	for name, part := range map[string]notify.OverviewPart{"done": got.Done, "coming": got.Coming, "unplanned": got.Unplanned} {
		if v := strings.Join(titles(part), ", "); strings.Contains(v, "device-") {
			t.Errorf("devices are listed under %s: %s", name, v)
		}
	}
	// Retention removed the earlier certificate of the other one.
	run(t, s, `UPDATE versions SET deleted_before=1 WHERE id='vdev00001'`)
	if d := s.Overview(t.Context(), mailWindow(s)).Devices; d == nil || d.Issued != 2 || d.Renewed != 2 {
		t.Errorf("without the removed certificate the mail counts %+v", d)
	}
	mail, err := s.Service.Notifications.PreviewOverview(t.Context(), notify.Rule{}, got)
	if err != nil {
		t.Fatal(err)
	}
	for _, words := range []string{"1200 certificates: 1020 in order, 72 end soon without a renewal, 72 ended without a renewal, 36 wait for somebody.",
		"2 certificates issued since ", "1 of them as a renewal. VERNIMP does not see whether a device installed it.", "Phones has 400: 340 in order", "device certificates of Phones end soon without a renewal"} {
		if !strings.Contains(mail.Text, words) {
			t.Errorf("the mail lacks %q:\n%s", words, mail.Text)
		}
	}
	if strings.Contains(mail.Text, "depend on it") || strings.Contains(mail.Text, "more than this mail counts") || len(mail.Text) > 12_000 {
		t.Errorf("%d bytes of mail:\n%s", len(mail.Text), mail.Text)
	}
}

// Nobody loses a certificate to a list, whatever they may see, and nobody
// learns more than before about what is hidden from them.
func TestCategoriesForEveryReader(t *testing.T) {
	s := deviceServer(t, 4, 100)
	run(t, s, `INSERT INTO teams(id,name) VALUES('team','Network')`)
	run(t, s, `UPDATE certificates SET owner_team_id='team' WHERE id IN ('dev00000','dev00001','dev00097','l100')`)
	// A device certificate that lies on a system the team cannot see.
	run(t, s, `INSERT INTO bindings(id,certificate_id,consumer_id,connection_profile_id,kind,params,endpoints,created_ms) VALUES('hidden','dev00001','l101','l101','sample','{}','[]',0)`)
	team := authz.WithReadScope(t.Context(), authz.Scope{Global: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "team", Access: authz.TeamRead}}})
	for name, reader := range map[string]struct {
		ctx                context.Context
		role               authz.Role
		services, devices  int
		reason, profileOf0 string
	}{
		"administrator": {t.Context(), authz.Admin, 13, 99, store.KeptOnSystem, "Phones"},
		"viewer":        {t.Context(), authz.Viewer, 13, 99, store.KeptOnSystem, "Phones"},
		"team member":   {team, authz.Scoped, 2, 2, keptInUse, ""},
	} {
		user := store.User{Role: string(reader.role)}
		services, devices := listed(t, s, reader.ctx, user, "category=services"), listed(t, s, reader.ctx, user, "category=devices")
		if len(services.Certificates) != reader.services || len(devices.Devices) != reader.devices || services.Counts.Total != reader.services+reader.devices ||
			services.Counts.Services != reader.services || devices.Counts.Devices != reader.devices || sum(devices.Counts.DeviceStates) != reader.devices {
			t.Errorf("%s: %d and %d rows, counts %+v", name, len(services.Certificates), len(devices.Devices), services.Counts)
		}
		at := slices.IndexFunc(services.Certificates, func(v certificateView) bool { return v.ID == "dev00001" })
		if at < 0 || services.Certificates[at].CategoryReason != reader.reason || services.Certificates[at].EnrollmentProtocol != "scep" {
			t.Fatalf("%s: the device certificate on a system is at %d of the servers, %+v", name, at, services.Certificates[max(at, 0)])
		}
		first := devices.Devices[slices.IndexFunc(devices.Devices, func(v deviceRow) bool { return v.ID == "dev00000" })]
		if got := first.Profile; (got == nil) != (reader.profileOf0 == "") || got != nil && got.Name != reader.profileOf0 {
			t.Errorf("%s: the profile of a device is %+v", name, got)
		}
	}

	// Several devices of the team need somebody. What the row leads to has its
	// number of rows, and the profile that the list hides is nowhere in the answer.
	run(t, s, `UPDATE certificates SET owner_team_id='team' WHERE id IN ('dev00085','dev00086','dev00087','dev00088','dev00089','dev00090','dev00095','dev00099')`)
	member := store.User{ID: "reader", Role: string(authz.Scoped), TeamGrants: []store.TeamGrant{{TeamID: "team", Access: authz.TeamRead}}}
	rows := listed(t, s, team, member, "category=devices").Devices
	_, body, err := s.listIncidents(factCall(team, member, ""))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	for _, hidden := range []string{"scepProfileId", "phones", "laptops", "switches", "Phones", "Laptops", "Switches"} {
		if strings.Contains(string(wire), hidden) {
			t.Errorf("the team member reads %q in what needs somebody", hidden)
		}
	}
	groups := 0
	for _, row := range body.(map[string]any)["incidents"].([]*incidentView) {
		if !strings.HasPrefix(row.ID, "devices:") {
			continue
		}
		groups++
		_, query, _ := strings.Cut(row.Page, "?")
		asked, err := url.ParseQuery(query)
		if err != nil || asked.Has("profile") || asked.Get("protocol") == "" || row.Object.ID != "" {
			t.Errorf("%q leads to %q, object %+v", row.Title, row.Page, row.Object)
		}
		there := 0
		for _, v := range rows {
			if v.Protocol == asked.Get("protocol") && v.State == asked.Get("state") && v.Reason == asked.Get("reason") {
				there++
			}
		}
		if there != 2 || row.Devices != there {
			t.Errorf("%q counts %d and leads to %d rows", row.Title, row.Devices, there)
		}
	}
	if groups != 4 { // the withheld ones are of two SCEP profiles
		t.Errorf("%d groups of devices", groups)
	}

	c := factCall(t.Context(), store.User{Role: string(authz.Admin)}, "")
	c.r.URL.RawQuery = "category=phones"
	if status, _, err := s.listCertificates(c); err == nil {
		t.Errorf("an unknown category was answered with %d", status)
	}
}

// A result names its list only if the reader has both. Neither the devices of
// another team nor a server certificate from a profile make a second one.
func TestSearchCategoryKeepsTheTeamScope(t *testing.T) {
	t.Parallel()
	s := deviceServer(t, 4, 3)
	s.Service.Approvals = &approval.Service{DB: s.Service.DB, Clock: s.Service.Clock}
	run(t, s, `INSERT INTO teams(id,name) VALUES('team','Network')`)
	run(t, s, `UPDATE certificates SET owner_team_id='team' WHERE id='l100'`)
	member := store.User{ID: "reader", Role: string(authz.Scoped), TeamGrants: []store.TeamGrant{{TeamID: "team", Access: authz.TeamRead}}}
	found := func(user store.User) map[string]store.Category {
		t.Helper()
		_, body, err := s.search(&call{r: httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/search?limit=50&kind=certificate&q=example", nil), user: user})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]store.Category{}
		for _, g := range body.(map[string]any)["groups"].([]searchGroup) {
			for _, r := range g.Results {
				out[r.ID] = r.Category
			}
		}
		return out
	}
	want := func(step string, got, want map[string]store.Category) {
		t.Helper()
		for id, category := range want {
			if had, ok := got[id]; !ok || had != category {
				t.Errorf("%s: %s is %q (found: %t), want %q", step, id, had, ok, category)
			}
		}
	}
	admin := store.User{ID: "admin", Role: string(authz.Admin)}
	want("administrator", found(admin), map[string]store.Category{"l100": store.Services, "dev00000": store.Devices})
	got := found(member)
	if want("only other teams have devices", got, map[string]store.Category{"l100": ""}); len(got) != 1 {
		t.Errorf("the team member found %v", got)
	}
	run(t, s, `UPDATE certificates SET owner_team_id='team' WHERE id='dev00000'`)
	run(t, s, `UPDATE versions SET purpose='server' WHERE certificate_id='dev00000'`)
	want("a server certificate from a profile", found(member), map[string]store.Category{"l100": "", "dev00000": ""})
	run(t, s, `UPDATE versions SET purpose='client' WHERE certificate_id='dev00000'`)
	want("a device of the team", found(member), map[string]store.Category{"l100": store.Services, "dev00000": store.Devices})
}

// A lost phone is revoked and done with. It asks nobody for anything.
func TestRevokedDeviceNeedsNobody(t *testing.T) {
	s := deviceServer(t, 1, 1)
	user := store.User{Role: string(authz.Admin)}
	run(t, s, `INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms) SELECT id,fingerprint,0,'revoked',0 FROM versions WHERE id='vdev00000'`)
	if got := listed(t, s, t.Context(), user, "category=devices").Devices[0]; got.State != deviceRevoked {
		t.Errorf("the revoked device is %q", got.State)
	}
	for _, row := range incidentsOf(t, s, t.Context(), user) {
		if row.Devices > 0 {
			t.Errorf("the revoked device needs somebody: %s", row.Title)
		}
	}
}
