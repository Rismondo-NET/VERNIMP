package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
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
	c := factCall(t.Context(), store.User{Role: string(authz.Admin)}, "")
	c.r.URL.RawQuery = "category=phones"
	if status, _, err := s.listCertificates(c); err == nil {
		t.Errorf("an unknown category was answered with %d", status)
	}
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
