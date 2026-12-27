package httpapi

import (
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"modernc.org/sqlite"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A place gets its own window through the route of the system's window. The
// system's preview then leaves its certificate out, the place's counts only it,
// and the system page shows the window at the place.
func TestPlaceWindowHTTP(t *testing.T) {
	s := certificateListServer(t, 0)
	ctx := t.Context()
	s.Service.Adapters = adapters.NewRegistry(windowAdapter{})
	s.Service.Audit = audit.New(s.Service.DB, s.Service.Clock)
	admin := store.User{ID: "admin", Username: "admin", Role: "admin", Created: s.Service.Clock.Now()}
	if err := store.CreateUser(ctx, s.db(), admin); err != nil {
		t.Fatal(err)
	}
	// A second certificate on system 0, which keeps to the system's window.
	if _, err := s.db().ExecContext(ctx, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms)
		VALUES('mail','0','0','2','smtp','{}','[]',1)`); err != nil {
		t.Fatal(err)
	}
	put := func(body string) error {
		r := httptest.NewRequestWithContext(ctx, "PUT", "/api/v1/consumers/0/delivery-window", strings.NewReader(body))
		r.SetPathValue("id", "0")
		_, _, err := s.setDeliveryWindow(&call{r: r, user: admin})
		return err
	}
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	read := func() (detail placeWindowDetail) {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, "GET", "/api/v1/consumers/0", nil)
		r.SetPathValue("id", "0")
		_, item, err := s.getConsumer(&call{r: r, user: admin})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(item)
		var plain struct {
			Bindings []any `json:"bindings"`
		}
		if err := errors.Join(json.Unmarshal(raw, &detail), json.Unmarshal(raw, &plain)); err != nil {
			t.Fatal(err)
		}
		for _, b := range plain.Bindings {
			if err := doc.Components.Schemas["Binding"].Value.VisitJSON(b); err != nil {
				t.Fatalf("not the documented place: %v", err)
			}
		}
		return detail
	}
	preview := func(query string) windowPreview {
		t.Helper()
		_, out, err := s.previewDeliveryWindow(windowPreviewCall(ctx, "0", query))
		if err != nil {
			t.Fatal(err)
		}
		return out.(windowPreview)
	}
	if got := preview("days=off&startUtc=&endUtc="); got.CertificateCount != 2 {
		t.Fatalf("before: %+v", got)
	}
	seen := read().place("0").Review
	night := `{"current":"` + seen + `","place":"0","days":"daily","startUtc":"22:00","endUtc":"04:00","timeZone":"Europe/Vienna"}`
	// A window of the system, or a third place with the certificate, was not in
	// the dialog. Nobody saves without having seen it.
	if err := put(`{"current":"off","days":"daily","startUtc":"01:00","endUtc":"02:00"}`); err != nil {
		t.Fatal(err)
	}
	if err := put(night); !errors.Is(err, lifecycle.ErrConflict) {
		t.Fatalf("the window of the system changed meanwhile: %v", err)
	}
	if err := put(`{"current":"` + read().DeliveryWindow.Revision + `","days":"off","startUtc":"","endUtc":""}`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db().ExecContext(ctx, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms)
		VALUES('late','0','0','0','imap','{}','[]',1)`); err != nil {
		t.Fatal(err)
	}
	if err := put(night); !errors.Is(err, lifecycle.ErrConflict) {
		t.Fatalf("another place appeared meanwhile: %v", err)
	}
	if err := put(strings.Replace(night, seen, read().place("0").Review, 1)); err != nil {
		t.Fatal(err)
	}
	if err := put(night); !errors.Is(err, lifecycle.ErrConflict) {
		t.Fatalf("a stale edit: %v", err)
	}
	if err := put(`{"current":"system","place":"1","days":"off","startUtc":"","endUtc":""}`); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a place of another system: %v", err)
	}
	if got := preview("days=off&startUtc=&endUtc="); got.CertificateCount != 1 {
		t.Fatalf("the system's preview counts the certificate with its own window: %+v", got)
	}
	if got := preview("days=system&startUtc=&endUtc=&timeZone=&place=0"); got.CertificateCount != 1 || got.ClosesAt != nil {
		t.Fatalf("the place's preview of following the system: %+v", got)
	}
	if _, _, err := s.previewDeliveryWindow(windowPreviewCall(ctx, "0", "days=off&startUtc=&endUtc=&place=nowhere")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an unknown place: %v", err)
	}
	detail := read()
	if detail.DeliveryWindow != nil || len(detail.Bindings) != 3 {
		t.Fatalf("the system: %+v", detail)
	}
	// Both places of the certificate say the same, the other one follows the system.
	for _, b := range detail.Bindings {
		if own := b.ID != "mail"; own != (b.DeliveryWindow != nil && b.DeliveryWindow.TimeZone == "Europe/Vienna") || own != (b.DeliveriesHeld != nil && b.DeliveriesHeld.Until != "") {
			t.Fatalf("place %s: %+v", b.ID, b)
		}
	}
	// "Any time" is a window of its own as well, with no times.
	if err := put(`{"current":"` + detail.place("late").Review + `","place":"late","days":"off","startUtc":"","endUtc":""}`); err != nil {
		t.Fatal(err)
	}
	if b := read().place("0"); b.DeliveryWindow == nil || b.DeliveryWindow.Days != "off" || b.DeliveriesHeld != nil {
		t.Fatalf("any time: %+v", b)
	}
}

type placeWindowDetail struct {
	DeliveryWindow *lifecycle.DeliveryWindowStatus `json:"deliveryWindow"`
	Bindings       []placeWindowBinding            `json:"bindings"`
}

type placeWindowBinding struct {
	ID             string                          `json:"id"`
	Review         string                          `json:"deliveryWindowReview"`
	DeliveryWindow *lifecycle.DeliveryWindowStatus `json:"deliveryWindow"`
	DeliveriesHeld *struct {
		Until string `json:"until"`
	} `json:"deliveriesHeld"`
}

func (d placeWindowDetail) place(id string) placeWindowBinding {
	for _, b := range d.Bindings {
		if b.ID == id {
			return b
		}
	}
	return placeWindowBinding{}
}

// The preview of a proposed window uses the rule of admission: a window that
// closes before a computer had its lease is closed already.
func TestPlaceWindowPreviewKeepsTheRuleOfAdmission(t *testing.T) {
	s := certificateListServer(t, 0)
	s.Service.Adapters = adapters.NewRegistry(windowAdapter{})
	start := s.Service.Clock.Now().UTC().Truncate(time.Minute).Add(-time.Hour)
	query := "days=daily&startUtc=" + start.Format("15:04") + "&endUtc=" + start.Add(61*time.Minute).Format("15:04")
	for _, place := range []string{"", "&place=0"} {
		_, out, err := s.previewDeliveryWindow(windowPreviewCall(t.Context(), "0", query+place))
		if err != nil {
			t.Fatal(err)
		}
		next := start.Add(24 * time.Hour)
		if got := out.(windowPreview); !got.EarliestAt.Equal(next) || got.ClosesAt == nil || !got.ClosesAt.Equal(next.Add(61*time.Minute)) {
			t.Fatalf("%q: earliest %v until %v, want %v", place, got.EarliestAt, got.ClosesAt, next)
		}
	}
}

// "Same as the system" previews the window that the system has, by the rule that
// starts deliveries: one from before the minimum still opens.
func TestPreviewOfFollowingTheSystem(t *testing.T) {
	s := certificateListServer(t, 0)
	s.Service.Adapters = adapters.NewRegistry(windowAdapter{})
	now := s.Service.Clock.Now().UTC()
	saved := func(minutes int) (windowPreview, error) {
		end := now.Add(time.Duration(minutes) * time.Minute)
		run(t, s, `UPDATE consumers SET config=json_object('deliveryWindow',json_object('days','daily','startUtc',?,'endUtc',?)) WHERE id='0'`, now.Format("15:04"), end.Format("15:04"))
		_, out, err := s.previewDeliveryWindow(windowPreviewCall(t.Context(), "0", "days=system&startUtc=&endUtc=&place=0"))
		got, _ := out.(windowPreview)
		return got, err
	}
	if got, err := saved(10); err != nil || !got.EarliestAt.Equal(now) || got.ClosesAt == nil || !got.ClosesAt.Equal(now.Add(10*time.Minute)) {
		t.Errorf("ten minutes: %+v, %v", got, err)
	}
	if _, err := saved(1); !errors.Is(err, lifecycle.ErrConflict) || !strings.Contains(err.Error(), "never opens") {
		t.Errorf("a window that never opens: %v", err)
	}
	// A new window still needs its 15 minutes.
	if _, _, err := s.previewDeliveryWindow(windowPreviewCall(t.Context(), "0", "days=daily&startUtc="+now.Format("15:04")+"&endUtc="+now.Add(10*time.Minute).Format("15:04")+"&place=0")); !errors.Is(err, lifecycle.ErrInvalid) {
		t.Errorf("a new short window: %v", err)
	}
}

// The alert of an own window names the certificate. Who may read the system but
// not the certificate gets no row for it, open or closed, nowhere.
func TestAnInvalidOwnWindowNeedsBothOwners(t *testing.T) {
	const secret = "Sealed name"
	for name, tc := range map[string]struct {
		system, certificate string // their teams
		gone                bool
		sees                []string
	}{
		"the certificate is of another team": {system: "a", certificate: "b"},
		"the system is of another team":      {system: "b", certificate: "a"},
		"both are of one team":               {system: "a", certificate: "a", sees: []string{"a"}},
		"the certificate is gone":            {system: "a", certificate: "a", gone: true},
	} {
		t.Run(name, func(t *testing.T) {
			s := factServer(t)
			run(t, s, `UPDATE consumers SET owner_team_id=?,config='{}' WHERE id='0'`, tc.system)
			run(t, s, `UPDATE certificates SET owner_team_id=?,name=? WHERE id='0'`, tc.certificate, secret)
			raise(t, s, "consumer", "0", "delivery_window_invalid:0", nil)
			run(t, s, `UPDATE alerts SET message='The own window of ' || ? || ' cannot be read.'`, secret)
			raise(t, s, "consumer", "0", "delivery_window_invalid", nil)
			if tc.gone {
				run(t, s, `UPDATE certificates SET archived=1,paused=1,name=name||' (deleted 0)' WHERE id='0'`)
			}
			for _, state := range []string{"open", "closed"} {
				run(t, s, `UPDATE alerts SET state=?,closed_ms=iif(?='closed',2,closed_ms)`, state, state)
				for _, team := range []string{"a", "b", ""} {
					ctx, user := inTeam(t.Context(), team)
					if team == "" {
						ctx, user = t.Context(), everybody
					}
					want := team == "" || slices.Contains(tc.sees, team)
					reads := map[string]func(*call) (int, any, error){"alerts": s.listAlerts, "incidents": s.listIncidents, "systems": s.listConsumers}
					if team == "" || team == tc.system {
						reads["system"] = s.getConsumer
					}
					var texts strings.Builder
					for at, read := range reads {
						c := factCall(ctx, user, "0")
						c.r.URL.RawQuery = "state=" + state
						_, body, err := read(c)
						if err != nil {
							t.Fatalf("%s: %v", at, err)
						}
						raw, _ := json.Marshal(body)
						texts.Write(raw)
						if says := strings.Contains(string(raw), "The own window of "+secret); says && !want {
							t.Errorf("%s, team %q: the %s tell the name", state, team, at)
						} else if at == "alerts" && says != want {
							t.Errorf("%s, team %q: in the list %v, want %v", state, team, says, want)
						}
					}
					if !want && strings.Contains(texts.String(), "delivery_window_invalid:0") {
						t.Errorf("%s, team %q: the condition gives the ID", state, team)
					}
				}
			}
		})
	}
}

// An invalid window of the system is no incident of a certificate that has its
// own window there.
func TestAnInvalidSystemWindowReachesOnlyItsFollowers(t *testing.T) {
	s := factServer(t)
	run(t, s, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms) VALUES('more','0','0','2','other','{}','[]',1)`)
	run(t, s, `INSERT INTO delivery_windows VALUES('0','2','{"days":"off"}')`)
	raise(t, s, "consumer", "0", "delivery_window_invalid", nil)
	rows := incidentsOf(t, s, t.Context(), everybody)
	at := slices.IndexFunc(rows, func(v *incidentView) bool { return v.Cause != nil && v.Cause.Code == "delivery_window_invalid" })
	if at < 0 || len(rows[at].Certificates) != 1 || rows[at].Certificates[0].ID != "0" || len(rows[at].Systems) != 1 {
		t.Fatalf("the incident: %+v", rows)
	}
}

// windowReads counts the statements that read delivery_windows, see countWindowReads.
var windowReads atomic.Int64

func init() {
	sqlite.MustRegisterScalarFunction("test_window_read", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) {
		return windowReads.Add(1), nil
	})
}

// countWindowReads puts a view in place of the table that counts each statement
// that reads it. Only one test at a time may use it.
func countWindowReads(t *testing.T, s *Server) func(func()) int64 {
	t.Helper()
	run(t, s, `ALTER TABLE delivery_windows RENAME TO delivery_windows_kept`)
	run(t, s, `CREATE VIEW delivery_windows AS WITH once AS MATERIALIZED (SELECT test_window_read() AS n)
		SELECT k.* FROM once CROSS JOIN delivery_windows_kept k WHERE once.n>0`)
	return func(read func()) int64 {
		windowReads.Store(0)
		read()
		return windowReads.Load()
	}
}

// A page with many places whose first delivery waits reads the windows once.
func TestTheWindowsAreReadOnceForAPage(t *testing.T) {
	s := factServer(t)
	run(t, s, `UPDATE deployments SET job_id=''`)
	run(t, s, `INSERT INTO delivery_windows VALUES('0','0','{"days":"daily","startUtc":"22:00","endUtc":"23:00"}')`)
	for _, id := range []string{"1", "2", "3", "4", "5", "6", "7"} {
		run(t, s, `INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms) VALUES('more-'||?1,'0','0',?1,'k-'||?1,'{}','[]',1)`, id)
	}
	run(t, s, `UPDATE bindings SET first_delivery='automatic'`)
	run(t, s, `UPDATE ca_profiles SET source='acme',directory_url='https://ca.example.test/directory'`)
	count := countWindowReads(t, s)
	for name, read := range map[string]func(*call) (int, any, error){"the system": s.getConsumer, "the certificate": s.getCertificate, "the systems": s.listSystems, "the certificates": s.listCertificates, "the incidents": s.listIncidents} {
		got := count(func() {
			if _, _, err := read(factCall(t.Context(), everybody, "0")); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		})
		t.Logf("%s: %d", name, got)
		if got != 1 {
			t.Errorf("%s read the windows %d times", name, got)
		}
	}
}
