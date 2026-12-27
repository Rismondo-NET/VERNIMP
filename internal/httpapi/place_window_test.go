package httpapi

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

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
