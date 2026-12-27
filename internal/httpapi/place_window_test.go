package httpapi

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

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
	if err := put(`{"current":"system","place":"0","days":"daily","startUtc":"22:00","endUtc":"04:00","timeZone":"Europe/Vienna"}`); err != nil {
		t.Fatal(err)
	}
	if err := put(`{"current":"system","place":"0","days":"off","startUtc":"","endUtc":""}`); !errors.Is(err, lifecycle.ErrConflict) {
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
	r := httptest.NewRequestWithContext(ctx, "GET", "/api/v1/consumers/0", nil)
	r.SetPathValue("id", "0")
	_, item, err := s.getConsumer(&call{r: r, user: admin})
	if err != nil {
		t.Fatal(err)
	}
	var detail struct {
		DeliveryWindow *struct{} `json:"deliveryWindow"`
		Bindings       []struct {
			ID             string                          `json:"id"`
			DeliveryWindow *lifecycle.DeliveryWindowStatus `json:"deliveryWindow"`
			DeliveriesHeld *struct {
				Until string `json:"until"`
			} `json:"deliveriesHeld"`
		} `json:"bindings"`
	}
	raw, _ := json.Marshal(item)
	if err := json.Unmarshal(raw, &detail); err != nil {
		t.Fatal(err)
	}
	if detail.DeliveryWindow != nil || len(detail.Bindings) != 2 {
		t.Fatalf("the system: %s", raw)
	}
	for _, b := range detail.Bindings {
		switch {
		case b.ID == "0" && (b.DeliveryWindow == nil || b.DeliveryWindow.TimeZone != "Europe/Vienna" || b.DeliveriesHeld == nil || b.DeliveriesHeld.Until == ""):
			t.Fatalf("the place with its own window: %s", raw)
		case b.ID == "mail" && (b.DeliveryWindow != nil || b.DeliveriesHeld != nil):
			t.Fatalf("the place that follows the system: %s", raw)
		}
	}
}
