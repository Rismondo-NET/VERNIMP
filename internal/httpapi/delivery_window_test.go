package httpapi

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type windowAdapter struct{ adapters.Adapter }

func (windowAdapter) Manifest() adapters.Manifest { return adapters.Manifest{Type: "sample"} }

func TestDeliveryWindowHTTP(t *testing.T) {
	s := certificateListServer(t, 0)
	ctx := t.Context()
	s.Service.Adapters = adapters.NewRegistry(windowAdapter{})
	s.Service.Audit = audit.New(s.Service.DB, s.Service.Clock)
	admin := store.User{ID: "admin", Username: "admin", Role: "admin", Created: s.Service.Clock.Now()}
	if err := store.CreateUser(ctx, s.db(), admin); err != nil {
		t.Fatal(err)
	}
	put := func(body string) error {
		r := httptest.NewRequestWithContext(ctx, "PUT", "/api/v1/consumers/0/delivery-window", strings.NewReader(body))
		r.SetPathValue("id", "0")
		code, _, err := s.setDeliveryWindow(&call{r: r, user: admin})
		if err == nil && code != 204 {
			t.Fatalf("status: %d", code)
		}
		return err
	}
	if err := put(`{"days":"off"}`); !errors.Is(err, errBadRequest) {
		t.Fatalf("partial request: %v", err)
	}
	body := `{"current":"off","days":"daily","startUtc":"18:00","endUtc":"20:00"}`
	if err := put(body); err != nil {
		t.Fatal(err)
	}
	if err := put(body); !errors.Is(err, lifecycle.ErrConflict) {
		t.Fatalf("stale request: %v", err)
	}
	r := httptest.NewRequestWithContext(ctx, "GET", "/api/v1/consumers/0", nil)
	r.SetPathValue("id", "0")
	viewer := &call{r: r, user: store.User{Role: string(authz.Viewer)}}
	_, list, err := s.listConsumers(viewer)
	if err != nil {
		t.Fatal(err)
	}
	rows := list.(map[string]any)["consumers"].([]consumerView)
	if rows[0].DeliveryWindow == nil || rows[1].DeliveryWindow != nil {
		t.Fatal("wrong list scope")
	}
	_, item, err := s.getConsumer(viewer)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"state":"outside_window"`) || !strings.Contains(string(raw), `"opensAt":"2026-01-01T18:00:00Z"`) {
		t.Fatal("missing UTC constraint in detail")
	}
	if err := put(`{"current":"daily 18:00-20:00","days":"off","startUtc":"","endUtc":""}`); err != nil {
		t.Fatal(err)
	}
	_, item, err = s.getConsumer(viewer)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(item)
	if err != nil || strings.Contains(string(raw), `"deliveryWindow"`) {
		t.Fatal("unexpected window after removal")
	}
}
