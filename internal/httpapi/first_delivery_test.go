package httpapi

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type firstDeliveryAdapter struct{ adapters.Adapter }

func (firstDeliveryAdapter) CheckBinding(adapters.Binding) error { return nil }
func (firstDeliveryAdapter) Manifest() adapters.Manifest {
	return adapters.Manifest{Type: "sample", BindingKinds: []adapters.BindingKind{{Kind: "service", ReadBackOnly: true}}}
}

func TestFirstDeliveryChoiceHTTP(t *testing.T) {
	s := certificateListServer(t, 2)
	ctx := t.Context()
	s.Service.Adapters = adapters.NewRegistry(firstDeliveryAdapter{})
	s.Service.Audit = audit.New(s.Service.DB, s.Service.Clock)
	s.Service.Engine = engine.New(s.Service.DB, s.Service.Clock, s.Service.Audit, nil)
	s.Service.Approvals = &approval.Service{DB: s.Service.DB, Clock: s.Service.Clock, Audit: s.Service.Audit}
	admin := store.User{ID: "admin", Username: "admin", Role: "admin", Created: s.Service.Clock.Now()}
	if err := store.CreateUser(ctx, s.db(), admin); err != nil {
		t.Fatal(err)
	}
	create := func(choice string) error {
		r := httptest.NewRequestWithContext(ctx, "POST", "/api/v1/consumers/0/bindings", strings.NewReader(`{"certificateId":"0","kind":"service","firstDelivery":`+choice+`}`))
		r.SetPathValue("id", "0")
		code, _, err := s.createBinding(&call{r: r, user: admin})
		if err == nil && code != 201 {
			t.Fatalf("status %d", code)
		}
		return err
	}
	for _, input := range []string{`""`, "null", "false"} {
		if err := create(input); !errors.Is(err, errBadRequest) {
			t.Fatalf("malformed choice %s: %v", input, err)
		}
	}
	if err := create(`"invalid"`); !errors.Is(err, lifecycle.ErrInvalid) {
		t.Fatalf("unknown choice: %v", err)
	}
	if err := create(`"hold"`); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(ctx, "GET", "/api/v1/consumers/0", nil)
	r.SetPathValue("id", "0")
	_, item, err := s.getConsumer(&call{r: r, user: admin})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	var result struct{ Bindings []bindingView }
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Bindings) != 2 || result.Bindings[1].FirstDelivery != "hold" || result.Bindings[1].Deployment != nil || result.Bindings[0].Deployment == nil {
		t.Fatal("held binding inherited the sibling's delivery or lost its hold")
	}
}
