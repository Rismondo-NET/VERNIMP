package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// An administrator sets a period and sees what it means. A team sees the rule for
// its own systems and nothing of the others.
func TestBlackoutsHTTP(t *testing.T) {
	s := certificateListServer(t, 16)
	ctx := t.Context()
	s.Service.Adapters = adapters.NewRegistry(windowAdapter{})
	s.Service.Audit = audit.New(s.Service.DB, s.Service.Clock)
	admin := store.User{ID: "admin", Username: "admin", Role: "admin", Created: s.Service.Clock.Now()}
	if err := store.CreateUser(ctx, s.db(), admin); err != nil {
		t.Fatal(err)
	}
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	request := func(ctx context.Context, method, id, query, body string) *call {
		r := httptest.NewRequestWithContext(ctx, method, "/api/v1/blackouts"+query, strings.NewReader(body))
		r.SetPathValue("id", id)
		return &call{r: r, user: admin}
	}
	// checked is the answer as JSON, after it was compared with the API description.
	checked := func(schema string, v any) string {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var plain any
		if err := json.Unmarshal(raw, &plain); err != nil {
			t.Fatal(err)
		}
		if err := doc.Components.Schemas[schema].Value.VisitJSON(plain); err != nil {
			t.Fatalf("%s: %v\n%s", schema, err, raw)
		}
		return string(raw)
	}
	list := func(ctx context.Context) []blackoutView {
		t.Helper()
		code, body, err := s.listBlackouts(request(ctx, "GET", "", "", ""))
		if err != nil || code != 200 {
			t.Fatalf("list: %d %v", code, err)
		}
		rows := body.(map[string]any)["blackouts"].([]blackoutView)
		for _, row := range rows {
			checked("Blackout", row)
		}
		return rows
	}
	if rows := list(ctx); len(rows) != 0 {
		t.Fatalf("periods before the first: %+v", rows)
	}

	// The certificates end on 1 April, within the period.
	quarter := `{"name":"Quarter end","reason":"The accounts are closed.","starts":"2026-02-20T18:00","ends":"2026-04-10T06:00","timeZone":"Europe/Vienna","consumerIds":["0","1"]}`
	code, body, err := s.previewBlackout(request(ctx, "POST", "", "", quarter))
	if err != nil || code != 200 {
		t.Fatalf("preview: %d %v", code, err)
	}
	preview := body.(blackoutView)
	checked("Blackout", preview)
	if len(preview.Effects) != 2 || !preview.Effects[0].TooLate || *preview.Effects[0].ResumesAt != "2026-04-10T04:00:00Z" {
		t.Fatalf("effects before saving: %+v", preview.Effects)
	}
	if rows := list(ctx); len(rows) != 0 {
		t.Fatal("the preview saved the period")
	}
	if _, _, err := s.createBlackout(request(ctx, "POST", "", "", `{"name":"Quarter end","hosts":["0"]}`)); !errors.Is(err, errBadRequest) {
		t.Fatalf("unknown field: %v", err)
	}
	code, body, err = s.createBlackout(request(ctx, "POST", "", "", quarter))
	if err != nil || code != 201 {
		t.Fatalf("create: %d %v", code, err)
	}
	id := body.(map[string]string)["id"]
	rows := list(ctx)
	if len(rows) != 1 || rows[0].State != "upcoming" || rows[0].Starts != "2026-02-20T18:00" || rows[0].StartsAt != "2026-02-20T17:00:00Z" || len(rows[0].Systems) != 2 || len(rows[0].Effects) != 2 {
		t.Fatalf("administrator: %+v", rows)
	}

	team := func(id string) context.Context {
		return authz.WithReadScope(ctx, authz.Scope{Global: authz.Scoped, Teams: []store.TeamGrant{{TeamID: id, Access: authz.TeamRead}}})
	}
	rows = list(team("a"))
	if len(rows) != 1 || len(rows[0].Systems) != 1 || rows[0].Systems[0].ID != "0" || len(rows[0].Effects) != 1 || rows[0].Effects[0].System.ID != "0" {
		t.Fatalf("team a: %+v", rows)
	}
	if _, err := s.db().ExecContext(ctx, `DELETE FROM delivery_blackout_consumers WHERE consumer_id='1'`); err != nil {
		t.Fatal(err)
	}
	if rows := list(team("b")); len(rows) != 0 {
		t.Fatalf("team b sees a period that is not about it: %+v", rows)
	}

	// A stale editor loses nothing. The change to a running period for everybody holds.
	now := `{"revision":1,"name":"Change freeze","reason":"Migration.","starts":"2026-01-01T06:00","ends":"2026-01-02T06:00","allSystems":true}`
	if code, _, err := s.changeBlackout(request(ctx, "PUT", id, "", now)); err != nil || code != 204 {
		t.Fatalf("change: %d %v", code, err)
	}
	if _, _, err := s.changeBlackout(request(ctx, "PUT", id, "", now)); !errors.Is(err, lifecycle.ErrConflict) {
		t.Fatalf("stale change: %v", err)
	}
	if rows := list(team("b")); len(rows) != 1 || rows[0].State != "active" || !rows[0].AllSystems {
		t.Fatalf("team b under a period for all systems: %+v", rows)
	}
	if rows := list(authz.WithReadScope(ctx, authz.Scope{Global: authz.Scoped})); len(rows) != 0 {
		t.Fatalf("somebody without a system: %+v", rows)
	}
	r := httptest.NewRequestWithContext(team("b"), "GET", "/api/v1/consumers/1", nil)
	r.SetPathValue("id", "1")
	_, one, err := s.getConsumer(&call{r: r, user: store.User{Role: string(authz.Viewer)}})
	if err != nil {
		t.Fatal(err)
	}
	if raw := checked("ConsumerDetail", one); !strings.Contains(raw, `"deliveriesHeld":{"until":"2026-01-02T06:00:00Z","blackout":{`) || !strings.Contains(raw, `"name":"Change freeze"`) {
		t.Fatalf("system: %s", raw)
	}
	_, window, err := s.previewDeliveryWindow(windowPreviewCall(ctx, "1", "days=daily&startUtc=18%3A00&endUtc=20%3A00"))
	if err != nil {
		t.Fatal(err)
	}
	if raw := checked("DeliveryWindowPreview", window); !strings.Contains(raw, `"earliestAt":"2026-01-02T18:00:00Z"`) || !strings.Contains(raw, `"blackout":"Change freeze"`) {
		t.Fatalf("window preview: %s", raw)
	}

	for _, query := range []string{"", "?revision=x", "?revision=2&all=1"} {
		if _, _, err := s.deleteBlackout(request(ctx, "DELETE", id, query, "")); !errors.Is(err, errBadRequest) {
			t.Fatalf("delete %q: %v", query, err)
		}
	}
	if _, _, err := s.deleteBlackout(request(ctx, "DELETE", id, "?revision=1", "")); !errors.Is(err, lifecycle.ErrConflict) {
		t.Fatalf("stale delete: %v", err)
	}
	if code, _, err := s.deleteBlackout(request(ctx, "DELETE", id, "?revision=2", "")); err != nil || code != 204 {
		t.Fatalf("delete: %d %v", code, err)
	}
	if rows := list(ctx); len(rows) != 0 {
		t.Fatalf("after deleting: %+v", rows)
	}
}
