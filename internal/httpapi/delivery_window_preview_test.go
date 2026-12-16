package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func windowPreviewCall(ctx context.Context, id, query string) *call {
	r := httptest.NewRequestWithContext(ctx, "GET", "/api/v1/consumers/"+id+"/delivery-window?"+query, nil)
	r.SetPathValue("id", id)
	return &call{r: r, user: store.User{Role: "admin"}}
}

func TestDeliveryWindowPreviewReadOnly(t *testing.T) {
	s := certificateListServer(t, 0)
	s.Service.Adapters = adapters.NewRegistry(windowAdapter{})
	ctx := t.Context()
	db := s.db()
	now := s.Service.Clock.Now()
	start := now.Add(6 * time.Hour)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := db.ExecContext(ctx, `UPDATE consumers SET paused=1, config='{"other":"private-detail"}' WHERE id='0'`)
	must(err)
	must(store.CreateCertificate(ctx, db, store.Certificate{ID: "new", Name: "New", CAProfileID: "ca", Environment: "lab", OwnerTeamID: "a", RenewBeforeDays: 30}))
	// Consumer 0 already has one binding for 0. Another owner has certificate 1.
	for _, id := range []string{"0", "1", "2", "4", "6", "new"} {
		must(store.CreateBinding(ctx, db, store.Binding{ID: "extra-" + id, ConsumerID: "0", ConnectionProfileID: "0", CertificateID: id, Kind: "place-" + id}))
	}
	for id, expiry := range map[string]time.Time{
		"0": start, "1": now, "2": start.Add(time.Millisecond), "4": now, "6": {},
	} {
		must(store.CreateVersion(ctx, db, store.Version{ID: "next-" + id, CertificateID: id, OrderID: "order-" + id,
			Fingerprint: "fp-" + id, Created: now, NotBefore: now.Add(-time.Hour), NotAfter: expiry}))
	}
	// The handler must also work against a database which rejects all writes.
	ro, err := store.OpenReadOnly(ctx, s.Service.DB.Path())
	must(err)
	t.Cleanup(func() {
		if err := ro.Close(); err != nil {
			t.Error(err)
		}
	})
	s.Service.DB = ro
	scope := authz.WithReadScope(ctx, authz.Scope{Global: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}})
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml")
	must(err)
	read := func(query string) windowPreview {
		t.Helper()
		code, body, err := s.previewDeliveryWindow(windowPreviewCall(scope, "0", query))
		must(err)
		raw, err := json.Marshal(body)
		must(err)
		var result any
		must(json.Unmarshal(raw, &result))
		must(doc.Components.Schemas["DeliveryWindowPreview"].Value.VisitJSON(result))
		if code != 200 || strings.Contains(string(raw), "private-detail") || strings.Contains(string(raw), "Cert 6") {
			t.Fatalf("unexpected preview: %d %s", code, raw)
		}
		return body.(windowPreview)
	}
	out := read("days=daily&startUtc=18%3A00&endUtc=01%3A00")
	if !out.Paused || !out.CheckedAt.Equal(now) || !out.EarliestAt.Equal(start) || out.ClosesAt == nil || !out.ClosesAt.Equal(start.Add(7*time.Hour)) {
		t.Fatalf("wrong interval: %+v", out)
	}
	if out.CertificateCount != 5 || len(out.Review) != 4 {
		t.Fatalf("duplicate, stale or invisible versions: %+v", out)
	}
	want := []windowReview{
		{Name: "Cert 1", Reason: "unknown_expiry"},
		{Name: "Cert 3", Reason: "expired", NotAfter: &now},
		{Name: "Cert 7", Reason: "expires_by_start", NotAfter: &start},
		{Name: "New", Reason: "no_version"},
	}
	if !reflect.DeepEqual(out.Review, want) {
		t.Errorf("review: %+v, want %+v", out.Review, want)
	}
	for _, query := range []string{"days=off&startUtc=&endUtc=", "days=Wednesday&startUtc=23:00&endUtc=13:00"} {
		p := read(query)
		if !p.EarliestAt.Equal(now) || len(p.Review) != 3 || (p.ClosesAt == nil) != strings.HasPrefix(query, "days=off") {
			t.Errorf("already open or off: %+v", p)
		}
	}
	if _, _, err := s.previewDeliveryWindow(windowPreviewCall(scope, "1", "days=off&startUtc=&endUtc=")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("invisible consumer: %v", err)
	}
}

type managedWindowAdapter struct{ adapters.Adapter }

func (managedWindowAdapter) Manifest() adapters.Manifest {
	return adapters.Manifest{Type: "sample", Capabilities: adapters.Capabilities{InProcess: true}}
}

func TestDeliveryWindowPreviewInput(t *testing.T) {
	s := certificateListServer(t, 0)
	s.Service.Adapters = adapters.NewRegistry(windowAdapter{})
	for _, q := range []string{"days=off", "days=off&startUtc=&endUtc=&days=daily", "days=off&startUtc=12:00&endUtc=13:00",
		"days=daily&startUtc=12:00&endUtc=12:00", "days=unsupported&startUtc=12:00&endUtc=14:00", "days=daily&startUtc=24:00&endUtc=00:00"} {
		if _, _, err := s.previewDeliveryWindow(windowPreviewCall(t.Context(), "0", q)); !errors.Is(err, errBadRequest) && !errors.Is(err, lifecycle.ErrInvalid) {
			t.Errorf("invalid input %s: %v", q, err)
		}
	}
	c := windowPreviewCall(t.Context(), "0", "days=Thursday&startUtc=11:00&endUtc=12:00")
	_, body, err := s.previewDeliveryWindow(c)
	if err != nil {
		t.Fatal(err)
	}
	p := body.(windowPreview)
	if !p.EarliestAt.Equal(s.Service.Clock.Now().Add(167*time.Hour)) || len(p.Review) != 0 || p.Review == nil {
		t.Fatalf("exclusive close: %+v", p)
	}
	if err := store.CreateConsumer(t.Context(), s.db(), store.Consumer{ID: "empty", Name: "Empty", Adapter: "sample", ConnectionProfileID: "0", Environment: "lab"}); err != nil {
		t.Fatal(err)
	}
	_, body, err = s.previewDeliveryWindow(windowPreviewCall(t.Context(), "empty", "days=off&startUtc=&endUtc="))
	if err != nil {
		t.Fatal(err)
	}
	if empty := body.(windowPreview); empty.CertificateCount != 0 || empty.Review == nil || len(empty.Review) != 0 {
		t.Fatalf("unbound consumer: %+v", empty)
	}
	s.Service.Adapters = adapters.NewRegistry(managedWindowAdapter{})
	if _, _, err := s.previewDeliveryWindow(c); !errors.Is(err, lifecycle.ErrConflict) {
		t.Fatalf("console-managed consumer: %v", err)
	}
}
