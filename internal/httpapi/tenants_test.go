package httpapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestTenantRegistryResponse(t *testing.T) {
	status, body, err := tenantRegistryResponse(nil)
	sessionOK(t, err)
	data, err := json.Marshal(body)
	sessionOK(t, err)
	if status != 200 || string(data) != `{"tenants":[]}` {
		t.Fatal("empty list must be an array")
	}
	good := store.Tenant{ID: "tenant_01", Name: "Büro & Co.", State: "active"}
	for _, bad := range []store.Tenant{
		{ID: "bad/id", Name: "Company", State: "active"},
		{ID: "two", Name: "<markup>", State: "suspended"},
		{ID: "two", Name: "A\u202eB", State: "deleting"},
		{ID: "two", Name: strings.Repeat("a", 129), State: "active"},
		{ID: "two", Name: "Company", State: "unknown"},
	} {
		if _, body, err := tenantRegistryResponse([]store.Tenant{good, bad}); err == nil || body != nil {
			t.Fatal("invalid registry entry was exposed or produced a partial list")
		}
	}
	_, _, err = tenantRegistryResponse([]store.Tenant{good})
	sessionOK(t, err)
}

func TestTenantRegistryCombinedFallback(t *testing.T) {
	s := sessionServer(t)
	h := s.Handler()
	for _, method := range []string{"GET", "HEAD"} {
		w := sessionRequest(h, method, tenantsPath, "", nil, "")
		unknown := sessionRequest(h, method, "/api/v1/unknown", "", nil, "")
		if w.Code != 404 || w.Body.String() != unknown.Body.String() || !reflect.DeepEqual(w.Header(), unknown.Header()) {
			t.Fatal("combined mode distinguished the registry from an unknown route")
		}
	}
	ctx := t.Context()
	sessionOK(t, store.SetDatabaseRole(ctx, s.platformDB(), store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}))
	sessionOK(t, s.Auth.PrepareTenantAccess(ctx, "first", "First"))
	h = s.Handler()
	login := sessionRequest(h, "POST", "/api/v1/session", sessionLogin, nil, "")
	if login.Code != 200 || len(login.Result().Cookies()) != 1 {
		t.Fatalf("prepared login: %d", login.Code)
	}
	if w := sessionRequest(h, "GET", tenantsPath, "", login.Result().Cookies()[0], "", "first"); w.Code != 404 {
		t.Fatalf("prepared platform: %d", w.Code)
	}
}

func TestTenantRegistrySessionOnly(t *testing.T) {
	s := sessionServer(t)
	s.Auth = authn.NewPlatform(s.Auth.DB, s.Clock, s.Audit)
	s.SessionCell = func(context.Context, string) *Server {
		t.Fatal("registry resolved a cell")
		return nil
	}
	// A principal supplied by the internal transport is not a console session.
	principal := store.User{ID: "fixture-admin", Role: "admin"}
	internal := context.WithValue(t.Context(), mcpCallerKey{}, principal)
	r := httptest.NewRequestWithContext(internal, "GET", "https://console.test"+tenantsPath, nil)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 403 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("internal caller: status %d, want 403 without caching", w.Code)
	}
	// Exercise the read error after the gate, independent of session lookup.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := &call{r: httptest.NewRequestWithContext(ctx, "GET", tenantsPath, nil), token: "fixture", tenant: authn.TenantSession{ActiveTenantID: "first", PlatformAdmin: true}}
	if _, body, err := s.listTenants(c); err == nil || body != nil || err.Error() != "cannot read tenant registry" {
		t.Fatal("read failure did not fail closed")
	}
	c.r = httptest.NewRequestWithContext(t.Context(), "GET", tenantsPath, nil)
	calls := 0
	s.CheckpointStatus = func() string { calls++; return "pending" }
	c.tenant.PlatformAdmin = false
	if _, body, err := s.listTenants(c); err == nil || body != nil || calls != 0 {
		t.Fatal("checkpoint exposed without a platform grant")
	}
	c.tenant.PlatformAdmin = true
	status, body, err := s.listTenants(c)
	if err != nil || status != 200 || calls != 1 || body.(map[string]any)["recoveryCheckpoint"] != "pending" {
		t.Fatal("missing supervised checkpoint state")
	}
}
