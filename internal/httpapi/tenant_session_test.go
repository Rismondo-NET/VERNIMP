package httpapi

import (
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func sessionOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func sessionServer(t *testing.T) *Server {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.sqlite")
	dbfixture.Seed(t, path)
	db, err := store.Open(t.Context(), path)
	sessionOK(t, err)
	t.Cleanup(func() { _ = db.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC))
	aud := audit.New(db, clk)
	auth := authn.New(db, clk, aud)
	_, err = auth.CreateUser(t.Context(), "fixture", "owner", vault.SecretString("fixture session password"), authz.Admin)
	sessionOK(t, err)
	return &Server{Clock: clk, Auth: auth, Audit: aud, AllowedHosts: []string{"console.test"}, Service: &lifecycle.Service{DB: db, Clock: clk}}
}

const sessionLogin = `{"username":"owner","password":"fixture session password","renewalConfirm":true}`

func sessionRequest(h http.Handler, method, path, body string, cookie *http.Cookie, csrf string, tenants ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://console.test"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if csrf != "" {
		r.Header.Set(CSRFHeader, csrf)
	}
	for _, tenant := range tenants {
		r.Header.Add("X-VERNIMP-Tenant", tenant)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestCombinedSessionContract(t *testing.T) {
	s := sessionServer(t)
	h := s.Handler()
	const path = "/api/v1/session"
	w := sessionRequest(h, "POST", path, sessionLogin, nil, "")
	cookies := w.Result().Cookies()
	if w.Code != 200 || len(cookies) != 1 {
		t.Fatalf("login: status %d, %d cookies", w.Code, len(cookies))
	}
	cookie := cookies[0]
	if cookie.Name != "__Host-vernimp_session" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Domain != "" || cookie.Path != "/" || cookie.MaxAge != 43200 || len(cookie.Value) != 43 {
		t.Fatal("session cookie contract changed")
	}
	csrf := authn.CSRFToken(cookie.Value)
	check := func(w *httptest.ResponseRecorder, fields int) {
		t.Helper()
		var body map[string]json.RawMessage
		sessionOK(t, json.Unmarshal(w.Body.Bytes(), &body))
		if w.Code != 200 || len(body) != fields || !hmac.Equal(body["csrfToken"], []byte(`"`+csrf+`"`)) || string(body["renewalConfirm"]) != "true" || strings.Contains(w.Body.String(), cookie.Value) {
			t.Fatalf("session response changed: status %d, %d fields", w.Code, len(body))
		}
	}
	check(w, 5)
	check(sessionRequest(h, "GET", path, "", cookie, ""), 6)
	var unbound bool
	sessionOK(t, s.platformDB().QueryRowContext(t.Context(), `SELECT active_tenant_id IS NULL FROM sessions`).Scan(&unbound))
	if !unbound {
		t.Fatal("combined session selected a tenant")
	}
	if sessionRequest(h, "DELETE", path, "", cookie, "").Code != 403 || sessionRequest(h, "DELETE", path, "", cookie, csrf).Code != 204 || sessionRequest(h, "GET", path, "", cookie, "").Code != 401 {
		t.Fatal("combined CSRF or logout contract changed")
	}
}

func TestTenantSessionTabAndConfirmation(t *testing.T) {
	ctx := t.Context()
	s := sessionServer(t)
	h := s.Handler()
	const path = "/api/v1/session"
	const change = path + "/switch"
	const certificates = "/api/v1/certificates"
	const destination = `{"tenantId":"second"}`
	login := func() *http.Cookie {
		t.Helper()
		w := sessionRequest(h, "POST", path, sessionLogin, nil, "")
		if w.Code != 200 || len(w.Result().Cookies()) != 1 {
			t.Fatalf("sign-in: status %d", w.Code)
		}
		return w.Result().Cookies()[0]
	}
	combined := login()
	if w := sessionRequest(h, "POST", change, destination, combined, authn.CSRFToken(combined.Value), "first"); w.Code != 404 {
		t.Fatalf("combined switch: status %d", w.Code)
	}
	q := s.platformDB()
	sessionOK(t, store.SetDatabaseRole(ctx, q, store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}))
	sessionOK(t, s.Auth.PrepareTenantAccess(ctx, "first", "First"))
	sessionOK(t, store.CreateTenant(ctx, q, store.Tenant{ID: "second", Name: "Second", SchemaVersion: 98, Created: s.Clock.Now()}))
	if w := sessionRequest(h, "GET", path, "", combined, ""); w.Code != 401 {
		t.Fatalf("unbound session: status %d", w.Code)
	}
	old := login()
	csrf := authn.CSRFToken(old.Value)
	u, err := s.Auth.Authenticate(ctx, old.Value)
	sessionOK(t, err)
	c := &call{r: httptest.NewRequest("POST", "/api/v1/approvals", nil).WithContext(ctx), w: httptest.NewRecorder(), user: u, token: old.Value}
	proof, err := s.actionConfirmation(c, secretField{value: vault.SecretString("fixture session password")}, "", authn.PurposeApproval, "deliver", nil)
	sessionOK(t, err)
	check := func(tx *sql.Tx) error { return approval.CheckConfirmation(proof, tx) }
	sessionOK(t, s.Auth.DB.Tx(ctx, check))
	refused := func(w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status || len(w.Result().Cookies()) != 0 {
			t.Fatalf("refusal: got %d, want %d with no replacement cookie", w.Code, status)
		}
		if status == 409 {
			var out map[string]string
			sessionOK(t, json.Unmarshal(w.Body.Bytes(), &out))
			if out["code"] != "tenant_changed" || out["error"] == "" || len(out) != 2 {
				t.Fatal("tab refusal included unexpected data or no reload guidance")
			}
		}
	}
	for _, headers := range [][]string{nil, {""}, {"first", "first"}, {"second"}} {
		refused(sessionRequest(h, "POST", change, destination, old, csrf, headers...), 409)
	}
	refused(sessionRequest(h, "POST", change, destination, old, "", "first"), 403)
	refused(sessionRequest(h, "POST", change, `{"tenantId":"unknown"}`, old, csrf, "first"), 404)
	sessionOK(t, s.Auth.DB.Tx(ctx, check))
	w := sessionRequest(h, "POST", change, destination, old, csrf, "first")
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatalf("switch: status %d", w.Code)
	}
	next := w.Result().Cookies()[0]
	var view sessionView
	sessionOK(t, json.Unmarshal(w.Body.Bytes(), &view))
	if view.ActiveTenantID != "second" || len(view.TenantIDs) != 2 || view.RenewalConfirm || view.RecentConfirmation != nil || !authn.CheckCSRF(next.Value, view.CSRFToken) || strings.Contains(w.Body.String(), next.Value) {
		t.Fatal("bad switch response")
	}
	if err := s.Auth.DB.Tx(ctx, check); !errors.Is(err, errForbidden) {
		t.Fatal("pre-switch approval confirmation remained valid in the write transaction")
	}
	refused(sessionRequest(h, "GET", path, "", old, ""), 401)
	refused(sessionRequest(h, "DELETE", path, "", next, csrf, "second"), 403)
	refused(sessionRequest(h, "DELETE", path, "", next, view.CSRFToken), 409)
	refused(sessionRequest(h, "GET", path, "", next, "", "first"), 409)
	refused(sessionRequest(h, "GET", certificates, "", next, ""), 409)
	refused(sessionRequest(h, "HEAD", certificates, "", next, "", "first"), 409)
	refused(sessionRequest(h, "GET", certificates, "", next, "", "first"), 409)
	refused(sessionRequest(h, "POST", certificates, `{}`, next, csrf, "first"), 409)
	refused(sessionRequest(h, "POST", "/api/v1/approvals", `{}`, next, view.CSRFToken, "first"), 409)
	// A matching assertion cannot make the default cell serve another tenant.
	refused(sessionRequest(h, "GET", certificates, "", next, "", "second"), 404)
	refused(sessionRequest(h, "POST", "/api/v1/approvals", `{}`, next, view.CSRFToken, "second"), 404)
	if w := sessionRequest(h, "DELETE", path, "", next, view.CSRFToken, "second"); w.Code != 204 {
		t.Fatalf("sign-out: status %d", w.Code)
	}
}
