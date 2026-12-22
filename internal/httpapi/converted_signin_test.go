package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Outside the bound edge of a converted installation nothing opens: the
// browser routes stay closed and a directory account keeps the existing
// external-user gate.
func TestConvertedSignInGateFailsClosed(t *testing.T) {
	ctx := t.Context()
	s := &Server{}
	for _, rt := range []route{
		{method: http.MethodGet, path: "/api/v1/auth/options", public: true, scope: scopePlatform, via: viaNone},
		{method: http.MethodGet, path: authn.SignInStartPath, public: true, scope: scopePlatform, via: viaNone},
		{method: http.MethodPost, path: authn.SignInCallbackPath, public: true, scope: scopePlatform, via: viaNone},
	} {
		if s.convertedRoute(ctx, rt) {
			t.Fatalf("%s %s opened without a converted edge", rt.method, rt.path)
		}
	}
	// Even on a ready edge only these public platform routes may open.
	if s.convertedRoute(ctx, route{method: http.MethodGet, path: "/api/v1/auth/entra/config", scope: scopePlatform, via: viaNone}) {
		t.Fatal("opened a non-public route")
	}
	c := &call{r: httptest.NewRequest(http.MethodGet, "/api/v1/session", nil), token: "synthetic", tenant: authn.TenantSession{ActiveTenantID: "tenant_x"},
		user: store.User{ID: "usr_x", Username: "entra:t:s", IDPTenant: "t", IDPSubject: "s"}}
	if s.allowConverted(c) {
		t.Fatal("directory account admitted without a converted edge")
	}
}
