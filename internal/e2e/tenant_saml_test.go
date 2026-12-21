package e2e_test

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

const tenantSAMLURL = "/api/v1/tenants/saml"

func TestTenantSAMLConfiguration(t *testing.T) { exerciseTenantSAMLConfiguration(t) }

// Exercise the configuration contract over TLS on a split platform. A
// browser callback must never be invoked while configuring the provider.
// The full supervised sign-in runs in the app restart tests.
func exerciseTenantSAMLConfiguration(t *testing.T) *world {
	t.Helper()
	w, opt := cellWorld(t)
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	w.app = a
	w.srv = httptest.NewUnstartedServer(nil)
	defer w.close()
	callback := "https://" + w.srv.Listener.Addr().String() + authn.SignInCallbackPath
	a.API.MigratedConsole = true
	a.API.SignIn = &authn.Federation{Service: a.Platform.Auth, Keys: a.Platform.Keys, RedirectURI: callback}
	a.API.SplitSAML = func(context.Context, authn.Callback) (authn.Arrival, error) {
		t.Error("configuration invoked a login callback")
		return authn.Arrival{}, store.ErrConflict
	}
	w.srv.Config.Handler = a.API.Handler()
	w.srv.StartTLS()
	admin := w.admin()
	tab := map[string]string{httpapi.TenantHeader: "alpha"}
	check := func(version float64, active bool) {
		t.Helper()
		code, got := admin.do("GET", tenantSAMLURL, nil, tab)
		if code != 200 || got["version"] != version || got["active"] != active || got["callback"] != callback {
			t.Fatalf("configuration readback mismatch at version %.0f (status %d)", version, code)
		}
	}
	check(0, false)
	directory := idfixture.UUID(94)
	provider := samldouble.New(t, directory, w.clk.Now())
	input := map[string]any{
		"expectedVersion": 0, "password": adminPassword, "tenantId": directory,
		"entityId": "https://audience.example.test", "signingCertificate": provider.CertificatePEM(),
		"groups": []authn.TenantSAMLGroup{{Group: idfixture.UUID(96), Target: "beta"}},
	}
	if code, got := admin.do("POST", tenantSAMLURL, input, tab); code != 200 || got["active"] != true || got["version"] != float64(1) {
		t.Fatalf("configure directory status %d", code)
	}
	check(1, true)
	if code, _ := admin.do("POST", tenantSAMLURL, input, tab); code != 409 {
		t.Fatalf("stale policy status %d", code)
	}
	for _, invalid := range []any{nil, "", "invalid"} {
		bad := map[string]any{"password": adminPassword, "expectedVersion": 1, "disable": true, "unlockSubject": invalid}
		if code, _ := admin.do("POST", tenantSAMLURL, bad, tab); code != 400 {
			t.Fatalf("invalid unlock subject status %d", code)
		}
		check(1, true)
	}
	unknown := map[string]any{"password": adminPassword, "expectedVersion": 1, "tenantId": directory, "unlockSubject": idfixture.UUID(98)}
	if code, _ := admin.do("POST", tenantSAMLURL, unknown, tab); code != 409 {
		t.Fatalf("unregistered subject status %d", code)
	}
	check(1, true)
	return w
}
