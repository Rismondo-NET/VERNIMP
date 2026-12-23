package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/challtestsrv"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// tenantCaller sends requests of one administrator who works in one tenant.
func tenantCaller(t *testing.T, a *App, session authn.Session) func(want int, method, path string, body any) map[string]any {
	origin := "https://" + a.Config.AllowedHosts[0]
	handler := a.API.Handler()
	return func(want int, method, path string, body any) map[string]any {
		t.Helper()
		data := ""
		if body != nil {
			raw, err := json.Marshal(body)
			splitCheck(t, err)
			data = string(raw)
		}
		r := httptest.NewRequest(method, origin+"/api/v1/"+path, strings.NewReader(data)).WithContext(t.Context())
		r.AddCookie(&http.Cookie{Name: httpapi.CookieName, Value: session.Token})
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(httpapi.TenantHeader, session.ActiveTenantID)
		r.Header.Set(httpapi.CSRFHeader, session.CSRF)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, w.Code, want, w.Body)
		}
		var out map[string]any
		if w.Body.Len() > 0 && json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%s %s: no JSON object", method, path)
		}
		return out
	}
}

// A guided setup belongs to the tenant it was made in. Another tenant neither
// sees it nor can continue, change or remove it.
func TestTenantSystemSetup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := newCrashSite(t)
	dev := fortiosdouble.Start(t)
	c.opt.Adapters = adapters.NewRegistry(hostagent.New(), fortios.New())
	c.opt.DNS = dnsprovider.NewRegistry(challtestsrv.Definition())
	c.cfg.LabNetworks = []string{"127.0.0.0/8"}
	a, err := c.open(t)
	splitCheck(t, err)
	t.Cleanup(func() { splitCheck(t, a.release()) })

	secret := vault.SecretString(c.password)
	defer secret.Zero()
	in := func(tenant string) func(int, string, string, any) map[string]any {
		session, err := a.Auth.Login(ctx, "admin", secret, "tenant-setup-"+tenant)
		splitCheck(t, err)
		if session.ActiveTenantID != tenant {
			session, err = a.Auth.SwitchTenant(ctx, session.Token, session.ActiveTenantID, tenant)
			splitCheck(t, err)
		}
		return tenantCaller(t, a, session)
	}
	// The first tenant uses the lab network of the installation.
	own, other := in(c.original), in(c.added)

	ca := store.NewID("ca")
	splitCheck(t, store.CreateCAProfile(ctx, c.tenant(t, a, c.original).DB.SQL(), store.CAProfile{ID: ca, Name: "Lab authority", DirectoryURL: "https://ca.example.test/directory", Environment: store.EnvLab}))
	dns := own(201, "POST", "dns-profiles", map[string]any{"name": "Lab DNS", "provider": challtestsrv.ID, "environment": "lab", "zones": []string{"example.test"}, "allowLoopback": true,
		"credential": map[string]any{"management_url": "http://127.0.0.1:9", "dns_address": "127.0.0.1:9"}})["id"]
	conn := own(201, "POST", "connection-profiles", map[string]any{"name": "Branch firewall", "adapter": fortios.Type, "host": dev.Host, "port": dev.Port, "environment": "lab",
		"pins": []string{dev.FactoryPin()}, "token": dev.Token, "allowLoopback": true})["id"]
	body := map[string]any{"connectionProfileId": conn, "plan": map[string]any{"names": []string{"fw.example.test"}, "caProfileId": ca, "dnsProfileIds": []any{dns}, "unattended": true,
		"places": []map[string]any{{"kind": fortios.KindAdminServerCert, "endpoints": []map[string]any{{"host": dev.Host, "port": dev.Port, "sni": "fw.example.test"}}}}}}

	check := own(200, "POST", "system-setups/check", body)
	if problems, _ := check["problems"].([]any); len(problems) != 0 {
		t.Fatalf("the plan is refused in its own tenant: %v", problems)
	}
	// To another tenant the connection does not exist.
	other(400, "POST", "system-setups/check", body)
	other(400, "POST", "system-setups", body)

	setup := own(201, "POST", "system-setups", body)["id"].(string)
	path := "system-setups/" + setup
	list := func(call func(int, string, string, any) map[string]any) int {
		t.Helper()
		all, _ := call(200, "GET", "system-setups", nil)["systemSetups"].([]any)
		return len(all)
	}
	if list(own) != 1 || list(other) != 0 {
		t.Fatal("the setup is not listed in exactly its own tenant")
	}
	other(404, "GET", path, nil)
	other(404, "PUT", path, body)
	other(404, "POST", path+"/continue", map[string]any{"revision": "x"})
	other(404, "DELETE", path, nil)

	// The administrator of the tenant continues it up to its first order.
	revision := own(200, "GET", path, nil)["review"].(map[string]any)["revision"]
	seen := map[string]any{"revision": revision}
	if out := own(200, "POST", path+"/continue", seen); out["needs"] != "approval" {
		t.Fatalf("the tenant is not asked for the pairing approval: %v", out)
	}
	other(404, "POST", "approvals", map[string]any{"setupId": setup, "revision": revision, "password": c.password})
	own(201, "POST", "approvals", map[string]any{"setupId": setup, "revision": revision, "password": c.password})
	out := own(200, "POST", path+"/continue", seen)
	if out["needs"] != "" || !strings.Contains(fmt.Sprint(out["steps"]), "key:issue place:-1 state:working") {
		t.Fatalf("the approved setup did not order its certificate: %v", out)
	}
	for tenant, want := range map[string]int{c.original: 1, c.added: 0} {
		db := c.tenant(t, a, tenant).DB.SQL()
		for _, table := range []string{"system_setups", "certificates", "bindings"} {
			var n int
			splitCheck(t, db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n))
			if n != want {
				t.Fatalf("%s holds %d rows, want %d", table, n, want)
			}
		}
	}
	own(204, "DELETE", path, nil)
}
