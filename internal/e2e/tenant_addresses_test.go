package e2e_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// published fetches an address of an issued certificate as a client that
// validates the certificate does: over plain HTTP, without session or tenant.
func (s *tenantSite) published(address string) (int, string) {
	s.t.Helper()
	l := listenConsole(s.t)
	ctx, cancel := context.WithCancel(s.ctx)
	done := make(chan error, 1)
	go func() { done <- s.a.Run(ctx, l) }()
	defer func() { cancel(); cellOK(s.t, <-done) }()
	u, err := url.Parse(address)
	cellOK(s.t, err)
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+l.Addr().String()+u.RequestURI(), nil)
	cellOK(s.t, err)
	resp, err := client.Do(req)
	cellOK(s.t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	cellOK(s.t, err)
	return resp.StatusCode, string(body)
}

func (s *tenantSite) directory(address string) int {
	s.t.Helper()
	r := httptest.NewRecorder()
	s.a.API.Handler().ServeHTTP(r, httptest.NewRequest("GET", address, nil))
	return r.Code
}

// Right after a conversion the tenant holds its CAs and ACME profiles and the
// platform knows no address yet. Certificates issued earlier keep pointing to
// the same revocation list, and clients to the same ACME directory.
func TestTenantAddressesAfterConversion(t *testing.T) {
	w, opt := cellWorld(t)
	w.cfg.PublicURL = "https://127.0.0.1:8443"
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	s := &tenantSite{w, t, a}
	defer func() { cellOK(t, s.a.Close()) }()
	alpha := cellLogin(t, s.a.API.Handler())
	ca := id(w, alpha.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": "Lab issuer", "environment": "lab"}))
	profile := map[string]any{"name": "Lab profile", "caId": ca, "identifiers": []string{"service.lab.example.test"}, "keyTypes": []string{"ecdsa-p256"}, "challenges": []string{"dns-01"},
		"validityDays": 30, "accountOrdersPerHour": 10, "profileOrdersPerHour": 20, "accountFailuresPerHour": 5, "profileFailuresPerHour": 10}
	directory := alpha.must(t, 201, "POST", "/api/v1/acme-profiles", profile)["directory"].(string)
	var crl string
	cellOK(t, s.cell("alpha").QueryRowContext(s.ctx, `SELECT crl_url FROM issuing_ca_generations WHERE ca_profile_id=? AND active=1`, ca).Scan(&crl))

	// A refused creation leaves no address behind.
	alpha.must(t, 409, "POST", "/api/v1/acme-profiles", profile)
	if s.routes(store.RouteACMEProfile, "alpha") != 1 || s.routes(store.RouteIssuingCA, "alpha") != 1 {
		t.Fatal("expected one address for the CA and one for the profile")
	}
	_, err = s.a.Platform.DB.SQL().ExecContext(s.ctx, `DELETE FROM tenant_routes`)
	cellOK(t, err)
	if s.directory(directory) != 404 {
		t.Fatal("the profile is found without its address")
	}
	cellOK(t, s.a.Close())
	s.a, err = app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	if code := s.directory(directory); code != 200 {
		t.Fatalf("ACME directory after the start: %d", code)
	}
	if code, body := s.published(crl); code != 200 || body == "" || strings.HasPrefix(body, "<") {
		t.Fatalf("revocation list after the start: %d", code)
	}
}

// A tenant's administrator creates and deletes SCEP profiles. The address
// selects the tenant, and the platform keeps no address of a deleted profile.
func TestTenantSCEPProfiles(t *testing.T) {
	w, opt := cellWorld(t)
	w.cfg.PublicURL = "https://127.0.0.1:8443"
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	s := &tenantSite{w, t, a}
	defer func() { cellOK(t, s.a.Close()) }()
	customer := s.person("customer", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	operator := s.person("operator", map[string]authz.Role{"alpha": authz.Operator}, "alpha")
	other := s.person("other-customer", map[string]authz.Role{"beta": authz.Admin}, "beta")
	noCSRF := customer
	noCSRF.csrf = ""
	create := func(c cellClient, name string) map[string]any {
		t.Helper()
		ca := id(w, c.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": name + " CA", "environment": "lab"}))
		return c.must(t, 201, "POST", scepProfiles, scepBody(ca, name, "static"))
	}
	mine, theirs := create(customer, "Printers"), create(other, "Phones")
	profile := mine["id"].(string)
	path := scepProfiles + "/" + profile
	if mine["url"] != w.cfg.PublicURL+"/scep/"+profile || s.routes(store.RouteSCEPProfile, "alpha") != 1 || s.routes(store.RouteSCEPProfile, "beta") != 1 {
		t.Fatalf("the address of the profile: %v", mine["url"])
	}
	ask := func(profile map[string]any) (int, string) {
		t.Helper()
		return (cellClient{handler: s.a.API.Handler()}).status(t, "GET", "/scep/"+profile["id"].(string)+"?operation=GetCACert", nil)
	}
	code, ca := ask(mine)
	otherCode, otherCA := ask(theirs)
	if code != 200 || otherCode != 200 || ca == otherCA {
		t.Fatalf("GetCACert: %d and %d", code, otherCode)
	}

	body := scepBody(mine["caId"].(string), "More printers", "static")
	s.want(noCSRF, 403, "POST", scepProfiles, body)
	s.want(operator, 403, "POST", scepProfiles, body)
	s.want(customer, 400, "POST", scepProfiles, scepBody(theirs["caId"].(string), "Foreign CA", "static"))
	s.want(other, 404, "GET", path, nil)
	s.want(other, 404, "DELETE", path, nil)
	s.want(operator, 403, "DELETE", path, nil)
	s.want(noCSRF, 403, "DELETE", path, nil)
	// The platform does not take the address: no profile.
	_, err = s.a.Platform.DB.SQL().ExecContext(s.ctx, `CREATE TRIGGER stop_here BEFORE INSERT ON tenant_routes BEGIN SELECT RAISE(ABORT,'stopped'); END`)
	cellOK(t, err)
	if code, out := customer.status(t, "POST", scepProfiles, body); code < 400 || strings.Contains(out, "stopped") {
		t.Fatalf("a profile without an address: %d %s", code, out)
	}
	_, err = s.a.Platform.DB.SQL().ExecContext(s.ctx, `DROP TRIGGER stop_here`)
	cellOK(t, err)
	if s.count(s.cell("alpha"), `SELECT count(*) FROM scep_profiles`) != 1 || s.routes(store.RouteSCEPProfile, "alpha") != 1 {
		t.Fatal("a refused request left something behind")
	}

	s.want(customer, 204, "DELETE", path, nil)
	if code, _ := ask(mine); code != 404 || s.routes(store.RouteSCEPProfile, "alpha") != 0 || s.routes(store.RouteSCEPProfile, "beta") != 1 {
		t.Fatalf("the deleted profile answers %d", code)
	}
	const journal = `SELECT count(DISTINCT action) FROM audit_log WHERE object_id=?`
	if own, platform := s.count(s.cell("alpha"), journal, profile), s.count(s.a.Platform.DB.SQL(), journal, profile); own < 2 || platform != 0 {
		t.Fatalf("%d actions in the tenant's journal, %d on the platform", own, platform)
	}

	// A stop before the address is withdrawn leaves one that leads to nothing.
	cellOK(t, store.CreateTenantRoute(s.ctx, s.a.Platform.DB.SQL(), store.TenantRoute{Kind: store.RouteSCEPProfile, TenantID: "alpha", Digest: store.PublicIDDigest(profile), Created: w.clk.Now()}))
	if code, _ := ask(mine); code != 404 {
		t.Fatalf("an address without a profile answers %d", code)
	}
	cellOK(t, s.a.Close())
	s.a, err = app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	if code, _ := ask(theirs); code != 200 || s.routes(store.RouteSCEPProfile, "alpha") != 0 || s.routes(store.RouteSCEPProfile, "beta") != 1 {
		t.Fatal("the start did not repair the addresses")
	}
}

// The provider suspends a tenant, or its database is not available: nothing
// of the tenant is created that would have no address.
func TestTenantAddressNeedsThePlatform(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	p := s.a.Platform.DB.SQL()
	_, err := p.ExecContext(s.ctx, `CREATE TRIGGER stop_here BEFORE INSERT ON tenant_routes BEGIN SELECT RAISE(ABORT,'stopped'); END`)
	cellOK(t, err)
	code, out := alpha.status(t, "POST", issuingCAsPath, map[string]any{"name": "Lab issuer", "environment": "lab"})
	if code != 500 || strings.Contains(out, "stopped") || s.count(s.cell("alpha"), `SELECT count(*) FROM issuing_ca_profiles`) != 0 {
		t.Fatalf("a CA without an address: %d %s", code, out)
	}
}
