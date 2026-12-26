package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
)

// Both tenants use the same DNS name. Only the open tenant may renew while
// the other is suspended, and reopening it must not repeat its neighbour's work.
func TestLifecycleRecoveryTenant(t *testing.T) {
	s := newTenantSite(t)
	owner := func() cellClient { return cellLogin(t, s.a.API.Handler()) }
	pass := func(tenant string) {
		t.Helper()
		svc := s.a.API.SessionCell(s.ctx, tenant).Service
		cellOK(t, svc.Schedule(s.ctx))
		_, err := svc.Engine.Tick(s.ctx)
		cellOK(t, err)
		svc.Engine.Wait()
	}
	create := func(tenant string) (string, time.Time) {
		t.Helper()
		c := s.person("issuer-"+tenant, map[string]authz.Role{tenant: authz.Admin}, tenant)
		ca := id(s.world, c.must(t, 201, "POST", issuingCAsPath, map[string]any{
			"name": "Issuer " + tenant, "environment": "lab", "leafValidityDays": 30}))
		cert := id(s.world, c.must(t, 201, "POST", "/api/v1/certificates", map[string]any{
			"name": "portal-" + tenant, "names": []string{"portal.example.test"}, "caProfileId": ca,
			"environment": "lab", "keyPolicy": "ecdsa-p256", "renewBeforeDays": 10}))
		c.must(t, 202, "POST", certificatesURL+cert+"/issue", nil)
		pass(tenant)
		view := c.must(t, 200, "GET", certificatesURL+cert, nil)
		s.expect(view, "currentVersion", 1.0)
		due, err := time.Parse(time.RFC3339Nano, view["renewalStartsAt"].(string))
		cellOK(t, err)
		return cert, due
	}
	alpha, due := create("alpha")
	beta, alsoDue := create("beta")
	if alsoDue.After(due) {
		due = alsoDue
	}
	change := func(from, to string) {
		t.Helper()
		s.want(owner(), 200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": from, "state": to})
	}
	change("active", "suspended")
	s.clk.Set(due.Add(time.Minute))
	pass("alpha")
	viewer := s.person("observer", map[string]authz.Role{"alpha": authz.Viewer}, "alpha")
	check := func(version float64) {
		t.Helper()
		s.expect(viewer.must(t, 200, "GET", certificatesURL+alpha, nil), "currentVersion", version)
		s.want(viewer, 404, "GET", certificatesURL+beta, nil)
		for _, path := range []string{"/api/v1/certificates", "/api/v1/jobs", "/api/v1/alerts"} {
			status, body := viewer.status(t, "GET", path, nil)
			if status != 200 || strings.Contains(body, beta) || strings.Contains(body, "portal-beta") {
				t.Fatalf("alpha viewer received status %d or beta data from %s", status, path)
			}
		}
	}
	check(2)
	s.a.TenantsPass(s.ctx)
	s.a.TenantsPass(s.ctx)
	if s.a.API.SessionCell(s.ctx, "beta") != nil {
		t.Fatal("suspended tenant stayed open")
	}
	// Stay closed through the next renewal too. The viewer needs a fresh
	// session after this jump, just as on the deployed service.
	currentAlpha := viewer.must(t, 200, "GET", certificatesURL+alpha, nil)
	next, err := time.Parse(time.RFC3339Nano, currentAlpha["renewalStartsAt"].(string))
	cellOK(t, err)
	s.clk.Set(next.Add(time.Minute))
	pass("alpha")
	viewer = (cellClient{handler: s.a.API.Handler()}).enter(t, "/api/v1/session", map[string]string{"username": "observer", "password": adminPassword})
	check(3)
	change("suspended", "active")
	s.a.TenantsPass(s.ctx)
	other := s.person("other-observer", map[string]authz.Role{"beta": authz.Viewer}, "beta")
	current := func() map[string]any { return other.must(t, 200, "GET", certificatesURL+beta, nil) }
	s.expect(current(), "currentVersion", 1.0)
	pass("beta")
	s.expect(current(), "currentVersion", 2.0)
	s.want(other, 404, "GET", certificatesURL+alpha, nil)
	check(3)
}
