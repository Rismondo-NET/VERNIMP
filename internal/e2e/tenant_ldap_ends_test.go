package e2e_test

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
)

func ofVersion(version any, in map[string]any) map[string]any {
	return joined(in, map[string]any{"version": version})
}

// busy answers for one tenant like admitPeer while it is suspended or restored.
func (s *tenantSite) busy(tenant string) (free func()) {
	f := s.a.API.SignIn
	real := f.Tenant
	f.Tenant = func(ctx context.Context, id string) (authn.TenantDatabase, func(), bool, error) {
		if id == tenant {
			return authn.TenantDatabase{}, nil, false, authn.ErrTenantBusy
		}
		return real(ctx, id)
	}
	return func() { f.Tenant = real }
}

// revoked reads the tenant's database. s.cell goes through the server, which
// lets the tenant follow first, so a test that looks at a tenant before that
// takes its database beforehand.
func (s *tenantSite) revoked(cell *sql.DB, approval string) bool {
	s.t.Helper()
	return s.count(cell, `SELECT count(*) FROM approvals WHERE id=? AND revoked_ms IS NOT NULL`, approval) == 1
}

// A page that was opened for a removed directory changes nothing about the one
// that was set up after it, whatever it asks for.
func TestStaleDirectoryRequests(t *testing.T) {
	s := newTenantSite(t)
	s.loopbackLDAP()
	provider := cellLogin(t, s.a.API.Handler())
	d := ldapdouble.Start(t, s.clk, ldapdouble.Options{})
	for root, target := range map[string]string{tenantLDAPPath: "", ldapPath: "alpha"} {
		group := groupRole(ldapdouble.GroupDN, "viewer", target)
		own := map[string]any{"ownPassword": adminPassword}
		read := func() map[string]any { return provider.must(t, 200, "GET", root+"/config", nil) }
		first := s.useLDAP(provider, root, d, group)
		on := first["version"]
		off := provider.must(t, 200, "POST", root+"/deactivate", ofVersion(on, own))["version"]
		s.want(provider, 200, "POST", root+"/remove", ofVersion(off, own))
		s.want(provider, 409, "PUT", root+"/config", ofVersion(off, tenantLDAPInput(d, group)))
		second := provider.must(t, 200, "PUT", root+"/config", tenantLDAPInput(d, group))
		if second["version"].(float64) <= off.(float64) {
			t.Fatalf("%s: version %v follows %v", root, second["version"], off)
		}
		provider.must(t, 200, "POST", root+"/test", map[string]any{"username": ldapdouble.Login, "password": ldapdouble.Password})
		for _, stale := range []any{0, 1, on, off} {
			for _, action := range []string{"/remove", "/activate"} {
				s.want(provider, 409, "POST", root+action, ofVersion(stale, own))
			}
			s.want(provider, 409, "PUT", root+"/config", ofVersion(stale, tenantLDAPInput(d, groupRole(ldapdouble.GroupDN, "operator", target))))
		}
		// Without a version, a change was made for no directory at all.
		s.want(provider, 409, "PUT", root+"/config", tenantLDAPInput(d, groupRole(ldapdouble.GroupDN, "operator", target)))
		if now := read(); now["version"] != second["version"] || now["code"] != second["code"] || now["active"] != false || now["bindCredentialSet"] != true {
			t.Fatalf("%s: a stale request changed the directory: %v", root, now)
		}
		live := provider.must(t, 200, "POST", root+"/activate", ofVersion(second["version"], own))
		s.want(provider, 409, "POST", root+"/deactivate", ofVersion(on, own))
		if read()["active"] != true {
			t.Fatalf("%s: a stale request switched the directory off", root)
		}
		provider.must(t, 200, "POST", root+"/deactivate", ofVersion(live["version"], own))
	}
}

// A tenant that is busy holds up nobody else, and lost access ends at once for
// the installation. In the busy tenant itself it ends before anything there
// serves again: the role that comes back revives nothing.
func TestBusyTenantKeepsNoAccess(t *testing.T) {
	s := newTenantSite(t)
	s.loopbackLDAP()
	provider := cellLogin(t, s.a.API.Handler())
	configureAlpha(t, s.world, s.a, provider)
	d := ldapdouble.Start(t, s.clk, ldapdouble.Options{})
	code := s.useLDAP(provider, tenantLDAPPath, d, groupRole(ldapdouble.GroupDN, "admin", ""), groupRole(ldapdouble.LowerGroupDN, "viewer", ""))["code"]
	groups := func(admin, viewer bool) { d.Mapped.Store(admin); d.LowerMapped.Store(viewer) }
	approve := func(c cellClient) string {
		return id(s.world, c.must(t, 201, "POST", tenantApprovals, joined(s.issueApproval(), map[string]any{"password": ldapdouble.Password})))
	}
	signIn := func() cellClient {
		s.clk.Advance(2 * time.Minute)
		return s.directorySignIn(code)
	}
	role := func(c cellClient) any { return s.accountOf(c)["user"].(map[string]any)["role"] }
	account := s.accountOf(signIn())["user"].(map[string]any)["id"].(string)
	alpha := s.cell("alpha")

	free := s.busy("beta")
	c := signIn() // with the same groups
	approval := approve(c)
	groups(false, true)
	if lower := signIn(); role(lower) != "viewer" || role(c) != "viewer" {
		t.Fatal("the lower role does not count at once")
	}
	if !s.revoked(alpha, approval) {
		t.Fatal("an unrelated busy tenant kept the approval of a lowered role in force")
	}
	groups(true, false)
	c = signIn()
	approval = approve(c)
	groups(false, false)
	s.refusedSignIn(code, ldapdouble.Password)
	s.want(c, 401, "GET", "/api/v1/session", nil)
	if !s.revoked(alpha, approval) {
		t.Fatal("an unrelated busy tenant kept the approval of a lost role in force")
	}
	free()

	for _, tc := range []struct {
		name string
		lose func(cellClient)
	}{
		{"sign-in", func(cellClient) { s.refusedSignIn(code, ldapdouble.Password) }},
		{"confirmation", func(c cellClient) {
			s.want(c, 403, "POST", tenantApprovals, joined(s.issueApproval(), map[string]any{"password": ldapdouble.Password}))
		}},
	} {
		groups(true, false)
		c = signIn()
		approval = approve(c)
		free = s.busy("alpha")
		groups(false, false)
		tc.lose(c)
		s.want(c, 401, "GET", "/api/v1/session", nil)
		if s.revoked(alpha, approval) {
			t.Fatalf("%s: the test reached the busy tenant", tc.name)
		}
		groups(true, false)
		c = signIn()
		free()
		c.must(t, 200, "GET", "/api/v1/certificates", nil) // the first request in the tenant
		if !s.revoked(alpha, approval) || s.count(alpha, `SELECT count(*) FROM users WHERE id=? AND disabled=0 AND role='admin'`, account) != 1 {
			t.Fatalf("%s: the returned role found the old approval in force", tc.name)
		}
		if next := approve(c); s.revoked(alpha, next) {
			t.Fatalf("%s: a new approval ended with the old ones", tc.name)
		}
	}
}

// A person loses the role in one tenant and keeps one in a tenant that is not
// open. No session can be opened then, and the lost role is lost all the same.
func TestLostRoleCountsWithoutSession(t *testing.T) {
	s := newTenantSite(t)
	s.loopbackLDAP()
	provider := cellLogin(t, s.a.API.Handler())
	configureAlpha(t, s.world, s.a, provider)
	d := ldapdouble.Start(t, s.clk, ldapdouble.Options{})
	d.LowerMapped.Store(true)
	s.useLDAP(provider, ldapPath, d, groupRole(ldapdouble.GroupDN, "admin", "alpha"), groupRole(ldapdouble.LowerGroupDN, "viewer", "beta"))
	alpha := s.cell("alpha")
	c := s.directorySignIn(nil)
	approval := id(s.world, c.must(t, 201, "POST", tenantApprovals, joined(s.issueApproval(), map[string]any{"password": ldapdouble.Password})))
	s.want(provider, 200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": "active", "state": "suspended"})
	d.Mapped.Store(false)
	s.refusedSignIn(nil, ldapdouble.Password)
	s.want(c, 401, "GET", "/api/v1/session", nil)
	if !s.revoked(alpha, approval) {
		t.Fatal("the approval of the lost role is in force")
	}
	if n := s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM audit_log WHERE action='user.access_withdrawn' AND json_extract(detail,'$.tenants.alpha')=''`); n != 1 {
		t.Fatalf("%d entries about the lost role", n)
	}
	d.Mapped.Store(true)
	s.clk.Advance(2 * time.Minute)
	s.directorySignIn(nil).must(t, 200, "GET", "/api/v1/certificates", nil)
	if !s.revoked(alpha, approval) {
		t.Fatal("the returned role found the old approval in force")
	}
}

// What the platform has committed is answered as done. A tenant that cannot
// follow serves nothing until it can; a missing entry of its own journal comes
// later by itself.
func TestDirectoryChangeAfterCommit(t *testing.T) {
	w, opt := cellWorld(t)
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	s := &tenantSite{w, t, a}
	defer func() { cellOK(t, s.a.Close()) }()
	s.loopbackLDAP()
	provider := cellLogin(t, s.a.API.Handler())
	configureAlpha(t, s.world, s.a, provider)
	d := ldapdouble.Start(t, s.clk, ldapdouble.Options{})
	approve := func(code any) string {
		return id(s.world, s.directorySignIn(code).must(t, 201, "POST", tenantApprovals, joined(s.issueApproval(), map[string]any{"password": ldapdouble.Password})))
	}
	group := groupRole(ldapdouble.GroupDN, "admin", "")
	cfg := s.useLDAP(provider, tenantLDAPPath, d, group)
	alpha := s.cell("alpha")
	exec := func(query string) {
		_, err := alpha.ExecContext(s.ctx, query)
		cellOK(t, err)
	}
	off := func(root string, version any) {
		t.Helper()
		if got := provider.must(t, 200, "POST", root+"/deactivate", map[string]any{"version": version, "ownPassword": adminPassword}); got["active"] != false {
			t.Fatalf("answer after switching off: %v", got)
		}
	}
	finished := func(action string) int {
		return s.count(alpha, `SELECT count(*) FROM audit_log WHERE action=? AND outcome='ok' AND json_extract(detail,'$.configVersion')>0 AND json_extract(detail,'$.correlationId')<>''`, action)
	}

	// Only the final entry fails.
	approval := approve(cfg["code"])
	exec(`CREATE TRIGGER stop_final BEFORE INSERT ON audit_log WHEN NEW.action='sign_in.deactivated' AND NEW.outcome='ok' BEGIN SELECT RAISE(ABORT,'stopped'); END`)
	off(tenantLDAPPath, cfg["version"])
	if got := provider.must(t, 200, "GET", tenantLDAPPath+"/config", nil); got["active"] != false || !s.revoked(alpha, approval) || finished("sign_in.deactivated") != 0 {
		t.Fatalf("after a change without its final entry: %v", got)
	}
	exec(`DROP TRIGGER stop_final`)
	s.want(provider, 200, "GET", "/api/v1/certificates", nil)
	s.want(provider, 200, "GET", "/api/v1/certificates", nil)
	if finished("sign_in.deactivated") != 1 {
		t.Fatal("the final entry did not follow, or followed twice")
	}

	// The withdrawal in one tenant fails: that tenant waits, no other one does.
	customer := s.person("customer", map[string]authz.Role{"beta": authz.Admin}, "beta")
	shared := s.useLDAP(provider, ldapPath, d, groupRole(ldapdouble.GroupDN, "admin", "alpha"))
	approval = approve(nil)
	exec(`CREATE TRIGGER stop_revocation BEFORE UPDATE OF revoked_ms ON approvals BEGIN SELECT RAISE(ABORT,'stopped'); END`)
	off(ldapPath, shared["version"])
	s.want(provider, 503, "GET", "/api/v1/certificates", nil)
	s.want(customer, 200, "GET", "/api/v1/certificates", nil)
	if s.revoked(alpha, approval) || !strings.Contains(s.logs.String(), "the tenant stays closed until it has ended the access that was withdrawn") {
		t.Fatal("the tenant that could not follow does not say so")
	}
	exec(`DROP TRIGGER stop_revocation`)
	s.want(provider, 200, "GET", "/api/v1/certificates", nil)
	if !s.revoked(alpha, approval) {
		t.Fatal("the tenant served with the approval still in force")
	}

	// The server stops right after the platform's commit.
	cfg = s.useLDAP(provider, tenantLDAPPath, d, group)
	approval = approve(cfg["code"])
	f, calls := s.a.API.SignIn, 0
	real := f.Tenant
	f.Tenant = func(ctx context.Context, id string) (authn.TenantDatabase, func(), bool, error) {
		if calls++; calls > 1 {
			return authn.TenantDatabase{}, nil, false, authn.ErrTenantBusy
		}
		return real(ctx, id)
	}
	off(tenantLDAPPath, cfg["version"])
	if s.revoked(alpha, approval) || finished("sign_in.deactivated") != 1 {
		t.Fatal("the test did not stop before the tenant followed")
	}
	cellOK(t, s.a.Close())
	for range 2 {
		s.a, err = app.New(w.ctx, w.cfg, opt)
		cellOK(t, err)
		alpha = s.cell("alpha")
		if !s.revoked(alpha, approval) || finished("sign_in.deactivated") != 2 {
			t.Fatal("the start did not finish what the platform had committed")
		}
		withdrawn := s.count(alpha, `SELECT count(*) FROM audit_log WHERE action='user.access_withdrawn'`)
		if each := s.count(alpha, `SELECT count(DISTINCT json_extract(detail,'$.correlationId')) FROM audit_log WHERE action='user.access_withdrawn'`); each != withdrawn || each != 3 {
			t.Fatalf("%d withdrawals with %d correlations", withdrawn, each)
		}
		if n := s.count(s.cell("beta"), `SELECT count(*) FROM audit_log WHERE action='user.access_withdrawn'`); n != 0 {
			t.Fatal("another tenant reads of the withdrawal")
		}
		cellOK(t, s.a.Close())
	}
	s.a, err = app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
}

// An account that was disabled and enabled again while a tenant was closed
// does not find its unused approvals there still in force.
func TestDisabledWhileTenantClosed(t *testing.T) {
	w, opt := cellWorld(t)
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	s := &tenantSite{w, t, a}
	defer func() { cellOK(t, s.a.Close()) }()
	provider := cellLogin(t, s.a.API.Handler())
	person := s.person("both", map[string]authz.Role{"alpha": authz.Viewer, "beta": authz.Admin}, "beta")
	account := s.accountOf(person)["user"].(map[string]any)["id"].(string)
	person.must(t, 200, "GET", "/api/v1/certificates", nil) // writes the copy
	_, err = s.cell("beta").ExecContext(s.ctx, `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms) VALUES('apr_left','single_use','active',?,1,9000000000000)`, account)
	cellOK(t, err)
	s.want(provider, 200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": "active", "state": "suspended"})
	s.a.TenantsPass(s.ctx) // ends the suspension
	s.a.TenantsPass(s.ctx) // closes the database
	for _, action := range []string{"/disable", "/enable"} {
		s.want(provider, 200, "POST", tenantUsers+"/"+account+action, map[string]any{"ownPassword": adminPassword})
	}
	s.want(provider, 200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": "suspended", "state": "active"})
	cellOK(t, s.a.Close())
	s.a, err = app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	if !s.revoked(s.cell("beta"), "apr_left") || s.count(s.cell("beta"), `SELECT count(*) FROM users WHERE id=? AND disabled=0 AND role='admin'`, account) != 1 {
		t.Fatal("the approval survived, or the account lost the role it has again")
	}
}

// An account can be disabled while one of its tenants is being suspended. When
// the suspension is taken back, the tenant follows before it serves.
func TestDisabledWhileTenantIsSuspending(t *testing.T) {
	s := newTenantSite(t)
	provider := cellLogin(t, s.a.API.Handler())
	person := s.person("both", map[string]authz.Role{"alpha": authz.Viewer, "beta": authz.Admin}, "beta")
	account := s.accountOf(person)["user"].(map[string]any)["id"].(string)
	person.must(t, 200, "GET", "/api/v1/certificates", nil) // writes the copy
	beta := s.cell("beta")
	_, err := beta.ExecContext(s.ctx, `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms) VALUES('apr_left','single_use','active',?,1,9000000000000)`, account)
	cellOK(t, err)
	s.want(provider, 200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": "active", "state": "suspended"})
	s.want(provider, 200, "POST", tenantUsers+"/"+account+"/disable", map[string]any{"ownPassword": adminPassword})
	s.want(provider, 200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": "suspending", "state": "active"})
	if !s.revoked(beta, "apr_left") || s.count(beta, `SELECT count(*) FROM users WHERE id=? AND disabled=1`, account) != 1 {
		t.Fatal("the tenant serves again without the change")
	}
	s.want(person, 401, "GET", "/api/v1/certificates", nil)
}

// A copy that the platform does not know has no role there. It does not stand
// in the way of ending everybody else's access.
func TestUnknownCopyDoesNotBlockDirectory(t *testing.T) {
	s := newTenantSite(t)
	s.loopbackLDAP()
	provider := cellLogin(t, s.a.API.Handler())
	d := ldapdouble.Start(t, s.clk, ldapdouble.Options{})
	cfg := s.useLDAP(provider, tenantLDAPPath, d, groupRole(ldapdouble.GroupDN, "admin", ""))
	c := s.directorySignIn(cfg["code"])
	c.must(t, 200, "GET", "/api/v1/certificates", nil)
	_, err := s.cell("alpha").ExecContext(s.ctx, `INSERT INTO users(id,username,password_hash,role,disabled,created_ms,idp_tenant,idp_subject)
		SELECT 'usr_orphan','orphan','','viewer',0,1,idp_tenant,'other' FROM users WHERE idp_tenant LIKE 'ldap:%'`)
	cellOK(t, err)
	s.want(provider, 200, "POST", tenantLDAPPath+"/deactivate", map[string]any{"version": cfg["version"], "ownPassword": adminPassword})
	s.want(c, 401, "GET", "/api/v1/session", nil)
	s.want(provider, 200, "GET", "/api/v1/certificates", nil) // the tenant has followed and serves
}

// However many groups a tenant maps for its own directory, the installation's
// directory can still be switched on with a group for that tenant.
func TestTenantCannotFillDirectoryMappings(t *testing.T) {
	s := newTenantSite(t)
	s.loopbackLDAP()
	provider := cellLogin(t, s.a.API.Handler())
	customer := s.person("customer", map[string]authz.Role{"beta": authz.Admin}, "beta")
	d := ldapdouble.Start(t, s.clk, ldapdouble.Options{})
	code := s.useLDAP(customer, tenantLDAPPath, d, groupRole(ldapdouble.GroupDN, "admin", ""))["code"]
	for i := range 31 {
		_, err := s.a.Platform.DB.SQL().ExecContext(s.ctx, `INSERT INTO tenant_role_mappings(target,tenant_id,source,kind,value,display_name,role,created_ms)
			VALUES('beta','beta','ldap','group',?,'x','viewer',1)`, fmt.Sprintf("%v/%d", code, i))
		cellOK(t, err)
	}
	s.useLDAP(provider, ldapPath, d, groupRole(ldapdouble.GroupDN, "admin", "platform"), groupRole(ldapdouble.LowerGroupDN, "viewer", "beta"))
}

// The sign-in page names the tenant behind a code before the password is
// typed. Every code that opens nothing has the same answer.
func TestSignInPageNamesDirectory(t *testing.T) {
	s := newTenantSite(t)
	s.loopbackLDAP()
	provider := cellLogin(t, s.a.API.Handler())
	customer := s.person("customer", map[string]authz.Role{"beta": authz.Admin}, "beta")
	options := func(query string) string {
		t.Helper()
		status, body := (cellClient{handler: s.a.API.Handler()}).status(t, "GET", "/api/v1/auth/options"+query, nil)
		if status != 200 {
			t.Fatalf("options%s: %d %s", query, status, body)
		}
		return body
	}
	nothing := options("")
	d := ldapdouble.Start(t, s.clk, ldapdouble.Options{})
	cfg := s.useLDAP(customer, tenantLDAPPath, d, groupRole(ldapdouble.GroupDN, "admin", ""))
	code := fmt.Sprint(cfg["code"])
	var name string
	cellOK(t, s.a.Platform.DB.SQL().QueryRowContext(s.ctx, `SELECT name FROM tenants WHERE id='beta'`).Scan(&name))
	for _, typed := range []string{code, "%20" + strings.ToUpper(code)} {
		if got := options("?directory=" + typed); !strings.Contains(got, `"directoryTenant":"`+name+`"`) {
			t.Fatalf("the page does not name the tenant: %s", got)
		}
	}
	for _, other := range []string{"", "?directory=", "?directory=beta", "?directory=zzzz-zzzz-zzzz", "?directory=ldap", "?directory=" + strings.Repeat("z", 500), "?problem=&directory=%00"} {
		if got := options(other); got != nothing {
			t.Errorf("%q answers %s instead of %s", other, got, nothing)
		}
	}
	s.want(customer, 200, "POST", tenantLDAPPath+"/deactivate", map[string]any{"version": cfg["version"], "ownPassword": adminPassword})
	if got := options("?directory=" + code); got != nothing {
		t.Errorf("a directory that is off answers %s", got)
	}
	s.useLDAP(customer, tenantLDAPPath, d, groupRole(ldapdouble.GroupDN, "admin", ""))
	s.want(provider, 200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": "active", "state": "suspended"})
	if got := options("?directory=" + code); got != nothing {
		t.Errorf("a suspended tenant answers %s", got)
	}
}
