package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
)

const tenantLDAPPath = ldapPath + "/tenant"

// loopbackLDAP lets the test directories be reached. An added tenant may never
// connect to loopback, so its limits are left out here; the test of
// tenantLDAPClient in internal/app covers them. Which tenants are open still
// comes from the server.
func (s *tenantSite) loopbackLDAP() {
	f := s.a.API.SignIn
	real := f.LDAPClient
	f.LDAPClient = func(ctx context.Context, tenant string) (ldap.Client, error) {
		c, err := real(ctx, tenant)
		c.Guard, c.Policy = netguard.Guard{Resolver: ldapdouble.Resolver{}, LoopbackForTests: true}, netguard.Policy{}
		return c, err
	}
}

func groupRole(dn, role, target string) map[string]string {
	g := map[string]string{"group": dn, "displayName": dn, "role": role}
	if target != "" {
		g["target"] = target
	}
	return g
}

func tenantLDAPInput(d *ldapdouble.Server, groups ...map[string]string) map[string]any {
	in := ldapInput(d)
	in["directory"].(map[string]any)["groups"] = groups
	in["ownPassword"] = adminPassword
	return in
}

// useLDAP sets one directory up through the API and returns its settings.
func (s *tenantSite) useLDAP(c cellClient, root string, d *ldapdouble.Server, groups ...map[string]string) map[string]any {
	s.t.Helper()
	in := tenantLDAPInput(d, groups...)
	in["version"] = c.must(s.t, 200, "GET", root+"/config", nil)["version"]
	c.must(s.t, 200, "PUT", root+"/config", in)
	c.must(s.t, 200, "POST", root+"/test", map[string]any{"username": ldapdouble.Login, "password": ldapdouble.Password})
	cfg := c.must(s.t, 200, "GET", root+"/config", nil)
	cfg = c.must(s.t, 200, "POST", root+"/activate", map[string]any{"version": cfg["version"], "ownPassword": adminPassword})
	if cfg["active"] != true {
		s.t.Fatalf("settings after activation: %v", cfg)
	}
	return cfg
}

func directoryLogin(code any, password string) map[string]any {
	in := map[string]any{"source": "ldap", "username": ldapdouble.Login, "password": password}
	if code != nil {
		in["directory"] = code
	}
	return in
}

func (s *tenantSite) directorySignIn(code any) cellClient {
	s.t.Helper()
	return (cellClient{handler: s.a.API.Handler()}).enter(s.t, "/api/v1/session", directoryLogin(code, ldapdouble.Password))
}

// refusedSignIn returns the answer of a sign-in that must fail.
func (s *tenantSite) refusedSignIn(code any, password string) string {
	s.t.Helper()
	s.clk.Advance(2 * time.Minute) // the limit of sign-ins for one address
	status, body := (cellClient{handler: s.a.API.Handler()}).status(s.t, "POST", "/api/v1/session", directoryLogin(code, password))
	if status != 401 {
		s.t.Fatalf("sign-in with code %v: got %d want 401: %s", code, status, body)
	}
	return body
}

func (s *tenantSite) accountOf(c cellClient) map[string]any {
	s.t.Helper()
	return c.must(s.t, 200, "GET", "/api/v1/session", nil)
}

// Both kinds of directory at once: one of the installation, one of a tenant.
// The same person entry with the same name, DN and object ID is in both.
func TestTenantDirectories(t *testing.T) {
	s := newTenantSite(t)
	s.loopbackLDAP()
	platform := s.a.Platform.DB.SQL()
	provider := cellLogin(t, s.a.API.Handler())
	customer := s.person("customer", map[string]authz.Role{"beta": authz.Admin}, "beta")
	reader := s.person("reader", map[string]authz.Role{"beta": authz.Viewer}, "beta")
	options := func() string {
		_, body := (cellClient{handler: s.a.API.Handler()}).status(t, "GET", "/api/v1/auth/options", nil)
		return body
	}
	before := options()
	if !strings.Contains(before, `"ldap":true`) || !strings.Contains(before, `"directoryCode":true`) {
		t.Fatalf("sign-in options with tenants: %s", before)
	}
	nothing := s.refusedSignIn(nil, ldapdouble.Password)

	installation, own := ldapdouble.Start(t, s.clk, ldapdouble.Options{}), ldapdouble.Start(t, s.clk, ldapdouble.Options{})

	// Who may work on which directory.
	for _, c := range []cellClient{customer, reader} {
		s.want(c, 403, "GET", ldapPath+"/config", nil)
		s.want(c, 403, "PUT", ldapPath+"/config", tenantLDAPInput(own, groupRole(ldapdouble.GroupDN, "admin", "beta")))
		s.want(c, 403, "POST", ldapPath+"/test", map[string]any{"username": ldapdouble.Login, "password": ldapdouble.Password})
		s.want(c, 403, "POST", ldapPath+"/activate", map[string]any{"version": 1, "ownPassword": adminPassword})
		s.want(c, 403, "POST", ldapPath+"/deactivate", map[string]any{"version": 1, "ownPassword": adminPassword})
		s.want(c, 403, "POST", ldapPath+"/remove", map[string]any{"version": 1, "ownPassword": adminPassword})
	}
	s.want(reader, 403, "GET", tenantLDAPPath+"/config", nil)
	s.want(reader, 403, "PUT", tenantLDAPPath+"/config", tenantLDAPInput(own, groupRole(ldapdouble.GroupDN, "admin", "")))

	// A tenant's directory names no target at all, not even its own tenant.
	for _, target := range []string{"alpha", "beta", store.PlatformTarget} {
		s.want(customer, 400, "PUT", tenantLDAPPath+"/config", tenantLDAPInput(own, groupRole(ldapdouble.GroupDN, "admin", target)))
	}
	for name, in := range map[string]map[string]any{
		"no target":            tenantLDAPInput(installation, groupRole(ldapdouble.GroupDN, "admin", "")),
		"unknown tenant":       tenantLDAPInput(installation, groupRole(ldapdouble.GroupDN, "admin", "gamma")),
		"platform as a viewer": tenantLDAPInput(installation, groupRole(ldapdouble.GroupDN, "viewer", store.PlatformTarget)),
		"team access":          tenantLDAPInput(installation, groupRole(ldapdouble.GroupDN, "scoped", "alpha")),
	} {
		if code, body := provider.status(t, "PUT", ldapPath+"/config", in); code != 400 {
			t.Fatalf("%s: %d %s", name, code, body)
		}
	}
	unconfirmed := tenantLDAPInput(own, groupRole(ldapdouble.GroupDN, "admin", ""))
	delete(unconfirmed, "ownPassword")
	s.want(customer, 400, "PUT", tenantLDAPPath+"/config", unconfirmed)
	unconfirmed["ownPassword"] = "not the password"
	s.want(customer, 403, "PUT", tenantLDAPPath+"/config", unconfirmed)
	if n := s.count(platform, `SELECT (SELECT count(*) FROM tenant_ldap_sign_in)+(SELECT count(*) FROM ldap_sign_in)+(SELECT count(*) FROM secrets WHERE purpose='ldap-bind')`); n != 0 {
		t.Fatal("a refused change stored something")
	}

	proofs := len(s.spent("beta"))
	code := s.useLDAP(customer, tenantLDAPPath, own, groupRole(ldapdouble.GroupDN, "admin", ""))["code"].(string)
	if len(code) != 14 || len(s.spent("beta")) != proofs+2 {
		t.Fatalf("code %q, %d proofs", code, len(s.spent("beta"))-proofs)
	}
	s.useLDAP(provider, ldapPath, installation, groupRole(ldapdouble.GroupDN, "viewer", "alpha"))
	if after := options(); after != before {
		t.Fatalf("the sign-in page tells that a directory exists: %s", after)
	}
	if got := provider.must(t, 200, "GET", tenantLDAPPath+"/config", nil); got["version"] != float64(0) || got["code"] != "" {
		t.Fatalf("another tenant sees the directory: %v", got)
	}
	if n := s.count(s.cell("beta"), `SELECT count(*) FROM audit_log WHERE action IN ('sign_in.configured','sign_in.activated') AND outcome='ok' AND json_extract(detail,'$.correlationId') IS NOT NULL`); n != 2 {
		t.Fatalf("the tenant's journal has %d entries of its directory", n)
	}

	// The person named by the code, and nobody else, asks the tenant's directory.
	binds := installation.Binds.Load()
	inBeta := s.directorySignIn(strings.ToUpper(" " + code + " "))
	beta := s.accountOf(inBeta)
	if inBeta.tab != "beta" || fmt.Sprint(beta["tenantIds"]) != "[beta]" || beta["platformAdmin"] == true || beta["user"].(map[string]any)["role"] != "admin" {
		t.Fatalf("session through the tenant's directory: %v", beta)
	}
	if installation.Binds.Load() != binds {
		t.Fatal("the password went to a second directory")
	}
	binds = own.Binds.Load()
	inAlpha := s.directorySignIn(nil)
	alpha := s.accountOf(inAlpha)
	if inAlpha.tab != "alpha" || fmt.Sprint(alpha["tenantIds"]) != "[alpha]" || alpha["platformAdmin"] == true || alpha["user"].(map[string]any)["role"] != "viewer" {
		t.Fatalf("session through the installation's directory: %v", alpha)
	}
	if own.Binds.Load() != binds {
		t.Fatal("the password went to the tenant's directory")
	}
	if alpha["user"].(map[string]any)["id"] == beta["user"].(map[string]any)["id"] ||
		s.count(platform, `SELECT count(DISTINCT idp_tenant) FROM users WHERE idp_subject='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' AND idp_login='alice'`) != 2 {
		t.Fatal("two directories share an account")
	}
	// The account of an ordinary installation keeps its identity.
	if s.count(platform, `SELECT count(*) FROM users WHERE username='ldap:aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' AND idp_tenant='ldap'`) != 1 {
		t.Fatal("the identity of the installation's directory changed")
	}

	// Every refusal reads the same.
	for name, try := range map[string][2]any{"wrong password": {code, "wrong"}, "unknown code": {"zzzz-zzzz-zzzz", ldapdouble.Password}, "tenant ID": {"beta", ldapdouble.Password},
		"other realm": {"entra", ldapdouble.Password}, "wrong password without a code": {nil, "wrong"}} {
		if got := s.refusedSignIn(try[0], try[1].(string)); got != nothing {
			t.Errorf("%s answers %s instead of %s", name, got, nothing)
		}
	}
	if s.count(platform, `SELECT count(*) FROM audit_log WHERE detail LIKE '%zzzz-zzzz%'`) != 0 {
		t.Fatal("the journal keeps what somebody typed as a code")
	}

	// Mappings that no API writes still give nothing outside the tenant.
	claim := store.LDAPGroupClaim("ldap:"+code, ldapdouble.GroupUUID)
	for _, target := range []string{"alpha", store.PlatformTarget} {
		cellOK(t, store.CreateTenantRoleMapping(s.ctx, platform, store.TenantRoleMapping{DirectoryClaim: claim, Target: target, DisplayName: "planted", Role: "admin", Created: s.clk.Now()}))
	}
	for _, c := range []cellClient{inBeta, s.directorySignIn(code)} {
		if got := s.accountOf(c); fmt.Sprint(got["tenantIds"]) != "[beta]" || got["platformAdmin"] == true {
			t.Fatalf("a planted mapping gives access: %v", got)
		}
		s.want(c, 404, "POST", "/api/v1/session/switch", map[string]string{"tenantId": "alpha"})
		s.want(c, 403, "GET", "/api/v1/tenants", nil)
		s.want(c, 403, "GET", ldapPath+"/config", nil)
		s.want(c, 403, "PUT", ldapPath+"/config", with(tenantLDAPInput(own, groupRole(ldapdouble.GroupDN, "admin", store.PlatformTarget)), "ownPassword", ldapdouble.Password))
	}

	// The directory password confirms, once for each action.
	newUser := func(name string, more map[string]any) map[string]any {
		return joined(map[string]any{"username": name, "password": adminPassword, "role": "viewer"}, more)
	}
	s.want(inBeta, 400, "POST", tenantUsers, newUser("first", nil))
	s.want(inBeta, 400, "POST", tenantUsers, newUser("first", map[string]any{"reauthId": "sfl_unknown"}))
	s.want(inBeta, 403, "POST", tenantUsers, newUser("first", map[string]any{"ownPassword": adminPassword}))
	proofs, binds = len(s.spent("beta")), own.Binds.Load()
	s.want(inBeta, 201, "POST", tenantUsers, newUser("first", map[string]any{"ownPassword": ldapdouble.Password}))
	s.joinedProof("beta", "user.created", proofs)
	if own.Binds.Load() == binds || s.count(platform, `SELECT count(*) FROM audit_log WHERE action='session.reauthenticate' AND outcome='ok' AND json_extract(detail,'$.method')='ldap'`) != 1 {
		t.Fatal("the directory did not confirm")
	}
	s.want(inAlpha, 403, "POST", tenantUsers, newUser("second", map[string]any{"ownPassword": ldapdouble.Password}))

	// Nothing answers with a bind credential, and no journal has it.
	for _, c := range []cellClient{customer, provider} {
		for _, root := range []string{ldapPath, tenantLDAPPath} {
			if _, body := c.status(t, "GET", root+"/config", nil); strings.Contains(body, ldapdouble.BindDN) || strings.Contains(body, ldapdouble.BindPassword) {
				t.Fatal("the bind credential is readable")
			}
		}
	}
	for _, q := range []string{ldapdouble.BindPassword, ldapdouble.Password} {
		if s.count(platform, `SELECT count(*) FROM audit_log WHERE detail LIKE '%'||?||'%'`, q)+s.count(s.cell("beta"), `SELECT count(*) FROM audit_log WHERE detail LIKE '%'||?||'%'`, q) != 0 || strings.Contains(s.logs.String(), q) {
			t.Fatal("a directory password escaped into a journal or the log")
		}
	}
	// A secret opens only for the directory it was stored for.
	var secret string
	cellOK(t, platform.QueryRowContext(s.ctx, `SELECT bind_secret_id FROM tenant_ldap_sign_in WHERE tenant_id='beta'`).Scan(&secret))
	if _, err := s.a.Platform.Keys.Get(s.ctx, platform, secret, "ldap", "ldap-bind"); err == nil {
		t.Fatal("the bind credential of a tenant opens for the installation's directory")
	}
}

// The installation's directory can name several tenants and the platform.
func TestInstallationDirectoryTargets(t *testing.T) {
	s := newTenantSite(t)
	s.loopbackLDAP()
	provider := cellLogin(t, s.a.API.Handler())
	d := ldapdouble.Start(t, s.clk, ldapdouble.Options{})
	d.LowerMapped.Store(true)
	s.useLDAP(provider, ldapPath, d, groupRole(ldapdouble.GroupDN, "operator", "alpha"), groupRole(ldapdouble.GroupDN, "viewer", "beta"), groupRole(ldapdouble.LowerGroupDN, "admin", store.PlatformTarget))
	c := s.directorySignIn(nil)
	if got := s.accountOf(c); fmt.Sprint(got["tenantIds"]) != "[alpha beta]" || got["platformAdmin"] != true {
		t.Fatalf("platform administrator through a group: %v", got)
	}
	s.want(c, 200, "GET", "/api/v1/tenants", nil)
	// Another tenant's administrator loses nothing and gains nothing by it.
	customer := s.person("customer", map[string]authz.Role{"beta": authz.Admin}, "beta")
	s.want(customer, 403, "GET", ldapPath+"/config", nil)

	d.LowerMapped.Store(false)
	c = s.directorySignIn(nil)
	if got := s.accountOf(c); got["platformAdmin"] == true || got["user"].(map[string]any)["role"] != "operator" {
		t.Fatalf("after the platform group was taken away: %v", got)
	}
	s.want(c, 403, "GET", "/api/v1/tenants", nil)
	c = c.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	if got := s.accountOf(c); got["user"].(map[string]any)["role"] != "viewer" {
		t.Fatalf("role in the second tenant: %v", got)
	}
}

// Whatever takes a role away ends the sessions and the unused approvals that
// rested on it, in the same way as in an ordinary installation.
func TestTenantDirectoryEndsAccess(t *testing.T) {
	s := newTenantSite(t)
	s.loopbackLDAP()
	provider := cellLogin(t, s.a.API.Handler())
	configureAlpha(t, s.world, s.a, provider)
	d := ldapdouble.Start(t, s.clk, ldapdouble.Options{})
	groups := []map[string]string{groupRole(ldapdouble.GroupDN, "admin", ""), groupRole(ldapdouble.LowerGroupDN, "viewer", "")}
	code := s.useLDAP(provider, tenantLDAPPath, d, groups...)["code"]
	platform, cell := s.a.Platform.DB.SQL(), s.cell("alpha")
	version := func() any { return provider.must(t, 200, "GET", tenantLDAPPath+"/config", nil)["version"] }
	proof := map[string]any{"password": ldapdouble.Password}
	account := s.accountOf(s.directorySignIn(code))["user"].(map[string]any)["id"].(string)
	restore := func() {
		d.Mapped.Store(true)
		d.LowerMapped.Store(false)
		if provider.must(t, 200, "GET", tenantLDAPPath+"/config", nil)["active"] != true {
			s.useLDAP(provider, tenantLDAPPath, d, groups...)
		}
	}
	for _, tc := range []struct {
		name string
		end  func(cellClient)
		left string // the role in the tenant's copy, empty for a disabled one
		// kept: the session goes on with the lower role.
		kept bool
	}{
		{"membership lost at a sign-in", func(cellClient) { d.Mapped.Store(false); s.refusedSignIn(code, ldapdouble.Password) }, "", false},
		{"membership lost at a confirmation", func(c cellClient) {
			d.Mapped.Store(false)
			s.want(c, 403, "POST", tenantApprovals, joined(s.issueApproval(), proof))
		}, "", false},
		{"lower role at a confirmation", func(c cellClient) {
			d.Mapped.Store(false)
			d.LowerMapped.Store(true)
			s.want(c, 409, "POST", tenantApprovals, joined(s.issueApproval(), proof))
		}, "viewer", true},
		{"lower role at a sign-in", func(cellClient) {
			d.Mapped.Store(false)
			d.LowerMapped.Store(true)
			s.directorySignIn(code)
		}, "viewer", true},
		{"mapping removed", func(cellClient) {
			s.want(provider, 200, "PUT", tenantLDAPPath+"/config", ofVersion(version(), tenantLDAPInput(d, groups[1])))
		}, "", false},
		{"switched off", func(cellClient) {
			s.want(provider, 200, "POST", tenantLDAPPath+"/deactivate", map[string]any{"version": version(), "ownPassword": adminPassword})
			s.refusedSignIn(code, ldapdouble.Password)
		}, "", false},
		{"account disabled", func(cellClient) {
			s.want(provider, 200, "POST", tenantUsers+"/"+account+"/disable", map[string]any{"ownPassword": adminPassword})
			s.refusedSignIn(code, ldapdouble.Password)
			s.want(provider, 200, "POST", tenantUsers+"/"+account+"/enable", map[string]any{"ownPassword": adminPassword})
		}, "admin", false},
	} {
		c := s.directorySignIn(code)
		approval := id(s.world, c.must(t, 201, "POST", tenantApprovals, joined(s.issueApproval(), proof)))
		token := store.NewID("tok")
		_, err := cell.ExecContext(s.ctx, `INSERT INTO mcp_tokens(id,user_id,created_by,name,token_hash,created_ms,expires_ms) VALUES(?,?,?,?,randomblob(32),?,?)`, token, account, account, tc.name, store.Ms(s.clk.Now()), store.Ms(s.clk.Now().Add(time.Hour)))
		cellOK(t, err)
		tc.end(c)
		status := 401
		if tc.kept {
			status = 200
		}
		if got, body := c.status(t, "GET", "/api/v1/session", nil); got != status || tc.kept && !strings.Contains(body, `"role":"viewer"`) {
			t.Errorf("%s: the session answers %d %s", tc.name, got, body)
		}
		if s.count(cell, `SELECT count(*) FROM approvals WHERE id=? AND revoked_ms IS NOT NULL`, approval) != 1 {
			t.Errorf("%s: the approval is still in force", tc.name)
		}
		if s.count(cell, `SELECT count(*) FROM mcp_tokens WHERE id=? AND revoked_ms IS NOT NULL`, token) != 1 {
			t.Errorf("%s: the token is still in force", tc.name)
		}
		if tc.left == "" && (s.count(cell, `SELECT count(*) FROM users WHERE id=? AND disabled=1`, account) != 1 ||
			s.count(platform, `SELECT count(*) FROM platform_verified_groups WHERE user_id=?`, account)+s.count(platform, `SELECT count(*) FROM sessions WHERE user_id=?`, account) != 0) ||
			tc.left != "" && s.count(cell, `SELECT count(*) FROM users WHERE id=? AND disabled=0 AND role=?`, account, tc.left) != 1 {
			t.Errorf("%s: the account kept more than %q", tc.name, tc.left)
		}
		restore()
		if n := s.count(platform, `SELECT count(*) FROM tenant_role_mappings WHERE source='ldap'`); n != 2 {
			t.Fatalf("%s: %d mappings after setting up again", tc.name, n)
		}
	}
	if s.count(cell, `SELECT count(*) FROM audit_log WHERE action='user.access_withdrawn' AND object_id=?`, account) != 6 {
		t.Error("the tenant's journal misses a withdrawal")
	}

	// A directory that is removed and set up again is another directory.
	cfg := provider.must(t, 200, "POST", tenantLDAPPath+"/deactivate", map[string]any{"version": version(), "ownPassword": adminPassword})
	s.want(provider, 409, "POST", tenantLDAPPath+"/remove", map[string]any{"version": 1, "ownPassword": adminPassword})
	s.want(provider, 200, "POST", tenantLDAPPath+"/remove", map[string]any{"version": cfg["version"], "ownPassword": adminPassword})
	if s.count(platform, `SELECT (SELECT count(*) FROM tenant_ldap_sign_in)+(SELECT count(*) FROM secrets WHERE purpose='ldap-bind')+(SELECT count(*) FROM tenant_role_mappings WHERE source='ldap')`) != 0 {
		t.Fatal("the removal left settings, the bind credential or a mapping")
	}
	again := s.useLDAP(provider, tenantLDAPPath, d, groups...)["code"]
	s.refusedSignIn(code, ldapdouble.Password)
	if s.accountOf(s.directorySignIn(again))["user"].(map[string]any)["id"] == account {
		t.Fatal("a new directory took over the account of the removed one")
	}
}

// Suspension closes the tenant's directory. What changes while the tenant is
// closed counts before it serves again.
func TestTenantDirectoryOfSuspendedTenant(t *testing.T) {
	w, opt := cellWorld(t)
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	s := &tenantSite{w, t, a}
	defer func() { cellOK(t, s.a.Close()) }()
	s.loopbackLDAP()
	provider := cellLogin(t, s.a.API.Handler())
	customer := s.person("customer", map[string]authz.Role{"beta": authz.Admin}, "beta")
	own, shared := ldapdouble.Start(t, s.clk, ldapdouble.Options{}), ldapdouble.Start(t, s.clk, ldapdouble.Options{})
	code := s.useLDAP(customer, tenantLDAPPath, own, groupRole(ldapdouble.GroupDN, "admin", ""))["code"]
	s.useLDAP(provider, ldapPath, shared, groupRole(ldapdouble.GroupDN, "admin", "beta"), groupRole(ldapdouble.LowerGroupDN, "viewer", "alpha"))
	c, both := s.directorySignIn(code), s.directorySignIn(nil)
	for _, in := range []cellClient{c, both} {
		in.must(t, 200, "GET", tenantUsers, nil)
		in.must(t, 200, "GET", "/api/v1/certificates", nil) // writes the copy
	}
	if n := s.count(s.cell("beta"), `SELECT count(*) FROM users WHERE idp_login='alice' AND role='admin' AND disabled=0`); n != 2 {
		t.Fatalf("%d copies", n)
	}
	wrong := s.refusedSignIn(code, "wrong")
	s.want(provider, 200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": "active", "state": "suspended"})
	for _, in := range []cellClient{c, both, customer} {
		s.want(in, 401, "GET", "/api/v1/session", nil)
	}
	asked := own.Connections.Load()
	if got := s.refusedSignIn(code, ldapdouble.Password); got != wrong {
		t.Fatalf("a suspended tenant answers %s", got)
	}
	if own.Connections.Load() != asked {
		t.Fatal("the password went to the directory of a suspended tenant")
	}
	s.refusedSignIn(nil, ldapdouble.Password)

	// The shared directory drops beta's group while beta is closed.
	cfg := provider.must(t, 200, "GET", ldapPath+"/config", nil)
	s.want(provider, 200, "POST", ldapPath+"/deactivate", map[string]any{"version": cfg["version"], "ownPassword": adminPassword})
	s.a.TenantsPass(s.ctx) // ends the suspension
	s.a.TenantsPass(s.ctx) // closes the database
	s.want(provider, 200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": "suspended", "state": "active"})
	cellOK(t, s.a.Close())
	s.a, err = app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	s.loopbackLDAP()
	if n := s.count(s.cell("beta"), `SELECT count(*) FROM users WHERE idp_login='alice' AND idp_tenant='ldap' AND disabled=1`); n != 1 {
		t.Fatal("the tenant opened with the role that was taken away meanwhile")
	}
	if n := s.count(s.cell("beta"), `SELECT count(*) FROM users WHERE idp_login='alice' AND idp_tenant<>'ldap' AND disabled=0 AND role='admin'`); n != 1 {
		t.Fatal("the account of the other directory lost its role")
	}
	if got := s.accountOf(s.directorySignIn(code)); fmt.Sprint(got["tenantIds"]) != "[beta]" {
		t.Fatalf("after reactivation: %v", got)
	}
	s.refusedSignIn(nil, ldapdouble.Password)
}

// A directory that accepts connections and never answers holds up its own
// people only.
func TestStalledTenantDirectory(t *testing.T) {
	s := newTenantSite(t)
	s.loopbackLDAP()
	provider := cellLogin(t, s.a.API.Handler())
	customer := s.person("customer", map[string]authz.Role{"beta": authz.Admin}, "beta")
	own, shared := ldapdouble.Start(t, s.clk, ldapdouble.Options{}), ldapdouble.Start(t, s.clk, ldapdouble.Options{})
	code := s.useLDAP(customer, tenantLDAPPath, own, groupRole(ldapdouble.GroupDN, "viewer", ""))["code"]
	s.useLDAP(provider, ldapPath, shared, groupRole(ldapdouble.GroupDN, "viewer", "alpha"))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	cellOK(t, err)
	defer ln.Close()
	stalled := net.JoinHostPort(ldapdouble.Host, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
	_, err = s.a.Platform.DB.SQL().ExecContext(s.ctx, `UPDATE tenant_ldap_sign_in SET config=json_set(config,'$.servers',json(?))`, `["`+stalled+`"]`)
	cellOK(t, err)
	answer := make(chan int, 1)
	go func() {
		raw, _ := json.Marshal(directoryLogin(code, ldapdouble.Password))
		req := httptest.NewRequest("POST", "https://127.0.0.1/api/v1/session", strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		resp := httptest.NewRecorder()
		s.a.API.Handler().ServeHTTP(resp, req)
		answer <- resp.Code
	}()
	conn, err := ln.Accept()
	cellOK(t, err)
	s.directorySignIn(nil)
	cellLogin(t, s.a.API.Handler())
	s.want(customer, 200, "GET", tenantLDAPPath+"/config", nil) // nothing is locked meanwhile
	select {
	case got := <-answer:
		t.Fatalf("the stalled sign-in had answered %d already", got)
	default:
	}
	cellOK(t, conn.Close())
	if got := <-answer; got != 401 {
		t.Fatalf("a directory that is down answers %d", got)
	}
	// It still answers like a wrong password, and the others are not slowed.
	cellOK(t, ln.Close())
	for range 7 {
		s.clk.Advance(2 * time.Minute)
		s.directorySignIn(nil)
	}
}

var tenantLDAPRoutes = []string{"GET " + tenantLDAPPath + "/config", "PUT " + tenantLDAPPath + "/config", "POST " + tenantLDAPPath + "/test",
	"POST " + tenantLDAPPath + "/activate", "POST " + tenantLDAPPath + "/deactivate", "POST " + tenantLDAPPath + "/remove"}

// exerciseTenantLDAP uses every route once through the client that checks
// requests and answers against the API description.
func exerciseTenantLDAP(t *testing.T) *world {
	t.Helper()
	s := newTenantSite(t)
	s.loopbackLDAP()
	s.srv = httptest.NewTLSServer(s.a.API.Handler())
	defer s.srv.Close()
	d := ldapdouble.Start(t, s.clk, ldapdouble.Options{})
	admin, tab := s.admin(), map[string]string{httpapi.TenantHeader: "alpha"}
	do := func(method, path string, body any) map[string]any {
		t.Helper()
		code, out := admin.do(method, tenantLDAPPath+path, body, tab)
		if code != 200 {
			t.Fatalf("%s %s: %d %v", method, path, code, out)
		}
		return out
	}
	do("PUT", "/config", tenantLDAPInput(d, groupRole(ldapdouble.GroupDN, "viewer", "")))
	do("POST", "/test", map[string]any{"username": ldapdouble.Login, "password": ldapdouble.Password})
	cfg := do("GET", "/config", nil)
	cfg = do("POST", "/activate", map[string]any{"version": cfg["version"], "ownPassword": adminPassword})
	person := s.newClient()
	if code, out := person.do("POST", "/api/v1/session", directoryLogin(cfg["code"], ldapdouble.Password), nil); code != 200 || out["activeTenantId"] != "alpha" {
		t.Fatalf("sign-in: %d %v", code, out)
	}
	cfg = do("POST", "/deactivate", map[string]any{"version": cfg["version"], "ownPassword": adminPassword})
	do("POST", "/remove", map[string]any{"version": cfg["version"], "ownPassword": adminPassword})
	return s.world
}
