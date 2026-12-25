package e2e_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	tenantUsers    = "/api/v1/users"
	secondPassword = "another long enough password"
)

func (s *tenantSite) signIn(name, password string) (cellClient, int) {
	s.t.Helper()
	c := cellClient{handler: s.a.API.Handler()}
	body := map[string]string{"username": name, "password": password}
	code, _ := c.status(s.t, "POST", "/api/v1/session", body)
	if code != 200 {
		return c, code
	}
	return c.enter(s.t, "/api/v1/session", body), code
}

func (s *tenantSite) userID(name string) string {
	s.t.Helper()
	u, err := store.GetUserByName(s.ctx, s.a.Platform.DB.SQL(), name)
	cellOK(s.t, err)
	return u.ID
}

func (s *tenantSite) users(c cellClient) map[string]map[string]any {
	s.t.Helper()
	out := map[string]map[string]any{}
	for _, u := range objects(c.must(s.t, 200, "GET", tenantUsers, nil)["users"]) {
		out[u["name"].(string)] = u
	}
	return out
}

func (s *tenantSite) journaled(db *sql.DB, action, user, outcome string) int {
	s.t.Helper()
	return s.count(db, `SELECT count(*) FROM audit_log WHERE action=? AND object_id=? AND outcome=?`, action, user, outcome)
}

// One customer's administrator manages the customer's accounts, and nothing
// that opens more than the customer's tenant.
func TestTenantAccounts(t *testing.T) {
	s := newTenantSite(t)
	proof := map[string]any{"ownPassword": adminPassword}
	provider := cellLogin(t, s.a.API.Handler())
	customer := s.person("customer", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	viewer := s.person("reader", map[string]authz.Role{"alpha": authz.Viewer}, "alpha")
	other := s.person("other-customer", map[string]authz.Role{"beta": authz.Admin}, "beta")
	platform, cell := s.a.Platform.DB.SQL(), s.cell("alpha")

	// The list shows who can enter this tenant, and nobody else.
	list := s.users(customer)
	if len(list) != 3 || list["other-customer"] != nil || list["admin"]["shared"] != true || list["admin"]["readOnly"] != true || list["reader"]["readOnly"] != nil || list["reader"]["role"] != "viewer" {
		t.Fatalf("accounts of the customer: %v", list)
	}
	if list := s.users(provider); list["customer"]["readOnly"] != nil || list["other-customer"] != nil {
		t.Fatalf("accounts for the provider: %v", list)
	}
	s.want(viewer, 403, "GET", tenantUsers, nil)

	// Create.
	create := map[string]any{"username": "clerk", "password": secondPassword, "role": "operator"}
	noCSRF := customer
	noCSRF.csrf = ""
	s.want(noCSRF, 403, "POST", tenantUsers, joined(create, proof))
	s.want(viewer, 403, "POST", tenantUsers, joined(create, proof))
	before := len(s.spent("alpha"))
	s.want(customer, 400, "POST", tenantUsers, create)
	s.want(customer, 403, "POST", tenantUsers, joined(create, map[string]any{"ownPassword": "not the password"}))
	s.want(customer, 409, "POST", tenantUsers, joined(create, map[string]any{"username": "other-customer", "ownPassword": adminPassword}))
	s.want(customer, 400, "POST", tenantUsers, joined(create, map[string]any{"role": "platform", "ownPassword": adminPassword}))
	if len(s.spent("alpha")) != before {
		t.Fatal("a refused request used up a proof")
	}
	clerk := customer.must(t, 201, "POST", tenantUsers, joined(create, proof))["id"].(string)
	spent := s.spent("alpha")
	if len(spent) != before+1 || s.count(cell, `SELECT count(*) FROM audit_log WHERE action='user.created' AND object_id=? AND json_extract(detail,'$.confirmationId')=?`, clerk, spent[before]) != 1 {
		t.Fatal("the tenant's event does not name the proof")
	}
	if s.journaled(platform, "user.created", clerk, "ok") != 1 || s.journaled(cell, "user.created", clerk, "ok") != 1 || s.count(s.cell("beta"), `SELECT count(*) FROM audit_log WHERE object_id=?`, clerk) != 0 {
		t.Fatal("the new account is not in the right journals")
	}
	if s.count(platform, `SELECT count(*) FROM tenant_members WHERE user_id=? AND target='alpha' AND role='operator'`, clerk) != 1 || s.count(platform, `SELECT count(*) FROM tenant_members WHERE user_id=?`, clerk) != 1 {
		t.Fatal("the new account has another role than the one given")
	}
	if s.count(cell, `SELECT count(*) FROM users WHERE id=? AND role='operator' AND password_hash=''`, clerk) != 1 {
		t.Fatal("the tenant's copy of the account is missing or holds a credential")
	}
	session, code := s.signIn("clerk", secondPassword)
	if code != 200 || session.tab != "alpha" {
		t.Fatalf("the new account signs in: %d %q", code, session.tab)
	}

	// Another customer cannot find the account, whatever it asks.
	path := tenantUsers + "/" + clerk
	changes := []struct {
		path string
		body map[string]any
	}{{"/role", map[string]any{"role": "viewer"}}, {"/reset-password", map[string]any{"password": adminPassword}}, {"/disable", nil}, {"/enable", nil}, {"/retire", nil}}
	for _, c := range changes {
		s.want(other, 404, "POST", path+c.path, joined(c.body, proof))
		s.want(viewer, 403, "POST", path+c.path, joined(c.body, proof))
		s.want(customer, 400, "POST", path+c.path, c.body)
		// Neither the provider's account nor the own one.
		s.want(customer, 409, "POST", tenantUsers+"/"+s.userID("admin")+c.path, joined(c.body, proof))
		s.want(customer, 409, "POST", tenantUsers+"/"+s.userID("customer")+c.path, joined(c.body, proof))
	}
	s.want(other, 404, "GET", path+"/approvals", nil)
	s.want(customer, 200, "GET", path+"/approvals", nil)
	if s.count(platform, `SELECT count(*) FROM users WHERE id=? AND disabled=0 AND retired=0`, clerk) != 1 {
		t.Fatal("a refused change was made")
	}

	// Role: the sessions end and the copy follows.
	s.want(customer, 200, "POST", path+"/role", joined(map[string]any{"role": "admin"}, proof))
	s.want(session, 401, "GET", "/api/v1/certificates", nil)
	if s.count(cell, `SELECT count(*) FROM users WHERE id=? AND role='admin'`, clerk) != 1 || s.users(customer)["clerk"]["role"] != "admin" {
		t.Fatal("the new role did not reach the tenant")
	}
	s.want(customer, 409, "POST", path+"/role", joined(map[string]any{"role": "admin"}, proof))

	// Password.
	s.want(customer, 200, "POST", path+"/reset-password", joined(map[string]any{"password": adminPassword}, proof))
	if _, code := s.signIn("clerk", secondPassword); code != 401 {
		t.Fatalf("the old password: %d", code)
	}
	session, _ = s.signIn("clerk", adminPassword)

	// Disabling ends what the account gave and holds in this tenant.
	configureAlpha(t, s.world, s.a, provider)
	s.want(provider, 200, "PUT", "/api/v1/settings/mcp", joined(map[string]any{"enabled": true}, proof))
	session.must(t, 201, "POST", tenantApprovals, joined(s.issueApproval(), map[string]any{"password": adminPassword}))
	token := session.must(t, 201, "POST", "/api/v1/mcp/tokens", joined(map[string]any{"name": "assistant", "scopes": []string{"certificates:read"}}, proof))["token"].(string)
	if s.mcp(token) != 200 {
		t.Fatal("the token does not work")
	}
	if given := objects(customer.must(t, 200, "GET", path+"/approvals", nil)["singleUse"]); len(given) != 1 {
		t.Fatalf("approvals of the account: %v", given)
	}
	disabled := customer.must(t, 200, "POST", path+"/disable", proof)
	if disabled["disabled"] != true || len(objects(disabled["revokedApprovals"])) != 1 {
		t.Fatalf("disabled: %v", disabled)
	}
	s.want(session, 401, "GET", "/api/v1/certificates", nil)
	if _, code := s.signIn("clerk", adminPassword); code != 401 || s.mcp(token) != 401 {
		t.Fatal("the disabled account still works")
	}
	if s.count(cell, `SELECT count(*) FROM users WHERE id=? AND disabled=1`, clerk) != 1 {
		t.Fatal("the copy of the disabled account is enabled")
	}
	s.want(customer, 200, "POST", path+"/enable", proof)
	if s.mcp(token) != 401 || s.count(cell, `SELECT count(*) FROM users WHERE id=? AND disabled=0 AND role='admin'`, clerk) != 1 {
		t.Fatal("enabling restored a token or left the copy disabled")
	}

	// The own password.
	session, _ = s.signIn("clerk", adminPassword)
	s.want(session, 403, "POST", "/api/v1/session/password", map[string]any{"ownPassword": "not the password", "password": secondPassword})
	s.want(session, 200, "POST", "/api/v1/session/password", map[string]any{"ownPassword": adminPassword, "password": secondPassword})
	s.want(session, 401, "GET", "/api/v1/certificates", nil)
	if _, code := s.signIn("clerk", secondPassword); code != 200 {
		t.Fatalf("the new password: %d", code)
	}

	// Retirement is final and the history stays.
	s.want(customer, 200, "POST", path+"/retire", proof)
	s.want(customer, 404, "POST", path+"/enable", proof)
	if row := s.users(customer)["clerk"]; row["retired"] != true || row["readOnly"] != nil {
		t.Fatalf("the retired account: %v", row)
	}
	if _, code := s.signIn("clerk", secondPassword); code != 401 {
		t.Fatalf("a retired account signs in: %d", code)
	}
}

// The provider changes an account that several customers know. It takes effect
// in every tenant, also in one that was not available.
func TestTenantSharedAccounts(t *testing.T) {
	w, opt := cellWorld(t)
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	s := &tenantSite{w, t, a}
	defer func() { cellOK(t, s.a.Close()) }()
	proof := map[string]any{"ownPassword": adminPassword}
	provider := cellLogin(t, s.a.API.Handler())
	engineer := s.person("engineer", map[string]authz.Role{"alpha": authz.Admin, "beta": authz.Admin}, "beta")
	id := s.userID("engineer")
	s.want(cellLogin(t, s.a.API.Handler()).enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"}), 200, "PUT", "/api/v1/settings/mcp", joined(map[string]any{"enabled": true}, proof))
	mint := func() string {
		t.Helper()
		return engineer.must(t, 201, "POST", "/api/v1/mcp/tokens", joined(map[string]any{"name": "assistant", "scopes": []string{"certificates:read"}}, proof))["token"].(string)
	}
	token := mint()

	// The provider's last administrator stays.
	if other := s.person("alpha-only", map[string]authz.Role{"alpha": authz.Admin}, "alpha"); true {
		s.want(other, 409, "POST", tenantUsers+"/"+id+"/reset-password", joined(map[string]any{"password": secondPassword}, proof))
	}
	s.want(provider, 409, "POST", tenantUsers+"/"+s.userID("admin")+"/disable", proof)

	path := tenantUsers + "/" + id
	s.want(provider, 200, "POST", path+"/disable", proof)
	if s.mcp(token) != 401 || s.count(s.cell("beta"), `SELECT count(*) FROM users WHERE id=? AND disabled=1`, id) != 1 || s.journaled(s.cell("beta"), "user.access_withdrawn", id, "ok") != 1 {
		t.Fatal("the other tenant did not hear of it")
	}
	s.want(provider, 200, "POST", path+"/enable", proof)
	// A role in one tenant leaves the other alone.
	s.want(provider, 200, "POST", path+"/role", joined(map[string]any{"role": "viewer"}, proof))
	if s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM tenant_members WHERE user_id=? AND (target='alpha' AND role='viewer' OR target='beta' AND role='admin')`, id) != 2 {
		t.Fatal("the role of the other tenant changed")
	}

	// The other tenant fails: the change is made, and that tenant stays closed
	// until it has followed.
	engineer, _ = s.signIn("engineer", adminPassword)
	if engineer.tab != "beta" {
		engineer = engineer.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	}
	w.clk.Advance(time.Minute)
	token = mint()
	beta := s.cell("beta")
	_, err = beta.ExecContext(s.ctx, `CREATE TRIGGER stop_here BEFORE UPDATE OF disabled ON users BEGIN SELECT RAISE(ABORT,'stopped'); END`)
	cellOK(t, err)
	s.want(provider, 200, "POST", path+"/disable", proof)
	if s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM users WHERE id=? AND disabled=1`, id) != 1 || s.mcp(token) == 200 || s.a.API.SessionCell(s.ctx, "beta") != nil {
		t.Fatal("a tenant that cannot follow kept the access")
	}
	_, err = beta.ExecContext(s.ctx, `DROP TRIGGER stop_here`)
	cellOK(t, err)
	if s.a.API.SessionCell(s.ctx, "beta") == nil || s.mcp(token) != 401 {
		t.Fatal("the tenant did not follow")
	}
	s.want(provider, 200, "POST", path+"/enable", proof)

	// The tenant is not open while the platform changes the account, or is
	// restored from an older backup afterwards: it catches up before it serves.
	w.clk.Advance(time.Minute)
	s.want(provider, 200, "POST", path+"/disable", proof)
	_, err = beta.ExecContext(s.ctx, `UPDATE users SET disabled=0 WHERE id=?`, id)
	cellOK(t, err)
	_, err = beta.ExecContext(s.ctx, `UPDATE mcp_tokens SET revoked_ms=NULL,revoked_reason='' WHERE user_id=?`, id)
	cellOK(t, err)
	withdrawn := s.journaled(beta, "user.access_withdrawn", id, "ok")
	cellOK(t, s.a.Close())
	s.a, err = app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	if s.count(s.cell("beta"), `SELECT count(*) FROM users WHERE id=? AND disabled=1`, id) != 1 || s.count(s.cell("beta"), `SELECT count(*) FROM mcp_tokens WHERE user_id=? AND revoked_ms IS NULL`, id) != 0 ||
		s.journaled(s.cell("beta"), "user.access_withdrawn", id, "ok") != withdrawn+1 {
		t.Fatal("the tenant started with withdrawn access")
	}
}

// A tenant can neither make nor see the installation's backups, so their age
// is no alert of a tenant: nobody there could ever close it.
func TestTenantBackupAlert(t *testing.T) {
	s := newTenantSite(t)
	configureAlpha(t, s.world, s.a, cellLogin(t, s.a.API.Handler()))
	svc := s.a.API.SessionCell(s.ctx, "alpha").Service
	cellOK(t, store.CreateVersion(s.ctx, svc.DB.SQL(), store.Version{ID: store.NewID("ver"), CertificateID: s.certID, OrderID: store.NewID("order"), KeySecretID: store.NewID("sec"),
		NotBefore: s.clk.Now(), NotAfter: s.clk.Now().AddDate(0, 3, 0), Created: s.clk.Now()}))
	cellOK(t, svc.Schedule(s.ctx))
	if n := s.count(svc.DB.SQL(), `SELECT count(*) FROM alerts WHERE condition='backup_stale' AND state='open'`); n != 0 {
		t.Fatal("a tenant was told to make a backup it cannot make")
	}
}

// What a platform administrator disabled, a customer's administrator cannot
// enable, not even after disabling it once more. Their own disable they undo.
func TestTenantPlatformDisabledAccount(t *testing.T) {
	s := newTenantSite(t)
	proof := map[string]any{"ownPassword": adminPassword}
	provider := cellLogin(t, s.a.API.Handler())
	customer := s.person("customer", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	s.person("clerk", map[string]authz.Role{"alpha": authz.Operator}, "alpha")
	path := tenantUsers + "/" + s.userID("clerk")
	refused := func(when string) {
		t.Helper()
		before := len(s.spent("alpha"))
		code, body := customer.status(t, "POST", path+"/enable", proof)
		if code != 409 || !strings.Contains(body, `"a platform administrator disabled this account. Only a platform administrator can enable it again"`) {
			t.Fatalf("%s: enable answered %d %s", when, code, body)
		}
		if _, code := s.signIn("clerk", adminPassword); code != 401 || len(s.spent("alpha")) != before {
			t.Fatalf("%s: the refused request enabled the account or used up a proof", when)
		}
		if s.users(customer)["clerk"]["enableHeld"] != true || s.users(provider)["clerk"]["enableHeld"] != nil {
			t.Fatalf("%s: the list does not say who may enable the account", when)
		}
	}
	allowed := func(c cellClient, when string) {
		t.Helper()
		if s.users(c)["clerk"]["enableHeld"] != nil {
			t.Fatalf("%s: the list refuses what is allowed", when)
		}
		s.want(c, 200, "POST", path+"/enable", proof)
		if _, code := s.signIn("clerk", adminPassword); code != 200 {
			t.Fatalf("%s: the enabled account signs in: %d", when, code)
		}
	}

	s.want(customer, 200, "POST", path+"/disable", proof)
	allowed(customer, "own disable")

	s.want(provider, 200, "POST", path+"/disable", proof)
	refused("disabled by the provider")
	s.want(customer, 200, "POST", path+"/disable", proof)
	refused("disabled once more by the customer")
	allowed(provider, "the provider")

	s.want(customer, 200, "POST", path+"/disable", proof)
	allowed(customer, "own disable after the provider's was lifted")
	s.want(customer, 200, "POST", path+"/disable", proof)
	s.want(provider, 200, "POST", path+"/disable", proof)
	refused("disabled by the provider after the customer")
	allowed(provider, "the provider again")

	// Disabled before the installation had tenants: the platform has no event.
	_, err := s.a.Platform.DB.SQL().ExecContext(s.ctx, `UPDATE users SET disabled=1 WHERE username='clerk'`)
	cellOK(t, err)
	refused("disabled before the conversion")
	for range 2 {
		s.want(customer, 200, "POST", path+"/disable", proof)
		refused("disabled before the conversion and once more by the customer")
	}
	allowed(provider, "the provider after the conversion")
	s.want(customer, 200, "POST", path+"/disable", proof)
	allowed(customer, "own disable after the conversion")
}

// The platform decides together with the tenant in which the person acts. If
// that fails, nothing changed. Another tenant that fails stops nothing: it
// grants nothing until it has followed.
func TestTenantAccountChangeInPart(t *testing.T) {
	s := newTenantSite(t)
	proof := map[string]any{"ownPassword": adminPassword}
	alpha := cellLogin(t, s.a.API.Handler())
	provider := cellLogin(t, s.a.API.Handler()).enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	for _, c := range []cellClient{alpha, provider} {
		s.want(c, 200, "PUT", "/api/v1/settings/mcp", joined(map[string]any{"enabled": true}, proof))
	}
	engineer := s.person("engineer", map[string]authz.Role{"alpha": authz.Admin, "beta": authz.Admin}, "alpha")
	id := s.userID("engineer")
	mint := func(c cellClient) string {
		t.Helper()
		return c.must(t, 201, "POST", "/api/v1/mcp/tokens", joined(map[string]any{"name": "assistant", "scopes": []string{"certificates:read"}}, proof))["token"].(string)
	}
	enabled := func(db *sql.DB) bool {
		t.Helper()
		return s.count(db, `SELECT count(*) FROM users WHERE id=? AND disabled=0`, id) == 1
	}
	platform := s.a.Platform.DB.SQL()

	// The person acts in beta. Alpha comes first in the order of the names.
	token := mint(engineer)
	admin, err := store.GetUser(s.ctx, platform, s.userID("admin"))
	cellOK(t, err)
	stopped := errors.New("the confirmation is too old")
	_, _, err = s.a.Auth.ChangeTenantAccount(s.ctx, provider.cookie.Value, "beta", admin, authn.TenantAccountChange{Action: authn.DisableAccount, UserID: id}, authn.TenantAccountWrite{
		Tenant: func(ctx context.Context, tenant string) (authn.TenantDatabase, bool, error) {
			cell := s.a.API.SessionCell(ctx, tenant)
			return authn.TenantDatabase{ID: tenant, DB: cell.Service.DB, Audit: cell.Audit,
				ApproverChanged: func(context.Context, *sql.Tx, string, string, bool) error { return nil }}, true, nil
		},
		Confirmed: func(context.Context, store.Querier) error { return stopped },
		Detail:    func(map[string]any) {},
	})
	if !errors.Is(err, stopped) {
		t.Fatalf("a refused confirmation: %v", err)
	}
	if s.mcp(token) != 200 || !enabled(platform) || !enabled(s.cell("alpha")) || s.journaled(s.cell("alpha"), "user.access_withdrawn", id, "ok") != 0 {
		t.Fatal("a refused confirmation changed another tenant")
	}

	fail := func(tenant, column, table string) func() {
		t.Helper()
		_, err := s.cell(tenant).ExecContext(s.ctx, `CREATE TRIGGER stop_here BEFORE UPDATE OF `+column+` ON `+table+` BEGIN SELECT RAISE(ABORT,'stopped'); END`)
		cellOK(t, err)
		return func() {
			t.Helper()
			_, err := s.cell(tenant).ExecContext(s.ctx, `DROP TRIGGER stop_here`)
			cellOK(t, err)
		}
	}

	// The tenant of the person fails: nothing ended, and nothing says so.
	inBeta := engineer.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	other := mint(inBeta)
	repair := fail("beta", "disabled", "users")
	if code, body := provider.status(t, "POST", tenantUsers+"/"+id+"/disable", proof); code != 500 || strings.Contains(body, "stopped") {
		t.Fatalf("the own tenant fails: %d %s", code, body)
	}
	repair()
	if s.mcp(token) != 200 || s.mcp(other) != 200 {
		t.Fatal("a failed change ended a token")
	}

	// The other one fails at the own password: the old token ends there anyway.
	engineer = inBeta.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "alpha"})
	repair = fail("beta", "revoked_ms", "mcp_tokens")
	s.want(engineer, 200, "POST", "/api/v1/session/password", map[string]any{"ownPassword": adminPassword, "password": secondPassword})
	if s.mcp(token) != 401 || s.mcp(other) != 401 {
		t.Fatal("a token survived the new password")
	}
	repair()
	engineer, code := s.signIn("engineer", secondPassword)
	if code != 200 {
		t.Fatal(code)
	}
	proof2 := map[string]any{"ownPassword": secondPassword}
	token = engineer.must(t, 201, "POST", "/api/v1/mcp/tokens", joined(map[string]any{"name": "assistant", "scopes": []string{"certificates:read"}}, proof2))["token"].(string)

	// And at an account that is disabled: it stays closed until it has followed.
	alphaDB := s.cell("alpha")
	fail("alpha", "disabled", "users")
	s.want(provider, 200, "POST", tenantUsers+"/"+id+"/disable", proof)
	if enabled(platform) || enabled(s.cell("beta")) || !enabled(alphaDB) || s.mcp(token) == 200 {
		t.Fatal("the disabled account still has access")
	}
	if s.a.API.SessionCell(s.ctx, "alpha") != nil {
		t.Fatal("a tenant serves before it has ended the access")
	}
	_, err = alphaDB.ExecContext(s.ctx, `DROP TRIGGER stop_here`)
	cellOK(t, err)
	if s.a.API.SessionCell(s.ctx, "alpha") == nil || enabled(s.cell("alpha")) || s.mcp(token) != 401 || s.journaled(s.cell("alpha"), "user.access_withdrawn", id, "ok") != 1 {
		t.Fatal("the tenant did not follow")
	}
}
