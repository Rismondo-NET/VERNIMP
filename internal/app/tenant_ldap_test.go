package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Each directory is reached from the networks of its owner and from no others.
func TestTenantLDAPClientNetworks(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 3)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	const host = "directory.example.test"
	guard := netguard.Guard{Resolver: ldapdouble.Resolver{}}
	allowed := func(tenant, addr string) bool {
		t.Helper()
		c, err := a.tenantLDAPClient(ctx, guard, tenant)
		splitCheck(t, err)
		c.Policy.Hosts = []string{host} // as the client does with the configured servers
		return c.Policy.Check(host, netip.MustParseAddr(addr)) == nil
	}
	if allowed("cell-001", "10.87.2.17") || allowed("cell-001", "127.0.0.1") || allowed("cell-001", "169.254.169.254") {
		t.Fatal("a tenant without networks reaches a private address")
	}
	if !allowed("", "10.87.2.17") {
		t.Fatal("the installation does not reach its own network")
	}
	assign := func(id, prefix string, connections bool) {
		t.Helper()
		splitCheck(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
			return store.SetTenantAssignment(ctx, tx, id, store.TenantAssignment{Networks: []store.AssignedNetwork{{Environment: store.EnvProduction, Prefix: netip.MustParsePrefix(prefix), Connections: connections}}}, s.clk.Now())
		}))
		for _, child := range a.splitCells {
			if string(child.ID) == id {
				splitCheck(t, a.applyTenantNetworks(ctx, child))
			}
		}
	}
	assign("cell-001", "10.87.2.0/24", true)
	assign("cell-002", "10.87.3.0/24", false)
	for _, tc := range []struct {
		tenant, addr string
		want         bool
	}{
		{"cell-002", "10.87.2.17", false}, // assigned to another tenant
		{"cell-002", "10.87.3.17", false}, // for agents only
		{"cell-001", "10.87.3.17", false},
		{"cell-001", "127.0.0.1", false},
		{"", "10.87.2.17", false}, // now of one tenant
		{"", "10.87.4.17", true},
	} {
		if got := allowed(tc.tenant, tc.addr); got != tc.want {
			t.Errorf("tenant %q reaches %s: %t", tc.tenant, tc.addr, got)
		}
	}
	// The tenant reaches its network until its own list of device addresses
	// for production leaves the address out.
	if !allowed("cell-001", "10.87.2.17") {
		t.Error("the assigned network is not reachable")
	}
	for _, child := range a.splitCells {
		if child.ID == "cell-001" {
			narrow, err := netguard.ParseAddressList([]string{"10.87.2.18"})
			splitCheck(t, err)
			child.Service.Environments.LiveDevices.Publishing(authz.DeviceLists{Addresses: map[string]*netguard.AddressList{store.EnvProduction: &narrow}})(true)
		}
	}
	if allowed("cell-001", "10.87.2.17") || !allowed("cell-001", "10.87.2.18") {
		t.Error("the tenant's own list of device addresses does not count")
	}
	for _, id := range []string{"cell-009", "platform"} {
		if _, err := a.tenantLDAPClient(ctx, guard, id); err != ldap.Unreachable {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// connectLDAPAgain sets the removed directory up again after the conversion.
// The account that stayed for the history is the same person's account again.
func connectLDAPAgain(t *testing.T, live *App, password, account string) {
	t.Helper()
	d := ldapdouble.Start(t, live.Platform.Auth.Clock, ldapdouble.Options{})
	real := live.API.SignIn.LDAPClient
	live.API.SignIn.LDAPClient = func(ctx context.Context, tenant string) (ldap.Client, error) {
		c, err := real(ctx, tenant)
		c.Guard, c.Policy = netguard.Guard{Resolver: ldapdouble.Resolver{}, LoopbackForTests: true}, netguard.Policy{}
		return c, err
	}
	defer func() { live.API.SignIn.LDAPClient = real }()
	var session struct{ CSRFToken, ActiveTenantID string }
	var cookie string
	call := func(method, path string, in map[string]any) map[string]any {
		t.Helper()
		raw, err := json.Marshal(in)
		splitCheck(t, err)
		r := httptest.NewRequest(method, "https://"+live.Config.AllowedHosts[0]+path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
			r.Header.Set(httpapi.CSRFHeader, session.CSRFToken)
			r.Header.Set(httpapi.TenantHeader, session.ActiveTenantID)
		}
		w := httptest.NewRecorder()
		live.API.Handler().ServeHTTP(w, r)
		if method == "DELETE" && w.Code == 204 {
			return nil
		}
		if w.Code != 200 {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		var out map[string]any
		splitCheck(t, json.Unmarshal(w.Body.Bytes(), &out))
		if path == "/api/v1/session" && method == "POST" {
			splitCheck(t, json.Unmarshal(w.Body.Bytes(), &session))
			c := w.Result().Cookies()[0]
			cookie = c.Name + "=" + c.Value
		}
		return out
	}
	const root = "/api/v1/auth/ldap"
	call("POST", "/api/v1/session", map[string]any{"username": "alternate", "password": password})
	call("PUT", root+"/config", map[string]any{"directorySessionMinutes": 60, "serviceBindDn": ldapdouble.BindDN, "serviceBindPassword": ldapdouble.BindPassword, "ownPassword": password,
		"directory": map[string]any{"servers": []string{d.Address}, "transport": "ldaps", "caPem": d.CAPEM, "baseDn": ldapdouble.BaseDN, "mode": "search_bind", "userAttribute": "uid", "groupAttribute": "memberOf",
			"groups": []map[string]string{{"group": ldapdouble.GroupDN, "displayName": "Operators", "role": "operator", "target": session.ActiveTenantID}}}})
	call("POST", root+"/test", map[string]any{"username": ldapdouble.Login, "password": ldapdouble.Password})
	cfg := call("GET", root+"/config", nil)
	call("POST", root+"/activate", map[string]any{"version": cfg["version"], "ownPassword": password})
	call("DELETE", "/api/v1/session", nil)
	cookie = ""
	user := call("POST", "/api/v1/session", map[string]any{"source": "ldap", "username": ldapdouble.Login, "password": ldapdouble.Password})["user"].(map[string]any)
	if user["id"] != account || user["role"] != "operator" {
		t.Fatalf("the person came back as %v", user)
	}
	call("DELETE", "/api/v1/session", nil)
}

// followSite has one person in the directory of cell-001: with the group
// Operators an administrator who has an unused approval, and with Viewers left
// a viewer.
type followSite struct {
	*testing.T
	a        *App
	child    *App
	clk      *clock.Fake
	d        *ldapdouble.Server
	realm    string
	session  authn.Session
	password vault.Secret
}

const followTenant = "cell-001"

func newFollowSite(t *testing.T) *followSite {
	t.Helper()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	t.Cleanup(func() { splitCheck(t, a.Close()) })
	d := ldapdouble.Start(t, s.clk, ldapdouble.Options{})
	d.Mapped.Store(true)
	a.API.SignIn.LDAPClient = func(context.Context, string) (ldap.Client, error) {
		return ldap.Client{Clock: s.clk, Guard: netguard.Guard{Resolver: ldapdouble.Resolver{}, LoopbackForTests: true}}, nil
	}
	f := &followSite{T: t, a: a, child: a.splitCells[1], clk: s.clk, d: d, password: vault.SecretString(ldapdouble.Password)}

	groups := []struct{ dn, id, role string }{{ldapdouble.GroupDN, strings.Repeat("62", 16), "admin"}, {ldapdouble.LowerGroupDN, strings.Repeat("64", 16), "viewer"}}
	var mapped []map[string]string
	ids := map[string]string{}
	for _, g := range groups {
		mapped = append(mapped, map[string]string{"group": g.dn, "displayName": g.role, "role": g.role, "target": followTenant})
		ids[g.dn] = g.id
	}
	config, err := json.Marshal(map[string]any{"servers": []string{d.Address}, "transport": "ldaps", "caPem": d.CAPEM, "baseDn": ldapdouble.BaseDN, "mode": "ad_upn", "upnSuffix": "example.test",
		"groups": mapped, "groupIds": ids})
	splitCheck(t, err)
	row := store.LDAPSignIn{TenantID: followTenant, DirectoryID: store.NewDirectoryID(), Version: 1, Config: string(config), Active: true, SessionMinutes: 60}
	f.realm = row.DirectoryID
	splitCheck(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.PutLDAPSignIn(ctx, tx, row); err != nil {
			return err
		}
		for _, g := range groups {
			if err := store.CreateTenantRoleMapping(ctx, tx, store.TenantRoleMapping{DirectoryClaim: store.LDAPGroupClaim(row.Realm(), g.id), Target: followTenant, DisplayName: g.role, Role: g.role, Created: s.clk.Now()}); err != nil {
				return err
			}
		}
		return nil
	}))
	f.session, err = f.login()
	splitCheck(t, err)
	splitCheck(t, f.child.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.PutTenantUser(ctx, tx, f.session.User, "admin"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms) VALUES('apr_left','single_use','active',?,1,9000000000000)`, f.session.User.ID)
		return err
	}))
	return f
}

func (f *followSite) login() (authn.Session, error) {
	return f.a.API.SignIn.LoginTenantLDAP(f.Context(), f.realm, ldapdouble.Login, f.password, "192.0.2.1")
}

func (f *followSite) approval() (state string) {
	f.Helper()
	splitCheck(f.T, f.child.DB.SQL().QueryRowContext(f.Context(), `SELECT state FROM approvals WHERE id='apr_left'`).Scan(&state))
	return state
}

func (f *followSite) sessions() (n int) {
	f.Helper()
	splitCheck(f.T, f.a.Platform.DB.SQL().QueryRowContext(f.Context(), `SELECT count(*) FROM sessions WHERE user_id=?`, f.session.User.ID).Scan(&n))
	return n
}

func (f *followSite) exec(query string) {
	f.Helper()
	_, err := f.child.DB.SQL().ExecContext(f.Context(), query)
	splitCheck(f.T, err)
}

func (f *followSite) fence() {
	f.Helper()
	if !f.child.admission.closeIdle() {
		f.Fatal("cannot fence the tenant")
	}
}

// A tenant is busy while the platform takes a role away. The person is refused
// at once, and the tenant grants nothing until it has ended what rested on the
// role: not to a request, not to a background pass and not to the engine.
func TestBusyTenantFollowsBeforeItServes(t *testing.T) {
	t.Parallel()
	f := newFollowSite(t)
	ctx, a, child := t.Context(), f.a, f.child
	f.fence()
	f.d.Mapped.Store(false)
	if _, err := f.login(); err != authn.ErrCredentials {
		t.Fatalf("sign-in without a role while the tenant is busy: %v", err)
	}
	if f.sessions() != 0 || f.approval() != "active" || !a.Platform.Auth.Owed(followTenant) {
		t.Fatalf("%d sessions, approval %s: the platform decides at once, and the busy tenant still has to follow", f.sessions(), f.approval())
	}
	child.admission.reopen()

	f.exec(`CREATE TRIGGER keep_approval BEFORE UPDATE ON approvals BEGIN SELECT RAISE(ABORT,'kept'); END`)
	if child.enterBackground(ctx) || a.API.SessionCell(ctx, followTenant) != nil {
		t.Fatal("the tenant serves before it has ended the lost access")
	}
	if ok, err := child.Engine.CanRun(ctx); ok || err != nil {
		t.Fatalf("the engine runs before the tenant has ended the lost access: %t %v", ok, err)
	}
	if a.API.SessionCell(ctx, "cell-000") == nil {
		t.Fatal("another tenant is closed as well")
	}
	f.fence() // a refused pass does not hold the tenant
	child.admission.reopen()
	f.exec(`DROP TRIGGER keep_approval`)
	if !child.enterBackground(ctx) {
		t.Fatal("the tenant does not open again")
	}
	child.admission.leave()
	if f.approval() != "revoked" || a.Platform.Auth.Owed(followTenant) || a.API.SessionCell(ctx, followTenant) == nil {
		t.Fatalf("approval %s after the tenant followed", f.approval())
	}
}

// The directory lowers a role while the only tenant of the person is closed.
// No session can be opened, but the old one is lowered, and the role that
// comes back revives nothing.
func TestLoweredRoleCountsWhileTenantClosed(t *testing.T) {
	t.Parallel()
	f := newFollowSite(t)
	ctx, a := t.Context(), f.a
	f.fence()
	f.d.Mapped.Store(false)
	f.d.LowerMapped.Store(true)
	if _, err := f.login(); err == nil {
		t.Fatal("a closed tenant admitted a session")
	}
	old, _, err := a.Platform.Auth.AuthenticateSession(ctx, f.session.Token)
	splitCheck(t, err)
	if old.Role != "viewer" || !a.Platform.Auth.Owed(followTenant) {
		t.Fatalf("the old session has the role %s", old.Role)
	}
	f.child.admission.reopen()
	f.d.Mapped.Store(true)
	back, err := f.login()
	splitCheck(t, err)
	if back.User.Role != "admin" || a.API.SessionCell(ctx, followTenant) == nil || f.approval() != "revoked" {
		t.Fatalf("role %s, approval %s after the group came back", back.User.Role, f.approval())
	}
}

// Nobody waits for a tenant that cannot follow without being told: it is shown
// as closed with the cause, in one alert that closes by itself.
func TestTenantThatCannotFollowIsReported(t *testing.T) {
	t.Parallel()
	f := newFollowSite(t)
	ctx, a := t.Context(), f.a
	count := func(where string) (n int) {
		t.Helper()
		splitCheck(t, a.Platform.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM alerts WHERE object_type='tenant' AND condition=? AND `+where, cellUnavailable).Scan(&n))
		return n
	}
	occurrences := func() (n int) {
		t.Helper()
		splitCheck(t, a.Platform.DB.SQL().QueryRowContext(ctx, `SELECT occurrences FROM alerts WHERE object_type='tenant' AND object_id=? AND condition=?`, followTenant, cellUnavailable).Scan(&n))
		return n
	}
	f.fence()
	f.d.Mapped.Store(false)
	if _, err := f.login(); err != authn.ErrCredentials {
		t.Fatal(err)
	}
	if a.API.SessionCell(ctx, followTenant) != nil || count(`state='open'`) != 0 {
		t.Fatal("a tenant that is only busy is reported as closed")
	}
	f.child.admission.reopen()

	f.exec(`CREATE TRIGGER keep_approval BEFORE UPDATE ON approvals BEGIN SELECT RAISE(ABORT,'kept'); END`)
	for range 5 {
		if a.API.SessionCell(ctx, followTenant) != nil || f.child.enterBackground(ctx) {
			t.Fatal("the tenant serves")
		}
	}
	message := openTenantAlert(t, a, followTenant)
	if !strings.Contains(message, "could not end access") || !strings.Contains(message, "opens by itself") || strings.Contains(message, "kept") {
		t.Fatalf("the reason in the tenant list: %q", message)
	}
	if n := occurrences(); count(`state='open'`) != 1 || n != 1 {
		t.Fatalf("%d open alerts, %d occurrences after ten attempts", count(`state='open'`), n)
	}
	f.clk.Advance(followAlertEvery)
	a.API.SessionCell(ctx, followTenant)
	if n := occurrences(); count(`state='open'`) != 1 || n != 2 {
		t.Fatalf("%d occurrences a minute later", n)
	}
	f.exec(`DROP TRIGGER keep_approval`)
	if a.API.SessionCell(ctx, followTenant) == nil || count(`state='open'`) != 0 || count(`state='closed'`) != 1 {
		t.Fatal("the alert stays open although the tenant serves again")
	}
}

func TestFollowFault(t *testing.T) {
	t.Parallel()
	db, err := sql.Open("sqlite", ":memory:")
	splitCheck(t, err)
	defer func() { splitCheck(t, db.Close()) }()
	db.SetMaxOpenConns(1)
	for _, query := range []string{`CREATE TABLE filled(x)`, `PRAGMA max_page_count=3`} {
		_, err := db.ExecContext(t.Context(), query)
		splitCheck(t, err)
	}
	_, full := db.ExecContext(t.Context(), `INSERT INTO filled VALUES(zeroblob(100000))`)
	if full == nil || !strings.Contains(followFault(fmt.Errorf("wrapped: %w", full)), "The disk is full.") {
		t.Fatalf("%v: %s", full, followFault(full))
	}
	if got := followFault(errors.New("secret detail")); !strings.Contains(got, "The log of the service has the cause.") || strings.Contains(got, "secret") {
		t.Fatal(got)
	}
}
