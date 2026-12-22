package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// restoreClient sends real requests with one session.
type restoreClient struct {
	a       *App
	session authn.Session
}

func (c restoreClient) send(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	data, err := json.Marshal(body)
	splitCheck(t, err)
	origin := strings.TrimSuffix(c.a.API.SignIn.RedirectURI, authn.SignInCallbackPath)
	r := httptest.NewRequestWithContext(t.Context(), method, origin+path, strings.NewReader(string(data)))
	r.Header.Set("Content-Type", "application/json")
	if strings.HasPrefix(path, "/api/") {
		r.Header.Set("Origin", origin)
		r.Header.Set(httpapi.TenantHeader, c.session.ActiveTenantID)
		r.Header.Set(httpapi.CSRFHeader, c.session.CSRF)
		r.AddCookie(&http.Cookie{Name: httpapi.CookieName, Value: c.session.Token})
	} else {
		r.Header.Set("Authorization", "Bearer "+c.session.Token)
	}
	w := httptest.NewRecorder()
	c.a.API.Handler().ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (c restoreClient) must(t *testing.T, want int, method, path string, body any) map[string]any {
	t.Helper()
	code, out := c.send(t, method, path, body)
	if code != want {
		t.Fatalf("%s %s: got %d, want %d: %v", method, path, code, want, out)
	}
	return out
}

// signInTo signs an account in to one tenant.
func signInTo(ctx context.Context, a *App, name, password, tenant string) (restoreClient, error) {
	secret := vault.SecretString(password)
	defer secret.Zero()
	s, err := a.Auth.Login(ctx, name, secret, "restore-"+name)
	if err == nil && s.ActiveTenantID != tenant {
		s, err = a.Auth.SwitchTenant(ctx, s.Token, s.ActiveTenantID, tenant)
	}
	return restoreClient{a, s}, err
}

// damageTenant breaks the audit chain of a running tenant from outside, so
// that it is quarantined.
func damageTenant(t *testing.T, c *App) audit.Head {
	t.Helper()
	ctx := t.Context()
	head, err := c.Audit.Head(ctx)
	splitCheck(t, err)
	// A second handle simulates damage outside the guarded service.
	damaged, err := store.OpenExisting(ctx, c.DB.Path())
	splitCheck(t, err)
	_, err = damaged.SQL().ExecContext(ctx, "INSERT INTO audit_log(ts_ms,actor,action,outcome,prev_hash,hash) VALUES(1,'system','fixture.damaged','ok',?,'broken')", head.Hash)
	splitCheck(t, errors.Join(err, damaged.Close()))
	if c.writeAnchor(ctx) == nil || c.Available() {
		t.Fatal("audit damage did not quarantine the tenant")
	}
	return head
}

// What an account can still do in a tenant. A session, a token and an unspent
// approval were given before the tenant was quarantined.
type restoreReach struct{ Session, SignIn, Token, Approval bool }

// lookupProbe answers every name and notes the state of the tenant at the time.
type lookupProbe struct{ asked func() }

func (p lookupProbe) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	p.asked()
	return []netip.Addr{netip.MustParseAddr("10.31.0.4")}, nil
}

// The accounts change while a tenant is quarantined, and then the tenant is
// restored through the real route. The copies in its recovery point still have
// the old state of every account.
func TestTenantRestoreCatchesUp(t *testing.T) {
	t.Parallel()
	site := newCrashSite(t)
	password, home, target := site.password, site.original, site.added
	a, err := site.open(t)
	splitCheck(t, err)
	defer func() {
		if a != nil {
			splitCheck(t, a.release())
		}
	}()
	ctx, platform := t.Context(), a.Platform.DB
	c, clk := a.child(withID(target)), site.site.clk
	admin, err := signInTo(ctx, a, "admin", password, target)
	splitCheck(t, err)
	proof := map[string]any{"ownPassword": password}
	with := func(more map[string]any) map[string]any {
		more["ownPassword"] = password
		return more
	}
	admin.must(t, 200, "PUT", "/api/v1/settings/mcp", with(map[string]any{"enabled": true}))
	stored, err := store.GetUserByName(ctx, platform.SQL(), "admin")
	splitCheck(t, err)
	member := func(tx *sql.Tx, user, tenant string, role authz.Role) error {
		return store.CreateTenantMember(ctx, tx, store.TenantMember{UserID: user, Target: tenant, Role: string(role), Created: clk.Now()})
	}
	ca := store.CAProfile{ID: store.NewID("ca"), Name: "Restore check", DirectoryURL: "https://ca.example.test/directory", Environment: store.EnvProduction}
	splitCheck(t, store.CreateCAProfile(ctx, c.DB.SQL(), ca))
	splitCheck(t, store.CreateCAProfile(ctx, c.DB.SQL(), store.CAProfile{ID: store.NewID("ca"), Name: "Private check", DirectoryURL: "https://ca.lab.example.test/directory", Environment: store.EnvLab}))

	type person struct {
		id, certificate, password string
		client                    restoreClient
		token                     string
	}
	people := map[string]*person{}
	join := func(name string, tenants ...string) *person {
		t.Helper()
		p := &person{id: store.NewID("usr"), password: password}
		splitCheck(t, platform.Tx(ctx, func(tx *sql.Tx) error {
			u := store.User{ID: p.id, Username: name, Role: string(authz.Admin), PasswordHash: stored.PasswordHash, Created: clk.Now()}
			err := store.CreateUser(ctx, tx, u)
			for _, id := range tenants {
				err = errors.Join(err, member(tx, p.id, id, authz.Admin))
			}
			return err
		}))
		people[name] = p
		return p
	}
	for _, name := range []string{"untouched", "waiting", "disabled", "retired", "demoted", "reset", "returned", "enabled"} {
		p := join("restore-"+name, home, target)
		p.certificate = store.NewID("cert")
		splitCheck(t, store.CreateCertificate(ctx, c.DB.SQL(), store.Certificate{ID: p.certificate, Name: name, Names: []string{name + ".example.test"}, CAProfileID: ca.ID,
			KeyPolicy: "ecdsa-p256", Environment: store.EnvProduction, RenewBeforeDays: 30, Created: clk.Now(), DNSProfileIDs: []string{}, ACMEPreauthorizedOnly: true}))
		p.client, err = signInTo(ctx, a, "restore-"+name, password, target)
		splitCheck(t, err)
		p.token, _ = p.client.must(t, 201, "POST", "/api/v1/mcp/tokens", with(map[string]any{"name": "assistant"}))["token"].(string)
		p.client.must(t, 201, "POST", "/api/v1/approvals", map[string]any{"kind": "single_use", "action": "issue", "reason": "first order", "password": password,
			"objects": []map[string]string{{"type": "certificate", "id": p.certificate}}})
	}
	rolledBack := errors.New("rolled back")
	reach := func(p *person, name string) restoreReach {
		t.Helper()
		var r restoreReach
		_, _, err := a.Auth.AuthenticateSession(ctx, p.client.session.Token)
		r.Session = err == nil
		code, _ := restoreClient{a, authn.Session{Token: p.token}}.send(t, "POST", "/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
		r.Token = code == 200
		// Somebody else starts the production action that this account approved.
		err = c.DB.Tx(ctx, func(tx *sql.Tx) error {
			if _, err := c.Approvals.Admit(ctx, tx, approval.Scope{Action: approval.ActionIssue, Certificate: p.certificate, CAProfile: ca.ID}, stored.ID, "restore-check"); err != nil {
				return err
			}
			return rolledBack
		})
		if r.Approval = errors.Is(err, rolledBack); !r.Approval && !errors.Is(err, approval.ErrRequired) {
			t.Fatal(err)
		}
		_, err = signInTo(ctx, a, name, p.password, target)
		r.SignIn = err == nil
		return r
	}
	for name, p := range people {
		if got := reach(p, name); got != (restoreReach{true, true, true, true}) {
			t.Fatalf("%s before the quarantine: %+v", name, got)
		}
	}
	admin, err = signInTo(ctx, a, "admin", password, home)
	splitCheck(t, err)
	change := func(name, action string, body map[string]any) {
		t.Helper()
		clk.Advance(time.Second)
		admin.must(t, 200, "POST", "/api/v1/users/"+people["restore-"+name].id+"/"+action, body)
	}
	change("enabled", "disable", proof)
	restore := func(op, point string, want int) string {
		t.Helper()
		id, _ := admin.must(t, want, "POST", "/api/v1/tenants/restore", map[string]string{"operation": op, "pointId": point, "id": target})["pointId"].(string)
		return id
	}

	point := restore("checkpoint", "", 200)
	head := damageTenant(t, c)
	const other = "another long enough password"
	change("disabled", "disable", proof)
	change("retired", "retire", proof)
	change("reset", "reset-password", with(map[string]any{"password": other}))
	people["restore-reset"].password = other
	change("returned", "disable", proof)
	change("returned", "enable", proof)
	change("enabled", "enable", proof)
	// Leaving a closed tenant is recorded there when it opens again.
	left := people["restore-untouched"].client.session
	_, err = a.Auth.SwitchTenant(ctx, left.Token, target, home)
	splitCheck(t, err)
	// No route changes a role in a tenant that is closed: that needs a session
	// in it. This is what such a change would leave on the platform.
	if _, err := signInTo(ctx, a, "admin", password, target); err == nil {
		t.Fatal("a quarantined tenant admitted a session")
	}
	join("restore-added", home, target)
	demoted := people["restore-demoted"].id
	splitCheck(t, platform.Tx(ctx, func(tx *sql.Tx) error {
		return errors.Join(store.RemoveTenantMember(ctx, tx, demoted, target), member(tx, demoted, target, authz.Viewer),
			a.Platform.Audit.AppendTx(ctx, tx, audit.Event{Actor: stored.ID, Action: authn.ChangeRole, ObjectType: "user", ObjectID: demoted,
				Detail: map[string]any{"tenant": target, "role": "viewer", "previous_role": "admin"}}))
	}))
	clk.Advance(time.Second)
	// The names of the networks are looked up once the tenant is open, so its
	// audit head is stored by then.
	lookups, resolver := 0, c.Service.Guard.Resolver
	c.Service.Guard.Resolver = lookupProbe{func() {
		lookups++
		end, err := c.Audit.Head(ctx)
		if err != nil || !stoppedAnchor(ctx, c.DB.SQL(), c.DB.Path(), end) {
			t.Error("the tenant opened before its audit head was stored")
		}
		if !c.Available() || a.API.SessionCell(ctx, target) == nil {
			t.Error("the tenant waited for a name lookup")
		}
	}}
	if restore("restore", point, 200) != point || !c.Available() {
		t.Fatal("the tenant did not open again")
	}
	c.Service.Guard.Resolver = resolver
	var missing int
	splitCheck(t, c.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM alerts WHERE state='open' AND condition=?`, cause.TenantNetworkMissing).Scan(&missing))
	if lookups != 1 || missing != 1 {
		t.Errorf("%d name lookups and %d alerts about networks after the restore", lookups, missing)
	}

	for name, want := range map[string]restoreReach{
		"untouched": {SignIn: true, Token: true, Approval: true},
		"disabled":  {},
		"retired":   {},
		"demoted":   {SignIn: true},
		"reset":     {SignIn: true, Approval: true},
	} {
		if got := reach(people["restore-"+name], "restore-"+name); got != want {
			t.Errorf("%s after the restore: %+v, want %+v", name, got, want)
		}
	}
	// Not compared: the approval. The account may approve again, and nothing
	// says to the tenant that it could not for a while.
	if got := reach(people["restore-returned"], "restore-returned"); got.Session || got.Token || !got.SignIn {
		t.Errorf("disabled and enabled again: %+v", got)
	}
	// Access that was given meanwhile works at once.
	for _, name := range []string{"restore-enabled", "restore-added"} {
		p, err := signInTo(ctx, a, name, password, target)
		splitCheck(t, err)
		p.must(t, 201, "POST", "/api/v1/mcp/tokens", with(map[string]any{"name": "assistant"}))
		var role string
		splitCheck(t, c.DB.SQL().QueryRowContext(ctx, `SELECT role FROM users WHERE username=? AND disabled=0`, name).Scan(&role))
		if role != string(authz.Admin) {
			t.Errorf("%s has the role %q", name, role)
		}
	}
	var restored, withdrawn, exits int64
	q := c.DB.SQL()
	splitCheck(t, q.QueryRowContext(ctx, `SELECT max(seq) FROM audit_log WHERE action='tenant.restored'`).Scan(&restored))
	splitCheck(t, q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='user.access_withdrawn' AND seq>?`, restored).Scan(&withdrawn))
	splitCheck(t, q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='session.tenant_switched' AND actor=? AND json_extract(detail,'$.direction')='exit' AND seq>?`, left.User.ID, restored).Scan(&exits))
	if restored != head.Seq+1 || withdrawn != 3 || exits != 1 || c.Audit.CheckAnchor(ctx, head.Seq, head.Hash) != nil {
		t.Errorf("restored at %d after %d, %d withdrawals and %d exits recorded", restored, head.Seq, withdrawn, exits)
	}
	if t.Failed() {
		t.FailNow()
	}

	// A tenant that cannot catch up stays closed, with its history intact,
	// and the next start catches up.
	disabled := func(name string) bool {
		t.Helper()
		var yes bool
		splitCheck(t, a.child(withID(target)).DB.SQL().QueryRowContext(ctx, `SELECT disabled FROM users WHERE id=?`, people[name].id).Scan(&yes))
		return yes
	}
	_, err = c.DB.SQL().ExecContext(ctx, `CREATE TRIGGER stop_here BEFORE UPDATE OF disabled ON users BEGIN SELECT RAISE(ABORT,'stopped'); END`)
	splitCheck(t, err)
	point = restore("checkpoint", "", 200)
	damageTenant(t, c)
	change("untouched", "disable", proof)
	restore("restore", point, 503)
	if c.Available() || c.admission.open() || a.API.SessionCell(ctx, target) != nil || disabled("restore-untouched") {
		t.Fatal("a tenant opened without its withdrawals")
	}
	if held, err := tenantChainHeld(ctx, platform.SQL(), target); err != nil || held {
		t.Fatalf("the next start would refuse the restored tenant: %v %v", held, err)
	}
	restore("restore", point, 409)
	// Nothing opens this tenant before the next start, so an account loses its
	// access now. While the tenant is being changed, the answer is busy.
	path := "/api/v1/users/" + people["restore-waiting"].id + "/disable"
	busy := func(when string) {
		t.Helper()
		if _, _, err := a.admitPeer(ctx, target); !errors.Is(err, authn.ErrTenantBusy) {
			t.Fatalf("%s: %v", when, err)
		}
		// The route has written to the tenant of the session by then, and says so.
		admin.must(t, 500, "POST", path, proof)
		if _, err := signInTo(ctx, a, "restore-waiting", password, home); err != nil {
			t.Fatalf("%s: the refused change took effect: %v", when, err)
		}
	}
	if !c.stateChange.TryLock() {
		t.Fatal("the failed restore still holds the tenant")
	}
	busy("a restore is running")
	c.stateChange.Unlock()
	c.chainAlert.Store(false)
	busy("the tenant is closed for a moment")
	c.chainAlert.Store(true)
	admin.must(t, 200, "POST", path, proof)
	if _, err := signInTo(ctx, a, "restore-waiting", password, home); err == nil || disabled("restore-waiting") {
		t.Fatalf("the account kept its access or the closed tenant was written: %v", err)
	}
	_, err = c.DB.SQL().ExecContext(ctx, `DROP TRIGGER stop_here`)
	splitCheck(t, err)
	splitCheck(t, a.Auth.Logout(ctx, admin.session.Token, admin.session.User.ID))
	// An ordinary stop refuses this state, so the start is one after a crash.
	if !a.initialPair.live.record(ctx, a) {
		t.Fatal("heads not recorded")
	}
	splitCheck(t, a.release())
	_, err = site.recover(t)
	splitCheck(t, err)
	a, err = site.open(t)
	splitCheck(t, err)
	site.running(t, a, home, target)
	if c = a.child(withID(target)); c == nil || !c.Available() || !disabled("restore-untouched") || !disabled("restore-waiting") {
		t.Fatal("the next start did not catch up")
	}
}
