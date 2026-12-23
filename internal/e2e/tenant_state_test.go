package e2e_test

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const tenantStateURL = "/api/v1/tenants/state"

func exerciseTenantState(t *testing.T) *world {
	t.Helper()
	w, opt := cellWorld(t)
	ctx := w.ctx
	start := func() {
		a, err := app.New(ctx, w.cfg, opt)
		cellOK(t, err)
		w.app = a
		w.srv = httptest.NewTLSServer(a.API.Handler())
	}
	start()
	defer w.close()
	admin := w.admin()
	tab := map[string]string{httpapi.TenantHeader: "alpha"}
	const change = "/api/v1/session/switch"
	target := map[string]string{"tenantId": "beta"}
	q := w.app.Platform.DB.SQL()
	u, err := store.GetUserByName(ctx, q, "admin")
	cellOK(t, err)
	cellOK(t, store.CreateTenantMember(ctx, q, store.TenantMember{UserID: u.ID, Target: "beta", Role: "admin", Created: w.clk.Now()}))
	beta := cellLogin(t, w.app.API.Handler()).enter(t, change, target)
	suspend := map[string]string{"id": "beta", "previousState": "active", "state": "suspended"}
	resume := map[string]string{"id": "beta", "previousState": "suspended", "state": "active"}
	beta.must(t, 409, "POST", tenantStateURL, suspend)
	beta.must(t, 409, "POST", tenantStateURL, map[string]string{"id": "alpha", "previousState": "active", "state": "suspended"})
	if code, _ := admin.do("POST", tenantStateURL, suspend, nil); code != 409 {
		t.Fatalf("missing tab: %d", code)
	}
	if code, _ := admin.do("POST", tenantStateURL, map[string]string{"id": "beta", "previousState": "active", "state": "deleting"}, tab); code != 400 {
		t.Fatalf("invalid transition: %d", code)
	}
	post := func(body map[string]string, want int, state string) {
		t.Helper()
		code, out := admin.do("POST", tenantStateURL, body, tab)
		if code != want || (code == 200 && (out["state"] != state || out["id"] != "beta" || out["restartRequired"] != false)) {
			t.Fatalf("set %s: status %d %v, expected %d", body["state"], code, out, want)
		}
	}
	listed := func() map[string]any {
		t.Helper()
		code, out := admin.do("GET", "/api/v1/tenants", nil, tab)
		if code != 200 {
			t.Fatalf("list: %d", code)
		}
		for _, row := range objects(out["tenants"]) {
			if row["id"] == "beta" {
				return row
			}
		}
		t.Fatal("beta is not listed")
		return nil
	}
	undo := map[string]string{"id": "beta", "previousState": "suspending", "state": "active"}
	post(undo, 409, "")
	post(suspend, 200, "suspending")
	post(suspend, 409, "")
	beta.must(t, 401, "GET", "/api/v1/ca-profiles", nil)
	if row := listed(); row["state"] != "active" || row["open"] != false || row["change"].(map[string]any)["kind"] != "suspending" || row["change"].(map[string]any)["work"] == nil {
		t.Fatalf("a suspension under way: %v", row)
	}
	post(undo, 200, "active")
	// A sign-in returns to the tenant that was open last, if it can be entered.
	enterBeta := func() cellClient {
		t.Helper()
		c := cellLogin(t, beta.handler)
		if c.tab != "beta" {
			c = c.enter(t, change, target)
		}
		return c
	}
	beta = enterBeta()
	beta.must(t, 200, "GET", "/api/v1/ca-profiles", nil)

	post(suspend, 200, "suspending")
	if code, _ := admin.do("GET", "/api/v1/ca-profiles", nil, tab); code != 200 {
		t.Fatalf("unaffected tenant: %d", code)
	}
	w.app.TenantsPass(ctx)
	w.app.TenantsPass(ctx)
	if row := listed(); row["state"] != "suspended" || row["open"] != false || row["change"] != nil {
		t.Fatalf("after the suspension: %v", row)
	}
	post(undo, 409, "")
	post(resume, 200, "active")
	beta.must(t, 401, "GET", "/api/v1/ca-profiles", nil)
	w.app.TenantsPass(ctx)
	if row := listed(); row["state"] != "active" || row["open"] != true {
		t.Fatalf("after the reactivation: %v", row)
	}
	beta.must(t, 401, "GET", "/api/v1/ca-profiles", nil) // the old session stays ended
	enterBeta().must(t, 200, "GET", "/api/v1/ca-profiles", nil)
	receipts := func(q store.Querier) {
		t.Helper()
		var n int
		cellOK(t, q.QueryRowContext(ctx, `SELECT count(DISTINCT action) FROM audit_log WHERE object_type='tenant' AND object_id='beta' AND action IN ('tenant.suspended','tenant.reactivated') AND outcome='ok'`).Scan(&n))
		if n != 2 {
			t.Fatalf("missing lifecycle receipts: %d", n)
		}
	}
	receipts(w.app.Platform.DB.SQL())
	receipts(w.app.API.SessionCell(ctx, "beta").Service.DB.SQL())
	return w
}

func TestTenantStateRollback(t *testing.T) {
	w, opt := cellWorld(t)
	ctx := w.ctx
	a, err := app.New(ctx, w.cfg, opt)
	cellOK(t, err)
	w.app = a
	w.srv = httptest.NewTLSServer(a.API.Handler())
	defer w.close()
	owner := cellLogin(t, a.API.Handler())
	beta := cellLogin(t, a.API.Handler()).enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	q := a.Platform.DB.SQL()
	_, err = q.ExecContext(ctx, `CREATE TRIGGER reject_suspension BEFORE INSERT ON audit_log WHEN NEW.action='tenant.suspending' BEGIN SELECT RAISE(ABORT,'test rollback'); END`)
	cellOK(t, err)
	run := func(fence authn.TenantFence) error {
		return a.API.Auth.BeginTenantSuspension(ctx, owner.cookie.Value, "alpha", "beta", fence)
	}
	if err := run(func(_ context.Context, _ string, commit func() error) error { return commit() }); err == nil {
		t.Fatal("failed audit accepted")
	}
	row, err := store.GetTenant(ctx, q, "beta")
	cellOK(t, err)
	if row.State != "active" {
		t.Fatal("state survived rollback")
	}
	beta.must(t, 200, "GET", "/api/v1/ca-profiles", nil)
	u, err := store.GetUserByName(ctx, q, "admin")
	cellOK(t, err)
	recovery, err := a.Auth.CreateUser(ctx, u.ID, "recovery-admin", vault.SecretString(userPassword), authz.Admin)
	cellOK(t, err)
	other := w.newClient()
	other.signIn(recovery.Username, userPassword)
	if code, _ := other.do("POST", tenantStateURL, map[string]string{"id": "beta", "previousState": "active", "state": "suspended"}, map[string]string{httpapi.TenantHeader: "alpha"}); code != 403 {
		t.Fatalf("tenant admin: %d", code)
	}
	cellOK(t, store.CreateTenantMember(ctx, q, store.TenantMember{UserID: recovery.ID, Target: store.PlatformTarget, Role: "admin", Created: w.clk.Now()}))
	cellOK(t, store.CreateTenantMember(ctx, q, store.TenantMember{UserID: u.ID, Target: "alpha", Role: "admin", Created: w.clk.Now()}))
	err = run(func(_ context.Context, _ string, commit func() error) error {
		cellOK(t, store.RemoveTenantMember(ctx, q, u.ID, store.PlatformTarget))
		return commit()
	})
	if err == nil || !errors.Is(err, authz.ErrRole) {
		t.Fatalf("grant not rechecked: %v", err)
	}
}

// A platform administrator deletes a suspended tenant: the exact name, their
// own password, a wait that can be taken back, and then nothing is left.
func TestTenantDeletionOverHTTP(t *testing.T) { exerciseTenantControl(t) }

func exerciseTenantControl(t *testing.T) *world {
	t.Helper()
	w, opt := cellWorld(t)
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	w.app = a
	w.srv = httptest.NewTLSServer(a.API.Handler())
	defer w.close()
	s := &tenantSite{w, t, a}
	const list, remove, wait = "/api/v1/tenants", "/api/v1/tenants/delete", "/api/v1/tenants/deletion-wait"
	contents := list + "/beta/contents"
	owner := w.newClient()
	owner.signIn("admin", adminPassword)
	own := func(want int, method, path string, body any) map[string]any {
		t.Helper()
		code, out := owner.do(method, path, body, map[string]string{httpapi.TenantHeader: "alpha"})
		if code != want {
			t.Fatalf("%s %s: got %d want %d: %v", method, path, code, want, out)
		}
		return out
	}
	customer := s.person("customer", map[string]authz.Role{"alpha": authz.Admin, "beta": authz.Viewer}, "alpha")
	ask := map[string]any{"id": "beta", "name": "beta", "ownPassword": adminPassword}
	with := func(key string, value any) map[string]any { return joined(ask, map[string]any{key: value}) }
	row := func() map[string]any {
		t.Helper()
		for _, r := range objects(own(200, "GET", list, nil)["tenants"]) {
			if r["id"] == "beta" {
				return r
			}
		}
		t.Fatal("beta is not listed")
		return nil
	}

	// A person sees the names of their own tenants, and a rename at once.
	names := func(c cellClient) map[string]any {
		t.Helper()
		out := map[string]any{}
		for _, r := range objects(c.must(t, 200, "GET", "/api/v1/session", nil)["tenants"]) {
			out[r["id"].(string)] = r["name"]
		}
		return out
	}
	only := s.person("only-alpha", map[string]authz.Role{"alpha": authz.Viewer}, "alpha")
	if got := names(only); len(got) != 1 || got["beta"] != nil {
		t.Fatalf("a person of one tenant learns %v", got)
	}
	own(200, "POST", "/api/v1/tenants/rename", map[string]any{"id": "beta", "previousName": "beta", "name": "Beta GmbH"})
	if got := names(customer); len(got) != 2 || got["beta"] != "Beta GmbH" {
		t.Fatalf("after a rename: %v", got)
	}
	ask["name"] = "Beta GmbH"

	// Entries of platform administrators show in the tenant, others do not.
	entries := objects(customer.must(t, 200, "GET", tenantUsers, nil)["platformEntries"])
	if len(entries) == 0 || entries[0]["name"] != "admin" || entries[0]["at"] == nil {
		t.Fatalf("entries of platform administrators: %v", entries)
	}
	for _, e := range entries {
		if e["name"] != "admin" {
			t.Fatalf("not a platform administrator: %v", e)
		}
	}

	for _, r := range [][2]string{{"POST", remove}, {"POST", wait}, {"GET", contents}} {
		var body any
		if r[0] == "POST" {
			body = map[string]any{}
		}
		s.want(customer, 403, r[0], r[1], body)
	}
	if c := own(200, "GET", contents, nil); c["certificates"].(map[string]any)["count"] == nil || c["authorities"] == nil {
		t.Fatalf("contents: %v", c)
	}
	own(404, "GET", list+"/unknown/contents", nil)

	// The wait compares what the page showed.
	own(400, "POST", wait, map[string]any{"previousDays": 30, "days": 0})
	own(409, "POST", wait, map[string]any{"previousDays": 31, "days": 7})
	if got := own(200, "POST", wait, map[string]any{"previousDays": 30, "days": 7}); got["deletionWaitDays"] != float64(7) {
		t.Fatalf("the console waits for deletionWaitDays: %v", got)
	}

	state := func(from, to string) {
		t.Helper()
		own(200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": from, "state": to})
	}
	if e := own(409, "POST", remove, ask)["error"]; e != "conflict: suspend the tenant first" { // still active
		t.Fatalf("an active tenant: %v", e)
	}
	state("active", "suspended")
	own(409, "POST", remove, ask) // still being suspended
	s.a.TenantsPass(s.ctx)
	s.a.TenantsPass(s.ctx)
	if c := own(200, "GET", contents, nil); c["hosts"] == nil {
		t.Fatalf("contents of a closed tenant: %v", c)
	}
	s.want(customer, 403, "POST", remove, ask)
	own(400, "POST", remove, with("name", "beta gmbh"))
	own(403, "POST", remove, with("ownPassword", "not the password"))
	own(400, "POST", remove, map[string]any{"id": "beta", "name": "Beta GmbH"})
	own(409, "POST", remove, map[string]any{"id": "alpha", "name": "alpha", "ownPassword": adminPassword})
	if row()["state"] != "suspended" {
		t.Fatal("a refused request changed something")
	}
	own(200, "POST", remove, ask)
	if r := row(); r["state"] != "deleting" || r["change"].(map[string]any)["kind"] != "deleting" {
		t.Fatalf("a deletion that waits: %v", r)
	}
	own(409, "POST", remove, ask)
	days := func(n int) { // as in a running service, whose passes see time go by evenly
		s.a.TenantsPass(s.ctx)
		for range n * 24 {
			s.clk.Advance(time.Hour)
			s.a.TenantsPass(s.ctx)
		}
	}
	days(6)
	owner = w.newClient()
	owner.signIn("admin", adminPassword)
	state("deleting", "suspended") // one click takes it back
	own(200, "POST", remove, ask)
	// A deletion without a date never ends by itself and can still be taken back.
	_, err = s.a.Platform.DB.SQL().ExecContext(s.ctx, `DELETE FROM tenant_transitions WHERE tenant_id='beta'`)
	cellOK(t, err)
	days(8)
	owner = w.newClient()
	owner.signIn("admin", adminPassword)
	if r := row(); r["state"] != "deleting" || r["change"] != nil {
		t.Fatalf("a deletion without a date: %v", r)
	}
	state("deleting", "suspended")
	s.a.TenantsPass(s.ctx)
	state("suspended", "active")
	s.a.TenantsPass(s.ctx)
	if r := row(); r["state"] != "active" || r["open"] != true {
		t.Fatalf("restored: %v", r)
	}

	s.archive("beta", "set_00000000000000000000beef")
	s.archive("beta", "set_update_"+strings.Repeat("0", 64)) // the updater removes this one, not the retention
	state("active", "suspended")
	s.a.TenantsPass(s.ctx)
	s.a.TenantsPass(s.ctx)
	own(200, "POST", remove, ask)
	days(7)
	owner = w.newClient()
	owner.signIn("admin", adminPassword)
	if r := row(); r["state"] != "deleted" || r["name"] != "" || r["formerName"] != "Beta GmbH" {
		t.Fatalf("deleted: %v", r)
	}
	// Its archive is still on the server, and so is the way to end it.
	if r := row(); r["backupArchives"] != float64(1) || r["backupBytes"] != float64(4096) || r["lastBackupAt"] == nil || r["stateSince"] == nil || r["open"] != false || r["certificates"] != nil {
		t.Fatalf("what a deletion leaves: %v", r)
	}
	kept := row()["backupRetentionDays"]
	own(200, "POST", list+"/retention", map[string]any{"id": "beta", "previousDays": kept, "days": 5})
	if r := row(); r["backupRetentionDays"] != float64(5) {
		t.Fatalf("the retention of a deleted tenant: %v", r)
	}
	if got := names(cellLogin(t, a.API.Handler())); got["beta"] != nil {
		t.Fatal("a deleted tenant is offered")
	}
	own(404, "GET", contents, nil)
	return w
}

// archive records one good backup archive of a tenant, as a backup run does.
func (s *tenantSite) archive(tenant, set string) {
	s.t.Helper()
	now := s.clk.Now()
	cellOK(s.t, s.a.Platform.DB.Tx(s.ctx, func(tx *sql.Tx) error {
		return errors.Join(store.CreateBackupSet(s.ctx, tx, set, []string{tenant}, now),
			store.BackupIntent(s.ctx, tx, set, "publish", tenant, `{"Record":{"sizeBytes":4096}}`, now),
			store.FinishBackupMember(s.ctx, tx, store.BackupSetMember{SetID: set, Target: tenant, State: "success", Archive: "x.vbackup", SHA256: [32]byte{1}, Finished: now}),
			store.FinishBackupSet(s.ctx, tx, set, now))
	}))
}

// A suspended tenant publishes no revocation lists. They are back as soon as
// the suspension is undone or the tenant is active again, and a list that ran
// out in between is replaced by the first pass.
func TestTenantRevocationListsOverASuspension(t *testing.T) {
	w, opt := cellWorld(t)
	w.cfg.PublicURL = "https://127.0.0.1:8443"
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	defer func() { cellOK(t, a.Close()) }()
	s := &tenantSite{w, t, a}
	customer := s.person("customer", map[string]authz.Role{"beta": authz.Admin}, "beta")
	ca := id(w, customer.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": "Lab issuer", "environment": "lab"}))
	var address string
	cellOK(t, s.cell("beta").QueryRowContext(s.ctx, `SELECT crl_url FROM issuing_ca_generations WHERE ca_profile_id=? AND active=1`, ca).Scan(&address))
	change := func(from, to string) {
		t.Helper()
		s.want(cellLogin(t, a.API.Handler()), 200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": from, "state": to})
	}
	published := func(when string, want int) (list *x509.RevocationList) {
		t.Helper()
		code, body := s.published(address)
		if code != want {
			t.Fatalf("%s: %d, want %d", when, code, want)
		}
		if want == 200 {
			list, err = x509.ParseRevocationList([]byte(body))
			cellOK(t, err)
		}
		return list
	}
	published("active", 200)
	change("active", "suspended")
	change("suspending", "active")
	published("undone", 200)
	change("active", "suspended")
	a.TenantsPass(s.ctx)
	a.TenantsPass(s.ctx)
	published("suspended", 404)
	s.clk.Advance(30 * 24 * time.Hour)
	change("suspended", "active")
	a.TenantsPass(s.ctx)
	published("reactivated", 200)
	cellOK(t, a.API.SessionCell(s.ctx, "beta").Service.Schedule(s.ctx))
	if list := published("after the first pass", 200); !list.NextUpdate.After(s.clk.Now()) {
		t.Fatalf("the list ran out at %s", list.NextUpdate)
	}
}
