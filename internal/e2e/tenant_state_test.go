package e2e_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const tenantStateURL = "/api/v1/tenants/state"

func TestTenantStateRestart(t *testing.T) { exerciseTenantState(t) }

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
	post := func(body map[string]string, want int, restart bool) {
		t.Helper()
		code, out := admin.do("POST", tenantStateURL, body, tab)
		if code != want || (code == 200 && (out["state"] != body["state"] || out["id"] != "beta" || out["restartRequired"] != restart)) {
			t.Fatalf("set %s: status %d, expected %d and restart=%t", body["state"], code, want, restart)
		}
	}
	post(suspend, 200, false)
	post(suspend, 409, false)
	beta.must(t, 401, "GET", "/api/v1/ca-profiles", nil)
	if code, _ := admin.do("GET", "/api/v1/ca-profiles", nil, tab); code != 200 {
		t.Fatalf("unaffected tenant: %d", code)
	}
	post(resume, 200, true)
	beta.must(t, 401, "GET", "/api/v1/ca-profiles", nil)
	if w.app.API.SessionCell(ctx, "beta") != nil {
		t.Fatal("reactivation admitted a cell before restart")
	}
	w.close()
	start()
	beta.handler = w.app.API.Handler()
	beta.must(t, 401, "GET", "/api/v1/ca-profiles", nil)
	fresh := cellLogin(t, beta.handler)
	if fresh.tab != "beta" {
		fresh = fresh.enter(t, change, target)
	}
	fresh.must(t, 200, "GET", "/api/v1/ca-profiles", nil)
	b := w.app.API.SessionCell(ctx, "beta")
	if b == nil {
		t.Fatal("missing reopened cell")
	}
	for _, q := range []store.Querier{w.app.Platform.DB.SQL(), b.Service.DB.SQL()} {
		var n int
		cellOK(t, q.QueryRowContext(ctx, `SELECT count(DISTINCT action) FROM audit_log WHERE object_type='tenant' AND object_id='beta' AND action IN ('tenant.suspended','tenant.reactivated') AND outcome='ok'`).Scan(&n))
		if n != 2 {
			t.Fatalf("missing lifecycle receipts: %d", n)
		}
	}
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
	_, err = q.ExecContext(ctx, `CREATE TRIGGER reject_suspension BEFORE INSERT ON audit_log WHEN NEW.action='tenant.suspended' BEGIN SELECT RAISE(ABORT,'test rollback'); END`)
	cellOK(t, err)
	run := func(fn func() error) (bool, error) {
		return a.API.Auth.ChangeTenantState(ctx, owner.cookie.Value, "alpha", "beta", "active", "suspended", func(_ context.Context, _, _, _ string, commit func() error) (bool, error) {
			if fn != nil {
				return false, fn()
			}
			first := commit()
			if first == nil || !errors.Is(commit(), store.ErrConflict) {
				t.Fatal("expected one failed attempt only")
			}
			return false, first
		})
	}
	if _, err := run(nil); err == nil {
		t.Fatal("failed audit accepted")
	}
	if _, err := run(func() error { return nil }); !errors.Is(err, store.ErrConflict) {
		t.Fatal("missing commit accepted")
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
	_, err = a.API.Auth.ChangeTenantState(ctx, owner.cookie.Value, "alpha", "beta", "active", "suspended", func(_ context.Context, _, _, _ string, commit func() error) (bool, error) {
		cellOK(t, store.RemoveTenantMember(ctx, q, u.ID, store.PlatformTarget))
		return false, commit()
	})
	if err == nil || !errors.Is(err, authz.ErrRole) {
		t.Fatalf("grant not rechecked: %v", err)
	}
}
