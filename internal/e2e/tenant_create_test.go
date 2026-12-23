package e2e_test

import (
	"context"
	"database/sql"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const tenantCreateURL = "/api/v1/tenants/create"

func exerciseTenantCreate(t *testing.T) *world {
	t.Helper()
	w, opt := cellWorld(t)
	ctx := w.ctx
	a, err := app.New(ctx, w.cfg, opt)
	cellOK(t, err)
	w.app = a
	w.srv = httptest.NewTLSServer(a.API.Handler())
	defer w.close()
	admin := w.admin()
	q := a.Platform.DB.SQL()
	owner, err := store.GetUserByName(ctx, q, "admin")
	cellOK(t, err)
	u, err := a.Auth.CreateUser(ctx, owner.ID, "red-admin", vault.SecretString(userPassword), authz.Admin)
	cellOK(t, err)
	in := map[string]any{"name": "Red", "adminUsername": u.Username, "backupRetentionDays": 14}
	tab := map[string]string{httpapi.TenantHeader: "alpha"}
	code, result := admin.do("POST", tenantCreateURL, in, tab)
	id, _ := result["id"].(string)
	if code != 201 || id == "" || result["restartRequired"] != false || result["state"] != "active" || result["name"] != "Red" || result["backupRetentionDays"] != float64(14) {
		t.Fatalf("creation: %d", code)
	}
	if a.API.SessionCell(ctx, id) != nil {
		t.Fatal("unverified generation was admitted")
	}
	if code, _ := admin.do("POST", tenantCreateURL, in, tab); code != 409 {
		t.Fatalf("duplicate: %d", code)
	}
	members, err := store.ListTenantMembers(ctx, q, id)
	cellOK(t, err)
	if len(members) != 1 || members[0].UserID != u.ID || members[0].Role != "admin" {
		t.Fatal("unexpected administrator assignment")
	}
	var events int
	cellOK(t, q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='tenant.created' AND actor=? AND object_id=?`, owner.ID, id).Scan(&events))
	if events != 1 {
		t.Fatal("expected exactly one platform creation event")
	}
	a.TenantsPass(ctx)
	if a.API.SessionCell(ctx, id) == nil {
		t.Fatal("the new tenant did not open while the service runs")
	}
	w.close()
	next, err := app.New(ctx, w.cfg, opt)
	cellOK(t, err)
	w.app = next
	w.srv = httptest.NewTLSServer(next.API.Handler())
	assigned := w.newClient()
	assigned.signIn(u.Username, userPassword)
	code, switched := assigned.do("POST", "/api/v1/session/switch", map[string]string{"tenantId": id}, tab)
	if code != 200 || switched["activeTenantId"] != id || switched["platformAdmin"] != nil {
		t.Fatalf("assigned administrator could not enter without platform privileges: %d", code)
	}
	if next.API.SessionCell(ctx, id) == nil || next.API.SessionCell(ctx, "alpha") == nil || next.API.SessionCell(ctx, "beta") == nil {
		t.Fatal("not all tenants reopened")
	}
	return w
}

func TestTenantCreateRollback(t *testing.T) {
	w, opt := cellWorld(t)
	ctx := w.ctx
	a, err := app.New(ctx, w.cfg, opt)
	cellOK(t, err)
	w.app = a
	var attempted string
	a.API.PrepareTenant = func(ctx context.Context, tx *sql.Tx, row store.Tenant) error {
		attempted = row.ID
		v, err := a.Platform.Keys.CreateTenantVaultTx(ctx, tx, row.ID)
		if err != nil {
			return err
		}
		v.Zero()
		return errors.New("synthetic preparation failure")
	}
	w.srv = httptest.NewTLSServer(a.API.Handler())
	defer w.close()
	admin := w.admin()
	q := a.Platform.DB.SQL()
	u, err := store.GetUserByName(ctx, q, "admin")
	cellOK(t, err)
	_, err = a.Auth.CreateUser(ctx, u.ID, "ordinary", vault.SecretString(userPassword), authz.Admin)
	cellOK(t, err)
	other := w.newClient()
	other.signIn("ordinary", userPassword)
	tab := map[string]string{httpapi.TenantHeader: "alpha"}
	in := map[string]any{"name": "Red", "adminUsername": "ordinary", "backupRetentionDays": 14}
	if code, _ := other.do("POST", tenantCreateURL, in, tab); code != 403 {
		t.Fatalf("tenant role: %d", code)
	}
	if code, _ := admin.do("POST", tenantCreateURL, in, nil); code != 409 {
		t.Fatalf("stale tab: %d", code)
	}
	for _, tc := range []struct {
		name, account string
		days          int
		status        int
	}{
		{"alpha", "ordinary", 14, 409}, {"Red", "absent", 14, 409}, {"Red ", "ordinary", 14, 400}, {"Red", "ordinary", -1, 400}, {"Red", "ordinary", 36501, 400},
	} {
		if code, _ := admin.do("POST", tenantCreateURL, map[string]any{"name": tc.name, "adminUsername": tc.account, "backupRetentionDays": tc.days}, tab); code != tc.status {
			t.Fatalf("validation: got %d want %d", code, tc.status)
		}
	}
	if attempted != "" {
		t.Fatal("invalid request touched cell storage")
	}
	if code, out := admin.do("POST", tenantCreateURL, in, tab); code != 500 || out["error"] != "internal error" || attempted == "" {
		t.Fatalf("preparation failure: %d", code)
	}
	if _, err := store.GetTenant(ctx, q, attempted); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("registry was published")
	}
	keys, err := store.ListTenantKeys(ctx, q, attempted)
	cellOK(t, err)
	members, err := store.ListTenantMembers(ctx, q, attempted)
	cellOK(t, err)
	var events int
	cellOK(t, q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='tenant.created' AND object_id=?`, attempted).Scan(&events))
	if len(keys)+len(members)+events != 0 {
		t.Fatal("partial provisioning survived rollback")
	}
}
