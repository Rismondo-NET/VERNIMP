package e2e_test

import (
	"context"
	"database/sql"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Use the contract-checking client with an activated split fixture, not a
// prepared combined database. No tenant objects are needed to render the list.
func exerciseTenantRegistry(t *testing.T) *world {
	t.Helper()
	w, opt := cellWorld(t)
	ctx := w.ctx
	a, err := app.New(ctx, w.cfg, opt)
	cellOK(t, err)
	w.app = a
	// This fixture has no supervisor. Exercise the HTTP boundary here and
	// the guarded database restore in TestSplitCoordinatorRestart.
	a.API.TenantRestore = func(_ context.Context, token, active, target, op, point string) (string, error) {
		if token == "" || active != "alpha" || target != "beta" || op != "checkpoint" || point != "" {
			return "", store.ErrConflict
		}
		return "point-test", nil
	}
	w.srv = httptest.NewTLSServer(a.API.Handler())
	defer w.close()
	const path = "/api/v1/tenants"
	tab := map[string]string{httpapi.TenantHeader: "alpha"}
	w.newClient().must(401, "GET", path, nil)
	admin := w.admin()
	for _, headers := range []map[string]string{nil, {httpapi.TenantHeader: "beta"}} {
		status, out := admin.do("GET", path, nil, headers)
		if status != 409 || out["code"] != "tenant_changed" || len(out) != 2 {
			t.Fatalf("missing or stale tab: status %d", status)
		}
	}
	db := a.Platform.DB
	q := db.SQL()
	owner, err := store.GetUserByName(ctx, q, "admin")
	cellOK(t, err)
	member, err := a.Auth.CreateUser(ctx, owner.ID, "tenant-admin", vault.SecretString(userPassword), authz.Admin)
	cellOK(t, err)
	local := w.newClient()
	local.signIn(member.Username, userPassword)
	checkAccess := func(want int) {
		t.Helper()
		code, session := local.do("GET", "/api/v1/session", nil, tab)
		_, shown := session["platformAdmin"]
		if code != 200 || shown != (want == 200) || shown && session["platformAdmin"] != true {
			t.Fatal("session grant does not reflect platform access")
		}
		status, out := local.do("GET", path, nil, tab)
		if status != want || (want == 403 && (len(out) != 1 || out["error"] != "your role does not allow this")) {
			t.Fatalf("tenant administrator: got %d, want %d", status, want)
		}
	}
	checkAccess(403)
	body := map[string]string{"id": "beta", "operation": "checkpoint"}
	if code, _ := local.do("POST", path+"/restore", body, tab); code != 403 {
		t.Fatalf("tenant administrator recovery: %d", code)
	}
	if code, result := admin.do("POST", path+"/restore", body, tab); code != 200 || result["pointId"] != "point-test" || result["restored"] != false {
		t.Fatalf("platform administrator checkpoint: %d", code)
	}
	// Keep the same session and tenant role across grant and revocation.
	cellOK(t, store.CreateTenantMember(ctx, q, store.TenantMember{UserID: member.ID, Target: store.PlatformTarget, Role: "admin", Created: w.clk.Now()}))
	checkAccess(200)
	cellOK(t, store.RemoveTenantMember(ctx, q, member.ID, store.PlatformTarget))
	checkAccess(403)

	// Assign a network and take it away again.
	for _, networks := range [][]map[string]any{{network("10.87.2.0/24", "lab", true)}, nil} {
		_, listed := admin.do("GET", path, nil, tab)
		change := assignment("beta", nil, networks...)
		change["assignmentRevision"] = objects(listed["tenants"])[1]["assignmentRevision"]
		code, review := admin.do("POST", networksReviewURL, change, tab)
		if code != 200 {
			t.Fatalf("review networks: %d", code)
		}
		delete(change, "assignmentRevision")
		change["revision"] = review["revision"]
		if code, _ := admin.do("POST", networksURL, change, tab); code != 200 {
			t.Fatalf("assign networks: %d", code)
		}
	}

	// Register out of order, with no cells backing these entries.
	now := w.clk.Now()
	past := now.Add(-31 * 24 * time.Hour)
	for _, id := range []string{"zulu", "delta"} {
		cellOK(t, store.CreateTenant(ctx, q, store.Tenant{ID: id, Name: "Customer " + id, SchemaVersion: 98, Created: past}))
		cellOK(t, store.ChangeTenantState(ctx, q, id, "active", "suspended", past))
		cellOK(t, store.ChangeTenantState(ctx, q, id, "suspended", "deleting", past))
	}
	cellOK(t, db.Tx(ctx, func(tx *sql.Tx) error { return store.TombstoneTenant(ctx, tx, "zulu", now) }))
	cellOK(t, store.ChangeTenantState(ctx, q, "beta", "active", "suspended", now))
	const retention = path + "/retention"
	policy := map[string]any{"id": "beta", "previousDays": 0, "days": 30}
	if code, _ := local.do("POST", retention, policy, tab); code != 403 {
		t.Fatalf("tenant admin policy: %d", code)
	}
	if code, _ := admin.do("POST", retention, policy, nil); code != 409 {
		t.Fatalf("missing context: %d", code)
	}
	if code, result := admin.do("POST", retention, policy, tab); code != 200 || result["backupRetentionDays"] != float64(30) {
		t.Fatalf("set retention: %d", code)
	}
	if code, _ := admin.do("POST", retention, policy, tab); code != 409 {
		t.Fatalf("stale retention: %d", code)
	}
	status, out := admin.do("GET", path, nil, tab)
	// Each added tenant has a revision of its own, also without networks.
	revisions := map[any]any{}
	for _, row := range objects(out["tenants"]) {
		revisions[row["id"]] = row["assignmentRevision"]
	}
	if revisions["beta"] == nil || revisions["delta"] == nil || revisions["beta"] == revisions["delta"] {
		t.Fatalf("revisions of the networks: %v", revisions)
	}
	want := []map[string]any{
		{"id": "alpha", "isDefault": true, "name": "alpha", "state": "active", "backupRetentionDays": float64(0)},
		{"id": "beta", "isDefault": false, "name": "beta", "state": "suspended", "backupRetentionDays": float64(30), "networks": []any{}, "dnsServers": []any{}, "assignmentRevision": revisions["beta"]},
		{"id": "delta", "isDefault": false, "name": "Customer delta", "state": "deleting", "backupRetentionDays": float64(0), "networks": []any{}, "dnsServers": []any{}, "assignmentRevision": revisions["delta"]},
		{"id": "zulu", "isDefault": false, "name": "", "state": "deleted", "backupRetentionDays": float64(0)},
	}
	// The list also says how each tenant is doing; other tests cover that.
	rows := objects(out["tenants"])
	if status != 200 || len(rows) != len(want) {
		t.Fatalf("unexpected registry response: status %d, %d tenants", status, len(rows))
	}
	for i, row := range rows {
		for key, value := range want[i] {
			if !reflect.DeepEqual(row[key], value) {
				t.Fatalf("tenant %v: %s is %v, want %v", want[i]["id"], key, row[key], value)
			}
		}
	}
	for _, request := range []map[string]any{{"id": "beta", "days": 0}, {"id": "beta", "previousDays": 30}, {"id": "beta", "previousDays": 30, "days": -1}} {
		if code, _ := admin.do("POST", retention, request, tab); code != 400 {
			t.Fatalf("invalid policy: %d", code)
		}
	}
	// The archives of a deleted tenant stay until their retention ends.
	if code, _ := admin.do("POST", retention, map[string]any{"id": "zulu", "previousDays": 0, "days": 1}, tab); code != 200 {
		t.Fatalf("deleted policy: %d", code)
	}
	if code, _ := admin.do("POST", retention, map[string]any{"id": "beta", "previousDays": 30, "days": 0}, tab); code != 200 {
		t.Fatalf("disable pruning: %d", code)
	}
	var changes int
	cellOK(t, q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='tenant.retention_changed' AND object_id='beta'`).Scan(&changes))
	if changes != 2 {
		t.Fatal("unexpected policy audit count")
	}
	const rename = path + "/rename"
	input := map[string]string{"id": "beta", "previousName": "beta", "name": "Beta"}
	if code, _ := local.do("POST", rename, input, tab); code != 403 {
		t.Fatalf("local rename: %d", code)
	}
	if code, _ := admin.do("POST", rename, input, nil); code != 409 {
		t.Fatalf("missing tab: %d", code)
	}
	if code, result := admin.do("POST", rename, input, tab); code != 200 || result["id"] != "beta" || result["name"] != "Beta" {
		t.Fatalf("rename suspended: %d", code)
	}
	for _, tc := range []struct {
		id, previous, next string
		want               int
	}{
		{"beta", "beta", "Stale", 409}, {"beta", "Beta", "Alpha", 409}, {"beta", "Beta", "Blank ", 400},
		{"delta", "Customer delta", "Changed", 409}, {"zulu", "Customer zulu", "Changed", 409},
	} {
		if code, _ := admin.do("POST", rename, map[string]string{"id": tc.id, "previousName": tc.previous, "name": tc.next}, tab); code != tc.want {
			t.Fatalf("rename %s: got %d want %d", tc.id, code, tc.want)
		}
	}
	_, err = q.ExecContext(ctx, `CREATE TRIGGER fail_rename BEFORE INSERT ON audit_log WHEN NEW.action='tenant.renamed' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`)
	cellOK(t, err)
	if code, _ := admin.do("POST", rename, map[string]string{"id": "beta", "previousName": "Beta", "name": "Changed"}, tab); code != 500 {
		t.Fatalf("audit failure: %d", code)
	}
	row, err := store.GetTenant(ctx, q, "beta")
	cellOK(t, err)
	var events int
	cellOK(t, q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='tenant.renamed' AND object_id='beta'`).Scan(&events))
	if events != 1 || row.Name != "Beta" || row.State != "suspended" || row.Generation != 1 {
		t.Fatal("rename transaction not atomic")
	}
	cellOK(t, store.CreateTenant(ctx, q, store.Tenant{ID: "unsafe", Name: "unsafe\nname", SchemaVersion: 98, Created: now}))
	status, out = admin.do("GET", path, nil, tab)
	if status != 500 || len(out) != 1 || out["error"] != "internal error" {
		t.Fatalf("invalid registry row: status %d, want generic failure", status)
	}
	return w
}
