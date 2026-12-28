package e2e_test

import (
	"context"
	"database/sql"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const installationURL = "/api/v1/installation"

var installationRoutes = []string{
	"GET " + installationURL + "/alerts", "POST " + installationURL + "/alerts/clear",
	"GET " + installationURL + "/backup", "PUT " + installationURL + "/backup",
	"POST " + installationURL + "/backups", "POST " + installationURL + "/restore/acknowledge",
	"GET " + installationURL + "/notification-channel-kinds",
	"GET " + installationURL + "/notification-channels", "POST " + installationURL + "/notification-channels",
	"PUT " + installationURL + "/notification-channels/{id}", "DELETE " + installationURL + "/notification-channels/{id}",
	"POST " + installationURL + "/notification-channels/{id}/test", "GET " + installationURL + "/notification-outbox",
	"GET " + sharedNames, "PUT " + sharedNames, "PUT " + consolePlaces + "{bindingId}",
	"GET " + platformAgain, "PUT " + platformAgain,
}

func TestInstallationAlerts(t *testing.T) { exerciseInstallationAlerts(t) }

func exerciseInstallationAlerts(t *testing.T) *world {
	t.Helper()
	w, opt := cellWorld(t)
	opt.LoopbackForTests = true
	ctx := w.ctx
	a, err := app.New(ctx, w.cfg, opt)
	cellOK(t, err)
	w.app = a
	w.srv = httptest.NewTLSServer(a.API.Handler())
	defer w.close()
	p := a.Platform
	q := p.DB.SQL()
	alpha, beta := map[string]string{httpapi.TenantHeader: "alpha"}, map[string]string{httpapi.TenantHeader: "beta"}
	alerts, backupURL, channels := installationURL+"/alerts", installationURL+"/backup", installationURL+"/notification-channels"

	platform := w.admin()
	owner, err := store.GetUserByName(ctx, q, "admin")
	cellOK(t, err)
	member := func(name string, role authz.Role, grant bool) *client {
		t.Helper()
		u, err := a.Auth.CreateUser(ctx, owner.ID, name, vault.SecretString(userPassword), role)
		cellOK(t, err)
		if grant {
			cellOK(t, store.CreateTenantMember(ctx, q, store.TenantMember{UserID: u.ID, Target: store.PlatformTarget, Role: "admin", Created: w.clk.Now()}))
		}
		c := w.newClient()
		c.signIn(name, userPassword)
		return c
	}
	tenantAdmin, viewer := member("tenant-admin", authz.Admin, false), member("platform-viewer", authz.Viewer, true)

	cellOK(t, p.Audit.RaiseAlert(ctx, q, "system", "storage", "disk_space", "The volume has 2 GiB left."))
	cell := a.API.SessionCell(ctx, "alpha")
	cellOK(t, cell.Service.Audit.RaiseAlert(ctx, cell.Service.DB.SQL(), "certificate", "crt_example", "tenant_only", "Only for alpha."))

	do := func(c *client, want int, method, path string, body any, tab map[string]string) map[string]any {
		t.Helper()
		status, out := c.do(method, path, body, tab)
		if status != want {
			t.Fatalf("%s %s: %d, want %d: %v", method, path, status, want, out)
		}
		return out
	}
	list := func(c *client, path string, tab map[string]string) []map[string]any {
		t.Helper()
		return objects(do(c, 200, "GET", path, nil, tab)["alerts"])
	}

	// The role in the active tenant does not matter, the platform grant does.
	for _, c := range []*client{platform, viewer} {
		got := list(c, alerts, alpha)
		if len(got) != 1 || got[0]["condition"] != "disk_space" || got[0]["objectName"] != "Server storage" || got[0]["nextStep"] == "" || got[0]["page"] != "alerts" || got[0]["state"] != "open" {
			t.Fatalf("%v", got)
		}
	}
	// A tenant administrator learns nothing, not even that there is an alert.
	for _, c := range []*client{tenantAdmin, platform} {
		if got := list(c, "/api/v1/alerts", alpha); len(got) != 1 || got[0]["condition"] != "tenant_only" {
			t.Fatalf("%v", got)
		}
	}
	allow := map[string]any{"tenant": "alpha", "name": "www.example.test", "subdomains": false, "state": "waiting", "claims": []string{}, "decision": "allow"}
	calls := []struct {
		method, path string
		body         any
	}{
		{"GET", alerts, nil}, {"POST", alerts + "/clear", map[string]any{"tokens": []string{}}}, {"GET", backupURL, nil}, {"PUT", backupURL, map[string]any{"maxAgeDays": 3}},
		{"POST", installationURL + "/backups", map[string]any{"revision": "x"}}, {"POST", installationURL + "/restore/acknowledge", map[string]any{"inventoryReviewed": true}},
		{"GET", installationURL + "/notification-channel-kinds", nil}, {"GET", channels, nil}, {"POST", channels, map[string]any{"name": "x", "kind": "webhook"}},
		{"PUT", channels + "/nch_1", map[string]any{"name": "x", "kind": "webhook"}}, {"DELETE", channels + "/nch_1", nil}, {"POST", channels + "/nch_1/test", nil},
		{"GET", installationURL + "/notification-outbox", nil},
		{"GET", sharedNames, nil}, {"PUT", sharedNames, allow}, {"PUT", consolePlaces + "bnd_1", map[string]any{"keep": false}},
		{"GET", platformAgain, nil}, {"PUT", platformAgain, map[string]any{"value": "15m"}},
	}
	if len(calls) != len(installationRoutes) {
		t.Fatal("a route is missing")
	}
	csrf := platform.csrf
	for _, call := range calls {
		if out := do(tenantAdmin, 403, call.method, call.path, call.body, alpha); len(out) != 1 || strings.Contains(out["error"].(string), "disk") {
			t.Fatalf("%v", out)
		}
		do(w.newClient(), 401, call.method, call.path, call.body, nil)
		// An outdated tab must not act for the tenant it no longer shows.
		if out := do(platform, 409, call.method, call.path, call.body, beta); out["code"] != "tenant_changed" {
			t.Fatalf("%v", out)
		}
		if call.method != "GET" {
			platform.csrf = "wrong"
			do(platform, 403, call.method, call.path, call.body, alpha)
			platform.csrf = csrf
		}
	}

	// None of the refused requests decided about the name.
	cellOK(t, p.DB.Tx(ctx, func(tx *sql.Tx) error {
		return store.PutListenerName(ctx, tx, store.ListenerName{Name: "www.example.test", TenantID: "alpha", State: store.ListenerNameWaiting, Changed: w.clk.Now()})
	}))
	do(platform, 200, "PUT", sharedNames, allow, alpha)
	do(platform, 404, "PUT", consolePlaces+"bnd_1", map[string]any{"keep": true}, alpha)
	_, err = q.ExecContext(ctx, `INSERT INTO console_permits(tenant_id,binding_id,certificate_id,granted_by,granted_ms) VALUES('alpha','bnd_1','crt_1','update',1)`)
	cellOK(t, err)
	do(platform, 200, "PUT", consolePlaces+"bnd_1", map[string]any{"keep": true}, alpha)
	// A person is named as people know them, not by the account of a directory.
	_, err = q.ExecContext(ctx, "UPDATE users SET display_name='Kim Example' WHERE username='admin'")
	cellOK(t, err)
	if names := objects(do(platform, 200, "GET", sharedNames, nil, alpha)["listenerNames"]); len(names) != 1 || names[0]["state"] != "allowed" || names[0]["decidedBy"] != "Kim Example" {
		t.Fatalf("%v", names)
	}

	if out := do(platform, 200, "GET", platformAgain, nil, alpha); out["value"] != "1h" {
		t.Fatalf("a refused request changed the setting: %v", out)
	}
	do(platform, 200, "PUT", platformAgain, map[string]any{"value": "15m"}, alpha)

	// Clearing is personal and belongs to one database.
	token := list(platform, alerts, alpha)[0]["clearToken"]
	do(platform, 204, "POST", "/api/v1/alerts/clear", map[string]any{"tokens": []any{token}}, alpha)
	if list(platform, alerts, alpha)[0]["cleared"] == true {
		t.Fatal("a tenant's route cleared an alert of the installation")
	}
	do(platform, 204, "POST", alerts+"/clear", map[string]any{"tokens": []any{token}}, alpha)
	if list(platform, alerts, alpha)[0]["cleared"] != true || list(viewer, alerts, alpha)[0]["cleared"] == true {
		t.Fatal("clearing is not personal")
	}

	// A grant that ends takes effect on the next request.
	u, err := store.GetUserByName(ctx, q, "platform-viewer")
	cellOK(t, err)
	cellOK(t, store.RemoveTenantMember(ctx, q, u.ID, store.PlatformTarget))
	do(viewer, 403, "GET", alerts, nil, alpha)

	// The backup limit, with its bounds.
	if out := do(platform, 200, "GET", backupURL, nil, alpha); out["lastCopyAt"] != nil {
		t.Fatalf("%v", out)
	}
	for _, days := range []any{nil, -1, 3651, 1.5, "7"} {
		do(platform, 400, "PUT", backupURL, map[string]any{"maxAgeDays": days}, alpha)
	}
	if out := do(platform, 200, "PUT", backupURL, map[string]any{"maxAgeDays": 0}, alpha); out["maxAgeDays"] != float64(0) {
		t.Fatalf("%v", out)
	}

	// The backup of everything, by its current revision only. The supervised service makes the files, see
	// TestInstallationBackup and TestRestoredInstallation in internal/app.
	made := 0
	a.API.Installation.Service.ConsoleBackup = lifecycle.NewInstallationBackup(t.TempDir(), func() bool { return false },
		func(context.Context, string) (record backup.Record, err error) {
			made++
			record.Name, record.SizeBytes, record.CreatedAt, record.Authenticated = "set.vbackup", 1, w.clk.Now(), true
			record.ChainHead.Seq, record.ChainHead.Rows, record.ChainHead.Hash = 1, 1, strings.Repeat("a", 64)
			return record, nil
		})
	do(platform, 409, "POST", installationURL+"/backups", map[string]any{"revision": "x"}, alpha)
	manual, _ := do(platform, 200, "GET", backupURL, nil, alpha)["manualBackup"].(map[string]any)
	do(platform, 201, "POST", installationURL+"/backups", map[string]any{"revision": manual["revision"]}, alpha)
	do(platform, 409, "POST", installationURL+"/backups", map[string]any{"revision": manual["revision"]}, alpha)
	if made != 1 {
		t.Fatalf("%d backups", made)
	}
	do(platform, 400, "POST", installationURL+"/restore/acknowledge", map[string]any{"inventoryReviewed": false}, alpha)
	do(platform, 204, "POST", installationURL+"/restore/acknowledge", map[string]any{"inventoryReviewed": true}, alpha)

	// Channels: secrets go in and never come back.
	h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	secret := newNotificationSecret()
	in := webhookInput("Operations", h, secret)
	ch := id(w, do(platform, 201, "POST", channels, in, alpha))
	delete(in, "secrets")
	in["revision"] = objects(do(platform, 200, "GET", channels, nil, alpha)["channels"])[0]["revision"]
	in["name"] = "Operations desk"
	do(platform, 200, "PUT", channels+"/"+ch, in, alpha)
	in["name"] = "Old desk"
	if stale := do(platform, 409, "PUT", channels+"/"+ch, in, alpha); stale["code"] != "settings_changed" {
		t.Fatal("missing installation channel conflict")
	}
	do(platform, 200, "GET", installationURL+"/notification-channel-kinds", nil, alpha)
	do(platform, 200, "POST", channels+"/"+ch+"/test", nil, alpha)
	if got := objects(do(platform, 200, "GET", channels, nil, alpha)["channels"]); len(got) != 1 || got[0]["name"] != "Operations desk" {
		t.Fatalf("%v", got)
	}
	if got := objects(do(platform, 200, "GET", installationURL+"/notification-outbox", nil, alpha)["messages"]); len(got) != 1 {
		t.Fatalf("%v", got)
	}
	// The tenant's own page does not know this channel, and cannot change it.
	if got := objects(do(platform, 200, "GET", channelPath, nil, alpha)["channels"]); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	do(platform, 404, "DELETE", channelPath+"/"+ch, nil, alpha)
	do(platform, 204, "DELETE", channels+"/"+ch, nil, alpha)
	do(platform, 404, "DELETE", channels+"/"+ch, nil, alpha)
	if len(h.Requests()) != 1 {
		t.Fatalf("%d requests", len(h.Requests()))
	}
	if strings.Contains(w.answers.String(), secret) {
		t.Fatal("an answer contains the secret")
	}

	// The platform keeps the history, the tenant has none of it.
	const changes = `SELECT count(*) FROM audit_log WHERE action IN ('installation.backup_limit_changed') OR action LIKE 'notification.%' OR action LIKE 'notification_channel%'`
	var here, there int
	cellOK(t, q.QueryRowContext(ctx, changes).Scan(&here))
	cellOK(t, cell.Service.DB.SQL().QueryRowContext(ctx, changes).Scan(&there))
	if here < 4 || there != 0 {
		t.Fatalf("history: platform %d, tenant %d", here, there)
	}

	// Another tenant changes nothing, and neither does one that is closed: the
	// administrator needs the alerts most of all then.
	do(platform, 200, "POST", "/api/v1/session/switch", map[string]string{"tenantId": "beta"}, alpha)
	if got := list(platform, alerts, beta); len(got) != 1 {
		t.Fatalf("%v", got)
	}
	open := a.API.SessionCell
	a.API.SessionCell = func(ctx context.Context, id string) *httpapi.Server {
		if id == "beta" {
			return nil
		}
		return open(ctx, id)
	}
	if got := list(platform, alerts, beta); len(got) != 1 {
		t.Fatalf("%v", got)
	}
	return w
}

// Without tenants the ordinary alerts and settings are the only ones.
func TestInstallationRoutesNeedTenants(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	w.admin().must(404, "GET", installationURL+"/alerts", nil)
	w.admin().must(404, "PUT", installationURL+"/backup", map[string]any{"maxAgeDays": 3})
}
