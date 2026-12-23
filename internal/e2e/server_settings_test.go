package e2e_test

import (
	"database/sql"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const serverSettings = "/api/v1/server-settings"

func settingValue(t *testing.T, view map[string]any, key string) map[string]any {
	t.Helper()
	for _, s := range objects(view["settings"]) {
		if s["key"] == key {
			return s
		}
	}
	t.Fatalf("no setting %s", key)
	return nil
}

// With tenants the settings belong to the platform administrators, whatever
// their role in the open tenant is. A tenant administrator learns nothing.
func TestServerSettingsBelongToPlatformAdministrators(t *testing.T) {
	w, opt := cellWorld(t)
	opt.LoopbackForTests = true
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	w.app = a
	w.srv = httptest.NewTLSServer(a.API.Handler())
	defer w.close()
	q := a.Platform.DB.SQL()
	platform := w.admin()
	owner, err := store.GetUserByName(w.ctx, q, "admin")
	cellOK(t, err)
	member := func(name string, role authz.Role, grant bool) *client {
		t.Helper()
		u, err := a.Auth.CreateUser(w.ctx, owner.ID, name, vault.SecretString(userPassword), role)
		cellOK(t, err)
		if grant {
			cellOK(t, store.CreateTenantMember(w.ctx, q, store.TenantMember{UserID: u.ID, Target: store.PlatformTarget, Role: "admin", Created: w.clk.Now()}))
		}
		c := w.newClient()
		c.signIn(name, userPassword)
		return c
	}
	tenantAdmin, viewer := member("tenant-admin", authz.Admin, false), member("platform-viewer", authz.Viewer, true)
	alpha, beta := map[string]string{httpapi.TenantHeader: "alpha"}, map[string]string{httpapi.TenantHeader: "beta"}
	change := map[string]any{"revision": 0, "values": map[string]any{"scan_allow_cidrs": []string{"10.44.0.0/24"}}}

	for _, call := range []struct {
		method, path string
		body         any
	}{{"GET", serverSettings, nil}, {"PUT", serverSettings, confirmed(change)}, {"POST", serverSettings + "/review", change}, {"POST", serverSettings + "/confirm", nil}, {"POST", serverSettings + "/revert", nil}} {
		status, out := tenantAdmin.do(call.method, call.path, call.body, alpha)
		if status != 403 || strings.Contains(fmt.Sprint(out), "10.") {
			t.Errorf("tenant administrator %s %s: %d %v", call.method, call.path, status, out)
		}
		if status, _ := w.newClient().do(call.method, call.path, call.body, nil); status != 401 {
			t.Errorf("anonymous %s %s: %d", call.method, call.path, status)
		}
		if status, out := platform.do(call.method, call.path, call.body, beta); status != 409 || out["code"] != "tenant_changed" {
			t.Errorf("an outdated tab, %s %s: %d %v", call.method, call.path, status, out)
		}
	}

	status, out := viewer.do("PUT", serverSettings, change, alpha)
	if status == 200 {
		t.Fatalf("saved without a fresh sign-in: %v", out)
	}
	status, out = viewer.do("PUT", serverSettings, map[string]any{"revision": 0, "values": change["values"], "ownPassword": userPassword}, alpha)
	if status != 200 || out["revision"] != float64(1) {
		t.Fatalf("platform administrator: %d %v", status, out)
	}
	if status, out := platform.do("PUT", serverSettings, confirmed(change), alpha); status != 409 {
		t.Fatalf("a form that is out of date: %d %v", status, out)
	}
	var detail string
	cellOK(t, q.QueryRowContext(w.ctx, `SELECT detail FROM audit_log WHERE action='server_settings.changed'`).Scan(&detail))
	if !strings.Contains(detail, "10.44.0.0/24") || !strings.Contains(detail, "scan_allow_cidrs") {
		t.Fatalf("history: %s", detail)
	}
	var there int
	cellOK(t, a.API.SessionCell(w.ctx, "alpha").Service.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM audit_log WHERE action LIKE 'server_settings.%'`).Scan(&there))
	if there != 0 {
		t.Fatal("the history of a tenant names a change of the installation")
	}
}

// Someone who signs in at the directory confirms there, for exactly these
// values and once.
func TestServerSettingsConfirmedAtTheDirectory(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := activateDirectory(w)
	c, _ := w.directorySignIn(d, entradouble.Admin)
	values := map[string]any{"scan_allow_cidrs": []string{"10.44.0.0/24"}}
	request := map[string]any{"action": "server_settings.change", "settingsRevision": 0, "serverSettings": values}
	c.must(400, "PUT", serverSettings, confirmed(map[string]any{"revision": 0, "values": values}))
	proof, _ := confirm(w, d, c, adminReauth, request, entradouble.Admin)
	c.must(403, "PUT", serverSettings, map[string]any{"revision": 0, "values": map[string]any{"scan_allow_cidrs": []string{"10.0.0.0/8"}}, "reauthId": proof})
	view := c.must(200, "PUT", serverSettings, map[string]any{"revision": 0, "values": values, "reauthId": proof})
	if view["revision"] != float64(1) || view["restarting"] != true {
		t.Fatalf("not saved: %v", view)
	}
	c.must(403, "PUT", serverSettings, map[string]any{"revision": 1, "values": map[string]any{"scan_allow_cidrs": nil}, "reauthId": proof})
}

// The review names what the change touches before anything is saved.
func TestServerSettingsReviewNamesEffects(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	review := func(values map[string]any) string {
		t.Helper()
		out := c.must(200, "POST", serverSettings+"/review", map[string]any{"revision": 0, "values": values})
		return strings.Join(anyStrings(out["effects"]), "\n")
	}
	if effects := review(map[string]any{"device_allow_cidrs": []string{"10.0.0.0/8"}}); !strings.Contains(effects, "10.0.0.0/8") {
		t.Errorf("a very large production network is not pointed out: %q", effects)
	}
	if effects := review(map[string]any{"tick_seconds": 5}); effects != "" {
		t.Errorf("effects of the check interval: %q", effects)
	}
	if view := c.must(200, "GET", serverSettings, nil); view["revision"] != float64(0) || settingValue(t, view, "tick_seconds")["source"] != "file" {
		t.Errorf("a review changed something: %v", view)
	}
	if out := c.must(400, "POST", serverSettings+"/review", map[string]any{"revision": 0, "values": map[string]any{"device_allow_cidrs": []string{"not a network!"}}}); out["field"] != "device_allow_cidrs" {
		t.Errorf("the refusal names no field: %v", out)
	}
}

// Everyone who reads the audit log sees which settings changed. The values are
// for administrators.
func TestViewersReadWhichSettingChangedAndNotItsValue(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	c.must(200, "PUT", serverSettings, confirmed(map[string]any{"revision": 0, "values": map[string]any{"scan_allow_cidrs": []string{"10.44.0.0/24"}}}))
	c.must(201, "POST", "/api/v1/users", confirmed(map[string]any{"username": "reader", "password": userPassword, "role": "viewer"}))
	viewer := w.newClient()
	viewer.signIn("reader", userPassword)
	for _, path := range []string{"/api/v1/audit", "/api/v1/audit?limit=50"} {
		for reader, sees := range map[*client]bool{c: true, viewer: false} {
			text := ""
			for _, entry := range objects(reader.must(200, "GET", path, nil)["entries"]) {
				if entry["action"] == "server_settings.changed" {
					text = fmt.Sprint(entry["detail"])
				}
			}
			if !strings.Contains(text, "scan_allow_cidrs") || strings.Contains(text, "10.44.0.0/24") != sees {
				t.Errorf("%s, administrator %t: %s", path, sees, text)
			}
		}
	}
}

// After a restore the audit log says that this was the decision about it, and
// what was used and discarded. Viewers read the names.
func TestTheDecisionAfterARestoreInTheAuditLog(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	values := map[string]any{"scan_allow_cidrs": []string{"10.44.0.0/24"}, "staging_zones": []string{"lab.example.test"}}
	c.must(200, "PUT", serverSettings, confirmed(map[string]any{"revision": 0, "values": values}))
	c.must(201, "POST", "/api/v1/users", confirmed(map[string]any{"username": "reader", "password": userPassword, "role": "viewer"}))
	cellOK(t, w.app.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		_, err := store.HoldRestoredServerSettings(w.ctx, tx, w.clk.Now(), "A backup was restored.")
		return err
	}))
	w.restart()
	values["staging_zones"] = nil
	c.must(200, "PUT", serverSettings, confirmed(map[string]any{"revision": c.must(200, "GET", serverSettings, nil)["revision"], "values": values}))
	viewer := w.newClient()
	viewer.signIn("reader", userPassword)
	for reader, want := range map[*client]string{c: "map[discarded:map[staging_zones:[lab.example.test]] used:map[scan_allow_cidrs:[10.44.0.0/24]]]",
		viewer: "map[discarded:[staging_zones] used:[scan_allow_cidrs]]"} {
		var decisions []string
		for _, entry := range objects(reader.must(200, "GET", "/api/v1/audit?limit=50", nil)["entries"]) {
			detail, _ := entry["detail"].(map[string]any)
			if decision, ok := detail["decision_after_restore"]; ok {
				decisions = append(decisions, fmt.Sprint(decision))
			}
		}
		if len(decisions) != 1 || decisions[0] != want {
			t.Errorf("the audit log says %q, want %q", decisions, want)
		}
	}
}

func TestATriedConsoleChangeIsTakenBackOrKept(t *testing.T) { exerciseServerSettings(t) }

// exerciseServerSettings tries a change of the console address twice: the
// first is taken back before the restart, the second is kept after it.
func exerciseServerSettings(t *testing.T) *world {
	t.Helper()
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	hosts := func() []string {
		t.Helper()
		return anyStrings(settingValue(t, c.must(200, "GET", serverSettings, nil), "allowed_hosts")["value"])
	}
	before := hosts()
	next := append(append([]string{}, before...), "console.example.test")
	try := func() any {
		t.Helper()
		change := map[string]any{"revision": c.must(200, "GET", serverSettings, nil)["revision"], "values": map[string]any{"allowed_hosts": next}}
		c.must(200, "POST", serverSettings+"/review", change)
		view := c.must(200, "PUT", serverSettings, confirmed(change))
		trial, ok := view["trial"].(map[string]any)
		if !ok {
			t.Fatalf("the change is not on trial: %v", view)
		}
		return trial["revision"]
	}
	c.must(200, "POST", serverSettings+"/revert", map[string]any{"revision": try()})
	w.restart()
	if got := hosts(); fmt.Sprint(got) != fmt.Sprint(before) {
		t.Fatalf("a change that was taken back is in use: %v", got)
	}

	trial := map[string]any{"revision": try()}
	c.must(409, "POST", serverSettings+"/confirm", trial) // the server does not run with it yet
	w.restart()
	cellOK(t, w.app.API.Settings.Serving(w.ctx))
	c.must(200, "POST", serverSettings+"/confirm", trial)
	w.restart()
	if got := hosts(); fmt.Sprint(got) != fmt.Sprint(next) {
		t.Fatalf("a change that was kept is not in use: %v", got)
	}
	return w
}
