package e2e_test

import (
	"net/http"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
)

// The approval of a role change names the roles a production host gains. It
// covers those and nothing else, and no other approval covers them.
func TestRoleApprovalNamesTheAddedRoles(t *testing.T) {
	w := newWorldWith(t, worldOptions{labNetworks: []string{"127.0.0.1/32"}, productionDevices: []string{"127.0.0.2/32"}, loopback: true})
	enableWorkers(w)
	d := pendingWorker(t, w, workerServer(t, w), "database.example.test", "production")
	admin := w.admin()
	w.singleUse(admin, approval.ActionConfirmWorker, [2]string{"worker_host", d.ID})
	activateWorker(t, w, d)
	host, report := "/api/v1/hosts/"+d.ID, ""
	enable := func(roles ...string) {
		t.Helper()
		objects := [][2]string{{"worker_host", d.ID}}
		for _, role := range roles {
			objects = append(objects, [2]string{approval.WindowsRoleType, role})
		}
		w.singleUse(admin, approval.ActionEnableWorkerDelivery, objects...)
	}
	change := func(status int, previous, roles string) {
		t.Helper()
		admin.must(status, http.MethodPost, host+"/windows-roles", map[string]string{"previous": previous, "roles": roles, "report": report})
	}
	poll := func(roles, services, merged string) {
		t.Helper()
		d.PayloadVersion, d.RoleReport, d.ServiceRoles, report = "1.1.41", roles, services, merged
		_, status, err := d.Poll(w.ctx)
		wantWorkerStatus(t, 204, status, err)
	}

	// An approval of roles does not allow delivery.
	enable("sql_server")
	admin.must(403, http.MethodPost, host+"/mode", map[string]string{"mode": "deliver"})
	enable()
	admin.must(200, http.MethodPost, host+"/mode", map[string]string{"mode": "deliver"})
	poll("local:iis", "", "local:iis")

	// Neither an approval without roles nor one for fewer or other roles covers the restart.
	enable()
	enable("wmsvc", "sql_server_restart")
	change(403, "", "sql_server+sql_server_restart")

	preview := admin.must(200, http.MethodPost, "/api/v1/approvals/preview", map[string]string{"action": approval.ActionEnableWorkerDelivery,
		"workerHostId": d.ID, "windowsRoles": "sql_server+sql_server_restart"})
	var named []string
	for _, item := range preview["named"].([]any) {
		object := item.(map[string]any)
		named = append(named, str(object["type"])+" "+str(object["id"]))
	}
	if len(named) != 3 || named[0] != "windows_role sql_server" || named[1] != "windows_role sql_server_restart" || named[2] != "worker_host "+d.ID || preview["covered"] != false {
		t.Fatalf("the preview names %v, covered %v", named, preview["covered"])
	}
	enable("sql_server", "sql_server_restart")
	change(403, "", "iis+sql_server+sql_server_restart")
	change(200, "", "sql_server+sql_server_restart")

	// The next change needs its own approval, which names only what is new. Removing roles names the host alone.
	poll("managed:-", "sql_server+sql_server_restart", "managed:sql_server+sql_server_restart")
	change(200, "sql_server+sql_server_restart", "sql_server")
	poll("managed:-", "sql_server", "managed:sql_server")
	change(403, "sql_server", "iis+sql_server")
	enable("iis")
	change(200, "sql_server", "iis+sql_server")

	for _, wrong := range []map[string]any{
		{"action": approval.ActionConfirmWorker, "id": "iis"},
		{"action": approval.ActionEnableWorkerDelivery, "id": "iis+sql_server"},
	} {
		admin.must(400, http.MethodPost, "/api/v1/approvals", map[string]any{"kind": "single_use", "action": wrong["action"], "reason": "test", "password": "x",
			"objects": []map[string]any{{"type": "worker_host", "id": d.ID}, {"type": approval.WindowsRoleType, "id": wrong["id"]}}})
	}
	admin.must(400, http.MethodPost, "/api/v1/approvals/preview", map[string]string{"action": approval.ActionEnableWorkerDelivery, "workerHostId": d.ID, "windowsRoles": "sql_server+iis"})
}
