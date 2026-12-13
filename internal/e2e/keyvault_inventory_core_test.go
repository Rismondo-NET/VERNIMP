package e2e_test

import (
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestDeviceConnectionInventoryUsesOperatorAccessAndAudit(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true, labNetworks: []string{"10.0.0.0/8"}, productionDevices: []string{"127.0.0.0/8"}})
	admin := w.admin()
	conn := id(w, admin.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "Inventory test firewall", "adapter": fortios.Type, "environment": "production",
		"host": w.dev.Host, "port": w.dev.Port, "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token,
	}))
	path := "/api/v1/connection-profiles/" + conn + "/inventory"
	w.user("viewer").must(403, "POST", path, nil)
	func() {
		release, ok := w.app.Engine.TryReadLock(deploy.LockKey(store.ConnectionProfile{ID: conn}))
		if !ok {
			t.Fatal("could not reserve an idle test connection")
		}
		defer release()
		admin.must(409, "POST", path, nil)
	}()
	read := admin.must(200, "POST", path, nil)
	inventory := read["inventory"].(map[string]any)
	if len(inventory["bindings"].(map[string]any)) == 0 {
		t.Fatal("FortiOS read returned no bindings")
	}
	actor := w.userID("admin")
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	if err != nil || !slices.ContainsFunc(rows, func(r audit.Row) bool {
		return r.Action == "connection_profile.inventory_read" && r.ObjectID == conn && r.Actor == actor
	}) {
		t.Fatalf("the production device inventory read was not attributed to the administrator: %v", err)
	}
}
