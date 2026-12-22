package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Exercise the real two-tenant supervised restart, including its commit veto.
func checkTenantRestore(t *testing.T, a *App, password, target string) {
	t.Helper()
	ctx := t.Context()
	secret := vault.SecretString(password)
	defer secret.Zero()
	admin, err := a.Auth.Login(ctx, "admin", secret, "192.0.2.18")
	splitCheck(t, err)
	if admin.ActiveTenantID == target {
		admin, err = a.Auth.SwitchTenant(ctx, admin.Token, target, a.initialPair.tenant)
		splitCheck(t, err)
	}
	defer func() { splitCheck(t, a.Auth.Logout(ctx, admin.Token, admin.User.ID)) }()
	c, b := a.splitCells[0], a.splitCells[1]
	if string(c.ID) != target {
		c, b = b, c
	}
	origin := strings.TrimSuffix(a.API.SignIn.RedirectURI, authn.SignInCallbackPath)
	handler := a.API.Handler()
	call := func(method, path string, in any) *httptest.ResponseRecorder {
		t.Helper()
		data, err := json.Marshal(in)
		splitCheck(t, err)
		r := httptest.NewRequestWithContext(ctx, method, origin+"/api/v1/tenants"+path, strings.NewReader(string(data)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set(httpapi.TenantHeader, admin.ActiveTenantID)
		r.Header.Set(httpapi.CSRFHeader, admin.CSRF)
		r.AddCookie(&http.Cookie{Name: httpapi.CookieName, Value: admin.Token})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	request := func(op, point string, want int) string {
		t.Helper()
		w := call("POST", "/restore", map[string]string{"operation": op, "pointId": point, "id": target})
		if w.Code != want {
			t.Fatalf("tenant %s: got %d, want %d", op, w.Code, want)
		}
		var result struct {
			PointID, Warning string
			Restored         bool
		}
		if want == 200 && (json.Unmarshal(w.Body.Bytes(), &result) != nil || result.PointID == "" || result.Warning == "" || result.Restored != (op == "restore")) {
			t.Fatal("missing recovery evidence")
		}
		return result.PointID
	}
	// Assign like the console: read, review, save.
	assign := func(prefixes ...string) {
		t.Helper()
		var list struct {
			Tenants []struct{ ID, AssignmentRevision string }
		}
		splitCheck(t, json.Unmarshal(call("GET", "", nil).Body.Bytes(), &list))
		networks := []map[string]any{}
		for _, p := range prefixes {
			networks = append(networks, map[string]any{"network": p, "environment": "lab", "connections": true})
		}
		in := map[string]any{"id": target, "networks": networks, "dnsServers": []string{}}
		for _, row := range list.Tenants {
			if row.ID == target {
				in["assignmentRevision"] = row.AssignmentRevision
			}
		}
		var review struct{ Revision string }
		w := call("POST", "/networks/review", in)
		splitCheck(t, json.Unmarshal(w.Body.Bytes(), &review))
		if review.Revision == "" {
			t.Fatalf("review: %d %s", w.Code, w.Body)
		}
		delete(in, "assignmentRevision")
		in["revision"] = review.Revision
		if w := call("POST", "/networks", in); w.Code != 200 || !strings.Contains(w.Body.String(), `"restartRequired":false`) {
			t.Fatalf("assign: %d %s", w.Code, w.Body)
		}
	}
	reaches := func(address string) bool {
		policy := c.Service.Environments.DevicePolicy(store.EnvLab, false)
		return policy.Check(address, netip.MustParseAddr(address)) == nil
	}
	const removed, moved = "10.87.2.0/24", "10.87.3.0/24"
	assign(removed)
	if !reaches("10.87.2.9") || reaches("10.87.3.9") {
		t.Fatal("the assigned network is not in force")
	}
	before, err := b.Audit.Head(ctx)
	splitCheck(t, err)
	if !c.admission.enter() {
		t.Fatal("target unavailable")
	}
	request("checkpoint", "", 409)
	c.admission.leave()
	point := request("checkpoint", "", 200)
	splitCheck(t, c.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.change", ObjectType: "tenant", ObjectID: target}))
	request("restore", point, 409)
	point = request("checkpoint", "", 200)
	request("restore", point+"x", 409)
	// Run the actual idle callbacks for two passes, without wall-clock sleeps.
	maintenance := c.DB.MaintenanceContext(ctx)
	idle := c.Service.SchedulerPass(2 * time.Second)
	heartbeat := c.heartbeatPass(2 * time.Second)
	for range 2 {
		splitCheck(t, c.Service.Notifications.Tick(maintenance))
		if c.Service.Workers != nil {
			splitCheck(t, c.Service.Workers.Sweep(maintenance))
		}
		idle(maintenance)
		heartbeat(maintenance)
		if !c.DB.HasTenantImage(c.recovery.Digest) {
			t.Fatal("idle background pass expired checkpoint")
		}
	}
	anchor, err := os.ReadFile(c.anchorPath())
	splitCheck(t, err)
	splitCheck(t, os.WriteFile(c.anchorPath(), append(anchor, 'x'), 0600))
	request("restore", point, 409)
	splitCheck(t, os.WriteFile(c.anchorPath(), anchor, 0600))
	head := damageTenant(t, c)
	if !b.Available() {
		t.Fatal("audit damage did not isolate only the target")
	}
	// The networks change while the tenant is quarantined.
	assign(moved)
	if reaches("10.87.2.9") {
		t.Fatal("a removed network stayed in the memory of a quarantined tenant")
	}
	observed := false
	a.Platform.Audit.Observe(func(_ context.Context, _ *sql.Tx, e audit.Event, _ time.Time) error {
		if e.Action == "tenant.restored" {
			observed = c.chainAlert.Load() && !c.admission.open() && !c.drainedForHandoff(ctx, false)
		}
		return nil
	})
	if request("restore", point, 200) != point || !observed {
		t.Fatal("wrong recovery point or hold cleared before confirmation")
	}
	request("restore", point, 409)
	after, err := b.Audit.Head(ctx)
	splitCheck(t, err)
	end, err := c.Audit.Head(ctx)
	splitCheck(t, err)
	if !b.Available() || !c.Available() || after != before || end.Seq != head.Seq+2 || c.Audit.CheckAnchor(ctx, head.Seq, head.Hash) != nil {
		t.Fatal("tenant recovery changed sibling or lost history")
	}
	var changes int
	splitCheck(t, c.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action=?`, audit.TenantNetworksChanged).Scan(&changes))
	if reaches("10.87.2.9") || !reaches("10.87.3.9") || changes != 2 {
		t.Fatalf("after the restore: old network %v, new network %v, %d changes recorded", reaches("10.87.2.9"), reaches("10.87.3.9"), changes)
	}
	// The network is free: another tenant gets it, and only that one.
	platform := a.Platform.DB
	other := store.Tenant{ID: "restore-other", Name: "Restore other", SchemaVersion: 1, Created: a.Platform.Keys.Clock.Now()}
	next := store.TenantAssignment{Networks: []store.AssignedNetwork{{Environment: store.EnvLab, Prefix: netip.MustParsePrefix(removed), Connections: true}}}
	splitCheck(t, platform.Tx(ctx, func(tx *sql.Tx) error {
		return errors.Join(store.CreateTenant(ctx, tx, other), store.SetTenantAssignment(ctx, tx, other.ID, next, other.Created))
	}))
	theirs, err := store.LoadTenantNetworks(ctx, platform.SQL(), other.ID)
	splitCheck(t, err)
	if theirs.Allows(netguard.PurposeDevice, store.EnvLab, netip.MustParseAddr("10.87.2.9")) != nil || reaches("10.87.2.9") {
		t.Fatal("two tenants connect in one network after a restore")
	}
	for _, query := range []string{"DELETE FROM tenant_networks WHERE tenant_id=?", "DELETE FROM tenants WHERE id=?"} {
		_, err := platform.SQL().ExecContext(ctx, query, other.ID)
		splitCheck(t, err)
	}
	// Rows that are damaged while the tenant runs allow nothing until a new
	// assignment replaces them.
	_, err = platform.SQL().ExecContext(ctx, `UPDATE tenant_networks SET prefix='10.87.3.1/24' WHERE tenant_id=? AND purpose='device'`, target)
	splitCheck(t, err)
	a.refuseDamagedNetworks(ctx)
	if reaches("10.87.3.9") {
		t.Fatal("damaged networks stayed in force")
	}
	assign(moved)
	if !reaches("10.87.3.9") {
		t.Fatal("a new assignment did not repair the networks")
	}
	assign()
}
