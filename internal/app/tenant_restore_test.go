package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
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
	before, err := b.Audit.Head(ctx)
	splitCheck(t, err)
	origin := strings.TrimSuffix(a.API.SignIn.RedirectURI, authn.SignInCallbackPath)
	handler := a.API.Handler()
	request := func(op, point string, want int) string {
		t.Helper()
		data, err := json.Marshal(map[string]string{"operation": op, "pointId": point, "id": target})
		splitCheck(t, err)
		r := httptest.NewRequestWithContext(ctx, "POST", origin+"/api/v1/tenants/restore", strings.NewReader(string(data)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set(httpapi.TenantHeader, admin.ActiveTenantID)
		r.Header.Set(httpapi.CSRFHeader, admin.CSRF)
		r.AddCookie(&http.Cookie{Name: httpapi.CookieName, Value: admin.Token})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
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
	head, err := c.Audit.Head(ctx)
	splitCheck(t, err)
	// A second handle simulates damage outside the guarded service.
	damaged, err := store.OpenExisting(ctx, c.DB.Path())
	splitCheck(t, err)
	_, err = damaged.SQL().ExecContext(ctx, "INSERT INTO audit_log(ts_ms,actor,action,outcome,prev_hash,hash) VALUES(1,'system','fixture.damaged','ok',?,'broken')", head.Hash)
	closeErr := damaged.Close()
	splitCheck(t, err)
	splitCheck(t, closeErr)
	if c.writeAnchor(ctx) == nil || c.Available() || !b.Available() {
		t.Fatal("audit damage did not isolate only the target")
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
	if !b.Available() || !c.Available() || after != before || end.Seq != head.Seq+1 || c.Audit.CheckAnchor(ctx, head.Seq, head.Hash) != nil {
		t.Fatal("tenant recovery changed sibling or lost history")
	}
}
