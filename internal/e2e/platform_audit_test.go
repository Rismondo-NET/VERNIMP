package e2e_test

import (
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func auditCount(t *testing.T, db *sql.DB, want int, where string, args ...any) {
	t.Helper()
	var got int
	cellOK(t, db.QueryRow(`SELECT count(*) FROM audit_log WHERE `+where, args...).Scan(&got))
	if got != want {
		t.Fatalf("%s: got %d rows, want %d", where, got, want)
	}
}

func auditExcludes(t *testing.T, db *sql.DB, markers ...string) {
	t.Helper()
	rows, err := db.Query(`SELECT actor||action||object_type||object_id||outcome||detail FROM audit_log`)
	cellOK(t, err)
	defer rows.Close()
	for rows.Next() {
		var row string
		cellOK(t, rows.Scan(&row))
		for _, marker := range markers {
			if marker != "" && strings.Contains(row, marker) {
				t.Fatal("foreign or session material in audit chain")
			}
		}
	}
	cellOK(t, rows.Err())
}

func TestSplitAuditSessionTeamContext(t *testing.T) {
	w, opt := cellWorld(t)
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	defer a.Close()
	ctx := audit.WithActingTeam(w.ctx, "fixture-team")
	s, err := a.Platform.Auth.Login(ctx, "admin", vault.NewSecret([]byte(adminPassword)), "fixture")
	cellOK(t, err)
	cellOK(t, a.Platform.Auth.Logout(ctx, s.Token, s.User.ID))
	for _, action := range []string{"session.sign_in", "session.sign_out"} {
		auditCount(t, a.Platform.DB.SQL(), 1, `action=? AND actor=? AND json_type(detail,'$.actingTeamId') IS NULL`, action, s.User.ID)
	}
}

func TestSplitAuditRoutes(t *testing.T) {
	w, opt := cellWorld(t)
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	defer a.Close()
	p := a.Platform.DB.SQL()
	x, y := a.API.SessionCell(w.ctx, "alpha"), a.API.SessionCell(w.ctx, "beta")
	alpha, beta := x.Service.DB.SQL(), y.Service.DB.SQL()
	h := a.API.Handler()
	(cellClient{handler: h}).must(t, 401, "GET", "/api/v1/certificates/fixture-unknown-name", nil)
	auditCount(t, p, 1, `action='request.denied'`)
	c := cellLogin(t, h)
	profile := id(w, c.must(t, 201, "POST", "/api/v1/ca-profiles", w.caBody("fixture-amber-name", nil)))
	d := c.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	cellOK(t, y.Audit.Append(w.ctx, audit.Event{Actor: "fixture", Action: "fixture.object", ObjectID: "fixture-blue-name"}))
	if r := d.request(t, "DELETE", "/api/v1/session", nil); r.Code != 204 {
		t.Fatalf("logout: %d", r.Code)
	}
	for _, db := range []*sql.DB{alpha, beta} {
		auditCount(t, db, 0, `action IN ('session.sign_in','session.sign_out','request.denied')`)
	}
	auditCount(t, p, 1, `action='session.sign_out'`)
	auditCount(t, p, 1, `action='session.sign_in' AND outcome='ok'`)
	var entry, change string
	cellOK(t, p.QueryRow(`SELECT json_extract(detail,'$.correlationId') FROM audit_log WHERE action='session.tenant_entered' AND object_id='alpha' AND outcome='ok'`).Scan(&entry))
	cellOK(t, p.QueryRow(`SELECT json_extract(detail,'$.correlationId') FROM audit_log WHERE action='session.tenant_switched' AND object_id='beta' AND json_extract(detail,'$.from')='alpha' AND outcome='ok'`).Scan(&change))
	if entry == "" || change == "" || entry == change {
		t.Fatal("missing or reused correlation")
	}
	const intent = `action=? AND object_id=? AND outcome='intended' AND json_extract(detail,'$.correlationId')=? AND json_extract(detail,'$.direction')=?`
	auditCount(t, alpha, 1, intent, "session.tenant_entered", "alpha", entry, "enter")
	auditCount(t, beta, 0, `action='session.tenant_entered'`)
	auditCount(t, alpha, 1, intent, "session.tenant_switched", "alpha", change, "exit")
	auditCount(t, beta, 1, intent, "session.tenant_switched", "beta", change, "enter")
	auditExcludes(t, alpha, "beta", "fixture-blue-name")
	auditExcludes(t, beta, "alpha", "fixture-amber-name", profile)
	auditExcludes(t, p, "fixture-unknown-name", "fixture-amber-name", "fixture-blue-name", profile)
	for _, db := range []*sql.DB{p, alpha, beta} {
		auditExcludes(t, db, c.csrf, c.cookie.Value, d.csrf, d.cookie.Value)
	}
}

func TestSplitAuditRollbackAndAccessLoss(t *testing.T) {
	w, opt := cellWorld(t)
	ctx := w.ctx
	a, err := app.New(ctx, w.cfg, opt)
	cellOK(t, err)
	defer a.Close()
	p := a.Platform.DB.SQL()
	x, y := a.API.SessionCell(ctx, "alpha").Service.DB.SQL(), a.API.SessionCell(ctx, "beta").Service.DB.SQL()
	block := func(db *sql.DB, action string) func() {
		t.Helper()
		_, err := db.Exec(`CREATE TRIGGER block_audit BEFORE INSERT ON audit_log WHEN NEW.action='` + action + `' BEGIN SELECT RAISE(ABORT,'fixture'); END`)
		cellOK(t, err)
		return func() { _, err := db.Exec(`DROP TRIGGER block_audit`); cellOK(t, err) }
	}
	h := a.API.Handler()
	unblock := block(x, "session.tenant_entered")
	r := (cellClient{handler: h}).request(t, "POST", "/api/v1/session", map[string]string{"username": "admin", "password": adminPassword})
	if r.Code < 400 || len(r.Result().Cookies()) != 0 {
		t.Fatal("login succeeded without tenant audit")
	}
	unblock()
	auditCount(t, p, 0, `action='session.tenant_entered'`)
	auditCount(t, y, 0, `action='session.tenant_entered'`)
	c := cellLogin(t, h)
	user, err := store.GetUserByName(ctx, p, "admin")
	cellOK(t, err)
	for i, db := range []*sql.DB{y, p} {
		unblock := block(db, "session.tenant_switched")
		if _, err := a.Auth.SwitchTenant(audit.WithActingTeam(ctx, "fixture-team"), c.cookie.Value, "alpha", "beta"); err == nil {
			t.Fatal("switch survived audit error")
		}
		unblock()
		c.must(t, 200, "GET", "/api/v1/session", nil)
		auditCount(t, p, 0, `action='session.tenant_switched'`)
		auditCount(t, x, i+1, `action='session.tenant_switched' AND outcome='intended'`)
		auditCount(t, y, i, `action='session.tenant_switched' AND outcome='intended'`)
		var n int
		cellOK(t, p.QueryRow(`SELECT count(*) FROM sessions WHERE active_tenant_id IS NOT NULL`).Scan(&n))
		if n != 1 {
			t.Fatal("extra session after failed action")
		}
	}
	d := c.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	var pair string
	cellOK(t, p.QueryRow(`SELECT json_extract(detail,'$.correlationId') FROM audit_log WHERE action='session.tenant_switched'`).Scan(&pair))
	auditCount(t, x, 1, `json_extract(detail,'$.correlationId')=?`, pair)
	cellOK(t, store.ChangeTenantState(ctx, p, "beta", "active", "suspended", w.clk.Now()))
	unblock = block(p, "session.ended")
	if _, _, err := a.Auth.AuthenticateSession(ctx, d.cookie.Value); err == nil || errors.Is(err, authn.ErrSession) {
		t.Fatal("termination audit error not propagated")
	}
	unblock()
	auditCount(t, p, 0, `action='session.ended'`)
	for range 2 {
		d.must(t, 401, "GET", "/api/v1/session", nil)
	}
	cellOK(t, store.ChangeTenantState(ctx, p, "beta", "suspended", "active", w.clk.Now()))
	d.must(t, 401, "GET", "/api/v1/session", nil)
	auditCount(t, p, 1, `action='session.ended'`)
	auditCount(t, p, 1, `action='session.ended' AND actor=? AND object_id='beta' AND detail='{"reason":"tenant_access_lost"}'`, user.ID)
	for _, db := range []*sql.DB{x, y} {
		auditCount(t, db, 0, `action='session.ended' OR (action='session.tenant_switched' AND outcome='ok')`)
	}
	for _, db := range []*sql.DB{p, x, y} {
		auditExcludes(t, db, "fixture-team", d.cookie.Value, d.csrf)
	}
}

func TestSplitAuditDeferredExit(t *testing.T) {
	w, opt := cellWorld(t)
	ctx := w.ctx
	a, err := app.New(ctx, w.cfg, opt)
	cellOK(t, err)
	c := cellLogin(t, a.API.Handler())
	path := a.API.SessionCell(ctx, "alpha").Service.DB.Path() + ".audit-anchor"
	cellOK(t, a.Close())
	cellOK(t, os.Rename(path, path+".held"))
	a, err = app.New(ctx, w.cfg, opt)
	cellOK(t, err)
	c.handler = a.API.Handler()
	if cellLogin(t, c.handler).tab != "beta" {
		t.Fatal("login did not select healthy fallback")
	}
	c.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	var pair string
	cellOK(t, a.Platform.DB.SQL().QueryRow(`SELECT json_extract(detail,'$.correlationId') FROM audit_log WHERE action='session.tenant_switched' AND json_extract(detail,'$.deferredExit')=1`).Scan(&pair))
	cellOK(t, a.Close())
	cellOK(t, os.Rename(path+".held", path))
	for range 2 {
		a, err = app.New(ctx, w.cfg, opt)
		cellOK(t, err)
		x := a.API.SessionCell(ctx, "alpha")
		if x == nil {
			t.Fatal("recovered source unavailable")
		}
		auditCount(t, x.Service.DB.SQL(), 1, `action='session.tenant_switched' AND outcome='ok' AND json_extract(detail,'$.correlationId')=? AND json_extract(detail,'$.direction')='exit'`, pair)
		auditExcludes(t, x.Service.DB.SQL(), "beta")
		cellOK(t, a.Close())
	}
}
