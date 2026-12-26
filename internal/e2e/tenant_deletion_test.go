package e2e_test

import (
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// deletedIn says whether only the historical identity of an account is left.
func (s *tenantSite) deletedIn(db *sql.DB, id string) bool {
	s.t.Helper()
	return s.count(db, `SELECT count(*) FROM users WHERE id=? AND username=id AND retired=1 AND disabled=1 AND password_hash='' AND display_name LIKE '% (deleted)'`, id) == 1 &&
		s.count(db, `SELECT count(*) FROM mcp_tokens WHERE user_id=?`, id) == 0
}

// The administrators of a tenant delete the retired accounts of their own
// tenant for good, and no others.
func TestTenantAccountDeletion(t *testing.T) {
	s := newTenantSite(t)
	proof := map[string]any{"ownPassword": adminPassword}
	provider := cellLogin(t, s.a.API.Handler())
	customer := s.person("customer", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	reader := s.person("reader", map[string]authz.Role{"alpha": authz.Viewer}, "alpha")
	other := s.person("other-customer", map[string]authz.Role{"beta": authz.Admin}, "beta")
	clerk := s.person("clerk", map[string]authz.Role{"alpha": authz.Operator}, "alpha")
	platform, cell := s.a.Platform.DB.SQL(), s.cell("alpha")
	s.want(provider, 200, "PUT", "/api/v1/settings/mcp", joined(map[string]any{"enabled": true}, proof))
	s.want(clerk, 201, "POST", "/api/v1/mcp/tokens", joined(map[string]any{"name": "assistant", "scopes": []string{"certificates:read"}}, proof))
	id := s.userID("clerk")
	account := tenantUsers + "/" + id
	path := account + "/delete"

	// Only what can no longer sign in, and neither the own nor the provider's account.
	s.want(customer, 409, "POST", path, proof)
	s.want(customer, 200, "POST", account+"/disable", proof)
	s.want(customer, 409, "POST", path, proof)
	for _, name := range []string{"admin", "customer"} {
		s.want(customer, 409, "POST", tenantUsers+"/"+s.userID(name)+"/delete", proof)
	}
	s.want(customer, 200, "POST", account+"/retire", proof)

	before := len(s.spent("alpha"))
	noCSRF := customer
	noCSRF.csrf = ""
	s.want(noCSRF, 403, "POST", path, proof)
	s.want(reader, 403, "POST", path, proof)
	s.want(other, 404, "POST", path, proof)
	s.want(customer, 400, "POST", path, nil)
	s.want(customer, 403, "POST", path, map[string]any{"ownPassword": "not the password"})
	if len(s.spent("alpha")) != before || s.deletedIn(platform, id) || s.deletedIn(cell, id) {
		t.Fatal("a refused request changed something")
	}

	// The tenant fails to record it: nothing changes on either side.
	_, err := cell.ExecContext(s.ctx, `CREATE TRIGGER stop_here BEFORE UPDATE OF username ON users BEGIN SELECT RAISE(ABORT,'stopped'); END`)
	cellOK(t, err)
	s.want(customer, 500, "POST", path, proof)
	_, err = cell.ExecContext(s.ctx, `DROP TRIGGER stop_here`)
	cellOK(t, err)
	if s.count(platform, `SELECT count(*) FROM users WHERE id=? AND username='clerk'`, id) != 1 || s.count(cell, `SELECT count(*) FROM users WHERE id=? AND username='clerk'`, id) != 1 {
		t.Fatal("a failed deletion was made in part")
	}

	before = len(s.spent("alpha"))
	s.want(customer, 204, "POST", path, proof)
	s.joinedProof("alpha", "user.delete", before)
	if !s.deletedIn(platform, id) || !s.deletedIn(cell, id) || s.users(customer)["clerk"] != nil || len(s.users(customer)) != 3 {
		t.Fatalf("the account is still there: %v", s.users(customer))
	}
	if s.journaled(platform, "user.delete", id, "ok") != 1 || s.journaled(cell, "user.delete", id, "ok") != 1 ||
		s.count(s.cell("beta"), `SELECT count(*) FROM audit_log WHERE object_id=?`, id) != 0 {
		t.Fatal("the deletion is not in the right journals")
	}
	for _, change := range []string{"/delete", "/retire", "/enable", "/disable"} {
		if code, _ := customer.status(t, "POST", account+change, proof); code != 404 && code != 409 {
			t.Fatalf("%s on a deleted account: %d", change, code)
		}
	}

	// The name is free, and the new account is another one.
	again := customer.must(t, 201, "POST", tenantUsers, joined(map[string]any{"username": "clerk", "password": secondPassword, "role": "viewer"}, proof))["id"]
	if again == id || !s.deletedIn(cell, id) {
		t.Fatal("the new account took over the old identity")
	}
	if _, code := s.signIn("clerk", secondPassword); code != 200 {
		t.Fatalf("the new account signs in: %d", code)
	}
}

// An account that other tenants know is deleted by the provider only. It goes
// everywhere at once, also in a tenant that was not available.
func TestTenantSharedAccountDeletion(t *testing.T) {
	w, opt := cellWorld(t)
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	s := &tenantSite{w, t, a}
	defer func() { cellOK(t, s.a.Close()) }()
	proof := map[string]any{"ownPassword": adminPassword}
	provider := cellLogin(t, s.a.API.Handler())
	customer := s.person("customer", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	platform := s.a.Platform.DB.SQL()
	retired := func(name string) string {
		t.Helper()
		c := s.person(name, map[string]authz.Role{"alpha": authz.Viewer, "beta": authz.Viewer}, "alpha")
		s.want(c, 200, "GET", "/api/v1/certificates", nil)
		s.want(c.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"}), 200, "GET", "/api/v1/certificates", nil)
		id := s.userID(name)
		if s.count(s.cell("beta"), `SELECT count(*) FROM users WHERE id=?`, id) != 1 {
			t.Fatal("fixture: the other tenant does not know the account")
		}
		s.want(provider, 200, "POST", tenantUsers+"/"+id+"/retire", proof)
		return id
	}

	id := retired("engineer")
	path := tenantUsers + "/" + id + "/delete"
	before := len(s.spent("alpha"))
	s.want(customer, 409, "POST", path, proof)
	if len(s.spent("alpha")) != before || s.deletedIn(platform, id) || s.deletedIn(s.cell("alpha"), id) {
		t.Fatal("a tenant deleted an account that another one uses")
	}
	// The other tenant fails: the account is gone, and that tenant stays closed
	// until its copy is gone too.
	beta := s.cell("beta")
	_, err = beta.ExecContext(s.ctx, `CREATE TRIGGER stop_here BEFORE UPDATE OF username ON users BEGIN SELECT RAISE(ABORT,'stopped'); END`)
	cellOK(t, err)
	s.want(provider, 204, "POST", path, proof)
	if !s.deletedIn(platform, id) || s.a.API.SessionCell(s.ctx, "beta") != nil {
		t.Fatal("the account is still there, or a tenant with an old copy serves")
	}
	_, err = beta.ExecContext(s.ctx, `DROP TRIGGER stop_here`)
	cellOK(t, err)
	for name, db := range map[string]*sql.DB{"platform": platform, "alpha": s.cell("alpha"), "beta": s.cell("beta")} {
		if !s.deletedIn(db, id) || s.journaled(db, "user.delete", id, "ok") != 1 {
			t.Fatalf("%s: the account is still there or its deletion is not recorded", name)
		}
	}

	// Beta is not open: a customer cannot know whether it is used there, the
	// provider can delete it, and beta follows before it serves again.
	id = retired("contractor")
	path = tenantUsers + "/" + id + "/delete"
	cellOK(t, store.ChangeTenantState(s.ctx, platform, "beta", "active", "suspended", w.clk.Now()))
	s.want(customer, 409, "POST", path, proof)
	s.want(provider, 204, "POST", path, proof)
	cellOK(t, store.ChangeTenantState(s.ctx, platform, "beta", "suspended", "active", w.clk.Now()))
	w.clk.Advance(time.Minute)
	cellOK(t, s.a.Close())
	s.a, err = app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	if !s.deletedIn(s.a.Platform.DB.SQL(), id) || !s.deletedIn(s.cell("beta"), id) || s.journaled(s.cell("beta"), "user.delete", id, "ok") != 1 {
		t.Fatal("the tenant that was not available still knows the account")
	}
}

// A suspended tenant and one that is being deleted may still hold a copy of an
// account. A deleted one cannot, although its registry entry stays for good.
func TestTenantAccountDeletionAfterTenant(t *testing.T) {
	s := newTenantSite(t)
	proof := map[string]any{"ownPassword": adminPassword}
	customer := s.person("customer", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	s.want(s.person("clerk", map[string]authz.Role{"alpha": authz.Operator}, "alpha"), 200, "GET", "/api/v1/certificates", nil)
	account := tenantUsers + "/" + s.userID("clerk")
	s.want(customer, 200, "POST", account+"/retire", proof)
	platform, now := s.a.Platform.DB, s.clk.Now()
	then := now.AddDate(0, 0, -40)
	schema, err := store.LatestSchemaVersion()
	cellOK(t, err)
	cellOK(t, store.CreateTenant(s.ctx, platform.SQL(), store.Tenant{ID: "gone", Name: "gone", SchemaVersion: schema, Created: then}))
	for _, step := range [][2]string{{"active", "suspended"}, {"suspended", "deleting"}} {
		cellOK(t, store.ChangeTenantState(s.ctx, platform.SQL(), "gone", step[0], step[1], then))
		s.want(customer, 409, "POST", account+"/delete", proof)
	}
	cellOK(t, platform.Tx(s.ctx, func(tx *sql.Tx) error { return store.TombstoneTenant(s.ctx, tx, "gone", now) }))
	s.want(customer, 204, "POST", account+"/delete", proof)
}

// manualVersion gives a manual certificate its next version, valid 80 days.
func (s *tenantSite) manualVersion(c cellClient, certificate string) string {
	s.t.Helper()
	path := "/api/v1/certificates/" + certificate + "/manual"
	pending, _ := c.must(s.t, 200, "GET", path, nil)["pending"].(map[string]any)
	if pending == nil {
		s.want(c, 200, "POST", path+"/requests", nil)
		pending = c.must(s.t, 200, "GET", path, nil)["pending"].(map[string]any)
	}
	request := path + "/requests/" + pending["id"].(string)
	block, _ := pem.Decode(c.request(s.t, "GET", request, nil).Body.Bytes())
	if block == nil {
		s.t.Fatal("no certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	cellOK(s.t, err)
	return c.must(s.t, 201, "POST", request, map[string]any{"certificatePem": signMonitorTestRequest(s.t, s.clk.Now(), csr), "acknowledgeUntrusted": true})["id"].(string)
}

// ledgers names the databases that have a record of deleted keys next to them.
func (s *tenantSite) ledgers() (out []string) {
	s.t.Helper()
	for name, db := range map[string]*store.DB{"platform": s.a.Platform.DB, "alpha": s.a.API.SessionCell(s.ctx, "alpha").Service.DB, "beta": s.a.API.SessionCell(s.ctx, "beta").Service.DB} {
		if info, err := os.Stat(db.Path() + erasure.Suffix); err == nil && info.Size() > 0 {
			out = append(out, name)
		}
	}
	return out
}

// Retention belongs to one tenant: its administrator sets it, the approval for
// production, the pass, the erased keys and the journal are the tenant's.
func TestTenantCleanup(t *testing.T) {
	s := newTenantSite(t)
	customer := s.person("customer", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	other := s.person("other-customer", map[string]authz.Role{"beta": authz.Admin}, "beta")
	platform, cell, beta := s.a.Platform.DB.SQL(), s.cell("alpha"), s.cell("beta")
	certs := map[string]string{}
	versions := map[string][]string{}
	for name, c := range map[string]cellClient{"alpha": customer, "beta": other} {
		id := c.must(t, 201, "POST", "/api/v1/certificates/manual", map[string]any{"name": "By hand", "names": []string{"hand.example.test"}, "keyPolicy": "ecdsa-p256", "environment": "production"})["id"].(string)
		certs[name] = id
		versions[name] = append(versions[name], s.manualVersion(c, id))
	}
	s.clk.Advance(time.Hour)
	customer, _ = s.signIn("customer", adminPassword)
	other, _ = s.signIn("other-customer", adminPassword)
	for name, c := range map[string]cellClient{"alpha": customer, "beta": other} {
		versions[name] = append(versions[name], s.manualVersion(c, certs[name]))
	}
	key := func(db *sql.DB, version string) int {
		return s.count(db, `SELECT count(*) FROM versions v JOIN secrets x ON x.id=v.key_secret_id WHERE v.id=?`, version)
	}
	if key(cell, versions["alpha"][0]) != 1 || key(beta, versions["beta"][0]) != 1 {
		t.Fatal("fixture: no keys")
	}

	// Finished background checks: a plain setting of the tenant.
	s.want(customer, 200, "PUT", cleanupPath, map[string]any{"historyDays": 45})
	if s.count(cell, `SELECT count(*) FROM policy WHERE history_days=45`) != 1 || s.count(beta, `SELECT count(*) FROM policy WHERE history_days=45`) != 0 ||
		s.count(platform, `SELECT count(*) FROM policy WHERE history_days=45`) != 0 {
		t.Fatal("the period is not the tenant's alone")
	}

	policy := retentionOf(periods(90, nil), periods(90, nil), periods(30, nil))
	review := customer.must(t, 200, "POST", cleanupPath+"/review", map[string]any{"policy": policy})
	change := func(review any) map[string]any {
		return map[string]any{"certificates": map[string]any{"policy": policy, "review": review}}
	}
	proof := map[string]any{"ownPassword": adminPassword}
	before := len(s.spent("alpha"))
	s.want(customer, 409, "PUT", cleanupPath, joined(change("another"), proof))
	if len(s.spent("alpha")) != before {
		t.Fatal("an outdated review used up a proof")
	}
	s.want(s.person("operator", map[string]authz.Role{"alpha": authz.Operator}, "alpha"), 403, "PUT", cleanupPath, map[string]any{"historyDays": nil})
	s.confirmedOnce(customer, "PUT", cleanupPath, change(review["review"]), "ownPassword", "retention.policy.changed", 200)
	const granted = `SELECT count(*) FROM approvals WHERE action='expired_retention' AND state='active'`
	if s.count(cell, granted) != 1 || s.count(beta, granted) != 0 || s.count(platform, granted) != 0 {
		t.Fatal("the approval for production is not the tenant's alone")
	}
	s.want(customer, 409, "POST", cleanupPath+"/reauth", change(review["review"])["certificates"])

	// The pass. Both tenants run it, one has a period.
	pass := func() {
		t.Helper()
		for _, id := range []string{"alpha", "beta"} {
			cellOK(t, s.a.API.SessionCell(s.ctx, id).Service.CleanupExpired(s.ctx))
		}
	}
	pass() // plans the first one
	s.clk.Advance(80*24*time.Hour + 31*24*time.Hour)
	pass() // long overdue: it only plans the next one
	var next int64
	cellOK(t, cell.QueryRowContext(s.ctx, `SELECT retention_next_ms FROM policy`).Scan(&next))
	s.clk.Advance(store.T(next).Sub(s.clk.Now()))
	pass()
	got := []int{key(cell, versions["alpha"][0]), key(cell, versions["alpha"][1]), key(beta, versions["beta"][0]), key(beta, versions["beta"][1])}
	if !slices.Equal(got, []int{0, 1, 1, 1}) {
		t.Fatalf("keys left: %v", got)
	}
	const erased = `SELECT count(*) FROM audit_log WHERE action='key.erased'`
	if s.count(cell, erased) != 1 || s.count(beta, erased) != 0 || s.count(platform, erased) != 0 {
		t.Fatal("the erasure is not in the tenant's journal alone")
	}
	if ledgers := s.ledgers(); !slices.Equal(ledgers, []string{"alpha"}) {
		t.Fatalf("records of deleted keys: %v", ledgers)
	}
}
