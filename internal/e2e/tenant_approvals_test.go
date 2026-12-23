package e2e_test

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// tenantSite is an activated installation with the tenants alpha and beta.
type tenantSite struct {
	*world
	t *testing.T
	a *app.App
}

func newTenantSite(t *testing.T) *tenantSite {
	t.Helper()
	w, opt := cellWorld(t)
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	t.Cleanup(func() { cellOK(t, a.Close()) })
	return &tenantSite{w, t, a}
}

func (s *tenantSite) cell(id string) *sql.DB {
	s.t.Helper()
	return s.a.API.SessionCell(s.ctx, id).Service.DB.SQL()
}

func (s *tenantSite) count(db *sql.DB, query string, args ...any) int {
	s.t.Helper()
	var n int
	cellOK(s.t, db.QueryRowContext(s.ctx, query, args...).Scan(&n))
	return n
}

// person is a local account with one role per tenant, signed in to the first.
func (s *tenantSite) person(name string, roles map[string]authz.Role, tenant string) cellClient {
	s.t.Helper()
	q := s.a.Platform.DB.SQL()
	u := store.User{ID: store.NewID("usr"), Username: name, Role: string(authz.Requester), Created: s.clk.Now()}
	admin, err := store.GetUserByName(s.ctx, q, "admin")
	cellOK(s.t, err)
	u.PasswordHash = admin.PasswordHash // the same password for every fixture account
	if r := roles["alpha"]; r != "" {
		u.Role = string(r)
	}
	cellOK(s.t, store.CreateUser(s.ctx, q, u))
	for id, role := range roles {
		cellOK(s.t, store.CreateTenantMember(s.ctx, q, store.TenantMember{UserID: u.ID, Target: id, Role: string(role), Created: s.clk.Now()}))
	}
	c := (cellClient{handler: s.a.API.Handler()}).enter(s.t, "/api/v1/session", map[string]string{"username": name, "password": adminPassword})
	if c.tab != tenant {
		c = c.enter(s.t, "/api/v1/session/switch", map[string]string{"tenantId": tenant})
	}
	return c
}

func (c cellClient) status(t *testing.T, method, path string, body any) (int, string) {
	t.Helper()
	r := c.request(t, method, path, body)
	return r.Code, r.Body.String()
}

const tenantApprovals = "/api/v1/approvals"

func joined(body map[string]any, more map[string]any) map[string]any {
	out := map[string]any{}
	for _, m := range []map[string]any{body, more} {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func (s *tenantSite) issueApproval() map[string]any {
	return map[string]any{"kind": "single_use", "action": "issue", "reason": "first order",
		"objects": []map[string]string{{"type": "certificate", "id": s.certID}}}
}

// spent lists the confirmation IDs the platform recorded as used.
func (s *tenantSite) spent(tenant string) []string {
	s.t.Helper()
	rows, err := s.a.Platform.DB.SQL().QueryContext(s.ctx, `SELECT json_extract(detail,'$.confirmationId') FROM audit_log
		WHERE action='session.reauthenticate' AND outcome='ok' AND json_extract(detail,'$.tenant')=? ORDER BY seq`, tenant)
	cellOK(s.t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		cellOK(s.t, rows.Scan(&id))
		out = append(out, id)
	}
	cellOK(s.t, rows.Err())
	return out
}

func TestTenantApprovalLocal(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	configureAlpha(t, s.world, s.a, alpha)
	proof := map[string]any{"password": adminPassword}
	for _, tc := range []struct {
		name string
		more map[string]any
		want int
	}{
		{"no proof", nil, 400},
		{"wrong password", map[string]any{"password": "not the password"}, 403},
		{"Microsoft confirmation of a local account", map[string]any{"reauthId": "sfl_unknown"}, 400},
		{"sign-in as confirmation", map[string]any{"confirmWithSession": true}, 400},
	} {
		if code, body := alpha.status(t, "POST", tenantApprovals, joined(s.issueApproval(), tc.more)); code != tc.want {
			t.Fatalf("%s: got %d want %d: %s", tc.name, code, tc.want, body)
		}
	}
	noCSRF, stale := alpha, alpha
	noCSRF.csrf, stale.tab = "", "beta"
	noCSRF.must(t, 403, "POST", tenantApprovals, joined(s.issueApproval(), proof))
	stale.must(t, 409, "POST", tenantApprovals, joined(s.issueApproval(), proof))
	if n := s.count(s.cell("alpha"), `SELECT count(*) FROM approvals`); n != 0 || len(s.spent("alpha")) != 0 {
		t.Fatalf("a refused request left %d approvals or a spent proof", n)
	}

	// The console offers no shortcut that the server would refuse.
	(cellClient{handler: alpha.handler}).must(t, 400, "POST", "/api/v1/session",
		map[string]any{"username": "admin", "password": adminPassword, "renewalConfirm": true})
	if o := alpha.must(t, 200, "GET", "/api/v1/auth/options?problem=", nil); o["sessionChoices"] != false {
		t.Fatalf("sign-in choices offered in tenant mode: %v", o)
	}

	created := alpha.must(t, 201, "POST", tenantApprovals, joined(s.issueApproval(), proof))
	if now := alpha.must(t, 200, "GET", "/api/v1/session", nil); now["recentConfirmation"] != nil {
		t.Fatalf("a spent proof is offered again: %v", now["recentConfirmation"])
	}
	id, _ := created["id"].(string)
	spent := s.spent("alpha")
	if len(spent) != 1 || s.count(s.cell("alpha"), `SELECT count(*) FROM audit_log WHERE action='approval.created' AND object_id=?
		AND json_extract(detail,'$.confirmationId')=? AND json_extract(detail,'$.authentication')='password'`, id, spent[0]) != 1 {
		t.Fatal("the two journals do not name the same confirmation")
	}
	if s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM audit_log WHERE action LIKE 'approval.%'`)+
		s.count(s.cell("beta"), `SELECT count(*) FROM audit_log WHERE action LIKE 'approval.%'`) != 0 {
		t.Fatal("the approval was journaled outside its tenant")
	}
	// The earlier password opens no window for the next approval.
	alpha.must(t, 400, "POST", tenantApprovals, s.issueApproval())
	if s.count(s.cell("alpha"), `SELECT count(*) FROM users WHERE username='admin' AND role='admin' AND password_hash=''`) != 1 {
		t.Fatal("the tenant has no credential-free copy of the approver")
	}

	// Another tenant sees nothing of it and cannot change it.
	beta := cellLogin(t, s.a.API.Handler()).enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	if _, body := beta.status(t, "GET", tenantApprovals, nil); strings.Contains(body, id) {
		t.Fatal("approval visible in another tenant")
	}
	beta.must(t, 404, "POST", tenantApprovals+"/"+id+"/confirm", proof)
	beta.must(t, 404, "POST", tenantApprovals+"/"+id+"/revoke", nil)
	code, foreign := beta.status(t, "POST", tenantApprovals, joined(s.issueApproval(), proof))
	unknown := store.NewID("crt")
	missing, absent := beta.status(t, "POST", tenantApprovals, joined(s.issueApproval(), map[string]any{"password": adminPassword,
		"objects": []map[string]string{{"type": "certificate", "id": unknown}}}))
	if code != 400 || code != missing || strings.ReplaceAll(foreign, s.certID, unknown) != absent {
		t.Fatalf("another tenant's certificate answers %d %s, an unknown one %d %s", code, foreign, missing, absent)
	}
	if len(s.spent("beta")) != 0 {
		t.Fatal("an impossible approval used up a proof")
	}
	alpha.must(t, 200, "POST", tenantApprovals+"/"+id+"/revoke", map[string]string{"typedName": "amber cert"})
}

// A person may be an administrator in one tenant and not in another.
func TestTenantApprovalRoles(t *testing.T) {
	s := newTenantSite(t)
	configureAlpha(t, s.world, s.a, cellLogin(t, s.a.API.Handler()))
	body := joined(s.issueApproval(), map[string]any{"password": adminPassword})
	operator := s.person("operator-here", map[string]authz.Role{"alpha": authz.Operator, "beta": authz.Admin}, "alpha")
	operator.must(t, 403, "POST", tenantApprovals, body)
	if len(s.spent("alpha")) != 0 {
		t.Fatal("a refused role used up a proof")
	}
	// An administrator of this tenant only: no platform rights are needed.
	second := s.person("tenant-admin", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	second.must(t, 201, "POST", tenantApprovals, body)
	if n := s.count(s.cell("alpha"), `SELECT count(*) FROM users`); n != 3 {
		t.Fatalf("copies of the people who acted: %d", n)
	}
	if n := s.count(s.cell("beta"), `SELECT count(*) FROM users`); n != 0 {
		t.Fatalf("beta received %d copies without anybody acting there", n)
	}
	// Losing the role takes effect on the next request, reads included.
	q := s.a.Platform.DB.SQL()
	u, err := store.GetUserByName(s.ctx, q, "tenant-admin")
	cellOK(t, err)
	cellOK(t, store.RemoveTenantMember(s.ctx, q, u.ID, "alpha"))
	cellOK(t, store.CreateTenantMember(s.ctx, q, store.TenantMember{UserID: u.ID, Target: "alpha", Role: "viewer", Created: s.clk.Now()}))
	second.must(t, 200, "GET", tenantApprovals, nil)
	if s.count(s.cell("alpha"), `SELECT count(*) FROM users WHERE id=? AND role='viewer'`, u.ID) != 1 {
		t.Fatal("the tenant kept the old role")
	}
	second.must(t, 403, "POST", tenantApprovals, body)
}

func TestTenantStandingApproval(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	configureAlpha(t, s.world, s.a, alpha)
	proof := map[string]any{"password": adminPassword}
	preview := alpha.must(t, 200, "POST", tenantApprovals+"/preview", map[string]any{"action": "standing", "certificateId": s.certID})
	standing := alpha.must(t, 201, "POST", tenantApprovals, joined(proof, map[string]any{"kind": "standing", "certificateId": s.certID,
		"scopeHash": preview["scopeHash"], "bindingIds": []string{s.bindingID}, "actions": []string{"renew"}, "expiresInMinutes": 600, "reason": "routine"}))
	path := tenantApprovals + "/" + standing["id"].(string) + "/confirm"
	alpha.must(t, 400, "POST", path, map[string]any{"removeEndDate": true})
	confirmed := alpha.must(t, 200, "POST", path, joined(proof, map[string]any{"removeEndDate": true}))
	if confirmed["expiresAt"] != nil {
		t.Fatalf("end date kept: %v", confirmed["expiresAt"])
	}
	spent := s.spent("alpha")
	if len(spent) != 2 || spent[0] == spent[1] || s.count(s.cell("alpha"), `SELECT count(*) FROM audit_log WHERE action='approval.reconfirmed'
		AND json_extract(detail,'$.confirmationId')=?`, spent[1]) != 1 {
		t.Fatal("the second confirmation is not journaled with its own proof")
	}
}

// The platform has committed the proof and the tenant fails to commit: the
// answer is a failure, nothing was approved and the proof is gone.
func TestTenantApprovalStopsBetweenDatabases(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	configureAlpha(t, s.world, s.a, alpha)
	body := joined(s.issueApproval(), map[string]any{"password": adminPassword})
	cell := s.cell("alpha")
	_, err := cell.ExecContext(s.ctx, `CREATE TRIGGER stop_here BEFORE INSERT ON approvals BEGIN SELECT RAISE(ABORT,'stopped'); END`)
	cellOK(t, err)
	if code, out := alpha.status(t, "POST", tenantApprovals, body); code != 500 || strings.Contains(out, "stopped") {
		t.Fatalf("stopped approval: %d %s", code, out)
	}
	_, err = cell.ExecContext(s.ctx, `DROP TRIGGER stop_here`)
	cellOK(t, err)
	first := s.spent("alpha")
	if len(first) != 1 || s.count(cell, `SELECT count(*) FROM approvals`)+s.count(cell, `SELECT count(*) FROM audit_log WHERE action='approval.created'`) != 0 {
		t.Fatal("expected one spent proof and no approval")
	}
	alpha.must(t, 201, "POST", tenantApprovals, body)
	if now := s.spent("alpha"); len(now) != 2 || s.count(cell, `SELECT count(*) FROM audit_log WHERE json_extract(detail,'$.confirmationId')=?`, first[0]) != 0 {
		t.Fatal("the lost proof was used again")
	}
}

// A production certificate request needs the reviewer's proof in the tenant.
func TestTenantCertificateRequest(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	proof := map[string]any{"password": adminPassword}
	post := func(path string, body map[string]any) map[string]any {
		t.Helper()
		return alpha.must(t, 201, "POST", "/api/v1/"+path, body)
	}
	s.caID = id(s.world, post("issuing-cas", map[string]any{"name": "Tenant CA", "environment": "production", "allowedNamePatterns": []string{"*.lab.example.test"}}))
	prepared := alpha.must(t, 200, "POST", "/api/v1/issuing-cas/"+s.caID+"/prepare-activation", map[string]any{})
	need := alpha.must(t, 200, "POST", tenantApprovals+"/preview", map[string]any{"action": "ca_activate", "caProfileId": s.caID, "caFingerprint": prepared["fingerprint"]})
	post("approvals", joined(proof, map[string]any{"kind": "single_use", "action": "ca_activate", "objects": need["named"], "reason": "activate"}))
	alpha.must(t, 200, "POST", "/api/v1/issuing-cas/"+s.caID+"/activate", map[string]any{"fingerprint": prepared["fingerprint"]})

	requester := s.person("requester", map[string]authz.Role{"alpha": authz.Requester}, "alpha")
	u, err := store.GetUserByName(s.ctx, s.a.Platform.DB.SQL(), "requester")
	cellOK(t, err)
	team := id(s.world, post("teams", map[string]any{"name": "Engineering", "allowedNamePatterns": []string{"*.lab.example.test"}, "caProfileIds": []string{s.caID},
		"dnsProfileIds": []string{}, "memberSources": []map[string]any{{"source": "local", "principal": u.ID, "access": "read"}}}))
	submit := func() string {
		t.Helper()
		body, _ := portalCSR(s.world, team)
		body["environment"] = "production"
		return id(s.world, requester.must(t, 201, "POST", "/api/v1/requests", body))
	}
	first := "/api/v1/requests/" + submit()
	requester.must(t, 403, "POST", first+"/approve", map[string]any{"ownPassword": adminPassword})
	alpha.must(t, 403, "POST", first+"/approve", nil)
	alpha.must(t, 403, "POST", first+"/approve", map[string]any{"ownPassword": "not the password"})
	beta := cellLogin(t, s.a.API.Handler()).enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	beta.must(t, 404, "POST", first+"/approve", map[string]any{"ownPassword": adminPassword})
	alpha.must(t, 200, "POST", first+"/approve", map[string]any{"ownPassword": adminPassword})
	if s.count(s.cell("alpha"), `SELECT count(*) FROM certificate_requests r JOIN approvals a ON a.id=r.approval_id WHERE a.state='active' OR a.state='used'`) != 1 {
		t.Fatal("the request has no approval of its own")
	}
	alpha.must(t, 409, "POST", first+"/approve", map[string]any{"ownPassword": adminPassword})
	second := "/api/v1/requests/" + submit()
	alpha.must(t, 200, "POST", second+"/reject", map[string]string{"reason": "not needed"})
}
