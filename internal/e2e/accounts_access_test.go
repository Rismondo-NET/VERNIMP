package e2e_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

const accountPolicy = "/api/v1/settings/access-policy"
const ownPasswordPath = "/api/v1/session/password"
const changedPassword = "CANARY-Changed-Password-Only-For-Tests"

func changeOption(c *client, feature string, enabled bool, want int) map[string]any {
	c.w.t.Helper()
	state := c.must(200, "GET", accountPolicy, nil)
	return c.must(want, "PUT", accountPolicy, confirmed(map[string]any{"feature": feature, "enabled": enabled, "revision": state["revision"]}))
}

func init() {
	registerEndpointChecks(beforeSignOut, "accounts_access", func(w *world, admin *client) {
		user := id(w, admin.must(201, "POST", users, confirmed(map[string]any{"username": "retirement-test", "role": "requester", "password": userPassword})))
		path := users + "/" + user
		owner := w.newClient()
		owner.signIn("retirement-test", userPassword)
		owner.must(200, "POST", ownPasswordPath, map[string]any{"ownPassword": userPassword, "password": changedPassword})
		admin.must(200, "POST", path+"/reset-password", confirmed(map[string]any{"password": userPassword}))
		admin.must(200, "POST", path+"/role", confirmed(map[string]any{"role": "scoped"}))
		admin.must(200, "POST", path+"/retire", confirmed(nil))
		admin.must(204, "POST", path+"/delete", confirmed(nil))
		changeOption(admin, "requests", false, 200)
		changeOption(admin, "requests", true, 200)
	})
}

func TestAccountPasswordAndRetirement(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin, viewer, second := w.admin(), w.user("viewer"), w.newClient()
	second.signIn("viewer-user", userPassword)
	path := users + "/" + w.userID("viewer-user")
	mine := users + "/" + w.userID("admin")
	setMCP(admin, true)
	token, tokenID := createMCPToken(t, viewer, map[string]any{})
	for suffix, body := range map[string]map[string]any{"/reset-password": {"password": changedPassword}, "/role": {"role": "admin"}, "/retire": {}} {
		viewer.must(403, "POST", mine+suffix, with(body, "ownPassword", userPassword))
		admin.must(403, "POST", mine+suffix, confirmed(body))
		admin.must(403, "POST", path+suffix, with(body, "ownPassword", "wrong"))
	}
	viewer.must(400, "POST", ownPasswordPath, map[string]any{"ownPassword": userPassword, "password": "short"})
	viewer.must(400, "POST", ownPasswordPath, map[string]any{"ownPassword": userPassword, "password": userPassword})
	viewer.must(403, "POST", ownPasswordPath, map[string]any{"ownPassword": "wrong", "password": changedPassword})
	viewer.must(400, "POST", ownPasswordPath, map[string]any{"ownPassword": userPassword, "password": changedPassword, "userId": w.userID("admin")})
	viewer.must(200, "POST", ownPasswordPath, map[string]any{"ownPassword": userPassword, "password": changedPassword})
	viewer.must(401, "GET", session, nil)
	second.must(401, "GET", session, nil)
	requireAccountRevoked(t, w, token, tokenID)
	if second.passwordSignIn("viewer-user", userPassword) != 401 {
		t.Fatal("old password still accepted")
	}
	second.signIn("viewer-user", changedPassword)
	admin.must(200, "POST", path+"/reset-password", confirmed(map[string]any{"password": userPassword}))
	second.must(401, "GET", session, nil)
	if second.passwordSignIn("viewer-user", changedPassword) != 401 {
		t.Fatal("reset did not replace password")
	}
	second.signIn("viewer-user", userPassword)
	admin.must(400, "POST", path+"/role", confirmed(map[string]any{"role": "owner"}))
	for _, role := range []string{"requester", "scoped", "operator", "admin", "viewer"} {
		admin.must(200, "POST", path+"/role", confirmed(map[string]any{"role": role}))
		second.must(401, "GET", session, nil)
		second.signIn("viewer-user", userPassword)
		if second.must(200, "GET", session, nil)["user"].(map[string]any)["role"] != role {
			t.Fatalf("role did not become %q", role)
		}
	}
	retired := admin.must(200, "POST", path+"/retire", confirmed(nil))
	if retired["disabled"] != true || retired["retired"] != true {
		t.Fatal("retirement did not preserve the account")
	}
	second.must(401, "GET", session, nil)
	admin.must(409, "POST", path+"/enable", confirmed(nil))
	admin.must(409, "POST", path+"/reset-password", confirmed(map[string]any{"password": changedPassword}))
	admin.must(409, "POST", path+"/role", confirmed(map[string]any{"role": "admin"}))
	admin.must(409, "POST", users, confirmed(map[string]any{"username": "viewer-user", "role": "admin", "password": userPassword}))
	if w.count(`SELECT count(*) FROM users WHERE username='viewer-user' AND password_hash='' AND disabled=1 AND retired=1`) != 1 {
		t.Fatal("retired credential still present")
	}
	if w.count(`SELECT count(*) FROM audit_log WHERE action IN ('user.change_password','user.reset_password','user.retire')`) != 3 {
		t.Fatal("missing account audit")
	}
	if strings.Contains(w.answers.String(), changedPassword) || w.count(`SELECT count(*) FROM audit_log WHERE detail LIKE ? OR detail LIKE '%argon2id%'`, "%"+changedPassword+"%") != 0 {
		t.Fatal("credential material escaped")
	}
}

// accountListed reports whether the user list shows the account.
func accountListed(c *client, id string) bool {
	c.w.t.Helper()
	for _, u := range c.must(200, "GET", users, nil)["users"].([]any) {
		if u.(map[string]any)["id"] == id {
			return true
		}
	}
	return false
}

// auditActors returns the names the audit log shows for one action.
func auditActors(c *client, action string) []string {
	c.w.t.Helper()
	var out []string
	for _, e := range c.must(200, "GET", "/api/v1/audit", nil)["entries"].([]any) {
		if entry := e.(map[string]any); entry["action"] == action {
			out = append(out, entry["actor"].(string))
		}
	}
	return out
}

func TestDeleteRetiredAccount(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin, viewer := w.admin(), w.user("viewer")
	setMCP(admin, true)
	createMCPToken(t, viewer, map[string]any{})
	id := w.userID("viewer-user")
	path := users + "/" + id
	mine := users + "/" + w.userID("admin")
	team := admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Night shift",
		"memberSources": []map[string]any{{"source": "local", "principal": id, "access": "read"}}})
	viewer.must(200, "POST", ownPasswordPath, map[string]any{"ownPassword": userPassword, "password": changedPassword})

	// Not while the person can sign in, not oneself, not without proof.
	viewer.signIn("viewer-user", changedPassword)
	viewer.must(403, "POST", path+"/delete", map[string]any{"ownPassword": changedPassword})
	admin.must(409, "POST", path+"/delete", confirmed(nil))
	admin.must(403, "POST", mine+"/delete", confirmed(nil))
	admin.must(200, "POST", path+"/disable", confirmed(nil))
	admin.must(409, "POST", path+"/delete", confirmed(nil))
	admin.must(200, "POST", path+"/retire", confirmed(nil))
	admin.must(403, "POST", path+"/delete", map[string]any{"ownPassword": "wrong"})
	if !accountListed(admin, id) {
		t.Fatal("a refused deletion removed the account")
	}

	// A failure undoes everything.
	w.exec(`CREATE TRIGGER stop_delete BEFORE INSERT ON audit_log WHEN NEW.action='user.delete' BEGIN SELECT RAISE(ABORT,'test failure'); END`)
	admin.must(500, "POST", path+"/delete", confirmed(nil))
	w.exec(`DROP TRIGGER stop_delete`)
	if !accountListed(admin, id) || w.count(`SELECT count(*) FROM mcp_tokens WHERE user_id=?`, id) != 1 ||
		w.count(`SELECT count(*) FROM team_member_sources WHERE principal=?`, id) != 1 {
		t.Fatal("a failed deletion left a partial change")
	}

	admin.must(204, "POST", path+"/delete", confirmed(nil))
	if accountListed(admin, id) {
		t.Fatal("the deleted account is still listed")
	}
	for _, table := range []string{"sessions", "mcp_tokens", "sign_in_flows"} {
		if n := w.count(`SELECT count(*) FROM `+table+` WHERE user_id=?`, id); n != 0 {
			t.Fatalf("%s still holds %d rows of the deleted account", table, n)
		}
	}
	if w.count(`SELECT count(*) FROM team_member_sources WHERE team_id=?`, team["id"]) != 0 {
		t.Fatal("the deleted account is still a team member")
	}
	for _, action := range []string{"/delete", "/retire", "/enable", "/disable"} {
		if status, _ := admin.do("POST", path+action, confirmed(nil), nil); status != 404 && status != 409 {
			t.Fatalf("%s on a deleted account answered %d", action, status)
		}
	}

	// History names the person and the chain verifies.
	if got := auditActors(admin, "user.change_password"); !reflect.DeepEqual(got, []string{"viewer-user (deleted)"}) {
		t.Fatalf("the audit log names %v", got)
	}
	if admin.must(200, "GET", "/api/v1/audit/verify", nil)["ok"] != true {
		t.Fatal("the audit chain does not verify")
	}

	// The name is free, and the new account shares nothing with the old one.
	next := w.newClient()
	if next.passwordSignIn("viewer-user", changedPassword) != 401 {
		t.Fatal("the deleted account can sign in")
	}
	admin.must(201, "POST", users, confirmed(map[string]any{"username": "viewer-user", "role": "viewer", "password": userPassword}))
	next.signIn("viewer-user", userPassword)
	if w.userID("viewer-user") == id {
		t.Fatal("the new account took over the old identity")
	}
	if got := auditActors(admin, "user.change_password"); !reflect.DeepEqual(got, []string{"viewer-user (deleted)"}) {
		t.Fatalf("the audit log gives the old events to the new account: %v", got)
	}
}

// Disabling blocks a person of the directory. Deleting only forgets the account.
func TestDeleteDirectoryAccount(t *testing.T) {
	w, d, directory, _ := approvalWorld(t)
	admin := w.admin()
	old := w.userID(entradouble.Admin.Name)
	path := users + "/" + old
	admin.must(409, "POST", path+"/delete", confirmed(nil))
	admin.must(200, "POST", path+"/disable", confirmed(nil))
	directory.must(401, "GET", session, nil)
	refused := w.newClient()
	if location, _ := refused.comeBack(d, refused.leave(), entradouble.Admin); problemOf(location) != "account_disabled" {
		t.Fatalf("a disabled person: %s", location)
	}
	admin.must(204, "POST", path+"/delete", confirmed(nil))
	if accountListed(admin, old) || w.count(`SELECT count(*) FROM users WHERE id=? AND idp_subject='' AND idp_tenant='' AND directory_verified_ms IS NULL`, old) != 1 {
		t.Fatal("the deleted account keeps its directory identity")
	}
	// The person still holds the role in the directory, so signing in makes a new account.
	w.directorySignIn(d, entradouble.Admin)
	again := w.userID(entradouble.Admin.Name)
	if again == old || !accountListed(admin, again) {
		t.Fatal("signing in again brought the deleted account back")
	}
}

func TestAccountDirectoryAndScope(t *testing.T) {
	w, d, directory, _ := approvalWorld(t)
	admin := w.admin()
	local := w.userID("admin")
	external := w.userID(entradouble.Admin.Name)
	for _, id := range []string{local, external} {
		actor := directory
		if id == external {
			actor = admin
		}
		actor.must(409, "POST", users+"/"+id+"/role", confirmed(map[string]any{"role": "operator"}))
		actor.must(409, "POST", users+"/"+id+"/reset-password", confirmed(map[string]any{"password": changedPassword}))
		actor.must(409, "POST", users+"/"+id+"/retire", confirmed(nil))
	}
	directory.must(403, "POST", ownPasswordPath, confirmed(map[string]any{"password": changedPassword}))
	id := id(w, admin.must(201, "POST", users, confirmed(map[string]any{"username": "alice", "role": "viewer", "password": userPassword})))
	proof, _ := confirm(w, d, directory, adminReauth, map[string]any{"action": "user.change_role", "userId": id, "role": "operator"}, entradouble.Admin)
	path := users + "/" + id
	directory.must(403, "POST", path+"/role", map[string]any{"role": "admin", "reauthId": proof})
	directory.must(403, "POST", path+"/retire", map[string]any{"reauthId": proof})
	directory.must(200, "POST", path+"/role", map[string]any{"role": "operator", "reauthId": proof})
	policy := map[string]any{"feature": "requests", "revision": 1, "enabled": false}
	proof, _ = confirm(w, d, directory, adminReauth, map[string]any{"action": "access.configure", "policy": policy}, entradouble.Admin)
	directory.must(403, "POST", path+"/retire", map[string]any{"reauthId": proof})
	directory.must(200, "PUT", accountPolicy, with(policy, "reauthId", proof))
}

func TestAccountDemotionRevokesApprovals(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	other := w.user("admin")
	once := id(w, other.must(201, "POST", approvals, map[string]any{"kind": "single_use", "action": "force_renew", "objects": []map[string]any{{"type": "certificate", "id": w.certID}}, "password": userPassword}))
	grant := id(w, other.must(201, "POST", approvals, map[string]any{"kind": "standing", "certificateId": w.certID,
		"actions": []string{"renew", "deliver"}, "bindingIds": []string{w.bindingID}, "expiresInMinutes": 90,
		"scopeHash": w.standingScopeHash(other, w.certID), "password": userPassword}))
	admin := w.admin()
	before := w.approvals(admin)[grant]
	path := approvals + "/" + grant + "/confirm"
	w.askAgain("always")
	admin.must(400, "POST", path, map[string]any{"password": adminPassword})
	admin.must(200, "POST", users+"/"+w.userID("admin-user")+"/role", confirmed(map[string]any{"role": "scoped"}))
	if w.count("SELECT count(*) FROM approvals WHERE id=? AND state='revoked'", once) != 1 || w.approverAlerts()[grant] == nil {
		t.Fatal("approval review did not follow admin loss")
	}
	other.must(401, "GET", session, nil)
	w.expect(w.approvals(admin)[grant], "approverDisabled", true)
	admin.must(400, "POST", path, map[string]any{})
	if w.approverAlerts()[grant] == nil {
		t.Fatal("an unconfirmed takeover cleared the review alert")
	}
	after := admin.must(200, "POST", path, map[string]any{"password": adminPassword})
	for _, field := range []string{"id", "state", "createdBy", "certificateId", "caProfileId", "actions", "bindingIds", "expiresAt"} {
		if !reflect.DeepEqual(after[field], before[field]) {
			t.Errorf("re-confirmation changed %s", field)
		}
	}
	w.expect(after, "confirmedBy", w.userID("admin"))
	w.expect(w.approvals(admin)[grant], "approverDisabled", nil)
	if w.approverAlerts()[grant] != nil || w.count(`SELECT count(*) FROM audit_log WHERE action='approval.reconfirmed' AND object_id=?
		AND json_extract(detail,'$.previous_approver')=? AND json_extract(detail,'$.authentication_reused')=0`, grant, w.userID("admin-user")) != 1 {
		t.Fatal("expected a closed alert and one freshly authenticated takeover")
	}
	admin.must(400, "POST", path, map[string]any{"password": adminPassword})
}

func TestAccountPolicyLimits(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin := w.admin()
	requester := w.user("requester")
	requester.must(403, "GET", accountPolicy, nil)
	changeOption(admin, "adoption", true, 409)
	changeOption(admin, "preauthorization", true, 409)
	draft := map[string]any{"revision": 1, "feature": "requests", "enabled": false}
	w.askAgain("always")
	admin.must(400, "PUT", accountPolicy, draft)
	admin.must(403, "PUT", accountPolicy, with(draft, "ownPassword", "incorrect"))
	changeOption(admin, "requests", false, 200)
	admin.must(409, "PUT", accountPolicy, confirmed(draft))
	if requester.must(200, "GET", "/api/v1/requests/options", nil)["disabled"] != true {
		t.Fatal("portal still available")
	}
	requester.must(403, "POST", "/api/v1/requests", map[string]any{"type": "new"})
	changeOption(admin, "requests", true, 200)
	if requester.must(200, "GET", "/api/v1/requests/options", nil)["disabled"] != false {
		t.Fatal("portal did not reopen")
	}
	w.cfg.RequestPolicy.Disabled = true
	w.restart()
	changeOption(w.admin(), "requests", true, 409)
}

func TestAccountAuditFailureRollsBackAccess(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin, viewer := w.admin(), w.user("viewer")
	path := users + "/" + w.userID("viewer-user")
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER refuse_account_audit
	BEFORE INSERT ON audit_log WHEN NEW.action IN ('user.change_role','user.retire','user.reset_password','access.configure')
	BEGIN SELECT RAISE(ABORT,'audit failure fixture'); END`)
	if err != nil {
		t.Fatal(err)
	}
	admin.must(500, "POST", path+"/role", confirmed(map[string]any{"role": "admin"}))
	admin.must(500, "POST", path+"/reset-password", confirmed(map[string]any{"password": changedPassword}))
	admin.must(500, "POST", path+"/retire", confirmed(nil))
	changeOption(admin, "requests", false, 500)
	if viewer.must(200, "GET", session, nil)["user"].(map[string]any)["role"] != "viewer" {
		t.Fatal("role changed without audit")
	}
	if viewer.must(200, "GET", "/api/v1/requests/options", nil)["disabled"] != false {
		t.Fatal("request setting changed without audit")
	}
	w.newClient().signIn("viewer-user", userPassword)
}

func TestAccountPolicyBlocksPendingAdoption(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	s := workerServer(t, w)
	admin := w.admin()
	d := newWorkerDouble(t, w, s, "adopted.lab.test")
	status, err := d.Adopt(w.ctx)
	wantWorkerStatus(t, 202, status, err)
	changeOption(admin, "unassigned", false, 200)
	changeOption(admin, "adoption", false, 200)
	if admin.must(200, "GET", "/api/v1/hosts", nil)["adoptionDisabled"] != true {
		t.Fatal("host policy still enabled")
	}
	another := newWorkerDouble(t, w, s, "new.lab.test")
	status, err = another.Adopt(w.ctx)
	wantWorkerStatus(t, 401, status, err)
	path := "/api/v1/hosts/" + d.ID + "/confirm"
	body := map[string]string{"fingerprint": d.Fingerprint(), "environment": "lab"}
	status, _ = admin.do("POST", path, body, nil)
	wantRefusal(t, "confirm during pause", status)
	wantPendingWithoutCertificate(t, w, d)
	p := changeOption(admin, "adoption", true, 200)
	if p["unassigned"].(map[string]any)["enabled"] != false {
		t.Fatal("reopening adoption also opened unknown networks")
	}
	admin.must(200, "POST", path, body)
}
