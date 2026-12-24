package e2e_test

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

const (
	users       = "/api/v1/users"
	adminReauth = "/api/v1/auth/reauth"
	session     = "/api/v1/session"
)

// userID finds an account by the name the user list shows.
func (w *world) userID(name string) string {
	w.t.Helper()
	var id string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT id FROM users WHERE username=? OR display_name=?`, name, name).Scan(&id); err != nil {
		w.t.Fatalf("user %s: %v", name, err)
	}
	return id
}

func (c *client) passwordSignIn(name, password string) int {
	c.w.t.Helper()
	status, _ := c.do("POST", session, map[string]any{"username": name, "password": password}, nil)
	return status
}

func TestDisablingAUserEndsItsSessionsAtOnce(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := activateDirectory(w)
	admin := w.admin()
	admin.must(200, "PUT", signInConfig, confirmed(map[string]any{"tenantId": entradouble.Tenant, "clientId": entradouble.Client, "localSignIn": "all"}))
	local := w.user("operator")
	directory, _ := w.directorySignIn(d, entradouble.Viewer)
	local.must(200, "GET", session, nil)
	directory.must(200, "GET", session, nil)

	admin = w.admin()
	localID, directoryID := w.userID("operator-user"), w.userID(entradouble.Viewer.Name)
	for _, id := range []string{localID, directoryID} {
		if out := admin.must(200, "POST", users+"/"+id+"/disable", confirmed(nil)); out["disabled"] != true {
			t.Errorf("disable: %v", out)
		}
	}
	// No request later, and by neither method.
	local.must(401, "GET", session, nil)
	directory.must(401, "GET", session, nil)
	if status := w.newClient().passwordSignIn("operator-user", userPassword); status == 200 {
		t.Error("a disabled local user signed in")
	}
	refused := w.newClient()
	if location, _ := refused.comeBack(d, refused.leave(), entradouble.Viewer); problemOf(location) != "account_disabled" {
		t.Errorf("a disabled directory user: %s", location)
	}
	if n := w.count(`SELECT COUNT(*) FROM sessions WHERE user_id IN (?,?)`, localID, directoryID); n != 0 {
		t.Errorf("%d sessions of disabled users", n)
	}

	for _, id := range []string{localID, directoryID} {
		if out := admin.must(200, "POST", users+"/"+id+"/enable", confirmed(nil)); out["disabled"] != false {
			t.Errorf("enable: %v", out)
		}
	}
	// Nothing from before comes back; signing in anew works.
	local.must(401, "GET", session, nil)
	directory.must(401, "GET", session, nil)
	if status := w.newClient().passwordSignIn("operator-user", userPassword); status != 200 {
		t.Errorf("an enabled local user: %d", status)
	}
	w.directorySignIn(d, entradouble.Viewer)
	for action, want := range map[string]int{"user.disabled": 2, "user.enabled": 2} {
		if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action=?`, action); n != want {
			t.Errorf("%s: %d rows, want %d", action, n, want)
		}
	}
	admin.must(404, "POST", users+"/usr_nobody/disable", confirmed(nil))
}

func TestTheLastLocalAdministratorStaysEnabled(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := activateDirectory(w)
	admin := w.admin()
	first := w.userID("admin")
	out := admin.must(409, "POST", users+"/"+first+"/disable", confirmed(nil))
	if !strings.Contains(out["error"].(string), "last enabled local administrator") {
		t.Errorf("cause: %v", out)
	}
	// A directory administrator does not count, and cannot do it either: it is
	// refused before the sign-in at Microsoft.
	directory, _ := w.directorySignIn(d, entradouble.Admin)
	disableFirst := map[string]any{"action": "user.disable", "userId": first}
	directory.must(409, "POST", adminReauth, disableFirst)
	admin.must(200, "GET", session, nil)

	// Confirmed while there were two, made when there is one: the change itself
	// still refuses.
	admin.must(201, "POST", users, confirmed(map[string]any{"username": "other", "password": userPassword, "role": "admin"}))
	reauthID, _ := confirm(w, d, directory, adminReauth, disableFirst, entradouble.Admin)
	other := w.newClient()
	other.signIn("other", userPassword)
	admin.must(200, "POST", users+"/"+w.userID("other")+"/disable", confirmed(nil))
	directory.must(409, "POST", users+"/"+first+"/disable", map[string]any{"reauthId": reauthID})
	admin.must(200, "GET", session, nil)

	// With a second one the first can go, and then the second is the last.
	admin.must(201, "POST", users, confirmed(map[string]any{"username": "spare", "password": userPassword, "role": "admin"}))
	admin.must(200, "POST", users+"/"+first+"/disable", confirmed(nil))
	admin.must(401, "GET", session, nil)
	spare := w.newClient()
	spare.signIn("spare", userPassword)
	spare.must(409, "POST", users+"/"+w.userID("spare")+"/disable", map[string]any{"ownPassword": userPassword})
	spare.must(200, "GET", session, nil)
}

func TestChangesOfAccountsAndSignInNeedThePersonAtTheSession(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := pointAtDirectory(w)
	admin := w.admin()
	w.user("viewer")
	viewer := users + "/" + w.userID("viewer-user")
	identifiers := map[string]any{"tenantId": entradouble.Tenant, "clientId": entradouble.Client}
	w.askAgain("always")
	confirmedChange := func(method, path string, body map[string]any, want int) {
		t.Helper()
		if body == nil {
			body = map[string]any{}
		}
		state := func() int {
			return w.count(`SELECT (SELECT COUNT(*) FROM users)+100*(SELECT COALESCE(SUM(disabled),0) FROM users)+10000*(SELECT COALESCE(SUM(version+active+length(pending_secret_id)),0) FROM sign_in_settings)`)
		}
		before := state()
		admin.must(400, method, path, body)
		out := admin.must(400, method, path, with(body, "reauthId", "sfl_unknown"))
		if cause, _ := out["error"].(string); !strings.Contains(cause, "a local user confirms with the password, not with reauthId") {
			t.Errorf("%s %s: a local user with reauthId was told %q", method, path, cause)
		}
		admin.must(403, method, path, with(body, "ownPassword", "not-the-password-at-all"))
		if after := state(); after != before {
			t.Errorf("%s %s changed something without a confirmation", method, path)
		}
		admin.must(want, method, path, with(body, "ownPassword", adminPassword))
	}
	confirmedChange("POST", users, map[string]any{"username": "second", "password": userPassword, "role": "viewer"}, 201)
	confirmedChange("POST", viewer+"/disable", nil, 200)
	confirmedChange("POST", viewer+"/enable", nil, 200)
	confirmedChange("PUT", signInConfig, identifiers, 200)
	confirmedChange("POST", signInCert+"/prepare", nil, 200)
	if err := d.RegisterCertificate(admin.download(signInCert + "/prepared")); err != nil {
		t.Fatal(err)
	}
	testDirectory(w, admin, d, entradouble.Admin)
	confirmedChange("POST", signInCert+"/activate", nil, 200)
	confirmedChange("POST", authn.SignInRoot+"/deactivate", nil, 200)
}

func TestDirectoryAdministratorSignsInAgainForExactlyThatChange(t *testing.T) {
	w, d, c, approval := approvalWorld(t)
	account := map[string]any{"username": "second", "password": userPassword, "role": "operator"}
	request := map[string]any{"action": "user.create", "username": "second", "role": "operator"}
	c.must(400, "POST", users, account)
	c.must(400, "POST", users, with(account, "ownPassword", adminPassword))
	c.must(403, "POST", users, with(account, "reauthId", "sfl_unknown"))
	c.must(400, "POST", adminReauth, map[string]any{"action": "user.promote"})

	asked := mustURL(t, c.must(200, "POST", adminReauth, request)["url"].(string)).Query()
	if asked.Get("prompt") != "login" || asked.Get("max_age") != "0" {
		t.Errorf("a confirmation of a change does not ask to sign in again: %v", asked)
	}
	// A confirmation of an approval confirms no change of accounts.
	forApproval, _ := confirm(w, d, c, "/api/v1/approvals/reauth", approval, entradouble.Admin)
	c.must(403, "POST", users, with(account, "reauthId", forApproval))

	id, flow := confirm(w, d, c, adminReauth, request, entradouble.Admin)
	if flow["status"] != "confirmed" || flow["purpose"] != "administration" {
		t.Fatalf("flow: %v", flow)
	}
	// Another name, another role, another action, an approval: no.
	c.must(403, "POST", users, with(with(account, "username", "third"), "reauthId", id))
	c.must(403, "POST", users, with(with(account, "role", "admin"), "reauthId", id))
	w.admin().must(201, "POST", users, confirmed(map[string]any{"username": "bystander", "password": userPassword, "role": "viewer"}))
	c.must(403, "POST", users+"/"+w.userID("bystander")+"/disable", map[string]any{"reauthId": id})
	c.must(403, "POST", authn.SignInRoot+"/deactivate", map[string]any{"reauthId": id})
	c.must(403, "POST", "/api/v1/approvals", with(approval, "reauthId", id))
	c.must(201, "POST", users, with(account, "reauthId", id))
	c.must(409, "POST", users, with(account, "reauthId", id)) // the name is taken now

	// Disabling one account is not disabling another, or enabling it.
	second, third := users+"/"+w.userID("second"), users+"/"+w.userID("bystander")
	id, _ = confirm(w, d, c, adminReauth, map[string]any{"action": "user.disable", "userId": w.userID("second")}, entradouble.Admin)
	c.must(403, "POST", third+"/disable", map[string]any{"reauthId": id})
	c.must(403, "POST", second+"/enable", map[string]any{"reauthId": id})
	c.must(200, "POST", second+"/disable", map[string]any{"reauthId": id})
	c.must(403, "POST", second+"/disable", map[string]any{"reauthId": id}) // once

	identifiers := map[string]any{"tenantId": entradouble.Tenant, "clientId": entradouble.Client, "localSignIn": "all"}
	id, _ = confirm(w, d, c, adminReauth, with(identifiers, "action", "sign_in.configure"), entradouble.Admin)
	c.must(403, "PUT", signInConfig, with(with(identifiers, "localSignIn", "break_glass_only"), "reauthId", id))
	c.must(200, "PUT", signInConfig, with(identifiers, "reauthId", id))
}

// What would be refused anyway is refused before the person confirms: neither
// the password nor a sign-in at Microsoft is asked for, and a confirmation that
// exists is not used up.
func TestARefusedChangeCostsNoConfirmation(t *testing.T) {
	w, d, c, _ := approvalWorld(t)
	local := w.admin()
	local.must(201, "POST", users, confirmed(map[string]any{"username": "viewer-user", "password": userPassword, "role": "viewer"}))
	wrong := "not-the-password-at-all"
	account := func(name, password, role string) map[string]any {
		return map[string]any{"username": name, "password": password, "role": role}
	}
	// A local user is told what is wrong with the change, not that the password
	// is: it was not looked at.
	local.must(409, "POST", users, with(account("viewer-user", userPassword, "viewer"), "ownPassword", wrong))
	local.must(400, "POST", users, with(account("no spaces", userPassword, "viewer"), "ownPassword", wrong))
	local.must(400, "POST", users, with(account("second", "short", "viewer"), "ownPassword", wrong))
	local.must(404, "POST", users+"/usr_nobody/disable", map[string]any{"ownPassword": wrong})
	local.must(409, "POST", users+"/"+w.userID("admin")+"/disable", map[string]any{"ownPassword": wrong})
	local.must(400, "PUT", signInConfig, map[string]any{"tenantId": "contoso", "clientId": entradouble.Client, "ownPassword": wrong})

	// A directory user is not sent to Microsoft for it.
	for want, requests := range map[int][]map[string]any{
		400: {{"action": "user.create", "username": "no spaces", "role": "viewer"}, {"action": "user.create", "username": "second", "role": "owner"},
			{"action": "sign_in.configure", "tenantId": "contoso", "clientId": entradouble.Client}},
		404: {{"action": "user.disable", "userId": "usr_nobody"}, {"action": "user.enable", "userId": "usr_nobody"}},
		409: {{"action": "user.create", "username": "viewer-user", "role": "viewer"}, {"action": "user.disable", "userId": w.userID("admin")}},
	} {
		for _, request := range requests {
			c.must(want, "POST", adminReauth, request)
		}
	}

	// No release is looked at without an updater, so there is nothing to confirm.
	c.must(409, "POST", "/api/v1/updates/install/reauth", map[string]any{"version": "2.0.0", "releaseId": 2})

	// A confirmation outlives a refused attempt to use it.
	id, _ := confirm(w, d, c, adminReauth, map[string]any{"action": "user.create", "username": "second", "role": "viewer"}, entradouble.Admin)
	c.must(400, "POST", users, with(account("second", "short", "viewer"), "reauthId", id))
	local.must(201, "POST", users, with(account("second", userPassword, "viewer"), "ownPassword", adminPassword))
	c.must(409, "POST", users, with(account("second", userPassword, "viewer"), "reauthId", id))
	if flow := c.must(200, "GET", "/api/v1/auth/flows/"+id, nil); flow["status"] != "confirmed" {
		t.Errorf("a refused change used up the confirmation: %v", flow)
	}
}

func TestARefusedApprovalCostsNoConfirmation(t *testing.T) {
	w, d, c, body := approvalWorld(t)
	local := w.admin()
	standing := map[string]any{"kind": "standing", "certificateId": w.certID, "scopeHash": w.standingScopeHash(local, w.certID), "actions": []string{"renew"}, "reason": "planned"}
	for name, request := range map[string]map[string]any{
		"an unknown certificate":                     with(standing, "certificateId", "crt_nobody"),
		"an action a standing approval cannot allow": with(standing, "actions", []string{"pair"}),
		"an unknown binding":                         with(standing, "bindingIds", []string{"bnd_nobody"}),
		"an unknown object":                          with(body, "objects", []map[string]any{{"type": "certificate", "id": "crt_nobody"}}),
		"an unknown kind":                            with(body, "kind", "forever"),
		"a reason that is too long":                  with(body, "reason", strings.Repeat("x", 501)),
	} {
		t.Log(name)
		// A local user is told what is wrong with the approval, not that the
		// password is: it was not looked at.
		local.must(400, "POST", "/api/v1/approvals", with(request, "password", "not-the-password-at-all"))
		// A directory user is not sent to Microsoft for it.
		c.must(400, "POST", "/api/v1/approvals/reauth", request)
	}

	// A confirmation outlives a refused attempt to use it.
	id, _ := confirm(w, d, c, "/api/v1/approvals/reauth", body, entradouble.Admin)
	c.must(400, "POST", "/api/v1/approvals", with(with(body, "objects", []map[string]any{{"type": "certificate", "id": "crt_nobody"}}), "reauthId", id))
	if flow := c.must(200, "GET", "/api/v1/auth/flows/"+id, nil); flow["status"] != "confirmed" {
		t.Errorf("a refused approval used up the confirmation: %v", flow)
	}
	c.must(201, "POST", "/api/v1/approvals", with(body, "reauthId", id))
}

func TestDirectorySessionsAreShort(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := activateDirectory(w)
	admin := w.admin()
	if got := admin.must(200, "GET", signInConfig, nil)["directorySessionMinutes"]; got != float64(60) {
		t.Errorf("default lifetime: %v", got)
	}
	directory, _ := w.directorySignIn(d, entradouble.Admin)
	for _, minutes := range []int{25, 25, 9} {
		w.clk.Advance(time.Duration(minutes) * time.Minute)
		directory.must(200, "GET", session, nil)
		admin.must(200, "GET", session, nil)
	}
	w.clk.Advance(time.Minute)
	directory.must(401, "GET", session, nil)
	admin.must(200, "GET", session, nil) // local sessions are as before

	lifetime := func(minutes int) map[string]any {
		return confirmed(map[string]any{"tenantId": entradouble.Tenant, "clientId": entradouble.Client, "directorySessionMinutes": minutes})
	}
	for _, minutes := range []int{4, 721, -1} {
		admin.must(400, "PUT", signInConfig, lifetime(minutes))
	}
	// A shorter lifetime applies to the sessions there are.
	directory, _ = w.directorySignIn(d, entradouble.Admin)
	w.clk.Advance(20 * time.Minute)
	directory.must(200, "GET", session, nil)
	admin.must(200, "PUT", signInConfig, lifetime(15))
	directory.must(401, "GET", session, nil)
	directory, _ = w.directorySignIn(d, entradouble.Admin)
	w.clk.Advance(14 * time.Minute)
	directory.must(200, "GET", session, nil)
	// A longer one does not stretch them.
	admin.must(200, "PUT", signInConfig, lifetime(720))
	w.clk.Advance(2 * time.Minute)
	directory.must(401, "GET", session, nil)
}

// A confirmation has to be a sign-in made for it: a sign-in the directory still
// remembered from shortly before is not.
func TestAConfirmationNeedsASignInAfterTheRequest(t *testing.T) {
	w, d, c, body := approvalWorld(t)
	for _, tc := range []struct {
		before time.Duration
		want   string
	}{{2 * time.Minute, "failed"}, {30 * time.Second, "failed"}, {6 * time.Second, "failed"}, {4 * time.Second, "confirmed"}} {
		d.Set(entradouble.Faults{Claims: func(m map[string]any) { m["auth_time"] = w.clk.Now().Add(-tc.before).Unix() }})
		_, flow := confirm(w, d, c, "/api/v1/approvals/reauth", body, entradouble.Admin)
		if flow["status"] != tc.want {
			t.Errorf("signed in %s before the request: %v", tc.before, flow)
		}
		if problem, _ := flow["problem"].(map[string]any); tc.want == "failed" && problem["code"] != "auth_not_fresh" {
			t.Errorf("signed in %s before the request: %v", tc.before, flow)
		}
	}
}

// Microsoft's clock and this server's differ: only how old the sign-in was when
// the token was written counts, against how long the flow took here.
func TestAConfirmationDoesNotDependOnTheServerClock(t *testing.T) {
	w, d, c, body := approvalWorld(t)
	for name, tc := range map[string]struct {
		// server is how far this server's clock is from Microsoft's.
		server, signedInBefore time.Duration
		want                   string
	}{
		"behind, a remembered sign-in":      {-90 * time.Second, 80 * time.Second, "failed"},
		"behind, a new sign-in":             {-90 * time.Second, 0, "confirmed"},
		"ahead, a new sign-in":              {90 * time.Second, 0, "confirmed"},
		"ahead, a sign-in a moment earlier": {90 * time.Second, 4 * time.Second, "confirmed"},
		"ahead, a remembered sign-in":       {90 * time.Second, 6 * time.Second, "failed"},
	} {
		d.Set(entradouble.Faults{Claims: func(m map[string]any) {
			theirs := w.clk.Now().Add(-tc.server)
			m["iat"], m["nbf"], m["exp"] = theirs.Unix(), theirs.Unix(), theirs.Add(time.Hour).Unix()
			m["auth_time"] = theirs.Add(-tc.signedInBefore).Unix()
		}})
		_, flow := confirm(w, d, c, "/api/v1/approvals/reauth", body, entradouble.Admin)
		if flow["status"] != tc.want {
			t.Errorf("%s: %v", name, flow)
		}
		if problem, _ := flow["problem"].(map[string]any); tc.want == "failed" && problem["code"] != "auth_not_fresh" {
			t.Errorf("%s: %v", name, flow)
		}
	}
}

func TestASigningKeyUnder2048BitsIsRefused(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := activateDirectory(w)
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	// The directory moves to a new key, and it is a short one.
	w.clk.Advance(2 * time.Minute)
	if err := d.Rotate(); err != nil {
		t.Fatal(err)
	}
	d.Set(entradouble.Faults{SigningKey: weak})
	c := w.newClient()
	if location, _ := c.comeBack(d, c.leave(), entradouble.Admin); problemOf(location) != "signing_keys_unavailable" {
		t.Errorf("a 1024 bit key: %s", location)
	}
	c.must(401, "GET", session, nil)
}

func TestTwoBindingCookiesAreRefused(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := activateDirectory(w)
	c := w.newClient()
	_, authorize, cookies := c.navigate("GET", signInStart, nil)
	if len(cookies) != 1 {
		t.Fatalf("cookies: %v", cookies)
	}
	form, err := d.Authorize(authorize, entradouble.Admin)
	if err != nil {
		t.Fatal(err)
	}
	// A browser would not keep a second one under this prefix; the jar of the
	// test does, which stands for anything that manages to send two.
	two := w.newClient()
	two.http.Jar.SetCookies(mustURL(t, w.srv.URL+signInCallback), []*http.Cookie{
		{Name: authn.SignInCookie, Value: cookies[0].Value, Path: signInCallback, Secure: true},
		{Name: authn.SignInCookie, Value: "another", Path: "/", Secure: true},
	})
	if _, location, _ := two.navigate("POST", signInCallback, form); problemOf(location) != "sign_in_expired" {
		t.Errorf("two cookies: %s", location)
	}
	if _, location, _ := c.navigate("POST", signInCallback, form); location != "/" {
		t.Errorf("the right browser afterwards: %s", location)
	}
}

func TestNoSignInUnderWayIsDroppedToMakeRoom(t *testing.T) {
	w, d, admin, body := approvalWorld(t)
	fill := func(prefix, userID string, n int) {
		t.Helper()
		now := w.clk.Now()
		for i := range n {
			name := prefix + strconv.Itoa(i)
			if _, err := w.app.DB.SQL().ExecContext(w.ctx, `INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,user_id,config_version,state,created_ms,expires_ms) VALUES(?,?,'x','sign_in',?,1,'pending',?,?)`,
				name, name, userID, now.UnixMilli(), now.Add(authn.SignInFlowLifetime).UnixMilli()); err != nil {
				t.Fatal(err)
			}
		}
	}
	kept := func(prefix string) int {
		return w.count(`SELECT COUNT(*) FROM sign_in_flows WHERE id LIKE ?`, prefix+"%")
	}

	fill("anyone-", "", 1000)
	anonymous := w.newClient()
	if got := problemOf(anonymous.leave()); got != "sign_in_busy" {
		t.Errorf("start with a full table: %s", got)
	}
	if n := kept("anyone-"); n != 1000 {
		t.Errorf("%d sign-ins under way were kept of 1000", n)
	}
	// What strangers start does not stand in the way of a confirmation.
	if id, _ := confirm(w, d, admin, "/api/v1/approvals/reauth", body, entradouble.Admin); id == "" {
		t.Error("no confirmation")
	}
	// One user has a bound of its own.
	fill("own-", w.userID(entradouble.Admin.Name), 49)
	if status, out := admin.do("POST", "/api/v1/approvals/reauth", body, nil); status == 200 {
		t.Errorf("a 51st flow of one user: %d %v", status, out)
	}
	// Once they cannot be answered any more, they give way.
	w.clk.Advance(authn.SignInFlowLifetime + time.Second)
	if location := w.newClient().leave(); problemOf(location) != "" {
		t.Errorf("start after they expired: %s", location)
	}
}
