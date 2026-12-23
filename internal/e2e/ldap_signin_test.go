package e2e_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
)

const ldapPath = "/api/v1/auth/ldap"

func ldapInput(d *ldapdouble.Server) map[string]any {
	return map[string]any{
		"directorySessionMinutes": 60,
		"directory": map[string]any{
			"servers": []string{d.Address}, "transport": "ldaps", "caPem": d.CAPEM,
			"baseDn": ldapdouble.BaseDN, "mode": "search_bind", "userAttribute": "uid", "groupAttribute": "memberOf",
			"groups": []map[string]string{{"group": ldapdouble.GroupDN, "displayName": "Directory admins", "role": "admin"}},
		},
		"serviceBindDn": ldapdouble.BindDN, "serviceBindPassword": ldapdouble.BindPassword,
	}
}

func ldapLogin(c *client, status int, password string) map[string]any {
	c.w.t.Helper()
	out := c.must(status, "POST", "/api/v1/session", map[string]any{"source": "ldap", "username": ldapdouble.Login, "password": password})
	if status == 200 {
		c.csrf, _ = out["csrfToken"].(string)
	}
	return out
}

func setUpLDAP(w *world, admin *client) (*ldapdouble.Server, map[string]any) {
	w.t.Helper()
	return setUpLDAPWith(w, admin, func(_ *ldapdouble.Server, _ map[string]any) {})
}

func setUpLDAPWith(w *world, admin *client, adjust func(*ldapdouble.Server, map[string]any)) (*ldapdouble.Server, map[string]any) {
	w.t.Helper()
	d := ldapdouble.Start(w.t, w.clk, ldapdouble.Options{})
	w.app.API.SignIn.LDAP.Guard = netguard.Guard{Resolver: ldapdouble.Resolver{}, LoopbackForTests: true}
	admin.must(200, "GET", ldapPath+"/config", nil)
	inputConfig := ldapInput(d)
	adjust(d, inputConfig)
	cfg := admin.must(200, "PUT", ldapPath+"/config", confirmed(inputConfig))
	if cfg["active"] != false || cfg["canActivate"] != false || cfg["bindCredentialSet"] != true {
		w.t.Fatalf("settings before test: %v", cfg)
	}
	input := map[string]any{"username": ldapdouble.Login, "password": ldapdouble.Password}
	result := admin.must(200, "POST", ldapPath+"/test", input)
	if result["dn"] != ldapdouble.UserDN || result["role"] != "admin" || len(result["matchedGroups"].([]any)) != 1 {
		w.t.Fatalf("test result: %v", result)
	}
	cfg = admin.must(200, "POST", ldapPath+"/activate", confirmed(map[string]any{"version": cfg["version"]}))
	if cfg["active"] != true {
		w.t.Fatalf("LDAP settings after activation: %v", cfg)
	}
	return d, cfg
}

func init() {
	registerEndpointChecks(beforeSignOut, "LDAP sign-in", func(w *world, c *client) {
		_, cfg := setUpLDAP(w, c)
		cfg = c.must(200, "POST", ldapPath+"/deactivate", confirmed(map[string]any{"version": cfg["version"]}))
		c.must(200, "POST", ldapPath+"/remove", confirmed(map[string]any{"version": cfg["version"]}))
	})
}

func TestLDAPConsoleSignInAndConfirmation(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	anonymous := w.newClient()
	anonymous.must(401, "GET", ldapPath+"/config", nil)
	ldapLogin(anonymous, 401, ldapdouble.Password)
	d, cfg := setUpLDAP(w, admin)
	opt := anonymous.must(200, "GET", "/api/v1/auth/options", nil)
	if opt["ldap"] != true {
		t.Fatalf("options after LDAP activation: %v", opt)
	}
	bad := ldapLogin(anonymous, 401, "wrong")
	c := w.newClient()
	user := ldapLogin(c, 200, ldapdouble.Password)["user"].(map[string]any)
	if user["role"] != "admin" || user["source"] != "ldap" || user["name"] != ldapdouble.Login {
		t.Fatalf("LDAP user view: %v", user)
	}
	if w.count("SELECT COUNT(*) FROM users WHERE idp_tenant='ldap' AND password_hash=''") != 1 {
		t.Fatal("account was not linked without a local password")
	}
	c.must(403, "POST", "/api/v1/users", map[string]any{"username": "denied", "password": adminPassword, "role": "viewer", "ownPassword": "wrong"})
	c.must(201, "POST", "/api/v1/users", map[string]any{"username": "approved", "password": adminPassword, "role": "viewer", "ownPassword": ldapdouble.Password})
	d.Mapped.Store(false)
	c.must(403, "POST", "/api/v1/users", map[string]any{"username": "unmapped", "password": adminPassword, "role": "viewer", "ownPassword": ldapdouble.Password})
	c.must(401, "GET", "/api/v1/session", nil)
	if got := ldapLogin(anonymous, 401, ldapdouble.Password); fmt.Sprint(got) != fmt.Sprint(bad) {
		t.Fatalf("anonymous refusal distinguishes no mapped group: %v vs %v", got, bad)
	}
	d.Mapped.Store(true)
	user = ldapLogin(c, 200, ldapdouble.Password)["user"].(map[string]any)
	admin.must(200, "POST", "/api/v1/users/"+user["id"].(string)+"/disable", confirmed(nil))
	c.must(401, "GET", "/api/v1/session", nil)
	ldapLogin(anonymous, 401, ldapdouble.Password)
	admin.must(200, "POST", "/api/v1/users/"+user["id"].(string)+"/enable", confirmed(nil))
	ldapLogin(c, 200, ldapdouble.Password)

	changed := ldapInput(d)
	changed["directory"].(map[string]any)["groups"] = []map[string]string{{"group": ldapdouble.GroupDN, "displayName": "Directory operators", "role": "operator"}}
	delete(changed, "serviceBindDn")
	delete(changed, "serviceBindPassword")
	cfg = admin.must(200, "PUT", ldapPath+"/config", confirmed(changed))
	admin.must(409, "POST", ldapPath+"/activate", confirmed(map[string]any{"version": cfg["version"]}))
	c.must(401, "GET", "/api/v1/session", nil)
	for _, contents := range []string{w.answers.String(), w.logs.String()} {
		if strings.Contains(contents, ldapdouble.BindDN) || strings.Contains(contents, ldapdouble.BindPassword) || strings.Contains(contents, ldapdouble.Password) {
			t.Fatal("LDAP credentials escaped into an HTTP response or log")
		}
	}
}

func TestLDAPConnectionIsRemovedOnlyWhenSwitchedOff(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	_, cfg := setUpLDAP(w, admin)
	c := w.newClient()
	ldapLogin(c, 200, ldapdouble.Password)
	remove := func(status int, version any) map[string]any {
		return admin.must(status, "POST", ldapPath+"/remove", confirmed(map[string]any{"version": version}))
	}
	remove(409, cfg["version"])
	c.must(200, "GET", "/api/v1/session", nil)
	before := cfg["version"]
	cfg = admin.must(200, "POST", ldapPath+"/deactivate", confirmed(map[string]any{"version": before}))
	remove(409, before)
	admin.must(403, "POST", ldapPath+"/remove", map[string]any{"version": cfg["version"], "ownPassword": "wrong"})
	if w.count("SELECT COUNT(*) FROM ldap_sign_in") != 1 || w.count("SELECT COUNT(*) FROM secrets WHERE purpose='ldap-bind'") != 1 {
		t.Fatal("a refused removal changed the connection")
	}
	cfg = remove(200, cfg["version"])
	if cfg["active"] != false || cfg["bindCredentialSet"] != false || cfg["version"] != float64(0) {
		t.Fatalf("settings after removal: %v", cfg)
	}
	if w.count("SELECT COUNT(*) FROM ldap_sign_in")+w.count("SELECT COUNT(*) FROM secrets WHERE purpose='ldap-bind'") != 0 ||
		w.count("SELECT COUNT(*) FROM users WHERE idp_tenant='ldap'") != 1 ||
		w.count("SELECT COUNT(*) FROM audit_log WHERE action='sign_in.removed' AND object_id='ldap'") != 1 {
		t.Fatal("the removal left the credential, dropped the account or has no audit entry")
	}
	ldapLogin(w.newClient(), 401, ldapdouble.Password)
	remove(404, 0)
}

func TestLDAPApprovalAlwaysRebindsEvenWithinTenMinutes(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	admin := w.admin()
	w.singleUse(admin, "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	cert, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	setMCP(admin, true)
	token, _ := createMCPToken(t, admin, map[string]any{})
	d, _ := setUpLDAP(w, admin)
	c := w.newClient()
	ldapLogin(c, 200, ldapdouble.Password)
	body := map[string]any{"kind": "single_use", "action": "force_renew", "objects": []map[string]string{{"type": "certificate", "id": w.certID}}}
	c.must(400, "POST", approvals, body)
	binds := d.Binds.Load()
	c.must(201, "POST", approvals, with(body, "password", ldapdouble.Password))
	if d.Binds.Load() <= binds {
		t.Fatal("an LDAP approval must make a fresh bind when the session lacks a confirmation")
	}
	if c.must(200, "GET", sessionPath, nil)["recentConfirmation"] != nil {
		t.Fatal("LDAP approval opened a reusable window")
	}
	binds = d.Binds.Load()
	c.must(400, "POST", approvals, body)
	c.must(201, "POST", approvals, with(body, "password", ldapdouble.Password))
	if d.Binds.Load() <= binds {
		t.Fatal("the second approval requires a new LDAP bind")
	}
	binds = d.Binds.Load()

	grant := w.singleUse(admin, "export_key", [2]string{"certificate", w.certID}, [2]string{"version", v.ID})
	path := fmt.Sprintf("/api/v1/certificates/%s/versions/%s/bundle", w.certID, v.ID)
	export := map[string]any{"format": "key", "typedName": cert.Name}
	for _, endpoint := range []string{path, path + "/reauth"} {
		if status, _ := w.newClient().do("POST", endpoint, export, map[string]string{"Authorization": "Bearer " + token}); status != 401 {
			t.Fatalf("bearer token received HTTP %d on a private key route", status)
		}
	}
	c.must(400, "POST", path, export)
	if d.Binds.Load() != binds {
		t.Fatal("a missing password should be refused before a fresh bind")
	}
	w.clk.Advance(time.Minute)
	key, _ := monitorBinary(t, c, "POST", path, with(export, "password", ldapdouble.Password))
	clear(key)
	if d.Binds.Load() <= binds {
		t.Fatal("key export requires a fresh LDAP bind even just after an approval")
	}
	if c.must(200, "GET", sessionPath, nil)["recentConfirmation"] != nil {
		t.Fatal("LDAP key export opened a reusable window")
	}
	w.expect(w.approvals(admin)[id(w, grant)], "state", "used")
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='version.downloaded' AND object_id=? AND json_extract(detail,'$.authentication')='ldap' AND json_extract(detail,'$.authentication_reused')=0`, w.certID); n != 1 {
		t.Fatal("the export lacks audit evidence of the fresh LDAP bind")
	}
}

func TestEntraConsoleGroupRoleSources(t *testing.T) {
	w := newWorld(t)
	d := pointAtDirectory(w)
	admin := w.admin()
	prepareDirectory(w, admin, d)
	group := "b0000000-0000-4000-8000-000000000001"
	settings := func(appRoles, groups bool) map[string]any {
		return confirmed(map[string]any{"tenantId": entradouble.Tenant, "clientId": entradouble.Client, "roleSources": map[string]any{
			"appRoles": appRoles, "groupMapping": groups, "groups": []map[string]string{{"group": group, "displayName": "Console admins", "role": "admin"}},
		}})
	}
	admin.must(400, "PUT", signInConfig, settings(false, false))
	admin.must(200, "PUT", signInConfig, settings(true, true))
	d.Set(entradouble.Faults{Claims: func(claims map[string]any) { claims["groups"] = []string{group} }})
	flow := testDirectory(w, admin, d, entradouble.Operator)
	if flow["status"] != "confirmed" || flow["result"].(map[string]any)["role"] != "admin" ||
		len(flow["result"].(map[string]any)["matchedGroups"].([]any)) != 1 {
		t.Fatalf("group test result: %v", flow)
	}
	admin.must(200, "POST", signInCert+"/activate", confirmed(nil))
	entra, user := w.directorySignIn(d, entradouble.Operator)
	if user["role"] != "admin" {
		t.Fatalf("Entra group role did not outrank the app role: %v", user)
	}
	for claim, value := range map[string]any{"hasgroups": true, "_claim_names": map[string]any{"groups": "src1"}} {
		d.Set(entradouble.Faults{Claims: func(claims map[string]any) { claims[claim] = value }})
		c := w.newClient()
		end, _ := c.comeBack(d, c.leave(), entradouble.Admin)
		if problemOf(end) != "entra_group_overage" {
			t.Fatalf("%s overage: %s", claim, end)
		}
	}
	d.Set(entradouble.Faults{Claims: func(claims map[string]any) { delete(claims, "groups") }})
	c := w.newClient()
	if end, _ := c.comeBack(d, c.leave(), entradouble.Admin); problemOf(end) != "entra_groups_missing" {
		t.Fatalf("missing groups claim fell back to the Administrator app role: %s", end)
	}
	cfg := admin.must(200, "PUT", signInConfig, settings(false, true))
	if cfg["active"] != false || cfg["testedAt"] != nil {
		t.Fatalf("role-source change kept activation or the previous test: %v", cfg)
	}
	entra.must(401, "GET", "/api/v1/session", nil)
}

func TestLDAPApprovalDemotionInsideTenMinutes(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	d, _ := setUpLDAPWith(w, w.admin(), func(_ *ldapdouble.Server, in map[string]any) {
		dir := in["directory"].(map[string]any)
		dir["groups"] = append(dir["groups"].([]map[string]string),
			map[string]string{"group": ldapdouble.LowerGroupDN, "displayName": "Directory viewers", "role": "viewer"})
	})
	c, out := choiceLogin(w, true, map[string]any{"orderInstallConfirm": true})
	wantChoices(t, c, out, false, false, false)
	body := map[string]any{"kind": "single_use", "action": "issue", "objects": []map[string]string{{"type": "certificate", "id": w.certID}}}
	c.must(201, "POST", approvals, with(body, "password", ldapdouble.Password))
	before := w.count("SELECT count(*) FROM approvals")
	w.clk.Advance(time.Minute)
	d.LowerMapped.Store(true)
	d.Mapped.Store(false)
	c.must(400, "POST", approvals, body)
	c.must(403, "POST", approvals, with(body, "confirmWithSession", true))
	c.must(409, "POST", approvals, with(body, "password", ldapdouble.Password))
	user := c.must(200, "GET", sessionPath, nil)["user"].(map[string]any)
	if user["role"] != "viewer" || w.count("SELECT count(*) FROM approvals") != before {
		t.Fatal("LDAP demotion did not persist or a second approval was created")
	}
}
