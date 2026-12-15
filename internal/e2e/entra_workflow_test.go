package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

func TestEntraRoleMappingEdits(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := pointAtDirectory(w)
	local := w.admin()
	prepareDirectory(w, local, d)
	admins := map[string]string{"group": "b0000000-0000-4000-8000-000000000001", "role": "admin", "displayName": "Admins"}
	staff := map[string]string{"group": "b0000000-0000-4000-8000-000000000002", "role": "viewer", "displayName": "Staff"}
	save := func(mapping bool, groups ...map[string]string) map[string]any {
		t.Helper()
		return local.must(200, "PUT", signInConfig, confirmed(map[string]any{
			"tenantId": entradouble.Tenant, "clientId": entradouble.Client,
			"roleSources": map[string]any{"appRoles": !mapping, "groupMapping": mapping, "groups": groups},
		}))
	}
	w.expect(testDirectory(w, local, d, entradouble.Admin), "status", "confirmed")
	w.expect(save(false, admins, staff), "canActivate", true) // saved but inactive mappings
	w.expect(save(true, admins, staff), "canActivate", false)
	asGroup := func(id string) {
		d.Set(entradouble.Faults{Claims: func(claims map[string]any) { claims["groups"] = []string{id} }})
	}
	asGroup(admins["group"])
	w.expect(testDirectory(w, local, d, entradouble.NoRole), "status", "confirmed")
	active := local.must(200, "POST", signInCert+"/activate", confirmed(nil))
	asGroup(staff["group"])
	c, user := w.directorySignIn(d, entradouble.Admin) // app roles disabled
	w.expect(user, "role", "viewer")

	// Labels and the order in which the console presents mappings do not
	// affect anyone's assignment. Keep the existing session and test.
	staff["displayName"] = "Read-only staff"
	for _, cfg := range []map[string]any{save(true, admins, staff), save(true, staff, admins)} {
		w.expect(cfg, "active", true)
		w.expect(cfg, "testedAt", active["testedAt"])
	}
	c.must(200, "GET", session, nil)
	stored := local.must(200, "GET", signInConfig, nil)["roleSources"].(map[string]any)
	w.expect(stored["groups"].([]any)[0].(map[string]any), "displayName", staff["displayName"])

	// A real role change stops sign-in, even with a test under way.
	asGroup(admins["group"])
	start := local.must(200, "POST", signInCert+"/test", nil)
	staff["role"] = "operator"
	changed := save(true, staff, admins)
	w.expect(changed, "active", false)
	w.expect(changed, "testedAt", nil)
	c.must(401, "GET", session, nil)
	location, _ := local.comeBack(d, start["url"].(string), entradouble.NoRole)
	flow := local.must(200, "GET", "/api/v1/auth/flows/"+flowOf(location), nil)
	w.expect(flow, "status", "failed")
	w.expect(flow["problem"].(map[string]any), "code", "sign_in_settings_changed")
	local.must(409, "POST", signInCert+"/activate", confirmed(nil))
	w.expect(testDirectory(w, local, d, entradouble.NoRole), "status", "confirmed")
	local.must(200, "POST", signInCert+"/activate", confirmed(nil))
	asGroup(staff["group"])
	_, updated := w.directorySignIn(d, entradouble.Admin)
	w.expect(updated, "role", "operator")
}

func TestEntraActivationNeedsAnEnabledAdministrator(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := activateDirectory(w)
	_, who := w.directorySignIn(d, entradouble.Admin)
	_, other := w.directorySignIn(d, entradouble.Operator)
	local := w.admin()
	path := users + "/" + who["id"].(string)
	local.must(200, "POST", path+"/disable", confirmed(nil))
	local.must(200, "POST", authn.SignInRoot+"/deactivate", confirmed(nil))
	flow := testDirectory(w, local, d, entradouble.Admin)
	if flow["status"] != "failed" {
		t.Fatal("administrator test succeeded with an account disabled in VERNIMP")
	}
	w.expect(flow["problem"].(map[string]any), "code", "account_disabled")
	local.must(409, "POST", signInCert+"/activate", confirmed(nil))
	local.must(200, "POST", path+"/enable", confirmed(nil))
	w.expect(testDirectory(w, local, d, entradouble.Admin), "status", "confirmed")
	// Only the tested identity matters. Disabling it invalidates a successful
	// test permanently, even if it is enabled again within the 30 minutes.
	local.must(200, "POST", users+"/"+other["id"].(string)+"/disable", confirmed(nil))
	w.expect(local.must(200, "GET", signInConfig, nil), "canActivate", true)
	local.must(200, "POST", path+"/disable", confirmed(nil))
	cfg := local.must(200, "GET", signInConfig, nil)
	w.expect(cfg, "canActivate", false)
	w.expect(cfg, "testedAt", nil)
	local.must(409, "POST", signInCert+"/activate", confirmed(nil))
	local.must(200, "POST", path+"/enable", confirmed(nil))
	w.expect(local.must(200, "GET", signInConfig, nil), "canActivate", false)
	local.must(409, "POST", signInCert+"/activate", confirmed(nil))
	w.expect(testDirectory(w, local, d, entradouble.Admin), "status", "confirmed")
	local.must(200, "POST", signInCert+"/activate", confirmed(nil))
	w.directorySignIn(d, entradouble.Admin)
}

func TestEntraActivationFollowsObservedAdminRole(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := activateDirectory(w)
	local := w.admin()
	other := entradouble.Operator
	other.Roles = entradouble.Admin.Roles
	unaffected, _ := w.directorySignIn(d, other)
	local.must(200, "POST", signInCert+"/prepare", confirmed(nil))
	if err := d.RegisterCertificate(local.download(signInCert + "/prepared")); err != nil {
		t.Fatal(err)
	}
	w.expect(testDirectory(w, local, d, entradouble.Admin), "status", "confirmed")
	w.directorySignIn(d, entradouble.Viewer)
	w.expect(local.must(200, "GET", signInConfig, nil), "canActivate", true)
	demoted := entradouble.Admin
	demoted.Roles = entradouble.Viewer.Roles
	_, current := w.directorySignIn(d, demoted)
	w.expect(current, "role", "viewer")
	w.expect(local.must(200, "GET", signInConfig, nil), "canActivate", false)
	local.must(409, "POST", signInCert+"/activate", confirmed(nil))
	unaffected.must(200, "GET", users, nil)
	w.expect(testDirectory(w, local, d, entradouble.Admin), "status", "confirmed")
	demoted.Roles = nil
	w.expect(testDirectory(w, local, d, demoted), "status", "failed")
	w.expect(local.must(200, "GET", signInConfig, nil), "canActivate", false)
	unaffected.must(200, "GET", users, nil)
}

func TestEntraReplacementTestOutlivesSetupSession(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := activateDirectory(w)
	local := w.admin()
	local.must(200, "POST", signInCert+"/prepare", confirmed(nil))
	if err := d.RegisterCertificate(local.download(signInCert + "/prepared")); err != nil {
		t.Fatal(err)
	}
	// First shorten the session while the test is under way. The second
	// session already has the shorter lifetime when it starts.
	for i := 0; i < 2; i++ {
		admin, _ := w.directorySignIn(d, entradouble.Admin)
		start := admin.must(200, "POST", signInCert+"/test", nil)
		if i == 0 {
			local.must(200, "PUT", signInConfig, confirmed(map[string]any{
				"tenantId": entradouble.Tenant, "clientId": entradouble.Client, "directorySessionMinutes": 5,
			}))
		}
		w.clk.Advance(5 * time.Minute) // provider window still open, administrator session ended
		admin.comeBack(d, start["url"].(string), entradouble.Admin)
		if w.deniedFor("sign_in_expired") != i+1 {
			t.Fatal("late callback was not recorded as expired")
		}
		config := local.must(200, "GET", signInConfig, nil)
		w.expect(config, "canActivate", false)
		w.expect(config, "testedAt", nil)
		local.must(409, "POST", signInCert+"/activate", confirmed(nil))
	}
	viewer, _ := w.directorySignIn(d, entradouble.Viewer) // prior certificate remains in force
	// A replacement test can precede the administrator's first real login.
	newAdmin := entradouble.NoRole
	newAdmin.Roles = entradouble.Admin.Roles
	w.expect(testDirectory(w, local, d, newAdmin), "status", "confirmed")
	if w.count("SELECT COUNT(*) FROM users WHERE idp_subject=?", newAdmin.ObjectID) != 0 {
		t.Fatal("a setup test created an account")
	}
	_, who := w.directorySignIn(d, newAdmin)
	local.must(200, "POST", users+"/"+who["id"].(string)+"/disable", confirmed(nil))
	current := local.must(200, "GET", signInConfig, nil)
	w.expect(current, "active", true)
	w.expect(current, "canActivate", false)
	viewer.must(200, "GET", session, nil)
	local.must(409, "POST", signInCert+"/activate", confirmed(nil))
	w.expect(testDirectory(w, local, d, entradouble.Admin), "status", "confirmed")
	local.must(200, "POST", signInCert+"/activate", confirmed(nil))
	w.directorySignIn(d, entradouble.Viewer)
}

func TestEntraThrottlingAndRecovery(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := activateDirectory(w)
	anonymous := w.newClient()
	d.Set(entradouble.Faults{TokenStatus: 429})
	location, _ := anonymous.comeBack(d, anonymous.leave(), entradouble.Viewer)
	if problemOf(location) != "provider_unreachable" {
		t.Fatal("expected provider unavailability during throttling")
	}
	const options = "/api/v1/auth/options"
	w.expect(anonymous.must(200, "GET", options, nil), "unreachable", true)
	w.admin().must(200, "GET", users, nil)
	d.Set(entradouble.Faults{})
	w.clk.Advance(time.Minute)
	w.directorySignIn(d, entradouble.Viewer)
	w.expect(anonymous.must(200, "GET", options, nil), "unreachable", false)
}

func TestEntraActivationWindowEndsWithCertificate(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := pointAtDirectory(w)
	local := w.admin()
	prepareDirectory(w, local, d)
	pending := local.must(200, "GET", signInConfig, nil)["prepared"].(map[string]any)
	expires, err := time.Parse(time.RFC3339, pending["notAfter"].(string))
	if err != nil {
		t.Fatal(err)
	}
	w.clk.Set(expires.Add(-time.Minute))
	local = w.admin()
	w.expect(testDirectory(w, local, d, entradouble.Admin), "status", "confirmed")
	w.expect(local.must(200, "GET", signInConfig, nil), "canActivate", true)
	w.clk.Set(expires)
	w.expect(local.must(200, "GET", signInConfig, nil), "canActivate", false)
	local.must(409, "POST", signInCert+"/activate", confirmed(nil))
	local.must(200, "DELETE", signInCert+"/prepared", nil)
	local.must(200, "POST", signInCert+"/prepare", confirmed(nil))
	if err := d.RegisterCertificate(local.download(signInCert + "/prepared")); err != nil {
		t.Fatal(err)
	}
	w.expect(testDirectory(w, local, d, entradouble.Admin), "status", "confirmed")
	w.expect(local.must(200, "POST", signInCert+"/activate", confirmed(nil)), "active", true)
	w.directorySignIn(d, entradouble.Admin)
}
