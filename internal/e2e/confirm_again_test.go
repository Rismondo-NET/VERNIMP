package e2e_test

import (
	"context"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
)

const (
	confirmAgainPath = "/api/v1/settings/confirm-again"
	platformAgain    = "/api/v1/installation/confirm-again"
)

func init() {
	registerEndpointChecks(beforeSignOut, "confirm again", func(_ *world, c *client) {
		c.must(200, "PUT", confirmAgainPath, c.must(200, "GET", confirmAgainPath, nil))
	})
}

// askAgain sets how long a sign-in counts, without a person who confirms it.
func (w *world) askAgain(value string) {
	w.t.Helper()
	w.exec(`UPDATE policy SET confirm_again=?`, value)
}

// needsConfirmation is the refusal that makes the console ask for the proof.
func needsConfirmation(t *testing.T, out map[string]any) {
	t.Helper()
	if out["code"] != "confirmation_needed" {
		t.Fatalf("refusal: %v", out)
	}
}

// The case this exists for: sign in, look at a certificate, approve it and let
// it renew by itself.
func TestOneSignInConfirmsTheUsualApprovals(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.newClient()
	w.bootstrapAdmin(c)
	// A console from before this version still sends its choices.
	out := c.must(200, "POST", sessionPath, map[string]any{"username": "admin", "password": adminPassword,
		"orderInstallConfirm": false, "renewalConfirm": false, "hostAdoptionConfirm": false})
	c.csrf = out["csrfToken"].(string)
	proof := c.must(200, "GET", sessionPath, nil)["recentConfirmation"].(map[string]any)
	if proof["method"] != "password" || proof["signIn"] != true || proof["confirmedAt"] == nil || proof["expiresAt"] == nil {
		t.Fatalf("the session does not say what counts: %v", proof)
	}
	issue := map[string]any{"kind": "single_use", "action": "issue", "objects": []map[string]string{{"type": "certificate", "id": w.certID}}}
	csrf := c.csrf
	c.csrf = ""
	c.must(403, "POST", approvals, issue)
	c.csrf = csrf
	// A proof that is sent is checked, also when none is needed.
	c.must(403, "POST", approvals, with(issue, "password", "not the password"))
	first := id(w, c.must(201, "POST", approvals, with(issue, "confirmWithSession", false)))
	standing := id(w, c.must(201, "POST", approvals, map[string]any{"kind": "standing", "certificateId": w.certID,
		"scopeHash": w.standingScopeHash(c, w.certID), "actions": []string{"renew"}, "expiresInMinutes": 60}))
	c.must(200, "POST", approvals+"/"+standing+"/confirm", map[string]any{"removeEndDate": true})
	for _, a := range []string{first, standing} {
		if w.count(`SELECT count(*) FROM audit_log WHERE action='approval.created' AND object_id=? AND actor=?
			AND json_extract(detail,'$.authentication')='password' AND json_extract(detail,'$.authentication_reused')=1
			AND json_extract(detail,'$.authenticated_at_sign_in')=1 AND json_type(detail,'$.authenticated_ms')='integer'`, a, w.userID("admin")) != 1 {
			t.Fatalf("approval %s does not say who confirmed it, how and when", a)
		}
	}
	// It ends after the set time, and one new confirmation covers what follows.
	for range 3 {
		c.must(200, "GET", sessionPath, nil)
		w.clk.Advance(20 * time.Minute)
	}
	needsConfirmation(t, c.must(400, "POST", approvals, issue))
	c.must(201, "POST", approvals, with(issue, "password", adminPassword))
	c.must(201, "POST", approvals, issue)
	if proof := c.must(200, "GET", sessionPath, nil)["recentConfirmation"].(map[string]any); proof["signIn"] != nil {
		t.Fatalf("a later confirmation is called a sign-in: %v", proof)
	}
}

// Whoever finds an open session can neither keep it nor destroy anything for
// good.
func TestSomeActionsAlwaysAskAgain(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	w.askAgain("session")
	c := w.admin()
	w.user("viewer")
	setMCP(c, true)
	viewer := users + "/" + w.userID("viewer-user")
	needsConfirmation(t, c.must(400, "POST", users, map[string]any{"username": "another", "password": userPassword, "role": "admin"}))
	needsConfirmation(t, c.must(400, "POST", viewer+"/role", map[string]any{"role": "admin"}))
	needsConfirmation(t, c.must(400, "POST", viewer+"/reset-password", map[string]any{"password": userPassword}))
	c.must(200, "POST", viewer+"/disable", map[string]any{}) // shuts somebody out and can be undone
	needsConfirmation(t, c.must(400, "POST", viewer+"/enable", map[string]any{}))
	needsConfirmation(t, c.must(400, "POST", viewer+"/retire", map[string]any{}))
	c.must(200, "POST", viewer+"/retire", confirmed(map[string]any{}))
	needsConfirmation(t, c.must(400, "POST", viewer+"/delete", map[string]any{}))
	c.must(204, "POST", viewer+"/delete", confirmed(map[string]any{}))
	for action, reused := range map[string]int{"user.disabled": 1, "user.retire": 0, "user.delete": 0} {
		if w.count(`SELECT count(*) FROM audit_log WHERE action=? AND actor=? AND json_extract(detail,'$.authentication')='password'
			AND json_extract(detail,'$.authentication_reused')=? AND json_type(detail,'$.authenticated_ms')='integer'
			AND json_extract(detail,'$.username')='viewer-user'`, action, w.userID("admin"), reused) != 1 {
			t.Errorf("%s does not say how and when it was confirmed", action)
		}
	}
	access := c.must(200, "GET", "/api/v1/settings/access-policy", nil)
	needsConfirmation(t, c.must(400, "PUT", "/api/v1/settings/access-policy", map[string]any{"revision": access["revision"], "feature": "requests", "enabled": false}))
	// A server setting asks when the change lets somebody in.
	setting := func(revision float64, key string, value any) map[string]any {
		return map[string]any{"revision": revision, "values": map[string]any{key: value}}
	}
	c.must(200, "PUT", serverSettings, setting(0, "scan_allow_cidrs", []string{"10.44.0.0/24"}))
	open := setting(1, "staging_zones", []string{"example.test"})
	needsConfirmation(t, c.must(400, "PUT", serverSettings, open))
	c.must(200, "PUT", serverSettings, confirmed(open))
	c.must(400, "POST", "/api/v1/session/password", map[string]any{"newPassword": userPassword})
	rules := c.must(200, "GET", sessionPath, nil)["confirmationRules"].(map[string]any)
	for action, want := range map[string][2]bool{"export_key": {true, true}, "certificate_delete": {true, true}, "revoke": {true, false}, "user.create": {false, true}} {
		rule, _ := rules[action].(map[string]any)
		if rule["typedName"] != want[0] || rule["fresh"] != want[1] {
			t.Errorf("the console is told %v about %s", rule, action)
		}
	}
	if rules["standing"] != nil {
		t.Error("the approval for unattended renewal always asks")
	}
}

func TestHowOftenVERNIMPAsksIsASetting(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	issue := map[string]any{"kind": "single_use", "action": "issue", "objects": []map[string]string{{"type": "certificate", "id": w.certID}}}
	c := w.admin()
	w.user("operator").must(403, "PUT", confirmAgainPath, map[string]any{"value": "session"})
	w.expect(c.must(200, "GET", confirmAgainPath, nil), "value", "1h")
	for _, unknown := range []any{"", "2h", "9000h"} {
		c.must(400, "PUT", confirmAgainPath, map[string]any{"value": unknown})
	}
	c.must(404, "GET", platformAgain, nil) // only with tenants

	// Asking more often counts at once, for proofs from before as well.
	w.expect(c.must(200, "PUT", confirmAgainPath, map[string]any{"value": "always"}), "value", "always")
	needsConfirmation(t, c.must(400, "POST", approvals, issue))
	if c.must(200, "GET", sessionPath, nil)["recentConfirmation"] != nil {
		t.Fatal("the console offers a proof that does not count")
	}
	// Asking less often always needs the person.
	needsConfirmation(t, c.must(400, "PUT", confirmAgainPath, map[string]any{"value": "15m"}))
	c.must(200, "PUT", confirmAgainPath, map[string]any{"value": "15m", "ownPassword": adminPassword})
	needsConfirmation(t, c.must(400, "PUT", confirmAgainPath, map[string]any{"value": "session"}))
	c.must(403, "PUT", confirmAgainPath, map[string]any{"value": "session", "ownPassword": "not the password"})
	c.must(200, "PUT", confirmAgainPath, map[string]any{"value": "15m"}) // no change
	c.must(201, "POST", approvals, issue)
	w.clk.Advance(15 * time.Minute)
	needsConfirmation(t, c.must(400, "POST", approvals, issue))
	if w.count(`SELECT count(*) FROM audit_log WHERE action='policy.changed' AND object_id='confirm_again'`) != 2 ||
		w.count(`SELECT count(*) FROM audit_log WHERE action='policy.changed' AND actor=? AND json_extract(detail,'$.confirm_again_from')='always'
			AND json_extract(detail,'$.confirm_again_to')='15m' AND json_extract(detail,'$.authentication_reused')=0`, w.userID("admin")) != 1 {
		t.Fatal("the audit does not show who changed the setting to what")
	}
}

func TestAConfirmationStaysWithItsSession(t *testing.T) {
	w, d, c, body := approvalWorld(t)
	w.askAgain("15m")
	w.clk.Advance(15 * time.Minute)
	needsConfirmation(t, c.must(400, "POST", approvals, body))
	flow, _ := confirm(w, d, c, approvals+"/reauth", body, entradouble.Admin)
	c.must(201, "POST", approvals, with(body, "reauthId", flow))
	c.must(403, "POST", approvals, with(body, "reauthId", flow)) // counts once by itself
	c.must(201, "POST", approvals, body)                         // the session remembers it
	w.expect(c.must(200, "GET", sessionPath, nil)["recentConfirmation"].(map[string]any), "method", "directory")

	local := w.admin()
	local.must(400, "POST", approvals, with(body, "reauthId", flow))
	setMCP(local, true)
	token, _ := createMCPToken(t, local, map[string]any{})
	for path, method := range map[string]string{approvals: "POST", confirmAgainPath: "PUT"} {
		if status, _ := w.newClient().do(method, path, body, map[string]string{"Authorization": "Bearer " + token}); status != 401 && status != 405 {
			t.Fatalf("bearer token received HTTP %d on %s", status, path)
		}
	}
	for _, role := range []string{"operator", "admin"} {
		w.exec(`UPDATE users SET role=? WHERE id=?`, role, w.userID("admin"))
	}
	needsConfirmation(t, local.must(400, "POST", approvals, body))
	local.must(204, "DELETE", sessionPath, nil)
	local.signIn("admin", adminPassword)
	local.must(201, "POST", approvals, body)
}

// Before an earlier proof counts, VERNIMP asks the directory with its service
// account. The person's groups have to be the same.
func TestLDAPMembershipIsCheckedBeforeASignInCountsAgain(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	d, _ := setUpLDAP(w, w.admin())
	c := w.newClient()
	ldapLogin(c, 200, ldapdouble.Password)
	body := map[string]any{"kind": "standing", "scopeHash": w.standingScopeHash(c, w.certID),
		"certificateId": w.certID, "actions": []string{"renew"}, "expiresInMinutes": 60}
	// A service account that cannot see the groups settles nothing.
	needsConfirmation(t, c.must(400, "POST", approvals, body))
	d.ServiceReadsGroups.Store(true)
	binds := d.Binds.Load()
	grant := id(w, c.must(201, "POST", approvals, body))
	if d.Binds.Load() != binds+1 { // the service account
		t.Fatalf("the directory was asked %d times", d.Binds.Load()-binds)
	}
	if w.count(`SELECT count(*) FROM audit_log WHERE action='approval.created' AND object_id=? AND json_extract(detail,'$.authentication')='ldap'
		AND json_extract(detail,'$.authenticated_at_sign_in')=1`, grant) != 1 {
		t.Fatal("the approval does not say how it was confirmed")
	}
	body["scopeHash"] = w.standingScopeHash(c, w.certID)
	before := w.count(`SELECT count(*) FROM approvals`)
	d.Mapped.Store(false)
	needsConfirmation(t, c.must(400, "POST", approvals, body))
	c.must(403, "POST", approvals, with(body, "password", ldapdouble.Password))
	if w.count(`SELECT count(*) FROM approvals`) != before {
		t.Fatal("a person without a group gave an approval")
	}
	c.must(401, "GET", sessionPath, nil)
}

// A credential or a grant for devices stays when the session is over.
func TestAnOpenSessionEnrollsNoDevices(t *testing.T) {
	w, admin := publicSCEP(t)
	w.exec("UPDATE ca_profiles SET environment='production' WHERE id=?", w.caID)
	scep := admin.must(201, "POST", scepProfiles, publicBody(w, "Production", "manual"))
	protocol := acmeserver.New(w.app.Service.IssuingCA, w.app.Engine, acmeserver.Options{
		Origin: w.srv.URL, Validate: func(context.Context, acmeserver.Profile, acmeserver.Proof) error { return nil }})
	w.app.API.Enrollment, w.app.Service.Enrollment = protocol, protocol
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Example CA", "environment": "production"}))
	activation, _ := approveRootActivation(w, admin, caID, map[string]any{})
	admin.must(200, "POST", issuingCAsPath+"/"+caID+"/activate", activation)
	acme := []map[string]string{{"type": "acme_profile", "id": id(w, admin.must(201, "POST", "/api/v1/acme-profiles", enrollmentProfileInput("Example", caID)))}}
	c := w.admin()
	for action, objects := range map[string]any{"acme_profile_activate": acme, "acme_eab_create": acme, "scep_grant_create": scepGrantObjects(c, scep["id"])} {
		body := map[string]any{"kind": "single_use", "action": action, "objects": objects, "reason": "example"}
		needsConfirmation(t, c.must(400, "POST", approvals, body))
		c.must(201, "POST", approvals, with(body, "password", adminPassword))
		needsConfirmation(t, c.must(400, "POST", approvals, body))
	}
}

// A directory that does not answer says nothing about the password.
func TestADirectoryThatIsDownIsNotAWrongPassword(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	setUpLDAP(w, w.admin())
	c := w.newClient()
	ldapLogin(c, 200, ldapdouble.Password)
	w.askAgain("always")
	issue := map[string]any{"kind": "single_use", "action": "issue", "objects": []map[string]string{{"type": "certificate", "id": w.certID}}}
	if out := c.must(403, "POST", approvals, with(issue, "password", "not the password")); out["error"] != "the password is wrong" {
		t.Fatalf("wrong password: %v", out)
	}
	w.app.API.SignIn.LDAP.Guard = netguard.Guard{} // knows no address of the directory
	if out := c.must(403, "POST", approvals, with(issue, "password", ldapdouble.Password)); out["error"] != authn.ErrDirectoryDown.Error() {
		t.Fatalf("directory down: %v", out)
	}
}

func TestTenantConfirmsOnceForAWhile(t *testing.T) {
	s := newTenantSite(t)
	platform := cellLogin(t, s.a.API.Handler())
	configureAlpha(t, s.world, s.a, platform)
	// The installation decides the longest time. Only its administrators see it.
	owner := s.person("tenant-owner", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	s.want(owner, 403, "GET", platformAgain, nil)
	s.want(owner, 403, "PUT", platformAgain, map[string]any{"value": "session"})
	s.want(platform, 400, "PUT", platformAgain, map[string]any{"value": "1h"})
	s.want(platform, 200, "PUT", platformAgain, map[string]any{"value": "1h", "ownPassword": adminPassword})

	// One proof, two approvals: each one is spent and journaled by itself.
	owner = s.person("tenant-owner-2", map[string]authz.Role{"alpha": authz.Admin, "beta": authz.Operator}, "alpha")
	for range 2 {
		before := len(s.spent("alpha"))
		owner.must(t, 201, "POST", tenantApprovals, s.issueApproval())
		s.joinedProof("alpha", "approval.created", before)
	}
	if now := owner.must(t, 200, "GET", sessionPath, nil)["recentConfirmation"].(map[string]any); now["signIn"] != true {
		t.Fatalf("the console does not know that the sign-in counts: %v", now)
	}

	// A tenant can ask more often than the installation, never less often.
	v := owner.must(t, 200, "GET", confirmAgainPath, nil)
	if v["value"] != "" || v["installation"] != "1h" {
		t.Fatalf("the tenant's setting: %v", v)
	}
	for _, longer := range []string{"8h", "session"} {
		s.want(owner, 400, "PUT", confirmAgainPath, map[string]any{"value": longer, "ownPassword": adminPassword})
	}
	s.want(owner, 200, "PUT", confirmAgainPath, map[string]any{"value": "always"})
	s.want(owner, 400, "POST", tenantApprovals, s.issueApproval())
	s.want(owner, 400, "PUT", confirmAgainPath, map[string]any{"value": ""})
	s.want(owner, 200, "PUT", confirmAgainPath, map[string]any{"value": "", "ownPassword": adminPassword})
	owner.must(t, 201, "POST", tenantApprovals, s.issueApproval())
	// A stricter installation counts in the tenant at once.
	s.want(platform, 200, "PUT", platformAgain, map[string]any{"value": "always"})
	s.want(owner, 400, "POST", tenantApprovals, s.issueApproval())
	if s.count(s.cell("alpha"), `SELECT count(*) FROM audit_log WHERE action='policy.changed' AND object_id='confirm_again'`) != 2 ||
		s.count(s.cell("beta"), `SELECT count(*) FROM audit_log WHERE action='policy.changed'`) != 0 ||
		s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM audit_log WHERE action='policy.changed' AND object_id='confirm_again'`) != 2 {
		t.Fatal("a change is not in the journal of the one whose setting it is")
	}

	// The proof goes with the person, the role in the other tenant decides.
	cellOK(t, store.SetConfirmAgain(s.ctx, s.a.Platform.DB.SQL(), "1h"))
	beta := owner.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	if now := beta.must(t, 200, "GET", sessionPath, nil)["recentConfirmation"]; now != nil {
		t.Fatalf("a proof given as an administrator counts for an operator: %v", now)
	}
}
