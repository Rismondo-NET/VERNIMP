package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
)

// Consent to confirm host adoption with the sign-in is its own choice. It is
// false unless chosen, the order and update choice never implies it, and it
// confirms only the single-use confirm_worker approval for one named host.

const sessionPath = "/api/v1/session"

// choiceLogin signs in with the given sign-in choices and returns the client
// with the session view of the sign-in.
func choiceLogin(w *world, directory bool, choices map[string]any) (*client, map[string]any) {
	w.t.Helper()
	if !w.bootstrapped {
		w.admin()
	}
	c := w.newClient()
	input := map[string]any{"username": "admin", "password": adminPassword}
	if directory {
		input = map[string]any{"source": "ldap", "username": ldapdouble.Login, "password": ldapdouble.Password}
	}
	for k, v := range choices {
		input[k] = v
	}
	out := c.must(200, "POST", sessionPath, input)
	c.csrf, _ = out["csrfToken"].(string)
	return c, out
}

// wantChoices checks the sign-in answer and a fresh GET of the session.
func wantChoices(t *testing.T, c *client, signIn map[string]any, order, renewal, adoption bool) {
	t.Helper()
	for _, view := range []map[string]any{signIn, c.must(200, "GET", sessionPath, nil)} {
		if (view["orderInstallConfirm"] == true) != order || (view["renewalConfirm"] == true) != renewal ||
			(view["hostAdoptionConfirm"] == true) != adoption || view["recentConfirmation"] != nil {
			t.Fatalf("session choices %v, want order=%v renewal=%v adoption=%v and no general confirmation", view, order, renewal, adoption)
		}
		if _, present := view["hostAdoptionConfirm"]; present && !adoption {
			t.Fatalf("hostAdoptionConfirm is reported for a session without the choice: %v", view)
		}
	}
}

func adoptionRequest(host, environment string) map[string]any {
	objects := []map[string]string{{"type": "worker_host", "id": host}}
	if environment != "" {
		objects = append(objects, map[string]string{"type": approval.AdoptionEnvironmentType, "id": environment})
	}
	return map[string]any{"kind": "single_use", "action": approval.ActionConfirmWorker, "confirmWithSession": true, "objects": objects}
}

func pendingUnassigned(t *testing.T, w *world, name string) (*workerdouble.Double, string) {
	t.Helper()
	s := workerServer(t, w)
	d := newWorkerDouble(t, w, s, name)
	d.Source = unassignedSource
	status, err := d.Adopt(w.ctx)
	wantWorkerStatus(t, 202, status, err)
	refillBootstrap(w)
	return d, d.ID
}

// The order and update choice, the old combined flag, no longer confirms host
// adoption; it still confirms orders. Only hostAdoptionConfirm does, and only
// for confirm_worker.
func TestHostAdoptionNeedsItsOwnSignInChoice(t *testing.T) {
	w := unassignedWorld(t)
	d, host := pendingUnassigned(t, w, "session.unassigned.test")
	request := adoptionRequest(host, "staging")

	// No choice at all, and an older client that does not know the field.
	plain, out := choiceLogin(w, false, nil)
	wantChoices(t, plain, out, false, false, false)
	plain.must(403, "POST", approvals, request)

	// The old combined flag: orders yes, host adoption no.
	orders, out := choiceLogin(w, false, map[string]any{"orderInstallConfirm": true})
	wantChoices(t, orders, out, true, false, false)
	orders.must(403, "POST", approvals, request)
	explicitFalse, out := choiceLogin(w, false, map[string]any{"orderInstallConfirm": true, "renewalConfirm": true, "hostAdoptionConfirm": false})
	wantChoices(t, explicitFalse, out, true, true, false)
	explicitFalse.must(403, "POST", approvals, request)
	if w.count(`SELECT COUNT(*) FROM approvals WHERE action=?`, approval.ActionConfirmWorker) != 0 {
		t.Fatal("a session without the host adoption choice created a confirm_worker approval")
	}

	adopt, out := choiceLogin(w, false, map[string]any{"hostAdoptionConfirm": true})
	wantChoices(t, adopt, out, false, false, true)
	// The approval still needs CSRF, exactly one proof, and a valid scope.
	csrf := adopt.csrf
	adopt.csrf = ""
	adopt.must(403, "POST", approvals, request)
	adopt.csrf = csrf
	adopt.must(400, "POST", approvals, with(request, "password", adminPassword))
	adopt.must(400, "POST", approvals, with(request, "reauthId", "conflicting"))
	adopt.must(400, "POST", approvals, adoptionRequest(host, "nowhere"))
	// Another administrator's session without the choice gains nothing.
	w.admin().must(403, "POST", approvals, request)

	// The choice never reaches any other action.
	delivery := adoptionRequest(host, "")
	delivery["action"] = approval.ActionEnableWorkerDelivery
	adopt.must(403, "POST", approvals, delivery)
	// initialize_binding has its own approval path; the generic endpoint
	// refuses it before any proof is looked at.
	initialize := adoptionRequest(host, "")
	initialize["action"] = approval.ActionInitializeBinding
	status, _ := adopt.do("POST", approvals, initialize, nil)
	wantRefusal(t, "initialize_binding with the host adoption choice", status)
	if w.count(`SELECT COUNT(*) FROM approvals`) != 0 {
		t.Fatal("the host adoption choice created an approval for another action")
	}

	w.clk.Advance(12 * time.Minute) // longer than the general confirmation window
	a := adopt.must(201, "POST", approvals, request)
	if w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.created' AND object_id=?
		AND json_extract(detail,'$.authentication')='session_login' AND json_extract(detail,'$.authentication_reused')=1`, id(w, a)) != 1 {
		t.Fatal("missing confirmation audit evidence")
	}
	if adopt.must(200, "GET", sessionPath, nil)["recentConfirmation"] != nil {
		t.Fatal("the host adoption choice opened a general confirmation window")
	}
	// The approval names the staging environment only.
	adopt.must(200, "POST", "/api/v1/hosts/"+host+"/confirm", map[string]string{"fingerprint": d.Fingerprint(), "environment": "staging"})
	h := hostView(t, w, host)
	if h["environment"] != "staging" || h["mode"] != "inspect" || h["state"] != "active" {
		t.Fatalf("session adoption: %v", h)
	}
	// Adoption is Inspect only: delivery stays its own, freshly confirmed action.
	if w.count(`SELECT COUNT(*) FROM approvals WHERE action=?`, approval.ActionEnableWorkerDelivery) != 0 {
		t.Fatal("adoption created a delivery approval")
	}
}

// Old sessions (before the choice existed) and changes to the user end the
// choice; so do sign-out and expiry. A non-administrator cannot hold it.
func TestHostAdoptionChoiceEndsWithTheUserOrSession(t *testing.T) {
	w := unassignedWorld(t)
	_, host := pendingUnassigned(t, w, "ending.unassigned.test")
	request := adoptionRequest(host, "lab")

	// A session that predates the column has host_adoption_confirm=0, whatever
	// else it chose.
	legacy, out := choiceLogin(w, false, map[string]any{"orderInstallConfirm": true, "renewalConfirm": true, "hostAdoptionConfirm": true})
	wantChoices(t, legacy, out, true, true, true)
	w.exec(`UPDATE sessions SET host_adoption_confirm=0`)
	wantChoices(t, legacy, map[string]any{"orderInstallConfirm": true, "renewalConfirm": true}, true, true, false)
	legacy.must(403, "POST", approvals, request)

	// Wrong roles: the choice is ignored, and stays ignored.
	for _, role := range []string{"viewer", "operator"} {
		w.user(role) // creates the account
		limited := w.newClient()
		view := limited.must(200, "POST", sessionPath, map[string]any{"username": role + "-user", "password": userPassword, "hostAdoptionConfirm": true})
		limited.csrf, _ = view["csrfToken"].(string)
		wantChoices(t, limited, view, false, false, false)
		limited.must(403, "POST", approvals, request)
	}

	// A role change, even a demotion and promotion, ends the choice.
	changed, out := choiceLogin(w, false, map[string]any{"hostAdoptionConfirm": true})
	wantChoices(t, changed, out, false, false, true)
	for _, role := range []string{"operator", "admin"} {
		w.exec("UPDATE users SET role=? WHERE id=?", role, w.userID("admin"))
	}
	wantChoices(t, changed, map[string]any{}, false, false, false)
	changed.must(403, "POST", approvals, request)

	// Sign-out ends it; a new plain sign-in does not restore it.
	signedOut, view := choiceLogin(w, false, map[string]any{"hostAdoptionConfirm": true})
	wantChoices(t, signedOut, view, false, false, true)
	signedOut.must(204, "DELETE", sessionPath, nil)
	signedOut.signIn("admin", adminPassword)
	signedOut.must(403, "POST", approvals, request)

	// Idle expiry ends the session and with it the choice.
	idle, view := choiceLogin(w, false, map[string]any{"hostAdoptionConfirm": true})
	wantChoices(t, idle, view, false, false, true)
	w.clk.Advance(31 * time.Minute)
	idle.must(401, "POST", approvals, request)
	if w.count(`SELECT COUNT(*) FROM approvals WHERE action=?`, approval.ActionConfirmWorker) != 0 {
		t.Fatal("an ended choice created a confirm_worker approval")
	}
}

// A directory administrator can make the choice too; it does not bind to the
// directory again and ends with the directory session.
func TestHostAdoptionChoiceForDirectoryAdministrator(t *testing.T) {
	w := unassignedWorld(t)
	ldap, _ := setUpLDAP(w, w.admin())
	_, host := pendingUnassigned(t, w, "directory.unassigned.test")
	request := adoptionRequest(host, "production")

	orders, out := choiceLogin(w, true, map[string]any{"orderInstallConfirm": true})
	wantChoices(t, orders, out, true, false, false)
	orders.must(403, "POST", approvals, request)

	c, out := choiceLogin(w, true, map[string]any{"hostAdoptionConfirm": true})
	wantChoices(t, c, out, false, false, true)
	binds := ldap.Binds.Load()
	c.must(201, "POST", approvals, request)
	if ldap.Binds.Load() != binds {
		t.Fatal("the approval made another directory bind")
	}
	preview := c.must(200, "POST", approvals+"/preview", map[string]any{"action": approval.ActionConfirmWorker, "workerHostId": host, "adoptionEnvironment": "production"})
	if preview["covered"] != true || preview["production"] != true {
		t.Fatalf("preview after the production adoption approval: %v", preview)
	}
	w.clk.Advance(time.Hour)
	c.must(401, "POST", approvals, adoptionRequest(host, "lab"))
}

// The preview answers for every environment an unassigned request can be
// adopted into, and refuses a stale choice once the network is configured.
func TestUnassignedAdoptionPreviewInEveryEnvironment(t *testing.T) {
	w := unassignedWorld(t)
	d, host := pendingUnassigned(t, w, "preview.unassigned.test")
	c, _ := choiceLogin(w, false, map[string]any{"hostAdoptionConfirm": true})
	question := func(env string) map[string]any {
		return map[string]any{"action": approval.ActionConfirmWorker, "workerHostId": host, "adoptionEnvironment": env}
	}
	for _, env := range []string{"lab", "staging", "production"} {
		p := c.must(200, "POST", approvals+"/preview", question(env))
		if p["covered"] != false || p["required"] != "single_use" || (p["production"] == true) != (env == "production") {
			t.Fatalf("%s preview: %v", env, p)
		}
	}
	c.must(400, "POST", approvals+"/preview", question("nowhere"))
	c.must(400, "POST", approvals+"/preview", map[string]any{"action": approval.ActionConfirmWorker, "workerHostId": host})

	c.must(201, "POST", approvals, adoptionRequest(host, "staging"))
	for env, covered := range map[string]bool{"lab": false, "staging": true, "production": false} {
		if p := c.must(200, "POST", approvals+"/preview", question(env)); (p["covered"] == true) != covered {
			t.Fatalf("%s preview after a staging approval: %v", env, p)
		}
	}

	// The address becomes part of a configured network: the chosen
	// environment is stale. The approval does not adopt the host and is not
	// spent.
	w.cfg.DeviceAllowCIDRs = []string{"127.0.0.2/32", unassignedSource + "/32"}
	w.restart()
	c, _ = choiceLogin(w, false, map[string]any{"hostAdoptionConfirm": true})
	c.must(409, "POST", "/api/v1/hosts/"+host+"/confirm", map[string]string{"fingerprint": d.Fingerprint(), "environment": "staging"})
	if w.count(`SELECT COUNT(*) FROM approvals WHERE action=? AND state='active'`, approval.ActionConfirmWorker) != 1 {
		t.Fatal("a stale adoption spent its approval")
	}
	if h := hostView(t, w, host); h["state"] == "active" {
		t.Fatalf("stale adoption admitted the host: %v", h)
	}
}

// The host adoption choice confirms no certificate order and no standing
// grant; the order choice still confirms an order.
func TestHostAdoptionChoiceConfirmsNoCertificateApproval(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	order := map[string]any{"kind": "single_use", "action": "issue",
		"objects": []map[string]string{{"type": "certificate", "id": w.certID}}, "confirmWithSession": true}
	adopt, out := choiceLogin(w, false, map[string]any{"hostAdoptionConfirm": true})
	wantChoices(t, adopt, out, false, false, true)
	adopt.must(403, "POST", approvals, order)
	adopt.must(403, "POST", approvals, map[string]any{"kind": "standing", "scopeHash": w.standingScopeHash(adopt, w.certID),
		"certificateId": w.certID, "actions": []string{"renew"}, "expiresInMinutes": 60, "reason": "test", "confirmWithSession": true})
	if w.count(`SELECT COUNT(*) FROM approvals`) != 0 {
		t.Fatal("the host adoption choice confirmed a certificate approval")
	}
	orders, out := choiceLogin(w, false, map[string]any{"orderInstallConfirm": true})
	wantChoices(t, orders, out, true, false, false)
	orders.must(201, "POST", approvals, order)
}
