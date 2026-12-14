package e2e_test

import (
	"net/url"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// Exercise the complete operator journey. The production flag tests the real
// approval rules. Entra, the DNS challenge service and Pebble are loopback-only.
func TestEntraAdministratorIssuesAndAuthorizesUnattendedRenewal(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	w.ca.DisableARI()
	d := activateDirectory(w)
	path := "/api/v1/certificates/" + w.certID + "/issue"
	viewer, _ := w.directorySignIn(d, entradouble.Viewer)
	viewer.must(200, "GET", "/api/v1/certificates/"+w.certID, nil)
	viewer.must(403, "POST", path, nil)
	admin, user := w.directorySignIn(d, entradouble.Admin)
	inspect := func() {
		t.Helper()
		session := admin.must(200, "GET", "/api/v1/session", nil)
		if session["orderInstallConfirm"] == true || session["renewalConfirm"] == true || session["hostAdoptionConfirm"] == true {
			t.Fatal("the directory sign-in inherited a local login choice")
		}
	}
	inspect()
	w.refusedFor(admin, "POST", path, nil, "single-use")
	preview := admin.must(200, "POST", approvals+"/preview", map[string]any{"action": "issue", "certificateId": w.certID})
	w.expect(preview, "covered", false)
	w.expect(preview, "required", "single_use")
	order := map[string]any{"kind": "single_use", "action": "issue", "objects": preview["named"]}
	viewer.must(403, "POST", approvals+"/reauth", order)
	// Closing an approval through the provider must leave the session usable
	// for a fresh attempt and the order unapproved.
	pending := admin.must(200, "POST", approvals+"/reauth", order)
	state := mustURL(t, pending["url"].(string)).Query().Get("state")
	_, location, _ := admin.navigate("POST", signInCallback, url.Values{"state": {state}, "error": {"access_denied"}})
	cancelled := pending["reauthId"].(string)
	if flowOf(location) != cancelled {
		t.Fatal("cancellation did not return to the pending approval")
	}
	flow := admin.must(200, "GET", "/api/v1/auth/flows/"+cancelled, nil)
	w.expect(flow, "status", "failed")
	w.expect(flow["problem"].(map[string]any), "code", "sign_in_cancelled")
	admin.must(403, "POST", approvals, with(order, "reauthId", cancelled))
	w.refusedFor(admin, "POST", path, nil, "single-use")
	if w.ca.Requests(pebbletest.PathNewOrder) != 0 {
		t.Fatal("an order started before the delegated administrator approved it")
	}
	approve := func(request map[string]any) string {
		t.Helper()
		admin.must(403, "POST", approvals, with(request, "confirmWithSession", true))
		admin.must(400, "POST", approvals, request)
		proof, flow := confirm(w, d, admin, approvals+"/reauth", request, entradouble.Admin)
		w.expect(flow, "status", "confirmed")
		grant := admin.must(201, "POST", approvals, with(request, "reauthId", proof))
		w.expect(grant, "createdBy", user["id"])
		w.expect(admin.must(200, "GET", "/api/v1/auth/flows/"+proof, nil), "status", "used")
		return id(w, grant)
	}
	one := approve(order)
	admin.must(202, "POST", path, nil)
	w.drive()
	w.expect(w.approvals(admin)[one], "state", "used")
	if w.versionCount() != 1 || w.ca.Requests(pebbletest.PathNewOrder) != 1 {
		t.Fatalf("expected one initial order and version\n%s", w.jobs())
	}
	// Even a recent issue confirmation must not authorize a standing grant.
	standing := approve(map[string]any{"kind": "standing", "actions": []string{"renew"},
		"certificateId": w.certID, "scopeHash": w.standingScopeHash(admin, w.certID)})
	inspect()
	admin.must(204, "DELETE", "/api/v1/session", nil)
	at, view := renewalAt(w)
	w.expect(view, "approvalNeededBy", nil)
	w.clk.Set(at)
	scheduleRenewal(w)
	w.drive()
	if w.versionCount() != 2 || w.ca.Requests(pebbletest.PathNewOrder) != 2 || w.hasDeployment() {
		t.Fatalf("expected exactly one unattended renewal and no delivery\n%s", w.jobs())
	}
	if w.count("SELECT COUNT(*) FROM jobs WHERE kind='issue' AND state='succeeded' AND approval_id=?", standing) != 1 {
		t.Fatal("the renewed version did not use the standing permission")
	}
}
