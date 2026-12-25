package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestPortalProductionCSRCommitsCertificateAndGrantTogether(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, manager, requester := w.admin(), w.user("scoped"), w.user("requester")
	w.caID = id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Isolated portal test", "environment": "production", "allowedNamePatterns": []string{"*.lab.example.test"},
	}))
	activation, _ := approveRootActivation(w, admin, w.caID, map[string]any{})
	admin.must(200, "POST", issuingCAsPath+"/"+w.caID+"/activate", activation)
	team := portalTeam(w, admin)
	body, _ := portalCSR(w, team)
	body["environment"] = "production"
	created := requester.must(201, "POST", "/api/v1/requests", body)
	path := "/api/v1/requests/" + id(w, created)
	manager.must(404, "POST", path+"/approve", nil)
	admin.must(403, "POST", path+"/approve", nil)
	if w.count("SELECT COUNT(*) FROM certificates WHERE id=?", created["certificateId"]) != 0 {
		t.Fatal("unconfirmed request created a certificate")
	}
	admin.must(200, "POST", path+"/approve", map[string]any{"ownPassword": adminPassword})
	r, err := store.GetCertificateRequest(w.ctx, w.app.DB.SQL(), id(w, created))
	if err != nil || r.ApprovalID == "" || w.count("SELECT COUNT(*) FROM certificates WHERE id=?", created["certificateId"]) != 1 {
		t.Fatal("approval and certificate were not committed together")
	}
	w.drive()
	if got := requester.must(200, "GET", path, nil); got["state"] != "done" || got["canDownload"] != true {
		t.Fatalf("expected a signed CSR: %v\n%s", got, w.jobs())
	}
	if w.count("SELECT COUNT(*) FROM approvals WHERE id=? AND state='used'", r.ApprovalID) != 1 {
		t.Fatal("production grant was not consumed")
	}
	r, err = store.GetCertificateRequest(w.ctx, w.app.DB.SQL(), r.ID)
	if err != nil || r.ResultVersionID == "" {
		t.Fatal("missing issued version")
	}
	if len(objects(objects(requester.must(200, "GET", "/api/v1/requests/options", nil)["teams"])[0]["revocable"])) == 0 {
		t.Fatal("issued version missing from revocation choices")
	}
	revoke := requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "revoke", "certificateId": r.Input.CertificateID})
	revokePath := "/api/v1/requests/" + id(w, revoke)
	if got := admin.must(200, "GET", revokePath, nil); got["versionId"] != r.ResultVersionID {
		t.Fatal("review must identify the exact version")
	}
	admin.must(200, "POST", revokePath+"/approve", map[string]any{"ownPassword": adminPassword})
	w.drive()
	if got := requester.must(200, "GET", revokePath, nil); got["state"] != "done" {
		t.Fatal("production revoke did not finish")
	}
	if revoked, err := store.IsVersionRevoked(w.ctx, w.app.DB.SQL(), r.ResultVersionID); err != nil || !revoked {
		t.Fatal("the approved version was not revoked")
	}
}

func TestPortalProductionReservationsAreExclusive(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	admin, requester := w.admin(), w.user("requester")
	w.user("scoped")
	team := portalTeam(w, admin)
	path := "/api/v1/certificates/" + w.certID
	admin.must(204, "PUT", path+"/owner-team", map[string]any{"teamId": team})
	submit := func() store.CertificateRequest {
		id := id(w, requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": w.certID}))
		admin.must(200, "POST", "/api/v1/requests/"+id+"/approve", map[string]any{"ownPassword": adminPassword})
		r, err := store.GetCertificateRequest(w.ctx, w.app.DB.SQL(), id)
		if err != nil || r.ApprovalID == "" {
			t.Fatal("missing reservation")
		}
		return r
	}
	first, second := submit(), submit()
	if first.ApprovalID == second.ApprovalID {
		t.Fatal("two requests shared a grant")
	}
	w.refusedFor(admin, "POST", path+"/force-renew", nil, "approval")
	admin.must(200, "POST", "/api/v1/approvals/"+first.ApprovalID+"/revoke", w.approvalRevokeBody(first.ApprovalID))
	free := id(w, w.singleUse(admin, "force_renew", [2]string{"certificate", w.certID}))
	w.drive()
	check := func(r store.CertificateRequest, state string) {
		current, err := store.GetCertificateRequest(w.ctx, w.app.DB.SQL(), r.ID)
		if err != nil || current.State != state {
			t.Fatalf("expected request %s to be %s, got %s (%s)", r.ID, state, current.State, current.Reason)
		}
		if state == "done" && w.count("SELECT COUNT(*) FROM jobs WHERE id=? AND approval_id=?", current.JobID, r.ApprovalID) != 1 {
			t.Fatal("wrong grant spent by portal job")
		}
	}
	check(first, "failed")
	check(second, "done")
	if w.count("SELECT COUNT(*) FROM approvals WHERE id=? AND state='active'", free) != 1 || w.versionCount() != 1 {
		t.Fatal("a request used a different approval or ordered twice")
	}
	stale := submit()
	admin.must(204, "PUT", path+"/owner-team", map[string]any{"teamId": ""})
	w.drive()
	check(stale, "failed")
	if w.count("SELECT COUNT(*) FROM approvals WHERE id=? AND state='revoked'", stale.ApprovalID) != 1 {
		t.Fatal("stale request retained an unused grant")
	}
}

// The CA can stop allowing a name between the decision and the order: the
// requester reads why, nothing is ordered and the grant is closed. A grant that
// a person holds for the same certificate stays usable.
func TestPortalSaysThatTheCANoLongerAllowsTheName(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, requester := w.admin(), w.user("requester")
	w.user("scoped")
	w.caID = id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Isolated portal test", "environment": "production", "allowedNamePatterns": []string{"*.lab.example.test"},
	}))
	activation, _ := approveRootActivation(w, admin, w.caID, map[string]any{})
	admin.must(200, "POST", issuingCAsPath+"/"+w.caID+"/activate", activation)
	body, _ := portalCSR(w, portalTeam(w, admin))
	body["environment"] = "production"
	path := "/api/v1/requests/" + id(w, requester.must(201, "POST", "/api/v1/requests", body))
	admin.must(200, "POST", path+"/approve", map[string]any{"ownPassword": adminPassword})
	allow := func(pattern string) {
		t.Helper()
		if _, err := w.app.DB.SQL().Exec(`UPDATE issuing_ca_profiles SET policy=json_set(policy,'$.allowedNamePatterns',json_array(?)) WHERE ca_profile_id=?`, pattern, w.caID); err != nil {
			t.Fatal(err)
		}
	}
	allow("*.elsewhere.example.test")
	w.drive()
	const reason = "The certificate authority no longer allows a requested name. Ask a reviewer to check the allowed names of this CA."
	if got := requester.must(200, "GET", path, nil); got["state"] != "failed" || got["reason"] != reason {
		t.Fatalf("request = %v", got)
	}
	r, err := store.GetCertificateRequest(w.ctx, w.app.DB.SQL(), strings.TrimPrefix(path, "/api/v1/requests/"))
	if err != nil || r.JobID != "" || w.count("SELECT COUNT(*) FROM approvals WHERE id=? AND state='revoked'", r.ApprovalID) != 1 {
		t.Fatalf("job %q, approval %q, %v", r.JobID, r.ApprovalID, err)
	}

	certificate := "/api/v1/certificates/" + r.Input.CertificateID
	allow("*.lab.example.test")
	grant := id(w, w.singleUse(admin, "issue", [2]string{"certificate", r.Input.CertificateID}))
	used := func() int { return w.count("SELECT COUNT(*) FROM approvals WHERE id=? AND state='used'", grant) }
	allow("*.elsewhere.example.test")
	admin.must(400, "POST", certificate+"/issue", nil)
	if used() != 0 || w.count("SELECT COUNT(*) FROM jobs WHERE kind='issue'") != 0 {
		t.Fatal("a refused order spent the approval or was ordered")
	}
	allow("*.lab.example.test")
	admin.must(202, "POST", certificate+"/issue", nil)
	w.drive()
	if used() != 1 || w.versionCount() != 1 {
		t.Fatalf("the kept approval did not serve the order\n%s", w.jobs())
	}

	// A renewal is refused when it is asked for; a revocation is not about names.
	allow("*.elsewhere.example.test")
	requester.must(400, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": r.Input.CertificateID})
	requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "revoke", "certificateId": r.Input.CertificateID})
}

func managedPortal(w *world) (*client, *client, *client, map[string]any) {
	w.t.Helper()
	w.configure(options{noBinding: true})
	admin, manager, requester := w.admin(), w.user("scoped"), w.user("requester")
	team := portalTeam(w, admin)
	admin.must(204, "PUT", "/api/v1/connection-profiles/"+w.connID+"/available-teams", map[string]any{"teamIds": []string{team}})
	admin.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/owner-team", map[string]any{"teamId": team})
	path := "/api/v1/ca-profiles/" + w.caID + "/templates"
	template := id(w, admin.must(201, "POST", path, map[string]any{
		"name": "Server TLS", "acmeProfile": "default", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"},
	}))
	version := admin.must(200, "GET", path+"/"+template, nil)["versionId"]
	return admin, manager, requester, map[string]any{
		"type": "new_certificate", "name": "Server request", "teamId": team, "caProfileId": w.caID, "environment": "lab",
		"names": []string{"portal.lab.example.test"}, "consumerId": w.consumerID, "templateId": template, "templateVersionId": version,
	}
}

func TestPortalPauseKeepsPendingRequestOpenForRejection(t *testing.T) {
	w := newWorld(t)
	admin, reviewer, requester, body := managedPortal(w)
	path := "/api/v1/requests/" + id(w, requester.must(201, "POST", "/api/v1/requests", body))
	changeOption(admin, "requests", false, 200)
	w.expect(reviewer.must(200, "GET", "/api/v1/requests/options", nil), "disabled", true)
	reviewer.must(403, "POST", path+"/approve", nil)
	pending := reviewer.must(200, "GET", path, nil)
	w.expect(pending, "state", "submitted")
	w.expect(pending, "canReview", true)
	reviewer.must(200, "POST", path+"/reject", map[string]any{"reason": "No longer needed."})
	w.expect(requester.must(200, "GET", path, nil), "state", "rejected")
}

func TestPortalManagedRequestKeepsKeyAndSeparatesDelivery(t *testing.T) {
	w := newWorld(t)
	_, reviewer, requester, body := managedPortal(w)
	options := requester.must(200, "GET", "/api/v1/requests/options", nil)
	team := objects(options["teams"])[0]
	if options["disabled"] != false || len(objects(team["templates"])) == 0 || len(objects(team["consumers"])) != 1 {
		t.Fatal("expected team-scoped templates and consumer")
	}
	requester.must(400, "POST", "/api/v1/requests", with(body, "csrPem", "invalid"))
	requester.must(400, "POST", "/api/v1/requests", with(body, "templateVersionId", "stale"))
	created := requester.must(201, "POST", "/api/v1/requests", body)
	if created["consumerId"] != w.consumerID || created["consumerName"] != "lab fw" || created["state"] != "submitted" || created["templateVersionId"] != body["templateVersionId"] {
		t.Fatal("incorrect managed request details")
	}
	path := "/api/v1/requests/" + id(w, created)
	requester.must(403, "POST", path+"/approve", nil)
	reviewer.must(200, "POST", path+"/approve", nil)
	w.drive()
	got := requester.must(200, "GET", path, nil)
	if got["state"] != "done" || got["canDownload"] != false {
		t.Fatalf("managed issuance did not finish: %v\n%s", got, w.jobs())
	}
	requester.must(404, "GET", path+"/certificate-chain", nil)
	cert := got["certificateId"].(string)
	if len(objects(objects(requester.must(200, "GET", "/api/v1/requests/options", nil)["teams"])[0]["revocable"])) != 0 {
		t.Fatal("external CA certificate offered for local revocation")
	}
	requester.must(400, "POST", "/api/v1/requests", map[string]any{"type": "revoke", "certificateId": cert})
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), cert)
	if err != nil || v.KeySecretID == "" {
		t.Fatal("expected managed key in vault")
	}
	if w.count("SELECT COUNT(*) FROM bindings WHERE certificate_id=?", cert) != 0 {
		t.Fatal("issuance granted implicit pairing")
	}
}

func TestPortalManagedRequestScopeAndPolicy(t *testing.T) {
	w := newWorld(t)
	admin, reviewer, requester, body := managedPortal(w)
	rule := lifecycle.RequestGrant{TeamID: body["teamId"].(string), ConsumerID: w.consumerID, CAProfileID: w.caID, TemplateVersionID: body["templateVersionId"].(string),
		DNSName: "portal.lab.example.test", RequesterID: w.userID("requester-user"), ReviewerID: w.userID("scoped-user")}
	p := lifecycle.RequestPolicy{Preauthorized: []lifecycle.RequestGrant{rule}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	w.app.Service.RequestPolicy = p
	changeOption(admin, "preauthorization", false, 200)
	manual := requester.must(201, "POST", "/api/v1/requests", with(body, "name", "Manual review"))
	if manual["state"] != "submitted" {
		t.Fatal("console restriction did not suspend automatic review")
	}
	changeOption(admin, "preauthorization", true, 200)
	other := requester.must(201, "POST", "/api/v1/requests", with(body, "names", []string{"other.lab.example.test"}))
	if other["state"] != "submitted" {
		t.Fatal("rule covered an unrelated name")
	}
	allowed := requester.must(201, "POST", "/api/v1/requests", body)
	if allowed["state"] != "approved" || allowed["preauthorized"] != true {
		t.Fatal("exact template and name not covered")
	}
	w.drive()
	if got := requester.must(200, "GET", "/api/v1/requests/"+id(w, allowed), nil); got["state"] != "done" || got["canDownload"] != false {
		t.Fatal("preauthorized issuance did not finish")
	}
	held := requester.must(201, "POST", "/api/v1/requests", with(body, "name", "Changed scope"))
	w.app.Service.RequestPolicy = lifecycle.RequestPolicy{Disabled: true}
	requester.must(403, "POST", "/api/v1/requests", body)
	w.drive()
	if got := requester.must(200, "GET", "/api/v1/requests/"+id(w, held), nil); got["state"] != "failed" {
		t.Fatal("disabled policy was not rechecked before issuance")
	}
	w.app.Service.RequestPolicy = lifecycle.RequestPolicy{}
	admin.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/owner-team", map[string]any{"teamId": ""})
	reviewer.must(403, "POST", "/api/v1/requests/"+id(w, other)+"/approve", nil)
}
