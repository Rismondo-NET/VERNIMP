package e2e_test

import (
	"crypto"
	"encoding/json"
	"encoding/pem"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

func TestPortalRenewHidesCertificatesOutsideCallerTeam(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, requester := w.admin(), w.user("requester")
	other := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Operations"}))
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": other})
	renew := func(id string) map[string]any {
		return requester.must(404, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": id})
	}
	if hidden, missing := renew(w.certID), renew("crt_doesnotexist"); !reflect.DeepEqual(hidden, missing) {
		t.Fatalf("out-of-team and missing certificate responses differ: %v versus %v", hidden, missing)
	}
}

func TestRequesterPortalAccess(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	requester := w.user("requester")
	team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Engineering", "allowedNamePatterns": []string{"lab.example.test", "*.lab.example.test"},
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("requester-user"), "access": "manage"}},
	}))
	cert := "/api/v1/certificates/" + w.certID
	admin.must(204, "PUT", cert+"/owner-team", map[string]any{"teamId": team})
	requester.must(403, "GET", cert, nil)
	requester.must(403, "GET", "/api/v1/consumers", nil)
	requester.must(403, "GET", "/api/v1/team-access", nil)
	requester.must(403, "POST", cert+"/force-renew", nil)
	request := id(w, requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": w.certID}))
	path := "/api/v1/requests/" + request
	requester.must(200, "GET", path, nil)
	requester.must(403, "POST", path+"/approve", nil)
	admin.must(400, "POST", path+"/reject", map[string]any{"reason": " "})
	admin.must(200, "POST", path+"/reject", map[string]any{"reason": "Use the scheduled renewal."})
	got := requester.must(200, "GET", path, nil)
	if got["state"] != "rejected" || got["reason"] != "Use the scheduled renewal." {
		t.Fatalf("requester cannot see the decision: %v", got)
	}
	admin.must(409, "POST", path+"/reject", map[string]any{"reason": "Another decision"})
}

func TestPortalTeamReviewAndRenewal(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	admin := w.admin()
	manager := w.user("scoped")
	requester := w.user("requester")
	team := portalTeam(w, admin)
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": team})
	body := map[string]any{"type": "renew", "certificateId": w.certID}
	own := id(w, admin.must(201, "POST", "/api/v1/requests", body))
	admin.must(403, "POST", "/api/v1/requests/"+own+"/approve", nil)
	request := id(w, requester.must(201, "POST", "/api/v1/requests", body))
	path := "/api/v1/requests/" + request
	w.user("viewer").must(404, "GET", path, nil)
	if got := manager.must(200, "POST", path+"/approve", nil); got["state"] != "approved" {
		t.Fatalf("decision was not recorded: %v", got)
	}
	manager.must(409, "POST", path+"/approve", nil)
	w.drive()
	if got := requester.must(200, "GET", path, nil); got["state"] != "done" || w.versionCount() != 2 {
		t.Fatalf("portal renewal did not use the normal lifecycle: %v, versions %d", got, w.versionCount())
	}
	requester.must(404, "GET", path+"/certificate-chain", nil)
	if w.count("SELECT COUNT(*) FROM audit_log WHERE object_id=? AND action LIKE 'request.%'", request) < 4 {
		t.Fatal("request lifecycle was not audited")
	}
	if w.count(`SELECT COUNT(*) FROM audit_log WHERE object_id=? AND action IN ('request.submitted','request.approved')
		AND json_extract(detail,'$.actingTeamId')=?`, request, team) != 2 {
		t.Fatal("request submission and review must record the team grant they used")
	}
	if w.count(`SELECT COUNT(*) FROM audit_log WHERE object_id=? AND action='request.submitted'
		AND json_extract(detail,'$.actingTeamId') IS NULL`, own) != 1 {
		t.Fatal("a global administrator used an installation-wide role")
	}
}

func TestPortalSubmissionNamePolicyCSRAndCap(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	w.user("scoped")
	requester := w.user("requester")
	team := portalTeam(w, admin)
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": team})
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"portal.lab.example.test"}
	csr, err := pki.NewCSR(key, names)
	if err != nil {
		t.Fatal(err)
	}
	newCert := map[string]any{"type": "new_certificate", "name": "Portal certificate", "teamId": team,
		"caProfileId": w.caID, "environment": "lab", "names": []string{"outside.example.test"}}
	requester.must(400, "POST", "/api/v1/requests", newCert)
	newCert["names"] = names
	requester.must(400, "POST", "/api/v1/requests", newCert)
	newCert["csrPem"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))
	created := requester.must(201, "POST", "/api/v1/requests", newCert)
	if created["csrPem"] != nil || created["state"] != "submitted" {
		t.Fatalf("CSR leaked or submitted state was lost: %v", created)
	}
	if w.count(`SELECT COUNT(*) FROM audit_log WHERE object_id=? AND action='request.submitted'
		AND json_extract(detail,'$.actingTeamId')=?`, id(w, created), team) != 1 {
		t.Fatal("request submission did not record its team grant")
	}
	path := "/api/v1/requests/" + id(w, created)
	for range 19 {
		requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": w.certID})
	}
	requester.must(409, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": w.certID})
	admin.must(200, "POST", path+"/reject", map[string]any{"reason": "Issuance unavailable."})
	requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": w.certID})
}

func TestPortalIssuesAndDownloadsWithRequesterKey(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	w.user("scoped")
	requester := w.user("requester")
	team := portalTeam(w, admin)
	reqID, key := submitPublicCSR(w, requester, team)
	path := "/api/v1/requests/" + reqID
	admin.must(200, "POST", path+"/approve", nil)
	// The first pass admits the request, the second creates the definition.
	// Keep the issuer stopped to check key custody before the first leaf.
	for range 2 {
		if err := w.app.Service.Schedule(w.ctx); err != nil {
			t.Fatal(err)
		}
	}
	pending, err := store.GetCertificateRequest(w.ctx, w.app.DB.SQL(), reqID)
	if err != nil {
		t.Fatal(err)
	}
	before := admin.must(200, "GET", "/api/v1/certificates/"+pending.Input.CertificateID, nil)
	w.expect(before, "currentVersion", float64(0))
	w.expect(before, "keyDeliveryRestricted", true)
	w.drive()
	if got := requester.must(200, "GET", path, nil); got["state"] != "done" || got["canDownload"] != true {
		t.Fatalf("the certificate request did not complete: %v\n%s", got, w.jobs())
	}
	admin.must(404, "GET", path+"/certificate-chain", nil)
	resp, err := requester.http.Get(w.srv.URL + path + "/certificate-chain")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	bundle, err := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || err != nil {
		t.Fatalf("public certificate bundle returned %d: %v", resp.StatusCode, err)
	}
	certs, err := pki.ParseCertificatesPEM(bundle)
	if err != nil || len(certs) < 1 || pki.KeyMatchesCertificate(key, certs[0]) != nil {
		t.Fatal("the issued certificate did not use the requester's key")
	}
	stored, err := store.GetCertificateRequest(w.ctx, w.app.DB.SQL(), reqID)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := store.GetVersion(w.ctx, w.app.DB.SQL(), stored.ResultVersionID)
	if err != nil || issued.KeySecretID != "" {
		t.Fatal("the issuer stored a private key for the CSR")
	}
	// The console must not offer a requester's certificate for its own TLS.
	detail := admin.must(200, "GET", "/api/v1/certificates/"+issued.CertificateID, nil)
	w.expect(detail, "keyDeliveryRestricted", true)
	found := false
	for _, c := range objects(admin.must(200, "GET", "/api/v1/certificates", nil)["certificates"]) {
		if c["id"] == issued.CertificateID {
			w.expect(c, "keyDeliveryRestricted", true)
			found = true
		}
	}
	if !found {
		t.Fatal("issued certificate missing from inventory")
	}
	caPath := "/api/v1/ca-profiles/" + w.caID
	template := id(w, admin.must(201, "POST", caPath+"/templates", map[string]any{
		"name": "Managed TLS", "acmeProfile": "default", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"},
	}))
	version := admin.must(200, "GET", caPath+"/templates/"+template, nil)["versionId"]
	admin.must(400, "POST", caPath+"/template-assignments", map[string]any{
		"certificateIds": []string{issued.CertificateID}, "templateId": template, "templateVersionId": version,
	})
}

func TestPortalIssuesAndRevokesWithVernimpCA(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	manager := w.user("scoped")
	requester := w.user("requester")
	w.caID = id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Portal issuing CA", "environment": "lab", "allowedNamePatterns": []string{"*.lab.example.test"},
	}))
	team := portalTeam(w, admin)
	requestID, key := submitPublicCSR(w, requester, team)
	manager.must(200, "POST", "/api/v1/requests/"+requestID+"/approve", nil)
	w.drive()
	req, err := store.GetCertificateRequest(w.ctx, w.app.DB.SQL(), requestID)
	if err != nil || req.State != "done" || req.ResultVersionID == "" {
		t.Fatalf("Vernimp CA did not finish the portal request: %v\n%s", err, w.jobs())
	}
	version, err := store.GetVersion(w.ctx, w.app.DB.SQL(), req.ResultVersionID)
	if err != nil || version.KeySecretID != "" {
		t.Fatalf("Vernimp CA CSR issuance stored an unexpected key: %v", err)
	}
	parsed, err := pki.ParseCertificatesPEM([]byte(version.LeafPEM))
	if err != nil || len(parsed) != 1 || pki.KeyMatchesCertificate(key, parsed[0]) != nil {
		t.Fatal("Vernimp CA leaf does not use the submitted key")
	}
	revoke := id(w, requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "revoke", "certificateId": req.Input.CertificateID}))
	manager.must(200, "POST", "/api/v1/requests/"+revoke+"/approve", nil)
	w.drive()
	if got := requester.must(200, "GET", "/api/v1/requests/"+revoke, nil); got["state"] != "done" {
		t.Fatalf("revocation did not complete: %v", got)
	}
	if revoked, err := store.IsVersionRevoked(w.ctx, w.app.DB.SQL(), version.ID); err != nil || !revoked {
		t.Fatalf("lifecycle did not record revocation: %v", err)
	}
}

func submitPublicCSR(w *world, requester *client, team string) (string, crypto.Signer) {
	w.t.Helper()
	body, key := portalCSR(w, team)
	return id(w, requester.must(201, "POST", "/api/v1/requests", body)), key
}

func portalCSR(w *world, team string) (map[string]any, crypto.Signer) {
	w.t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		w.t.Fatal(err)
	}
	names := []string{"portal.lab.example.test"}
	csr, err := pki.NewCSR(key, names)
	if err != nil {
		w.t.Fatal(err)
	}
	return map[string]any{
		"type": "new_certificate", "name": "Self-installed certificate", "teamId": team, "caProfileId": w.caID, "environment": "lab", "names": names,
		"csrPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
	}, key
}

func TestPortalSubmissionRequiresTeamGrantAndIdentifiesRequester(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, manager, requester := w.admin(), w.user("scoped"), w.user("requester")
	team := portalTeam(w, admin)
	body, _ := portalCSR(w, team)
	for _, role := range []string{"viewer", "operator"} {
		if got := w.user(role).must(403, "POST", "/api/v1/requests", body); got["code"] != "team_grant_required" {
			t.Fatalf("%s without team grant: %v", role, got)
		}
	}
	request := id(w, requester.must(201, "POST", "/api/v1/requests", body))
	path := "/api/v1/requests/" + request
	person := w.userID("requester-user")
	check := func(granted bool) {
		t.Helper()
		view := manager.must(200, "GET", path, nil)
		if view["requesterId"] != person || view["requesterName"] != "requester-user" || view["requesterHasTeamGrant"] != granted {
			t.Fatalf("reviewer submitter view: %v", view)
		}
	}
	check(true)
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='request.submitted' AND object_id=? AND actor=? AND json_extract(detail,'$.requesterName')=?`,
		request, person, "requester-user"); n != 1 {
		t.Fatalf("expected one submission audit naming the requester, got %d", n)
	}
	admin.must(200, "PUT", "/api/v1/teams/"+team, map[string]any{
		"name": "Engineering", "memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}},
	})
	check(false)
}

func portalTeam(w *world, admin *client) string {
	w.t.Helper()
	return id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Engineering", "allowedNamePatterns": []string{"lab.example.test", "*.lab.example.test"}, "caProfileIds": []string{w.caID},
		"dnsProfileIds": []string{w.dnsID}, "memberSources": []map[string]any{
			{"source": "local", "principal": w.userID("requester-user"), "access": "read"},
			{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"},
		},
	}))
}

func TestPortalProductionNeedsGlobalReviewAndGrant(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true, certEnvironment: "production"})
	admin := w.admin()
	manager := w.user("scoped")
	requester := w.user("requester")
	team := portalTeam(w, admin)
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": team})
	request := id(w, requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": w.certID}))
	path := "/api/v1/requests/" + request
	manager.must(404, "GET", path, nil)
	manager.must(404, "POST", path+"/approve", nil)
	admin.must(403, "POST", path+"/approve", nil)
	if got := requester.must(200, "GET", path, nil); got["state"] != "submitted" || got["production"] != true {
		t.Fatalf("unconfirmed approval changed the request: %v", got)
	}
	admin.must(200, "POST", path+"/approve", map[string]any{"ownPassword": adminPassword})
	r, err := store.GetCertificateRequest(w.ctx, w.app.DB.SQL(), request)
	if err != nil || r.ApprovalID == "" || r.State != store.RequestApproved {
		t.Fatal("expected a production approval and approved request in the same commit")
	}
	if w.count("SELECT COUNT(*) FROM audit_log WHERE action='approval.created' AND object_id=?", r.ApprovalID) != 1 {
		t.Fatal("missing approval audit event")
	}
	admin.must(409, "POST", path+"/approve", map[string]any{"ownPassword": adminPassword})
}

func TestPortalNotificationsUseConfiguredRules(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	admin := w.admin()
	w.user("scoped")
	requester := w.user("requester")
	team := portalTeam(w, admin)
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": team})
	webhook := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	channel := id(w, admin.must(201, "POST", channelPath, webhookInput("Request updates", webhook, "")))
	admin.must(201, "POST", rulePath, map[string]any{"name": "Requests", "delivery": notify.Immediately,
		"events": []string{notify.RequestSubmitted, notify.RequestUpdated}, "channel_ids": []string{channel}})
	request := id(w, requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": w.certID}))
	admin.must(200, "POST", "/api/v1/requests/"+request+"/reject", map[string]any{"reason": "Private review reason"})
	notifyTick(w)
	notifyTick(w)
	notices := webhook.Requests()
	if len(notices) != 2 {
		t.Fatalf("configured request rule received %d notices", len(notices))
	}
	seen := map[string]bool{}
	for _, entry := range notices {
		var message notify.Message
		if err := json.Unmarshal(entry.Body, &message); err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(message.URL, "/#requests") || strings.Contains(string(entry.Body), "Private review reason") {
			t.Fatal("notification did not use the safe portal link and public status")
		}
		seen[message.Event] = true
	}
	if !seen[notify.RequestSubmitted] || !seen[notify.RequestUpdated] {
		t.Fatalf("unexpected events: %v", seen)
	}
}

func TestPortalDirectoryRequesterRoles(t *testing.T) {
	t.Run("Entra group", func(t *testing.T) {
		w := newWorld(t)
		admin := w.admin()
		d := pointAtDirectory(w)
		prepareDirectory(w, admin, d)
		group := "b0000000-0000-4000-8000-000000000001"
		d.Set(entradouble.Faults{Claims: func(claims map[string]any) { claims["groups"] = []string{group} }})
		admin.must(200, "PUT", signInConfig, confirmed(map[string]any{"tenantId": entradouble.Tenant, "clientId": entradouble.Client,
			"roleSources": map[string]any{"appRoles": true, "groupMapping": true,
				"groups": []map[string]string{{"group": group, "displayName": "Requesters", "role": "requester"}}}}))
		if got := testDirectory(w, admin, d, entradouble.Admin); got["status"] != "confirmed" {
			t.Fatalf("Entra setup test: %v", got)
		}
		admin.must(200, "POST", signInCert+"/activate", confirmed(nil))
		d.Set(entradouble.Faults{Claims: func(claims map[string]any) {
			delete(claims, "roles")
			claims["groups"] = []string{group}
		}})
		c, user := w.directorySignIn(d, entradouble.Operator)
		checkPortalOnlyUser(t, c, user)
	})
	t.Run("LDAP group", func(t *testing.T) {
		w := newWorld(t)
		admin := w.admin()
		d := ldapdouble.Start(t, w.clk, ldapdouble.Options{})
		w.app.API.SignIn.LDAP.Guard = netguard.Guard{Resolver: ldapdouble.Resolver{}, LoopbackForTests: true}
		config := ldapInput(d)
		config["directory"].(map[string]any)["groups"] = []map[string]string{{"group": ldapdouble.GroupDN, "displayName": "Requesters", "role": "requester"}}
		settings := admin.must(200, "PUT", ldapPath+"/config", confirmed(config))
		admin.must(200, "POST", ldapPath+"/test", map[string]any{"username": ldapdouble.Login, "password": ldapdouble.Password})
		admin.must(200, "POST", ldapPath+"/activate", confirmed(map[string]any{"version": settings["version"]}))
		c := w.newClient()
		user := ldapLogin(c, 200, ldapdouble.Password)["user"].(map[string]any)
		checkPortalOnlyUser(t, c, user)
	})
}

func checkPortalOnlyUser(t *testing.T, c *client, user map[string]any) {
	t.Helper()
	if user["role"] != "requester" {
		t.Fatalf("sign-in did not resolve Requester: %v", user)
	}
	c.must(200, "GET", "/api/v1/requests", nil)
	c.must(403, "GET", "/api/v1/certificates", nil)
	c.must(403, "GET", "/api/v1/mcp/tokens", nil)
}
