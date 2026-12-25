package e2e_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestScopedCertificateAndConsumerVisibility(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	admin := w.admin()
	alice := w.user("scoped")
	own := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Engineering", "allowedNamePatterns": []string{"*.lab.example.test"},
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}},
		"caProfileIds":  []string{w.caID}, "dnsProfileIds": []string{w.dnsID},
		"connectionProfileIds": []string{w.connID},
	}))
	other := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Operations"}))
	admin.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/owner-team", map[string]any{"teamId": own})
	draft := func(label, dnsName, team string) map[string]any {
		return map[string]any{"name": label, "names": []string{dnsName}, "caProfileId": w.caID,
			"dnsProfileId": w.dnsID, "environment": "lab", "ownerTeamId": team}
	}
	otherCert := id(w, admin.must(201, "POST", "/api/v1/certificates", draft("Other certificate", "other.lab.example.test", other)))
	ownCert := id(w, alice.must(201, "POST", "/api/v1/certificates", draft("Own certificate", "own.lab.example.test", own)))
	alice.must(400, "POST", "/api/v1/certificates", draft("Outside policy", "outside.example.test", own))
	alice.must(403, "POST", "/api/v1/certificates", draft("Wrong team", "wrong.lab.example.test", other))
	alice.must(403, "POST", "/api/v1/certificates", draft("Unowned", "unowned.lab.example.test", ""))
	alice.must(200, "GET", "/api/v1/certificates/"+ownCert, nil)
	alice.must(404, "GET", "/api/v1/certificates/"+otherCert, nil)
	alice.must(404, "GET", "/api/v1/certificates/"+w.certID, nil)
	for _, certificate := range []string{w.certID, otherCert} {
		path := "/api/v1/certificates/" + certificate
		alice.must(404, "GET", path+"/dns-plan", nil)
		alice.must(404, "POST", "/api/v1/approvals/preview", map[string]any{"action": "issue", "certificateId": certificate})
		alice.must(404, "POST", path+"/dns-plan/caa", nil)
		alice.must(404, "POST", path+"/issue", nil)
		alice.must(404, "POST", path+"/force-renew", nil)
		alice.must(404, "PUT", path+"/paused", map[string]any{"paused": true})
		alice.must(404, "PUT", path+"/renewal-timing", map[string]any{"renewBeforeDays": 20, "currentRenewBeforeDays": 0})
		alice.must(404, "PUT", path+"/name", map[string]any{"name": "Renamed by another team", "currentName": "Other certificate"})
	}
	alice.must(200, "GET", "/api/v1/certificates/"+ownCert+"/dns-plan", nil)
	alice.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "issue", "certificateId": ownCert})
	alice.must(403, "POST", "/api/v1/approvals/preview", map[string]any{"action": "pin_change", "connectionProfileId": w.connID})
	alice.must(204, "PUT", "/api/v1/certificates/"+ownCert+"/paused", map[string]any{"paused": true})
	alice.must(204, "PUT", "/api/v1/certificates/"+ownCert+"/paused", map[string]any{"paused": false})
	alice.must(204, "PUT", "/api/v1/certificates/"+ownCert+"/renewal-timing", map[string]any{"renewBeforeDays": 20, "currentRenewBeforeDays": 0})
	w.expect(alice.must(200, "GET", "/api/v1/certificates/"+ownCert, nil), "renewBeforeDays", 20.0)
	alice.must(204, "PUT", "/api/v1/certificates/"+ownCert+"/name", map[string]any{"name": "Own renamed", "currentName": "Own certificate"})
	w.expect(alice.must(200, "GET", "/api/v1/certificates/"+ownCert, nil), "name", "Own renamed")
	job := alice.must(202, "POST", "/api/v1/certificates/"+ownCert+"/issue", nil)
	alice.must(200, "GET", "/api/v1/jobs/"+job["jobId"].(string), nil)
	got := objects(alice.must(200, "GET", "/api/v1/certificates", nil)["certificates"])
	if len(got) != 1 || got[0]["id"] != ownCert {
		t.Fatalf("scope leaked in certificate list: %v", got)
	}
	alice.must(200, "GET", "/api/v1/consumers/"+w.consumerID, nil)
	alice.must(403, "PUT", "/api/v1/consumers/"+w.consumerID+"/owner-team", map[string]any{"teamId": other})
	alice.must(403, "GET", "/api/v1/connection-profiles", nil)
	alice.must(403, "GET", "/api/v1/teams", nil)
	grants := objects(alice.must(200, "GET", "/api/v1/team-access", nil)["teams"])
	if len(grants) != 1 || grants[0]["id"] != own {
		t.Fatalf("scope leaked in team access: %v", grants)
	}
	makeConnection := func(name string, port int) string {
		return id(w, admin.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
			"name": name, "adapter": fortios.Type, "host": w.dev.Host, "port": port, "environment": "lab",
			"token": w.dev.Token, "pins": []string{w.dev.FactoryPin()}, "allowLoopback": true,
		}))
	}
	otherConnection := makeConnection("Other team connection", w.dev.ServicePort)
	unlisted := makeConnection("Unlisted connection", 65535)
	admin.must(204, "PUT", "/api/v1/connection-profiles/"+otherConnection+"/available-teams", map[string]any{"teamIds": []string{other}})
	for _, tt := range []struct {
		name, connection, team string
		status                 int
	}{
		{"Allowed connection", w.connID, own, 201},
		{"Other team connection", otherConnection, own, 403},
		{"Unlisted connection", unlisted, own, 403},
		{"Allowed connection in wrong team", w.connID, other, 403},
	} {
		alice.must(tt.status, "POST", "/api/v1/consumers", map[string]any{"name": tt.name, "adapter": fortios.Type,
			"ownerTeamId": tt.team, "connectionProfileId": tt.connection})
	}
	mismatch := alice.must(400, "POST", "/api/v1/consumers", map[string]any{"name": "Wrong environment", "adapter": fortios.Type,
		"environment": "staging", "ownerTeamId": own, "connectionProfileId": w.connID})
	w.expect(mismatch["cause"].(map[string]any), "code", "consumer_environment_mismatch")
	for _, connection := range []string{w.connID, otherConnection, unlisted} {
		path := "/api/v1/connection-profiles/" + connection
		alice.must(403, "PATCH", path, map[string]any{"name": "Renamed by scoped manager"})
		alice.must(403, "DELETE", path, map[string]any{"confirmName": "Unlisted connection"})
	}
	alice.must(403, "POST", "/api/v1/connection-profiles", map[string]any{})
	alice.must(403, "PUT", "/api/v1/connection-profiles/"+w.connID+"/available-teams", map[string]any{"teamIds": []string{own}})
	alice.must(403, "GET", "/api/v1/connection-profiles/"+w.connID+"/pins", nil)
	connections := objects(grants[0]["connections"])
	if len(connections) != 1 || connections[0]["id"] != w.connID || len(connections[0]) != 5 {
		t.Fatalf("unexpected connection metadata: %v", connections)
	}
	rows, _, err := w.app.Service.Audit.Recent(t.Context(), 200)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rows, func(row audit.Row) bool {
		return row.ObjectID == ownCert && row.Action == "certificate.created" && row.Detail["actingTeamId"] == own
	}) {
		t.Fatal("the scoped certificate creation did not record its acting team")
	}
	admin.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/owner-team", map[string]any{"teamId": ""})
	alice.must(404, "GET", "/api/v1/consumers/"+w.consumerID, nil)
}

func TestScopedADCSProfileAndRequestVisibility(t *testing.T) {
	w := newWorld(t)
	_, _, peer, settings, _ := adcsFixture(w)
	admin, manager := w.admin(), w.user("scoped")
	allowedName := settings["name"]
	allowed := id(w, admin.must(201, "POST", adcsPath, settings))
	settings["name"] = "Other team AD CS"
	foreign := id(w, admin.must(201, "POST", adcsPath, settings))
	team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "AD CS team", "allowedNamePatterns": []string{"*.svc.lab.test"}, "caProfileIds": []string{allowed},
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}},
	}))
	other := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Other AD CS team", "caProfileIds": []string{foreign}}))
	manager.must(403, "GET", "/api/v1/ca-profiles", nil)
	manager.must(403, "POST", adcsPath, settings)
	for _, profile := range []string{allowed, foreign} {
		manager.must(403, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", settings)
	}
	profiles := objects(objects(manager.must(200, "GET", "/api/v1/team-access", nil)["teams"])[0]["caProfiles"])
	if len(profiles) != 1 || profiles[0]["id"] != allowed || profiles[0]["name"] != allowedName || profiles[0]["source"] != store.CASourceADCS || len(profiles[0]) != 3 {
		t.Fatalf("expected the available AD CS profile summary, got %v", profiles)
	}
	portalTeams := objects(manager.must(200, "GET", "/api/v1/requests/options", nil)["teams"])
	if len(portalTeams) != 1 || portalTeams[0]["id"] != team || len(objects(portalTeams[0]["caProfiles"])) != 0 {
		t.Fatalf("AD CS was offered for a requester-supplied CSR: %v", portalTeams)
	}
	out := manager.must(400, "POST", "/api/v1/requests", map[string]any{
		"type": store.RequestNew, "teamId": team, "names": []string{"portal.svc.lab.test"}, "environment": "lab", "caProfileId": allowed,
	})
	if !strings.Contains(out["error"].(string), "does not accept a requester-supplied CSR") {
		t.Fatalf("expected refusal before reading the CSR, got %v", out)
	}
	newCert := func(user *client, name, profile, owner string) string {
		t.Helper()
		return id(w, user.must(201, "POST", "/api/v1/certificates", map[string]any{
			"name": name, "names": []string{name}, "caProfileId": profile, "ownerTeamId": owner, "keyPolicy": "ecdsa-p256",
		}))
	}
	for i, tc := range []struct {
		name, profile, owner string
		creator              *client
	}{
		{"own.svc.lab.test", allowed, team, manager},
		{"foreign.svc.lab.test", foreign, other, admin},
		{"unowned.svc.lab.test", allowed, "", admin},
	} {
		cert := newCert(tc.creator, tc.name, tc.profile, tc.owner)
		path := "/api/v1/certificates/" + cert
		job := admin.must(202, "POST", path+"/issue", nil)["jobId"].(string)
		lease := adcsLease(w, peer, workerchan.SubmitCSR)
		requestID := int32(70 + i)
		adcsReport(w, peer, lease, workerchan.EnrollmentResult{State: "pending", RequestID: requestID})
		w.clk.Advance(5 * time.Second)
		adcsTick(w)
		statusCode := 404
		if tc.owner == team {
			statusCode = 200
			request := manager.must(200, "GET", path, nil)["adcsRequest"].(map[string]any)
			w.expect(request, "jobId", job)
			w.expect(request, "requestId", float64(requestID))
		} else {
			manager.must(404, "GET", path, nil)
		}
		manager.must(statusCode, "GET", "/api/v1/jobs/"+job, nil)
		manager.must(statusCode, "POST", "/api/v1/approvals/preview", map[string]any{"action": approval.ActionIssue, "certificateId": cert})
		manager.must(403, "POST", "/api/v1/approvals/preview", map[string]any{"action": approval.ActionADCSResubmit, "jobId": job})
		manager.must(403, "POST", "/api/v1/jobs/"+job+"/adcs-recovery", map[string]any{"decision": "read_back", "requestId": requestID})
	}
	if report := objects(manager.must(200, "GET", "/api/v1/reports/certificates", nil)["certificates"]); len(report) != 1 || report[0]["name"] != "own.svc.lab.test" {
		t.Fatalf("AD CS inventory contained hidden certificates: %v", report)
	}
}

// TestScopedGlobalRouteRefusals walks the route inventory as a team manager.
// The explicitly scoped routes are exercised with real owner references in
// the other team tests. A new global route must refuse a scoped account.
func TestScopedGlobalRouteRefusals(t *testing.T) {
	w := newWorld(t)
	user := w.user("scoped")
	w.admin().must(201, "POST", "/api/v1/teams", map[string]any{"name": "Operations",
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}},
	})
	scoped := []string{
		"GET /api/v1/auth/flows/{id}",
		"GET /api/v1/certificates", "POST /api/v1/certificates", "GET /api/v1/certificates/{id}",
		"GET /api/v1/certificates/{id}/dns-plan", "POST /api/v1/certificates/{id}/issue",
		"POST /api/v1/certificates/{id}/dns-plan/caa",
		"POST /api/v1/certificates/{id}/force-renew", "PUT /api/v1/certificates/{id}/paused",
		"PUT /api/v1/certificates/{id}/name", "PUT /api/v1/certificates/{id}/renewal-timing",
		"GET /api/v1/consumers", "POST /api/v1/consumers", "GET /api/v1/consumers/{id}",
		"PUT /api/v1/consumers/{id}/paused", "POST /api/v1/consumers/{id}/bindings",
		"PUT /api/v1/consumers/{id}/bindings/{bindingId}/endpoints",
		"DELETE /api/v1/consumers/{id}/bindings/{bindingId}", "POST /api/v1/consumers/{id}/bindings/{bindingId}/probe",
		"POST /api/v1/consumers/{id}/preview", "POST /api/v1/consumers/{id}/import",
		"POST /api/v1/consumers/{id}/deploy", "POST /api/v1/consumers/{id}/redeploy", "POST /api/v1/consumers/{id}/rollback",
		"GET /api/v1/deployments", "GET /api/v1/deployments/{id}", "POST /api/v1/deployments/{id}/retry", "POST /api/v1/deployments/{id}/rollback",
		"GET /api/v1/adapters", "GET /api/v1/hosts", "GET /api/v1/jobs", "GET /api/v1/jobs/{id}", "POST /api/v1/jobs/{id}/retry", "POST /api/v1/jobs/{id}/run-now", "POST /api/v1/repairs",
		"POST /api/v1/jobs/{id}/close", "POST /api/v1/jobs/{id}/close/review",
		"GET /api/v1/blackouts", "GET /api/v1/incidents", "GET /api/v1/repairs", "GET /api/v1/systems", "GET /api/v1/systems/{id}",
		"GET /api/v1/alerts", "POST /api/v1/alerts/clear", "GET /api/v1/approvals", "POST /api/v1/approvals/preview", "GET /api/v1/reports/certificates", "GET /api/v1/reports/expiry.ics",
		"GET /api/v1/mcp/tokens", "POST /api/v1/mcp/tokens", "POST /api/v1/mcp/tokens/reauth", "DELETE /api/v1/mcp/tokens/{id}", "POST /api/v1/mcp/tokens/{id}/delete",
		"GET /api/v1/system-setups", "POST /api/v1/system-setups", "POST /api/v1/system-setups/check", "GET /api/v1/system-setups/{id}",
		"PUT /api/v1/system-setups/{id}", "DELETE /api/v1/system-setups/{id}", "POST /api/v1/system-setups/{id}/continue",
	}
	for _, route := range httpapi.Routes() {
		key := route.Method + " " + route.Path
		if strings.HasPrefix(route.Path, "/worker/") || minimumRole[key] == "requester" || slices.Contains(anyone, key) || slices.Contains(scoped, key) {
			continue
		}
		path := strings.NewReplacer("{id}", "other", "{bindingId}", "unowned", "{file}", "1.crl").Replace(route.Path)
		if minimumRole[key] == "platform-admin" || minimumRole[key] == "tenant-mode" {
			user.must(404, route.Method, path, nil) // not mounted in combined mode
		} else {
			user.must(403, route.Method, path, nil)
		}
	}
}

func TestScopedMCPTokenIntersectsCurrentTeamGrants(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	user := w.user("scoped")
	member := map[string]any{"source": "local", "principal": w.userID("scoped-user"), "access": "read"}
	first := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Engineering", "memberSources": []map[string]any{member},
	}))
	second := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Operations"}))
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": first})
	setMCP(admin, true)
	token, _ := createMCPToken(t, user, map[string]any{})
	out, failed := mcpTool(t, w.newClient(), token, "list_certificates", map[string]any{})
	certs := objects(out["certificates"])
	if failed || len(certs) != 1 || certs[0]["id"] != w.certID {
		t.Fatalf("the original scope did not read its certificate: %v", out)
	}
	admin.must(200, "PUT", "/api/v1/teams/"+first, map[string]any{"name": "Engineering"})
	admin.must(200, "PUT", "/api/v1/teams/"+second, map[string]any{
		"name": "Operations", "memberSources": []map[string]any{member},
	})
	user.must(404, "GET", "/api/v1/certificates/"+w.certID, nil)
	call := mcpRPC("tools/call", "scope", map[string]any{"name": "list_certificates", "arguments": map[string]any{}})
	if status, _, _ := mcpRequest(t, w.newClient(), "POST", token, call, nil); status != 403 {
		t.Fatalf("removed team grant: got %d, want 403", status)
	}
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": second})
	user.must(200, "GET", "/api/v1/certificates/"+w.certID, nil)
	if status, _, _ := mcpRequest(t, w.newClient(), "POST", token, call, nil); status != 403 {
		t.Fatalf("new team grant exceeded original token scope: got %d, want 403", status)
	}
}

func TestScopedMCPRemovedMemberCannotSpendApproval(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, user := w.admin(), w.user("scoped")
	team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
		"name":          "Engineering",
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}},
	}))
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": team})
	setMCP(admin, true)
	token, _ := createMCPToken(t, user, map[string]any{})
	w.singleUse(admin, "force_renew", [2]string{"certificate", w.certID})
	admin.must(200, "PUT", "/api/v1/teams/"+team, map[string]any{"name": "Engineering"})
	call := mcpRPC("tools/call", "renew", map[string]any{"name": "renew_certificate", "arguments": map[string]any{"certificateId": w.certID}})
	if status, _, _ := mcpRequest(t, w.newClient(), "POST", token, call, nil); status != 403 {
		t.Fatalf("removed Manage member: got %d, want 403", status)
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.used' AND actor=?`, w.userID("scoped-user")); n != 0 {
		t.Fatalf("removed member spent %d approvals", n)
	}
}

func TestScopedMCPTokenIntersectsTeamAccessLevel(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, user := w.admin(), w.user("scoped")
	member := map[string]any{"source": "local", "principal": w.userID("scoped-user"), "access": "read"}
	body := map[string]any{"name": "Engineering", "memberSources": []map[string]any{member}}
	team := id(w, admin.must(201, "POST", "/api/v1/teams", body))
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": team})
	setMCP(admin, true)
	checkReadOnly := func(token string) {
		t.Helper()
		if out, failed := mcpTool(t, w.newClient(), token, "list_certificates", map[string]any{}); failed || len(objects(out["certificates"])) != 1 {
			t.Fatalf("the token lost its Read grant: %v", out)
		}
		if out, failed := mcpTool(t, w.newClient(), token, "renew_certificate", map[string]any{"certificateId": w.certID}); !failed || out["code"] != "role_forbidden" {
			t.Fatalf("the token exceeded its effective Read grant: %v", out)
		}
	}
	readToken, _ := createMCPToken(t, user, map[string]any{})
	member["access"] = "manage"
	admin.must(200, "PUT", "/api/v1/teams/"+team, body)
	checkReadOnly(readToken)
	manageToken, _ := createMCPToken(t, user, map[string]any{})
	member["access"] = "read"
	admin.must(200, "PUT", "/api/v1/teams/"+team, body)
	checkReadOnly(manageToken)
}

func TestCertificateDestinationsIncludeOnlyCurrentPairings(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	admin := w.admin()
	path := "/api/v1/certificates/" + w.certID
	if _, extra := admin.must(200, "GET", path, nil)["destinations"]; extra {
		t.Fatal("default payload expanded")
	}
	id1 := w.bindingID
	other := w.mustCert("other certificate", []string{"other.lab.example.test"}, w.dnsID)
	w.certID = other
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "other.lab.example.test"}})
	items := objects(admin.must(200, "GET", path+"?include=destinations", nil)["destinations"])
	if len(items) != 1 || items[0]["id"] != w.consumerID || items[0]["connectionProfileId"] != w.connID {
		t.Fatal("missing visible consumer")
	}
	rows := objects(items[0]["bindings"])
	if len(rows) != 1 || rows[0]["id"] != id1 || rows[0]["deployment"] == nil {
		t.Fatal("incorrect binding scope or missing delivery")
	}
	items = objects(admin.must(200, "GET", "/api/v1/certificates/"+other+"?include=destinations", nil)["destinations"])
	if len(items) != 1 {
		t.Fatal("consumer without deliveries omitted")
	}
	rows = objects(items[0]["bindings"])
	if len(rows) != 1 || rows[0]["certificateId"] != other || rows[0]["deployment"] != nil {
		t.Fatal("unissued certificate inherited a delivery")
	}
}

func TestScopedOrderRefusesDeliveryOutsideTeam(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	admin := w.admin()
	// Both consumers use the same connection. Granting access to it must
	// not make the other team's bindings visible on the certificate.
	first := w.consumerID
	w.consumerID = id(w, admin.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "second consumer", "adapter": fortios.Type, "environment": "lab", "connectionProfileId": w.connID,
	}))
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "other.lab.example.test"}})
	second := w.consumerID
	w.consumerID = first
	manager := w.user("scoped")
	team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Engineering", "memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}},
		"connectionProfileIds": []string{w.connID},
	}))
	cert := "/api/v1/certificates/" + w.certID
	manager.must(404, "GET", cert+"?include=destinations", nil)
	admin.must(204, "PUT", cert+"/owner-team", map[string]any{"teamId": team})
	if got := objects(manager.must(200, "GET", cert+"?include=destinations", nil)["destinations"]); len(got) != 0 {
		t.Fatal("hidden consumer exposed")
	}
	list := func(query string) map[string]any {
		t.Helper()
		return objects(manager.must(200, "GET", "/api/v1/certificates"+query, nil)["certificates"])[0]
	}
	if _, found := list("")["bindingIds"]; found {
		t.Fatal("binding IDs included without a request")
	}
	if ids, ok := list("?include=binding_ids")["bindingIds"].([]any); !ok || len(ids) != 0 {
		t.Fatal("expected an empty list with no visible consumers")
	}
	manager.must(403, "POST", cert+"/issue", nil)
	manager.must(403, "POST", cert+"/force-renew", nil)
	admin.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/owner-team", map[string]any{"teamId": team})
	visible := objects(manager.must(200, "GET", cert+"?include=destinations", nil)["destinations"])
	conn, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), w.connID)
	if err != nil {
		t.Fatal(err)
	}
	if len(visible) != 1 || visible[0]["id"] != first || visible[0]["connection"] != conn.Name {
		t.Fatal("expected only the team's own consumer with the allowed connection name")
	}
	if ids, ok := list("?include=binding_ids")["bindingIds"].([]any); !ok || len(ids) != 1 || ids[0] != objects(visible[0]["bindings"])[0]["id"] {
		t.Fatal("expected only the current binding for the visible consumer")
	}
	// Ownership can change after the list read, before the binding query.
	admin.must(204, "PUT", cert+"/owner-team", map[string]any{"teamId": ""})
	ctx := authz.WithReadScope(w.ctx, authz.Scope{Teams: []store.TeamGrant{{TeamID: team, Access: authz.TeamManage}}})
	var ids []string
	if counts, err := reports.CountBindings(ctx, w.app.DB.SQL(), w.certID, "", &ids, w.app.Service.Adapters); err != nil || len(ids) != 0 || counts.Total != 0 {
		t.Fatalf("lost certificate ownership should hide all bindings: %d, %v", counts.Total, err)
	}
	admin.must(204, "PUT", cert+"/owner-team", map[string]any{"teamId": team})
	if _, exposed := visible[0]["connectionProfileId"]; exposed {
		t.Fatal("unredacted connection ID")
	}
	manager.must(403, "POST", cert+"/issue", nil)
	admin.must(204, "PUT", "/api/v1/consumers/"+second+"/owner-team", map[string]any{"teamId": team})
	manager.must(202, "POST", cert+"/issue", nil)
}

func TestScopedBindingDeliveryAndJobMatrix(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	admin := w.admin()
	manager := w.user("scoped")
	team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Engineering", "memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}},
		"connectionProfileIds": []string{w.connID},
	}))
	other := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Operations"}))
	cert := "/api/v1/certificates/" + w.certID
	consumer := "/api/v1/consumers/" + w.consumerID
	binding := consumer + "/bindings/" + w.bindingID
	delivery := w.deployment()
	deployment := "/api/v1/deployments/" + delivery["id"].(string)
	job := "/api/v1/jobs/" + delivery["jobId"].(string)
	for _, owner := range []string{"", other, team} {
		for _, path := range []string{cert, consumer} {
			admin.must(204, "PUT", path+"/owner-team", map[string]any{"teamId": owner})
		}
		wantRead := 404
		if owner == team {
			wantRead = 200
		}
		for _, path := range []string{cert, consumer, deployment, job} {
			manager.must(wantRead, "GET", path, nil)
		}
		listed := objects(manager.must(200, "GET", "/api/v1/deployments", nil)["deployments"])
		if visible := slices.ContainsFunc(listed, func(item map[string]any) bool { return item["id"] == delivery["id"] }); visible != (owner == team) {
			t.Fatalf("deployment list exposed the wrong owner: %v", listed)
		}
		for _, route := range []struct {
			method string
			path   string
			body   any
			own    int
		}{
			{"PUT", consumer + "/paused", map[string]any{"paused": true}, 204},
			{"POST", consumer + "/bindings", map[string]any{"certificateId": w.certID, "kind": fortios.KindAdminServerCert}, 400},
			{"PUT", binding + "/endpoints", map[string]any{"endpoints": []any{}}, 400},
			{"POST", binding + "/probe", nil, 200},
			{"POST", consumer + "/preview", map[string]any{"bindingId": w.bindingID}, 200},
			{"POST", consumer + "/deploy", map[string]any{"bindingId": w.bindingID}, 202},
			{"POST", consumer + "/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1}, 202},
			{"POST", consumer + "/import", map[string]any{"certificateId": w.certID, "versionNumber": 1}, 202},
			{"POST", deployment + "/retry", nil, 409},
			{"POST", job + "/retry", nil, 409},
		} {
			want := 404
			if owner == team {
				want = route.own
			}
			manager.must(want, route.method, route.path, route.body)
		}
		if owner != team {
			manager.must(404, "POST", consumer+"/rollback", map[string]any{"bindingId": w.bindingID})
			manager.must(404, "POST", deployment+"/rollback", nil)
			manager.must(404, "DELETE", binding, nil)
		}
	}
}

func TestScopedReadMemberCannotDeployOrChangeDelivery_R4(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	admin, reader := w.admin(), w.user("scoped")
	team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Engineering", "memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "read"}},
		"connectionProfileIds": []string{w.connID},
	}))
	consumer := "/api/v1/consumers/" + w.consumerID
	for _, path := range []string{"/api/v1/certificates/" + w.certID, consumer} {
		admin.must(204, "PUT", path+"/owner-team", map[string]any{"teamId": team})
	}
	delivery := w.deployment()
	deployment := "/api/v1/deployments/" + delivery["id"].(string)
	job := "/api/v1/jobs/" + delivery["jobId"].(string)
	for _, path := range []string{consumer, deployment, job} {
		reader.must(200, "GET", path, nil)
	}
	binding := map[string]any{"bindingId": w.bindingID}
	for _, route := range []struct {
		name, path string
		body       any
	}{
		{"preview", consumer + "/preview", binding},
		{"deploy", consumer + "/deploy", binding},
		{"redeploy", consumer + "/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1}},
		{"import", consumer + "/import", map[string]any{"certificateId": w.certID, "versionNumber": 1}},
		{"retry_delivery", deployment + "/retry", nil},
		{"retry_job", job + "/retry", nil},
		{"rollback_binding", consumer + "/rollback", binding},
		{"rollback_delivery", deployment + "/rollback", nil},
	} {
		t.Run(route.name, func(t *testing.T) {
			if status, out := reader.do("POST", route.path, route.body, nil); status != 403 {
				t.Fatalf("a Read grant must refuse %s: got %d %v", route.path, status, out)
			}
		})
	}
}

func TestScopedMCPPartialRemovalKeepsReadWithoutSpendingApproval(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, user := w.admin(), w.user("scoped")
	engineering := scopedReviewTeam(w, admin, "Engineering", false)
	operations := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Operations", "memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "read"}},
	}))
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": engineering})
	other := id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "Operations certificate", "names": []string{"ops.lab.example.test"}, "ownerTeamId": operations,
		"caProfileId": w.caID, "dnsProfileIds": []string{w.dnsID}, "environment": "lab",
	}))
	setMCP(admin, true)
	token, _ := createMCPToken(t, user, map[string]any{})
	grant := id(w, w.singleUse(admin, "force_renew", [2]string{"certificate", w.certID}))
	admin.must(200, "PUT", "/api/v1/teams/"+engineering, map[string]any{"name": "Engineering"})
	out, failed := mcpTool(t, w.newClient(), token, "renew_certificate", map[string]any{"certificateId": w.certID})
	if !failed || out["code"] != "role_forbidden" {
		t.Fatalf("token retained withdrawn Manage access: %v", out)
	}
	out, failed = mcpTool(t, w.newClient(), token, "list_certificates", map[string]any{})
	certs := objects(out["certificates"])
	if failed || len(certs) != 1 || certs[0]["id"] != other {
		t.Fatalf("token lost or exceeded the remaining Read scope: %v", out)
	}
	if n := w.count(`SELECT COUNT(*) FROM approvals WHERE id=? AND state='active' AND used_ms IS NULL`, grant); n != 1 {
		t.Fatal("withdrawn team access spent the approval")
	}
}

func TestScopedEntraGroupMembership(t *testing.T) {
	w := newWorld(t)
	g := "b0000000-0000-4000-8000-000000000001"
	team := id(w, w.admin().must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Engineering", "memberSources": []map[string]any{{"source": "entra", "principal": g, "access": "read"}},
	}))
	d := activateDirectory(w)
	d.Set(entradouble.Faults{Claims: func(claims map[string]any) {
		delete(claims, "roles")
		claims["groups"] = []string{g}
	}})
	user, who := w.directorySignIn(d, entradouble.Operator)
	checkScopedDirectoryTeam(t, user, who, team)
	d.Set(entradouble.Faults{Claims: func(claims map[string]any) { delete(claims, "roles") }})
	checkScopedDirectoryTeam(t, user, who, team)
	other := w.newClient()
	if end, _ := other.comeBack(d, other.leave(), entradouble.Operator); problemOf(end) != "no_role" {
		t.Fatalf("sign-in without a global role or team group ended at %s", end)
	}
	user.must(401, "GET", "/api/v1/session", nil)
}

func TestScopedLDAPGroupMembership(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	d := ldapdouble.Start(t, w.clk, ldapdouble.Options{})
	w.app.API.SignIn.LDAP.Guard = netguard.Guard{Resolver: ldapdouble.Resolver{}, LoopbackForTests: true}
	team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Engineering", "memberSources": []map[string]any{{"source": "ldap", "principal": ldapdouble.GroupDN, "access": "read"}},
	}))
	config := ldapInput(d)
	config["directory"].(map[string]any)["groups"] = []map[string]string{{"group": ldapdouble.GroupDN, "displayName": "Engineering", "role": "scoped"}}
	settings := admin.must(200, "PUT", ldapPath+"/config", confirmed(config))
	result := admin.must(200, "POST", ldapPath+"/test", map[string]any{"username": ldapdouble.Login, "password": ldapdouble.Password})
	if result["role"] != "scoped" {
		t.Fatalf("LDAP test did not resolve team-only access: %v", result)
	}
	admin.must(200, "POST", ldapPath+"/activate", confirmed(map[string]any{"version": settings["version"]}))
	user := w.newClient()
	who := ldapLogin(user, 200, ldapdouble.Password)["user"].(map[string]any)
	checkScopedDirectoryTeam(t, user, who, team)
	d.Mapped.Store(false)
	checkScopedDirectoryTeam(t, user, who, team)
	ldapLogin(w.newClient(), 401, ldapdouble.Password)
	user.must(401, "GET", "/api/v1/session", nil)
}

func checkScopedDirectoryTeam(t *testing.T, c *client, who map[string]any, team string) {
	t.Helper()
	grants := objects(c.must(200, "GET", "/api/v1/team-access", nil)["teams"])
	if who["role"] != "scoped" || len(grants) != 1 || grants[0]["id"] != team || grants[0]["access"] != "read" {
		t.Fatalf("directory sign-in did not resolve the team's Read grant: %v, %v", who, grants)
	}
	c.must(403, "GET", "/api/v1/teams", nil)
}

func TestScopedHostsUseConnectionAllowlist_M27(t *testing.T) {
	w := newWorld(t)
	enableWorkers(w)
	server := workerServer(t, w)
	allowed := pendingWorker(t, w, server, "allowed.lab.test", "lab")
	allowedConnection := activateWorker(t, w, allowed)
	denied := pendingWorker(t, w, server, "denied.lab.test", "lab")
	deniedConnection := activateWorker(t, w, denied)
	w.admin().must(201, "POST", "/api/v1/teams", map[string]any{"name": "Other worker operators", "connectionProfileIds": []string{deniedConnection}})
	account := w.user("scoped")
	w.admin().must(201, "POST", "/api/v1/teams", map[string]any{"name": "Worker operators",
		"memberSources":        []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "read"}},
		"connectionProfileIds": []string{allowedConnection},
	})
	hosts := objects(account.must(200, "GET", "/api/v1/hosts", nil)["hosts"])
	if len(hosts) != 1 || hosts[0]["id"] != allowed.ID || len(hosts[0]) != 4 {
		t.Fatalf("unexpected hosts: %v", hosts)
	}
	account.must(403, "GET", "/api/v1/hosts/"+denied.ID, nil)
}

func TestScopedEntraOnlyRecordsConfiguredGroups_M35b(t *testing.T) {
	w := newWorld(t)
	first, later := "b0000000-0000-4000-8000-000000000001", "b0000000-0000-4000-8000-000000000002"
	team := id(w, w.admin().must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Engineering", "memberSources": []map[string]any{{"source": "entra", "principal": first, "access": "read"}},
	}))
	d := activateDirectory(w)
	d.Set(entradouble.Faults{Claims: func(claims map[string]any) {
		delete(claims, "roles")
		claims["groups"] = []string{first, later}
	}})
	user, who := w.directorySignIn(d, entradouble.Operator)
	w.admin().must(201, "POST", "/api/v1/teams", map[string]any{
		"name": "Operations", "memberSources": []map[string]any{{"source": "entra", "principal": later, "access": "manage"}},
	})
	checkScopedDirectoryTeam(t, user, who, team)
	d.Set(entradouble.Faults{Claims: func(claims map[string]any) { delete(claims, "roles") }})
	for range 2 {
		w.clk.Advance(29 * time.Minute)
		checkScopedDirectoryTeam(t, user, who, team)
	}
	w.clk.Advance(2 * time.Minute)
	user.must(401, "GET", "/api/v1/team-access", nil)
}

func scopedReviewTeam(w *world, admin *client, name string, shareConnection bool) string {
	w.t.Helper()
	body := map[string]any{"name": name, "allowedNamePatterns": []string{"*.lab.example.test"},
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}}}
	if shareConnection {
		body["connectionProfileIds"] = []string{w.connID}
	}
	return id(w, admin.must(201, "POST", "/api/v1/teams", body))
}

func TestScopedExistingConsumerRequiresCurrentConnectionGrant_M03(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, manager := w.admin(), w.user("scoped")
	team := scopedReviewTeam(w, admin, "Engineering", true)
	path := "/api/v1/consumers/" + w.consumerID
	admin.must(204, "PUT", path+"/owner-team", map[string]any{"teamId": team})
	manager.must(204, "PUT", path+"/paused", map[string]any{"paused": true})
	admin.must(204, "PUT", "/api/v1/connection-profiles/"+w.connID+"/available-teams", map[string]any{"teamIds": []string{}})
	manager.must(200, "GET", path, nil)
	manager.must(403, "PUT", path+"/paused", map[string]any{"paused": false})
}

func TestScopedCertificateCreationChecksProfileGrants_M13b(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, manager := w.admin(), w.user("scoped")
	team := scopedReviewTeam(w, admin, "Engineering", false)
	body := map[string]any{"name": "Scoped draft", "names": []string{"scoped.lab.example.test"},
		"caProfileId": w.caID, "dnsProfileIds": []string{w.dnsID}, "ownerTeamId": team, "environment": "lab"}
	out := manager.must(400, "POST", "/api/v1/certificates", body)
	if !strings.Contains(out["error"].(string), "CA profile is not available") {
		t.Fatalf("unexpected CA refusal: %v", out)
	}
	admin.must(200, "PUT", "/api/v1/teams/"+team, map[string]any{
		"name": "Engineering", "allowedNamePatterns": []string{"*.lab.example.test"}, "caProfileIds": []string{w.caID},
		"memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}},
	})
	out = manager.must(400, "POST", "/api/v1/certificates", body)
	if !strings.Contains(out["error"].(string), "DNS profile is not available") {
		t.Fatalf("unexpected DNS refusal: %v", out)
	}
}

func TestScopedApprovalAndInventoryNeverIncludeOtherOwners_M22_M24(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	admin, manager := w.admin(), w.user("scoped")
	team := scopedReviewTeam(w, admin, "Engineering", false)
	other := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Operations"}))
	path := "/api/v1/certificates/" + w.certID
	admin.must(204, "PUT", path+"/owner-team", map[string]any{"teamId": team})
	consumer := "/api/v1/consumers/" + w.consumerID
	for _, owner := range []string{team, other} {
		admin.must(204, "PUT", consumer+"/owner-team", map[string]any{"teamId": owner})
		rows := objects(manager.must(200, "GET", "/api/v1/reports/certificates", nil)["certificates"])
		want := float64(0)
		if owner == team {
			want = 1
		}
		if len(rows) != 1 || rows[0]["bindings_total"] != want {
			t.Fatalf("inventory binding count did not respect consumer ownership: %v", rows)
		}
	}
	caPath := "/api/v1/ca-profiles/" + w.caID
	template := id(w, admin.must(201, "POST", caPath+"/templates", map[string]any{
		"name": "Team leaf policy", "acmeProfile": "default", "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"}, "allowWildcard": true,
	}))
	version := admin.must(200, "GET", caPath+"/templates/"+template, nil)["versionId"].(string)
	assignment := map[string]any{"certificateIds": []string{w.certID}, "templateId": template, "templateVersionId": version}
	manager.must(403, "POST", caPath+"/template-assignments", assignment)
	manager.must(403, "POST", "/api/v1/approvals/preview", map[string]any{
		"action": approval.ActionTemplateAssign, "caProfileId": w.caID, "templateAssignment": assignment,
	})
	admin.must(204, "POST", caPath+"/template-assignments", assignment)
	question := map[string]any{"action": approval.ActionIssue, "certificateId": w.certID}
	preview := manager.must(200, "POST", "/api/v1/approvals/preview", question)
	if len(objects(preview["named"])) != 0 || preview["templateVersionLabels"] != nil {
		t.Fatalf("scoped preview includes template approval details: %v", preview)
	}
	grant := id(w, w.singleUse(admin, "issue", [2]string{"certificate", w.certID}, [2]string{approval.TemplateVersionType, version}))
	for _, owner := range []string{team, other, ""} {
		admin.must(204, "PUT", path+"/owner-team", map[string]any{"teamId": owner})
		rows := []struct{ path, key, id string }{
			{"/api/v1/approvals", "approvals", grant},
			{"/api/v1/reports/certificates", "certificates", w.certID},
		}
		for _, row := range rows {
			got := objects(manager.must(200, "GET", row.path, nil)[row.key])
			if owner == team {
				if len(got) != 1 || got[0]["id"] != row.id {
					t.Fatalf("%s did not show the owned item: %v", row.path, got)
				}
			} else if len(got) != 0 {
				t.Fatalf("%s included another owner's item: %v", row.path, got)
			}
		}
	}
}

func TestScopedReissueKeepsOwnerAuthorizationAndReservesCombinedPlanForAdmin(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, manager := w.admin(), w.user("scoped")
	team := scopedReviewTeam(w, admin, "Engineering", false)
	cert := "/api/v1/certificates/" + w.certID
	admin.must(204, "PUT", cert+"/owner-team", map[string]any{"teamId": team})
	question := map[string]any{"action": "reissue_deliver", "certificateId": w.certID}
	admin.must(200, "POST", "/api/v1/approvals/preview", question)
	manager.must(403, "POST", "/api/v1/approvals/preview", question)
	manager.must(403, "POST", cert+"/force-renew", map[string]any{"delivery": "after_reissue", "approvalId": "combined-approval"})
	manager.must(202, "POST", cert+"/force-renew", map[string]any{"delivery": "later"})
}

func TestScopedBindingCreationRequiresCertificateTeam_M33(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, manager := w.admin(), w.user("scoped")
	team := scopedReviewTeam(w, admin, "Engineering", true)
	consumer := "/api/v1/consumers/" + w.consumerID
	admin.must(204, "PUT", consumer+"/owner-team", map[string]any{"teamId": team})
	body := map[string]any{"certificateId": w.certID, "kind": fortios.KindAdminServerCert}
	manager.must(404, "POST", consumer+"/bindings", body)
}

func TestScopedVersionActionRequiresCertificateTeam_M32b_D2(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	admin, manager := w.admin(), w.user("scoped")
	team := scopedReviewTeam(w, admin, "Engineering", true)
	consumer := "/api/v1/consumers/" + w.consumerID
	admin.must(204, "PUT", consumer+"/owner-team", map[string]any{"teamId": team})
	version, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	actor := lifecycle.Actor{ID: w.userID("scoped-user"), Role: authz.Scoped, Teams: []store.TeamGrant{{TeamID: team, Access: authz.TeamManage}}}
	_, _, _, err = w.app.Service.As(actor).ImportOnly(w.ctx, version.ID, w.consumerID, "scope-review-probe")
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("lifecycle received a version outside the consumer owner's grants: %v", err)
	}
	manager.must(404, "POST", consumer+"/import", map[string]any{"certificateId": w.certID, "versionNumber": 1})
}
