package e2e_test

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
)

// want is must for answers without a body.
func (s *tenantSite) want(c cellClient, status int, method, path string, body any) {
	s.t.Helper()
	if code, out := c.status(s.t, method, path, body); code != status {
		s.t.Fatalf("%s %s: got %d want %d: %s", method, path, code, status, out)
	}
}

// joinedProof checks that the platform spent exactly one more proof for the
// tenant and that the tenant's event names it.
func (s *tenantSite) joinedProof(tenant, action string, before int) {
	s.t.Helper()
	spent := s.spent(tenant)
	if len(spent) != before+1 {
		s.t.Fatalf("%s: %d proofs spent, want one more than %d", action, len(spent), before)
	}
	if n := s.count(s.cell(tenant), `SELECT count(*) FROM audit_log WHERE action=? AND json_extract(detail,'$.confirmationId')=?`, action, spent[before]); n != 1 {
		s.t.Fatalf("%s: %d events of the tenant name the proof", action, n)
	}
}

// confirmedOnce sends one confirmed request that must not go through in any
// other way than with the password of an administrator of the object's tenant.
func (s *tenantSite) confirmedOnce(owner cellClient, method, path string, body map[string]any, field, action string, status int) {
	s.t.Helper()
	proof := map[string]any{field: adminPassword}
	before, foreignBefore := len(s.spent("alpha")), len(s.spent("beta"))
	noCSRF := owner
	noCSRF.csrf = ""
	s.want(noCSRF, 403, method, path, joined(body, proof))
	s.want(s.person("viewer-"+strings.ToLower(store.NewID("v")), map[string]authz.Role{"alpha": authz.Viewer, "beta": authz.Admin}, "alpha"), 403, method, path, joined(body, proof))
	s.want(owner, 400, method, path, body)
	s.want(owner, 403, method, path, joined(body, map[string]any{field: "not the password"}))
	s.want(owner, 400, method, path, joined(body, map[string]any{"reauthId": "sfl_unknown"}))
	if strings.Contains(path, "/certificates/") {
		foreign := s.person("foreign-"+strings.ToLower(store.NewID("f")), map[string]authz.Role{"beta": authz.Admin}, "beta")
		s.want(foreign, 404, method, path, joined(body, proof))
	}
	if len(s.spent("alpha")) != before || len(s.spent("beta")) != foreignBefore {
		s.t.Fatalf("%s %s: a refused request used up a proof", method, path)
	}
	s.want(owner, status, method, path, joined(body, proof))
	s.joinedProof("alpha", action, before)
	if n := s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM audit_log WHERE action=?`, action); n != 0 {
		s.t.Fatalf("%s is journaled on the platform", action)
	}
}

func TestTenantCertificateActions(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	configureAlpha(t, s.world, s.a, alpha)
	path := "/api/v1/certificates/" + s.certID

	// A plain rename needs the role and nothing else.
	rename := func(from, to string) map[string]any { return map[string]any{"name": to, "currentName": from} }
	beta := s.person("beta-admin", map[string]authz.Role{"beta": authz.Admin}, "beta")
	s.want(beta, 404, "PUT", path+"/name", rename("amber cert", "stolen"))
	s.want(alpha, 204, "PUT", path+"/name", rename("amber cert", "gateway"))
	if s.count(s.cell("alpha"), `SELECT count(*) FROM audit_log WHERE action='certificate.renamed' AND object_id=?`, s.certID) != 1 {
		t.Fatal("the rename is not in the tenant's journal")
	}

	// With a standing approval the rename gives it again and takes a proof.
	preview := func() string {
		return alpha.must(t, 200, "POST", tenantApprovals+"/preview", map[string]any{"action": "standing", "certificateId": s.certID})["scopeHash"].(string)
	}
	alpha.must(t, 201, "POST", tenantApprovals, map[string]any{"kind": "standing", "certificateId": s.certID, "scopeHash": preview(),
		"bindingIds": []string{s.bindingID}, "actions": []string{"renew"}, "expiresInMinutes": 600, "reason": "routine", "password": adminPassword})
	s.want(alpha, 409, "PUT", path+"/name", rename("gateway", "front door"))
	again := joined(rename("gateway", "front door"), map[string]any{"approvalScopeHash": preview()})
	s.want(alpha, 400, "PUT", path+"/name", joined(again, map[string]any{"confirmWithSession": true}))
	s.confirmedOnce(alpha, "PUT", path+"/name", again, "password", "approval.created", 204)

	// Permanent deletion.
	for _, grant := range objects(alpha.must(t, 200, "GET", tenantApprovals, nil)["approvals"]) {
		if grant["state"] == "active" {
			alpha.must(t, 200, "POST", tenantApprovals+"/"+grant["id"].(string)+"/revoke", map[string]string{"typedName": "front door"})
		}
	}
	s.want(alpha, 204, "DELETE", "/api/v1/consumers/"+s.consumerID+"/bindings/"+s.bindingID, nil)
	s.want(alpha, 204, "PUT", path+"/archived", map[string]any{"archived": true, "confirmName": "front door"})
	plan := alpha.must(t, 200, "GET", path+"/deletion", nil)
	body := map[string]any{"review": plan["review"], "typedName": "front door"}
	s.confirmedOnce(alpha, "POST", path+"/deletion", body, "password", "certificate.deleted", 204)
	if code, _ := alpha.status(t, "POST", path+"/deletion", joined(body, map[string]any{"password": adminPassword})); code < 400 {
		t.Fatal("deleted twice")
	}
}

func TestTenantBundle(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	manual := alpha.must(t, 201, "POST", "/api/v1/certificates/manual", map[string]any{"name": "By hand", "names": []string{"hand.example.test"}, "keyPolicy": "ecdsa-p256", "environment": "production"})
	path := "/api/v1/certificates/" + manual["id"].(string)
	request := path + "/manual/requests/" + alpha.must(t, 200, "GET", path+"/manual", nil)["pending"].(map[string]any)["id"].(string)
	r := alpha.request(t, "GET", request, nil)
	block, _ := pem.Decode(r.Body.Bytes())
	if r.Code != 200 || block == nil {
		t.Fatalf("CSR download: %d", r.Code)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	cellOK(t, err)
	version := alpha.must(t, 201, "POST", request, map[string]any{"certificatePem": signMonitorTestRequest(t, s.clk.Now(), csr), "acknowledgeUntrusted": true})["id"].(string)
	bundle := path + "/versions/" + version + "/bundle"

	// The public part needs no proof, the private key a proof and an approval.
	s.want(alpha, 200, "POST", bundle, map[string]string{"format": "certificate"})
	body := map[string]any{"format": "pfx", "typedName": "By hand"}
	s.want(alpha, 403, "POST", bundle, joined(body, map[string]any{"password": adminPassword}))
	s.allow(alpha, approval.ActionExportKey, [2]string{"certificate", manual["id"].(string)}, [2]string{"version", version})
	s.confirmedOnce(alpha, "POST", bundle, body, "password", "version.downloaded", 200)
	s.want(alpha, 403, "POST", bundle, joined(body, map[string]any{"password": adminPassword}))
}

func TestTenantAddressAndAccessSettings(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	view := alpha.must(t, 200, "GET", deviceAddressPath, nil)
	s.confirmedOnce(alpha, "PUT", deviceAddressPath, deviceEdit(view, "staging", "allow", "10.19.28.3"), "ownPassword", "device_addresses.allow", 200)

	// The list of an added tenant never widens the networks the provider
	// assigned to it, and neither does a connection.
	beta := cellLogin(t, s.a.API.Handler()).enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	own := beta.must(t, 200, "GET", deviceAddressPath, nil)
	if len(anyStrings(deviceGroup(own, "staging")["allowed"])) != 0 {
		t.Fatal("beta sees alpha's address")
	}
	code, out := beta.status(t, "PUT", deviceAddressPath, joined(deviceEdit(own, "staging", "allow", "10.19.28.3"), map[string]any{"ownPassword": adminPassword}))
	if code != 409 || !strings.Contains(out, "outside the networks of this tenant") {
		t.Fatalf("beta lists an address outside its networks: %d %s", code, out)
	}
	code, out = beta.status(t, "POST", "/api/v1/connection-profiles", map[string]any{"name": "outside", "adapter": "fortios", "host": "10.19.28.3", "port": 443, "environment": "staging",
		"pins": []string{s.dev.FactoryPin()}, "token": s.dev.Token})
	if code != 403 || !strings.Contains(out, "outside the networks of this tenant") {
		t.Fatalf("beta left its networks: %d %s", code, out)
	}

	policy := alpha.must(t, 200, "GET", accountPolicy, nil)
	change := map[string]any{"feature": "requests", "enabled": false, "revision": policy["revision"]}
	s.confirmedOnce(alpha, "PUT", accountPolicy, change, "ownPassword", "access.configure", 200)
	before := len(s.spent("alpha"))
	s.want(alpha, 409, "PUT", accountPolicy, joined(change, map[string]any{"ownPassword": adminPassword}))
	if len(s.spent("alpha")) != before {
		t.Fatal("an outdated change used up a proof")
	}
	if p := beta.must(t, 200, "GET", accountPolicy, nil); p["requests"].(map[string]any)["enabled"] != true {
		t.Fatal("the change reached another tenant")
	}
}

func TestTenantSetupGuide(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	const path = "/api/v1/setup-guide"
	guide := alpha.must(t, 200, "GET", path, nil)
	if guide["autoOpen"] != false {
		t.Fatal("a tenant's guide opens by itself")
	}
	s.want(s.person("viewer", map[string]authz.Role{"alpha": authz.Viewer}, "alpha"), 403, "GET", path, nil)
	next := alpha.must(t, 200, "PUT", path, map[string]any{"version": guide["version"], "action": "continue"})
	s.want(alpha, 409, "PUT", path, map[string]any{"version": guide["version"], "action": "continue"})
	beta := alpha.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	if other := beta.must(t, 200, "GET", path, nil); other["step"] == next["step"] {
		t.Fatal("two tenants share one guide")
	}
	if s.count(s.cell("alpha"), `SELECT count(*) FROM audit_log WHERE action='setup_guide.changed'`) != 1 ||
		s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM audit_log WHERE action='setup_guide.changed'`) != 0 {
		t.Fatal("the change is not in the tenant's journal")
	}
}

func (s *tenantSite) routes(kind, tenant string) int {
	s.t.Helper()
	return s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM tenant_routes WHERE kind=? AND tenant_id=?`, kind, tenant)
}

func (s *tenantSite) mcp(token string) int {
	s.t.Helper()
	c := cellClient{handler: s.a.API.Handler()}
	return c.bearer(s.t, token, mcpRPC("tools/list", 1, nil))
}

func TestTenantMCPTokens(t *testing.T) {
	w, opt := cellWorld(t)
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	s := &tenantSite{w, t, a}
	defer func() { cellOK(t, s.a.Close()) }()
	alpha := cellLogin(t, s.a.API.Handler())
	const settings, tokens = "/api/v1/settings/mcp", "/api/v1/mcp/tokens"
	s.confirmedOnce(alpha, "PUT", settings, map[string]any{"enabled": true}, "ownPassword", "mcp.settings_changed", 200)

	proof := map[string]any{"ownPassword": adminPassword}
	mint := func(c cellClient) (string, string) {
		t.Helper()
		before := len(s.spent(c.tab))
		out := c.must(t, 201, "POST", tokens, joined(map[string]any{"name": "assistant", "scopes": []string{"certificates:read"}}, proof))
		s.joinedProof(c.tab, "mcp.token_created", before)
		return out["token"].(string), out["id"].(string)
	}
	s.want(alpha, 400, "POST", tokens, map[string]any{"name": "assistant", "scopes": []string{"certificates:read"}})
	s.want(alpha, 403, "POST", tokens, map[string]any{"name": "assistant", "scopes": []string{"certificates:read"}, "ownPassword": "not the password"})
	first, firstID := mint(alpha)
	// Everybody who may read may have a token of their own.
	viewer := s.person("reader", map[string]authz.Role{"alpha": authz.Viewer}, "alpha")
	second, secondID := mint(viewer)
	if s.mcp(first) != 200 || s.mcp(second) != 200 || s.routes("mcp_token", "alpha") != 2 {
		t.Fatal("a new token does not work")
	}
	s.want(viewer, 403, "PUT", settings, joined(map[string]any{"enabled": false}, proof))
	s.want(viewer, 404, "DELETE", tokens+"/"+firstID, nil)
	beta := cellLogin(t, s.a.API.Handler()).enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	s.want(beta, 404, "DELETE", tokens+"/"+firstID, nil)
	// A token in a tenant only reads, and only its tenant changes it.
	for _, scope := range []string{"certificates:renew", "delivery:deliver", "work:retry", "systems:add_computer", store.MCPBeforeScopes} {
		s.want(alpha, 400, "POST", tokens, joined(map[string]any{"name": "assistant", "scopes": []string{scope}}, proof))
	}
	change := map[string]any{"previous": []string{"certificates:read"}, "scopes": []string{"certificates:read", "work:read"}}
	s.want(beta, 404, "PUT", tokens+"/"+firstID+"/scopes", joined(change, proof))
	s.want(alpha, 400, "PUT", tokens+"/"+firstID+"/scopes", joined(change, map[string]any{"scopes": []string{"work:retry"}, "ownPassword": adminPassword}))
	s.confirmedOnce(alpha, "PUT", tokens+"/"+firstID+"/scopes", change, "ownPassword", "mcp.token_scopes_changed", 204)
	s.want(viewer, 204, "DELETE", tokens+"/"+secondID, nil)
	if s.mcp(second) != 401 || s.mcp(first) != 200 || s.routes("mcp_token", "alpha") != 1 {
		t.Fatal("the revoked token still has an address")
	}

	// The tenant fails to commit: no token and no address remain.
	cell := s.cell("alpha")
	_, err = cell.ExecContext(s.ctx, `CREATE TRIGGER stop_here BEFORE INSERT ON mcp_tokens BEGIN SELECT RAISE(ABORT,'stopped'); END`)
	cellOK(t, err)
	s.want(alpha, 500, "POST", tokens, joined(map[string]any{"name": "lost", "scopes": []string{"certificates:read"}}, proof))
	_, err = cell.ExecContext(s.ctx, `DROP TRIGGER stop_here`)
	cellOK(t, err)
	if s.routes("mcp_token", "alpha") != 1 {
		t.Fatal("a failed token kept its address")
	}

	// A stop between the databases, or a tenant that was converted with its
	// tokens, leaves the two out of step. The next start repairs both ways.
	p := s.a.Platform.DB.SQL()
	_, err = p.ExecContext(s.ctx, `DELETE FROM tenant_routes WHERE kind='mcp_token'`)
	cellOK(t, err)
	cellOK(t, store.CreateTenantRoute(s.ctx, p, store.TenantRoute{Kind: "mcp_token", TenantID: "alpha", Digest: [32]byte{7}, Created: s.clk.Now()}))
	if s.mcp(first) != 401 {
		t.Fatal("the token is found without its address")
	}
	cellOK(t, s.a.Close())
	s.a, err = app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	if s.mcp(first) != 200 || s.routes("mcp_token", "alpha") != 1 {
		t.Fatal("the start did not repair the addresses")
	}

	// Deleting an ended token for good takes its address along, also when it
	// expired and was never revoked.
	in := func(tenant string) cellClient { // sign-in opens the tenant used last
		c := cellLogin(t, s.a.API.Handler())
		if c.tab != tenant {
			c = c.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": tenant})
		}
		return c
	}
	alpha = in("alpha")
	short := alpha.must(t, 201, "POST", tokens, joined(map[string]any{"name": "short", "scopes": []string{"certificates:read"}, "expiresAt": s.clk.Now().Add(time.Minute)}, proof))["id"].(string)
	remove := func(id string) string { return tokens + "/" + id + "/delete" }
	s.want(alpha, 409, "POST", remove(short), nil)
	s.clk.Advance(2 * time.Minute)
	viewer, _ = s.signIn("reader", adminPassword)
	beta = in("beta")
	noCSRF := alpha
	noCSRF.csrf = ""
	s.want(noCSRF, 403, "POST", remove(short), nil)
	s.want(viewer, 404, "POST", remove(short), nil)
	s.want(beta, 404, "POST", remove(short), nil)
	if s.routes("mcp_token", "alpha") != 2 {
		t.Fatal("a refused deletion changed the addresses")
	}
	s.want(alpha, 204, "POST", remove(short), nil)
	s.want(viewer, 204, "POST", remove(secondID), nil) // revoked above
	s.want(alpha, 404, "POST", remove(short), nil)
	if s.mcp(first) != 200 || s.routes("mcp_token", "alpha") != 1 {
		t.Fatal("the deletion did not remove exactly one address")
	}
	const deleted = `SELECT count(*) FROM audit_log WHERE action='mcp.token_deleted'`
	if s.count(s.cell("alpha"), deleted) != 2 || s.count(s.cell("beta"), deleted) != 0 || s.count(s.a.Platform.DB.SQL(), deleted) != 0 {
		t.Fatal("the deletions are not in the journal of their tenant alone")
	}
}

// The first setup of an LDAPS binding on a tenant's domain controller.
func TestTenantFirstSetup(t *testing.T) {
	s, server := tenantHosts(t)
	alpha := cellLogin(t, s.a.API.Handler())
	d := s.host(alpha, server, ldapsDC, "lab")
	d.PayloadVersion = "1.1.31"
	path := "/api/v1/hosts/" + d.ID
	conn, _ := alpha.must(t, 200, "GET", path, nil)["connection_profile_id"].(string)
	create := func(path string, body map[string]any) string {
		t.Helper()
		return id(s.world, alpha.must(t, 201, "POST", "/api/v1/"+path, body))
	}
	ca := create("ca-profiles", s.caBody("agent CA", nil))
	dns := create("dns-profiles", map[string]any{"name": "agent DNS", "provider": "challtestsrv", "environment": "lab", "zones": []string{"example.test"}, "allowLoopback": true,
		"credential": map[string]any{"management_url": s.ca.ManagementURL, "dns_address": s.ca.DNSAddress}})
	cert := create("certificates", map[string]any{"name": "DC certificate", "names": []string{ldapsDC}, "caProfileId": ca, "dnsProfileId": dns, "environment": "lab", "keyPolicy": "ecdsa-p256"})
	consumer := create("consumers", map[string]any{"name": "domain controller", "adapter": hostagent.Type, "connectionProfileId": conn, "environment": "lab"})
	svc := s.a.API.SessionCell(s.ctx, "alpha").Service
	run := func(done func() bool) {
		t.Helper()
		for range 400 {
			cellOK(t, svc.Schedule(s.ctx))
			_, err := svc.Engine.Tick(s.ctx)
			cellOK(t, err)
			cellOK(t, d.Once(s.ctx))
			if done() {
				return
			}
			s.clk.Advance(2 * time.Second)
		}
		t.Fatal("the work did not finish")
	}
	alpha.must(t, 202, "POST", "/api/v1/certificates/"+cert+"/issue", nil)
	var version store.Version
	run(func() bool {
		all, err := store.ListVersions(s.ctx, svc.DB.SQL(), cert)
		cellOK(t, err)
		if len(all) > 0 {
			version = all[0]
		}
		return len(all) > 0
	})
	alpha = cellLogin(t, s.a.API.Handler())
	b := ldapsFor(ldapsDC)
	ref := approval.PairRef(b.Kind, b.Params)
	s.allow(alpha, approval.ActionPair, [2]string{"certificate", cert}, [2]string{"consumer", consumer}, [2]string{ref.Type, ref.ID}, [2]string{"worker_host", d.ID})
	binding := create("consumers/"+consumer+"/bindings", map[string]any{"certificateId": cert, "kind": b.Kind, "params": b.Params, "endpoints": []any{}})
	alpha.must(t, 200, "POST", path+"/mode", map[string]string{"mode": "deliver"})
	svc.Guard.Resolver = &dcResolver{next: svc.Guard.Resolver}
	d.SetLDAPS(&workerdouble.LDAPS{DC: ldapsDC, Consent: true})

	place := "/api/v1/consumers/" + consumer + "/bindings/" + binding
	job, _ := alpha.must(t, 202, "POST", place+"/preflights", map[string]any{"versionId": version.ID})["jobId"].(string)
	run(func() bool {
		j, err := svc.Engine.Job(s.ctx, job)
		cellOK(t, err)
		return settled(j.State)
	})
	start := joined(offerOf(t, alpha.must(t, 200, "GET", place+"/preflights/"+job, nil)), map[string]any{"reason": "first certificate"})
	beta := s.person("beta-admin", map[string]authz.Role{"beta": authz.Admin}, "beta")
	s.want(beta, 404, "POST", place+"/initialization", joined(start, map[string]any{"password": adminPassword}))
	cellOK(t, store.SetConfirmAgain(s.ctx, s.a.Platform.DB.SQL(), "always"))
	s.want(alpha, 400, "POST", place+"/initialization", joined(start, map[string]any{"confirmWithSession": true}))
	s.confirmedOnce(alpha, "POST", place+"/initialization", start, "password", "approval.created", 201)
	s.want(alpha, 409, "POST", place+"/initialization", joined(start, map[string]any{"password": adminPassword}))
	run(func() bool { return d.Writes["initialize_binding"] == 1 })
}

func TestTenantCSRSigning(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	ca := id(s.world, alpha.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": "Lab issuer", "environment": "lab"}))
	draft := map[string]any{"caId": ca, "pem": acmesCSRPem(t, "client.example.test"), "validityDays": 7}
	path := "/api/v1/csr-requests/" + alpha.must(t, 201, "POST", "/api/v1/csr-requests", draft)["certificateId"].(string)

	noCSRF := alpha
	noCSRF.csrf = ""
	viewer := s.person("csr-viewer", map[string]authz.Role{"alpha": authz.Viewer}, "alpha")
	foreign := s.person("csr-foreign", map[string]authz.Role{"beta": authz.Admin}, "beta")
	s.want(noCSRF, 403, "POST", path+"/sign", nil)
	s.want(viewer, 403, "POST", "/api/v1/csr-requests", draft)
	s.want(viewer, 403, "POST", path+"/sign", nil)
	for _, request := range [][2]string{{"GET", ""}, {"POST", "/sign"}, {"GET", "/certificate/pem"}} {
		s.want(foreign, 404, request[0], path+request[1], nil)
	}
	s.want(foreign, 404, "POST", "/api/v1/csr-requests", draft)
	s.want(alpha, 404, "GET", path+"/certificate/pem", nil)

	signed := alpha.must(t, 200, "POST", path+"/sign", nil)
	if again := alpha.must(t, 200, "POST", path+"/sign", nil); again["versionId"] != signed["versionId"] {
		t.Fatal("signing twice made two certificates")
	}
	r := alpha.request(t, "GET", path+"/certificate/der", nil)
	leaf, err := x509.ParseCertificate(r.Body.Bytes())
	cellOK(t, err)
	if r.Header().Get("Content-Type") != "application/pkix-cert" || !strings.HasPrefix(r.Header().Get("Content-Disposition"), "attachment;") ||
		leaf.DNSNames[0] != "client.example.test" || s.count(s.cell("alpha"), `SELECT count(*) FROM audit_log WHERE action='csr.certificate_downloaded'`) != 1 {
		t.Fatalf("download: %v %v", r.Header(), leaf.DNSNames)
	}
	if s.count(s.cell("beta"), `SELECT count(*) FROM audit_log WHERE action LIKE 'csr.%'`) != 0 {
		t.Fatal("another tenant's journal names the request")
	}
}
