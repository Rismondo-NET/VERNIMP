package e2e_test

import (
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

// samlEntity is the identifier of the enterprise application in the tests.
const samlEntity = "https://vernimp.example.test/saml"

// samlDirectory is a SAML sign-in: the identity provider, and the test server
// as the service provider at the registered address.
type samlDirectory struct {
	idp *samldouble.IdP
	acs string
}

// pointAtSAML makes the identity provider and points the console's callback at
// this test server. The OpenID Connect double stays attached so that nothing
// leaves the test.
func pointAtSAML(w *world) *samlDirectory {
	w.t.Helper()
	pointAtDirectory(w)
	return &samlDirectory{idp: samldouble.New(w.t, entradouble.Tenant, w.clk.Now()), acs: w.srv.URL + signInCallback}
}

// settings is the body that switches the sign-in to SAML with this provider.
func (s *samlDirectory) settings(extra map[string]any) map[string]any {
	body := map[string]any{
		"protocol": "saml", "tenantId": entradouble.Tenant, "clientId": "", "loginLabel": "Contoso sign-in",
		"samlEntityId": samlEntity, "samlSigningCertificate": s.idp.CertificatePEM(),
	}
	maps.Copy(body, extra)
	return confirmed(body)
}

// login is what the provider answers to request for account a.
func (s *samlDirectory) login(w *world, request samldouble.Request, a entradouble.Account) samldouble.Login {
	return samldouble.Login{
		RequestID: request.ID, EntityID: samlEntity, ACS: s.acs, ObjectID: a.ObjectID, Name: a.Name, Roles: a.Roles,
		IssueInstant: w.clk.Now(),
	}
}

// request reads a redirect to the provider and checks what every request has.
func (s *samlDirectory) request(w *world, redirect string) samldouble.Request {
	w.t.Helper()
	r := samldouble.ParseRequest(w.t, redirect)
	if r.ID == "" || r.Issuer != samlEntity || r.ACS != s.acs || r.RelayState == "" ||
		!strings.Contains(r.Endpoint, entradouble.Tenant) {
		w.t.Fatalf("SAML request: %+v", r)
	}
	return r
}

// answer posts the provider's answer for l to the callback.
func (s *samlDirectory) answer(c *client, l samldouble.Login, relayState string) string {
	c.w.t.Helper()
	status, location, _ := c.navigate("POST", signInCallback, s.idp.Form(c.w.t, l, relayState))
	if status != http.StatusSeeOther {
		c.w.t.Fatalf("callback: %d %s", status, location)
	}
	return location
}

// comeBack signs in at the provider as a and posts the answer.
func (s *samlDirectory) comeBack(c *client, redirect string, a entradouble.Account) string {
	c.w.t.Helper()
	r := s.request(c.w, redirect)
	return s.answer(c, s.login(c.w, r, a), r.RelayState)
}

// test runs the administrator's test sign-in and returns the finished flow.
func (s *samlDirectory) test(w *world, c *client, a entradouble.Account) map[string]any {
	w.t.Helper()
	out := c.must(200, "POST", signInCert+"/test", nil)
	location := s.comeBack(c, out["url"].(string), a)
	if flowOf(location) != out["flowId"] {
		w.t.Fatalf("test sign-in ended at %s", location)
	}
	return c.must(200, "GET", "/api/v1/auth/flows/"+out["flowId"].(string), nil)
}

// signIn signs a person in through SAML.
func (s *samlDirectory) signIn(w *world, a entradouble.Account) (*client, map[string]any) {
	w.t.Helper()
	c := w.newClient()
	if location := s.comeBack(c, c.leave(), a); location != "/" {
		w.t.Fatalf("SAML sign-in of %s ended at %s", a.Name, location)
	}
	session := c.must(200, "GET", "/api/v1/session", nil)
	c.csrf, _ = session["csrfToken"].(string)
	user, _ := session["user"].(map[string]any)
	return c, user
}

// activateSAML takes the SAML sign-in from nothing to active.
func activateSAML(w *world) *samlDirectory {
	w.t.Helper()
	s := pointAtSAML(w)
	c := w.admin()
	c.must(200, "PUT", signInConfig, s.settings(nil))
	if flow := s.test(w, c, entradouble.Admin); flow["status"] != "confirmed" {
		w.t.Fatalf("SAML test sign-in: %v", flow)
	}
	if out := c.must(200, "POST", signInCert+"/activate", confirmed(nil)); out["active"] != true {
		w.t.Fatalf("SAML activation: %v", out)
	}
	return s
}

func TestSAMLSignInIsSavedTestedAndActivated(t *testing.T) {
	w := newWorld(t)
	s := pointAtSAML(w)
	c := w.admin()

	// What is not a SAML configuration is refused, and nothing is kept.
	for name, extra := range map[string]map[string]any{
		"plain http identifier": {"samlEntityId": "http://vernimp.example.test/saml"},
		"identifier with query": {"samlEntityId": samlEntity + "?x=1"},
		"no certificate":        {"samlSigningCertificate": ""},
		"two certificates":      {"samlSigningCertificate": strings.Repeat(s.idp.CertificatePEM(), 2)},
		"not a certificate":     {"samlSigningCertificate": "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"},
		"a private key":         {"samlSigningCertificate": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"},
		"label too long":        {"loginLabel": strings.Repeat("x", 49)},
		"unknown protocol":      {"protocol": "wsfed"},
		"client ID with SAML":   {"clientId": entradouble.Client},
	} {
		if status, out := c.do("PUT", signInConfig, s.settings(extra), nil); status != 400 {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}
	// OpenID Connect settings carry no SAML values.
	if status, _ := c.do("PUT", signInConfig, confirmed(map[string]any{"protocol": "oidc", "tenantId": entradouble.Tenant,
		"clientId": entradouble.Client, "samlEntityId": samlEntity}), nil); status != 400 {
		t.Errorf("oidc with a SAML identifier: %d", status)
	}

	saved := c.must(200, "PUT", signInConfig, s.settings(nil))
	if saved["protocol"] != "saml" || saved["clientId"] != "" || saved["loginLabel"] != "Contoso sign-in" ||
		saved["samlEntityId"] != samlEntity || !strings.Contains(saved["samlSigningCertificate"].(string), "BEGIN CERTIFICATE") ||
		saved["active"] != false || saved["canActivate"] != false {
		t.Errorf("saved: %v", saved)
	}
	got := c.must(200, "GET", signInConfig, nil)
	if got["protocol"] != "saml" || got["samlEntityId"] != samlEntity {
		t.Errorf("read back: %v", got)
	}
	// A saved SAML configuration is not changed by a body without a protocol.
	c.must(409, "PUT", signInConfig, confirmed(map[string]any{"tenantId": entradouble.Tenant, "clientId": entradouble.Client}))
	// Not tested: no activation, and the sign-in page still offers no directory.
	c.must(409, "POST", signInCert+"/activate", confirmed(nil))
	anonymous := w.newClient()
	if options := anonymous.must(200, "GET", "/api/v1/auth/options", nil); options["directory"] != false {
		t.Errorf("options before activation: %v", options)
	}

	// Only an administrator may start the test, and only an administrator's
	// answer counts.
	viewer := w.user("viewer")
	viewer.must(403, "POST", signInCert+"/test", nil)
	for _, a := range []entradouble.Account{entradouble.Viewer, entradouble.Operator} {
		flow := s.test(w, c, a)
		if flow["status"] != "failed" || flow["problem"].(map[string]any)["code"] != "role_not_admin" {
			t.Errorf("test as %s: %v", a.Name, flow)
		}
		c.must(409, "POST", signInCert+"/activate", confirmed(nil))
	}
	if n := w.count(`SELECT COUNT(*) FROM users WHERE idp_subject IS NOT NULL AND idp_subject<>''`); n != 0 {
		t.Errorf("a test sign-in created a user: %d", n)
	}

	// A SAML test must authenticate the administrator even in a browser with SSO.
	old := c.must(200, "POST", signInCert+"/test", nil)
	stale := s.request(w, old["url"].(string))
	answer := s.login(w, stale, entradouble.Admin)
	answer.AuthnInstant = w.clk.Now().Add(-time.Hour)
	s.answer(c, answer, stale.RelayState)
	flow := c.must(200, "GET", "/api/v1/auth/flows/"+old["flowId"].(string), nil)
	if problem, _ := flow["problem"].(map[string]any); flow["status"] != "failed" || problem["code"] != "auth_not_fresh" {
		t.Errorf("old SSO accepted for SAML test: %v", flow["status"])
	}
	out := c.must(200, "POST", signInCert+"/test", nil)
	r := s.request(w, out["url"].(string))
	if !r.ForceAuthn {
		t.Error("test must ask for fresh authentication")
	}
	if location := s.answer(c, s.login(w, r, entradouble.Admin), r.RelayState); flowOf(location) != out["flowId"] {
		t.Fatalf("admin test ended at %s", location)
	}
	if flow := c.must(200, "GET", "/api/v1/auth/flows/"+out["flowId"].(string), nil); flow["status"] != "confirmed" {
		t.Fatalf("admin test: %v", flow)
	}
	config := c.must(200, "POST", signInCert+"/activate", confirmed(nil))
	if config["active"] != true || config["protocol"] != "saml" {
		t.Errorf("after activation: %v", config)
	}
	options := anonymous.must(200, "GET", "/api/v1/auth/options", nil)
	if options["directory"] != true || options["startUrl"] != signInStart || options["protocol"] != "saml" ||
		options["loginLabel"] != "Contoso sign-in" || options["canonicalOrigin"] != w.srv.URL {
		t.Errorf("options after activation: %v", options)
	}

	// People sign in with the role the directory gives them.
	for _, tc := range []struct {
		account entradouble.Account
		role    string
	}{{entradouble.Admin, "admin"}, {entradouble.Operator, "operator"}, {entradouble.Viewer, "viewer"}} {
		w.clk.Advance(time.Minute)
		_, user := s.signIn(w, tc.account)
		if user["role"] != tc.role || user["name"] != tc.account.Name || user["source"] != "entra" {
			t.Errorf("%s: %v", tc.account.Name, user)
		}
	}
	actions := w.auditActions()
	for _, want := range []string{"sign_in.configured", "sign_in.tested", "sign_in.credential_activated"} {
		if actions[want] == 0 {
			t.Errorf("no %s in the audit log: %v", want, actions)
		}
	}
}

func TestSAMLSignInRefusesAnswersThatDoNotBelong(t *testing.T) {
	w := newWorld(t)
	s := activateSAML(w)
	refused := func(name string, c *client, location string) {
		t.Helper()
		if location == "/" || problemOf(location) == "" {
			t.Errorf("%s: ended at %s", name, location)
		}
		c.must(401, "GET", "/api/v1/session", nil)
	}
	start := func() (*client, samldouble.Request) {
		w.clk.Advance(2 * time.Minute)
		c := w.newClient()
		return c, s.request(w, c.leave())
	}

	// A sign-in starts no forced authentication.
	if _, r := start(); r.ForceAuthn {
		t.Errorf("a sign-in forces authentication: %+v", r)
	}
	for name, change := range map[string]func(*samldouble.Login){
		"another request":     func(l *samldouble.Login) { l.RequestID = "_someone-elses-request" },
		"another audience":    func(l *samldouble.Login) { l.EntityID = "https://elsewhere.example.test/saml" },
		"another recipient":   func(l *samldouble.Login) { l.ACS = "https://elsewhere.example.test" + signInCallback },
		"another tenant":      func(l *samldouble.Login) { l.TenantID = "99999999-2222-4333-8444-555555555555" },
		"no object id":        func(l *samldouble.Login) { l.ObjectID = "" },
		"issued before start": func(l *samldouble.Login) { l.IssueInstant = w.clk.Now().Add(-time.Hour) },
		"error status":        func(l *samldouble.Login) { l.Status = "urn:oasis:names:tc:SAML:2.0:status:Responder" },
	} {
		c, r := start()
		l := s.login(w, r, entradouble.Admin)
		change(&l)
		refused(name, c, s.answer(c, l, r.RelayState))
	}
	// Signed by another key.
	c, r := start()
	other := samldouble.New(t, entradouble.Tenant, w.clk.Now())
	_, location, _ := c.navigate("POST", signInCallback, other.Form(t, s.login(w, r, entradouble.Admin), r.RelayState))
	refused("another signing key", c, location)

	// The relay state is single-use and bound to the browser that started.
	c, r = start()
	form := s.idp.Form(t, s.login(w, r, entradouble.Admin), r.RelayState)
	stranger := w.newClient()
	if _, location, _ := stranger.navigate("POST", signInCallback, form); problemOf(location) != "sign_in_expired" {
		t.Errorf("without the binding cookie: %s", location)
	}
	wrong := maps.Clone(form)
	wrong.Set("RelayState", "not-a-state")
	if _, location, _ := c.navigate("POST", signInCallback, wrong); problemOf(location) != "sign_in_expired" {
		t.Errorf("wrong relay state: %s", location)
	}
	// OpenID Connect fields are not an answer to a SAML request.
	mixed := url.Values{"state": {r.RelayState}, "code": {"a-code"}}
	if _, location, _ := c.navigate("POST", signInCallback, mixed); location == "/" {
		t.Errorf("an OpenID Connect answer to a SAML request: %s", location)
	}
	// None of that spent the sign-in; the right answer works once.
	if _, location, _ := c.navigate("POST", signInCallback, form); location != "/" {
		t.Fatalf("the right browser: %s", location)
	}
	sessions := w.count(`SELECT COUNT(*) FROM sessions`)
	if _, location, _ := c.navigate("POST", signInCallback, form); problemOf(location) != "sign_in_expired" {
		t.Errorf("replay: %s", location)
	}
	if w.count(`SELECT COUNT(*) FROM sessions`) != sessions {
		t.Error("a replay made a session")
	}

	// An answer older than the sign-in's ten minutes is an expired one.
	c, r = start()
	w.clk.Advance(10*time.Minute + time.Second)
	if location := s.answer(c, s.login(w, r, entradouble.Admin), r.RelayState); problemOf(location) != "sign_in_expired" {
		t.Errorf("late: %s", location)
	}

	// Cosmetic changes preserve the active configuration. A different
	// audience invalidates the response already on its way.
	c, r = start()
	w.admin().must(200, "PUT", signInConfig, s.settings(map[string]any{"loginLabel": "Changed"}))
	if location := s.answer(c, s.login(w, r, entradouble.Admin), r.RelayState); location != "/" {
		t.Errorf("label changed: %s", location)
	}
	c, r = start()
	w.admin().must(200, "PUT", signInConfig, s.settings(map[string]any{"samlEntityId": samlEntity + "/other"}))
	if location := s.answer(c, s.login(w, r, entradouble.Admin), r.RelayState); problemOf(location) != "sign_in_settings_changed" {
		t.Errorf("settings changed: %s", location)
	}
	if n := w.count(`SELECT COUNT(*) FROM users WHERE idp_subject=?`, entradouble.Admin.ObjectID); n != 1 {
		t.Errorf("directory users after refusals: %d", n)
	}
}

func TestSAMLTestDoesNotSurviveAProtocolChange(t *testing.T) {
	w := newWorld(t)
	s := pointAtSAML(w)
	c := w.admin()
	c.must(200, "PUT", signInConfig, s.settings(nil))
	if flow := s.test(w, c, entradouble.Admin); flow["status"] != "confirmed" {
		t.Fatalf("test: %v", flow)
	}
	if config := c.must(200, "GET", signInConfig, nil); config["canActivate"] != true {
		t.Fatalf("after the test: %v", config)
	}
	// Omitting the label keeps the saved value, including for old OIDC clients.
	withoutLabel := s.settings(nil)
	delete(withoutLabel, "loginLabel")
	if v := c.must(200, "PUT", signInConfig, withoutLabel); v["loginLabel"] != "Contoso sign-in" {
		t.Error("omitted button label was reset")
	}
	if v := c.must(200, "PUT", signInConfig, s.settings(map[string]any{"loginLabel": ""})); v["loginLabel"] != nil && v["loginLabel"] != "" {
		t.Error("explicit empty label did not reset the button")
	}
	// Switching to OpenID Connect and back drops the test.
	c.must(200, "PUT", signInConfig, confirmed(map[string]any{"protocol": "oidc", "tenantId": entradouble.Tenant, "clientId": entradouble.Client}))
	c.must(409, "POST", signInCert+"/activate", confirmed(nil))
	saved := c.must(200, "PUT", signInConfig, s.settings(nil))
	if saved["canActivate"] != false {
		t.Errorf("a test survived a protocol change: %v", saved)
	}
	c.must(409, "POST", signInCert+"/activate", confirmed(nil))

	// So does another signing certificate.
	s.test(w, c, entradouble.Admin)
	rotated := samldouble.New(t, entradouble.Tenant, w.clk.Now())
	replacement := c.must(200, "PUT", signInConfig, s.settings(map[string]any{"samlSigningCertificate": rotated.CertificatePEM()}))
	fingerprint := replacement["prepared"].(map[string]any)["sha256"].(string)
	if w.count(`SELECT count(*) FROM audit_log WHERE action='sign_in.configured' AND json_extract(detail,'$.samlSigningSHA256')=? AND json_extract(detail,'$.samlEntityId')=?`, fingerprint, samlEntity) != 1 {
		t.Error("signing certificate replacement missing from history")
	}
	if w.count(`SELECT count(*) FROM audit_log WHERE action='sign_in.configured' AND detail LIKE '%BEGIN CERTIFICATE%'`) != 0 {
		t.Error("public certificate content in history")
	}
	c.must(409, "POST", signInCert+"/activate", confirmed(nil))
	// The old provider's answer to a test started now is refused; the new one's is accepted.
	out := c.must(200, "POST", signInCert+"/test", nil)
	r := s.request(w, out["url"].(string))
	s.answer(c, s.login(w, r, entradouble.Admin), r.RelayState)
	if flow := c.must(200, "GET", "/api/v1/auth/flows/"+out["flowId"].(string), nil); flow["status"] == "confirmed" {
		t.Errorf("an answer signed by the replaced certificate: %v", flow)
	}
	s.idp = rotated
	if flow := s.test(w, c, entradouble.Admin); flow["status"] != "confirmed" {
		t.Fatalf("test with the new certificate: %v", flow)
	}

	// A test pending at the provider while the protocol changes does not count.
	out = c.must(200, "POST", signInCert+"/test", nil)
	r = s.request(w, out["url"].(string))
	c.must(200, "PUT", signInConfig, confirmed(map[string]any{"protocol": "oidc", "tenantId": entradouble.Tenant, "clientId": entradouble.Client}))
	if location := s.answer(c, s.login(w, r, entradouble.Admin), r.RelayState); problemOf(location) != "sign_in_settings_changed" &&
		flowOf(location) != out["flowId"] {
		t.Errorf("pending test after a protocol change: %s", location)
	}
	if flow := c.must(200, "GET", "/api/v1/auth/flows/"+out["flowId"].(string), nil); flow["status"] == "confirmed" {
		t.Errorf("a test confirmed across a protocol change: %v", flow)
	}
	c.must(409, "POST", signInCert+"/activate", confirmed(nil))
}

func TestSAMLApprovalNeedsAFreshSignInForExactlyThisRequest(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	s := activateSAML(w)
	w.clk.Advance(time.Minute)
	c, _ := s.signIn(w, entradouble.Admin)
	body := map[string]any{"kind": "single_use", "action": "force_renew", "objects": []map[string]any{{"type": "certificate", "id": w.certID}}, "reason": "planned"}
	const reauth, approvals = "/api/v1/approvals/reauth", "/api/v1/approvals"

	confirmAs := func(l func(samldouble.Request) samldouble.Login) (string, map[string]any) {
		t.Helper()
		out := c.must(200, "POST", reauth, body)
		r := s.request(w, out["url"].(string))
		if !r.ForceAuthn {
			t.Errorf("a confirmation does not force a new sign-in: %+v", r)
		}
		id := out["reauthId"].(string)
		if location := s.answer(c, l(r), r.RelayState); flowOf(location) != id {
			t.Fatalf("confirmation ended at %s", location)
		}
		return id, c.must(200, "GET", "/api/v1/auth/flows/"+id, nil)
	}
	fresh := func(a entradouble.Account) func(samldouble.Request) samldouble.Login {
		return func(r samldouble.Request) samldouble.Login { return s.login(w, r, a) }
	}

	id, flow := confirmAs(fresh(entradouble.Admin))
	if flow["status"] != "confirmed" || flow["confirmedUntil"] == nil {
		t.Fatalf("flow: %v", flow)
	}
	// Exactly this request, once.
	c.must(403, "POST", approvals, with(with(body, "reason", "something else"), "reauthId", id))
	made := c.must(201, "POST", approvals, with(body, "reauthId", id))
	if made["createdByName"] != entradouble.Admin.Name {
		t.Errorf("approval: %v", made)
	}
	c.must(403, "POST", approvals, with(body, "reauthId", id))

	// An authentication from before the confirmation started is not fresh.
	_, flow = confirmAs(func(r samldouble.Request) samldouble.Login {
		l := s.login(w, r, entradouble.Admin)
		l.AuthnInstant = w.clk.Now().Add(-time.Hour)
		return l
	})
	if problem, _ := flow["problem"].(map[string]any); flow["status"] != "failed" || problem["code"] != "auth_not_fresh" {
		t.Errorf("old authentication: %v", flow)
	}
	c.must(403, "POST", approvals, with(body, "reauthId", flow["id"]))

	// Someone else at the same browser.
	_, flow = confirmAs(fresh(entradouble.Operator))
	if problem, _ := flow["problem"].(map[string]any); flow["status"] != "failed" || problem["code"] != "other_account" {
		t.Errorf("another account: %v", flow)
	}
	c.must(403, "POST", approvals, with(body, "reauthId", flow["id"]))

	// Five minutes, counted from the sign-in.
	id, _ = confirmAs(fresh(entradouble.Admin))
	w.clk.Advance(5*time.Minute + time.Second)
	if flow := c.must(200, "GET", "/api/v1/auth/flows/"+id, nil); flow["status"] != "expired" {
		t.Errorf("old confirmation: %v", flow)
	}
	c.must(403, "POST", approvals, with(body, "reauthId", id))
}
