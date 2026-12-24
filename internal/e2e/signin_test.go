package e2e_test

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3filter"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const (
	signInStart    = authn.SignInStartPath
	signInCallback = authn.SignInCallbackPath
	signInConfig   = authn.SignInRoot + "/config"
	signInCert     = authn.SignInRoot + "/credential"
)

// pointAtDirectory replaces the public cloud by the double: the server sends
// its requests there, and the redirect URI is this test server's.
func pointAtDirectory(w *world) *entradouble.Double {
	w.t.Helper()
	d := entradouble.Start(w.t, w.clk, entradouble.Options{})
	attachDirectory(w, d)
	return d
}

func attachDirectory(w *world, d *entradouble.Double) {
	w.app.API.SignIn.Provider.Test = d.Network()
	w.app.API.SignIn.RedirectURI = w.srv.URL + signInCallback
	d.RegisterRedirect(w.srv.URL + signInCallback)
}

// navigate is a browser going to an address of the console: no automatic
// redirect, and a form is posted from another site, as the directory does it.
func (c *client) navigate(method, target string, form url.Values) (int, string, []*http.Cookie) {
	t := c.w.t
	t.Helper()
	if strings.HasPrefix(target, "/") {
		target = c.w.srv.URL + target
	}
	build := func() *http.Request {
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequestWithContext(c.w.ctx, method, target, body)
		if err != nil {
			t.Fatal(err)
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			req.Header.Set("Origin", "https://login.microsoftonline.com")
		}
		return req
	}
	browser := *c.http
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := browser.Do(build())
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	_, _ = c.w.answers.Write(data)
	_, _ = c.w.answers.Write([]byte(resp.Header.Get("Location") + "\n"))
	if resp.StatusCode == http.StatusSeeOther {
		check := build()
		route, params, err := c.w.spec.FindRoute(check)
		if err != nil {
			t.Fatalf("%s %s is not described by openapi.yaml: %v", method, target, err)
		}
		options := &openapi3filter.Options{IncludeResponseStatus: true, AuthenticationFunc: openapi3filter.NoopAuthenticationFunc}
		input := &openapi3filter.RequestValidationInput{Request: check, PathParams: params, Route: route, Options: options}
		if err := openapi3filter.ValidateRequest(c.w.ctx, input); err != nil {
			t.Fatalf("%s %s: accepted a request the spec does not allow: %v", method, target, err)
		}
		c.w.markExercised(method + " " + route.Path)
		out := &openapi3filter.ResponseValidationInput{RequestValidationInput: input, Status: resp.StatusCode, Header: resp.Header, Options: options}
		if err := openapi3filter.ValidateResponse(c.w.ctx, out); err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
	}
	return resp.StatusCode, resp.Header.Get("Location"), resp.Cookies()
}

// problemOf is the problem code of a redirect to the sign-in page.
func problemOf(location string) string {
	u, err := url.Parse(location)
	if err != nil {
		return location
	}
	return u.Query().Get("problem")
}

func flowOf(location string) string {
	u, err := url.Parse(location)
	if err != nil {
		return ""
	}
	return u.Query().Get("flow")
}

// leave starts a sign-in and returns where the browser was sent.
func (c *client) leave() string {
	c.w.t.Helper()
	status, location, _ := c.navigate("GET", signInStart, nil)
	if status != http.StatusSeeOther {
		c.w.t.Fatalf("start: %d %s", status, location)
	}
	return location
}

// comeBack signs in at the directory as a and posts the answer to the console.
func (c *client) comeBack(d *entradouble.Double, authorize string, a entradouble.Account) (string, url.Values) {
	c.w.t.Helper()
	form, err := d.Authorize(authorize, a)
	if err != nil {
		c.w.t.Fatalf("authorize: %v (%s)", err, authorize)
	}
	status, location, _ := c.navigate("POST", signInCallback, form)
	if status != http.StatusSeeOther {
		c.w.t.Fatalf("callback: %d %s", status, location)
	}
	return location, form
}

// directorySignIn signs a person in through the directory.
func (w *world) directorySignIn(d *entradouble.Double, a entradouble.Account) (*client, map[string]any) {
	w.t.Helper()
	c := w.newClient()
	location, _ := c.comeBack(d, c.leave(), a)
	if location != "/" {
		w.t.Fatalf("sign-in of %s ended at %s", a.Name, location)
	}
	session := c.must(200, "GET", "/api/v1/session", nil)
	c.csrf, _ = session["csrfToken"].(string)
	user, _ := session["user"].(map[string]any)
	return c, user
}

// download reads a certificate the way the console's download link does.
func (c *client) download(path string) []byte {
	t := c.w.t
	t.Helper()
	req, err := http.NewRequestWithContext(c.w.ctx, "GET", c.w.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("download %s: %d %v", path, resp.StatusCode, err)
	}
	c.w.markExercised("GET " + path)
	return data
}

// prepareDirectory enters the identifiers, prepares a certificate and registers
// it at the double.
func prepareDirectory(w *world, c *client, d *entradouble.Double) {
	w.t.Helper()
	c.must(200, "PUT", signInConfig, confirmed(map[string]any{"tenantId": entradouble.Tenant, "clientId": entradouble.Client}))
	c.must(200, "POST", signInCert+"/prepare", confirmed(nil))
	if err := d.RegisterCertificate(c.download(signInCert + "/prepared")); err != nil {
		w.t.Fatal(err)
	}
}

// testDirectory runs the test sign-in and returns the finished flow.
func testDirectory(w *world, c *client, d *entradouble.Double, a entradouble.Account) map[string]any {
	w.t.Helper()
	out := c.must(200, "POST", signInCert+"/test", nil)
	location, _ := c.comeBack(d, out["url"].(string), a)
	if flowOf(location) != out["flowId"] {
		w.t.Fatalf("test sign-in ended at %s", location)
	}
	return c.must(200, "GET", "/api/v1/auth/flows/"+out["flowId"].(string), nil)
}

// activateDirectory takes the sign-in from nothing to active.
func activateDirectory(w *world) *entradouble.Double {
	w.t.Helper()
	d := pointAtDirectory(w)
	c := w.admin()
	prepareDirectory(w, c, d)
	if flow := testDirectory(w, c, d, entradouble.Admin); flow["status"] != "confirmed" {
		w.t.Fatalf("test sign-in: %v", flow)
	}
	if out := c.must(200, "POST", signInCert+"/activate", confirmed(nil)); out["active"] != true {
		w.t.Fatalf("activation: %v", out)
	}
	return d
}

func (w *world) count(query string, args ...any) int {
	w.t.Helper()
	var n int
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, query, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// deniedFor counts the audit rows of refusals that name this reason.
func (w *world) deniedFor(reason string) int {
	return w.count(`SELECT COUNT(*) FROM audit_log WHERE outcome='denied' AND detail LIKE ?`, `%"reason":"`+reason+`"%`)
}

func TestDirectorySignInIsLocalOnlyUntilATestedActivation(t *testing.T) {
	w := newWorld(t)
	d := pointAtDirectory(w)
	c := w.admin()
	anonymous := w.newClient()
	options := anonymous.must(200, "GET", "/api/v1/auth/options", nil)
	if options["directory"] != false || options["startUrl"] != "" || options["localSignIn"] != "all" || options["problem"] != nil {
		t.Errorf("options before: %v", options)
	}
	if got := problemOf(anonymous.leave()); got != "sign_in_not_configured" {
		t.Errorf("start before setup: %s", got)
	}
	config := c.must(200, "GET", signInConfig, nil)
	if config["redirectUri"] != w.srv.URL+signInCallback || config["redirectUriIsIpAddress"] != true || config["redirectUriHostAllowed"] != true ||
		config["localSignIn"] != "break_glass_only" || config["active"] != false {
		t.Errorf("config before: %v", config)
	}
	c.must(409, "POST", signInCert+"/prepare", confirmed(nil)) // no identifiers yet
	c.must(400, "PUT", signInConfig, confirmed(map[string]any{"tenantId": "common", "clientId": entradouble.Client}))
	c.must(400, "PUT", signInConfig, confirmed(map[string]any{"tenantId": entradouble.Tenant, "clientId": entradouble.Client, "localSignIn": "none"}))
	c.must(409, "POST", signInCert+"/test", nil)
	prepareDirectory(w, c, d)
	c.must(409, "POST", signInCert+"/prepare", confirmed(nil))
	c.must(409, "POST", signInCert+"/activate", confirmed(nil)) // not tested

	// A test with an account that is not an administrator does not count.
	flow := testDirectory(w, c, d, entradouble.Operator)
	if flow["status"] != "failed" || flow["problem"].(map[string]any)["code"] != "role_not_admin" {
		t.Errorf("test as operator: %v", flow)
	}
	c.must(409, "POST", signInCert+"/activate", confirmed(nil))
	// A registration that does not send auth_time is found at the test, before
	// the first approval needs it.
	d.Set(entradouble.Faults{Claims: func(m map[string]any) { delete(m, "auth_time") }})
	flow = testDirectory(w, c, d, entradouble.Admin)
	if flow["status"] != "failed" || flow["problem"].(map[string]any)["code"] != "auth_time_missing" {
		t.Errorf("test without auth_time: %v", flow)
	}
	// Model an Entra assertion whose issue and validity timestamps predate
	// the initiating request, even though the administrator just signed in.
	d.Set(entradouble.Faults{Claims: func(m map[string]any) {
		at := w.clk.Now().Add(-5 * time.Minute).Unix()
		m["iat"], m["nbf"] = at, at
	}})
	if flow = testDirectory(w, c, d, entradouble.Admin); flow["status"] != "confirmed" {
		t.Fatalf("test as admin: %v", flow)
	}
	if n := w.count(`SELECT COUNT(*) FROM users`); n != 1 {
		t.Errorf("a test sign-in created a user: %d", n)
	}
	d.Set(entradouble.Faults{})
	// A test counts for half an hour.
	w.clk.Advance(31 * time.Minute)
	c = w.admin()
	c.must(409, "POST", signInCert+"/activate", confirmed(nil))
	testDirectory(w, c, d, entradouble.Admin)
	config = c.must(200, "POST", signInCert+"/activate", confirmed(nil))
	if config["active"] != true || config["prepared"] != nil || config["certificate"] == nil || config["canActivate"] != false {
		t.Errorf("after activation: %v", config)
	}
	options = anonymous.must(200, "GET", "/api/v1/auth/options", nil)
	if options["directory"] != true || options["startUrl"] != signInStart || options["localSignIn"] != "break_glass_only" || options["canonicalOrigin"] != w.srv.URL {
		t.Errorf("options after: %v", options)
	}
	got := anonymous.must(200, "GET", "/api/v1/auth/options?problem=no_role", nil)
	if problem, _ := got["problem"].(map[string]any); problem == nil || !strings.Contains(problem["message"].(string), "no VERNIMP role") {
		t.Errorf("problem sentence: %v", got)
	}
	if got = anonymous.must(200, "GET", "/api/v1/auth/options?problem=%3Cscript%3E", nil); got["problem"] != nil {
		t.Errorf("an unknown problem code was answered: %v", got)
	}
	actions := w.auditActions()
	for _, want := range []string{"sign_in.configured", "sign_in.credential_prepared", "sign_in.tested", "sign_in.credential_activated"} {
		if actions[want] == 0 {
			t.Errorf("no %s in the audit log: %v", want, actions)
		}
	}
}

func TestDirectorySignInActivationRequiresTestAtConfiguredRedirect(t *testing.T) {
	w := newWorld(t)
	d := pointAtDirectory(w)
	c := w.admin()
	prepareDirectory(w, c, d)
	if testDirectory(w, c, d, entradouble.Admin)["status"] != "confirmed" {
		t.Fatal("administrator test failed")
	}
	f := w.app.API.SignIn
	check := func(want bool) {
		t.Helper()
		config := c.must(200, "GET", signInConfig, nil)
		if config["canActivate"] != want || (config["testedAt"] != nil) != want || (f.CheckActivate(w.ctx) == nil) != want {
			t.Fatal("test result did not follow the exact redirect URI")
		}
	}
	check(true)
	registered := f.RedirectURI
	f.RedirectURI = "https://console.example.test" + signInCallback
	check(false)
	c.must(409, "POST", signInCert+"/activate", confirmed(nil))
	f.RedirectURI = registered
	check(true)

	// A test saved by a previous release has no proof of which URI it used.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, "UPDATE sign_in_settings SET tested_redirect_uri=''"); err != nil {
		t.Fatal(err)
	}
	check(false)
	c.must(409, "POST", signInCert+"/activate", confirmed(nil))
	testDirectory(w, c, d, entradouble.Admin)
	check(true)
	c.must(200, "POST", signInCert+"/activate", confirmed(nil))
}

func TestDirectorySignInRolesFollowTheDirectory(t *testing.T) {
	w := newWorld(t)
	d := activateDirectory(w)
	for _, tc := range []struct {
		account entradouble.Account
		role    string
	}{{entradouble.Admin, "admin"}, {entradouble.Operator, "operator"}, {entradouble.Viewer, "viewer"}} {
		w.clk.Advance(time.Minute)
		c, user := w.directorySignIn(d, tc.account)
		if user["role"] != tc.role || user["name"] != tc.account.Name || user["source"] != "entra" {
			t.Errorf("%s: %v", tc.account.Name, user)
		}
		status, _ := c.do("GET", "/api/v1/users", nil, nil)
		if (status == 200) != (tc.role == "admin") {
			t.Errorf("%s reads users: %d", tc.role, status)
		}
	}
	// The highest of the assigned roles wins.
	both := entradouble.Account{ObjectID: "a0000000-0000-4000-8000-000000000009", Name: "Both‮\n Roles", Roles: []string{"VERNIMP.Viewer", "VERNIMP.Operator", "Other.Admin"}}
	w.clk.Advance(time.Minute)
	if _, user := w.directorySignIn(d, both); user["role"] != "operator" || user["name"] != "Both Roles" {
		t.Errorf("two roles: %v", user)
	}

	// A downgrade applies at the next sign-in, to every session of the person.
	w.clk.Advance(time.Minute)
	earlier, user := w.directorySignIn(d, entradouble.Admin)
	earlier.must(200, "GET", "/api/v1/users", nil)
	lower := entradouble.Admin
	lower.Roles, lower.Name = []string{"VERNIMP.Viewer"}, "Ada Renamed"
	_, again := w.directorySignIn(d, lower)
	if again["id"] != user["id"] || again["role"] != "viewer" || again["name"] != "Ada Renamed" {
		t.Errorf("after the downgrade: %v then %v", user, again)
	}
	earlier.must(403, "GET", "/api/v1/users", nil)
	if w.auditActions()["user.role_changed"] != 1 {
		t.Errorf("role change not audited: %v", w.auditActions())
	}

	// No role: no session, and the ones the person had end.
	lower.Roles = nil
	c := w.newClient()
	if got, _ := c.comeBack(d, c.leave(), lower); problemOf(got) != "no_role" {
		t.Fatalf("no role: %s", got)
	}
	earlier.must(401, "GET", "/api/v1/session", nil)
	c.must(401, "GET", "/api/v1/session", nil)
	w.clk.Advance(time.Minute)
	if got, _ := c.comeBack(d, c.leave(), entradouble.NoRole); problemOf(got) != "no_role" {
		t.Errorf("never a role: %s", got)
	}
	if n := w.count(`SELECT COUNT(*) FROM users WHERE idp_subject=?`, entradouble.NoRole.ObjectID); n != 0 {
		t.Error("a user without a role was created")
	}
	if w.deniedFor("no_role") != 2 {
		t.Errorf("no_role rows: %d", w.deniedFor("no_role"))
	}

	// A disabled user stays out whatever the directory says.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE users SET disabled=1 WHERE idp_subject=?`, entradouble.Operator.ObjectID); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(time.Minute)
	if got, _ := c.comeBack(d, c.leave(), entradouble.Operator); problemOf(got) != "account_disabled" {
		t.Errorf("disabled: %s", got)
	}
}

func TestDirectorySignInRefusesEveryWrongAnswer(t *testing.T) {
	w := newWorld(t)
	d := activateDirectory(w)
	claim := func(name string, value any) entradouble.Faults {
		return entradouble.Faults{Claims: func(m map[string]any) {
			if value == nil {
				delete(m, name)
				return
			}
			m[name] = value
		}}
	}
	at := func(offset time.Duration) int64 { return w.clk.Now().Add(offset).Unix() }
	cases := []struct {
		name  string
		fault func() entradouble.Faults
		want  string
	}{
		{"issuer", func() entradouble.Faults {
			return claim("iss", "https://login.microsoftonline.com/"+entradouble.Client+"/v2.0")
		}, "token_issuer"},
		{"audience", func() entradouble.Faults { return claim("aud", entradouble.Tenant) }, "token_audience"},
		{"second audience", func() entradouble.Faults { return claim("aud", []string{entradouble.Client, entradouble.Tenant}) }, "token_audience"},
		{"authorized party", func() entradouble.Faults { return claim("azp", entradouble.Tenant) }, "token_audience"},
		{"tenant", func() entradouble.Faults { return claim("tid", entradouble.Client) }, "wrong_tenant"},
		{"no tenant", func() entradouble.Faults { return claim("tid", nil) }, "wrong_tenant"},
		{"expired", func() entradouble.Faults { return claim("exp", at(-3*time.Minute)) }, "clock_skew"},
		{"no expiry", func() entradouble.Faults { return claim("exp", nil) }, "token_invalid"},
		{"not yet valid", func() entradouble.Faults { return claim("nbf", at(3*time.Minute)) }, "clock_skew"},
		{"issued in the future", func() entradouble.Faults { return claim("iat", at(3*time.Minute)) }, "clock_skew"},
		{"issued before the sign-in", func() entradouble.Faults { return claim("iat", at(-3*time.Minute)) }, "clock_skew"},
		{"too old even with matching not-before", func() entradouble.Faults {
			return entradouble.Faults{Claims: func(m map[string]any) {
				m["iat"], m["nbf"] = at(-8*time.Minute), at(-8*time.Minute)
			}}
		}, "clock_skew"},
		{"no issue time", func() entradouble.Faults { return claim("iat", nil) }, "token_invalid"},
		{"other nonce", func() entradouble.Faults { return claim("nonce", "someone-elses-nonce") }, "token_nonce"},
		{"no nonce", func() entradouble.Faults { return claim("nonce", nil) }, "token_nonce"},
		{"no object id", func() entradouble.Faults { return claim("oid", nil) }, "token_identity"},
		{"object id of another form", func() entradouble.Faults { return claim("oid", "ada@example.test") }, "token_identity"},
		{"unsigned", func() entradouble.Faults { return entradouble.Faults{Algorithm: "none"} }, "token_algorithm"},
		{"public key as secret", func() entradouble.Faults { return entradouble.Faults{Algorithm: "HS256"} }, "token_algorithm"},
		{"PS256", func() entradouble.Faults { return entradouble.Faults{Algorithm: "PS256"} }, "token_algorithm"},
		{"another key", func() entradouble.Faults { return entradouble.Faults{WrongKey: true} }, "token_signature"},
		{"unknown key", func() entradouble.Faults { return entradouble.Faults{KeyID: "nobody"} }, "token_signature"},
		{"certificate refused", func() entradouble.Faults {
			return entradouble.Faults{TokenStatus: 401, TokenError: "invalid_client", TokenDescription: "AADSTS700027: no"}
		}, "credential_rejected"},
		{"code refused", func() entradouble.Faults {
			return entradouble.Faults{TokenStatus: 400, TokenError: "invalid_grant", TokenDescription: "AADSTS70008: expired"}
		}, "code_refused"},
		{"token endpoint failing", func() entradouble.Faults { return entradouble.Faults{TokenStatus: 503} }, "provider_unreachable"},
	}
	for _, tc := range cases {
		w.clk.Advance(2 * time.Minute)
		d.Set(entradouble.Faults{})
		c := w.newClient()
		authorize := c.leave()
		d.Set(tc.fault())
		before := w.deniedFor(tc.want)
		location, _ := c.comeBack(d, authorize, entradouble.Admin)
		if problemOf(location) != tc.want {
			t.Errorf("%s: ended at %s, want %s", tc.name, location, tc.want)
		}
		c.must(401, "GET", "/api/v1/session", nil)
		// A code the endpoint refused is folded with other refusals.
		if tc.want != "code_refused" && w.deniedFor(tc.want) != before+1 {
			t.Errorf("%s: not audited with its cause", tc.name)
		}
	}
	if n := w.count(`SELECT COUNT(*) FROM users`); n != 1 {
		t.Errorf("a refused sign-in left a user behind: %d", n)
	}
	// Within the allowed difference of the clocks it still works.
	w.clk.Advance(2 * time.Minute)
	d.Set(entradouble.Faults{Claims: func(m map[string]any) {
		m["iat"], m["nbf"], m["exp"] = at(90*time.Second), at(90*time.Second), at(time.Hour)
	}})
	w.directorySignIn(d, entradouble.Admin)

	// A new signing key is fetched when a token names it.
	d.Set(entradouble.Faults{})
	if err := d.Rotate(); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(2 * time.Minute)
	keys, _ := d.Counts()
	w.directorySignIn(d, entradouble.Admin)
	if after, _ := d.Counts(); after != keys+1 {
		t.Errorf("key requests after a rotation: %d, then %d", keys, after)
	}
	// Unknown names do not make the server ask more than once a minute.
	w.clk.Advance(2 * time.Minute)
	d.Set(entradouble.Faults{KeyID: "nobody"})
	keys, _ = d.Counts()
	for range 3 {
		c := w.newClient()
		c.comeBack(d, c.leave(), entradouble.Admin)
	}
	if after, _ := d.Counts(); after != keys+1 {
		t.Errorf("key requests for unknown names: %d, then %d", keys, after)
	}

	// A rotated key and a key endpoint that fails: refused, with that cause.
	for _, faults := range []entradouble.Faults{{KeysStatus: 500}, {Keys: `{"keys":[]}`}, {Keys: `not json`}} {
		if err := d.Rotate(); err != nil {
			t.Fatal(err)
		}
		w.clk.Advance(2 * time.Minute)
		d.Set(entradouble.Faults{})
		c := w.newClient()
		// Fresh enough keys at the start, none for the new name afterwards.
		authorize := c.leave()
		d.Set(faults)
		if location, _ := c.comeBack(d, authorize, entradouble.Admin); problemOf(location) != "signing_keys_unavailable" {
			t.Errorf("keys %+v: %s", faults, location)
		}
	}
}

func TestDirectorySignInStateIsSingleUseAndBoundToTheBrowser(t *testing.T) {
	w := newWorld(t)
	d := activateDirectory(w)
	c := w.newClient()
	status, authorize, cookies := c.navigate("GET", signInStart, nil)
	if status != 303 || len(cookies) != 1 {
		t.Fatalf("start: %d %s %v", status, authorize, cookies)
	}
	binding := cookies[0]
	if binding.Name != authn.SignInCookie || !binding.Secure || !binding.HttpOnly || binding.SameSite != http.SameSiteNoneMode ||
		binding.Path != "/" || binding.MaxAge != 600 || binding.Domain != "" {
		t.Errorf("binding cookie: %+v", binding)
	}
	u := mustURL(t, authorize)
	q := u.Query()
	if q.Get("response_mode") != "form_post" || q.Get("scope") != "openid profile" || q.Get("code_challenge_method") != "S256" ||
		q.Get("prompt") != "" || q.Get("redirect_uri") != w.srv.URL+signInCallback {
		t.Errorf("authorization request: %s", authorize)
	}
	form, err := d.Authorize(authorize, entradouble.Admin)
	if err != nil {
		t.Fatal(err)
	}
	// Someone who saw the state, in a browser without the cookie.
	other := w.newClient()
	if _, location, _ := other.navigate("POST", signInCallback, form); problemOf(location) != "sign_in_expired" {
		t.Errorf("without the cookie: %s", location)
	}
	// ... or with the cookie of a sign-in of their own.
	other.leave()
	if _, location, _ := other.navigate("POST", signInCallback, form); problemOf(location) != "sign_in_expired" {
		t.Errorf("with another cookie: %s", location)
	}
	// ... or with the right value under a name another host of the domain could
	// set. A cookie of the flow's own name with a Domain attribute never gets
	// this far: browsers refuse to store it, because of the __Host- prefix and
	// the attributes checked above. A server cannot see a Domain attribute.
	if !strings.HasPrefix(authn.SignInCookie, "__Host-") {
		t.Errorf("the binding cookie can be planted from a sibling host: %s", authn.SignInCookie)
	}
	for _, name := range []string{"__Secure-vernimp_signin", "vernimp_signin", "__host-vernimp_signin", authn.SignInCookie + "_1"} {
		planted := w.newClient()
		planted.http.Jar.SetCookies(mustURL(t, w.srv.URL), []*http.Cookie{{Name: name, Value: binding.Value, Path: "/", Secure: true}})
		if _, location, _ := planted.navigate("POST", signInCallback, form); problemOf(location) != "sign_in_expired" {
			t.Errorf("the flow's value in a cookie named %s: %s", name, location)
		}
	}
	wrong := maps.Clone(form)
	wrong.Set("state", "not-a-state")
	if _, location, set := c.navigate("POST", signInCallback, wrong); problemOf(location) != "sign_in_expired" || len(set) != 0 {
		t.Errorf("wrong state: %s %v", location, set)
	}
	// None of that spent the flow.
	_, location, set := c.navigate("POST", signInCallback, form)
	if location != "/" {
		t.Fatalf("the right browser: %s", location)
	}
	var session, cleared *http.Cookie
	for _, cookie := range set {
		switch cookie.Name {
		case httpapi.CookieName:
			session = cookie
		case authn.SignInCookie:
			cleared = cookie
		}
	}
	if session == nil || session.SameSite != http.SameSiteStrictMode || !session.HttpOnly || !session.Secure || cleared == nil || cleared.MaxAge >= 0 ||
		cleared.Path != "/" || cleared.Domain != "" || !cleared.Secure {
		t.Errorf("cookies after sign-in: %v", set)
	}
	// Replaying the whole answer, with the cookie put back, makes nothing.
	sessions := w.count(`SELECT COUNT(*) FROM sessions`)
	c.http.Jar.SetCookies(mustURL(t, w.srv.URL+signInCallback), []*http.Cookie{{Name: authn.SignInCookie, Value: binding.Value, Path: "/", Secure: true}})
	if _, location, _ := c.navigate("POST", signInCallback, form); problemOf(location) != "sign_in_expired" {
		t.Errorf("replay: %s", location)
	}
	if w.count(`SELECT COUNT(*) FROM sessions`) != sessions {
		t.Error("a replay made a session")
	}

	// The code of one sign-in does not serve another: the verifier differs.
	w.clk.Advance(time.Minute)
	first, second := w.newClient(), w.newClient()
	stolen, err := d.Authorize(first.leave(), entradouble.Admin)
	if err != nil {
		t.Fatal(err)
	}
	own, err := d.Authorize(second.leave(), entradouble.Viewer)
	if err != nil {
		t.Fatal(err)
	}
	own.Set("code", stolen.Get("code"))
	if _, location, _ := second.navigate("POST", signInCallback, own); problemOf(location) != "code_refused" {
		t.Errorf("a code of another sign-in: %s", location)
	}

	// Ten minutes at most.
	w.clk.Advance(time.Minute)
	late := w.newClient()
	authorize = late.leave()
	w.clk.Advance(10 * time.Minute)
	if location, _ := late.comeBack(d, authorize, entradouble.Admin); problemOf(location) != "sign_in_expired" {
		t.Errorf("late: %s", location)
	}

	// A change of the application while someone is at the directory.
	w.clk.Advance(time.Minute)
	slow := w.newClient()
	authorize = slow.leave()
	w.admin().must(200, "PUT", signInConfig, confirmed(map[string]any{"tenantId": entradouble.Tenant, "clientId": "99999999-7777-4888-8999-aaaaaaaaaaaa"}))
	if location, _ := slow.comeBack(d, authorize, entradouble.Admin); problemOf(location) != "sign_in_settings_changed" {
		t.Errorf("settings changed: %s", location)
	}
}

func TestDirectorySignInCancelledAndNotAssigned(t *testing.T) {
	w := newWorld(t)
	d := activateDirectory(w)
	for _, tc := range []struct{ fields, want string }{
		{"error=access_denied", "sign_in_cancelled"},
		{"error=access_denied&error_description=AADSTS50105%3A+Your+administrator+has+configured+the+application+CANARY-description", "account_not_assigned"},
		{"error=server_error&error_description=CANARY-description", "provider_refused"},
		{"error=" + url.QueryEscape("<b>CANARY-description</b>"), "provider_refused"},
		{"code=", "provider_refused"},
	} {
		w.clk.Advance(2 * time.Minute)
		c := w.newClient()
		state := mustURL(t, c.leave()).Query().Get("state")
		form, err := url.ParseQuery(tc.fields)
		if err != nil {
			t.Fatal(err)
		}
		form.Set("state", state)
		if _, location, _ := c.navigate("POST", signInCallback, form); problemOf(location) != tc.want {
			t.Errorf("%s: %s, want %s", tc.fields, location, tc.want)
		}
	}
	if w.count(`SELECT COUNT(*) FROM audit_log WHERE detail LIKE '%CANARY-description%'`) != 0 {
		t.Error("the provider's description reached the audit log")
	}
	if strings.Contains(w.logs.String(), "CANARY-description") {
		t.Error("the provider's description reached the log")
	}
	_ = d
}

func TestBreakGlassSignIn(t *testing.T) {
	w := newWorld(t)
	operator := w.user("operator")
	viewer := w.user("viewer")
	d := activateDirectory(w)
	// Sessions of other local users ended at activation.
	operator.must(401, "GET", "/api/v1/session", nil)
	viewer.must(401, "GET", "/api/v1/session", nil)
	w.clk.Advance(time.Minute)
	refused := w.newClient()
	out := refused.must(403, "POST", "/api/v1/session", map[string]any{"username": "operator-user", "password": userPassword})
	if !strings.Contains(out["error"].(string), "break-glass") {
		t.Errorf("refusal: %v", out)
	}
	// A wrong password is still just a wrong password.
	refused.must(401, "POST", "/api/v1/session", map[string]any{"username": "operator-user", "password": "wrong-password-here"})
	if w.deniedFor("local_sign_in_restricted") != 1 {
		t.Errorf("restricted sign-in rows: %d", w.deniedFor("local_sign_in_restricted"))
	}
	admin := w.admin()
	admin.must(200, "GET", "/api/v1/users", nil)
	// A user of the directory has no password to guess.
	_, directory := w.directorySignIn(d, entradouble.Operator)
	var username string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT username FROM users WHERE id=?`, directory["id"]).Scan(&username); err != nil {
		t.Fatal(err)
	}
	for _, password := range []string{"", "no such user has this password", userPassword} {
		w.clk.Advance(time.Minute)
		refused.must(401, "POST", "/api/v1/session", map[string]any{"username": username, "password": password})
	}

	// The restriction can be lifted, and set again.
	admin = w.admin()
	admin.must(200, "PUT", signInConfig, confirmed(map[string]any{"tenantId": entradouble.Tenant, "clientId": entradouble.Client, "localSignIn": "all"}))
	operator = w.user("operator")
	admin.must(200, "PUT", signInConfig, confirmed(map[string]any{"tenantId": entradouble.Tenant, "clientId": entradouble.Client, "localSignIn": "break_glass_only"}))
	operator.must(401, "GET", "/api/v1/session", nil)

	// Without a local administrator there is no restriction to put in force.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE users SET disabled=1 WHERE username='admin'`); err != nil {
		t.Fatal(err)
	}
	err := w.app.API.SignIn.Configure(w.ctx, "system", entradouble.Tenant, entradouble.Client, "break_glass_only", 0, nil, authn.EntraOptions{})
	if err == nil || !strings.Contains(err.Error(), "no local administrator") {
		t.Errorf("restriction without a way in: %v", err)
	}
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE users SET disabled=0 WHERE username='admin'`); err != nil {
		t.Fatal(err)
	}

	// Deactivating ends the directory sessions and opens local sign-in again.
	w.clk.Advance(time.Minute)
	c, _ := w.directorySignIn(d, entradouble.Admin)
	w.admin().must(200, "POST", authn.SignInRoot+"/deactivate", confirmed(nil))
	c.must(401, "GET", "/api/v1/session", nil)
	w.user("operator")
	w.admin().must(409, "POST", authn.SignInRoot+"/deactivate", confirmed(nil))
	if got := problemOf(w.newClient().leave()); got != "sign_in_not_configured" {
		t.Errorf("start after deactivation: %s", got)
	}
}

// The limit is on sign-ins that fail or never come back: people behind one
// address who get in do not use it up, however many they are.
func TestDirectorySignInThatSucceedsCostsTheSourceNothing(t *testing.T) {
	w := newWorld(t)
	w.app.API.Limits = httpapi.Limits{SignInBurst: 3, SignInEvery: time.Hour}
	d := activateDirectory(w)
	for range 20 {
		w.directorySignIn(d, entradouble.Operator)
	}
	// One that is only started keeps its token.
	for range 18 {
		w.newClient().leave()
	}
	status, location, _ := w.newClient().navigate("GET", signInStart, nil)
	if status != http.StatusSeeOther || problemOf(location) != "sign_in_busy" {
		t.Errorf("one more sign-in that was never finished: %d %s", status, location)
	}
}

func TestDirectoryUnreachable(t *testing.T) {
	w := newWorld(t)
	d := activateDirectory(w)
	// The session is younger than the keys, so that it outlives their freshness.
	w.clk.Advance(20 * time.Minute)
	c, _ := w.directorySignIn(d, entradouble.Operator)
	w.clk.Advance(5 * time.Minute)
	d.Set(entradouble.Faults{Down: true})

	// Signing in at the directory fails at the answer, with the keys at hand.
	// Once they are old, the browser is not even sent away.
	w.clk.Advance(20 * time.Minute)
	c.must(200, "GET", "/api/v1/session", nil)
	w.clk.Advance(25 * time.Minute)
	c.must(200, "GET", "/api/v1/session", nil)
	anonymous := w.newClient()
	if got := problemOf(anonymous.leave()); got != "provider_unreachable" {
		t.Fatalf("start while down: %s", got)
	}
	options := anonymous.must(200, "GET", "/api/v1/auth/options?problem=provider_unreachable", nil)
	if options["unreachable"] != true || !strings.Contains(options["problem"].(map[string]any)["message"].(string), "local administrator") {
		t.Errorf("options while down: %v", options)
	}
	// Sessions go on, and break-glass works.
	c.must(200, "GET", "/api/v1/session", nil)
	w.admin().must(200, "GET", "/api/v1/users", nil)

	d.Set(entradouble.Faults{})
	w.clk.Advance(6 * time.Minute)
	w.directorySignIn(d, entradouble.Admin)
	if got := anonymous.must(200, "GET", "/api/v1/auth/options", nil); got["unreachable"] != false {
		t.Errorf("options after: %v", got)
	}

	// With the keys at hand the browser goes, and the exchange fails.
	authorize := anonymous.leave()
	d.Set(entradouble.Faults{TokenStatus: 502})
	if location, _ := anonymous.comeBack(d, authorize, entradouble.Admin); problemOf(location) != "provider_unreachable" {
		t.Errorf("exchange while down: %s", location)
	}
}

// approvalWorld has a certificate to approve something for, the directory
// sign-in active and an administrator signed in through it.
func approvalWorld(t *testing.T) (*world, *entradouble.Double, *client, map[string]any) {
	t.Helper()
	w := newWorld(t)
	w.configure(options{})
	d := activateDirectory(w)
	c, _ := w.directorySignIn(d, entradouble.Admin)
	body := map[string]any{"kind": "single_use", "action": "force_renew", "objects": []map[string]any{{"type": "certificate", "id": w.certID}}, "reason": "planned"}
	return w, d, c, body
}

func with(body map[string]any, key string, value any) map[string]any {
	out := maps.Clone(body)
	out[key] = value
	return out
}

// confirm signs in again for an approval and returns the confirmation.
func confirm(w *world, d *entradouble.Double, c *client, path string, body map[string]any, a entradouble.Account) (string, map[string]any) {
	w.t.Helper()
	out := c.must(200, "POST", path, body)
	location, _ := c.comeBack(d, out["url"].(string), a)
	reauthID := out["reauthId"].(string)
	if flowOf(location) != reauthID {
		w.t.Fatalf("confirmation ended at %s", location)
	}
	return reauthID, c.must(200, "GET", "/api/v1/auth/flows/"+reauthID, nil)
}

func TestDirectoryApprovalNeedsAFreshSignInForExactlyThisRequest(t *testing.T) {
	w, d, c, body := approvalWorld(t)
	const reauth, approvals = "/api/v1/approvals/reauth", "/api/v1/approvals"

	// Neither a password nor nothing does.
	c.must(400, "POST", approvals, with(body, "password", adminPassword))
	c.must(400, "POST", approvals, body)
	c.must(403, "POST", approvals, with(body, "reauthId", "sfl_unknown"))

	out := c.must(200, "POST", reauth, body)
	q := mustURL(t, out["url"].(string)).Query()
	if q.Get("prompt") != "login" || q.Get("max_age") != "0" {
		t.Errorf("a confirmation does not ask to sign in again: %v", out["url"])
	}
	pending := out["reauthId"].(string)
	if flow := c.must(200, "GET", "/api/v1/auth/flows/"+pending, nil); flow["status"] != "pending" {
		t.Errorf("before the sign-in: %v", flow)
	}
	c.must(403, "POST", approvals, with(body, "reauthId", pending))

	id, flow := confirm(w, d, c, reauth, body, entradouble.Admin)
	request, _ := flow["request"].(map[string]any)
	if flow["status"] != "confirmed" || flow["confirmedUntil"] == nil || request["reason"] != "planned" || request["action"] != "force_renew" {
		t.Fatalf("flow: %v", flow)
	}
	// Another request, another session, another person: no.
	c.must(403, "POST", approvals, with(with(body, "reason", "something else"), "reauthId", id))
	standing := map[string]any{"kind": "standing", "certificateId": w.certID, "scopeHash": w.standingScopeHash(c, w.certID), "actions": []string{"renew"}, "reason": "planned"}
	c.must(403, "POST", approvals, with(standing, "reauthId", id))
	c.must(403, "POST", approvals, with(with(body, "expiresInMinutes", 90), "reauthId", id))
	second, _ := w.directorySignIn(d, entradouble.Admin)
	second.must(404, "GET", "/api/v1/auth/flows/"+id, nil)
	second.must(403, "POST", approvals, with(body, "reauthId", id))
	local := w.admin()
	local.must(400, "POST", approvals, with(body, "reauthId", id))
	local.must(404, "GET", "/api/v1/auth/flows/"+id, nil)
	local.must(409, "POST", reauth, body)

	made := c.must(201, "POST", approvals, with(body, "reauthId", id))
	if made["createdByName"] != entradouble.Admin.Name {
		t.Errorf("approval: %v", made)
	}
	c.must(403, "POST", approvals, with(body, "reauthId", id)) // once
	if flow := c.must(200, "GET", "/api/v1/auth/flows/"+id, nil); flow["status"] != "used" {
		t.Errorf("after use: %v", flow)
	}

	// Five minutes, counted from the sign-in.
	id, _ = confirm(w, d, c, reauth, body, entradouble.Admin)
	w.clk.Advance(5*time.Minute + time.Second)
	if flow := c.must(200, "GET", "/api/v1/auth/flows/"+id, nil); flow["status"] != "expired" {
		t.Errorf("old confirmation: %v", flow)
	}
	c.must(403, "POST", approvals, with(body, "reauthId", id))

	// Someone else confirming at the same browser.
	_, flow = confirm(w, d, c, reauth, body, entradouble.Operator)
	if flow["status"] != "failed" || flow["problem"].(map[string]any)["code"] != "other_account" {
		t.Errorf("another account: %v", flow)
	}
	c.must(403, "POST", approvals, with(body, "reauthId", flow["id"]))

	// The directory has to say that the person signed in just now.
	for name, tc := range map[string]struct {
		value any
		want  string
	}{
		"old":     {w.clk.Now().Add(-time.Hour).Unix(), "auth_not_fresh"},
		"missing": {nil, "auth_time_missing"},
		"future":  {w.clk.Now().Add(time.Hour).Unix(), "clock_skew"},
	} {
		d.Set(entradouble.Faults{Claims: func(m map[string]any) {
			if tc.value == nil {
				delete(m, "auth_time")
				return
			}
			m["auth_time"] = tc.value
		}})
		_, flow = confirm(w, d, c, reauth, body, entradouble.Admin)
		problem, _ := flow["problem"].(map[string]any)
		if flow["status"] != "failed" || problem["code"] != tc.want {
			t.Errorf("auth_time %s: %v", name, flow)
		}
		c.must(403, "POST", approvals, with(body, "reauthId", flow["id"]))
	}
	d.Set(entradouble.Faults{})

	// A role taken away is noticed at the confirmation.
	demoted := entradouble.Admin
	demoted.Roles = []string{"VERNIMP.Operator"}
	id, _ = confirm(w, d, c, reauth, body, demoted)
	status, _ := c.do("POST", approvals, with(body, "reauthId", id), nil)
	if status != 403 {
		t.Errorf("approval after losing the role: %d", status)
	}
	if w.auditActions()["session.reauthenticate"] == 0 {
		t.Error("confirmations are not audited")
	}
}

func TestDirectoryUpdateInstallNeedsAFreshSignIn(t *testing.T) {
	w, d, c, body := approvalWorld(t)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, updates.Inbox), 0o700); err != nil {
		t.Fatal(err)
	}
	candidate := updates.Candidate{Version: "2.0.0", ReleaseID: 2, AssetID: 3, Size: 4, Commit: strings.Repeat("a", 40), Digest: strings.Repeat("b", 64)}
	s := w.app.Service.Updates
	s.Dir, s.Repository, s.Version, s.Source = dir, "example/repo", "1.0.0", updateCatalog{candidate}
	c.must(200, "POST", "/api/v1/updates/check", nil)
	selection := map[string]any{"version": candidate.Version, "releaseId": candidate.ReleaseID}
	c.must(202, "POST", "/api/v1/updates/prepare", selection)
	respondUpdate(t, dir, updates.Status{State: updates.Prepared, Installed: s.Version, Candidate: &candidate, ChangedAt: w.clk.Now()})
	const install = "/api/v1/updates/install"
	c.must(400, "POST", install, selection)
	c.must(400, "POST", install, with(selection, "password", adminPassword))
	// A confirmation of an approval is not one of an installation.
	approvalID, _ := confirm(w, d, c, "/api/v1/approvals/reauth", body, entradouble.Admin)
	c.must(403, "POST", install, with(selection, "reauthId", approvalID))
	id, flow := confirm(w, d, c, install+"/reauth", selection, entradouble.Admin)
	if flow["purpose"] != "update_install" || flow["status"] != "confirmed" {
		t.Fatalf("flow: %v", flow)
	}
	c.must(403, "POST", "/api/v1/approvals", with(body, "reauthId", id))
	c.must(202, "POST", install, with(selection, "reauthId", id))
}

func TestDirectorySignInOnlyAtTheRegisteredAddress(t *testing.T) {
	w := newWorld(t)
	activateDirectory(w)
	w.app.API.AllowedHosts = []string{"127.0.0.1", "localhost"}
	alias := "https://localhost:" + mustURL(t, w.srv.URL).Port()
	elsewhere := func(host, path string) (int, string) {
		req, err := http.NewRequestWithContext(w.ctx, "GET", w.srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		browser := *w.newClient().http
		browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Location")
	}
	host := mustURL(t, alias).Host
	status, location := elsewhere(host, signInStart)
	if status != 303 || location != w.srv.URL+signInStart+"?canonical=1" {
		t.Errorf("another name: %d %s", status, location)
	}
	if _, location = elsewhere(host, signInStart+"?canonical=1"); problemOf(location) != "wrong_address" {
		t.Errorf("another name, twice: %s", location)
	}
	w.app.API.SignIn.RedirectURI = "https://console.example.test" + signInCallback
	if _, location = elsewhere(host, signInStart); problemOf(location) != "redirect_host_not_allowed" {
		t.Errorf("an address that is not served: %s", location)
	}
	c := w.admin()
	c.must(409, "POST", signInCert+"/test", nil)
}

func TestDirectorySignInCertificateReplacementAndExpiry(t *testing.T) {
	w := newWorld(t)
	d := activateDirectory(w)
	c := w.admin()
	first := c.must(200, "GET", signInConfig, nil)["certificate"].(map[string]any)
	c.must(200, "POST", signInCert+"/prepare", confirmed(nil))
	c.must(200, "DELETE", signInCert+"/prepared", nil)
	c.must(404, "DELETE", signInCert+"/prepared", nil)
	c.must(200, "POST", signInCert+"/prepare", confirmed(nil))
	if n := w.count(`SELECT COUNT(*) FROM secrets WHERE purpose='sign_in_certificate'`); n != 2 {
		t.Fatalf("keys while a replacement is prepared: %d", n)
	}
	// Until the replacement is registered its test fails, and sign-in goes on
	// with the active one.
	flow := testDirectory(w, c, d, entradouble.Admin)
	if flow["status"] != "failed" || flow["problem"].(map[string]any)["code"] != "credential_rejected" {
		t.Errorf("unregistered: %v", flow)
	}
	w.directorySignIn(d, entradouble.Viewer)
	if err := d.RegisterCertificate(c.download(signInCert + "/prepared")); err != nil {
		t.Fatal(err)
	}
	testDirectory(w, c, d, entradouble.Admin)
	config := c.must(200, "POST", signInCert+"/activate", confirmed(nil))
	second := config["certificate"].(map[string]any)
	if second["sha256"] == first["sha256"] || config["prepared"] != nil {
		t.Errorf("after replacement: %v", config)
	}
	if n := w.count(`SELECT COUNT(*) FROM secrets WHERE purpose='sign_in_certificate'`); n != 1 {
		t.Errorf("the replaced key is still there: %d", n)
	}
	w.clk.Advance(time.Minute)
	w.directorySignIn(d, entradouble.Viewer)

	open := func() int {
		return w.count(`SELECT COUNT(*) FROM alerts WHERE condition='sign_in_certificate_expiry' AND closed_ms IS NULL`)
	}
	if err := w.app.API.SignIn.CheckCertificate(w.ctx); err != nil || open() != 0 {
		t.Fatalf("a new certificate: %v %d", err, open())
	}
	w.clk.Advance(340 * 24 * time.Hour)
	if err := w.app.API.SignIn.CheckCertificate(w.ctx); err != nil || open() != 1 {
		t.Fatalf("an expiring certificate: %v %d", err, open())
	}
	alerts := w.admin().must(200, "GET", "/api/v1/alerts", nil)
	if !strings.Contains(fmt.Sprint(alerts), "Sign-in certificate needs renewal") {
		t.Errorf("alert: %v", alerts)
	}
	w.admin().must(200, "POST", authn.SignInRoot+"/deactivate", confirmed(nil))
	if err := w.app.API.SignIn.CheckCertificate(w.ctx); err != nil || open() != 0 {
		t.Errorf("after deactivation: %v %d", err, open())
	}
}

// Codes, assertions and tokens appear in no answer, log, audit row or table.
func TestDirectorySignInSecretsNeverLeave(t *testing.T) {
	w, d, c, body := approvalWorld(t)
	id, _ := confirm(w, d, c, "/api/v1/approvals/reauth", body, entradouble.Admin)
	c.must(201, "POST", "/api/v1/approvals", with(body, "reauthId", id))
	// Failures too.
	for _, faults := range []entradouble.Faults{{WrongKey: true}, {TokenStatus: 401, TokenError: "invalid_client"}} {
		w.clk.Advance(2 * time.Minute)
		d.Set(entradouble.Faults{})
		anonymous := w.newClient()
		authorize := anonymous.leave()
		d.Set(faults)
		anonymous.comeBack(d, authorize, entradouble.Admin)
	}
	if err := w.app.Audit.Flush(w.ctx, true); err != nil {
		t.Fatal(err)
	}
	var stored bytes.Buffer
	for _, name := range []string{"vernimp.db", "vernimp.db-wal"} {
		data, err := os.ReadFile(filepath.Join(w.dir, name))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		stored.Write(data)
	}
	secrets := d.Secrets()
	if len(secrets) < 6 {
		t.Fatalf("the double kept %d secrets", len(secrets))
	}
	for i, secret := range secrets {
		for where, text := range map[string]string{"an answer": w.answers.String(), "the log": w.logs.String(), "the database": stored.String()} {
			if strings.Contains(text, secret) {
				t.Errorf("secret %d of %d (%.8s...) is in %s", i, len(secrets), secret, where)
			}
		}
	}
}

// exerciseSignInRoutes drives every route of the directory sign-in once.
func exerciseSignInRoutes(w *world, c *client) {
	w.t.Helper()
	d := pointAtDirectory(w)
	c.must(200, "GET", "/api/v1/auth/options", nil)
	c.must(200, "GET", signInConfig, nil)
	c.must(200, "PUT", signInConfig, confirmed(map[string]any{"tenantId": entradouble.Tenant, "clientId": entradouble.Client, "localSignIn": "all"}))
	c.must(200, "POST", signInCert+"/prepare", confirmed(nil))
	c.must(200, "DELETE", signInCert+"/prepared", nil)
	prepareDirectory(w, c, d)
	testDirectory(w, c, d, entradouble.Admin)
	c.must(200, "POST", signInCert+"/activate", confirmed(nil))
	c.download(signInCert)
	external, _ := w.directorySignIn(d, entradouble.Admin)
	external.must(200, "POST", "/api/v1/approvals/reauth", map[string]any{"kind": "single_use", "action": "force_renew", "objects": []map[string]any{{"type": "certificate", "id": w.certID}}})
	external.must(200, "POST", deviceAddressPath+"/reauth", deviceEdit(external.must(200, "GET", deviceAddressPath, nil), "staging", "allow", "10.19.28.1"))
	standing := w.standingFor(c, 60, nil, "renew")
	confirmPath := approvals + "/" + id(w, standing) + "/confirm"
	change := map[string]any{"removeEndDate": true}
	proof, _ := confirm(w, d, external, confirmPath+"/reauth", change, entradouble.Admin)
	external.must(200, "POST", confirmPath, with(change, "reauthId", proof))
	name := w.get("/api/v1/certificates/" + w.certID)["name"].(string)
	external.must(200, "POST", "/api/v1/certificates/"+w.certID+"/name/reauth", renameBody(w, external, name, name+" renamed"))
	c.must(200, "POST", approvals+"/"+id(w, standing)+"/revoke", w.approvalRevokeBody(id(w, standing)))
	offerUpdate(w.t, w)
	external.must(200, "POST", "/api/v1/updates/install/reauth", map[string]any{"version": "2.0.0", "releaseId": 2})
	external.must(200, "POST", "/api/v1/auth/reauth", map[string]any{"action": "sign_in.deactivate"})
	spare := c.must(201, "POST", "/api/v1/users", confirmed(map[string]any{"username": "spare", "password": userPassword, "role": "viewer"}))
	account := "/api/v1/users/" + spare["id"].(string)
	c.must(200, "GET", account+"/approvals", nil)
	c.must(200, "POST", account+"/disable", confirmed(nil))
	c.must(200, "POST", account+"/enable", confirmed(nil))
	c.must(200, "POST", authn.SignInRoot+"/deactivate", confirmed(nil))
}
