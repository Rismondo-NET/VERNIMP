package e2e_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

const samlPublicHost = "console.proxy.example.test"

// Model only the upstream admission decision. The browser and its cookie jar
// see the public HTTPS URL. Only the test server's TLS listener is dialled.
// Preserve Host, path, POST body and cookies; supply no application identity.
type samlPreAuthWire struct {
	base     http.RoundTripper
	backend  string
	admitted bool
}

func (p *samlPreAuthWire) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != samlPublicHost || r.Host != samlPublicHost || !p.admitted {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		if !p.admitted {
			return &http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header), Body: http.NoBody, Request: r}, nil
		}
		return nil, errors.New("unexpected destination in local SAML test")
	}
	in := r.Clone(r.Context())
	in.URL.Host = p.backend
	return p.base.RoundTrip(in)
}

func TestSAMLSignInBehindPreAuth(t *testing.T) {
	const origin = "https://" + samlPublicHost
	const session = origin + "/api/v1/session"
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	s := activateSAML(w)
	// Reopen the existing combined installation. The fixture's loopback ACS
	// must not be used to construct the AuthnRequest or to post the answer.
	w.cfg.PublicURL = origin
	w.cfg.AllowedHosts = append(w.cfg.AllowedHosts, samlPublicHost)
	w.restart()
	w.app.API.SignIn.Provider.Test = entradouble.Start(t, w.clk, entradouble.Options{}).Network()
	if w.app.API.SignIn.RedirectURI != origin+signInCallback || w.app.API.SessionCell != nil {
		t.Fatal("expected the configured public callback on the combined application")
	}

	browser := w.newClient().http
	wire := &samlPreAuthWire{base: browser.Transport, backend: mustURL(t, w.srv.URL).Host}
	browser.Transport = wire
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	visit := func(target string, form url.Values, want int, out any) *http.Response {
		t.Helper()
		method, body := "GET", ""
		if form != nil {
			method, body = "POST", form.Encode()
		}
		req, err := http.NewRequestWithContext(w.ctx, method, target, strings.NewReader(body))
		if err != nil {
			t.Fatal("could not construct local browser request")
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			req.Header.Set("Origin", "https://login.microsoftonline.com")
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal("local browser request failed")
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s %s: status %d, want %d", method, req.URL.Path, resp.StatusCode, want)
		}
		if out != nil && json.NewDecoder(resp.Body).Decode(out) != nil {
			t.Fatal("expected a JSON response")
		}
		return resp
	}

	visit(origin+signInStart, nil, http.StatusForbidden, nil)
	wire.admitted = true
	visit(session, nil, http.StatusUnauthorized, nil) // pre-auth is not a console session
	var options struct {
		Directory                           bool
		Protocol, CanonicalOrigin, StartURL string
	}
	visit(origin+"/api/v1/auth/options", nil, http.StatusOK, &options)
	if !options.Directory || options.Protocol != "saml" || options.CanonicalOrigin != origin || options.StartURL != signInStart {
		t.Fatal("console did not advertise SAML at the public origin")
	}
	departure := func() (string, url.Values) {
		t.Helper()
		start := visit(options.CanonicalOrigin+options.StartURL, nil, http.StatusSeeOther, nil)
		cookies := start.Cookies()
		if len(cookies) != 1 || cookies[0].Name != authn.SignInCookie || cookies[0].Value == "" || !cookies[0].Secure ||
			!cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteNoneMode || cookies[0].Path != "/" || cookies[0].Domain != "" {
			t.Fatal("missing host-only cross-site binding cookie")
		}
		r := samldouble.ParseRequest(t, start.Header.Get("Location"))
		if r.ACS != origin+signInCallback || r.ID == "" || r.Issuer != samlEntity || r.RelayState == "" || r.ForceAuthn ||
			r.Endpoint != "https://login.microsoftonline.com/"+entradouble.Tenant+"/saml2" || r.Destination != r.Endpoint ||
			r.Binding != "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" {
			t.Fatal("unexpected SP-initiated request or public ACS")
		}
		bound := browser.Jar.Cookies(mustURL(t, r.ACS))
		if len(bound) != 1 || bound[0].Name != authn.SignInCookie || bound[0].Value != cookies[0].Value {
			t.Fatal("binding cookie not available at the generated ACS")
		}
		// No provider request leaves the process. Sign for the actual ACS from
		// the redirect and let the browser jar carry the binding on the POST.
		login := s.login(w, r, entradouble.Viewer)
		login.ACS, login.SignBoth = r.ACS, true
		return r.ACS, s.idp.Form(t, login, r.RelayState)
	}
	// Admission must cover the callback too. If the upstream stops the POST,
	// the application has no session. Start a distinct flow after readmission.
	acs, form := departure()
	wire.admitted = false
	visit(acs, form, http.StatusForbidden, nil)
	wire.admitted = true
	visit(session, nil, http.StatusUnauthorized, nil)
	acs, form = departure()
	back := visit(acs, form, http.StatusSeeOther, nil)
	if back.Header.Get("Location") != "/" {
		t.Fatal("signed response did not return to the console")
	}
	var cleared, issued bool
	for _, c := range back.Cookies() {
		switch c.Name {
		case authn.SignInCookie:
			cleared = c.MaxAge < 0 && c.Path == "/" && c.Domain == ""
		case httpapi.CookieName:
			issued = c.Value != "" && c.Secure && c.HttpOnly && c.SameSite == http.SameSiteStrictMode && c.Path == "/" && c.Domain == ""
		}
	}
	active := browser.Jar.Cookies(mustURL(t, session))
	if !cleared || !issued || len(active) != 1 || active[0].Name != httpapi.CookieName || len(browser.Jar.Cookies(mustURL(t, w.srv.URL))) != 0 {
		t.Fatal("expected binding removal and a session scoped to the public host")
	}
	var current struct {
		User struct{ Name, Role, Source string }
	}
	visit(session, nil, http.StatusOK, &current)
	if current.User.Name != entradouble.Viewer.Name || current.User.Role != "viewer" || current.User.Source != authn.SourceDirectory {
		t.Fatal("session does not belong to the signed directory viewer")
	}
}
