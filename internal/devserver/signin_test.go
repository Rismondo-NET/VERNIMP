package devserver_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/devserver"
)

var (
	choice = regexp.MustCompile(`(?s)<form method="post" action="([^"]+)">\s*<input type="hidden" name="code" value="([^"]+)"><input type="hidden" name="state" value="([^"]+)">\s*<p><button[^>]*>([^<]+)</button>`)
)

// atDirectory opens the stand-in's page, picks a person and posts the answer
// back, as a browser does. It returns where the console sends the browser.
func (s *session) atDirectory(address, name string) string {
	s.t.Helper()
	if !strings.HasPrefix(address, "https://localhost:") {
		s.t.Fatalf("the browser was sent off this machine: %.80s", address)
	}
	browser := *s.http
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(context.Background(), "GET", address, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	resp, err := browser.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	for _, m := range choice.FindAllStringSubmatch(string(page), -1) {
		if m[4] != name {
			continue
		}
		answer, err := browser.PostForm(strings.ReplaceAll(m[1], "&#43;", "+"), url.Values{"code": {m[2]}, "state": {m[3]}})
		if err != nil {
			s.t.Fatal(err)
		}
		_ = answer.Body.Close()
		return answer.Header.Get("Location")
	}
	s.t.Fatalf("no button for %s: %d %.200s", name, resp.StatusCode, page)
	return ""
}

// The console sign-in works against the stand-in directory, which is another
// site than the console, and nothing leaves this machine.
func TestSignInWithTheStandInDirectory(t *testing.T) {
	srv, err := devserver.Start(context.Background(), options())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	info := srv.Info
	c := newSession(t, info)
	const user, password = "admin", "development-password-1"
	c.must(201, "POST", "/api/v1/bootstrap", map[string]any{"token": info.BootstrapToken, "username": user, "password": password})
	signedIn := c.must(200, "POST", "/api/v1/session", map[string]any{"username": user, "password": password})
	c.csrf, _ = signedIn["csrfToken"].(string)

	c.must(200, "PUT", "/api/v1/auth/entra/config", map[string]any{"tenantId": info.SignIn.TenantID, "clientId": info.SignIn.ClientID, "ownPassword": password})
	c.must(200, "POST", "/api/v1/auth/entra/credential/prepare", map[string]any{"ownPassword": password})
	control(t, info, "POST", "/fixture/sign-in-register")
	test := c.must(200, "POST", "/api/v1/auth/entra/credential/test", nil)
	if location := c.atDirectory(test["url"].(string), "Ada Admin"); location != "/?flow="+test["flowId"].(string) {
		t.Fatalf("test sign-in: %s", location)
	}
	c.must(200, "POST", "/api/v1/auth/entra/credential/activate", map[string]any{"ownPassword": password})

	person := newSession(t, info)
	person.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := person.http.Get(info.URL + "/api/v1/auth/entra/start")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if location := person.atDirectory(resp.Header.Get("Location"), "Otto Operator"); location != "/" {
		t.Fatalf("sign-in: %s", location)
	}
	got := person.must(200, "GET", "/api/v1/session", nil)
	if u, _ := got["user"].(map[string]any); u["role"] != "operator" || u["source"] != "entra" {
		t.Errorf("session: %v", got)
	}

	control(t, info, "POST", "/fixture/directory-down")
	control(t, info, "POST", "/fixture/directory-up")
}
