package httpapi

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
)

func TestMigratedConsole(t *testing.T) {
	t.Parallel()
	s := sessionServer(t)
	s.Auth = authn.NewPlatform(s.Auth.DB, s.Clock, s.Audit)
	s.Static = fstest.MapFS{"index.html": {Data: []byte("untrusted")}, "local.js": {Data: []byte("local")}}
	s.Brand = fstest.MapFS{"local.png": {Data: []byte("local")}}
	lookup := func(context.Context, string) *Server {
		t.Fatal("public asset resolved a tenant")
		return nil
	}
	for _, mode := range []string{"unbound", "cell", "ordinarySplit", "migrated"} {
		s.MigratedConsole = mode != "ordinarySplit"
		s.CellID = ""
		s.SessionCell = lookup
		if mode == "cell" {
			s.CellID = "fixture"
		}
		if mode == "unbound" {
			s.SessionCell = nil
		}
		h := s.Handler()
		get := func(path string, status int) string {
			t.Helper()
			w := sessionRequest(h, "GET", path, "", nil, "")
			if w.Code != status || w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("%s %s returned %d or unsafe headers", mode, path, w.Code)
			}
			if status == 200 && (w.Body.Len() == 0 || w.Header().Get("Cache-Control") != "no-store") {
				t.Fatalf("empty or cacheable response for %s", path)
			}
			return w.Body.String()
		}
		if mode != "migrated" {
			for _, name := range []string{"/", "/app.js", "/brand/favicon.svg", "/legal/", "/cause-labels.js"} {
				get(name, 404)
			}
			continue
		}
		index := get("/", 200)
		if index != get("/?id=other", 200) || !strings.Contains(index, "views-settings.js") ||
			!strings.Contains(get("/views-settings.js", 200), "settings-tenants") {
			t.Fatal("console did not load the tenant-aware settings view")
		}
		assets := regexp.MustCompile(`(?:src|href)="([^"]+)"`).FindAllStringSubmatch(index, -1)
		for _, match := range assets {
			if !strings.HasPrefix(match[1], "#") {
				get("/"+strings.TrimPrefix(match[1], "../"), 200)
			}
		}
		for _, name := range []string{"/local.js", "/brand/local.png", "/brand/_review/check.mjs", "/.git/config", "/brand/", "/api/unknown", "/api/v1/app.js"} {
			get(name, 404)
		}
		if w := sessionRequest(h, "HEAD", "/", "", nil, ""); w.Code != 200 || w.Body.Len() != 0 {
			t.Fatal("invalid console HEAD response")
		}
		if w := sessionRequest(h, "POST", "/app.js", "", nil, ""); w.Code != 405 {
			t.Fatal("console accepted a write")
		}
	}
}
