package httpapi

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// conditionalInTenants are routes a tenant installation opens only with a
// directory sign-in configured. The console asks for them only then.
var conditionalInTenants = map[string]bool{
	"GET /api/v1/auth/flows/{id}": true, // convertedRoute
	"POST /api/v1/auth/reauth":    true, // convertedRoute
}

// The console may offer a tenant exactly what the server opens: PLATFORM_ONLY
// in web/static/api.js names every call that is refused there, and
// web/brand/_review/tenant-pages.test.mjs proves that no page of a tenant
// makes, offers or links to one. A route or a call that is added, opened or
// closed on one side only fails here.
func TestConsoleMatchesTenantRoutes(t *testing.T) {
	raw, err := os.ReadFile("../../web/static/api.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	parameter := regexp.MustCompile(`\{\w+\}`)
	shape := func(method, path string) string {
		path, _, _ = strings.Cut(path, "?")
		return method + " " + parameter.ReplaceAllString(path, "{}")
	}
	open := map[string]bool{}
	var files []*regexp.Regexp // the open downloads; one parameter of a route may stand for a format or a file name
	for _, rt := range new(Server).routes() {
		open[shape(rt.method, rt.path)] = splitRoute(rt) || conditionalInTenants[rt.method+" "+rt.path]
		if rt.method == "GET" && splitRoute(rt) {
			files = append(files, regexp.MustCompile("^"+parameter.ReplaceAllString(rt.path, "[^/]+")+"$"))
		}
	}
	list := regexp.MustCompile(`(?s)const PLATFORM_ONLY = new Set\(\[(.*?)\]\)`).FindStringSubmatch(src)
	if list == nil {
		t.Fatal("web/static/api.js has no PLATFORM_ONLY list")
	}
	refused := map[string]bool{}
	for _, m := range regexp.MustCompile(`'(\w+)'`).FindAllStringSubmatch(list[1], -1) {
		refused[m[1]] = true
	}
	calls := regexp.MustCompile(`(?m)^    (\w+): \['(GET|POST|PUT|PATCH|DELETE)', '(/api/v1/[^']*)'`).FindAllStringSubmatch(src, -1)
	if len(calls) < 200 || len(calls) != strings.Count(src, "'/api/v1/")-strings.Count(src, "', ['/api/v1/") {
		t.Fatalf("only %d calls of the console were recognized", len(calls))
	}
	for _, m := range calls {
		name, route := m[1], shape(m[2], m[3])
		opened, known := open[route]
		switch {
		case !known:
			t.Errorf("the console's %s calls %s, which the server does not have", name, route)
		case !opened && !refused[name]:
			t.Errorf("the console's %s calls %s, which tenant mode refuses. Open the route (splitRoute, tenantHandled), or add the call to PLATFORM_ONLY and hide what leads to it", name, route)
		case opened && refused[name]:
			t.Errorf("the console withholds %s from tenants although %s is open there", name, route)
		}
		delete(refused, name)
	}
	for name := range refused {
		t.Errorf("PLATFORM_ONLY names %s, which is no call of the console", name)
	}
	// Files a tenant downloads through the console go through the same rule.
	for _, m := range regexp.MustCompile(`\['\w+', \['(/api/v1/[^']*)'`).FindAllStringSubmatch(src, -1) {
		path, _, _ := strings.Cut(m[1], "?")
		if !slices.ContainsFunc(files, func(r *regexp.Regexp) bool { return r.MatchString(path) }) {
			t.Errorf("the console offers tenants the file %s, which tenant mode refuses", m[1])
		}
	}
}
