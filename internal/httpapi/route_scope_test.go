package httpapi

import (
	"crypto/tls"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Rismondo-NET/VERNIMP/internal/mcp"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
)

// classified is one inventory entry with what its classification is checked
// against: whether the API table requires a console session for it.
type classified struct {
	method, path string
	scope        routeScope
	via          routeSource
	session      bool // an entry of Server.routes with public false
}

func (e classified) key() string { return e.method + " " + e.path }

// sourcePlace is where each source can be presented. A tenant can only be
// selected from something the request on that listener carries.
var sourcePlace = map[routeSource]func(e classified) bool{
	viaSession:    func(e classified) bool { return e.session },
	viaDeviceCode: func(e classified) bool { return !e.session && strings.HasPrefix(e.path, "/api/v1/device-requests") },
	viaAgentCertificate: func(e classified) bool {
		return strings.HasPrefix(e.path, workerPrefix) && e.path != workerPrefix+"enrol" && e.path != workerPrefix+"claim"
	},
	viaAgentRoot:         func(e classified) bool { return e.path == workerPrefix+workerSetupPath+"{root}" },
	viaEnrollmentCode:    func(e classified) bool { return e.path == workerPrefix+"enrol" },
	viaEnrollmentReceipt: func(e classified) bool { return e.path == workerPrefix+"claim" },
	viaMCPToken:          func(e classified) bool { return e.path == "/mcp" },
	viaACMEProfile:       func(e classified) bool { return strings.HasPrefix(e.path, "/acme/{profile}/") },
	viaSCEPProfile:       func(e classified) bool { return e.path == "/scep/{profile}" },
	viaESTProfile:        func(e classified) bool { return strings.HasPrefix(e.path, "/.well-known/est/{profile}/") },
	viaIssuingCA:         func(e classified) bool { return strings.HasPrefix(e.path, "/pki/ca_{id}-") },
}

// classProblem says what is wrong with one classification, or "".
func classProblem(e classified) string {
	if e.method == "" || e.path == "" {
		return "an entry needs a method and a path"
	}
	switch e.scope {
	// Platform has the single source none in this PR: a platform route selects
	// no tenant, and the platform session that admits it is not yet separate
	// from the tenant session. A platform session source arrives with PR 2/8
	// (platform handle, mappings to tenants); add it here then.
	case scopePublic, scopePlatform:
		switch {
		case e.via != viaNone:
			return fmt.Sprintf("%s selects no tenant; its source must be %q, not %q", e.scope, viaNone, e.via)
		case e.scope == scopePublic && e.session:
			return "a route behind a session reads the session and cannot be public"
		case e.scope == scopePlatform && tenantListener(e.path):
			return "this listener selects a tenant from what the request carries; a platform route is served on the console API only"
		}
		return ""
	case scopeTenant:
	default:
		return fmt.Sprintf("invalid scope %q", e.scope)
	}
	place, known := sourcePlace[e.via]
	switch {
	case e.via == viaNone:
		return "a tenant route must name the source that selects the tenant"
	case !known:
		return fmt.Sprintf("invalid source %q", e.via)
	case e.session && e.via != viaSession:
		return fmt.Sprintf("a tenant route behind a session is selected by the session, not by %q", e.via)
	case !place(e):
		return fmt.Sprintf("source %q cannot be presented on this route", e.via)
	}
	return ""
}

// tenantListener is true for the paths whose listener or protocol selects a
// tenant from the request itself: the agent channel, ACME, SCEP, EST, the plain /pki/
// files and MCP (its tools are checked at POST /mcp).
func tenantListener(path string) bool {
	return strings.HasPrefix(path, workerPrefix) || strings.HasPrefix(path, "/acme/") || strings.HasPrefix(path, "/scep/") ||
		strings.HasPrefix(path, "/.well-known/est/") ||
		strings.HasPrefix(path, "/pki/") || path == "/mcp"
}

// crossingProblem says what is wrong with one crossing of a route of the given
// scope, or "".
func crossingProblem(scope routeScope, c crossing) string {
	switch {
	case scope == scopePublic:
		return "a public route touches no stored data and cannot cross"
	case c.other != scopePlatform && c.other != scopeTenant:
		return fmt.Sprintf("invalid side %q", c.other)
	case c.other == scope:
		return fmt.Sprintf("crosses into its own scope %q", scope)
	case strings.TrimSpace(c.why) == "":
		return "a crossing needs a reason that names the other side's data"
	}
	return ""
}

// inventory lists every classified entry: the API table, the protocol entries
// of Routes, the listeners and files of nonAPIRoutes, and the MCP tools. It
// reports duplicates, invalid classifications, invalid or stale crossings and
// tools whose class differs from the route they dispatch to.
func inventory() (rows, problems []string) { return inventoryWith(crossings) }

func inventoryWith(crossings map[string]crossing) (rows, problems []string) {
	var s Server
	session := map[string]bool{}
	for _, r := range s.routes() {
		session[r.method+" "+r.path] = !r.public
	}
	seen := map[string]bool{}
	add := func(e classified) {
		if seen[e.key()] {
			problems = append(problems, e.key()+": listed twice")
		}
		seen[e.key()] = true
		if p := classProblem(e); p != "" {
			problems = append(problems, e.key()+": "+p)
		}
		row := fmt.Sprintf("%s %s %s", e.key(), e.scope, e.via)
		if c, crosses := crossings[e.key()]; crosses {
			if p := crossingProblem(e.scope, c); p != "" {
				problems = append(problems, e.key()+": "+p)
			}
			row += " +" + string(c.other)
		}
		rows = append(rows, row)
	}
	for _, r := range slices.Concat(Routes(), nonAPIRoutes()) {
		add(classified{r.Method, r.Path, r.scope, r.via, session[r.Method+" "+r.Path]})
	}
	api := map[string]route{}
	for _, r := range s.routes() {
		api[r.method+" "+r.path] = r
	}
	names := map[string]bool{}
	for _, tool := range s.mcpTools() {
		if tool.Name == "" || names[tool.Name] {
			problems = append(problems, fmt.Sprintf("MCP tool %q: empty or listed twice", tool.Name))
		}
		names[tool.Name] = true
		e := classified{"MCP", "tool=" + tool.Name, tool.scope, tool.via, false}
		if p := classProblem(classified{http.MethodPost, "/mcp", tool.scope, tool.via, false}); p != "" {
			problems = append(problems, e.key()+": "+p)
		}
		// A versioned delivery dispatches to redeploy: check both targets.
		targets := slices.Compact([]string{tool.routeFor(nil), tool.routeFor(mcp.Arguments{"versionNumber": 1})})
		for _, target := range targets {
			r, found := api[target]
			if !found || r.public || r.scope != tool.scope {
				problems = append(problems, fmt.Sprintf("%s: dispatches to %s, which is missing, public or classified %q", e.key(), target, r.scope))
			}
		}
		rows = append(rows, fmt.Sprintf("%s %s %s -> %s", e.key(), e.scope, e.via, strings.Join(targets, ", ")))
	}
	for key := range crossings {
		if !seen[key] {
			problems = append(problems, key+": crossing of a route that is not inventoried")
		}
	}
	slices.Sort(rows)
	slices.Sort(problems)
	return rows, problems
}

const routeScopesFile = "route_scope_reviewed_test.go"

// TestRouteScopeSnapshot compares the inventory with the reviewed list. The
// test never writes the file: a change of classification is a decision.
func TestRouteScopeSnapshot(t *testing.T) {
	rows, problems := inventory()
	for _, p := range problems {
		t.Error(p)
	}
	reviewed := reviewedRows(t)
	if slices.Equal(rows, reviewed) {
		return
	}
	var diff []string
	for _, row := range reviewed {
		if !slices.Contains(rows, row) {
			diff = append(diff, "- "+row)
		}
	}
	for _, row := range rows {
		if !slices.Contains(reviewed, row) {
			diff = append(diff, "+ "+row)
		}
	}
	t.Errorf("the route classification differs from %s, the reviewed list.\n"+
		"Lines: METHOD PATH SCOPE SOURCE [+OTHER SIDE] (MCP tools: MCP tool=NAME SCOPE SOURCE -> TARGET).\n"+
		"For each line below, read the handler. SCOPE is the owner of the object the route\n"+
		"addresses (DESIGN 3.2); if it also reads or writes the other side, enter it in\n"+
		"crossings (route_scope.go) with the evidence. Then edit the route table and apply\n"+
		"the same lines to the file by hand, kept sorted; the pull request names every\n"+
		"changed line.\n%s",
		routeScopesFile, strings.Join(diff, "\n"))
}

func reviewedRows(t *testing.T) []string {
	t.Helper()
	var reviewed []string
	for _, line := range strings.Split(reviewedRouteScopes, "\n") {
		if line != "" {
			reviewed = append(reviewed, line)
		}
	}
	return reviewed
}

// TestRouteScopeCrossingsAreChecked proves the checks on the crossing table:
// removing an entry changes the snapshot, a stale key, a crossing into the own
// scope and a crossing of a public route are refused.
func TestRouteScopeCrossingsAreChecked(t *testing.T) {
	reviewed := reviewedRows(t)
	for key := range crossings {
		without := maps.Clone(crossings)
		delete(without, key)
		if rows, _ := inventoryWith(without); slices.Equal(rows, reviewed) {
			t.Errorf("removing the crossing of %s leaves the snapshot unchanged", key)
		}
	}
	broken := maps.Clone(crossings)
	broken["GET /api/v1/no-such-route"] = crossing{scopePlatform, "invented"}
	broken["GET /api/v1/certificates"] = crossing{scopeTenant, "invented"}
	broken["GET /api/v1/updates"] = crossing{scopeTenant, ""}
	broken["GET /brand/"] = crossing{scopeTenant, "invented"}
	broken["GET /api/v1/jobs"] = crossing{scopePublic, "invented"}
	_, problems := inventoryWith(broken)
	for _, want := range []string{
		"GET /api/v1/no-such-route: crossing of a route that is not inventoried",
		`GET /api/v1/certificates: crosses into its own scope "tenant"`,
		"GET /api/v1/updates: a crossing needs a reason that names the other side's data",
		"GET /brand/: a public route touches no stored data and cannot cross",
		`GET /api/v1/jobs: invalid side "public"`,
	} {
		if !slices.Contains(problems, want) {
			t.Errorf("not refused: %s (problems: %q)", want, problems)
		}
	}
	if _, problems := inventory(); len(problems) != 0 {
		t.Errorf("the reviewed table has problems: %q", problems)
	}
}

func TestRouteScopeRefusesInvalidClasses(t *testing.T) {
	bad := []classified{
		{"GET", "/api/v1/x", "", viaSession, true},
		{"GET", "/api/v1/x", scopeTenant, "", true},
		{"GET", "/api/v1/x", "customer", viaSession, true},
		{"GET", "/api/v1/x", scopeTenant, "cookie", true},
		{"GET", "/api/v1/x", scopeTenant, viaNone, true},
		{"GET", "/api/v1/x", scopePlatform, viaSession, true},
		{"GET", "/api/v1/x", scopePublic, viaSession, true},
		{"POST", workerPrefix + "poll", scopePlatform, viaAgentCertificate, false},
		{"POST", workerPrefix + "enrol", scopePublic, viaEnrollmentCode, false},
		{"GET", "/api/v1/x", scopeTenant, viaMCPToken, true},                // a session route selected by a token
		{"POST", "/api/v1/device-requests", scopeTenant, viaSession, false}, // no session to select from
		{"GET", "/api/v1/x", scopeTenant, viaDeviceCode, false},
		{"POST", "/mcp", scopeTenant, viaAgentCertificate, false},
		{"GET", "/metrics", scopeTenant, viaSession, false},
		{"GET", "/acme/{profile}/directory", scopeTenant, viaIssuingCA, false},
		{"GET", "/pki/ca_{id}-g{generation}.crl", scopeTenant, viaACMEProfile, false},
		{"POST", workerPrefix + "claim", scopeTenant, viaEnrollmentCode, false},
		{"", "/api/v1/x", scopeTenant, viaSession, true},                          // no method
		{"GET", "", scopePlatform, viaNone, false},                                // no path
		{"GET", "/api/v1/x", scopePublic, viaNone, true},                          // public, but behind a session
		{"POST", workerPrefix + "enrol", scopeTenant, viaAgentCertificate, false}, // no agent certificate yet
		{"POST", workerPrefix + "claim", scopeTenant, viaAgentCertificate, false}, // no agent certificate yet
		{"POST", workerPrefix + "poll", scopePlatform, viaNone, false},            // platform on the agent channel
		{"GET", "/acme/{profile}/directory", scopePlatform, viaNone, false},       // platform on ACME
		{"GET", "/pki/ca_{id}-g{generation}.crl", scopePlatform, viaNone, false},  // platform on the plain listener
		{"POST", "/mcp", scopePlatform, viaNone, false},                           // a platform MCP tool
	}
	for _, e := range bad {
		if classProblem(e) == "" {
			t.Errorf("%s %s %q %q was accepted", e.method, e.path, e.scope, e.via)
		}
	}
	good := []classified{
		{"GET", "/api/v1/x", scopeTenant, viaSession, true},
		{"GET", "/api/v1/x", scopePlatform, viaNone, true},
		{"GET", "/", scopePublic, viaNone, false},
		{"POST", workerPrefix + "enrol", scopeTenant, viaEnrollmentCode, false},
		{"POST", "/api/v1/device-requests", scopeTenant, viaDeviceCode, false},
		{"POST", workerPrefix + "poll", scopeTenant, viaAgentCertificate, false},
		{"GET", "/pki/", scopePublic, viaNone, false},
	}
	for _, e := range good {
		if p := classProblem(e); p != "" {
			t.Errorf("%s %s: %s", e.method, e.path, p)
		}
	}
}

// concrete turns a pattern into a path it matches.
func concrete(pattern string) string {
	return regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(pattern, "x")
}

// TestRouteScopeCoversMuxes asks the API and console muxes which pattern
// answers each inventoried path: every inventoried pattern is registered.
// TestRouteScopeCoversRegistrations proves the other direction.
func TestRouteScopeCoversMuxes(t *testing.T) {
	s := Server{Brand: fstest.MapFS{}, Static: fstest.MapFS{}}
	api, console := s.muxes(s.routes())
	check := func(mux *http.ServeMux, method, pattern, path string) {
		t.Helper()
		_, got := mux.Handler(httptest.NewRequest(method, path, nil))
		if got != pattern {
			t.Errorf("%s %s is answered by %q, inventoried as %q", method, path, got, pattern)
		}
	}
	apiCount := 0
	for _, r := range Routes() {
		if strings.HasPrefix(r.Path, "/api/") {
			apiCount++
			check(api, r.Method, r.Method+" "+r.Path, concrete(r.Path))
		}
	}
	var s0 Server
	if apiCount != len(s0.routes()) {
		t.Errorf("%d API entries in Routes, %d in the route table", apiCount, len(s0.routes()))
	}
	check(api, http.MethodGet, "/api/", "/api/v1/not-a-route")
	check(console, http.MethodGet, "GET /brand/", "/brand/x.svg")
	check(console, http.MethodGet, "GET /cause-labels.js", "/cause-labels.js")
	check(console, http.MethodGet, "GET /legal/", "/legal/")
	check(console, http.MethodGet, "GET /", "/x.html")
}

func parseSource(t *testing.T, path string) *ast.File {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func stringLit(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(lit.Value)
	return value, err == nil
}

// TestRouteScopeCoversRegistrations reads every mux registration in server.go
// (RuleRouteScope refuses one anywhere else): one loop over the route table,
// and patterns that nonAPIRoutes lists.
func TestRouteScopeCoversRegistrations(t *testing.T) {
	listed := map[string]bool{}
	for _, r := range nonAPIRoutes() {
		listed[strings.TrimPrefix(r.Method+" "+r.Path, "* ")] = true
	}
	tableLoops, patterns := muxRegistrations(parseSource(t, "server.go"))
	var unlisted []string
	for _, pattern := range patterns {
		if !listed[pattern] {
			unlisted = append(unlisted, fmt.Sprintf("%q", pattern))
		}
	}
	if tableLoops != 1 || len(unlisted) != 0 {
		t.Errorf("%d registrations of the route table (want 1); registrations missing from nonAPIRoutes: %v", tableLoops, unlisted)
	}
}

// muxRegistrations reads the Handle and HandleFunc calls of one file: how many
// register the route table (rt.method + " " + rt.path) and the pattern of every
// other one, resolved through the file's string constants; "?" when a pattern
// is not a constant string.
func muxRegistrations(file *ast.File) (tableLoops int, patterns []string) {
	// First the string constants of the file, wherever they are declared, so
	// a pattern may name one directly or in a sum.
	consts := map[string]string{}
	ast.Inspect(file, func(n ast.Node) bool {
		if v, ok := n.(*ast.ValueSpec); ok && len(v.Names) == 1 && len(v.Values) == 1 {
			if value, ok := stringLit(v.Values[0]); ok {
				consts[v.Names[0].Name] = value
			}
		}
		return true
	})
	var resolve func(e ast.Expr) (string, bool)
	resolve = func(e ast.Expr) (string, bool) {
		switch x := e.(type) {
		case *ast.Ident:
			value, ok := consts[x.Name]
			return value, ok
		case *ast.BinaryExpr:
			if x.Op != token.ADD {
				return "", false
			}
			left, okLeft := resolve(x.X)
			right, okRight := resolve(x.Y)
			return left + right, okLeft && okRight
		}
		return stringLit(e)
	}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		fn, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (fn.Sel.Name != "Handle" && fn.Sel.Name != "HandleFunc") {
			return true
		}
		if sum, isSum := call.Args[0].(*ast.BinaryExpr); isSum && sum.Op == token.ADD {
			if field, isField := sum.Y.(*ast.SelectorExpr); isField && field.Sel.Name == "path" {
				tableLoops++ // rt.method + " " + rt.path: the route table
				return true
			}
		}
		pattern, ok := resolve(call.Args[0])
		if !ok {
			pattern = "?" // not a constant string: never listed
		}
		patterns = append(patterns, pattern)
		return true
	})
	return tableLoops, patterns
}

// TestRouteScopeResolvesRegistrations proves the reading of patterns: a
// constant named directly, a sum of constants and literals, and a pattern
// that is not constant.
func TestRouteScopeResolvesRegistrations(t *testing.T) {
	const src = `package x
func f(api, console mux, rt route, dynamic string) {
	api.HandleFunc(apiFallback, h)
	console.Handle("GET "+brand, h)
	console.Handle(dynamic, h)
	api.HandleFunc(rt.method+" "+rt.path, h)
}
const apiFallback = "/api/"
const brand = "/brand/"
`
	file, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	loops, patterns := muxRegistrations(file)
	if want := []string{"/api/", "GET /brand/", "?"}; loops != 1 || !slices.Equal(patterns, want) {
		t.Errorf("read %d table loops and %q, want 1 and %q", loops, patterns, want)
	}
}

// TestRouteScopeCoversProtocolMounts checks the prefixes Handler sends past the
// muxes (ACME, MCP, metrics, CA files) against the roots of the inventory.
func TestRouteScopeCoversProtocolMounts(t *testing.T) {
	isPath := func(e ast.Expr) bool {
		s, ok := e.(*ast.SelectorExpr)
		return ok && s.Sel.Name == "Path"
	}
	var mounts []string
	ast.Inspect(parseSource(t, "server.go"), func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BinaryExpr:
			if x.Op == token.EQL && isPath(x.X) {
				v, _ := stringLit(x.Y)
				mounts = append(mounts, v)
			}
		case *ast.CallExpr:
			if f, ok := x.Fun.(*ast.SelectorExpr); ok && f.Sel.Name == "HasPrefix" && len(x.Args) == 2 && isPath(x.Args[0]) {
				v, _ := stringLit(x.Args[1])
				mounts = append(mounts, v)
			}
		}
		return true
	})
	var roots []string
	for _, r := range Routes() {
		if strings.HasPrefix(r.Path, workerPrefix) {
			continue // the worker listener, TestRouteScopeCoversWorkerListener
		}
		if r.via == viaESTProfile {
			// The EST listener, whose operations are tested in internal/scep.
			if _, operation, ok := scep.SplitESTPath(&url.URL{Path: strings.Replace(r.Path, "{profile}", "est_1", 1)}); !ok || !strings.HasSuffix(r.Path, "/"+operation) {
				t.Errorf("the EST listener does not know %s", r.Path)
			}
			continue
		}
		root, _, more := strings.Cut(strings.TrimPrefix(r.Path, "/"), "/")
		if more {
			root += "/"
		}
		roots = append(roots, "/"+root)
	}
	for _, r := range nonAPIRoutes() {
		if strings.HasPrefix(r.Path, "/pki/") { // the CA files, outside the API contract
			roots = append(roots, "/pki/")
		}
	}
	slices.Sort(roots)
	roots = slices.Compact(roots)
	slices.Sort(mounts)
	if !slices.Equal(mounts, roots) {
		t.Errorf("Handler dispatches %q, the inventory has the roots %q", mounts, roots)
	}
}

// TestRouteScopeCoversWorkerListener asks the worker handler which paths it
// dispatches, with the wrong method so nothing runs: an inventoried path
// answers 405 and names its inventoried method, any other path answers 404.
func TestRouteScopeCoversWorkerListener(t *testing.T) {
	var s Server
	handler := s.WorkerHandler()
	ask := func(method, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.TLS = &tls.ConnectionState{}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	n := 0
	for _, r := range Routes() {
		if !strings.HasPrefix(r.Path, workerPrefix) {
			continue
		}
		n++
		wrong := http.MethodPut
		w := ask(wrong, concrete(r.Path))
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != r.Method {
			t.Errorf("%s %s: the worker listener answers %d, Allow %q", r.Method, r.Path, w.Code, w.Header().Get("Allow"))
		}
	}
	if n != len(workerRoutes)+len(workerDownloads) {
		t.Errorf("%d worker entries in Routes, want %d", n, len(workerRoutes)+len(workerDownloads))
	}
	for _, path := range []string{workerPrefix + "unlisted", "/api/v1/health", "/"} {
		if w := ask(http.MethodPost, path); w.Code != http.StatusNotFound {
			t.Errorf("POST %s on the worker listener answers %d, want 404", path, w.Code)
		}
	}
}

// TestRouteScopeCoversACME compares the endpoints the ACME server dispatches
// with the inventory.
func TestRouteScopeCoversACME(t *testing.T) {
	var got, want []string
	for _, r := range Routes() {
		if path, ok := strings.CutPrefix(r.Path, "/acme/{profile}/"); ok {
			name, _, _ := strings.Cut(path, "/")
			want = append(want, name)
		}
	}
	ast.Inspect(parseSource(t, "../acmeserver/http.go"), func(n ast.Node) bool {
		sw, ok := n.(*ast.SwitchStmt)
		if !ok {
			return true
		}
		if id, isIdent := sw.Tag.(*ast.Ident); !isIdent || id.Name != "endpoint" {
			return true
		}
		for _, clause := range sw.Body.List {
			for _, e := range clause.(*ast.CaseClause).List {
				v, _ := stringLit(e)
				got = append(got, v)
			}
		}
		return true
	})
	slices.Sort(got)
	slices.Sort(want)
	want = slices.Compact(want) // new-nonce has two methods
	if len(got) == 0 || !slices.Equal(got, want) {
		t.Errorf("the ACME server dispatches %q, the inventory has %q", got, want)
	}
}

// TestRouteScopeCoversPlainListener pins the plain HTTP listener of
// internal/app: it answers the /pki/ files by one expression and redirects
// everything else. A change there must be reviewed against nonAPIRoutes.
func TestRouteScopeCoversPlainListener(t *testing.T) {
	for file, want := range map[string]string{
		"../app/issuingca.go":       "regexp.MustCompile(`^/pki/(ca_[0-9a-f]{24}-g[1-9][0-9]*)\\.(crl|crt)$`)",
		"../app/consolelistener.go": "pki: a.plainPKI",
	} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), want) {
			t.Errorf("%s no longer contains %s: review nonAPIRoutes and %s", file, want, routeScopesFile)
		}
	}
	data, err := os.ReadFile("../app/issuingca.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), `"/pki/`) != 1 || strings.Count(string(data), "`^/pki/") != 1 {
		t.Errorf("internal/app/issuingca.go names /pki/ paths beyond the reviewed prefix and file pattern")
	}
}
