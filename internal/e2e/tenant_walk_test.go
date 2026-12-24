package e2e_test

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The walks send every route of the server the identifiers of another tenant and
// compare the answer with the one for objects that never existed. The routes come
// from the server and their fields from api/openapi.yaml, so a new route is
// walked without a change here. TestTenantWalkReachesEveryRoute fails when it is
// walked in vain.

type walkRoute struct {
	key, method, path string
	op                *openapi3.Operation
}

func (r walkRoute) schema() *openapi3.SchemaRef {
	if r.op.RequestBody == nil || r.op.RequestBody.Value == nil {
		return nil
	}
	if media := r.op.RequestBody.Value.Content.Get("application/json"); media != nil {
		return media.Schema
	}
	return nil
}

// public reports whether anybody may use the address: a device or an ACME
// client knows it without an account.
func (r walkRoute) public() bool {
	return strings.HasPrefix(r.path, "/acme/") || strings.HasPrefix(r.path, "/scep/") || strings.HasPrefix(r.path, "/.well-known/est/")
}

func walkRoutes(t *testing.T) []walkRoute {
	t.Helper()
	loadSpec(t) // valid
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml")
	cellOK(t, err)
	var out []walkRoute
	for _, r := range httpapi.Routes() {
		key := r.Method + " " + r.Path
		if strings.HasPrefix(r.Path, "/worker/") || walkSession[key] {
			continue
		}
		item := doc.Paths.Value(r.Path)
		if item == nil || item.GetOperation(r.Method) == nil {
			t.Fatalf("%s is not in api/openapi.yaml", key)
		}
		out = append(out, walkRoute{key, r.Method, r.Path, item.GetOperation(r.Method)})
	}
	// What removes objects comes last, and first what is below another object.
	order := map[string]int{"GET": 0, "HEAD": 0, "POST": 1, "PUT": 2, "PATCH": 2, "DELETE": 3}
	slices.SortStableFunc(out, func(a, b walkRoute) int {
		depth := 0
		if a.method == "DELETE" {
			depth = cmp.Compare(strings.Count(b.path, "/"), strings.Count(a.path, "/"))
		}
		return cmp.Or(cmp.Compare(order[a.method], order[b.method]), depth, cmp.Compare(a.path, b.path))
	})
	return out
}

// walkSession would end the session of the walk itself.
var walkSession = map[string]bool{"DELETE /api/v1/session": true, "POST /api/v1/session/password": true, "POST /api/v1/session": true,
	"POST /api/v1/session/switch": true, "POST /api/v1/session/recover": true, "POST /api/v1/bootstrap": true}

// requests builds what is sent to a route. Every reference is made by id, which
// gets the column of the wanted object; unknown names what no column is known for.
func (r walkRoute) requests(id func(column string) string, unknown func(field string)) (paths []string, bodies []any) {
	field := func(name string, required bool) string {
		if column := walkFields[name]; column != "" {
			return id(column)
		}
		if required && (strings.HasSuffix(name, "Id") || strings.HasSuffix(name, "Ids")) && !walkNoReference[name] && !(name == "tenantId" && walkEntraTenant[r.path]) {
			unknown(name)
		}
		return ""
	}
	segments := strings.Split(r.path, "/")
	for i, s := range segments {
		open, end := strings.Index(s, "{"), strings.Index(s, "}")
		if open < 0 {
			continue
		}
		v := walkSegments[s]
		if v == "" {
			column := cmp.Or(walkOnly[r.path], walkColumns[s])
			if column == "" {
				column = walkColumns[segments[i-1]]
			}
			switch {
			case column != "":
				v = cmp.Or(id(column), walkAbsent("abc_"))
			default:
				unknown(s)
				v = walkAbsent("abc_")
			}
		}
		segments[i] = s[:open] + v + s[end+1:]
	}
	path := strings.Join(segments, "/")
	all, required := []string{}, []string{}
	for _, p := range r.op.Parameters {
		if p.Value.In != "query" {
			continue
		}
		v := field(p.Value.Name, p.Value.Required)
		if v == "" {
			if p.Value.Name == "q" {
				v = walkSearch
			} else {
				v = fmt.Sprint(walkValue(p.Value.Schema, p.Value.Name, func(string, bool) string { return "" }, 0, true))
			}
		}
		all = append(all, p.Value.Name+"="+strings.ReplaceAll(v, " ", "%20"))
		if p.Value.Required {
			required = append(required, all[len(all)-1])
		}
	}
	paths = []string{strings.TrimSuffix(path+"?"+strings.Join(required, "&"), "?")}
	if len(all) > len(required) {
		paths = append(paths, path+"?"+strings.Join(all, "&"))
	}
	if r.schema() == nil {
		return paths, []any{nil}
	}
	for _, optional := range []bool{false, true} {
		bodies = append(bodies, walkValue(r.schema(), "", field, 0, optional))
	}
	for _, make := range walkBodies[r.key] {
		bodies = append(bodies, make(id))
	}
	return paths, bodies
}

func walkAbsent(id string) string {
	prefix, _, _ := strings.Cut(id, "_")
	return store.NewID(prefix)
}

type walker struct {
	name string
	c    cellClient
}

// walk is one run over all routes.
type walk struct {
	*tenantSite
	victim        string
	theirs        walkStock
	foreign       map[string]bool // identifiers that only the other tenant has
	routes        []walkRoute
	watch         *sql.DB
	requests      int
	objects       int
	unknown       map[string]bool
	differ, reach func(walkRoute, walker, walkAnswer, walkAnswer)
	enough        func(walkRoute) bool // no further object is needed
	check         func(walkRoute, walker, walkAnswer)
	fail          func(format string, args ...any)
}

type walkAnswer struct {
	sent    string
	code    int
	body    string
	changed bool // the file of the other tenant was written
}

func newWalk(t *testing.T, s *tenantSite, victim string, theirs, own walkStock) *walk {
	t.Helper()
	w := &walk{tenantSite: s, victim: victim, theirs: theirs, foreign: map[string]bool{}, routes: walkRoutes(t), objects: 2, unknown: map[string]bool{}, fail: t.Errorf}
	for id := range theirs.all {
		if !own.all[id] {
			w.foreign[id] = true
		}
	}
	var err error
	w.watch, err = sql.Open("sqlite", s.a.API.SessionCell(s.ctx, victim).Service.DB.Path())
	cellOK(t, err)
	w.watch.SetMaxOpenConns(1)
	t.Cleanup(func() { cellOK(t, w.watch.Close()) })
	return w
}

func (w *walk) version() (n int) {
	cellOK(w.t, w.watch.QueryRow(`PRAGMA data_version`).Scan(&n))
	return n
}

func (w *walk) send(who walker, r walkRoute, path string, body any) walkAnswer {
	raw, err := json.Marshal(body)
	cellOK(w.t, err)
	before := w.version()
	got := who.c.request(w.t, r.method, path, body)
	w.requests++
	return walkAnswer{path + string(raw), got.Code, got.Body.String() + fmt.Sprint(got.Header()), before != w.version()}
}

// leaks lists what an answer or a row shows of the other tenant beyond what the
// request itself said.
func (w *walk) leaks(text, sent string) (out []string) {
	if strings.Contains(text, walkMark) {
		out = append(out, "a name")
	}
	// Both tenants have the same certificates, and an issuing CA has its
	// identifier in its name.
	for _, id := range walkID.FindAllString(walkIssuer.ReplaceAllString(text, ""), -1) {
		if w.foreign[id] && !strings.Contains(sent, id) {
			out = append(out, id)
		}
	}
	return out
}

var walkIssuer = regexp.MustCompile(`SERIALNUMBER=ca_[0-9a-f]{24}`)

var walkVarying = regexp.MustCompile(`\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-]\d\d:\d\d)|(^|[^\w-])[\w-]{43}([^\w-]|$)|Replay-Nonce:\[[^\]]*\]`)

// same reports whether two answers say the same. Identifiers, times and new
// secrets differ from request to request.
func (a walkAnswer) same(b walkAnswer) bool {
	plain := func(s string) string { return walkVarying.ReplaceAllString(walkID.ReplaceAllString(s, "ID"), "X") }
	return a.code == b.code && plain(a.body) == plain(b.body)
}

func (w *walk) run(who walker, routes []walkRoute) {
	w.t.Helper()
	for _, r := range routes {
		for n := range w.objects {
			if w.enough != nil && w.enough(r) {
				break
			}
			var pair [2][]walkAnswer
			var send [2]func(i int) walkAnswer
			for kind := range send {
				made := map[string]string{}
				paths, bodies := r.requests(func(column string) string {
					id := w.theirs.pick(r.path, column, n)
					if kind == 0 || id == "" {
						return id
					}
					if made[id] == "" {
						made[id] = walkAbsent(id)
					}
					return made[id]
				}, func(field string) { w.unknown[r.key+" "+field] = true })
				send[kind] = func(i int) walkAnswer { return w.send(who, r, paths[i%len(paths)], bodies[i/len(paths)]) }
				pair[kind] = make([]walkAnswer, len(paths)*len(bodies))
			}
			for i := range pair[0] {
				theirs, absent := send[0](i), send[1](i)
				if w.differ != nil {
					w.check(r, who, theirs)
					w.check(r, who, absent)
					if r.method != "GET" && !theirs.same(absent) {
						// The first request may have changed the walker's own tenant.
						theirs, absent = send[0](i), send[1](i)
						w.check(r, who, theirs)
						w.check(r, who, absent)
					}
					w.differ(r, who, theirs, absent)
				} else {
					w.reach(r, who, theirs, absent)
				}
			}
		}
		w.clk.Advance(time.Second) // for the limits per second
	}
}

// walkGrowing are answers that change with every request of the walk itself.
var walkGrowing = map[string]bool{"GET /api/v1/reports/audit": true, "GET /api/v1/reports/{name}": true, "GET /metrics": true}

func (w *walk) attack(who walker) {
	w.t.Helper()
	w.check = func(r walkRoute, who walker, a walkAnswer) {
		if l := w.leaks(a.body, a.sent); len(l) > 0 {
			w.fail("%s: %s shows %v of the other tenant: %d %.300s", who.name, r.key, l, a.code, a.body)
		}
		if a.changed {
			w.fail("%s: %s wrote to the other tenant: %d %.300s\nsent %.300s", who.name, r.key, a.code, a.body, a.sent)
		}
		if a.code >= 500 && a.code != http.StatusNotImplemented {
			w.fail("%s: %s failed: %d %.300s\nsent %.300s", who.name, r.key, a.code, a.body, a.sent)
		}
	}
	w.differ = func(r walkRoute, who walker, theirs, absent walkAnswer) {
		if !theirs.same(absent) && !r.public() && !walkGrowing[r.key] {
			w.fail("%s: %s tells an object of the other tenant from none:\n%d %.300s\n%d %.300s\nsent %.300s", who.name, r.key, theirs.code, theirs.body, absent.code, absent.body, theirs.sent)
		}
	}
	w.run(who, w.routes)
}

// The control: a fault that only the first answer has is found, although a
// request that changes something is sent again.
func TestTenantWalkChecksTheFirstAnswer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "other.db")
	var open [2]*sql.DB
	for i := range open {
		db, err := sql.Open("sqlite", path)
		cellOK(t, err)
		db.SetMaxOpenConns(1)
		t.Cleanup(func() { cellOK(t, db.Close()) })
		open[i] = db
	}
	db, watch := open[0], open[1]
	theirs := store.NewID("cert")
	for _, tc := range []struct {
		method, want string
		first        func(w http.ResponseWriter)
	}{
		{"GET", "", nil},
		{"GET", "tells an object", func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }},
		{"POST", "", func(w http.ResponseWriter) { w.WriteHeader(http.StatusConflict) }}, // as after a change of the own tenant
		{"POST", "failed", func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) }},
		{"POST", "a name", func(w http.ResponseWriter) { fmt.Fprint(w, walkMark) }},
		{"POST", "wrote", func(w http.ResponseWriter) {
			_, err := db.ExecContext(t.Context(), "CREATE TABLE written (id)")
			cellOK(t, err)
			w.WriteHeader(http.StatusForbidden)
		}},
	} {
		var said []string
		w := &walk{tenantSite: &tenantSite{world: &world{clk: clock.NewFake(clock.Real().Now())}, t: t}, theirs: walkStock{ids: map[string][]string{"certificates.id": {theirs}}},
			routes: []walkRoute{{tc.method + " /api/v1/certificates/{id}", tc.method, "/api/v1/certificates/{id}", &openapi3.Operation{}}},
			watch:  watch, objects: 1, unknown: map[string]bool{}, fail: func(format string, args ...any) { said = append(said, fmt.Sprintf(format, args...)) }}
		requests := 0
		w.attack(walker{"walker", cellClient{handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if requests++; requests == 1 && tc.first != nil {
				tc.first(w)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		})}})
		if got := strings.Join(said, "\n"); (got == "") != (tc.want == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: want %q, got %q after %d requests", tc.method, tc.want, got, requests)
		}
	}
}

// walkTenants lets people of one tenant walk against the other.
func walkTenants(t *testing.T, victim string, people func(s *tenantSite, attacker string) []walker) {
	attacker := map[string]string{"alpha": "beta", "beta": "alpha"}[victim]
	s := newWalkSite(t, victim)
	owner := s.person("their-admin", map[string]authz.Role{victim: authz.Admin}, victim)
	walkSeed(t, s, "their-admin", owner, "-"+walkMark)
	own := s.person("own-admin", map[string]authz.Role{attacker: authz.Admin}, attacker)
	walkSeed(t, s, "own-admin", own, "-own")
	theirs := newWalkStock(t, s.cell(victim))
	theirs.ids["users.id"] = []string{s.userID("their-admin")}
	w := newWalk(t, s, victim, theirs, newWalkStock(t, s.cell(attacker)))
	if len(w.foreign) < 100 {
		t.Fatalf("the other tenant has only %d objects of its own", len(w.foreign))
	}
	who := people(s, attacker)
	before, platform := walkRows(t, s.cell(victim)), walkRows(t, s.a.Platform.DB.SQL())
	for _, p := range who {
		w.attack(p)
	}
	for _, row := range walkChanges(before, walkRows(t, s.cell(victim))) {
		t.Errorf("changed in the other tenant: %.300s", row)
	}
	for _, row := range walkChanges(platform, walkRows(t, s.a.Platform.DB.SQL())) {
		if l := w.leaks(row, ""); len(l) > 0 || strings.Contains(row, s.userID("their-admin")) {
			t.Errorf("a row of the platform names the other tenant's %v: %.300s", l, row)
		}
	}
	// A reference that was refused must not be stored either.
	for row := range walkRows(t, s.cell(attacker)) {
		if l := w.leaks(row, ""); len(l) > 0 {
			t.Errorf("the own tenant stored %v of the other: %.300s", l, row)
		}
	}
	for _, field := range slices.Sorted(maps.Keys(w.unknown)) {
		t.Errorf("%s: add the column of this identifier to the walk", field)
	}
	t.Logf("%d requests", w.requests)
}

func walkAdministrators(s *tenantSite, attacker string) []walker {
	return []walker{{"administrator", s.person("walker", map[string]authz.Role{attacker: authz.Admin}, attacker)}}
}

// walkBoth has accounts that may do more, but not in the tenant that is open.
func walkBoth(victim string) func(*tenantSite, string) []walker {
	return func(s *tenantSite, attacker string) []walker {
		return []walker{
			{"administrator of both", s.person("both", map[string]authz.Role{attacker: authz.Admin, victim: authz.Admin}, attacker)},
			{"platform administrator", s.person("provider", map[string]authz.Role{attacker: authz.Admin, store.PlatformTarget: authz.Admin}, attacker)},
		}
	}
}

func walkMembers(s *tenantSite, attacker string) []walker {
	return []walker{
		{"operator", s.person("operator", map[string]authz.Role{attacker: authz.Operator}, attacker)},
		{"viewer", s.person("viewer", map[string]authz.Role{attacker: authz.Viewer}, attacker)},
		{"nobody", cellClient{handler: s.a.API.Handler()}},
	}
}

func TestTenantWalkAdministratorInSecond(t *testing.T) { walkTenants(t, "beta", walkAdministrators) }
func TestTenantWalkAdministratorInFirst(t *testing.T)  { walkTenants(t, "alpha", walkAdministrators) }
func TestTenantWalkBothInSecond(t *testing.T)          { walkTenants(t, "beta", walkBoth("beta")) }
func TestTenantWalkBothInFirst(t *testing.T)           { walkTenants(t, "alpha", walkBoth("alpha")) }
func TestTenantWalkMembersInSecond(t *testing.T)       { walkTenants(t, "beta", walkMembers) }
func TestTenantWalkMembersInFirst(t *testing.T)        { walkTenants(t, "alpha", walkMembers) }

// The control: the same requests by somebody who may. A route that takes an
// identifier and never treats a real one differently is not tested by the walks.
func TestTenantWalkReachesEveryRoute(t *testing.T) {
	s := newWalkSite(t, "beta")
	owner := s.person("owner", map[string]authz.Role{"beta": authz.Admin, store.PlatformTarget: authz.Admin}, "beta")
	s.person("their-admin", map[string]authz.Role{"beta": authz.Admin}, "beta")
	walkSeed(t, s, "owner", owner, "-"+walkMark)
	theirs := newWalkStock(t, s.cell("beta"))
	theirs.ids["users.id"] = []string{s.userID("their-admin")}
	// Covered by the sign-in, one route would retire the account that the next needs.
	cellOK(t, store.SetConfirmAgain(s.ctx, s.a.Platform.DB.SQL(), "always"))
	w := newWalk(t, s, "beta", theirs, newWalkStock(t, s.cell("alpha")))
	w.objects = 30
	reached, last := map[string]bool{}, map[string]string{}
	takes := func(r walkRoute) (yes bool) {
		r.requests(func(string) string { yes = true; return "x" }, func(string) {})
		return yes
	}
	w.enough = func(r walkRoute) bool {
		return reached[r.key] || !takes(r) || walkUnreached[r.key] != "" && last[r.key] != ""
	}
	w.reach = func(r walkRoute, _ walker, real, absent walkAnswer) {
		if !real.same(absent) || len(w.leaks(real.body, real.sent)) > 0 || real.changed && !absent.changed {
			reached[r.key] = true
		}
		last[r.key] = fmt.Sprintf("%d %.200s\nsent %.300s", real.code, real.body, real.sent)
	}
	w.run(walker{"owner", owner}, w.routes)
	for _, r := range w.routes {
		switch why := walkUnreached[r.key]; {
		case takes(r) && !reached[r.key] && why == "":
			t.Errorf("%s never found a real object; give it a body in walkBodies: %s", r.key, last[r.key])
		case why != "" && (!takes(r) || reached[r.key]):
			t.Errorf("%s is reached and no longer an exception", r.key)
		}
	}
}

// Everything that the first tenant has here belongs to the certificate of the
// console. Its administrator walks all routes with these objects.
func TestTenantWalkConsoleCertificate(t *testing.T) {
	s := newSharedConsoleSite(t)
	tenant := s.person("tenant-only", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	s.issue(tenant)
	s.pair(s.person("installer", map[string]authz.Role{"alpha": authz.Admin, store.PlatformTarget: authz.Admin}, "alpha"))
	s.settle()
	db := s.cell("alpha")
	stock := newWalkStock(t, db)
	w := newWalk(t, s.tenantSite, "alpha", stock, stock)
	w.objects = 1
	before := walkRows(t, db)
	served := s.shown()
	refused := 0
	w.reach = func(r walkRoute, _ walker, real, _ walkAnswer) {
		if strings.Contains(real.body, "platform_admin_needed") {
			refused++
			return
		}
		if strings.Contains(real.body, "PRIVATE KEY") {
			t.Errorf("%s hands out a key: %d", r.key, real.code)
		}
	}
	w.run(walker{"administrator", tenant}, w.routes)
	// The settings of the tenant as a whole stay its own.
	settings := []string{"-policy", "-monitor_policy", "-discovery_policy", "-heartbeat_settings", "-sqlite_sequence"}
	for _, row := range walkChanges(before, walkRows(t, db)) {
		if table, _, _ := strings.Cut(row, ":"); row[0] == '-' && !slices.Contains(settings, table) {
			t.Errorf("changed: %.400s", row)
		}
	}
	if refused < 50 || s.shown() != served {
		t.Errorf("%d requests were refused for the console's sake; it serves %s, before %s", refused, s.shown(), served)
	}
}

// A token of one tenant asks every tool for the objects of the other.
func TestTenantWalkTools(t *testing.T) {
	s := newWalkSite(t, "beta")
	walkSeed(t, s, "their-admin", s.person("their-admin", map[string]authz.Role{"beta": authz.Admin}, "beta"), "-"+walkMark)
	walkSeed(t, s, "own-admin", s.person("own-admin", map[string]authz.Role{"alpha": authz.Admin}, "alpha"), "-own")
	theirs := newWalkStock(t, s.cell("beta"))
	w := newWalk(t, s, "beta", theirs, newWalkStock(t, s.cell("alpha")))
	call := func(tenant, method string, params any) string {
		t.Helper()
		s.clk.Advance(2 * time.Second) // for the limit of the token
		code, out := (cellClient{handler: s.a.API.Handler()}).bearerBody(t, walkTokens[tenant], mcpRPC(method, 1, params))
		if code != 200 {
			t.Fatalf("%s: %d %.300s", method, code, out)
		}
		return out
	}
	var list struct {
		Result struct {
			Tools []struct {
				Name        string
				InputSchema struct {
					Properties map[string]struct {
						Type string
						Enum []any
					}
				}
			}
		}
	}
	cellOK(t, json.Unmarshal([]byte(call("alpha", "tools/list", nil)), &list))
	if len(list.Result.Tools) == 0 {
		t.Fatal("no tools")
	}
	kinds := map[string]string{}
	for id := range theirs.all {
		prefix, _, _ := strings.Cut(id, "_")
		kinds[prefix] = max(kinds[prefix], id)
	}
	before, found := walkRows(t, s.cell("beta")), 0
	for _, tool := range list.Result.Tools {
		for _, prefix := range slices.Sorted(maps.Keys(kinds)) {
			arguments := map[string]any{}
			for name, p := range tool.InputSchema.Properties {
				if p.Type == "string" && p.Enum == nil {
					arguments[name] = kinds[prefix]
				}
			}
			params := map[string]any{"name": tool.Name, "arguments": arguments}
			if out := call("alpha", "tools/call", params); len(w.leaks(out, kinds[prefix])) > 0 {
				t.Errorf("%s shows %v of the other tenant: %.300s", tool.Name, w.leaks(out, kinds[prefix]), out)
			}
			if len(arguments) == 0 {
				break // the same call for every kind
			}
		}
	}
	for _, row := range walkChanges(before, walkRows(t, s.cell("beta"))) {
		t.Errorf("changed in the other tenant: %.300s", row)
	}
	// The control: the owner's token finds them.
	for _, tool := range list.Result.Tools {
		for _, prefix := range slices.Sorted(maps.Keys(kinds)) {
			arguments := map[string]any{}
			for name, p := range tool.InputSchema.Properties {
				if p.Type == "string" && p.Enum == nil {
					arguments[name] = kinds[prefix]
				}
			}
			if len(w.leaks(call("beta", "tools/call", map[string]any{"name": tool.Name, "arguments": arguments}), kinds[prefix])) > 0 {
				found++
				break
			}
		}
	}
	if found < len(list.Result.Tools)/2 {
		t.Errorf("the owner's token finds something with %d of %d tools", found, len(list.Result.Tools))
	}
}
