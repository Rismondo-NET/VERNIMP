package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/mcp"
)

// mcpAccessProblems compares the decisions with the API table and the tools.
func mcpAccessProblems(groups []mcpAccessGroup, routes []route, tools []mcpTool) (problems []string) {
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	api, kinds, areas := map[string]route{}, map[string]string{}, map[string]string{}
	for _, r := range routes {
		api[r.method+" "+r.path] = r
	}
	for _, g := range groups {
		never := g.kind == mcpNever
		if !slices.Contains([]string{mcpRead, mcpPreview, mcpChange, mcpNever}, g.kind) || never == (g.area != "") || never == (strings.TrimSpace(g.why) == "") {
			bad("invalid group: area %q, kind %q, why %q", g.area, g.kind, g.why)
		}
		for key := range strings.Lines(strings.TrimSpace(g.routes)) {
			key = strings.TrimSpace(key)
			r, found := api[key]
			switch {
			case kinds[key] != "":
				bad("%s: listed twice", key)
			case !found:
				bad("%s: no such route", key)
			case !never && (r.public || r.scope != scopeTenant):
				bad("%s: only a tenant route behind a session can be offered", key)
			case r.method == http.MethodGet && g.kind == mcpChange, r.method != http.MethodGet && g.kind == mcpRead:
				bad("%s: the method does not fit kind %q", key, g.kind)
			}
			kinds[key], areas[key] = g.kind, g.area
		}
	}
	for key := range api {
		if kinds[key] == "" {
			bad("%s: decide in mcp_access_reviewed_test.go whether programs may use it", key)
		}
	}
	for _, tool := range tools {
		want := mcpRead
		if tool.mutates {
			want = mcpChange
		}
		for _, args := range []mcp.Arguments{nil, {"versionNumber": 1}} {
			if key := tool.routeFor(args); kinds[key] != want {
				bad("tool %s: %s is %q, the tool needs %q", tool.Name, key, kinds[key], want)
			} else if area, may, _ := strings.Cut(tool.needs, ":"); area != areas[key] || may == "" || (may == mcpRead) != (want == mcpRead) {
				bad("tool %s: the permission %q does not fit %s in %q", tool.Name, tool.needs, key, areas[key])
			}
		}
	}
	slices.Sort(problems)
	return slices.Compact(problems)
}

func TestMCPAccessInventory(t *testing.T) {
	var s Server
	for _, p := range mcpAccessProblems(mcpAccess, s.routes(), s.mcpTools()) {
		t.Error(p)
	}
	// tools/list is filtered. Check the matrix against registration itself,
	// including a future tool with a permission no test token has yet.
	raw, err := os.ReadFile("../e2e/testdata/mcp-rights.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string][]string
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, tool := range s.mcpTools() {
		got[tool.needs] = append(got[tool.needs], tool.Name)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("registered tools %v differ from TestMCPRightsMatrix expectations %v", got, want)
	}
}

func TestMCPAccessInventoryRefusals(t *testing.T) {
	routes := []route{
		{method: "GET", path: "/a", scope: scopeTenant},
		{method: "POST", path: "/a", scope: scopeTenant},
		{method: "GET", path: "/p", scope: scopePlatform},
		{method: "GET", path: "/o", scope: scopeTenant, public: true},
	}
	read := mcpAccessGroup{area: "x", kind: mcpRead, routes: "GET /a"}
	change := mcpAccessGroup{area: "x", kind: mcpChange, routes: "POST /a"}
	never := mcpAccessGroup{kind: mcpNever, why: "reason", routes: "GET /p\nGET /o"}
	tool := func(route string, mutates bool, needs string) []mcpTool {
		return []mcpTool{{route: route, mutates: mutates, needs: needs}}
	}
	for _, tc := range []struct {
		name, want string
		groups     []mcpAccessGroup
		tools      []mcpTool
	}{
		{"complete", "", []mcpAccessGroup{read, change, never}, tool("GET /a", false, "x:read")},
		{"missing", "GET /a: decide", []mcpAccessGroup{change, never}, nil},
		{"stale", "GET /gone: no such route", []mcpAccessGroup{read, change, never, {area: "x", kind: mcpRead, routes: "GET /gone"}}, nil},
		{"twice", "GET /a: listed twice", []mcpAccessGroup{read, read, change, never}, nil},
		{"unknown kind", "invalid group", []mcpAccessGroup{{area: "x", kind: "write", routes: "GET /a"}, change, never}, nil},
		{"no area", "invalid group", []mcpAccessGroup{{kind: mcpRead, routes: "GET /a"}, change, never}, nil},
		{"never without a reason", "invalid group", []mcpAccessGroup{read, change, {kind: mcpNever, routes: "GET /p\nGET /o"}}, nil},
		{"platform route offered", "GET /p: only a tenant route", []mcpAccessGroup{read, change, {kind: mcpNever, why: "reason", routes: "GET /o"}, {area: "x", kind: mcpRead, routes: "GET /p"}}, nil},
		{"public route offered", "GET /o: only a tenant route", []mcpAccessGroup{read, change, {kind: mcpNever, why: "reason", routes: "GET /p"}, {area: "x", kind: mcpRead, routes: "GET /o"}}, nil},
		{"write called a read", "POST /a: the method", []mcpAccessGroup{read, never, {area: "x", kind: mcpRead, routes: "POST /a"}}, nil},
		{"read called a change", "GET /a: the method", []mcpAccessGroup{change, never, {area: "x", kind: mcpChange, routes: "GET /a"}}, nil},
		{"tool on a never route", "the tool needs", []mcpAccessGroup{read, change, never}, tool("GET /p", false, "x:read")},
		{"reading tool on a change", "the tool needs", []mcpAccessGroup{read, change, never}, tool("POST /a", false, "x:read")},
		{"tool without a permission", "the permission", []mcpAccessGroup{read, change, never}, tool("GET /a", false, "")},
		{"permission of another area", "the permission", []mcpAccessGroup{read, change, never}, tool("GET /a", false, "y:read")},
		{"change with the permission to read", "the permission", []mcpAccessGroup{read, change, never}, tool("POST /a", true, "x:read")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := mcpAccessProblems(tc.groups, routes, tc.tools)
			if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || !strings.Contains(got[0], tc.want)) {
				t.Fatalf("problems = %q, want one with %q", got, tc.want)
			}
		})
	}
}
