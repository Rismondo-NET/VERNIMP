package archtest

import (
	"slices"
	"testing"
	"testing/fstest"
)

func TestRouteScopeRule(t *testing.T) { clean(t, RuleRouteScope) }

// TestRouteScopeRuleCatchesViolations runs the rule on a deliberately broken
// tree: each file named in want has one unclassified entry or one handler
// registered outside the classified tables; the others are allowed.
func TestRouteScopeRuleCatchesViolations(t *testing.T) {
	tree := fstest.MapFS{}
	httpapi := func(file, body string) {
		tree["internal/httpapi/"+file+".go"] = &fstest.MapFile{Data: []byte("package httpapi\nvar _ = " + body + "\n")}
	}
	goFile := func(path, body string) {
		tree[path] = &fstest.MapFile{Data: []byte("package x\nimport \"net/http\"\n" + body + "\n")}
	}
	// Route literals without a classification.
	httpapi("api", `[]route{{get, "/api/new", false, read, handle}}`)
	httpapi("keyed", `route{method: get, path: "/api/new", scope: scopeTenant}`)
	httpapi("zero", `route{scope: "", via: viaNone}`)
	httpapi("unnamed", `route{scope: scopeCustomer, via: viaSession}`)
	httpapi("worker", `[]workerRoute{{"poll", 512, scopeTenant, ""}}`)
	httpapi("download", `workerRoute{action: "download"}`)
	httpapi("acme", `Route{post, acme + "new-order"}`)
	httpapi("metrics", `[]Route{{get, "/metrics", scopeTenant, sourceUnknown}}`)
	httpapi("mapping", `map[string]workerRoute{"new": {action: "new"}}`)
	httpapi("pointer", `[]*route{{get, "/api/new", false, read, handle}}`)
	httpapi("source", `route{scope: scopeTenant, via: viaCookie}`)
	// MCP tools without a classification.
	httpapi("tool", `tool("list", "description", "GET /api/v1/x", "", nil)`)
	httpapi("direct", `[]mcpTool{{route: "GET /api/new"}}`)
	// Handlers registered outside the classified tables.
	httpapi("mux", `func() { mux.HandleFunc("GET /new", handle) }`)
	goFile("internal/app/listener.go", `var _ = &http.Server{Handler: http.NotFoundHandler()}`)
	goFile("internal/app/plain.go", `var m = http.NewServeMux()`)
	goFile("internal/metrics/extra.go", `func f() { m.Handle("/extra", h) }`)
	goFile("cmd/vernimpd/serve.go", `func f() { http.HandleFunc("/debug", nil) }`)
	goFile("cmd/vernimpd/listen.go", `func f() { http.ListenAndServe(":8080", nil) }`)
	goFile("internal/app/listen_tls.go", `func f() { http.ListenAndServeTLS(":8443", "", "", nil) }`)
	goFile("internal/app/serve.go", `func f(l net.Listener) { http.Serve(l, nil) }`)
	goFile("internal/app/serve_tls.go", `func f(l net.Listener) { http.ServeTLS(l, nil, "", "") }`)
	goFile("internal/app/typed.go", `var srv *http.Server`)
	goFile("internal/app/allocated.go", `var srv = new(http.Server)`)
	goFile("internal/app/mux_type.go", `func f(m *http.ServeMux) {}`)
	tree["internal/app/dot.go"] = &fstest.MapFile{Data: []byte("package x\nimport . \"net/http\"\nvar _ = &Server{}\n")}

	// Allowed.
	httpapi("good", `[]route{{get, "/api/new", false, read, handle, scopeTenant, viaSession}}`)
	httpapi("also_good", `workerRoute{via: viaEnrollmentCode, action: "enrol", scope: scopeTenant}`)
	httpapi("projection", `Route{get, r.path, r.scope, r.via}`)
	httpapi("tool_good", `tool(scopeTenant, viaMCPToken, "list", "description", "GET /api/v1/x", "", nil)`)
	httpapi("pointer_good", `[]*route{{get, "/api/new", false, read, handle, scopeTenant, viaSession}}`)
	httpapi("example_test", `route{}`)
	goFile("internal/httpapi/server.go", `var m = http.NewServeMux()
func f() { m.HandleFunc("GET /x", nil) }
func g() *http.ServeMux { return m }`)
	goFile("internal/app/app.go", `var srv = &http.Server{}
func f(l net.Listener) { srv.ServeTLS(l, "", "") }`)
	goFile("internal/app/worker.go", `func f() *http.Server { return &http.Server{} }`)
	goFile("internal/logging/handler.go", `func f() { next.Handle(ctx, record) }`)
	goFile("internal/testutil/double/double.go", `var m = http.NewServeMux()
var _ = &http.Server{Handler: m}`)
	goFile("internal/devserver/control.go", `func f() { m.HandleFunc("GET /info", nil) }`)
	goFile("cmd/vernimp-devserver/main.go", `var _ = &http.Server{}`)
	goFile("internal/app/listener_test.go", `var _ = &http.Server{}`)

	found, err := Check(tree)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"cmd/vernimpd/listen.go", "cmd/vernimpd/serve.go",
		"internal/app/allocated.go", "internal/app/dot.go", "internal/app/listen_tls.go", "internal/app/listener.go",
		"internal/app/mux_type.go", "internal/app/plain.go", "internal/app/serve.go", "internal/app/serve_tls.go",
		"internal/app/typed.go",
		"internal/httpapi/acme.go", "internal/httpapi/api.go", "internal/httpapi/direct.go",
		"internal/httpapi/download.go", "internal/httpapi/keyed.go", "internal/httpapi/mapping.go",
		"internal/httpapi/metrics.go", "internal/httpapi/mux.go", "internal/httpapi/pointer.go",
		"internal/httpapi/source.go", "internal/httpapi/tool.go",
		"internal/httpapi/unnamed.go", "internal/httpapi/worker.go", "internal/httpapi/zero.go",
		"internal/metrics/extra.go"}
	if got := rules(t, found, RuleRouteScope); !slices.Equal(got, want) {
		t.Errorf("reported %v,\nwant %v", got, want)
	}
}
