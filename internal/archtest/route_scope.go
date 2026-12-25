package archtest

import (
	"go/ast"
	"go/token"
	"slices"
	"strings"
)

// RuleRouteScope: every entry point carries an explicit classification of its
// data boundary and of how a tenant is selected for it, and nothing serves
// HTTP outside the classified tables. The rule checks declarations; the
// inventory test in internal/httpapi checks the values, their combinations and
// that the inventory covers every pattern the muxes and listeners answer.

// muxFile is the one file that registers HTTP patterns (Server.muxes).
const muxFile = "internal/httpapi/server.go"

// listenerFiles are the files that build the shipped HTTP servers. Each serves
// a handler of internal/httpapi, except the HTTP-01 listener, whose one handler
// (internal/challenge) answers a single path and routes nothing.
var listenerFiles = []string{"internal/app/app.go", "internal/app/worker.go", "internal/app/validation_listener.go", "internal/app/est_listener.go"}

// classifiedTypes are the declarations that must carry scope and via.
var classifiedTypes = []string{"route", "Route", "workerRoute", "mcpTool"}

var scopeNames = []string{"scopePublic", "scopePlatform", "scopeTenant"}

// viaNames are the sources a declaration may name (internal/httpapi
// route_scope.go). Whether a pair is valid is the inventory test's question.
var viaNames = []string{"viaNone", "viaSession", "viaAgentCertificate", "viaAgentRoot", "viaEnrollmentCode", "viaEnrollmentReceipt",
	"viaDeviceCode", "viaMCPToken", "viaACMEProfile", "viaSCEPProfile", "viaESTProfile", "viaIssuingCA"}

// serveFuncs are the net/http functions that serve without a classified
// listener: the default mux or a handler passed directly.
var serveFuncs = []string{"ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS"}

// shippedSource is product code that an installed command can reach.
func shippedSource(path string) bool {
	return !strings.HasSuffix(path, "_test.go") && !strings.HasPrefix(path, devCommand+"/") &&
		!slices.ContainsFunc(notShipped, func(p string) bool { return strings.HasPrefix(path, p+"/") })
}

// checkListeners refuses HTTP servers and pattern registrations outside the
// classified places, in any shipped package: a server, a mux or a serve
// function of net/http named anywhere else, and a dot import that would hide
// those names from the check.
func checkListeners(path string, n ast.Node, imports map[string]string, add func(string, token.Pos, string)) {
	switch x := n.(type) {
	case *ast.ImportSpec:
		if x.Name != nil && x.Name.Name == "." && x.Path.Value == `"net/http"` {
			add(RuleRouteScope, x.Pos(), "dot import of net/http hides its servers and muxes from the listener check")
		}
	case *ast.SelectorExpr:
		pkg, isPkg := x.X.(*ast.Ident)
		if !isPkg || imports[pkg.Name] != "net/http" {
			return
		}
		switch {
		case x.Sel.Name == "Server" && !slices.Contains(listenerFiles, path):
			add(RuleRouteScope, x.Pos(), "an HTTP server outside the classified listeners")
		case x.Sel.Name == "ServeMux" && path != muxFile:
			add(RuleRouteScope, x.Pos(), "a mux outside "+muxFile+" serves unclassified patterns")
		case slices.Contains(serveFuncs, x.Sel.Name):
			add(RuleRouteScope, x.Pos(), "http."+x.Sel.Name+" serves outside the classified listeners")
		}
	case *ast.CallExpr:
		fn, ok := x.Fun.(*ast.SelectorExpr)
		if !ok {
			return
		}
		if pkg, isPkg := fn.X.(*ast.Ident); isPkg && imports[pkg.Name] == "net/http" {
			switch fn.Sel.Name {
			case "Handle", "HandleFunc":
				add(RuleRouteScope, x.Pos(), "http."+fn.Sel.Name+" registers on the default mux; add a classified route instead")
			case "NewServeMux":
				if path != muxFile {
					add(RuleRouteScope, x.Pos(), "a mux outside "+muxFile+" serves unclassified patterns")
				}
			}
			return
		}
		// mux.Handle(pattern, handler): two arguments, the first a pattern. A
		// slog handler's Handle(ctx, record) has a context first.
		if (fn.Sel.Name == "Handle" || fn.Sel.Name == "HandleFunc") && len(x.Args) == 2 && path != muxFile && pattern(x.Args[0]) {
			add(RuleRouteScope, x.Pos(), "register handlers through the classified route tables in "+muxFile)
		}
	}
}

// pattern says whether an expression reads as a mux pattern: a string literal
// or a concatenation. A mux itself can only be made in muxFile (NewServeMux
// above), so a pattern held in a variable still has no mux to go to.
func pattern(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING
	case *ast.BinaryExpr:
		return x.Op == token.ADD
	}
	return false
}

// checkRouteScope checks the classified declarations of internal/httpapi,
// including literals with an elided type in a slice or map.
func checkRouteScope(n ast.Node, add func(string, token.Pos, string)) {
	switch x := n.(type) {
	case *ast.CallExpr:
		// mcpTools builds its tools through a local constructor whose first
		// two parameters are the classification: a decision at each call.
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "tool" {
			if len(x.Args) < 2 || !explicitScope(x.Args[0], x.Args[1]) {
				add(RuleRouteScope, x.Pos(), "MCP tool needs an explicit scope and source")
			}
		}
	case *ast.CompositeLit:
		switch typ := x.Type.(type) {
		case *ast.Ident:
			checkRouteLiteral(typ.Name, x, add)
		case *ast.ArrayType:
			checkElidedRoutes(typ.Elt, x.Elts, add)
		case *ast.MapType:
			checkElidedRoutes(typ.Value, x.Elts, add)
		}
	}
}

func checkElidedRoutes(typ ast.Expr, items []ast.Expr, add func(string, token.Pos, string)) {
	// []*route{{...}} elides &route as well.
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	id, ok := typ.(*ast.Ident)
	if !ok {
		return
	}
	for _, item := range items {
		if kv, ok := item.(*ast.KeyValueExpr); ok {
			item = kv.Value
		}
		if lit, ok := item.(*ast.CompositeLit); ok && lit.Type == nil {
			checkRouteLiteral(id.Name, lit, add)
		}
	}
}

// explicitScope accepts a named scope constant and a named source constant.
// Whether the pair is valid is the inventory test's question.
func explicitScope(scope, via ast.Expr) bool {
	s, ok := scope.(*ast.Ident)
	v, named := via.(*ast.Ident)
	return ok && slices.Contains(scopeNames, s.Name) && named && slices.Contains(viaNames, v.Name)
}

func checkRouteLiteral(kind string, lit *ast.CompositeLit, add func(string, token.Pos, string)) {
	if !slices.Contains(classifiedTypes, kind) {
		return
	}
	var scope, via ast.Expr
	// Positional rows end in scope, via; the compiler requires every field.
	if n := len(lit.Elts); n >= 2 {
		scope, via = lit.Elts[n-2], lit.Elts[n-1]
	}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok {
				switch key.Name {
				case "scope":
					scope = kv.Value
				case "via":
					via = kv.Value
				}
			}
		}
	}
	if explicitScope(scope, via) {
		return
	}
	// Routes projects entries that are classified where they are declared
	// (r.scope, d.route.via); the MCP constructor forwards its parameters.
	s, sok := scope.(*ast.SelectorExpr)
	v, vok := via.(*ast.SelectorExpr)
	if kind == "Route" && sok && vok && s.Sel.Name == "scope" && v.Sel.Name == "via" {
		return
	}
	si, sok := scope.(*ast.Ident)
	vi, vok := via.(*ast.Ident)
	if kind == "mcpTool" && sok && vok && si.Name == "scope" && vi.Name == "via" {
		return
	}
	add(RuleRouteScope, lit.Pos(), kind+" needs an explicit scope and source")
}
