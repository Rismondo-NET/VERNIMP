package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
)

// A panic in a goroutine without a recover ends the process, and with it every
// tenant. So every goroutine of the server says how it ends one: it defers
// processwork.Contain or a recover, or it runs under App.keep. The others are
// here with the reason. "file function" names all goroutines of the function.
var bareGoroutines = map[string]string{
	"internal/app/app.go RunUntilReload":                            "the scheduler recovers every task, net/http every request; draining only closes listeners",
	"internal/app/est_listener.go serveEST":                         "net/http recovers every request",
	"internal/app/worker.go startWorker":                            "net/http recovers every request",
	"internal/app/split_serve.go serve":                             "watches only the state of this process",
	"internal/processwork/scheduler.go dispatch":                    "Scheduler.run recovers the task",
	"internal/engine/engine.go Tick":                                "Engine.runSafely recovers the job",
	"internal/audit/tenant_session.go followSessions":               "waits for the copies, which recover themselves",
	"internal/installer/command.go input":                           "the installer is a program of its own; a contained panic would leave its question open",
	"internal/notify/address_migration.go BackfillPrivateAddresses": "recovers for each channel, so that the next one is still done",
}

// Not part of the server: the agent serves one computer, the others are tools.
var otherPrograms = []string{"internal/agent/", "internal/devserver/", "internal/testutil/"}

func TestEveryGoroutineContainsPanics(t *testing.T) {
	root := os.DirFS("../..")
	used := map[string]bool{}
	err := fs.WalkDir(root, "internal", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
			slices.ContainsFunc(otherPrograms, func(p string) bool { return strings.HasPrefix(path, p) }) {
			return err
		}
		src, err := fs.ReadFile(root, path)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			return err
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			for _, at := range bareStarts(fn.Body) {
				key := path + " " + fn.Name.Name
				if used[key] = true; bareGoroutines[key] == "" {
					t.Errorf("%s: the goroutine started in %s ends the process when it panics; defer processwork.Contain in it", fset.Position(at), fn.Name.Name)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for key := range bareGoroutines {
		if !used[key] {
			t.Errorf("%s starts no such goroutine and is no longer an exception", key)
		}
	}
}

// bareStarts are the goroutines whose own body neither defers a recover nor runs
// under keep.
func bareStarts(body *ast.BlockStmt) (out []token.Pos) {
	ast.Inspect(body, func(n ast.Node) bool {
		var started ast.Expr
		switch n := n.(type) {
		case *ast.GoStmt:
			started = n.Call.Fun
		case *ast.CallExpr:
			if s, ok := n.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Go" && len(n.Args) == 1 {
				started = n.Args[0]
			}
		}
		if started != nil && !contains(started) {
			out = append(out, n.Pos())
		}
		return true
	})
	return out
}

func contains(started ast.Expr) bool {
	fn, ok := started.(*ast.FuncLit)
	if !ok {
		return false
	}
	return slices.ContainsFunc(fn.Body.List, func(s ast.Stmt) bool {
		switch s := s.(type) {
		case *ast.ExprStmt:
			return calls(s.X, "keep")
		case *ast.DeferStmt:
			if calls(s.Call, "Contain") {
				return true
			}
			found := false
			if inner, ok := s.Call.Fun.(*ast.FuncLit); ok {
				ast.Inspect(inner, func(n ast.Node) bool {
					if e, ok := n.(ast.Expr); ok && calls(e, "recover") {
						found = true
					}
					return true
				})
			}
			return found
		}
		return false
	})
}

func calls(e ast.Expr, name string) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name == name
	case *ast.SelectorExpr:
		return f.Sel.Name == name
	}
	return false
}

func TestBareGoroutinesAreFound(t *testing.T) {
	for src, want := range map[string]int{
		"go func() { work() }()":   1,
		"go work()":                1,
		"wg.Go(work)":              1,
		"wg.Go(func() { work() })": 1,
		"go func() { defer Contain(ctx, nil); work() }()":              0,
		"go func() { defer p.Contain(ctx, &err); work() }()":           0,
		"go func() { defer func() { _ = recover() }(); work() }()":     0,
		"wg.Go(func() { a.keep(ctx, \"x\", work) })":                   0,
		"go func() { work(); func() { defer Contain(ctx, nil) }() }()": 1,
	} {
		file, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\nfunc f() { "+src+" }", 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(bareStarts(file.Decls[0].(*ast.FuncDecl).Body)); got != want {
			t.Errorf("%s: %d found, want %d", src, got, want)
		}
	}
}
