package archtest

import (
	"go/ast"
	"go/token"
)

// Restrict the host exception to one literal invocation. Reject references
// to the package outside that call and command path or argument overrides.
func fixedTenantInvocation(path string, file *ast.File, fset *token.FileSet, src []byte) bool {
	var call string
	switch path {
	case "cmd/vernimpd/tenant_host_linux.go":
		call = `exec.CommandContext(ctx, "/proc/self/exe", "tenant-writer", "-config", config)`
	case "cmd/vernimpd/tenant_daemon_linux.go":
		call = `exec.CommandContext(ctx, "/proc/self/exe", "tenant-service", "-config", config)`
	default:
		return false
	}
	var exact *ast.CallExpr
	var refs int
	ok := true
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if string(src[fset.PositionFor(x.Pos(), false).Offset:fset.PositionFor(x.End(), false).Offset]) == call {
				exact = x
			}
		case *ast.Ident:
			if x.Name == "exec" {
				refs++
			}
		case *ast.SelectorExpr:
			if x.Sel.Name == "Path" || x.Sel.Name == "Args" {
				ok = false
			}
		}
		return true
	})
	return ok && exact != nil && refs == 1
}
