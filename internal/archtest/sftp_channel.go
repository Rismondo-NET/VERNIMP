package archtest

import (
	"go/ast"
	"go/types"
)

// Match whole calls, not selectors. Taking a method value must not give
// callers a way to choose the channel, request type or payload at runtime.
func sftpChannelCalls(path string, file *ast.File) map[*ast.SelectorExpr]bool {
	if path != "internal/sshfiles/reader.go" {
		return nil
	}
	allowed := map[*ast.SelectorExpr]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			switch types.ExprString(call) {
			case `client.OpenChannel("session", nil)`, `channel.SendRequest("subsystem", true, []byte("\x00\x00\x00\x04sftp"))`:
				allowed[sel] = true
			}
		}
		return true
	})
	return allowed
}
