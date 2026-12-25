package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

func TestMCPTokenLocalConfirmation(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	admin.must(400, "POST", mcpTokensPath, map[string]any{"name": "unconfirmed", "scopes": mcpAllScopes()})
	admin.must(403, "POST", mcpTokensPath, map[string]any{"name": "wrong proof", "scopes": mcpAllScopes(), "ownPassword": "wrong"})
	if n := w.count(`SELECT COUNT(*) FROM mcp_tokens`); n != 0 {
		t.Fatal("an unconfirmed token was stored")
	}
	viewer := w.user("viewer")
	viewer.must(400, "POST", mcpTokensPath, map[string]any{"name": "unconfirmed self", "scopes": mcpAllScopes()})
	createMCPToken(t, viewer, map[string]any{"ownPassword": userPassword})
	createMCPToken(t, admin, confirmed(map[string]any{"userId": w.userID("viewer-user")}))
}

func TestMCPTokenDirectoryConfirmation(t *testing.T) {
	w := newWorld(t)
	d := activateDirectory(w)
	operator, _ := w.directorySignIn(d, entradouble.Operator)
	operator.must(400, "POST", mcpTokensPath, map[string]any{"name": "directory agent", "scopes": mcpAllScopes()})
	proof, flow := confirm(w, d, operator, mcpTokensPath+"/reauth",
		map[string]any{"name": "directory agent", "scopes": mcpAllScopes()}, entradouble.Operator)
	if flow["status"] != "confirmed" || flow["purpose"] != "administration" {
		t.Fatal("directory token creation did not confirm the intended grant")
	}
	operator.must(403, "POST", mcpTokensPath, map[string]any{"name": "different", "scopes": mcpAllScopes(), "reauthId": proof})
	operator.must(201, "POST", mcpTokensPath, map[string]any{"name": "directory agent", "scopes": mcpAllScopes(), "reauthId": proof})
	operator.must(403, "POST", mcpTokensPath, map[string]any{"name": "directory agent", "scopes": mcpAllScopes(), "reauthId": proof})
}
