package e2e_test

import (
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

func TestMCPRestoreRevokesCredentials(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	setMCPModes(admin, map[string]any{"enabled": true, "labApprovalRequired": false, "productionApprovalRequired": false})
	token, tokenID := createMCPToken(t, admin, map[string]any{"scopes": []string{"systems:read", "work:retry"}})
	_, legacy := createMCPToken(t, admin, map[string]any{})
	mcpBeforeScopes(w, legacy)
	check := checkStoredMCPPermissions(t, w.app.DB.SQL())
	mcpResult(t, w.newClient(), token, "ping", nil)
	_, archive := w.copyBackup()
	// This revocation is absent from the archived database.
	admin.must(204, "DELETE", mcpTokensPath+"/"+tokenID, nil)
	w.close()
	w.cfg.Database = filepath.Join(t.TempDir(), "restored.sqlite")
	_, err := (&lifecycle.Service{}).As(lifecycle.Actor{ID: "cli", Role: authz.Admin}).Restore(w.ctx, backup.RestoreOptions{
		Database: w.cfg.Database, From: archive, Clock: w.clk, KEKFile: w.cfg.KEKFile,
	})
	backupOK(t, err)
	w.open()
	check(w.app.DB.SQL())
	setting := w.admin().must(200, "GET", mcpSettingsPath, nil)
	if setting["enabled"] != false || setting["labApprovalRequired"] != true || setting["productionApprovalRequired"] != true {
		t.Fatal("restoring a snapshot brought back permissive MCP settings")
	}
	if got, _, _ := mcpRequest(t, w.newClient(), "POST", token, mcpRPC("ping", 1, nil), nil); got != 404 {
		t.Fatalf("restored MCP endpoint: %d, want 404", got)
	}
	if n := w.count(`SELECT COUNT(*) FROM mcp_tokens WHERE id IN (?,?) AND revoked_ms IS NOT NULL AND revoked_reason='restore'`, tokenID, legacy); n != 2 {
		t.Fatal("the restored tokens were not both marked revoked by the restore")
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='backup.restored'
		AND json_extract(detail,'$.mcp_tokens_revoked')=2 AND json_extract(detail,'$.mcp_disabled')=1
		AND json_extract(detail,'$.mcp_approval_modes_reset')=1`); n != 1 {
		t.Fatal("the restore audit entry omitted MCP invalidation")
	}
	setMCP(w.admin(), true)
	if got, _, _ := mcpRequest(t, w.newClient(), "POST", token, mcpRPC("ping", 2, nil), nil); got != 401 {
		t.Fatalf("restored token after enabling MCP: %d, want 401", got)
	}
}
