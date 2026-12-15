package e2e_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
)

func TestMCPContentType(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	setMCP(admin, true)
	token, _ := createMCPToken(t, admin, map[string]any{})
	status, _, _ := mcpRequest(t, w.newClient(), http.MethodPost, token, mcpRPC("ping", 1, nil),
		map[string]string{"Content-Type": "text/plain"})
	if status != http.StatusUnsupportedMediaType {
		t.Fatalf("MCP accepted the wrong content type: %d, want 415", status)
	}
}

func TestMCPBodyLimit(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	setMCP(admin, true)
	token, _ := createMCPToken(t, admin, map[string]any{})
	body := mcpRPC("ping", 1, map[string]any{"padding": strings.Repeat("x", 2<<20)})
	status, _, _ := mcpRequest(t, w.newClient(), http.MethodPost, token, body, nil)
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("MCP accepted a 2 MiB body: %d, want 413", status)
	}
}

func TestMCPMutationRequiresIntentAudit(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	admin := w.admin()
	setMCP(admin, true)
	token, tokenID := createMCPToken(t, admin, map[string]any{})
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER test_mcp_no_intent BEFORE INSERT ON audit_log
		WHEN NEW.action='mcp.tool_requested' BEGIN SELECT RAISE(FAIL,'intent unavailable'); END`)
	backupOK(t, err)
	args := map[string]any{"hostname": "mcp-worker.lab.test", "address": "127.0.0.1", "environment": "lab"}
	out, denied := mcpTool(t, w.newClient(), token, "add_host", args)
	if !denied || out["code"] != "internal_error" || w.count(`SELECT COUNT(*) FROM audit_log
		WHERE action IN ('worker.enrolment_created','mcp.tool_called') AND outcome='ok'
		AND json_extract(detail,'$.token_id')=?`, tokenID) != 0 {
		t.Fatal("an MCP mutation ran without its intent audit")
	}
}

func TestMCPAnonymousRateLimitAndAudit(t *testing.T) {
	w := newWorld(t)
	w.app.API.Limits = httpapi.Limits{AnonymousBurst: 2, AnonymousEvery: time.Second}
	admin := w.admin()
	setMCP(admin, true)
	token, _ := createMCPToken(t, admin, map[string]any{})
	call := mcpRPC("tools/call", 1, map[string]any{"name": "add_host", "arguments": map[string]any{
		"hostname": "mcp-worker.lab.test", "address": "127.0.0.1", "environment": "lab",
	}})
	invalid := "vmcp_" + strings.Repeat("A", 43)
	for _, bearer := range []string{"", invalid} {
		status, headers, _ := mcpRequest(t, w.newClient(), http.MethodPost, bearer, call, nil)
		if status != http.StatusUnauthorized || headers.Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("anonymous MCP response: %d, want 401 and bearer challenge", status)
		}
	}
	status, headers, _ := mcpRequest(t, w.newClient(), http.MethodPost, invalid, call, nil)
	if status != http.StatusTooManyRequests || headers.Get("Retry-After") == "" {
		t.Fatalf("anonymous MCP flood response: %d, want 429 and Retry-After", status)
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action IN ('mcp.tool_requested','mcp.tool_called') AND outcome='ok'`); n != 0 {
		t.Fatal("an anonymous request recorded a successful tool event")
	}
	checkMCPAccountStatus(t, w, token, http.StatusOK)
	w.clk.Advance(time.Second)
	checkMCPAccountStatus(t, w, invalid, http.StatusUnauthorized)
}
