package e2e_test

import (
	"database/sql"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// TestMCPAccessInventory compares this table with the unfiltered registration.
func mcpRights(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile("testdata/mcp-rights.json")
	cellOK(t, err)
	var opens map[string][]string
	cellOK(t, json.Unmarshal(raw, &opens))
	return opens
}

// Keep even the token rows in the comparison. Only last use and appended
// history are expected. Never print row contents, even on failure.
func mcpState(t *testing.T, db *sql.DB) map[string]int {
	t.Helper()
	rows := map[string]int{}
	for row, count := range walkRows(t, db) {
		switch {
		case strings.HasPrefix(row, "mcp_tokens:"):
			left, rest, found := strings.Cut(row, "|last_used_ms=")
			_, right, end := strings.Cut(rest, "|")
			if !found || !end {
				t.Fatal("cannot identify the last use of a token")
			}
			row = left + "|" + right
		case strings.HasPrefix(row, "sqlite_sequence: name=audit_log|"):
			continue
		}
		rows[row] += count
	}
	return rows
}

func checkMCPUnchanged(t *testing.T, w *world, databases ...*sql.DB) func() {
	t.Helper()
	ca, target := w.outbound()
	before := make([]map[string]int, len(databases))
	for i, db := range databases {
		before[i] = mcpState(t, db)
	}
	return func() {
		t.Helper()
		for i, db := range databases {
			for _, row := range walkChanges(before[i], mcpState(t, db)) {
				if !strings.HasPrefix(row, "+audit_log:") {
					table, _, _ := strings.Cut(row[1:], ":")
					t.Errorf("database %d changed in %s", i, table)
					break
				}
			}
		}
		if gotCA, gotTarget := w.outbound(); gotCA != ca || gotTarget != target {
			t.Error("the call reached the CA or target")
		}
	}
}

func mcpMatrixArgs(w *world, job string) map[string]map[string]any {
	return map[string]map[string]any{
		"list_certificates": {}, "get_certificate": {"id": w.certID}, "list_consumers": {}, "get_consumer": {"id": w.consumerID},
		"list_hosts": {}, "list_alerts": {}, "list_jobs": {}, "get_job": {"id": job},
		"renew_certificate": {"certificateId": w.certID}, "retry_job": {"id": job},
		"deliver":  {"consumerId": w.consumerID, "certificateId": w.certID},
		"add_host": {"hostname": "mcp-worker.lab.test", "address": "127.0.0.1", "environment": "lab"},
	}
}

// A token selects its own tenant. Beta is empty. Alpha has real fixture
// objects for every lookup, so a not_found result proves separation.
func mcpOtherTenant(t *testing.T, reads []string) func(*testing.T, string) {
	t.Helper()
	s := newTenantSite(t)
	h := s.a.API.Handler()
	alpha := cellLogin(t, h)
	configureAlpha(t, s.world, s.a, alpha)
	job := alpha.must(t, 202, "POST", "/api/v1/certificates/"+s.certID+"/issue", nil)["jobId"].(string)
	beta := alpha.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	beta.must(t, 200, "PUT", mcpSettingsPath, confirmed(map[string]any{"enabled": true}))
	token := beta.must(t, 201, "POST", mcpTokensPath, confirmed(map[string]any{"name": "reader", "scopes": reads}))["token"].(string)
	args := mcpMatrixArgs(s.world, job)
	return func(t *testing.T, name string) {
		t.Helper()
		defer checkMCPUnchanged(t, s.world, s.cell("alpha"), s.cell("beta"), s.a.Platform.DB.SQL())()
		rpc := mcpRPC("tools/call", 1, map[string]any{"name": name, "arguments": args[name]})
		status, raw := (cellClient{handler: h}).bearerBody(t, token, rpc)
		if status != 200 || strings.Contains(raw, s.certID) || strings.Contains(raw, s.consumerID) || strings.Contains(raw, job) || strings.Contains(raw, "amber") {
			t.Fatalf("tenant HTTP %d or foreign content", status)
		}
		var reply struct {
			Error  *struct{ Code int }
			Result *struct {
				IsError           bool
				StructuredContent map[string]any
			}
		}
		cellOK(t, json.Unmarshal([]byte(raw), &reply))
		switch name {
		case "list_certificates", "list_consumers", "list_jobs", "list_alerts":
			if reply.Error != nil || reply.Result == nil || reply.Result.IsError {
				t.Fatal("tenant list refused")
			}
			items, ok := reply.Result.StructuredContent[strings.TrimPrefix(name, "list_")].([]any)
			if !ok || len(items) != 0 {
				t.Fatal("expected an empty list in beta")
			}
		case "get_certificate", "get_consumer", "get_job":
			if reply.Error != nil || reply.Result == nil || !reply.Result.IsError || reply.Result.StructuredContent["code"] != "not_found" || reply.Result.StructuredContent["status"] != 404.0 {
				t.Fatal("expected not_found for an object of alpha")
			}
		case "list_hosts", "renew_certificate", "deliver", "retry_job", "add_host":
			if reply.Error == nil || reply.Error.Code != -32602 || reply.Result != nil {
				t.Fatal("expected JSON-RPC -32602 for an unavailable tenant tool")
			}
		default:
			t.Fatal("missing tenant expectation")
		}
	}
}

// TestMCPRightsMatrix extends the former TestMCPReadScopesChangeNothing.
// The same valid arguments exercise both the refusals and positive controls.
func TestMCPRightsMatrix(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true})
	w.configure(options{})
	w.issue()
	w.drive()
	admin := w.admin()
	setMCPModes(admin, map[string]any{"enabled": true, "labApprovalRequired": false, "productionApprovalRequired": false})
	w.dev.SetFaults(fortiosdouble.Faults{Status: 401})
	job := admin.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID})["jobId"].(string)
	w.drive()
	w.dev.SetFaults(fortiosdouble.Faults{})
	reads := []string{"certificates:read", "systems:read", "work:read"}
	tenant := mcpOtherTenant(t, reads)
	client := w.newClient()
	all, _ := createMCPToken(t, admin, map[string]any{})
	tools := mcpToolNames(t, client, all)
	needs := map[string]string{}
	exact, except := map[string]string{}, map[string]string{}
	for scope, names := range mcpRights(t) {
		for _, name := range names {
			if needs[name] != "" || !slices.Contains(tools, name) {
				t.Fatalf("duplicate or unlisted expectation for %s", name)
			}
			needs[name] = scope
		}
		others := slices.DeleteFunc(mcpAllScopes(), func(s string) bool { return s == scope })
		exact[scope], _ = createMCPToken(t, admin, map[string]any{"scopes": []string{scope}})
		except[scope], _ = createMCPToken(t, admin, map[string]any{"scopes": others})
	}
	readOnly, _ := createMCPToken(t, admin, map[string]any{"scopes": reads, "expiresAt": w.clk.Now().Add(90 * 24 * time.Hour)})
	ended, _ := createMCPToken(t, admin, map[string]any{"expiresAt": w.clk.Now().Add(time.Minute)})
	revoked, id := createMCPToken(t, admin, map[string]any{})
	admin.must(204, "DELETE", mcpTokensPath+"/"+id, nil)
	// Isolate current account checks from the separate revocation triggered
	// by a console edit (TestMCPAccountDisableAndEnable).
	disabled, _ := createMCPToken(t, w.user("operator"), map[string]any{})
	lowered, _ := createMCPToken(t, w.user("admin"), map[string]any{})
	w.exec("UPDATE users SET disabled=1 WHERE id=?", w.userID("operator-user"))
	w.exec("UPDATE users SET role='viewer' WHERE id=?", w.userID("admin-user"))
	w.clk.Advance(2 * time.Minute)

	args := mcpMatrixArgs(w, job)
	calls := 0
	for _, name := range tools {
		scope := needs[name]
		if scope == "" || args[name] == nil || len(tools) != len(needs) {
			t.Fatalf("missing or duplicate matrix entry for %s", name)
		}
		read, role := "scope_required", "role_forbidden"
		if slices.Contains(reads, scope) {
			read, role = "", ""
		}
		for _, tc := range []struct{ column, token, want string }{
			{"read", readOnly, read}, {"except", except[scope], "scope_required"},
			{"ended", ended, "401"}, {"revoked", revoked, "401"}, {"disabled", disabled, "401"}, {"lowered", lowered, role},
		} {
			t.Run(name+"/"+tc.column, func(t *testing.T) {
				defer checkMCPUnchanged(t, w, w.app.DB.SQL())()
				calls++
				if tc.want == "401" {
					status, h, _ := mcpRequest(t, client, "POST", tc.token, mcpRPC("tools/call", 1, map[string]any{"name": name, "arguments": args[name]}), nil)
					if status != 401 || h.Get("WWW-Authenticate") != "Bearer" {
						t.Errorf("HTTP %d, want 401 with bearer challenge", status)
					}
					return
				}
				out, failed := mcpTool(t, client, tc.token, name, args[name])
				code, _ := out["code"].(string)
				if failed != (tc.want != "") || code != tc.want || failed && out["status"] != 403.0 || code == "scope_required" && out["scope"] != scope {
					t.Errorf("failed=%v code=%q status=%v scope=%v, want %q (%s)", failed, code, out["status"], out["scope"], tc.want, scope)
				}
			})
		}
		t.Run(name+"/tenant", func(t *testing.T) {
			calls++
			tenant(t, name)
		})
	}
	// No covering approval exists. These three calls must wait, even for
	// an administrator holding precisely the required permission.
	approval := []string{"retry_job", "deliver", "renew_certificate"}
	setMCPModes(admin, map[string]any{"labApprovalRequired": true})
	for _, name := range approval {
		t.Run(name+"/approval", func(t *testing.T) {
			defer checkMCPUnchanged(t, w, w.app.DB.SQL())()
			calls++
			out, failed := mcpTool(t, client, exact[needs[name]], name, args[name])
			link, _ := out["approvalUrl"].(string)
			if !failed || out["code"] != "approval_required" || out["status"] != 403.0 || out["approvalMode"] != "approval_required" || link == "" {
				t.Errorf("code=%v status=%v, want approval_required with review link", out["code"], out["status"])
			}
		})
	}
	// Finish the retry before asking for a second delivery or renewal.
	// One action must not conflict with a job from an earlier column.
	setMCPModes(admin, map[string]any{"labApprovalRequired": false})
	first := slices.DeleteFunc(slices.Clone(tools), func(name string) bool { return slices.Contains(approval, name) })
	for _, name := range append(first, approval...) {
		t.Run(name+"/exact", func(t *testing.T) {
			if slices.Contains(reads, needs[name]) {
				defer checkMCPUnchanged(t, w, w.app.DB.SQL())()
			}
			calls++
			out, failed := mcpTool(t, client, exact[needs[name]], name, args[name])
			if failed || out["code"] != nil || len(out) == 0 {
				t.Fatalf("code=%v status=%v, want success", out["code"], out["status"])
			}
			if name == "add_host" && (out["approvalMode"] != "not_required" || out["enrolmentCode"] == nil) {
				t.Error("missing enrolment")
			}
			if slices.Contains(approval, name) && (out["approvalMode"] != "approved_automatically" || out["approvalId"] == nil || out["jobId"] == nil) {
				t.Error("missing job or automatic approval")
			}
		})
		if slices.Contains(approval, name) {
			w.drive()
		}
	}
	t.Logf("%d tools, %d calls", len(tools), calls)
}
