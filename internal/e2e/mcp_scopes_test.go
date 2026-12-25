package e2e_test

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// fieldNames lists the names of all fields in an answer, without their values.
func fieldNames(prefix string, value any, into map[string]bool) {
	switch v := value.(type) {
	case map[string]any:
		for name, inner := range v {
			into[prefix+name] = true
			fieldNames(prefix+name+".", inner, into)
		}
	case []any:
		for _, inner := range v {
			fieldNames(prefix, inner, into)
		}
	}
}

// mcpBeforeScopes gives a token the marker that only the migration writes.
func mcpBeforeScopes(w *world, tokenID string) {
	w.t.Helper()
	w.exec(`UPDATE mcp_tokens SET scopes=? WHERE id=?`, `["`+store.MCPBeforeScopes+`"]`, tokenID)
}

func mcpToolNames(t *testing.T, c *client, token string) (names []string) {
	t.Helper()
	var list struct{ Tools []struct{ Name string } }
	backupOK(t, json.Unmarshal(mcpResult(t, c, token, "tools/list", nil).Result, &list))
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	return names
}

// The recorded answers come from the release before tokens had permissions. A
// token from then lists the same tools and gets the same codes and fields. New fields may join them.
func TestMCPTokensFromBeforeScopesKeepTheirTools(t *testing.T) {
	var recorded struct {
		Tools  []string
		Codes  map[string]map[string]string
		Fields map[string][]string
	}
	raw, err := os.ReadFile("testdata/mcp-before-scopes.json")
	backupOK(t, err)
	backupOK(t, json.Unmarshal(raw, &recorded))
	for _, person := range []struct{ name, role, team string }{
		{"administrator", "admin", ""}, {"operator", "operator", ""}, {"viewer", "viewer", ""},
		{"viewer who manages a team", "viewer", "manage"}, {"team manager", "scoped", "manage"}, {"team member", "scoped", "read"},
	} {
		t.Run(person.name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{})
			w.issue()
			w.drive()
			enableWorkers(w)
			admin, user := w.admin(), w.user(person.role)
			if person.team != "" {
				team := id(w, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Engineering",
					"memberSources":        []map[string]any{{"source": "local", "principal": w.userID(person.role + "-user"), "access": person.team}},
					"connectionProfileIds": []string{w.connID}, "caProfileIds": []string{w.caID}, "dnsProfileIds": []string{w.dnsID},
					"allowedNamePatterns": []string{"*.lab.example.test", "*.lab.test"}}))
				for _, path := range []string{"/api/v1/certificates/" + w.certID, "/api/v1/consumers/" + w.consumerID} {
					admin.must(204, "PUT", path+"/owner-team", map[string]any{"teamId": team})
				}
			}
			setMCPModes(admin, map[string]any{"enabled": true, "labApprovalRequired": false})
			w.dev.SetFaults(fortiosdouble.Faults{Status: 401})
			stopped := admin.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID})["jobId"]
			w.drive()
			w.dev.SetFaults(fortiosdouble.Faults{})
			token, tokenID := createMCPToken(t, user, map[string]any{})
			mcpBeforeScopes(w, tokenID)
			client := w.newClient()
			if got := mcpToolNames(t, client, token); !slices.Equal(got, recorded.Tools) {
				t.Errorf("listed tools: %v, before %v", got, recorded.Tools)
			}
			for _, call := range []struct {
				tool string
				args map[string]any
			}{
				{"list_certificates", nil}, {"get_certificate", map[string]any{"id": w.certID}},
				{"list_consumers", nil}, {"get_consumer", map[string]any{"id": w.consumerID}}, {"list_hosts", nil},
				{"list_alerts", nil}, {"list_jobs", nil}, {"get_job", map[string]any{"id": stopped}},
				{"retry_job", map[string]any{"id": stopped}},
				{"deliver", map[string]any{"consumerId": w.consumerID, "certificateId": w.certID, "versionNumber": 1}},
				{"renew_certificate", map[string]any{"certificateId": w.certID}},
				{"add_host", map[string]any{"hostname": "mcp-worker.lab.test", "address": "127.0.0.1", "environment": "lab"}},
			} {
				if call.args == nil {
					call.args = map[string]any{}
				}
				out, _ := mcpTool(t, client, token, call.tool, call.args)
				code, _ := out["code"].(string)
				if before := recorded.Codes[person.name][call.tool]; code != before {
					t.Errorf("%s: code %q, before %q", call.tool, code, before)
				}
				names := map[string]bool{}
				fieldNames("", out, names)
				for _, name := range recorded.Fields[call.tool] {
					if code == "" && !names[name] {
						t.Errorf("%s lost the field %s", call.tool, name)
					}
				}
				w.drive()
			}
		})
	}
}

// Each permission opens its own tools and no other: in the list, and for a
// client that calls a tool it remembers from an older list.
func TestMCPTokenScopes(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	admin := w.admin()
	setMCP(admin, true)
	client := w.newClient()
	left := func() int {
		return w.count(`SELECT (SELECT COUNT(*) FROM jobs)+(SELECT COUNT(*) FROM approvals)+(SELECT COUNT(*) FROM worker_enrolments)`)
	}
	before := left()
	arguments := map[string]map[string]any{
		"list_certificates": {}, "get_certificate": {"id": w.certID}, "list_consumers": {}, "get_consumer": {"id": w.consumerID},
		"list_hosts": {}, "list_alerts": {}, "list_jobs": {}, "get_job": {"id": "missing"}, "renew_certificate": {"certificateId": "missing"},
		"deliver": {"consumerId": w.consumerID, "certificateId": w.certID}, "retry_job": {"id": "missing"},
		"add_host": {"hostname": "mcp-worker.lab.test", "address": "127.0.0.1", "environment": "lab"},
	}
	opens := map[string][]string{
		"certificates:read":  {"list_certificates", "get_certificate"},
		"systems:read":       {"list_consumers", "get_consumer", "list_hosts"},
		"work:read":          {"list_alerts", "list_jobs", "get_job"},
		"certificates:renew": {"renew_certificate"}, "delivery:deliver": {"deliver"}, "work:retry": {"retry_job"}, "systems:add_computer": {"add_host"},
	}
	for _, scope := range mcpAllScopes() {
		token, tokenID := createMCPToken(t, admin, map[string]any{"scopes": []string{scope}})
		if got := mcpToolNames(t, client, token); !slices.Equal(got, opens[scope]) {
			t.Errorf("%s lists %v, want %v", scope, got, opens[scope])
		}
		refused := 0
		for tool, args := range arguments {
			w.clk.Advance(time.Second) // for the limit of the token
			out, failed := mcpTool(t, client, token, tool, args)
			if slices.Contains(opens[scope], tool) {
				if out["code"] == "scope_required" {
					t.Errorf("%s does not open %s", scope, tool)
				}
				continue
			}
			refused++
			if !failed || out["code"] != "scope_required" || out["status"] != 403.0 || out["scope"] == "" || len(out) != 4 {
				t.Errorf("%s with %s: %v", tool, scope, out)
			}
		}
		if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='mcp.tool_called' AND outcome='denied' AND object_id=? AND actor=?
			AND json_extract(detail,'$.code')='scope_required'`, tokenID, w.userID("admin")); n != refused {
			t.Errorf("%s: %d refusals in the history, want %d", scope, n, refused)
		}
	}
	// A permission does not lift the role, and the role is another refusal.
	token, _ := createMCPToken(t, w.user("viewer"), map[string]any{})
	if out, _ := mcpTool(t, client, token, "add_host", arguments["add_host"]); out["code"] != "role_forbidden" {
		t.Errorf("a viewer with the permission: %v", out)
	}
	if got := mcpToolNames(t, client, token); len(got) != 12 {
		t.Errorf("a role hides tools: %v", got)
	}
	if got := left(); got != before {
		t.Errorf("a refused call left something: %d, before %d", got, before)
	}
}

// The permission is decided again where the work is recorded. One permission
// goes between the call and that moment while another one stays.
func TestMCPAdmissionRechecksTheScope(t *testing.T) {
	for _, step := range []struct {
		name, tool string
		scope      string
		before     bool // the marker of an older token goes
	}{
		{"renew", "renew_certificate", "certificates:renew", false}, {"renew with an older token", "renew_certificate", "certificates:renew", true},
		{"deliver", "deliver", "delivery:deliver", false}, {"redeploy", "deliver", "delivery:deliver", false},
		{"retry", "retry_job", "work:retry", false}, {"add a computer", "add_host", "systems:add_computer", false},
	} {
		t.Run(step.name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{})
			w.issue()
			w.drive()
			enableWorkers(w)
			admin := w.admin()
			setMCPModes(admin, map[string]any{"enabled": true, "labApprovalRequired": false})
			w.dev.SetFaults(fortiosdouble.Faults{Status: 401})
			stopped := admin.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID})["jobId"]
			w.drive()
			w.dev.SetFaults(fortiosdouble.Faults{})
			args := map[string]map[string]any{
				"renew": {"certificateId": w.certID}, "renew with an older token": {"certificateId": w.certID},
				"deliver":        {"consumerId": w.consumerID, "certificateId": w.certID},
				"redeploy":       {"consumerId": w.consumerID, "certificateId": w.certID, "versionNumber": 1},
				"retry":          {"id": stopped},
				"add a computer": {"hostname": "mcp-worker.lab.test", "address": "127.0.0.1", "environment": "lab"},
			}[step.name]
			token, tokenID := createMCPToken(t, admin, map[string]any{"scopes": []string{step.scope, "work:read"}})
			if step.before {
				mcpBeforeScopes(w, tokenID)
			}
			state := func() [4]int {
				return [4]int{w.count(`SELECT COUNT(*) FROM jobs`), w.count(`SELECT COUNT(*) FROM approvals`), w.count(`SELECT COUNT(*) FROM worker_enrolments`),
					w.count(`SELECT COUNT(*) FROM jobs WHERE state='needs_attention'`)}
			}
			changeMCPAtIntent(t, w, `UPDATE mcp_tokens SET scopes='["work:read"]' WHERE id=NEW.object_id`)
			was := state()
			out, failed := mcpTool(t, w.newClient(), token, step.tool, args)
			if !failed || out["code"] != "conflict" || out["enrolmentCode"] != nil || state() != was {
				t.Fatalf("the withdrawn permission still worked: %v, %v, before %v", out, state(), was)
			}
			// The control: with the permission in place the same call works.
			w.exec(`DROP TRIGGER test_mcp_admission`)
			w.exec(`UPDATE mcp_tokens SET scopes=? WHERE id=?`, `["`+step.scope+`"]`, tokenID)
			if out, failed := mcpTool(t, w.newClient(), token, step.tool, args); failed || state() == was {
				t.Fatalf("the call fails for another reason: %v", out)
			}
		})
	}
}

// A token with every permission to read uses each tool and changes nothing
// but its own last use and the history.
func TestMCPReadScopesChangeNothing(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	enableWorkers(w)
	admin := w.admin()
	setMCPModes(admin, map[string]any{"enabled": true, "labApprovalRequired": false, "productionApprovalRequired": false})
	job := objects(w.get("/api/v1/jobs")["jobs"])[0]["id"]
	token, _ := createMCPToken(t, admin, map[string]any{"scopes": []string{"certificates:read", "systems:read", "work:read"}})
	client := w.newClient()
	ca, target := w.outbound()
	before := walkRows(t, w.app.DB.SQL())
	for tool, args := range map[string]map[string]any{
		"list_certificates": {}, "get_certificate": {"id": w.certID}, "list_consumers": {}, "get_consumer": {"id": w.consumerID},
		"list_hosts": {}, "list_alerts": {}, "list_jobs": {}, "get_job": {"id": job}, "renew_certificate": {"certificateId": w.certID},
		"deliver": {"consumerId": w.consumerID, "certificateId": w.certID}, "retry_job": {"id": job},
		"add_host": {"hostname": "mcp-worker.lab.test", "address": "127.0.0.1", "environment": "lab"},
	} {
		mcpTool(t, client, token, tool, args)
	}
	for _, row := range walkChanges(before, walkRows(t, w.app.DB.SQL())) {
		if table, _, _ := strings.Cut(row[1:], ":"); !slices.Contains([]string{"audit_log", "mcp_tokens", "sqlite_sequence"}, table) {
			t.Errorf("changed: %.300s", row)
		}
	}
	if gotCA, gotTarget := w.outbound(); gotCA != ca || gotTarget != target {
		t.Error("a token that only reads reached another system")
	}
}

func TestMCPTokenScopeChanges(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	setMCP(admin, true)
	client := w.newClient()
	create := func(scopes ...string) map[string]any {
		return confirmed(map[string]any{"name": "assistant", "scopes": append([]string{}, scopes...)})
	}
	for _, scopes := range [][]string{{}, {store.MCPBeforeScopes}, {"certificates:read", store.MCPBeforeScopes}, {"certificates:everything"}, {""}} {
		admin.must(400, "POST", mcpTokensPath, create(scopes...))
	}
	admin.must(400, "POST", mcpTokensPath, confirmed(map[string]any{"name": "assistant"}))
	token, tokenID := createMCPToken(t, admin, map[string]any{"scopes": []string{"work:read", "certificates:read", "work:read"}})
	path := mcpTokensPath + "/" + tokenID + "/scopes"
	body := func(previous []string, scopes ...string) map[string]any {
		return confirmed(map[string]any{"previous": previous, "scopes": append([]string{}, scopes...)})
	}
	was := []string{"certificates:read", "work:read"}
	for _, refused := range []map[string]any{
		body(was), body(was, was...), body(was, store.MCPBeforeScopes), body(was, "unknown"), {"previous": was, "scopes": []string{"work:read"}},
	} {
		admin.must(400, "PUT", path, refused)
	}
	w.user("operator").must(403, "PUT", path, body(was, "work:read"))
	admin.must(404, "PUT", mcpTokensPath+"/missing/scopes", body(was, "work:read"))
	admin.must(204, "PUT", path, body(was, "certificates:read", "certificates:renew"))
	// Another administrator still has the older list on the screen.
	stale := admin.must(409, "PUT", path, body(was, "certificates:read", "work:read", "work:retry"))
	if text, _ := stale["error"].(string); !strings.Contains(text, "Open them again") {
		t.Errorf("the refusal of an old list does not say what to do: %v", stale)
	}
	if got := mcpToolNames(t, client, token); !slices.Equal(got, []string{"list_certificates", "get_certificate", "renew_certificate"}) {
		t.Errorf("after the change the token lists %v", got)
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='mcp.token_scopes_changed' AND object_id=?
		AND json_extract(detail,'$.old')='["certificates:read","work:read"]' AND json_extract(detail,'$.new')='["certificates:read","certificates:renew"]'`, tokenID); n != 1 {
		t.Error("the change is not in the history with both lists")
	}

	admin.must(204, "DELETE", mcpTokensPath+"/"+tokenID, nil)
	admin.must(404, "PUT", path, body(was, "work:read"))
}

// Nobody changes a token from before permissions. The refusal says how to
// replace it and comes before any confirmation is asked for.
func TestMCPTokenFromBeforeScopesIsReplaced(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	setMCP(admin, true)
	client := w.newClient()
	older, olderID := createMCPToken(t, admin, map[string]any{})
	mcpBeforeScopes(w, olderID)
	path := mcpTokensPath + "/" + olderID + "/scopes"
	for _, previous := range [][]string{{}, {store.MCPBeforeScopes}, {"work:read"}} {
		for _, scopes := range [][]string{{}, {"work:read"}, {store.MCPBeforeScopes, "work:read"}} {
			change := map[string]any{"previous": previous, "scopes": scopes}
			for method, at := range map[string]string{"PUT": path, "POST": path + "/reauth"} {
				out := admin.must(409, method, at, change) // no password, no sign-in
				if text, _ := out["error"].(string); !strings.Contains(text, "Make a new token, switch the client to it, then revoke this one") {
					t.Errorf("%s with %v does not say how to replace the token: %v", method, change, out)
				}
			}
		}
	}
	admin.must(409, "PUT", path, confirmed(map[string]any{"previous": []string{}, "scopes": []string{"work:read"}}))
	w.user("operator").must(403, "PUT", path, map[string]any{"previous": []string{}, "scopes": []string{"work:read"}})
	if n := w.count(`SELECT COUNT(*) FROM mcp_tokens WHERE id=? AND scopes=?`, olderID, `["`+store.MCPBeforeScopes+`"]`); n != 1 {
		t.Error("the marker no longer stands alone")
	}
	if got := mcpToolNames(t, client, older); len(got) != 12 {
		t.Errorf("the older token lists %v", got)
	}
	listed := objects(admin.must(200, "GET", mcpTokensPath, nil)["tokens"])
	i := slices.IndexFunc(listed, func(m map[string]any) bool { return m["id"] == olderID })
	if scopes, _ := listed[i]["scopes"].([]any); listed[i]["beforeScopes"] != true || scopes == nil || len(scopes) != 0 {
		t.Errorf("the list shows %v, %v", listed[i]["beforeScopes"], listed[i]["scopes"])
	}
}
