package e2e_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

const mcpSettingsPath = "/api/v1/settings/mcp"
const mcpTokensPath = "/api/v1/mcp/tokens"
const mcpTokenReauthPath = mcpTokensPath + "/reauth"

type mcpReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   *struct {
		Code int `json:"code"`
	} `json:"error"`
	Result json.RawMessage `json:"result"`
}

func mcpRequest(t *testing.T, c *client, method, token string, body any, extra map[string]string) (int, http.Header, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(c.w.ctx, method, c.w.srv.URL+"/mcp", reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	res, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" && bytes.Contains(data, []byte(token)) {
		t.Fatal("MCP response exposed its bearer token")
	}
	return res.StatusCode, res.Header, data
}

func mcpRPC(method string, id any, params any) map[string]any {
	req := map[string]any{"jsonrpc": "2.0", "method": method}
	if id != nil {
		req["id"] = id
	}
	if params != nil {
		req["params"] = params
	}
	return req
}

func mcpResult(t *testing.T, c *client, token, method string, params any) mcpReply {
	t.Helper()
	status, headers, raw := mcpRequest(t, c, "POST", token, mcpRPC(method, "step1", params), nil)
	if status != 200 || headers.Get("Content-Type") != "application/json" {
		t.Fatalf("%s: status %d, type %s", method, status, headers.Get("Content-Type"))
	}
	var reply mcpReply
	if err := json.Unmarshal(raw, &reply); err != nil || reply.JSONRPC != "2.0" || string(reply.ID) != `"step1"` {
		t.Fatalf("%s: invalid JSON-RPC response (%v)", method, err)
	}
	return reply
}

func mcpTool(t *testing.T, c *client, token, name string, args map[string]any) (map[string]any, bool) {
	t.Helper()
	r := mcpResult(t, c, token, "tools/call", map[string]any{"name": name, "arguments": args})
	var result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Structured json.RawMessage `json:"structuredContent"`
		IsError    bool            `json:"isError"`
	}
	if r.Error != nil || json.Unmarshal(r.Result, &result) != nil || len(result.Content) != 1 ||
		result.Content[0].Type != "text" || result.Content[0].Text != string(result.Structured) {
		t.Fatalf("%s: malformed tool result", name)
	}
	var out map[string]any
	if err := json.Unmarshal(result.Structured, &out); err != nil {
		t.Fatalf("%s: invalid structured result: %v", name, err)
	}
	return out, result.IsError
}

func createMCPToken(t *testing.T, c *client, fields map[string]any) (string, string) {
	t.Helper()
	fields["name"] = "test agent"
	if fields["scopes"] == nil {
		fields["scopes"] = mcpAllScopes()
	}
	if fields["ownPassword"] == nil && fields["reauthId"] == nil {
		fields["ownPassword"] = userPassword
		session := c.must(200, "GET", "/api/v1/session", nil)
		if user, ok := session["user"].(map[string]any); ok && user["name"] == "admin" {
			fields["ownPassword"] = adminPassword
		}
	}
	out := c.must(201, "POST", mcpTokensPath, fields)
	token, _ := out["token"].(string)
	if !strings.HasPrefix(token, "vmcp_") || len(token) != 48 {
		t.Fatal("the creation response did not contain a valid MCP token")
	}
	return token, id(c.w, out)
}

// mcpAllScopes lists every permission that a tool needs.
func mcpAllScopes() []string {
	return []string{"certificates:read", "certificates:renew", "delivery:deliver", "systems:add_computer", "systems:read", "work:read", "work:retry"}
}

func setMCP(c *client, enabled bool) {
	c.must(200, "PUT", mcpSettingsPath, confirmed(map[string]any{"enabled": enabled}))
}

func TestMCPEndpoint(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	admin := w.admin()
	token, tokenID := createMCPToken(t, admin, map[string]any{})
	checkStatus := func(c *client, token string, want int) {
		t.Helper()
		if got, _, raw := mcpRequest(t, c, "POST", token, mcpRPC("ping", 1, nil), nil); got != want || (want == 404 && len(raw) != 0) {
			t.Fatalf("MCP status %d, want %d", got, want)
		}
	}
	client := w.newClient()
	checkStatus(client, token, 404)
	admin.must(400, "PUT", mcpSettingsPath, map[string]any{"enabled": true})
	admin.must(403, "PUT", mcpSettingsPath, map[string]any{"enabled": true, "ownPassword": "wrong"})
	checkStatus(client, token, 404)
	setMCP(admin, true)
	checkStatus(admin, "", 401)
	checkStatus(client, "", 401)
	checkStatus(client, "vmcp_invalid", 401)
	unknown, _ := createMCPToken(t, admin, map[string]any{})
	checkStatus(client, unknown[:5]+strings.Repeat("A", 43), 401)
	if status, _ := client.do("GET", "/api/v1/certificates", nil, map[string]string{"Authorization": "Bearer " + token}); status != 401 {
		t.Fatalf("API accepted MCP bearer authentication: %d", status)
	}
	if got, h, _ := mcpRequest(t, client, "GET", token, nil, nil); got != 405 || h.Get("Allow") != "POST" {
		t.Fatalf("GET /mcp: %d, Allow %q", got, h.Get("Allow"))
	}
	if got, _, _ := mcpRequest(t, client, "POST", token, mcpRPC("ping", 1, nil), map[string]string{"Origin": "https://foreign.example"}); got != 403 {
		t.Fatalf("foreign Origin: %d", got)
	}
	r := mcpResult(t, client, token, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "test", "version": "1"}})
	if !bytes.Contains(r.Result, []byte(`"protocolVersion":"2025-06-18"`)) {
		t.Fatal("initialize did not negotiate the supported version")
	}
	if got, _, raw := mcpRequest(t, client, "POST", token, mcpRPC("notifications/initialized", nil, nil), nil); got != 202 || len(raw) != 0 {
		t.Fatalf("initialized notification: %d", got)
	}
	r = mcpResult(t, client, token, "tools/list", nil)
	var tools struct {
		Tools []struct {
			Name  string         `json:"name"`
			Input map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(r.Result, &tools); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools.Tools {
		if tool.Input["additionalProperties"] != false {
			t.Fatalf("%s has open input properties", tool.Name)
		}
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	want := []string{"add_host", "deliver", "get_certificate", "get_consumer", "get_job", "list_alerts", "list_certificates",
		"list_consumers", "list_hosts", "list_jobs", "renew_certificate", "retry_job"}
	if !slices.Equal(names, want) {
		t.Fatalf("tools: %v, want %v", names, want)
	}
	out, failed := mcpTool(t, client, token, "list_certificates", map[string]any{})
	certs := objects(out["certificates"])
	if failed || len(certs) != 1 || certs[0]["id"] != w.certID {
		t.Fatal("list_certificates did not return the console's certificate")
	}
	out, failed = mcpTool(t, client, token, "get_certificate", map[string]any{"name": "lab wildcard"})
	if failed || out["id"] != w.certID || len(objects(out["bindings"])) != 1 || out["plan"] == nil {
		t.Fatal("get_certificate omitted the certificate, pairing or plan")
	}
	out, failed = mcpTool(t, client, token, "list_certificates", map[string]any{"extra": true})
	if !failed || out["code"] != "invalid_arguments" {
		t.Fatal("an argument outside the schema was accepted")
	}
	if status, _, raw := mcpRequest(t, client, "POST", token, []any{mcpRPC("ping", 1, nil)}, nil); status != 200 ||
		!bytes.Contains(raw, []byte(`"code":-32600`)) {
		t.Fatal("JSON-RPC batch was not refused")
	}
	if status, _, _ := mcpRequest(t, client, "POST", token, mcpRPC("ping", 1, nil),
		map[string]string{"MCP-Protocol-Version": "2000-01-01"}); status != 400 {
		t.Fatal("unsupported protocol header was not refused")
	}
	var persisted []byte
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT token_hash FROM mcp_tokens WHERE id=?`, tokenID).Scan(&persisted))
	digest := sha256.Sum256([]byte(token))
	if !bytes.Equal(persisted, digest[:]) {
		t.Fatal("stored MCP credential was not its SHA-256 digest")
	}
	setMCP(admin, false)
	checkStatus(client, token, 404)
	setMCP(admin, true)
	admin.must(204, "DELETE", mcpTokensPath+"/"+tokenID, nil)
	checkStatus(client, token, 401)
	exp, _ := createMCPToken(t, admin, map[string]any{"expiresAt": w.clk.Now().Add(time.Minute).UTC().Format(time.RFC3339)})
	w.clk.Advance(time.Minute)
	checkStatus(client, exp, 401)
	viewer := w.user("viewer")
	viewerToken, _ := createMCPToken(t, viewer, map[string]any{})
	userID := viewer.must(200, "GET", "/api/v1/session", nil)["user"].(map[string]any)["id"].(string)
	admin.must(200, "POST", "/api/v1/users/"+userID+"/disable", confirmed(nil))
	checkStatus(client, viewerToken, 401)
	if strings.Contains(w.logs.String(), token) || strings.Contains(w.logs.String(), viewerToken) {
		t.Fatal("request logging included a bearer token")
	}
}

func TestMCPTokenOwnership(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	viewer := w.user("viewer")
	adminID, viewerID := w.userID("admin"), w.userID("viewer-user")
	_, adminToken := createMCPToken(t, admin, map[string]any{})
	delegated, tokenID := createMCPToken(t, admin, map[string]any{"userId": viewerID})
	viewer.must(403, "POST", mcpTokensPath, map[string]any{"name": "other user", "userId": adminID, "scopes": mcpAllScopes()})
	viewer.must(404, "DELETE", mcpTokensPath+"/"+adminToken, nil)
	tokens := objects(viewer.must(200, "GET", mcpTokensPath, nil)["tokens"])
	if len(tokens) != 1 || tokens[0]["id"] != tokenID || tokens[0]["role"] != "viewer" || tokens[0]["createdBy"] != adminID {
		t.Fatal("token metadata did not enforce ownership and the owner's role")
	}
	setMCP(admin, true)
	mcpResult(t, w.newClient(), delegated, "ping", nil)
	tokens = objects(viewer.must(200, "GET", mcpTokensPath, nil)["tokens"])
	if tokens[0]["lastUsedAt"] == nil {
		t.Fatal("the token's last use is missing")
	}
	viewer.must(204, "DELETE", mcpTokensPath+"/"+tokenID, nil)
	viewer.must(204, "DELETE", mcpTokensPath+"/"+tokenID, nil)
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='mcp.token_revoked' AND object_id=?`, tokenID); n != 1 {
		t.Errorf("repeated revocation recorded %d successful changes, want one", n)
	}

	// Only an ended token leaves the list, and only its owner or an
	// administrator removes it.
	remove := func(token string) string { return mcpTokensPath + "/" + token + "/delete" }
	admin.must(409, "POST", remove(adminToken), nil)
	admin.must(204, "DELETE", mcpTokensPath+"/"+adminToken, nil)
	viewer.must(404, "POST", remove(adminToken), nil)
	w.exec(`CREATE TRIGGER stop_delete BEFORE INSERT ON audit_log WHEN NEW.action='mcp.token_deleted' BEGIN SELECT RAISE(ABORT,'test failure'); END`)
	viewer.must(500, "POST", remove(tokenID), nil)
	if len(objects(viewer.must(200, "GET", mcpTokensPath, nil)["tokens"])) != 1 {
		t.Fatal("a token went without an audit event")
	}
	w.exec(`DROP TRIGGER stop_delete`)
	viewer.must(204, "POST", remove(tokenID), nil)
	viewer.must(404, "POST", remove(tokenID), nil)
	if len(objects(viewer.must(200, "GET", mcpTokensPath, nil)["tokens"])) != 0 || w.count(`SELECT COUNT(*) FROM audit_log WHERE action='mcp.token_deleted' AND object_id=?`, tokenID) != 1 {
		t.Fatal("the deleted token is still listed or its deletion was not recorded once")
	}
	_, expiring := createMCPToken(t, admin, map[string]any{"expiresAt": w.clk.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	admin.must(409, "POST", remove(expiring), nil)
	w.clk.Advance(time.Hour)
	w.admin().must(204, "POST", remove(expiring), nil)
}

func TestMCPRoleAndDelivery(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	otherBinding := w.bindKind(fortios.KindAuthCert, nil, nil)
	w.issue()
	w.drive()
	setMCP(w.admin(), true)
	viewer := w.user("viewer")
	operator := w.user("operator")
	v, _ := createMCPToken(t, viewer, map[string]any{})
	o, tokenID := createMCPToken(t, operator, map[string]any{})
	client := w.newClient()
	for name, args := range map[string]map[string]any{
		"renew_certificate": {"certificateId": w.certID},
		"deliver":           {"consumerId": w.consumerID, "certificateId": w.certID, "bindingId": "missing"},
	} {
		out, failed := mcpTool(t, client, v, name, args)
		if !failed || out["code"] != "role_forbidden" || !strings.Contains(out["error"].(string), "role") {
			t.Errorf("%s did not refuse the viewer at the console role check", name)
		}
	}
	w.singleUse(w.admin(), "deliver", [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumerID})
	out, failed := mcpTool(t, client, o, "deliver", map[string]any{"consumerId": w.consumerID, "certificateId": w.certID})
	if failed || out["jobId"] == nil || out["deploymentId"] == nil || out["approvalMode"] != "console_approval" {
		t.Fatal("operator could not queue delivery")
	}
	var ids []string
	for _, binding := range objects(out["bindings"]) {
		ids = append(ids, binding["id"].(string))
	}
	if len(ids) != 2 || !slices.Contains(ids, w.bindingID) || !slices.Contains(ids, otherBinding) {
		t.Fatalf("delivery binding IDs: %v", ids)
	}
	userID := operator.must(200, "GET", "/api/v1/session", nil)["user"].(map[string]any)["id"]
	answer, _ := json.Marshal(w.get("/api/v1/audit"))
	if bytes.Contains(answer, []byte(o)) || strings.Contains(w.logs.String(), o) {
		t.Fatal("a bearer token entered logs or audit")
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='mcp.tool_called' AND outcome='ok' AND actor=?
		AND json_extract(detail,'$.via')='mcp' AND json_extract(detail,'$.token_id')=?
		AND json_extract(detail,'$.tool')='deliver' AND json_extract(detail,'$.jobId')=?`, userID, tokenID, out["jobId"]); n != 1 {
		t.Error("successful MCP delivery was not attributed to the operator and token")
	}
}

func TestMCPReadsAndJobRetry(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	enableWorkers(w)
	admin := w.admin()
	setMCPModes(admin, map[string]any{"enabled": true, "labApprovalRequired": false})
	creator := w.user("admin")
	token, tokenID := createMCPToken(t, creator, map[string]any{"userId": w.userID("admin")})
	client := w.newClient()
	call := func(name string, args map[string]any) map[string]any {
		t.Helper()
		if args == nil {
			args = map[string]any{}
		}
		out, failed := mcpTool(t, client, token, name, args)
		if failed {
			t.Fatalf("%s failed with code %v", name, out["code"])
		}
		return out
	}
	out := call("get_consumer", map[string]any{"id": w.consumerID})
	if out["id"] != w.consumerID || len(objects(out["bindings"])) != 1 {
		t.Fatal("get_consumer did not return the paired consumer")
	}
	if consumers := objects(call("list_consumers", nil)["consumers"]); len(consumers) != 1 || consumers[0]["id"] != w.consumerID {
		t.Fatal("list_consumers did not return the consumer")
	}
	w.dev.SetFaults(fortiosdouble.Faults{Status: 401})
	args := map[string]any{"consumerId": w.consumerID, "certificateId": w.certID, "bindingId": w.bindingID,
		"versionNumber": 1, "idempotencyKey": "mcp-delivery-test"}
	out = call("deliver", args)
	jobID := out["jobId"]
	if n := w.count(`SELECT COUNT(*) FROM audit_log AS submitted
		WHERE submitted.action='job.submitted' AND submitted.object_id=?
		AND json_extract(submitted.detail,'$.via')='mcp' AND json_extract(submitted.detail,'$.token_id')=?
		AND EXISTS (SELECT 1 FROM audit_log AS intent WHERE intent.action='mcp.tool_requested'
			AND intent.object_id=? AND json_extract(intent.detail,'$.tool')='deliver' AND intent.seq < submitted.seq)`,
		jobID, tokenID, tokenID); n != 1 {
		t.Fatal("delivery did not record MCP intent before job admission")
	}
	if repeat := call("deliver", args); repeat["jobId"] != jobID || repeat["created"] != false {
		t.Fatal("a repeat delivery allocated another job")
	}
	w.drive()
	job := call("get_job", map[string]any{"id": jobID})
	if job["state"] != "needs_attention" || len(objects(job["steps"])) == 0 {
		t.Fatal("get_job omitted the stopped job or its steps")
	}
	if jobs := objects(call("list_jobs", nil)["jobs"]); len(jobs) == 0 || jobs[0]["id"] != jobID {
		t.Fatal("the latest delivery was missing from list_jobs")
	}
	for _, alert := range objects(call("list_alerts", nil)["alerts"]) {
		if alert["state"] != "open" {
			t.Fatal("list_alerts included a closed alert by default")
		}
	}
	setMCPModes(admin, map[string]any{"labApprovalRequired": true})
	deploymentPath := "/api/v1/deployments/" + out["deploymentId"].(string)
	before := w.get(deploymentPath)
	refusal, denied := mcpTool(t, client, token, "retry_job", map[string]any{"id": jobID})
	if !denied || refusal["code"] != "approval_required" || w.get(deploymentPath)["state"] != before["state"] ||
		call("get_job", map[string]any{"id": jobID})["state"] != "needs_attention" {
		t.Fatal("a refused retry changed a stopped deployment or job")
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.refused'
		AND json_extract(detail,'$.via')='mcp' AND json_extract(detail,'$.token_id')=?
		AND json_extract(detail,'$.action')='retry'`, tokenID); n != 1 {
		t.Fatal("retry approval refusal lost its MCP attribution")
	}
	setMCPModes(admin, map[string]any{"labApprovalRequired": false})
	w.dev.SetFaults(fortiosdouble.Faults{})
	retried := call("retry_job", map[string]any{"id": jobID})
	if retried["jobId"] != jobID {
		t.Fatal("retry replaced the job")
	}
	checkAutoMCPApproval(t, w, retried, tokenID, "retry", "job", jobID.(string))
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='job.retried' AND object_id=?
		AND json_extract(detail,'$.via')='mcp' AND json_extract(detail,'$.token_id')=?`, jobID, tokenID); n != 1 {
		t.Fatal("job retry lost its MCP attribution")
	}
	w.drive()
	if w.versionCount() != 1 {
		t.Fatal("retry issued a new certificate")
	}
	if hosts, ok := call("list_hosts", nil)["hosts"].([]any); !ok || len(hosts) != 0 {
		t.Fatal("list_hosts did not return an empty host list")
	}
	setMCPModes(admin, map[string]any{"labApprovalRequired": true})
	enrolArgs := map[string]any{"hostname": "mcp-worker.lab.test", "address": "127.0.0.1", "environment": "lab"}
	for _, role := range []string{"operator", "viewer"} {
		otherToken, _ := createMCPToken(t, w.user(role), map[string]any{})
		if reply, denied := mcpTool(t, client, otherToken, "add_host", enrolArgs); !denied || reply["code"] != "role_forbidden" {
			t.Errorf("%s token could create an enrollment code", role)
		}
	}
	status, _, raw := mcpRequest(t, client, "POST", token, mcpRPC("tools/call", nil, map[string]any{"name": "add_host", "arguments": enrolArgs}), nil)
	if status != 202 || len(raw) != 0 || w.count(`SELECT COUNT(*) FROM audit_log WHERE action='mcp.tool_called'
		AND json_extract(detail,'$.tool')='add_host' AND outcome='ok'`) != 0 {
		t.Fatal("a notification executed a tool")
	}
	enrol := call("add_host", enrolArgs)
	code, _ := enrol["enrolmentCode"].(string)
	if code == "" || enrol["code"] != nil || enrol["expires_at"] == nil || enrol["approvalMode"] != "not_required" {
		t.Fatal("add_host omitted the one-time enrolment code or its expiry")
	}
	audit, _ := json.Marshal(w.get("/api/v1/audit"))
	if strings.Contains(w.logs.String(), code) || bytes.Contains(audit, []byte(code)) {
		t.Fatal("the enrolment code escaped its creation response")
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='worker.enrolment_created'
		AND json_extract(detail,'$.via')='mcp' AND json_extract(detail,'$.token_id')=?`, tokenID); n != 1 {
		t.Fatal("the enrolment event did not record the MCP attribution")
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='mcp.tool_called' AND outcome='ok'
		AND json_extract(detail,'$.token_id')=? AND json_extract(detail,'$.created_by')=?
		AND json_extract(detail,'$.tool') IN ('retry_job','add_host')`, tokenID, w.userID("admin-user")); n != 2 {
		t.Fatal("retry or enrolment did not record its MCP attribution")
	}
}

func TestMCPProductionApproval(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	admin := w.admin()
	w.singleUse(admin, "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	setMCP(admin, true)
	token, tokenID := createMCPToken(t, admin, map[string]any{})
	args := map[string]any{"certificateId": w.certID}
	before, _ := w.outbound()
	refused := func() map[string]any {
		t.Helper()
		out, failed := mcpTool(t, w.newClient(), token, "renew_certificate", args)
		if !failed || out["code"] != "approval_required" || out["causeCode"] != "approval_missing" {
			t.Fatal("production renewal did not require a named approval")
		}
		return out
	}
	out := refused()
	link, _ := out["approvalUrl"].(string)
	u := mustURL(t, link)
	page, query, _ := strings.Cut(u.Fragment, "?")
	values, err := url.ParseQuery(query)
	if err != nil || page != "settings/mcp" || values.Get("approval") != "force_renew" ||
		values.Get("certificateId") != w.certID || !slices.Equal(values["object"], []string{"certificate:" + w.certID}) {
		t.Fatal("the refusal link did not name the action and its exact approval scope")
	}
	other := admin.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "different certificate", "names": []string{"different.example.test"},
		"caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "production", "keyPolicy": "ecdsa-p256",
	})
	wrong := w.singleUse(admin, "force_renew", [2]string{"certificate", id(w, other)})
	refused()
	revoked := w.singleUse(admin, "force_renew", [2]string{"certificate", w.certID})
	admin.must(200, "POST", "/api/v1/approvals/"+id(w, revoked)+"/revoke", w.approvalRevokeBody(id(w, revoked)))
	refused()
	expired := w.approve(admin, map[string]any{"kind": "single_use", "action": "force_renew",
		"objects": []map[string]string{{"type": "certificate", "id": w.certID}}, "expiresInMinutes": 1})
	w.clk.Advance(time.Minute)
	refused()
	if w.approvals(admin)[id(w, expired)]["state"] != "expired" || w.approvals(admin)[id(w, wrong)]["state"] != "active" {
		t.Fatal("the expired or unrelated approval was consumed")
	}
	w.drive()
	if ca, _ := w.outbound(); ca != before || w.versionCount() != 1 {
		t.Fatal("the refused call issued a certificate")
	}
	jobsBefore := len(objects(w.get("/api/v1/jobs")["jobs"]))
	a := w.singleUse(admin, "force_renew", [2]string{"certificate", w.certID})
	if a["state"] != "active" || a["usedAt"] != nil || len(objects(w.get("/api/v1/jobs")["jobs"])) != jobsBefore {
		t.Fatal("granting the approval started work or consumed the grant")
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.created' AND object_id=? AND actor=?`,
		id(w, a), w.userID("admin")); n != 1 {
		t.Fatal("the grant was not attributed to the administrator")
	}
	out, failed := mcpTool(t, w.newClient(), token, "renew_certificate", args)
	if failed || out["jobId"] == nil {
		t.Fatal("console approval did not admit the MCP force renewal")
	}
	w.drive()
	approval := w.approvals(admin)[a["id"].(string)]
	if w.versionCount() != 2 || approval["state"] != "used" || approval["usedBy"] != out["jobId"] {
		t.Fatal("the queued renewal did not issue and spend the approval once")
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='approval.used' AND object_id=?
		AND json_extract(detail,'$.via')='mcp' AND json_extract(detail,'$.token_id')=?`, id(w, a), tokenID); n != 1 {
		t.Fatal("the approval spend omitted its MCP attribution")
	}
	refused()
	w.drive()
	if w.versionCount() != 2 {
		t.Fatal("a second attempt reused the single-use approval")
	}
}

func exerciseMCPEndpoints(t *testing.T, w *world) {
	t.Helper()
	admin := w.admin()
	admin.must(200, "GET", mcpSettingsPath, nil)
	setMCP(admin, true)
	token, tokenID := createMCPToken(t, admin, map[string]any{})
	if status, _ := w.newClient().do("POST", "/mcp", mcpRPC("ping", 1, nil),
		map[string]string{"Authorization": "Bearer " + token}); status != 200 {
		t.Fatalf("POST /mcp: %d, want 200", status)
	}
	w.newClient().must(405, "GET", "/mcp", nil)
	w.markExercised("GET /mcp")
	admin.must(200, "GET", mcpTokensPath, nil)
	admin.must(204, "PUT", mcpTokensPath+"/"+tokenID+"/scopes", confirmed(map[string]any{"previous": mcpAllScopes(), "scopes": []string{"work:read"}}))
	_, other := createMCPToken(t, admin, map[string]any{})
	admin.must(204, "DELETE", mcpTokensPath+"/"+tokenID, nil)
	admin.must(204, "POST", mcpTokensPath+"/"+tokenID+"/delete", nil)

	d := activateDirectory(w)
	external, _ := w.directorySignIn(d, entradouble.Admin)
	external.must(200, "POST", mcpTokenReauthPath, map[string]any{"name": "route coverage", "scopes": mcpAllScopes()})
	change := map[string]any{"previous": mcpAllScopes(), "scopes": []string{"work:read", "systems:read"}}
	proof, _ := confirm(w, d, external, mcpTokensPath+"/"+other+"/scopes/reauth", change, entradouble.Admin)
	external.must(403, "PUT", mcpTokensPath+"/"+other+"/scopes", map[string]any{"previous": mcpAllScopes(), "scopes": []string{"work:retry"}, "reauthId": proof})
	external.must(204, "PUT", mcpTokensPath+"/"+other+"/scopes", map[string]any{"previous": mcpAllScopes(), "scopes": []string{"work:read", "systems:read"}, "reauthId": proof})
	// The world of this test fills two tenants, and a token exists once.
	external.must(204, "DELETE", mcpTokensPath+"/"+other, nil)
	external.must(204, "POST", mcpTokensPath+"/"+other+"/delete", nil)
	id, flow := confirm(w, d, external, mcpSettingsPath+"/reauth", map[string]any{"enabled": false}, entradouble.Admin)
	if flow["purpose"] != "administration" || flow["status"] != "confirmed" {
		t.Fatal("MCP confirmation did not complete as an administrative action")
	}
	external.must(403, "PUT", mcpSettingsPath, map[string]any{"enabled": true, "reauthId": id})
	external.must(200, "PUT", mcpSettingsPath, map[string]any{"enabled": false, "reauthId": id})
	external.must(403, "PUT", mcpSettingsPath, map[string]any{"enabled": false, "reauthId": id})
	labID, _ := confirm(w, d, external, mcpSettingsPath+"/reauth", map[string]any{"labApprovalRequired": false}, entradouble.Admin)
	external.must(403, "PUT", mcpSettingsPath, map[string]any{"productionApprovalRequired": false, "reauthId": labID})
	external.must(200, "PUT", mcpSettingsPath, map[string]any{"labApprovalRequired": false, "reauthId": labID})
}

func TestMCPRateLimit(t *testing.T) {
	w := newWorld(t)
	setMCP(w.admin(), true)
	token, _ := createMCPToken(t, w.admin(), map[string]any{})
	other, _ := createMCPToken(t, w.admin(), map[string]any{})
	client := w.newClient()
	for i := 0; i < 21; i++ {
		got, h, _ := mcpRequest(t, client, "POST", token, mcpRPC("ping", i, nil), nil)
		if (i < 20 && got != 200) || (i == 20 && (got != 429 || h.Get("Retry-After") == "")) {
			t.Fatalf("request %d: status %d, retry %q", i+1, got, h.Get("Retry-After"))
		}
	}
	mcpResult(t, client, other, "ping", nil)
	w.clk.Advance(time.Second)
	mcpResult(t, client, token, "ping", nil)
}
