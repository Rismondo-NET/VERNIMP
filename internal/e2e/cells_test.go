package e2e_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/challtestsrv"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func cellOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Provision only invented test files. There is no online conversion code.
func cellWorld(t *testing.T) (*world, app.Options) {
	w := newWorldWith(t, worldOptions{configure: func(c *app.Config) { c.Database = filepath.Join(filepath.Dir(c.Database), "platform.db") }})
	w.bootstrapAdmin(w.newClient())
	p, ctx := w.app.Platform, w.ctx
	u, err := store.GetUserByName(ctx, p.DB.SQL(), "admin")
	cellOK(t, err)
	instance := w.app.InstanceID(ctx)
	if instance == "" {
		instance = store.NewID("instance")
		cellOK(t, store.CreateInstance(ctx, p.DB.SQL(), instance, w.clk.Now()))
	}
	v, err := store.LatestSchemaVersion()
	cellOK(t, err)
	original := store.DatabaseRole{Role: "combined"}
	prepared := store.DatabaseRole{Role: "platform", Preparing: true}
	cellOK(t, store.SetDatabaseRole(ctx, p.DB.SQL(), original, prepared))
	cellOK(t, store.CreateTenantMember(ctx, p.DB.SQL(), store.TenantMember{UserID: u.ID, Target: store.PlatformTarget, Role: u.Role, Created: w.clk.Now()}))
	w.cfg.Database = filepath.Join(w.dir, "vernimp.db")
	for _, id := range []string{"alpha", "beta"} {
		cellOK(t, store.CreateTenant(ctx, p.DB.SQL(), store.Tenant{ID: id, Name: id, Default: id == "alpha", SchemaVersion: v, Created: w.clk.Now()}))
		cellOK(t, p.Keys.CreateTenantKey(ctx, p.DB, id))
		ring, err := p.Keys.LoadTenantVault(ctx, p.DB, id)
		cellOK(t, err)
		path := w.cfg.Database
		if id != "alpha" {
			path = filepath.Join(w.dir, "tenants", id, "1", "cell.db")
			cellOK(t, os.MkdirAll(filepath.Dir(path), 0700))
		}
		dbfixture.Seed(t, path)
		db, err := store.OpenExisting(ctx, path)
		cellOK(t, err)
		cellOK(t, store.SetDatabaseRole(ctx, db.SQL(), original, store.DatabaseRole{Role: "tenant", TenantID: id, PlatformInstanceID: instance}))
		cellOK(t, store.CreateInstance(ctx, db.SQL(), store.NewID("instance"), w.clk.Now()))
		cellOK(t, (&keystore.Keystore{Vault: ring, Clock: w.clk}).CheckKEK(ctx, db))
		cellOK(t, db.Close())
		ring.Zero()
	}
	cellOK(t, store.SetDatabaseRole(ctx, p.DB.SQL(), prepared, store.DatabaseRole{Role: "platform"}))
	w.close()
	opt := app.Options{Split: true, Clock: w.clk, Log: logging.New(w.logs, slog.LevelDebug), Adapters: adapters.NewRegistry(fortios.New()), DNS: dnsprovider.NewRegistry(challtestsrv.Definition()), HostResolvers: func() []string { return nil }}
	return w, opt
}

type cellClient struct {
	handler   http.Handler
	cookie    *http.Cookie
	csrf, tab string
}

func (c cellClient) request(t *testing.T, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		cellOK(t, err)
	}
	req := httptest.NewRequest(method, "https://127.0.0.1"+path, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	if c.cookie != nil {
		req.AddCookie(c.cookie)
		req.Header.Set(httpapi.CSRFHeader, c.csrf)
		req.Header.Set(httpapi.TenantHeader, c.tab)
	}
	resp := httptest.NewRecorder()
	c.handler.ServeHTTP(resp, req)
	return resp
}

// bearer sends an MCP request with a token and no session.
func (c cellClient) bearer(t *testing.T, token string, body any) int {
	t.Helper()
	code, _ := c.bearerBody(t, token, body)
	return code
}

func (c cellClient) bearerBody(t *testing.T, token string, body any) (int, string) {
	t.Helper()
	data, err := json.Marshal(body)
	cellOK(t, err)
	req := httptest.NewRequest("POST", "https://127.0.0.1/mcp", bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp := httptest.NewRecorder()
	c.handler.ServeHTTP(resp, req)
	return resp.Code, resp.Body.String()
}
func (c cellClient) must(t *testing.T, want int, method, path string, body any) map[string]any {
	t.Helper()
	r := c.request(t, method, path, body)
	if r.Code != want {
		t.Fatalf("%s %s: got %d want %d: %.300s", method, path, r.Code, want, r.Body.String())
	}
	var out map[string]any
	cellOK(t, json.Unmarshal(r.Body.Bytes(), &out))
	return out
}
func (c cellClient) enter(t *testing.T, path string, in any) cellClient {
	t.Helper()
	r := c.request(t, "POST", path, in)
	if r.Code != 200 {
		t.Fatalf("%s: %d", path, r.Code)
	}
	var sess struct{ CSRFToken, ActiveTenantID string }
	cellOK(t, json.Unmarshal(r.Body.Bytes(), &sess))
	cookies := r.Result().Cookies()
	if len(cookies) != 1 || sess.CSRFToken == "" || sess.ActiveTenantID == "" {
		t.Fatal("incomplete session")
	}
	return cellClient{c.handler, cookies[0], sess.CSRFToken, sess.ActiveTenantID}
}
func cellLogin(t *testing.T, h http.Handler) cellClient {
	t.Helper()
	return (cellClient{handler: h}).enter(t, "/api/v1/session", map[string]string{"username": "admin", "password": adminPassword})
}

func configureAlpha(t *testing.T, w *world, a *app.App, c cellClient) {
	post := func(path string, in any) string {
		t.Helper()
		o := c.must(t, 201, "POST", "/api/v1/"+path, in)
		return id(w, o)
	}
	w.caID = post("ca-profiles", w.caBody("amber canary", nil))
	w.dnsID = post("dns-profiles", map[string]any{"name": "amber dns", "provider": challtestsrv.ID, "environment": "lab", "zones": []string{"example.test"}, "allowLoopback": true, "credential": map[string]any{"management_url": w.ca.ManagementURL, "dns_address": w.ca.DNSAddress}})
	w.certID = post("certificates", map[string]any{"name": "amber cert", "names": []string{"*.lab.example.test", "lab.example.test"}, "caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab", "keyPolicy": "ecdsa-p256"})
	w.connID = post("connection-profiles", map[string]any{"name": "amber host", "adapter": fortios.Type, "host": w.dev.Host, "port": w.dev.Port, "environment": "lab", "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token, "allowLoopback": true})
	w.consumerID = post("consumers", map[string]any{"name": "amber consumer", "adapter": fortios.Type, "connectionProfileId": w.connID, "environment": "lab"})
	// An existing lab pairing is fixture state. Split mode cannot yet create the
	// cross-store confirmation required for a new private-key pairing.
	w.bindingID = store.NewID("bnd")
	cellOK(t, store.CreateBinding(w.ctx, a.API.SessionCell(w.ctx, "alpha").Service.DB.SQL(), store.Binding{ID: w.bindingID, ConsumerID: w.consumerID, ConnectionProfileID: w.connID, CertificateID: w.certID, Kind: fortios.KindAdminServerCert, Created: w.clk.Now(), Endpoints: []store.Endpoint{{Host: w.dev.Host, Port: w.dev.Port, SNI: "fw.lab.example.test"}}}))
}

func TestSplitSessionCells(t *testing.T) {
	w, opt := cellWorld(t)
	ctx := w.ctx
	a, err := app.New(ctx, w.cfg, opt)
	cellOK(t, err)
	defer func() { cellOK(t, a.Close()) }()
	h := a.API.Handler()
	alpha := cellLogin(t, h)
	if alpha.tab != "alpha" || a.API.SessionCell(ctx, "beta") == nil {
		t.Fatal("missing cell")
	}
	configureAlpha(t, w, a, alpha)
	const profiles = "/api/v1/ca-profiles"
	if !strings.Contains(alpha.request(t, "GET", profiles, nil).Body.String(), w.caID) {
		t.Fatal("own object not visible")
	}
	const change = "/api/v1/session/switch"
	alpha.must(t, 404, "POST", change, map[string]string{"tenantId": "missing"})
	q := a.Platform.DB.SQL()
	var user, hash string
	cellOK(t, q.QueryRowContext(ctx, `SELECT user_id,id_hash FROM sessions WHERE active_tenant_id='alpha'`).Scan(&user, &hash))
	cellOK(t, store.CreateSignInFlow(ctx, q, store.SignInFlow{ID: store.NewID("flow"), StateHash: store.NewID("state"), BindingHash: store.NewID("binding"), Purpose: authn.PurposeApproval, UserID: user, SessionHash: hash, Request: `{"name":"pending"}`, State: "pending", Created: w.clk.Now(), Expires: w.clk.Now().Add(time.Minute)}))
	sibling := cellLogin(t, h)
	beta := alpha.enter(t, change, map[string]string{"tenantId": "beta"})
	var n int
	cellOK(t, q.QueryRowContext(ctx, `SELECT count(*) FROM sign_in_flows WHERE session_hash=?`, hash).Scan(&n))
	if n != 0 || beta.tab != "beta" || beta.csrf == alpha.csrf || beta.cookie.Value == alpha.cookie.Value {
		t.Fatal("session switch did not retire old state")
	}
	alpha.must(t, 401, "GET", profiles, nil)
	stale := beta
	stale.tab = "alpha"
	stale.must(t, 409, "GET", profiles, nil)
	b := a.API.SessionCell(ctx, "beta")
	blue := store.NewID("ca")
	cellOK(t, store.CreateCAProfile(ctx, b.Service.DB.SQL(), store.CAProfile{ID: blue, Name: "blue canary", DirectoryURL: "https://blue.invalid/directory", Environment: store.EnvLab}))
	for i := range 12 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			done := make(chan bool, 1)
			go func() {
				r := sibling.request(t, "GET", profiles, nil)
				done <- r.Code == 200 && strings.Contains(r.Body.String(), w.caID) && !strings.Contains(r.Body.String(), blue)
			}()
			r := beta.request(t, "GET", profiles+"?tenantId=alpha", nil)
			if !<-done || r.Code != 200 || !strings.Contains(r.Body.String(), blue) || strings.Contains(r.Body.String(), w.caID) {
				t.Fatal("concurrent selection crossed")
			}
		})
	}
	// Run the plain listener before queuing any issue job. Stop and drain it
	// before instrumenting the handler or advancing the test clock.
	walkPlainCellRoutes(t, w, a)
	job := sibling.must(t, 202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	jobID, _ := job["jobId"].(string)
	if jobID == "" {
		t.Fatal("no alpha job")
	}
	// Instrument only the sequential walk: no handler may ask the registry
	// for another cell, even when the supplied object exists there.
	resolve := a.API.SessionCell
	calls := 0
	a.API.SessionCell = func(ctx context.Context, id string) *httpapi.Server {
		if id != "beta" {
			t.Fatal("dispatch consulted peer")
		}
		calls++
		return resolve(ctx, id)
	}
	walkCellRoutes(t, w, beta, b, &calls, jobID)
	a.API.SessionCell = resolve
	if calls == 0 {
		t.Fatal("route walk never dispatched")
	}
	cellOK(t, store.ChangeTenantState(ctx, q, "beta", "active", "suspended", w.clk.Now()))
	beta.must(t, 401, "GET", profiles, nil)
	sibling.must(t, 200, "GET", profiles, nil)
	cellOK(t, store.ChangeTenantState(ctx, q, "beta", "suspended", "active", w.clk.Now()))
	beta = sibling.enter(t, change, map[string]string{"tenantId": "beta"})
	// Generation publication invalidates the cached cell, not the platform
	// session. The same refusal is used when startup quarantines the cell.
	version, err := store.LatestSchemaVersion()
	cellOK(t, err)
	cellOK(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error { return store.PublishTenantGeneration(ctx, tx, "beta", 1, 2, version) }))
	beta.must(t, 503, "GET", profiles, nil)
	beta.must(t, 200, "GET", "/api/v1/session", nil)
	beta.enter(t, change, map[string]string{"tenantId": "alpha"})
}

// The reviewed list includes six paths served by the plaintext listener,
// not by Server.Handler. Use a real loopback connection and no credentials.
func walkPlainCellRoutes(t *testing.T, w *world, a *app.App) {
	l := listenConsole(t)
	ctx, stop := context.WithCancel(w.ctx)
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, l) }()
	defer func() {
		stop()
		cellOK(t, <-done)
	}()
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fetch := func(method, path string, want int) (http.Header, string) {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+l.Addr().String()+path, nil)
		cellOK(t, err)
		res, err := client.Do(req)
		cellOK(t, err)
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		cellOK(t, err)
		if res.StatusCode != want || strings.Contains(string(body)+fmt.Sprint(res.Header), w.caID) {
			t.Fatalf("plain listener returned %d or echoed an identifier", res.StatusCode)
		}
		return res.Header, string(body)
	}
	// The public redirect deliberately preserves its input. It selects no tenant.
	fetch("GET", "/", 308)
	for _, route := range []struct{ method, suffix string }{{"GET", "-g1.crl"}, {"HEAD", "-g1.crl"}, {"GET", "-g1.crt"}, {"HEAD", "-g1.crt"}, {"GET", ".unknown"}} {
		h, body := fetch(route.method, "/pki/"+w.caID+route.suffix, 404)
		other, absent := fetch(route.method, "/pki/"+store.NewID("ca")+route.suffix, 404)
		if body != absent || !reflect.DeepEqual(h, other) {
			t.Fatal("plain listener distinguished a foreign identifier")
		}
	}
}

func walkCellRoutes(t *testing.T, w *world, c cellClient, b *httpapi.Server, calls *int, jobID string) {
	ids := map[string]string{"ca-profiles": w.caID, "dns-profiles": w.dnsID, "certificates": w.certID, "connection-profiles": w.connID, "consumers": w.consumerID, "bindings": w.bindingID, "jobs": jobID}
	check := func(data string) {
		t.Helper()
		if strings.Contains(data, "amber ") {
			t.Fatal("foreign marker")
		}
		for _, id := range ids {
			if strings.Contains(data, id) {
				t.Fatal("foreign identifier")
			}
		}
	}
	param := regexp.MustCompile(`\{[^}]+\}`)
	routes := httpapi.Routes()
	objects, collections := 0, 0
	for _, rt := range routes {
		key := rt.Method + " " + rt.Path
		id := w.certID
		for _, part := range strings.Split(rt.Path, "/") {
			if ids[part] != "" {
				id = ids[part]
				break
			}
		}
		prefix, _, _ := strings.Cut(id, "_")
		absent := store.NewID(prefix)
		path := param.ReplaceAllString(strings.NewReplacer("{bindingId}", w.bindingID, "{jobId}", jobID).Replace(rt.Path), id)
		other := param.ReplaceAllString(strings.NewReplacer("{bindingId}", store.NewID("bnd"), "{jobId}", store.NewID(strings.Split(jobID, "_")[0])).Replace(rt.Path), absent)
		client := c
		if path == rt.Path {
			client.tab = "alpha"
			path += "?id=" + id
			other += "?id=" + absent
			// A list may succeed, but a foreign filter can never select a peer.
			// Use the real assertion as well as the stale-tab check below.
			if rt.Method == "GET" {
				list := c.request(t, rt.Method, path, nil)
				check(list.Body.String() + fmt.Sprint(list.Header()))
				if list.Code >= 500 {
					t.Errorf("%s: list returned %d", key, list.Code)
				}
			}
			collections++
		} else {
			objects++
		}
		var body any
		if rt.Method != "GET" && rt.Method != "DELETE" {
			body = map[string]any{}
		}
		before := *calls
		r := client.request(t, rt.Method, path, body)
		mid := *calls
		u := client.request(t, rt.Method, other, body)
		if mid-before != *calls-mid || mid-before > 1 {
			t.Errorf("%s: unequal or multiple resolutions", key)
		}
		check(r.Body.String() + fmt.Sprint(r.Header()))
		if r.Code != u.Code || !bytes.Equal(r.Body.Bytes(), u.Body.Bytes()) || !reflect.DeepEqual(r.Header(), u.Header()) {
			t.Errorf("%s: foreign and absent differ (%d/%d)", key, r.Code, u.Code)
		}
		if rt.Path == "/api/v1/health" || rt.Path == "/api/v1/internal-ca" || rt.Path == "/api/v1/auth/options" {
			continue
		}
		if r.Code < 400 || r.Code >= 500 || r.Code == 429 {
			t.Errorf("%s: expected refusal, got %d", key, r.Code)
		}
	}
	// Exercise valid create shapes with a current tab and references in the
	// body. Refusal must come after dispatch, not from stale-tab protection.
	compare := func(path string, body func(bool) any, resolutions int) {
		t.Helper()
		before := *calls
		r := c.request(t, "POST", path, body(true))
		mid := *calls
		u := c.request(t, "POST", path, body(false))
		check(r.Body.String() + fmt.Sprint(r.Header()))
		if r.Code < 400 || r.Code >= 500 || r.Code == 429 || r.Code != u.Code || !bytes.Equal(r.Body.Bytes(), u.Body.Bytes()) || !reflect.DeepEqual(r.Header(), u.Header()) || mid-before != resolutions || *calls-mid != resolutions {
			t.Errorf("%s: unequal or missing refusal (%d/%d)", path, r.Code, u.Code)
		}
	}
	compare("/api/v1/certificates", func(foreign bool) any {
		ca, dns := w.caID, w.dnsID
		if !foreign {
			ca, dns = store.NewID("ca"), store.NewID("dns")
		}
		return map[string]any{"name": "test reference", "names": []string{"lab.example.test"}, "caProfileId": ca, "dnsProfileId": dns, "environment": "lab", "keyPolicy": "ecdsa-p256"}
	}, 1)
	compare("/api/v1/consumers", func(foreign bool) any {
		conn := w.connID
		if !foreign {
			conn = store.NewID("con")
		}
		return map[string]any{"name": "test reference", "connectionProfileId": conn, "environment": "lab", "adapter": fortios.Type}
	}, 1)
	// The remaining reviewed entries are not exported by Routes. Read the
	// hand-reviewed snapshot so a new tool cannot silently escape this walk.
	raw, err := os.ReadFile("../httpapi/route_scope_reviewed_test.go")
	cellOK(t, err)
	_, rest, ok := strings.Cut(string(raw), "const reviewedRouteScopes = `")
	inventory, _, end := strings.Cut(rest, "`")
	if !ok || !end {
		t.Fatal("reviewed inventory not found")
	}
	tools := 0
	for _, line := range strings.Split(strings.TrimSpace(inventory), "\n") {
		if !strings.HasPrefix(line, "MCP tool=") {
			continue
		}
		name := strings.TrimPrefix(strings.Fields(line)[1], "tool=")
		compare("/mcp", func(foreign bool) any {
			id := w.certID
			if !foreign {
				id = store.NewID("crt")
			}
			return map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": map[string]string{"id": id}}}
		}, 0)
		tools++
	}
	before := *calls
	for _, path := range []string{"/api/", "/brand/", "/legal/", "/cause-labels.js", "/.well-known/acme-challenge/token", "/"} {
		r := c.request(t, "GET", path+"?id="+w.certID, nil)
		u := c.request(t, "GET", path+"?id="+store.NewID("crt"), nil)
		check(r.Body.String() + fmt.Sprint(r.Header()))
		if r.Code != 404 || u.Code != 404 || !bytes.Equal(r.Body.Bytes(), u.Body.Bytes()) || !reflect.DeepEqual(r.Header(), u.Header()) || *calls != before {
			t.Errorf("unexpected split asset or fallback response for %s", path)
		}
	}
	if tools == 0 || len(strings.Split(strings.TrimSpace(inventory), "\n")) != len(routes)+tools+12 {
		t.Fatal("reviewed list changed: check listener and tool coverage")
	}
	t.Logf("reviewed=%d tools=%d nonAPI=12", len(routes)+tools+12, tools)
	cellOK(t, b.Audit.Flush(w.ctx, true))
	rows, err := b.Service.DB.SQL().QueryContext(w.ctx, `SELECT actor||action||object_type||object_id||outcome||detail FROM audit_log`)
	cellOK(t, err)
	defer rows.Close()
	for rows.Next() {
		var line string
		cellOK(t, rows.Scan(&line))
		check(line)
	}
	cellOK(t, rows.Err())
	t.Logf("inventory=%d templated=%d other=%d", len(routes), objects, collections)
}

func TestSplitDamagedPeerDelivery(t *testing.T) {
	w, opt := cellWorld(t)
	ctx := w.ctx
	first, err := app.New(ctx, w.cfg, opt)
	cellOK(t, err)
	const change = "/api/v1/session/switch"
	var existing cellClient
	func() {
		defer func() { cellOK(t, first.Close()) }()
		existing = cellLogin(t, first.API.Handler()).enter(t, change, map[string]string{"tenantId": "beta"})
	}()
	f, err := os.OpenFile(filepath.Join(w.dir, "tenants", "beta", "1", "cell.db.audit-anchor"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	cellOK(t, err)
	_, err = f.WriteString("5 invalid 0\n")
	cellOK(t, f.Close())
	cellOK(t, err)
	a, err := app.New(ctx, w.cfg, opt)
	cellOK(t, err)
	defer func() { cellOK(t, a.Close()) }()
	if a.API.SessionCell(ctx, "beta") != nil {
		t.Fatal("damaged peer published")
	}
	existing.handler = a.API.Handler()
	// The platform administrator learns which tenant is closed and why, from
	// its pages, the session, the tenant list and an attempt to switch.
	const reason = "The tenant failed its startup checks."
	closed := func(answer map[string]any) {
		t.Helper()
		if message, _ := answer["error"].(string); answer["code"] != "tenant_closed" || !strings.HasPrefix(message, reason) {
			t.Fatalf("closed tenant: %v", answer)
		}
	}
	closed(existing.must(t, 503, "GET", "/api/v1/ca-profiles", nil))
	closed(existing.must(t, 503, "GET", "/api/v1/hosts/agent-package?platform=linux-amd64", nil))
	session := existing.must(t, 200, "GET", "/api/v1/session", nil)
	if fmt.Sprint(session["closedTenants"]) != "[beta]" {
		t.Fatalf("session: closed tenants %v", session["closedTenants"])
	}
	c := existing.enter(t, change, map[string]string{"tenantId": "alpha"})
	closed(c.must(t, 503, "POST", change, map[string]string{"tenantId": "beta"}))
	for _, row := range c.must(t, 200, "GET", "/api/v1/tenants", nil)["tenants"].([]any) {
		row := row.(map[string]any)
		if text, _ := row["closedReason"].(string); strings.HasPrefix(text, reason) != (row["id"] == "beta") {
			t.Fatalf("tenant list: %v", row)
		}
	}
	c.must(t, 404, "POST", change, map[string]string{"tenantId": "missing"})
	// Someone whose only tenant is closed is told so after the password check.
	q := a.Platform.DB.SQL()
	_, err = q.ExecContext(ctx, `UPDATE tenants SET state='suspended' WHERE id='alpha'`)
	cellOK(t, err)
	anonymous := cellClient{handler: a.API.Handler()}
	refused := anonymous.must(t, 503, "POST", "/api/v1/session", map[string]string{"username": "admin", "password": adminPassword})
	if refused["error"] != "Your tenant is not available. Try again later or contact a platform administrator." {
		t.Fatalf("sign-in: %v", refused)
	}
	anonymous.must(t, 401, "POST", "/api/v1/session", map[string]string{"username": "admin", "password": "wrong password"})
	_, err = q.ExecContext(ctx, `UPDATE tenants SET state='active' WHERE id='alpha'`)
	cellOK(t, err)
	configureAlpha(t, w, a, c)
	c.must(t, 202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	svc := a.API.SessionCell(ctx, "alpha").Service
	eng := svc.Engine
	eng.Concurrency = 1
	for range 1500 {
		cellOK(t, svc.Schedule(ctx))
		n, err := eng.Tick(ctx)
		cellOK(t, err)
		jobs, err := eng.Active(ctx)
		cellOK(t, err)
		if n == 0 && len(jobs) == 0 {
			break
		}
		if next, ok := nextDueFrom(jobs); n == 0 && ok && next.After(w.clk.Now()) {
			w.clk.Set(next)
		}
		cellOK(t, clock.Real().Sleep(ctx, 5*time.Millisecond))
	}
	if w.ca.Requests(pebbletest.PathNewOrder) != 1 || w.ca.Requests(pebbletest.PathFinalize) != 1 || w.dev.Calls(fortiosdouble.CallImport) != 1 || w.dev.Calls(fortiosdouble.CallBind) != 1 {
		t.Fatal("expected one order, finalize, import and binding change")
	}
	var count int
	cellOK(t, svc.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM deployments d JOIN versions v ON v.id=d.version_id WHERE d.stage='verified' AND d.state='succeeded' AND v.fingerprint=?`, w.dev.ServedFingerprint()).Scan(&count))
	if count != 1 {
		t.Fatal("delivery not verified")
	}
}
