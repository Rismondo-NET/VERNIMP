package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/acme"
	lego "github.com/go-acme/lego/v4/acme/api"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/heartbeat"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/metrics"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func entryWorld(t *testing.T) (*world, *app.App, http.Handler) {
	w, opt := cellWorld(t)
	w.cfg.PublicURL = "https://127.0.0.1:8443"
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	t.Cleanup(func() { cellOK(t, a.Close()) })
	h := a.API.Handler()
	configureAlpha(t, w, a, cellLogin(t, h))
	return w, a, h
}

func TestSplitEntryMetrics(t *testing.T) {
	w, a, h := entryWorld(t)
	process, ok := a.API.MetricsScrape.(*metrics.Service)
	if !ok {
		t.Fatal("process metrics missing")
	}
	local := a.API.SessionCell(w.ctx, "alpha").Service.Metrics
	cellOK(t, local.SetCertificateNames(w.ctx, "admin", true))
	cellToken, err := local.Rotate(w.ctx, "admin")
	cellOK(t, err)
	defer cellToken.Zero()
	scrape := func(token vault.Secret, want int) string {
		r := httptest.NewRequest("GET", "https://127.0.0.1/metrics", nil)
		r.Header.Set("Authorization", "Bearer "+string(token.Reveal()))
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		if out.Code != want {
			t.Fatalf("metrics status %d want %d", out.Code, want)
		}
		return out.Body.String()
	}
	// Even if a combined metrics_access row survived offline conversion,
	// its token is not a provider credential.
	oldDigest := sha256.Sum256(cellToken.Reveal())
	_, err = a.Platform.DB.SQL().ExecContext(w.ctx, `UPDATE metrics_access SET token_hash=?,include_certificate_names=1 WHERE id=1`, oldDigest[:])
	cellOK(t, err)
	scrape(cellToken, 401)
	provider, err := process.Rotate(w.ctx, "admin")
	cellOK(t, err)
	defer provider.Zero()
	scrape(cellToken, 401)
	if cellLogin(t, h).request(t, "POST", "/api/v1/settings/metrics-token", nil).Code != 404 {
		t.Fatal("tenant could provision process metrics")
	}
	const prefix = "# TYPE vernimp_active_tenants gauge\nvernimp_active_tenants "
	if scrape(provider, 200) != prefix+"2\n" {
		t.Fatal("unexpected series or labels")
	}
	cellOK(t, store.ChangeTenantState(w.ctx, a.Platform.DB.SQL(), "beta", "active", "suspended", w.clk.Now()))
	if scrape(provider, 200) != prefix+"1\n" {
		t.Fatal("inactive tenant counted")
	}
	cellOK(t, process.Revoke(w.ctx, "admin"))
	scrape(provider, 404)
}

func TestSplitEntryHeartbeat(t *testing.T) {
	w, a, _ := entryWorld(t)
	alpha := a.API.SessionCell(w.ctx, "alpha").Service.Heartbeat
	beta := a.API.SessionCell(w.ctx, "beta").Service.Heartbeat
	if alpha.DB == beta.DB || beta.TenantNetworks == nil || beta.TenantNetworks.Networks().Unrestricted() {
		t.Fatal("heartbeat not scoped")
	}
	before, err := alpha.Status(w.ctx)
	cellOK(t, err)
	count := func() (n int) {
		cellOK(t, alpha.DB.SQL().QueryRowContext(w.ctx, `SELECT (SELECT count(*) FROM alerts) + (SELECT count(*) FROM notification_outbox)`).Scan(&n))
		return n
	}
	alerts := count()
	endpoint := vault.NewSecret([]byte("https://127.0.0.1:1/fixture"))
	defer endpoint.Zero()
	cellOK(t, beta.Configure(w.ctx, "admin", heartbeat.Settings{Enabled: true, IntervalMinutes: 1, FailureSuffix: "/failed"}, endpoint))
	cellOK(t, beta.Tick(w.ctx, func(context.Context) (bool, bool) { return false, true }))
	failed, err := beta.Status(w.ctx)
	cellOK(t, err)
	after, err := alpha.Status(w.ctx)
	cellOK(t, err)
	if failed.Result != "not_sent" || failed.HTTPStatus != 0 || failed.LastAttempt == nil || !reflect.DeepEqual(before, after) || alerts != count() {
		t.Fatalf("heartbeat isolation: %s / %s", failed.Result, failed.Cause)
	}
}

func TestSplitEntryMessageHint(t *testing.T) {
	w, a, h := entryWorld(t)
	c := cellLogin(t, h)
	hint, err := a.API.MessageHint("beta")
	cellOK(t, err)
	const path = "/api/v1/session?linkHint="
	view := c.must(t, 200, "GET", path+hint, nil)
	if view["activeTenantId"] != "alpha" || view["linkTenantId"] != "beta" || strings.Contains(hint, "beta") {
		t.Fatal("hint leaked identity or changed the session")
	}
	absent := c.request(t, "GET", path+strings.Repeat("0", 64), nil)
	if absent.Code != 404 {
		t.Fatalf("unknown hint: %d", absent.Code)
	}
	sameEntryResponse(t, absent, c.request(t, "GET", path+hint+"&linkHint="+hint, nil))
	if got := c.must(t, 200, "GET", "/api/v1/session", nil); got["activeTenantId"] != "alpha" || got["linkTenantId"] != nil {
		t.Fatal("message hint persisted in session")
	}
	admin, err := store.GetUserByName(w.ctx, a.Platform.DB.SQL(), "admin")
	cellOK(t, err)
	password := vault.NewSecret([]byte(adminPassword))
	defer password.Zero()
	_, err = a.Auth.CreateUser(w.ctx, admin.ID, "reader", password, "viewer")
	cellOK(t, err)
	reader := (cellClient{handler: h}).enter(t, "/api/v1/session", map[string]string{"username": "reader", "password": adminPassword})
	sameEntryResponse(t, absent, reader.request(t, "GET", path+hint, nil))
	cellOK(t, store.ChangeTenantState(w.ctx, a.Platform.DB.SQL(), "beta", "active", "suspended", w.clk.Now()))
	sameEntryResponse(t, absent, c.request(t, "GET", path+hint, nil))
}

func sameEntryResponse(t *testing.T, want, got *httptest.ResponseRecorder) {
	t.Helper()
	if want.Code != got.Code || !reflect.DeepEqual(want.Header(), got.Header()) || !bytes.Equal(want.Body.Bytes(), got.Body.Bytes()) {
		t.Fatalf("entry responses differ: status %d vs %d, headers equal %t, body equal %t", want.Code, got.Code, reflect.DeepEqual(want.Header(), got.Header()), bytes.Equal(want.Body.Bytes(), got.Body.Bytes()))
	}
}

func TestSplitEntryMCP(t *testing.T) {
	w, a, h := entryWorld(t)
	ctx, p := w.ctx, a.Platform.DB.SQL()
	user, err := store.GetUserByName(ctx, p, "admin")
	cellOK(t, err)
	user.PasswordHash = ""
	mint := func(tenant string, u store.User, expires time.Time) (string, string) {
		q := a.API.SessionCell(ctx, tenant).Service.DB.SQL()
		cellOK(t, store.SetMCPEnabled(ctx, q, true))
		raw := make([]byte, 32)
		_, err := rand.Read(raw)
		cellOK(t, err)
		value := "vmcp_" + base64.RawURLEncoding.EncodeToString(raw)
		d := sha256.Sum256([]byte(value))
		id := store.NewID("mcp")
		cellOK(t, store.CreateMCPToken(ctx, q, store.MCPToken{ID: id, UserID: u.ID, CreatedBy: u.ID, Name: id, Created: w.clk.Now(), Expires: expires, Role: u.Role, TeamGrants: u.TeamGrants, Scopes: []string{store.MCPBeforeScopes}}, d))
		cellOK(t, store.CreateTenantRoute(ctx, p, store.TenantRoute{Kind: "mcp_token", TenantID: tenant, Digest: d, Created: w.clk.Now()}))
		return value, id
	}
	for _, tenant := range []string{"alpha", "beta"} {
		// The console may already have written the account's copy there.
		cellOK(t, a.API.SessionCell(ctx, tenant).Service.DB.Tx(ctx, func(tx *sql.Tx) error {
			return store.PutTenantUser(ctx, tx, user, user.Role)
		}))
	}
	alpha, id := mint("alpha", user, time.Time{})
	beta, _ := mint("beta", user, time.Time{})
	rpc := func(token, method string, params any) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(mcpRPC(method, 1, params))
		cellOK(t, err)
		r := httptest.NewRequest("POST", "https://127.0.0.1/mcp?tenant=alpha", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set(httpapi.TenantHeader, "alpha")
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, r)
		return resp
	}
	call := func(token, tool string, args map[string]string) *httptest.ResponseRecorder {
		return rpc(token, "tools/call", map[string]any{"name": tool, "arguments": args})
	}
	get := func(token, cert string) *httptest.ResponseRecorder {
		return call(token, "get_certificate", map[string]string{"id": cert})
	}
	list := func(token string) *httptest.ResponseRecorder {
		return call(token, "list_certificates", map[string]string{})
	}
	inventory := func(token string, want ...string) {
		t.Helper()
		r := list(token)
		var reply struct {
			Result struct {
				IsError           bool
				StructuredContent struct{ Certificates []struct{ ID string } }
			}
		}
		cellOK(t, json.Unmarshal(r.Body.Bytes(), &reply))
		certs := reply.Result.StructuredContent.Certificates
		if r.Code != 200 || reply.Result.IsError || certs == nil {
			t.Fatalf("expected successful MCP inventory, status %d", r.Code)
		}
		if len(want) == 0 && strings.Contains(r.Body.String(), "amber") {
			t.Error("beta inventory included alpha data")
		}
		if !slices.Contains(want, w.certID) && (strings.Contains(r.Body.String(), "amber cert") || strings.Contains(r.Body.String(), w.certID)) {
			t.Error("MCP response included the hidden certificate")
		}
		var got []string
		for _, cert := range certs {
			got = append(got, cert.ID)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("wrong MCP certificate inventory: got %d, want %d", len(got), len(want))
		}
	}
	if r := get(alpha, w.certID); r.Code != 200 || !strings.Contains(r.Body.String(), "amber cert") {
		t.Fatalf("own certificate unavailable: %d", r.Code)
	}
	inventory(beta)
	missing := get(beta, store.NewID("crt"))
	if !strings.Contains(missing.Body.String(), `"isError":true`) {
		t.Fatal("missing certificate was not refused")
	}
	sameEntryResponse(t, missing, get(beta, w.certID))

	var catalogue struct {
		Result struct{ Tools []struct{ Name string } }
	}
	r := rpc(alpha, "tools/list", nil)
	cellOK(t, json.Unmarshal(r.Body.Bytes(), &catalogue))
	var names []string
	for _, tool := range catalogue.Result.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	want := []string{"get_certificate", "get_consumer", "get_job", "list_alerts", "list_certificates", "list_consumers", "list_jobs"}
	if r.Code != 200 || !slices.Equal(names, want) {
		t.Errorf("split MCP catalogue differs from the tenant reads: %v", names)
	}

	// An admin can request this renewal in combined mode. Split must reject it
	// at tool lookup, not at argument validation, object lookup or admission.
	alphaService := a.API.SessionCell(ctx, "alpha").Service
	q := alphaService.DB.SQL()
	cert, err := store.GetCertificate(ctx, q, w.certID)
	cellOK(t, err)
	before, err := alphaService.Engine.Jobs(ctx)
	cellOK(t, err)
	if user.Role != "admin" || cert.Environment != "lab" {
		t.Fatal("expected a lab certificate and an admin token")
	}
	r = call(alpha, "renew_certificate", map[string]string{"certificateId": cert.ID})
	var refusal struct {
		Error struct {
			Code    int
			Message string
		}
		Result json.RawMessage
	}
	cellOK(t, json.Unmarshal(r.Body.Bytes(), &refusal))
	if r.Code != 200 || refusal.Error.Code != -32602 || refusal.Error.Message != "Unknown tool" || refusal.Result != nil {
		t.Error("split MCP did not refuse renewal as an unknown tool")
	}
	after, err := alphaService.Engine.Jobs(ctx)
	cellOK(t, err)
	unchanged, err := store.GetCertificate(ctx, q, cert.ID)
	cellOK(t, err)
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(cert, unchanged) {
		t.Fatal("refused renewal changed jobs or certificate")
	}

	unknown := list("")
	if unknown.Code != http.StatusUnauthorized {
		t.Fatalf("unknown token: %d", unknown.Code)
	}
	cellOK(t, store.SetMCPEnabled(ctx, q, false))
	sameEntryResponse(t, unknown, list(alpha))
	inventory(beta)
	cellOK(t, store.SetMCPEnabled(ctx, q, true))
	inventory(alpha, cert.ID)
	expired, _ := mint("alpha", user, w.clk.Now().Add(-time.Minute))
	sameEntryResponse(t, unknown, list(expired))
	member := store.User{ID: store.NewID("usr"), Username: "reader", Role: "viewer", Created: w.clk.Now()}
	cellOK(t, store.CreateUser(ctx, p, member))
	cellOK(t, store.CreateUser(ctx, q, member))
	cellOK(t, store.CreateTenantMember(ctx, p, store.TenantMember{UserID: member.ID, Target: "alpha", Role: member.Role, Created: w.clk.Now()}))
	reader, _ := mint("alpha", member, time.Time{})
	inventory(reader, cert.ID)
	cellOK(t, store.SetUserDisabled(ctx, p, member.ID, true))
	sameEntryResponse(t, unknown, list(reader))
	cellOK(t, store.SetUserDisabled(ctx, p, member.ID, false))
	team := store.Team{ID: store.NewID("team"), Name: "fixture team"}
	cellOK(t, store.CreateTeam(ctx, q, team))
	setTeam := func(sources ...store.TeamMemberSource) {
		cellOK(t, a.API.SessionCell(ctx, "alpha").Service.DB.Tx(ctx, func(tx *sql.Tx) error {
			return store.ReplaceTeamMemberSources(ctx, tx, team.ID, sources)
		}))
	}
	setTeam(store.TeamMemberSource{TeamID: team.ID, Source: "local", Principal: member.ID, Access: "read"})
	teamCert := cert
	teamCert.ID, teamCert.Name, teamCert.OwnerTeamID = store.NewID("crt"), "fixture team cert", team.ID
	teamCert.Names = []string{"team.lab.example.test"}
	cellOK(t, store.CreateCertificate(ctx, q, teamCert))
	member.TeamGrants = []store.TeamGrant{{TeamID: team.ID, Access: "read"}}
	scoped := member
	scoped.Role = store.TeamOnlyRole
	limited, _ := mint("alpha", scoped, time.Time{})
	inventory(limited, teamCert.ID)

	// Change only the platform membership. The cell projection and the same
	// saved token remain viewers with a grant for one of the two certificates.
	broad, _ := mint("alpha", member, time.Time{})
	inventory(broad, cert.ID, teamCert.ID)
	cellOK(t, store.RemoveTenantMember(ctx, p, member.ID, "alpha"))
	cellOK(t, store.CreateTenantMember(ctx, p, store.TenantMember{UserID: member.ID, Target: "alpha", Role: store.TeamOnlyRole, Created: w.clk.Now()}))
	inventory(broad, teamCert.ID)
	cellOK(t, store.RemoveTenantMember(ctx, p, member.ID, "alpha"))
	cellOK(t, store.CreateTenantMember(ctx, p, store.TenantMember{UserID: member.ID, Target: "alpha", Role: member.Role, Created: w.clk.Now()}))
	inventory(broad, cert.ID, teamCert.ID)
	setTeam()
	sameEntryResponse(t, unknown, list(limited))
	cellOK(t, store.RemoveTenantMember(ctx, p, member.ID, "alpha"))
	sameEntryResponse(t, unknown, list(reader))
	_, err = store.RevokeMCPToken(ctx, q, id, user.ID, w.clk.Now())
	cellOK(t, err)
	sameEntryResponse(t, unknown, list(alpha))
	d := sha256.Sum256([]byte(beta))
	cellOK(t, store.DeleteTenantRoute(ctx, p, "beta", "mcp_token", d))
	sameEntryResponse(t, unknown, list(beta))
	cellOK(t, store.CreateTenantRoute(ctx, p, store.TenantRoute{Kind: "mcp_token", TenantID: "alpha", Digest: d, Created: w.clk.Now()}))
	sameEntryResponse(t, unknown, list(beta))
	live, _ := mint("beta", user, time.Time{})
	cellOK(t, store.ChangeTenantState(ctx, p, "beta", "active", "suspended", w.clk.Now()))
	sameEntryResponse(t, unknown, list(live))
	cellOK(t, store.ChangeTenantState(ctx, p, "beta", "suspended", "deleting", w.clk.Now()))
	sameEntryResponse(t, unknown, list(live))
	cellOK(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		return store.TombstoneTenant(ctx, tx, "beta", w.clk.Now().Add(31*24*time.Hour))
	}))
	sameEntryResponse(t, unknown, list(live))
}

// This transport never opens a socket, including for URLs returned by ACME.
type cellACMEWire struct{ h http.Handler }

func (wire cellACMEWire) RoundTrip(r *http.Request) (*http.Response, error) {
	in := httptest.NewRequest(r.Method, r.URL.String(), r.Body)
	in.Header = r.Header.Clone()
	reply := httptest.NewRecorder()
	wire.h.ServeHTTP(reply, in)
	return reply.Result(), nil
}

func TestSplitEntryACME(t *testing.T) {
	w, a, h := entryWorld(t)
	alpha := cellLogin(t, h)
	const host = "service.lab.example.test"
	makeProfile := func(c cellClient) (string, map[string]any) {
		ca := id(w, c.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": "Lab issuer", "environment": "lab"}))
		const path = "/api/v1/acme-profiles"
		profile := c.must(t, 201, "POST", path, map[string]any{"name": "Lab profile", "caId": ca, "identifiers": []string{host}, "keyTypes": []string{"ecdsa-p256"}, "challenges": []string{"dns-01"}, "validityDays": 30, "accountOrdersPerHour": 10, "profileOrdersPerHour": 20, "accountFailuresPerHour": 5, "profileFailuresPerHour": 10})
		published := httptest.NewRecorder()
		h.ServeHTTP(published, httptest.NewRequest("GET", profile["directory"].(string), nil))
		if published.Code != 200 {
			t.Fatalf("a new profile answers %d", published.Code)
		}
		binding := c.must(t, 201, "POST", path+"/"+profile["id"].(string)+"/eab", map[string]any{"label": "fixture"})
		return strings.TrimSuffix(profile["directory"].(string), "/directory"), binding
	}
	first, one := makeProfile(alpha)
	second, two := makeProfile(alpha.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"}))
	client := &http.Client{Transport: cellACMEWire{h}}
	keyA, keyB := acmesRouteKey(t), acmesRouteKey(t)
	coreA, err := lego.New(client, "fixture", first+"/directory", "", keyA)
	cellOK(t, err)
	accountA, err := coreA.Accounts.NewEAB(acme.Account{}, one["id"].(string), one["hmacKey"].(string))
	cellOK(t, err)
	order, err := coreA.Orders.New([]string{host})
	cellOK(t, err)
	auth, err := coreA.Authorizations.Get(order.Authorizations[0])
	cellOK(t, err)
	coreB, err := lego.New(client, "fixture", second+"/directory", "", keyB)
	cellOK(t, err)
	accountB, err := coreB.Accounts.NewEAB(acme.Account{}, two["id"].(string), two["hmacKey"].(string))
	cellOK(t, err)
	post := func(target, account string) *httptest.ResponseRecorder {
		nonce, err := client.Head(second + "/new-nonce")
		cellOK(t, err)
		_ = nonce.Body.Close()
		key := keyB
		if account == accountA.Location {
			key = keyA
		}
		body := acmesRouteJWS(t, key, target, account, nonce.Header.Get("Replay-Nonce"), nil)
		r := httptest.NewRequest("POST", target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/jose+json")
		reply := httptest.NewRecorder()
		h.ServeHTTP(reply, r)
		return reply
	}
	if r := post(accountB.Location, accountB.Location); r.Code != 200 {
		t.Fatalf("account B: %d", r.Code)
	}
	get := func(target string) *httptest.ResponseRecorder {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest("GET", target+"/directory", nil))
		return r
	}
	missing := get(w.cfg.PublicURL + "/acme/" + store.NewID("acp"))
	if missing.Code != 404 {
		t.Fatalf("absent directory: %d", missing.Code)
	}
	for _, target := range []string{accountA.Location, order.Location, order.Authorizations[0], auth.Challenges[0].URL} {
		foreign := second + strings.TrimPrefix(target, first)
		unknown := foreign[:strings.LastIndex(foreign, "/")+1] + store.NewID("missing")
		sameEntryResponse(t, missing, post(foreign, accountA.Location))
		sameEntryResponse(t, missing, post(foreign, accountB.Location))
		sameEntryResponse(t, missing, post(unknown, accountB.Location))
	}
	d := sha256.Sum256([]byte(first[strings.LastIndex(first, "/")+1:]))
	p := a.Platform.DB.SQL()
	cellOK(t, store.DeleteTenantRoute(w.ctx, p, "alpha", "acme_profile", d))
	cellOK(t, store.CreateTenantRoute(w.ctx, p, store.TenantRoute{Kind: "acme_profile", TenantID: "beta", Digest: d, Created: w.clk.Now()}))
	sameEntryResponse(t, missing, get(first))
}

// sameOverHTTPS asks the console for the same public file. A browser that knows
// the console opens even its http addresses over HTTPS.
func sameOverHTTPS(t *testing.T, h http.Handler, method, url string, plain *http.Response, body []byte) {
	t.Helper()
	out := httptest.NewRecorder()
	h.ServeHTTP(out, httptest.NewRequest(method, url, nil))
	if out.Code != plain.StatusCode || !bytes.Equal(out.Body.Bytes(), body) {
		t.Fatalf("%s %s over HTTPS: %d with %d bytes, want %d with %d", method, url, out.Code, out.Body.Len(), plain.StatusCode, len(body))
	}
	for _, name := range []string{"Content-Type", "Content-Length", "Cache-Control", "Allow"} {
		if out.Header().Get(name) != plain.Header.Get(name) {
			t.Fatalf("%s %s over HTTPS: %s %q, want %q", method, url, name, out.Header().Get(name), plain.Header.Get(name))
		}
	}
}

func TestSplitEntryPublication(t *testing.T) {
	w, a, h := entryWorld(t)
	ca := id(w, cellLogin(t, h).must(t, 201, "POST", issuingCAsPath, map[string]any{"name": "Lab issuer", "environment": "lab"}))
	q := a.API.SessionCell(w.ctx, "alpha").Service.DB.SQL()
	l := listenConsole(t)
	ctx, cancel := context.WithCancel(w.ctx)
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, l) }()
	defer func() { cancel(); cellOK(t, <-done) }()
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fetch := func(method, name string, want int) ([]byte, http.Header) {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+l.Addr().String()+"/pki/"+name, nil)
		cellOK(t, err)
		resp, err := client.Do(req)
		cellOK(t, err)
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		cellOK(t, err)
		if resp.StatusCode != want {
			t.Fatalf("publication: %d want %d", resp.StatusCode, want)
		}
		sameOverHTTPS(t, h, method, "https://127.0.0.1/pki/"+name, resp, b)
		return b, resp.Header
	}
	for _, ext := range []string{"crt", "crl"} {
		want, _, _, err := store.IssuingCAPublication(ctx, q, ca+"-g1", ext == "crl", w.clk.Now())
		cellOK(t, err)
		got, hdr := fetch("GET", ca+"-g1."+ext, 200)
		head, hh := fetch("HEAD", ca+"-g1."+ext, 200)
		if len(want) == 0 || !bytes.Equal(got, want) || len(head) != 0 || hdr.Get("Cache-Control") != hh.Get("Cache-Control") {
			t.Fatal("publication differs from cell")
		}
		fetch("GET", ca+"-g2."+ext, 404)
	}
	d := sha256.Sum256([]byte(ca))
	p := a.Platform.DB.SQL()
	cellOK(t, store.DeleteTenantRoute(ctx, p, "alpha", "issuing_ca", d))
	cellOK(t, store.CreateTenantRoute(ctx, p, store.TenantRoute{Kind: "issuing_ca", TenantID: "beta", Digest: d, Created: w.clk.Now()}))
	absent, headers := fetch("GET", store.NewID("ca")+"-g1.crt", 404)
	for _, name := range []string{"", ca + "-g1.crt", ca + "-g1.crl"} {
		b, hdr := fetch("GET", name, 404)
		if !bytes.Equal(b, absent) || !reflect.DeepEqual(hdr, headers) {
			t.Fatal("publication miss differs")
		}
	}
}
