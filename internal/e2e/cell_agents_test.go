package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
)

// A combined installation must not need a route backfill or a new identity.
func TestCombinedAgentAcrossRestart(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noDev: true})
	d := pendingWorker(t, w, workerServer(t, w), "installed.example.test", "lab")
	activateWorker(t, w, d)
	w.restart()
	d.URL = workerServer(t, w).URL
	status, err := d.Renew(w.ctx)
	wantWorkerStatus(t, 200, status, err)
	code, status, err := d.PollRequestCode(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	if !workerdouble.ValidRequestCode(code) {
		t.Fatal("missing device handoff")
	}
	var n int
	cellOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM tenant_routes`).Scan(&n))
	if n != 0 {
		t.Fatal("combined channel wrote a split route")
	}
}

func agentAdmin(t *testing.T, c cellClient, id string) cellClient {
	t.Helper()
	if c.tab == id {
		return c
	}
	return c.enter(t, "/api/v1/session/switch", map[string]string{"tenantId": id})
}

// Keep the simulated peer and both network policies in the same private subnet.
var betaPeer = netip.AddrFrom4([4]byte{10, 87, 2, 17})
var betaIP = betaPeer.String()
var betaNetwork = netip.PrefixFrom(betaPeer, 24).Masked()

func splitAgents(t *testing.T) (*world, func() cellClient) {
	w, opt := cellWorld(t)
	w.cfg.WorkerListen = "127.0.0.1:0"
	w.cfg.LabNetworks = append(w.cfg.LabNetworks, betaNetwork.String())
	opt.Adapters, opt.WorkerAdapter = adapters.NewRegistry(fortios.New(), hostagent.New()), hostagent.Type
	db, err := store.OpenExisting(w.ctx, filepath.Join(w.dir, "platform.db"))
	cellOK(t, err)
	cellOK(t, db.Tx(w.ctx, func(tx *sql.Tx) error {
		return store.CreateTenantNetwork(w.ctx, tx, store.TenantNetwork{TenantID: "beta", Environment: "lab", Purpose: "device", Prefix: betaNetwork, Created: w.clk.Now()})
	}))
	cellOK(t, db.Close())
	return w, func() cellClient {
		w.close()
		a, err := app.New(w.ctx, w.cfg, opt)
		cellOK(t, err)
		w.app = a
		if a.API.SessionCell(w.ctx, "beta") == nil {
			t.Fatal("beta unavailable")
		}
		return agentAdmin(t, cellLogin(t, a.API.Handler()), "beta")
	}
}

// Supply an invented connection peer, not a forwarded header or live network.
func agentCall(t *testing.T, s *httpapi.Server, d *workerdouble.Double, action string, body any, headers map[string]string, want int) *httptest.ResponseRecorder {
	t.Helper()
	method := "POST"
	if body == nil {
		method = "GET"
	}
	raw, err := json.Marshal(body)
	cellOK(t, err)
	if body == nil {
		raw = nil
	}
	r := httptest.NewRequest(method, "https://127.0.0.1"+workerPrefix+action, bytes.NewReader(raw))
	r.RemoteAddr = d.Source + ":20101"
	if d.Peer.Leaf != nil {
		r.TLS.PeerCertificates = []*x509.Certificate{d.Peer.Leaf}
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Vernimp-Worker-Version", "1")
	r.Header.Set(httpapi.TenantHeader, "alpha")
	for name, v := range headers {
		r.Header.Set(name, v)
	}
	resp := httptest.NewRecorder()
	s.WorkerHandler().ServeHTTP(resp, r)
	if resp.Code != want {
		t.Fatalf("%s: got %d want %d", action, resp.Code, want)
	}
	return resp
}

func cellDouble(t *testing.T, w *world, name, address string) *workerdouble.Double {
	d, err := workerdouble.New("", name, w.app.CA.Certificate(), w.clk.Now)
	cellOK(t, err)
	d.Source = address
	return d
}

func cellEnroll(t *testing.T, w *world, d *workerdouble.Double, code string, want int) {
	t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, d.Key)
	cellOK(t, err)
	body := map[string]any{"hostname": d.Name, "receipt": d.Receipt, "csr": csr}
	if code == "" {
		body["adoption"] = true
	} else {
		body["code"] = code
	}
	resp := agentCall(t, w.app.API, d, "enrol", body, nil, want)
	if want == 202 {
		var ans struct{ ID string }
		cellOK(t, json.Unmarshal(resp.Body.Bytes(), &ans))
		d.ID = ans.ID
	}
}

// environment is given for a host that asked without a code.
func cellActivate(t *testing.T, w *world, c cellClient, d *workerdouble.Double, environment ...string) {
	body := map[string]string{"fingerprint": d.Fingerprint()}
	if len(environment) > 0 {
		body["environment"] = environment[0]
	}
	c.must(t, 200, "POST", "/api/v1/hosts/"+d.ID+"/confirm", body)
	resp := agentCall(t, w.app.API, d, "claim", map[string]string{"receipt": d.Receipt}, nil, 200)
	var ans struct{ Certificate []byte }
	cellOK(t, json.Unmarshal(resp.Body.Bytes(), &ans))
	leaf, err := x509.ParseCertificate(ans.Certificate)
	cellOK(t, err)
	if leaf.Subject.CommonName != d.ID {
		t.Fatal("wrong host")
	}
	d.Peer.Leaf = leaf
}

func TestSplitAgentMissingRouteDoesNotResolveDefault(t *testing.T) {
	w, open := splitAgents(t)
	beta := open()
	d := cellDouble(t, w, "route-miss.example.test", betaIP)
	code := beta.must(t, 201, "POST", enrollmentCodes, map[string]string{"name": "fixture-routing", "environment": "lab"})["code"].(string)
	cellEnroll(t, w, d, code, 202)
	cellActivate(t, w, beta, d)
	edge := w.app.API
	resolve := edge.SessionCell
	// Even a matching fixture row in the default cell must not invite a lookup.
	_, err := resolve(w.ctx, "alpha").Service.DB.SQL().ExecContext(w.ctx, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,serial,expires_ms)
		VALUES(?,?,?,'lab',?,'active',?,X'',?,?)`, d.ID, d.Name, d.Source, d.Fingerprint(), store.Ms(w.clk.Now()), d.Peer.Leaf.SerialNumber.Text(16), store.Ms(d.Peer.Leaf.NotAfter))
	cellOK(t, err)
	// A 401 alone is insufficient: alpha independently checks ownership too.
	var lookups []string
	edge.SessionCell = func(ctx context.Context, id string) *httpapi.Server {
		lookups = append(lookups, id)
		return resolve(ctx, id)
	}
	defer func() { edge.SessionCell = resolve }()
	poll := map[string]string{"agent_version": "1.2.2"}
	agentCall(t, edge, d, "poll", poll, nil, 204)
	if len(lookups) != 1 || lookups[0] != "beta" {
		t.Fatalf("routed poll resolved %v, want only beta", lookups)
	}
	lookups = nil
	cellOK(t, store.DeleteTenantRoute(w.ctx, w.app.Platform.DB.SQL(), "beta", "agent_host", sha256.Sum256([]byte(d.ID))))
	agentCall(t, edge, d, "poll", poll, nil, 401)
	if len(lookups) != 0 {
		t.Fatalf("missing route still resolved %v", lookups)
	}
}

func TestSplitAgentDuplicateReceiptPreservesCode(t *testing.T) {
	w, open := splitAgents(t)
	beta := open()
	alpha := agentAdmin(t, cellLogin(t, beta.handler), "alpha")
	first := cellDouble(t, w, "receipt-alpha.example.test", "127.0.0.1")
	ac := alpha.must(t, 201, "POST", enrollmentCodes, map[string]string{"name": "fixture-receipt", "environment": "lab"})["code"].(string)
	cellEnroll(t, w, first, ac, 202)
	d := cellDouble(t, w, "receipt-beta.example.test", betaIP)
	code := beta.must(t, 201, "POST", "/api/v1/hosts/enrolments", map[string]string{"hostname": d.Name, "address": d.Source, "environment": "lab"})["code"].(string)
	fresh := d.Receipt
	d.Receipt = first.Receipt
	cellEnroll(t, w, d, code, 401)
	// A late publication conflict would also return 401, but spend the code.
	d.Receipt = fresh
	cellEnroll(t, w, d, code, 202)
}

func TestSplitAgentBootstrapRejectsClientCertificate(t *testing.T) {
	w, open := splitAgents(t)
	beta := open()
	installed := cellDouble(t, w, "installed-beta.example.test", betaIP)
	code := beta.must(t, 201, "POST", enrollmentCodes, map[string]string{"name": "fixture-bootstrap", "environment": "lab"})["code"].(string)
	cellEnroll(t, w, installed, code, 202)
	cellActivate(t, w, beta, installed)
	// Use the correct cell, source, and otherwise valid bootstrap inputs.
	d := cellDouble(t, w, "bootstrap-beta.example.test", betaIP)
	d.Peer.Leaf = installed.Peer.Leaf
	cellEnroll(t, w, d, code, 401)
	d.Peer.Leaf = nil
	cellEnroll(t, w, d, code, 202)
	claim := map[string]string{"receipt": d.Receipt}
	d.Peer.Leaf = installed.Peer.Leaf
	agentCall(t, w.app.API, d, "claim", claim, nil, 401)
	d.Peer.Leaf = nil
	agentCall(t, w.app.API, d, "claim", claim, nil, 202)
}

func TestSplitAgentUpdateLease(t *testing.T) {
	w, open := splitAgents(t)
	beta := open()
	alpha := agentAdmin(t, cellLogin(t, beta.handler), "alpha")
	// Generate the same invented installation catalog for both cells.
	fixture := newWorldWith(t, worldOptions{workers: true, noDev: true})
	binary, _ := installAgentReleaseFixture(t, fixture)
	for _, id := range []string{"alpha", "beta"} {
		w.app.API.SessionCell(w.ctx, id).Service.Workers.AgentReleases = fixture.app.Service.Workers.AgentReleases
	}
	d := cellDouble(t, w, "update.example.test", betaIP)
	other := cellDouble(t, w, "other.example.test", "127.0.0.1")
	for _, pair := range []struct {
		c cellClient
		d *workerdouble.Double
	}{{alpha, other}, {beta, d}} {
		code := pair.c.must(t, 201, "POST", enrollmentCodes, map[string]string{"name": "updaters", "environment": "lab"})["code"].(string)
		cellEnroll(t, w, pair.d, code, 202)
		cellActivate(t, w, pair.c, pair.d)
	}
	if beta.request(t, "POST", "/api/v1/hosts/automatic-agent-updates", map[string]bool{"enabled": true}).Code != 204 {
		t.Fatal("enable cell updates")
	}
	if beta.request(t, "POST", "/api/v1/hosts/"+d.ID+"/agent-update-policy", map[string]string{"policy": "automatic"}).Code != 204 {
		t.Fatal("enable host updates")
	}
	poll := map[string]string{"agent_version": "1.2.2"}
	headers := map[string]string{"Vernimp-Agent-Update": "1"}
	agentCall(t, w.app.API, other, "poll", poll, headers, 204)
	offer := agentCall(t, w.app.API, d, "poll", poll, headers, 200)
	var job struct{ ID, Lease string }
	cellOK(t, json.Unmarshal(offer.Body.Bytes(), &job))
	if job.ID == "" || job.Lease == "" {
		t.Fatal("no offer")
	}
	fetch := map[string]string{"Vernimp-Agent-Lease": job.Lease}
	foreign := agentCall(t, w.app.API, other, "agent/1.2.3", nil, fetch, 409)
	missing := agentCall(t, w.app.API, other, "agent/1.2.3", nil, map[string]string{"Vernimp-Agent-Lease": store.NewID("lease")}, 409)
	if foreign.Body.String() != missing.Body.String() {
		t.Fatal("foreign lease distinguished")
	}
	for _, h := range []map[string]string{{"Vernimp-Agent-Update": "1", "Vernimp-Agent-Update-ID": job.ID, "Vernimp-Agent-Update-Committed": "1"}, {"Vernimp-Agent-Update": "1", "Vernimp-Agent-Rollback-Refused": job.ID}} {
		if agentCall(t, w.app.API, other, "poll", poll, h, 409).Header().Get("Vernimp-Agent-Update-Ack") != "" {
			t.Fatal("foreign acknowledgement")
		}
	}
	if !bytes.Equal(agentCall(t, w.app.API, d, "agent/1.2.3", nil, fetch, 200).Body.Bytes(), binary) {
		t.Fatal("wrong release")
	}
}

func TestSplitAgentPublicationFailure(t *testing.T) {
	w, open := splitAgents(t)
	beta := open()
	d := cellDouble(t, w, "recover.example.test", betaIP)
	code := beta.must(t, 201, "POST", "/api/v1/hosts/enrolments", map[string]string{"hostname": d.Name, "address": d.Source, "environment": "lab"})["code"].(string)
	q := w.app.Platform.DB.SQL()
	// Fail the second half of the platform transaction, after cell commit.
	_, err := q.ExecContext(w.ctx, `CREATE TRIGGER fail_receipt BEFORE INSERT ON tenant_routes WHEN NEW.kind='enrollment_receipt' BEGIN SELECT RAISE(ABORT,'fixture'); END`)
	cellOK(t, err)
	cellEnroll(t, w, d, code, 401)
	cellOK(t, w.app.API.SessionCell(w.ctx, "beta").Service.DB.SQL().QueryRowContext(w.ctx, `SELECT id FROM worker_hosts WHERE state='pending'`).Scan(&d.ID))
	var count int
	cellOK(t, q.QueryRowContext(w.ctx, `SELECT count(*) FROM tenant_routes WHERE kind IN ('agent_host','enrollment_receipt')`).Scan(&count))
	if count != 0 {
		t.Fatal("partial publication")
	}
	beta.must(t, 409, "POST", "/api/v1/hosts/"+d.ID+"/confirm", map[string]string{"fingerprint": d.Fingerprint()})
	_, err = q.ExecContext(w.ctx, `DROP TRIGGER fail_receipt`)
	cellOK(t, err)
	beta = open()
	cellActivate(t, w, beta, d)
	poll := map[string]string{"agent_version": "1.2.2"}
	agentCall(t, w.app.API, d, "poll", poll, nil, 204)
	v, err := store.LatestSchemaVersion()
	cellOK(t, err)
	cellOK(t, w.app.Platform.DB.Tx(w.ctx, func(tx *sql.Tx) error { return store.PublishTenantGeneration(w.ctx, tx, "beta", 1, 2, v) }))
	agentCall(t, w.app.API, d, "poll", poll, nil, 401)
}

func TestSplitAgentIsolationAndRecovery(t *testing.T) {
	w, open := splitAgents(t)
	beta := open()
	d := cellDouble(t, w, "beta.example.test", betaIP)
	code := beta.must(t, 201, "POST", "/api/v1/hosts/enrolments", map[string]string{"hostname": d.Name, "address": d.Source, "environment": "lab"})["code"].(string)
	bulk := beta.must(t, 201, "POST", enrollmentCodes, map[string]string{"name": "batch", "environment": "lab"})["code"].(string)
	other := cellDouble(t, w, "alpha.example.test", "127.0.0.1")
	cellEnroll(t, w, cellDouble(t, w, "nowhere.example.test", "10.99.0.5"), "", 403)
	cellEnroll(t, w, cellDouble(t, w, "both.example.test", betaIP), "", 403) // both tenants have this range
	cellEnroll(t, w, other, bulk, 401)
	cellEnroll(t, w, d, code, 202)
	claim := map[string]string{"receipt": d.Receipt}
	agentCall(t, w.app.API, other, "claim", claim, nil, 401)
	// Emulate interrupted publication after committing the pending identity.
	_, err := w.app.Platform.DB.SQL().ExecContext(w.ctx, `DELETE FROM tenant_routes WHERE tenant_id='beta'`)
	cellOK(t, err)
	agentCall(t, w.app.API, d, "claim", claim, nil, 401)
	beta = open()
	agentCall(t, w.app.API, d, "claim", claim, nil, 202)
	cellActivate(t, w, beta, d)
	cellEnroll(t, w, cellDouble(t, w, "bulk.example.test", betaIP), bulk, 202)
	alpha := agentAdmin(t, cellLogin(t, beta.handler), "alpha")
	alpha.must(t, 404, "GET", "/api/v1/hosts/"+d.ID, nil)
	ac := alpha.must(t, 201, "POST", "/api/v1/hosts/enrolments", map[string]string{"hostname": other.Name, "address": other.Source, "environment": "lab"})["code"].(string)
	cellEnroll(t, w, other, ac, 202)
	cellActivate(t, w, alpha, other)
	agentCall(t, w.app.API, other, "claim", claim, nil, 401)
	cellEnroll(t, w, other, bulk, 401)
	poll := map[string]string{"agent_version": "1.2.2"}
	agentCall(t, w.app.API.SessionCell(w.ctx, "beta"), d, "poll", poll, nil, 401)
	resp := agentCall(t, w.app.API, d, "poll", poll, nil, 204)
	short := resp.Header().Get("Vernimp-Request-Code")
	if !workerdouble.ValidRequestCode(short) {
		t.Fatal("no device handoff")
	}
	guest := cellClient{handler: beta.handler}
	device := map[string]string{"hostname": d.Name, "code": short}
	guest.must(t, 200, "POST", "/api/v1/device-requests/options", device)
	device["destination"] = "auto"
	if r := guest.request(t, "POST", "/api/v1/device-requests", device); r.Code != 202 {
		t.Fatalf("request: %d", r.Code)
	}
	guest.must(t, 403, "POST", "/api/v1/device-requests", device)
	for _, c := range []cellClient{alpha, beta} {
		out := c.must(t, 200, "GET", "/api/v1/device-requests", nil)
		if (len(out["items"].([]any)) == 1) != (c.tab == "beta") {
			t.Fatal("request misrouted")
		}
	}
	q := w.app.Platform.DB.SQL()
	cellOK(t, store.DeleteTenantRoute(w.ctx, q, "beta", "agent_host", sha256.Sum256([]byte(d.ID))))
	missing := agentCall(t, w.app.API, d, "poll", poll, nil, 401)
	agentCall(t, w.app.API, other, "poll", poll, nil, 204)
	beta = open()
	agentCall(t, w.app.API, d, "poll", poll, nil, 204)
	q = w.app.Platform.DB.SQL()
	cellOK(t, store.ChangeTenantState(w.ctx, q, "beta", "active", "suspended", w.clk.Now()))
	denied := agentCall(t, w.app.API, d, "poll", poll, nil, 401)
	if denied.Body.String() != missing.Body.String() {
		t.Fatal("distinct refusal")
	}
	cellEnroll(t, w, cellDouble(t, w, "late.example.test", betaIP), bulk, 401)
	agentCall(t, w.app.API, other, "poll", poll, nil, 204)
	cellOK(t, store.ChangeTenantState(w.ctx, q, "beta", "suspended", "deleting", w.clk.Now()))
	_, err = q.ExecContext(w.ctx, `DELETE FROM sessions WHERE active_tenant_id='beta'`)
	cellOK(t, err)
	cellOK(t, w.app.Platform.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		return store.TombstoneTenant(w.ctx, tx, "beta", w.clk.Now().Add(31*24*time.Hour))
	}))
	agentCall(t, w.app.API, d, "poll", poll, nil, 401)
}
