package e2e_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// An agent of a tenant changes to its tenant's root by itself, over real TLS
// connections, and stays there across a restart of the server.
func TestTenantAgentChangesItsRoot(t *testing.T) {
	s, server := tenantHosts(t)
	alpha := cellLogin(t, s.a.API.Handler())
	d := s.host(alpha, server, "agent.lab.example.test", "lab")
	poll := func(want int) {
		t.Helper()
		_, status, err := d.Poll(s.ctx)
		wantWorkerStatus(t, want, status, err)
	}
	s.clk.Advance(2 * time.Hour)
	alpha = cellLogin(t, s.a.API.Handler())
	poll(204)
	if len(d.RootOffer) != 0 {
		t.Fatal("a root was offered to an agent that does not know about it")
	}
	d.RootReport = workerchan.AgentRootReady
	poll(204)
	offer := d.RootOffer
	if len(offer) == 0 {
		t.Fatal("no root offered")
	}
	before := &workerdouble.Double{URL: d.URL, Name: d.Name, Source: d.Source, Clock: d.Clock, Roots: d.Roots, Key: d.Key, ID: d.ID, Peer: d.Peer}
	status, err := d.UseRoot(s.ctx, offer)
	wantWorkerStatus(t, 200, status, err)
	// Interrupted here, the agent has the old pair on its disk.
	_, status, err = before.Poll(s.ctx)
	wantWorkerStatus(t, 204, status, err)
	status, err = d.UseRoot(s.ctx, offer)
	wantWorkerStatus(t, 200, status, err)
	poll(204)
	if len(d.RootOffer) != 0 {
		t.Fatal("the agent is still asked to change")
	}
	// Work goes over the new root: an inspection is offered and answered.
	alpha.must(t, 202, "POST", "/api/v1/hosts/"+d.ID+"/inspect", nil)
	engine := s.a.API.SessionCell(s.ctx, "alpha").Service.Engine
	_, err = engine.Tick(s.ctx)
	cellOK(t, err)
	engine.Wait()
	poll(200)
	status, err = d.Renew(s.ctx)
	wantWorkerStatus(t, 200, status, err)

	// A copy from before the change is recognised, and the host goes on.
	_, status, err = before.Poll(s.ctx)
	wantWorkerStatus(t, 401, status, err)
	status, err = before.Renew(s.ctx)
	wantWorkerStatus(t, 409, status, err)
	if n := s.count(s.cell("alpha"), `SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, cause.HostIdentityCopied); n != 1 {
		t.Fatalf("%d alerts about a copy", n)
	}
	poll(204)
	// However often it asks: it uses up the limit of its address, and the host is
	// back at its next poll.
	refused := 0
	for status == 409 && refused < 300 {
		status, err = before.Renew(s.ctx)
		cellOK(t, err)
		refused++
	}
	if status != 429 {
		t.Fatalf("%d after %d refused renewals", status, refused)
	}
	s.clk.Advance(30 * time.Second)
	poll(204)

	// Switched off until after its identity ended, and the server restarted.
	s.clk.Advance(d.Peer.Leaf.NotAfter.Sub(s.clk.Now()) + 24*time.Hour)
	poll(401)
	status, err = d.Renew(s.ctx)
	wantWorkerStatus(t, 200, status, err)
	poll(204)
	if n := s.count(s.cell("alpha"), `SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, cause.HostIdentityReturned); n != 1 {
		t.Fatalf("%d notices about the return", n)
	}
}

// The setup package of a tenant holds only its own root, so a new agent never
// sees the installation's.
func TestTenantAgentEnrollsOverItsRoot(t *testing.T) {
	s, server := tenantHosts(t)
	alpha := cellLogin(t, s.a.API.Handler())
	root := setupRoot(t, alpha)

	const name = "second.lab.example.test"
	code := alpha.must(t, 201, "POST", "/api/v1/hosts/enrolments", map[string]string{"hostname": name, "address": "127.0.0.1", "environment": "lab"})["code"].(string)
	d, err := workerdouble.New(server.URL, name, root, s.clk.Now)
	cellOK(t, err)
	d.Source, d.PayloadVersion, d.RootName = "127.0.0.1", "1.1.43", root.Subject.CommonName
	status, err := d.Enrol(s.ctx, code)
	wantWorkerStatus(t, 202, status, err)
	alpha.must(t, 200, "POST", "/api/v1/hosts/"+d.ID+"/confirm", map[string]string{"fingerprint": d.Fingerprint()})
	for range 2 { // the first answer can be lost
		status, err = d.Claim(s.ctx)
		wantWorkerStatus(t, 200, status, err)
	}
	_, status, err = d.Poll(s.ctx)
	wantWorkerStatus(t, 204, status, err)
}

// Without tenants there is one root, and an agent that was away for long comes
// back the same way.
func TestAgentReturnsAfterItsIdentityEnded(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noDev: true})
	d := pendingWorker(t, w, workerServer(t, w), "away.example.test", "lab")
	activateWorker(t, w, d)
	d.RootReport = workerchan.AgentRootReady
	w.clk.Advance(d.Peer.Leaf.NotAfter.Sub(w.clk.Now()) + workerchan.IdentityGrace)
	_, status, err := d.Poll(w.ctx)
	wantWorkerStatus(t, 401, status, err)
	status, err = d.Renew(w.ctx)
	wantWorkerStatus(t, 409, status, err)
	path := "/api/v1/hosts/" + d.ID
	if got := w.admin().must(200, "GET", path, nil)["trouble"]; got != "reinstate" {
		t.Fatalf("the console shows %v", got)
	}
	w.admin().must(200, "POST", path+"/reinstate", map[string]string{"fingerprint": d.Fingerprint()})
	if got := w.admin().must(200, "GET", path, nil); got["trouble"] != "returns" || got["identity_ended"] != true {
		t.Fatalf("the console shows %v, ended: %v", got["trouble"], got["identity_ended"])
	}
	status, err = d.Renew(w.ctx)
	wantWorkerStatus(t, 200, status, err)
	_, status, err = d.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	if got := w.admin().must(200, "GET", path, nil); got["trouble"] != nil || got["identity_ended"] != nil {
		t.Fatalf("the console still shows %v, ended: %v", got["trouble"], got["identity_ended"])
	}
	if len(d.RootOffer) != 0 {
		t.Fatal("a root was offered without tenants")
	}
}

// setupRoot is the root in the setup package, as the console names it.
func setupRoot(t *testing.T, c cellClient) *x509.Certificate {
	t.Helper()
	r := c.request(t, "GET", "/api/v1/agent-packages/linux-amd64?format=root", nil)
	block, rest := pem.Decode(r.Body.Bytes())
	if r.Code != 200 || block == nil || len(rest) != 0 {
		t.Fatalf("root for setup: %d", r.Code)
	}
	root, err := x509.ParseCertificate(block.Bytes)
	cellOK(t, err)
	if shown := c.must(t, 200, "GET", "/api/v1/hosts", nil)["agent_root_sha256"]; shown != pki.Fingerprint(root) {
		t.Fatalf("the console names the root %v", shown)
	}
	return root
}

// A tenant is offered its own root alone, and the platform administrator sees
// how far the agents have changed.
func TestTenantRootsInTheConsole(t *testing.T) {
	s, server := tenantHosts(t)
	admin := cellLogin(t, s.a.API.Handler())
	beta := s.person("admin-beta", map[string]authz.Role{"beta": authz.Admin}, "beta")
	a, b := setupRoot(t, admin), setupRoot(t, beta)
	installation := s.a.CA.Certificate()
	if a.Equal(b) || a.Equal(installation) || b.Equal(installation) || internalca.AgentRootName(a) == "" || internalca.AgentRootName(b) == "" {
		t.Fatal("the tenants share a root")
	}
	const installationRoot = "/api/v1/internal-ca"
	for who, c := range map[string]cellClient{"nobody": {handler: s.a.API.Handler()}, "tenant administrator": beta} {
		if code, _ := c.status(t, "GET", installationRoot, nil); code != 404 {
			t.Fatalf("%s got the root of the installation: %d", who, code)
		}
	}
	if code, body := admin.status(t, "GET", installationRoot, nil); code != 200 || body != string(s.a.CA.CertificatePEM()) {
		t.Fatalf("platform administrator: %d", code)
	}

	certificate := httpapi.NameInternalCA
	s.a.API.SessionCell(s.ctx, "alpha").ConsoleNames = func(context.Context) []httpapi.ConsoleName {
		return []httpapi.ConsoleName{{Name: "other.example.test", Certificate: httpapi.NameInternalCA}, {Name: "127.0.0.1", Certificate: certificate}}
	}
	d := s.host(admin, server, "agent.lab.example.test", "lab")
	agents := func(own int, left map[string]any) {
		t.Helper()
		list := admin.must(t, 200, "GET", "/api/v1/tenants", nil)
		if list["consoleOwnCA"] != "127.0.0.1" {
			t.Fatalf("the console's own CA is not reported: %v", list["consoleOwnCA"])
		}
		for _, row := range list["tenants"].([]any) {
			row := row.(map[string]any)
			want := map[string]any{"own": float64(0), "left": map[string]any{}}
			if row["id"] == "alpha" {
				want = map[string]any{"own": float64(own), "left": left}
			}
			if !reflect.DeepEqual(row["agents"], want) {
				t.Fatalf("%v: agents %v, want %v", row["id"], row["agents"], want)
			}
		}
	}
	agents(0, map[string]any{"version": float64(1)})
	if got := admin.must(t, 200, "GET", "/api/v1/hosts/"+d.ID, nil)["agent_root_left"]; got != "version" {
		t.Fatalf("the host shows %v", got)
	}
	d.RootReport = "connection"
	_, status, err := d.Poll(s.ctx)
	wantWorkerStatus(t, 204, status, err)
	agents(0, map[string]any{"connection": float64(1)})
	status, err = d.UseRoot(s.ctx, a.Raw)
	wantWorkerStatus(t, 200, status, err)
	_, status, err = d.Poll(s.ctx)
	wantWorkerStatus(t, 204, status, err)
	agents(1, map[string]any{})
	certificate = httpapi.NameManaged
	if got := admin.must(t, 200, "GET", "/api/v1/tenants", nil)["consoleOwnCA"]; got != "" {
		t.Fatalf("a trusted console is reported: %v", got)
	}
	if got := admin.must(t, 200, "GET", "/api/v1/hosts/"+d.ID, nil)["agent_root_left"]; got != nil {
		t.Fatalf("the host still shows %v", got)
	}
}

// Agents of a suspended tenant get nothing and lose nothing: they come back by
// themselves, also when their identity ended meanwhile.
func TestAgentOutlivesTheSuspensionOfItsTenant(t *testing.T) {
	s := newNetworkSite(t)
	const name, address = "agent.lab.example.test", "10.87.2.17"
	s.assign("beta", network("10.87.2.0/24", "lab", true))
	s.restart()
	// The connections come from the loopback address and stand for the host's.
	listen := func() string {
		server := workerServer(t, s.world)
		next := server.Config.Handler
		server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.RemoteAddr = address + ":4000"
			next.ServeHTTP(w, r)
		})
		return server.URL
	}
	beta := s.enter("beta")
	d, err := workerdouble.New(listen(), name, setupRoot(t, beta), s.clk.Now)
	cellOK(t, err)
	d.Source, d.PayloadVersion, d.RootName = "127.0.0.1", "1.1.43", internalca.AgentRootName(setupRoot(t, beta))
	code := beta.must(t, 201, "POST", hostEnrolments, map[string]string{"hostname": name, "address": address, "environment": "lab"})["code"].(string)
	status, err := d.Enrol(s.ctx, code)
	wantWorkerStatus(t, 202, status, err)
	beta.must(t, 200, "POST", "/api/v1/hosts/"+d.ID+"/confirm", map[string]string{"fingerprint": d.Fingerprint()})
	status, err = d.Claim(s.ctx)
	wantWorkerStatus(t, 200, status, err)
	refused := func() {
		t.Helper()
		_, status, err := d.Poll(s.ctx)
		wantWorkerStatus(t, 401, status, err)
		status, err = d.Renew(s.ctx)
		wantWorkerStatus(t, 401, status, err)
	}
	state := func(from, to string) {
		t.Helper()
		s.enter("alpha").must(t, 200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": from, "state": to})
	}
	state("active", "suspended")
	refused()
	s.a.TenantsPass(s.ctx) // ends the suspension
	s.a.TenantsPass(s.ctx) // closes the database
	refused()
	s.clk.Advance(40 * 24 * time.Hour)
	refused()
	state("suspended", "active")
	s.restart()
	d.URL = listen()
	_, status, err = d.Poll(s.ctx)
	wantWorkerStatus(t, 401, status, err)
	status, err = d.Renew(s.ctx)
	wantWorkerStatus(t, 200, status, err)
	_, status, err = d.Poll(s.ctx)
	wantWorkerStatus(t, 204, status, err)
}
