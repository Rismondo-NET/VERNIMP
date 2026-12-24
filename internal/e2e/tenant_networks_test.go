package e2e_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const (
	networksURL       = "/api/v1/tenants/networks"
	networksReviewURL = networksURL + "/review"
	hostEnrolments    = "/api/v1/hosts/enrolments"
)

// networkSite is a tenant installation with a worker listener in which only
// the console assigns networks. alpha is the first tenant.
type networkSite struct {
	*tenantSite
	opt app.Options
}

func newNetworkSite(t *testing.T) *networkSite {
	t.Helper()
	w, opt := cellWorld(t)
	w.cfg.WorkerListen = "127.0.0.1:0"
	opt.Adapters, opt.WorkerAdapter = adapters.NewRegistry(fortios.New(), hostagent.New()), hostagent.Type
	s := &networkSite{&tenantSite{world: w, t: t}, opt}
	s.start()
	return s
}

func (s *networkSite) start() {
	s.t.Helper()
	a, err := app.New(s.ctx, s.cfg, s.opt)
	cellOK(s.t, err)
	s.a, s.app = a, a // closed with the world
}

func (s *networkSite) restart() {
	s.t.Helper()
	s.close()
	s.start()
}

func (s *networkSite) enter(id string) cellClient {
	s.t.Helper()
	return agentAdmin(s.t, cellLogin(s.t, s.a.API.Handler()), id)
}

// create adds a tenant with the shared administrator and opens it.
func (s *networkSite) create(name string, networks ...map[string]any) string {
	s.t.Helper()
	c := s.enter("alpha")
	in := map[string]any{"name": name, "adminUsername": "admin", "backupRetentionDays": 0}
	if len(networks) > 0 {
		in["networks"], in["dnsServers"] = networks, []string{}
		in["networksRevision"] = c.must(s.t, 200, "POST", networksReviewURL, map[string]any{"networks": networks, "dnsServers": []string{}})["revision"]
	}
	id, _ := c.must(s.t, 201, "POST", tenantCreateURL, in)["id"].(string)
	s.restart()
	return id
}

func network(prefix, environment string, connections bool) map[string]any {
	return map[string]any{"network": prefix, "environment": environment, "connections": connections}
}

func assignment(id string, dns []string, networks ...map[string]any) map[string]any {
	if networks == nil {
		networks = []map[string]any{}
	}
	if dns == nil {
		dns = []string{}
	}
	return map[string]any{"id": id, "networks": networks, "dnsServers": dns}
}

// base adds the saved assignment, as read now, from which an edit starts.
func (s *networkSite) base(in map[string]any) map[string]any {
	s.t.Helper()
	in["assignmentRevision"] = "none" // the first tenant and a deleted one
	for _, row := range objects(s.enter("alpha").must(s.t, 200, "GET", "/api/v1/tenants", nil)["tenants"]) {
		if v, ok := row["assignmentRevision"].(string); ok && row["id"] == in["id"] {
			in["assignmentRevision"] = v
		}
	}
	return in
}

// assign reviews and saves like the console and returns the review.
func (s *networkSite) assign(id string, networks ...map[string]any) map[string]any {
	s.t.Helper()
	c := s.enter("alpha")
	in := assignment(id, nil, networks...)
	review := c.must(s.t, 200, "POST", networksReviewURL, s.base(in))
	delete(in, "assignmentRevision")
	in["revision"] = review["revision"]
	if out := c.must(s.t, 200, "POST", networksURL, in); out["restartRequired"] != false {
		s.t.Fatal("the running tenant did not take the change")
	}
	return review
}

func (s *networkSite) refused(id string, status int, words string, networks ...map[string]any) {
	s.t.Helper()
	code, out := s.enter("alpha").status(s.t, "POST", networksReviewURL, s.base(assignment(id, nil, networks...)))
	if code != status || !strings.Contains(out, words) {
		s.t.Fatalf("review: %d %s, want %d %q", code, out, status, words)
	}
	for _, name := range []string{"alpha", "beta"} {
		if strings.Contains(out, name) {
			s.t.Fatalf("the refusal names a tenant: %s", out)
		}
	}
}

// agent enrolls and confirms a host of a tenant from address.
func (s *networkSite) agent(c cellClient, name, address, environment string) *workerdouble.Double {
	s.t.Helper()
	d := cellDouble(s.t, s.world, name, address)
	code := c.must(s.t, 201, "POST", hostEnrolments, map[string]string{"hostname": name, "address": address, "environment": environment})["code"].(string)
	cellEnroll(s.t, s.world, d, code, 202)
	cellActivate(s.t, s.world, c, d)
	return d
}

func (s *networkSite) poll(d *workerdouble.Double, want int) {
	s.t.Helper()
	agentCall(s.t, s.a.API, d, "poll", map[string]string{"agent_version": "1.2.2"}, nil, want)
}

func (s *networkSite) openAlert(id string) string {
	s.t.Helper()
	var message string
	err := s.cell(id).QueryRowContext(s.ctx, `SELECT message FROM alerts WHERE condition=? AND state='open'`, cause.TenantNetworkMissing).Scan(&message)
	if err != nil && err != sql.ErrNoRows {
		s.t.Fatal(err)
	}
	return message
}

// The whole way of an added tenant: no network, one from the console, a host
// with an agent, a removed network, a restart. Nothing needs a restart.
func TestTenantNetworksFromTheConsole(t *testing.T) {
	s := newNetworkSite(t)
	const address = "10.87.2.17"
	beta := s.enter("beta")
	host := map[string]string{"hostname": "web.example.test", "address": address, "environment": "lab"}
	if code, out := beta.status(t, "POST", hostEnrolments, host); code != 403 || !strings.Contains(out, "Ask the platform administrator to assign") {
		t.Fatalf("a tenant without networks: %d %s", code, out)
	}

	alpha := s.enter("alpha")
	in := assignment("beta", nil, network("10.87.2.0/24", "lab", true))
	in["revision"] = "stale"
	alpha.must(t, 409, "POST", networksURL, in)
	if review := s.assign("beta", network("10.87.2.0/24", "lab", true)); review["stops"] != "" || review["unchecked"] != false {
		t.Fatalf("first assignment: %v", review)
	}
	d := s.agent(beta, "web.example.test", address, "lab")
	s.poll(d, 204)
	for _, item := range objects(alpha.must(t, 200, "GET", "/api/v1/tenants", nil)["tenants"]) {
		if listed := item["networks"] != nil; listed != (item["id"] == "beta") {
			t.Fatalf("networks of %v: %v", item["id"], item["networks"])
		}
	}
	// The same event in both logs, and only there.
	events := func(db *sql.DB) (n int, pair, actor string) {
		cellOK(t, db.QueryRowContext(s.ctx, `SELECT count(*),coalesce(max(json_extract(detail,'$.correlationId')),''),coalesce(max(actor),'') FROM audit_log WHERE action='tenant.networks_changed' AND object_id='beta'`).Scan(&n, &pair, &actor))
		return
	}
	n, pair, actor := events(s.a.Platform.DB.SQL())
	if m, other, by := events(s.cell("beta")); n != 1 || m != 1 || pair == "" || other != pair || by != actor {
		t.Fatalf("audit entries: %d %s, %d %s", n, pair, m, other)
	}
	if m, _, _ := events(s.cell("alpha")); m != 0 {
		t.Fatal("another tenant learned about the change")
	}

	// The review counts and does not name what stops.
	review := alpha.must(t, 200, "POST", networksReviewURL, s.base(assignment("beta", nil)))
	if review["stops"] != "1 host" || strings.Contains(string(mustJSON(t, review)), "web.example.test") {
		t.Fatalf("effect of the removal: %v", review)
	}
	s.assign("beta")
	s.poll(d, 403)
	if got := s.openAlert("beta"); !strings.Contains(got, "1 host") {
		t.Fatalf("no alert about the host: %q", got)
	}
	s.restart()
	s.poll(d, 403)
	if s.openAlert("beta") == "" || s.openAlert("alpha") != "" {
		t.Fatal("the alert did not stay in its tenant")
	}
	s.assign("beta", network("10.87.2.0/24", "lab", false))
	s.poll(d, 204)
	if got := s.openAlert("beta"); got != "" {
		t.Fatalf("the alert stayed open: %q", got)
	}
	s.restart()
	s.poll(d, 204)
	if n, _, _ := events(s.a.Platform.DB.SQL()); n != 3 {
		t.Fatalf("%d platform events", n)
	}
	if n, _, _ := events(s.cell("beta")); n != 3 {
		t.Fatalf("a restart repeated an entry: %d", n)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	cellOK(t, err)
	return data
}

// Two administrators start from X. One saves X+Y before the other reviews X+Z:
// the review is refused, so Y cannot disappear unseen.
func TestTenantNetworksStaleEditor(t *testing.T) {
	s := newNetworkSite(t)
	x, y, z := network("10.87.1.0/24", "lab", false), network("10.87.2.0/24", "lab", false), network("10.87.3.0/24", "lab", false)
	s.assign("beta", x)
	first, second := s.enter("alpha"), s.enter("alpha")
	stale := s.base(assignment("beta", nil, x, z))
	saved := s.base(assignment("beta", nil, x, y))
	if stale["assignmentRevision"] != saved["assignmentRevision"] {
		t.Fatal("both editors must start from the same assignment")
	}
	save := func(c cellClient, in map[string]any, revision any) (int, string) {
		t.Helper()
		return c.status(t, "POST", networksURL, map[string]any{"id": "beta", "networks": in["networks"], "dnsServers": in["dnsServers"], "revision": revision})
	}
	review := second.must(t, 200, "POST", networksReviewURL, saved)
	if code, out := save(second, saved, review["revision"]); code != 200 {
		t.Fatalf("the first save: %d %s", code, out)
	}
	if code, out := first.status(t, "POST", networksReviewURL, stale); code != 409 || strings.Contains(out, `"revision"`) ||
		!strings.Contains(out, `"networks_changed"`) || !strings.Contains(out, "changed after you opened them") {
		t.Fatalf("review from a stale start: %d %s", code, out)
	}
	assigned := func() string {
		t.Helper()
		a, err := store.GetTenantAssignment(s.ctx, s.a.Platform.DB.SQL(), "beta")
		cellOK(t, err)
		var out []string
		for _, n := range a.Networks {
			out = append(out, n.Prefix.String())
		}
		return strings.Join(out, " ")
	}
	if got := assigned(); got != "10.87.1.0/24 10.87.2.0/24" {
		t.Fatalf("the intervening network is gone: %s", got)
	}
	// Starting again names what the change removes from the saved assignment.
	review = first.must(t, 200, "POST", networksReviewURL, s.base(assignment("beta", nil, x, z)))
	removed := objects(review["removed"].(map[string]any)["networks"])
	if len(removed) != 1 || removed[0]["network"] != "10.87.2.0/24" {
		t.Fatalf("removed: %v", review["removed"])
	}
	// A change after the review is still refused at the save.
	s.assign("beta", x)
	if code, out := save(first, stale, review["revision"]); code != 409 || !strings.Contains(out, "changed since the review") {
		t.Fatalf("save after another change: %d %s", code, out)
	}
	if got := assigned(); got != "10.87.1.0/24" {
		t.Fatalf("a refused save changed the networks: %s", got)
	}
	// The start is required for a tenant that exists and only there.
	first.must(t, 400, "POST", networksReviewURL, assignment("beta", nil, x))
	first.must(t, 400, "POST", networksReviewURL, map[string]any{"assignmentRevision": "x", "networks": []map[string]any{x}, "dnsServers": []string{}})
}

// An agent of an added tenant fetches a certificate from the tenant's own CA
// and puts it in place. A changed network stops the next delivery visibly.
func TestAddedTenantAgentDelivers(t *testing.T) {
	s := newNetworkSite(t)
	const address = "10.87.2.17"
	s.assign("beta", network("10.87.2.0/24", "lab", false))
	beta := s.enter("beta")
	d := s.agent(beta, "files.lab.example.test", address, "lab")
	// The agent speaks TLS over loopback. The server sees its private address.
	worker := s.a.API.WorkerHandler()
	server := workerServer(t, s.world)
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = address + ":20101"
		worker.ServeHTTP(w, r)
	})
	d.URL, d.Source = server.URL, ""
	d.Peer.Certificate, d.Peer.PrivateKey = [][]byte{d.Peer.Leaf.Raw}, d.Key
	d.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/web-tls"}, Units: []string{}}
	_, status, err := d.Poll(s.ctx)
	wantWorkerStatus(t, 204, status, err)

	create := func(path string, body map[string]any) string {
		t.Helper()
		return id(s.world, beta.must(t, 201, "POST", "/api/v1/"+path, body))
	}
	host := "/api/v1/hosts/" + d.ID
	conn, _ := beta.must(t, 200, "GET", host, nil)["connection_profile_id"].(string)
	beta.must(t, 200, "POST", host+"/mode", map[string]string{"mode": "deliver"})
	ca := create("issuing-cas", map[string]any{"name": "Tenant CA", "environment": "lab", "allowedNamePatterns": []string{"*.lab.example.test"}})
	cert := create("certificates", map[string]any{"name": "files", "names": []string{d.Name}, "caProfileId": ca, "environment": "lab", "keyPolicy": "ecdsa-p256"})
	consumer := create("consumers", map[string]any{"name": "files", "adapter": hostagent.Type, "connectionProfileId": conn, "environment": "lab"})
	binding := adapters.Binding{Kind: linuxbinding.PEM, Params: map[string]string{"fullchain_path": "/etc/web-tls/site.pem", "key_path": "/etc/web-tls/site.key"}}
	d.ClearSelection(binding) // the files do not exist yet
	ref := approval.PairRef(binding.Kind, binding.Params)
	s.allow(beta, approval.ActionPair, [2]string{"certificate", cert}, [2]string{"consumer", consumer}, [2]string{ref.Type, ref.ID}, [2]string{"worker_host", d.ID})
	create("consumers/"+consumer+"/bindings", map[string]any{"certificateId": cert, "kind": binding.Kind, "params": binding.Params, "endpoints": []map[string]any{}})
	beta.must(t, 202, "POST", "/api/v1/certificates/"+cert+"/issue", nil)
	svc := s.a.API.SessionCell(s.ctx, "beta").Service
	state := ""
	for range 400 {
		cellOK(t, svc.Schedule(s.ctx))
		_, err := svc.Engine.Tick(s.ctx)
		cellOK(t, err)
		cellOK(t, d.Once(s.ctx))
		all, err := store.ListDeployments(s.ctx, svc.DB.SQL(), consumer)
		cellOK(t, err)
		if len(all) > 0 {
			if state = all[0].State; state == "succeeded" {
				break
			}
		}
		s.clk.Advance(2 * time.Second)
	}
	if state != "succeeded" || d.Writes[workerchan.ImportPFX] != 1 || d.Writes[workerchan.Bind] != 1 {
		t.Fatalf("delivery through the agent of an added tenant: %q, writes %v", state, d.Writes)
	}
	if n := s.count(s.cell("alpha"), `SELECT (SELECT count(*) FROM worker_operations)+(SELECT count(*) FROM worker_hosts WHERE id=?)`, d.ID); n != 0 {
		t.Fatal("the first tenant knows about the delivery")
	}
	s.assign("beta", network("10.87.3.0/24", "lab", false))
	if _, status, _ := d.Poll(s.ctx); status != 403 {
		t.Fatalf("the agent is still served from a removed network: %d", status)
	}
	if got := s.openAlert("beta"); !strings.Contains(got, "1 host") {
		t.Fatalf("no alert about the host: %q", got)
	}
}

// Two customers with the same private range. Their hosts are told apart by
// enrollment and certificate, never by the address.
func TestTenantsWithEqualRanges(t *testing.T) {
	s := newNetworkSite(t)
	const lan, address = "10.87.2.0/24", "10.87.2.17"
	s.assign("beta", network(lan, "production", false))
	gammaID := s.create("Gamma", network(lan, "lab", false))
	beta, gamma := s.enter("beta"), s.enter(gammaID)
	bulk := func(c cellClient, environment string) string {
		return c.must(t, 201, "POST", enrollmentCodes, map[string]string{"name": "batch", "environment": environment})["code"].(string)
	}
	betaCode, gammaCode := bulk(beta, "production"), bulk(gamma, "lab")

	// The same address and the same name in both tenants.
	one, two := cellDouble(t, s.world, "web.example.test", address), cellDouble(t, s.world, "web.example.test", address)
	cellEnroll(t, s.world, one, betaCode, 202)
	cellEnroll(t, s.world, two, gammaCode, 202)
	s.allow(beta, "confirm_worker", [2]string{"worker_host", one.ID})
	cellActivate(t, s.world, beta, one)
	cellActivate(t, s.world, gamma, two)
	beta.must(t, 404, "GET", "/api/v1/hosts/"+two.ID, nil)
	gamma.must(t, 404, "GET", "/api/v1/hosts/"+one.ID, nil)
	s.poll(one, 204)
	s.poll(two, 204)
	// A receipt of one tenant claims nothing in the other.
	agentCall(t, s.a.API.SessionCell(s.ctx, gammaID), cellDouble(t, s.world, "web.example.test", address), "claim", map[string]string{"receipt": one.Receipt}, nil, 401)

	// Without a code nothing says which tenant the host belongs to.
	cellEnroll(t, s.world, cellDouble(t, s.world, "new.example.test", address), "", 403)

	// A network for agents gives no connection from this server.
	code, out := gamma.status(t, "POST", "/api/v1/connection-profiles", map[string]any{"name": "firewall", "adapter": "fortios", "host": "10.87.2.9", "port": 443, "environment": "lab",
		"pins": []string{s.dev.FactoryPin()}, "token": s.dev.Token})
	if code != 403 || !strings.Contains(out, "for computers with an agent only") {
		t.Fatalf("connection into an agent network: %d %s", code, out)
	}

	// Connections belong to one tenant only. A narrower or wider range too.
	s.assign("beta", network(lan, "production", true))
	for _, p := range []string{lan, "10.87.2.128/25", "10.87.0.0/16"} {
		s.refused(gammaID, 409, "another tenant already connects to addresses in "+p, network(p, "lab", true))
	}
	s.poll(two, 204)
	if got := s.openAlert(gammaID); got != "" {
		t.Fatalf("the other tenant noticed the change: %q", got)
	}

	// Suspending one leaves the other alone, and its range stays taken.
	admin := s.enter("alpha")
	admin.must(t, 200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": "active", "state": "suspended"})
	s.a.TenantsPass(s.ctx) // ends the suspension
	s.a.TenantsPass(s.ctx) // closes the database
	s.poll(one, 401)
	s.poll(two, 204)
	s.refused(gammaID, 409, "another tenant already connects", network(lan, "lab", true))
	cellEnroll(t, s.world, cellDouble(t, s.world, "new.example.test", address), "", 403)
	// A suspended tenant takes a change when it opens again.
	review := admin.must(t, 200, "POST", networksReviewURL, s.base(assignment("beta", nil)))
	if review["unchecked"] != true {
		t.Fatalf("a closed tenant was read: %v", review)
	}
	s.assign("beta")
	admin.must(t, 200, "POST", tenantStateURL, map[string]string{"id": "beta", "previousState": "suspended", "state": "active"})
	s.restart()
	s.poll(one, 403)
	s.poll(two, 204)
	if n := s.count(s.cell("beta"), `SELECT count(*) FROM audit_log WHERE action='tenant.networks_changed'`); n != 3 {
		t.Fatalf("the reopened tenant has %d entries", n)
	}
	s.assign(gammaID, network(lan, "lab", true))

	// A deleted tenant frees its range and can never use it again.
	q := s.a.Platform.DB.SQL()
	cellOK(t, store.ChangeTenantState(s.ctx, q, gammaID, "active", "suspended", s.clk.Now()))
	cellOK(t, store.ChangeTenantState(s.ctx, q, gammaID, "suspended", "deleting", s.clk.Now()))
	_, err := q.ExecContext(s.ctx, `DELETE FROM sessions WHERE active_tenant_id=?`, gammaID)
	cellOK(t, err)
	s.refused(gammaID, 409, "being deleted", network(lan, "lab", false))
	cellOK(t, s.a.Platform.DB.Tx(s.ctx, func(tx *sql.Tx) error {
		return store.TombstoneTenant(s.ctx, tx, gammaID, s.clk.Now().Add(31*24*time.Hour))
	}))
	s.poll(two, 401)
	s.refused(gammaID, 409, "being deleted", network(lan, "lab", false))
	s.assign("beta", network(lan, "production", true))
	s.poll(one, 204)
}

// The first tenant has no assigned networks: what it uses decides.
func TestTenantNetworksAgainstTheFirstTenant(t *testing.T) {
	s := newNetworkSite(t)
	s.cfg.LabNetworks = append(s.cfg.LabNetworks, "10.60.0.0/16")
	s.restart()
	q := s.cell("alpha")
	cellOK(t, store.CreateConnectionProfile(s.ctx, q, store.ConnectionProfile{ID: store.NewID("conn"), Name: "core", Adapter: fortios.Type, Host: "10.60.1.9", Port: 443, Environment: "lab", Created: s.clk.Now()}))
	s.refused("beta", 409, "another tenant already connects to addresses in 10.60.1.0/24", network("10.60.1.0/24", "lab", true))
	s.assign("beta", network("10.60.1.0/24", "lab", false))
	s.assign("beta", network("10.60.2.0/24", "lab", true))
	s.refused("alpha", 409, "uses the addresses of the installation", network("10.60.3.0/24", "lab", true))

	profile := func(host string) map[string]any {
		return map[string]any{"name": "device " + host, "adapter": "fortios", "host": host, "port": 443, "environment": "lab", "pins": []string{s.dev.FactoryPin()}, "token": s.dev.Token}
	}
	alpha := s.enter("alpha")
	if code, out := alpha.status(t, "POST", "/api/v1/connection-profiles", profile("10.60.2.9")); code != 403 || !strings.Contains(out, "is not available to this tenant") || strings.Contains(out, "another") || strings.Contains(out, "beta") {
		t.Fatalf("the first tenant reaches a network of another: %d %s", code, out)
	}
	if code, out := s.enter("beta").status(t, "POST", "/api/v1/connection-profiles", profile("10.60.2.9")); code != 201 {
		t.Fatalf("the tenant cannot use its network: %d %s", code, out)
	}
	// The address check of the first tenant says no more than that.
	code, out := alpha.status(t, "POST", "/api/v1/settings/device-addresses/check", map[string]any{"environment": "lab", "host": "10.60.2.9"})
	if code != 200 || !strings.Contains(out, "This network is not available to this tenant") || strings.Contains(out, "another tenant") || strings.Contains(out, "assigned to") {
		t.Fatalf("the check tells who has the network: %d %s", code, out)
	}
	alpha.must(t, 201, "POST", "/api/v1/connection-profiles", profile("10.60.3.9"))
	s.restart()
	if code, _ := s.enter("alpha").status(t, "POST", "/api/v1/connection-profiles", profile("10.60.2.10")); code != 403 {
		t.Fatalf("after a restart: %d", code)
	}
}

// A host without a code reaches the one tenant that has its network.
func TestTenantHostAdoption(t *testing.T) {
	s := newNetworkSite(t)
	s.assign("beta", network("10.87.2.0/24", "lab", false))
	d := cellDouble(t, s.world, "adopted.example.test", "10.87.2.30")
	cellEnroll(t, s.world, cellDouble(t, s.world, "stranger.example.test", "10.87.3.30"), "", 403)
	cellEnroll(t, s.world, d, "", 202)
	if n := s.count(s.cell("alpha"), `SELECT count(*) FROM worker_hosts`); n != 0 {
		t.Fatal("the first tenant sees the request")
	}
	beta := s.enter("beta")
	cellActivate(t, s.world, beta, d, "lab")
	s.poll(d, 204)
	// A direct request to the wrong tenant is refused there as well.
	other := cellDouble(t, s.world, "direct.example.test", "10.87.2.31")
	csrBody := map[string]any{"hostname": other.Name, "receipt": other.Receipt, "adoption": true, "csr": []byte{}}
	agentCall(t, s.a.API.SessionCell(s.ctx, "alpha"), other, "enrol", csrBody, nil, 401)

	// A request that waits for confirmation while a second tenant gets the
	// same network belongs to nobody any more.
	waiting := cellDouble(t, s.world, "waiting.example.test", "10.87.2.33")
	cellEnroll(t, s.world, waiting, "", 202)
	gamma := s.create("Gamma", network("10.87.2.0/24", "lab", false))
	confirm := map[string]string{"fingerprint": waiting.Fingerprint(), "environment": "lab"}
	code, out := s.enter("beta").status(t, "POST", "/api/v1/hosts/"+waiting.ID+"/confirm", confirm)
	if code != 409 || !strings.Contains(out, "enroll the host with a code") || strings.Contains(strings.ToLower(out), "tenant") || strings.Contains(out, "Gamma") {
		t.Fatalf("confirmed a host whose network two tenants have: %d %s", code, out)
	}
	s.assign(gamma)
	cellActivate(t, s.world, s.enter("beta"), waiting, "lab")

	s.cfg.DisableWorkerAdoption = true
	s.restart()
	cellEnroll(t, s.world, cellDouble(t, s.world, "late.example.test", "10.87.2.32"), "", 403)
	s.poll(d, 204)
}

func TestTenantNetworkRolesAndInput(t *testing.T) {
	s := newNetworkSite(t)
	q := s.a.Platform.DB.SQL()
	owner, err := store.GetUserByName(s.ctx, q, "admin")
	cellOK(t, err)
	u, err := s.a.Auth.CreateUser(s.ctx, owner.ID, "beta-admin", vault.SecretString(userPassword), authz.Admin)
	cellOK(t, err)
	cellOK(t, store.CreateTenantMember(s.ctx, q, store.TenantMember{UserID: u.ID, Target: "beta", Role: "admin", Created: s.clk.Now()}))
	_, err = q.ExecContext(s.ctx, `DELETE FROM tenant_members WHERE user_id=? AND target<>'beta'`, u.ID)
	cellOK(t, err)
	member := (cellClient{handler: s.a.API.Handler()}).enter(t, "/api/v1/session", map[string]string{"username": "beta-admin", "password": userPassword})
	for _, path := range []string{networksURL, networksReviewURL} {
		in := assignment("beta", nil, network("10.87.2.0/24", "lab", true))
		if path == networksURL {
			in["revision"] = "x"
		} else {
			in["assignmentRevision"] = "x"
		}
		member.must(t, 403, "POST", path, in)
	}
	for words, in := range map[string]map[string]any{
		"network 1:":                     assignment("beta", nil, network("203.0.113.0/24", "lab", true)),
		"overlap":                        assignment("beta", nil, network("10.87.0.0/16", "lab", true), network("10.87.2.0/24", "production", true)),
		"choose an environment":          assignment("beta", nil, network("10.87.0.0/16", "", true)),
		"must be inside a network":       assignment("beta", []string{"10.88.0.53"}, network("10.87.0.0/16", "lab", true)),
		"DNS server 1 is not an IP addr": assignment("beta", []string{"dns.example.test"}, network("10.87.0.0/16", "lab", true)),
	} {
		if code, out := s.enter("alpha").status(t, "POST", networksReviewURL, s.base(in)); code != 400 || !strings.Contains(out, words) {
			t.Errorf("%q: %d %s", words, code, out)
		}
	}
}

type answers map[string]string

func (a answers) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if v, ok := a[host]; ok {
		return []netip.Addr{netip.MustParseAddr(v)}, nil
	}
	return nil, errors.New("no such host")
}

// The server asks the DNS servers of the provider. A tenant must not find out
// through it which names or private addresses exist elsewhere.
func TestTenantCannotReadForeignNames(t *testing.T) {
	s := newNetworkSite(t)
	s.assign("beta", network("10.87.2.0/24", "lab", true), network("10.87.4.0/24", "lab", false))
	svc := s.a.API.SessionCell(s.ctx, "beta").Service
	svc.Guard.Resolver = answers{"inside.example.test": "10.87.2.9", "agents.example.test": "10.87.4.9", "secret.example.test": "10.60.1.9"}
	beta := s.enter("beta")
	check := func(host string) (int, string) {
		return beta.status(t, "POST", "/api/v1/settings/device-addresses/check", map[string]any{"environment": "lab", "host": host})
	}
	code, foreign := check("secret.example.test")
	if missing, out := check("missing.example.test"); code == 200 || code != missing || foreign != out || strings.Contains(foreign, "10.60") {
		t.Fatalf("a foreign name is told apart: %d %s, %d %s", code, foreign, missing, out)
	}
	q := s.cell("beta")
	if n := s.count(q, `SELECT count(*) FROM audit_log WHERE action='device_addresses.check.outcome' AND outcome='failed'`); n != 2 {
		t.Fatalf("%d failed checks in the audit log, want 2", n)
	}
	if code, out := check("inside.example.test"); code != 200 || !strings.Contains(out, "10.87.2.9") {
		t.Fatalf("own name: %d %s", code, out)
	}
	if code, out := check("agents.example.test"); code != 200 || !strings.Contains(out, "for computers with an agent only") {
		t.Fatalf("name in a network for agents: %d %s", code, out)
	}
	profile := func(host string) string {
		code, out := beta.status(t, "POST", "/api/v1/connection-profiles", map[string]any{"name": "x", "adapter": "fortios", "host": host, "port": 443, "environment": "lab",
			"pins": []string{s.dev.FactoryPin()}, "token": s.dev.Token})
		if code < 400 {
			t.Fatalf("connection to %s: %d %s", host, code, out)
		}
		return out
	}
	if a, b := profile("secret.example.test"), profile("missing.example.test"); a != b {
		t.Fatalf("a connection tells a foreign name apart: %s, %s", a, b)
	}

	// A review for the platform counts a name that gives no answer.
	cellOK(t, store.CreateConnectionProfile(s.ctx, q, store.ConnectionProfile{ID: store.NewID("conn"), Name: "one", Adapter: fortios.Type, Host: "inside.example.test", Port: 443, Environment: "lab", Created: s.clk.Now()}))
	cellOK(t, store.CreateConnectionProfile(s.ctx, q, store.ConnectionProfile{ID: store.NewID("conn"), Name: "two", Adapter: fortios.Type, Host: "missing.example.test", Port: 443, Environment: "lab", Created: s.clk.Now()}))
	review := s.enter("alpha").must(t, 200, "POST", networksReviewURL, s.base(assignment("beta", nil)))
	if review["stops"] != "1 target connection" || review["unresolved"] != float64(1) {
		t.Fatalf("review: %v", review)
	}
}

type failingDNS struct{ err error }

func (f failingDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, f.err
}

// The DNS servers belong to the installation. Only its log names them.
func TestTenantNeverSeesDNSServersOfTheInstallation(t *testing.T) {
	s := newNetworkSite(t)
	s.assign("beta", network("10.87.2.0/24", "lab", true))
	guard := s.a.API.SessionCell(s.ctx, "beta").Service.Guard
	guard.Resolver = answers{"gone.example.test": "10.87.2.9"}
	beta := s.enter("beta")
	id := beta.must(t, 201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "gone", "adapter": "fortios", "host": "gone.example.test", "port": 443, "environment": "lab",
		"pins": []string{s.dev.FactoryPin()}, "token": s.dev.Token})["id"].(string)
	for _, said := range []*net.DNSError{
		{Err: "no such host", Name: "gone.example.test", Server: "10.60.0.53:53", IsNotFound: true},
		{Err: "read udp 10.60.0.7:50123->10.60.0.53:53: i/o timeout", Name: "gone.example.test", Server: "10.60.0.53:53", IsTimeout: true},
	} {
		guard.Resolver = failingDNS{said}
		code, out := beta.status(t, "POST", "/api/v1/connection-profiles/"+id+"/test-connection", nil)
		if code != 502 || !strings.Contains(out, "gone.example.test") || strings.Contains(out, "10.60.0.") {
			t.Fatalf("test of the connection: %d %s", code, out)
		}
		if !strings.Contains(s.logs.String(), said.Error()) {
			t.Fatal("the log of the server does not say which DNS server failed")
		}
	}
	for _, table := range []string{"audit_log WHERE detail", "alerts WHERE message"} {
		if n := s.count(s.cell("beta"), `SELECT count(*) FROM `+table+` LIKE '%10.60.0.%'`); n != 0 {
			t.Errorf("%d rows of %s name the DNS server", n, table)
		}
	}
}

// Messages about the whole installation are sent by the platform, which has
// no networks of its own to compare.
func TestTenantNetworksAgainstInstallationAlerts(t *testing.T) {
	s := newNetworkSite(t)
	c := s.enter("alpha")
	channel := func(name, host string) {
		c.must(t, 201, "POST", "/api/v1/installation/notification-channels", map[string]any{"name": name, "kind": "smtp", "settings": map[string]any{
			"host": host, "port": 25, "tls_mode": "starttls", "from": "vernimp@example.test", "to": []string{"ops@example.test"}}})
	}
	channel("Mail", "10.91.0.25")
	s.refused("beta", 409, "the installation itself uses a server in 10.91.0.0/24", network("10.91.0.0/24", "lab", true))
	if review := s.assign("beta", network("10.91.0.0/24", "lab", false), network("10.92.0.0/24", "lab", true)); review["installation"] != float64(0) {
		t.Fatalf("review: %v", review)
	}
	// The address of a webhook is in its stored URL.
	c.must(t, 201, "POST", "/api/v1/installation/notification-channels", map[string]any{"name": "Hook", "kind": "webhook", "settings": map[string]any{}, "secrets": map[string]any{"url": "https://10.94.0.9/alerts"}})
	s.refused("beta", 409, "the installation itself uses a server in 10.94.0.0/24", network("10.94.0.0/24", "lab", true))
	c.must(t, 200, "PUT", "/api/v1/settings/heartbeat", map[string]any{"enabled": true, "intervalMinutes": 5, "failureSuffix": "", "url": "https://10.95.0.9/ping"})
	s.refused("beta", 409, "another tenant already connects to addresses in 10.95.0.0/24", network("10.95.0.0/24", "lab", true))
	s.a.API.SessionCell(s.ctx, "alpha").Service.Guard.Resolver = failingDNS{errors.New("no answer")}
	channel("Relay", "relay.example.test")
	if review := s.assign("beta", network("10.93.0.0/24", "lab", true)); review["installation"] != float64(1) || review["stops"] != "" {
		t.Fatalf("review with a name that gives no answer: %v", review)
	}
}

// The DNS server of a tenant is its own setting and never an inherited one.
func TestTenantValidationServers(t *testing.T) {
	s := newNetworkSite(t)
	s.cfg.ACMEValidationResolvers = []string{"10.60.0.53:53"}
	s.restart()
	servers := func(id string) string {
		return string(mustJSON(t, s.enter(id).must(t, 200, "GET", "/api/v1/settings/issuance", nil)))
	}
	if strings.Contains(servers("beta"), "10.60.0.53") || !strings.Contains(servers("alpha"), "10.60.0.53") {
		t.Fatal("a tenant inherited the DNS server of the installation")
	}
	s.refused("beta", 409, "the installation itself uses a server in 10.60.0.0/24", network("10.60.0.0/24", "lab", true))
	c := s.enter("alpha")
	in := assignment("beta", []string{"10.61.0.53"}, network("10.61.0.0/24", "lab", true))
	in["revision"] = c.must(t, 200, "POST", networksReviewURL, s.base(in))["revision"]
	delete(in, "assignmentRevision")
	c.must(t, 200, "POST", networksURL, in)
	for range 2 {
		if !strings.Contains(servers("beta"), "10.61.0.53:53") || strings.Contains(servers("alpha"), "10.61.0.53") {
			t.Fatal("the assigned DNS server is not in use")
		}
		s.restart()
	}
	s.assign("beta", network("10.61.0.0/24", "lab", true))
	if strings.Contains(servers("beta"), "10.61.0.53") {
		t.Fatal("a removed DNS server stayed in use")
	}
}

// An installation that was converted earlier has devices without a claim.
func TestTenantStartClaimsKnownDevices(t *testing.T) {
	s := newNetworkSite(t)
	known := func(id, name, serial string) {
		cellOK(t, store.CreateConnectionProfile(s.ctx, s.cell(id), store.ConnectionProfile{ID: store.NewID("conn"), Name: name, Adapter: fortios.Type, Host: "192.0.2.9", Port: 443, Environment: "lab",
			DeviceIdentity: fortios.Type + ":" + serial, Created: s.clk.Now()}))
		_, err := s.cell(id).ExecContext(s.ctx, `UPDATE connection_profiles SET device_identity=? WHERE name=?`, fortios.Type+":"+serial, name)
		cellOK(t, err)
	}
	known("alpha", "core", "SN-ALPHA-1")
	claims := func() int { return s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM device_claims`) }
	if claims() != 0 {
		t.Fatal("claimed before the start")
	}
	s.restart()
	claim := func(id, serial string) error {
		return store.ClaimDevice(context.Background(), s.a.Platform.DB, s.a.Platform.Vault, id, fortios.Type, serial, s.clk.Now())
	}
	if claims() != 1 || claim("beta", "SN-ALPHA-1") == nil {
		t.Fatal("another tenant took a device of the first")
	}
	// Both know the device: the claim decides, the tenants stay open and the
	// platform learns it.
	known("beta", "edge", "SN-ALPHA-1")
	s.restart()
	if claims() != 1 || s.a.API.SessionCell(s.ctx, "beta") == nil {
		t.Fatal("a clash closed the tenant or moved the claim")
	}
	if n := s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM alerts WHERE condition=? AND object_id='beta' AND state='open'`, store.ConditionDeviceClaimed); n != 1 {
		t.Fatalf("%d alerts about the clash", n)
	}
}

// A platform database that was changed outside the console cannot widen a
// tenant, and one damaged tenant does not close the others.
func TestTenantDamagedNetworkStaysClosed(t *testing.T) {
	s := newNetworkSite(t)
	s.assign("beta", network("10.87.2.0/24", "lab", true))
	path := filepath.Join(s.dir, "platform.db")
	s.close()
	db, err := store.OpenExisting(s.ctx, path)
	cellOK(t, err)
	_, err = db.SQL().ExecContext(s.ctx, `UPDATE tenant_networks SET prefix='10.87.2.1/24' WHERE purpose='device'`)
	cellOK(t, err)
	cellOK(t, db.Close())
	s.start()
	if s.a.API.SessionCell(s.ctx, "beta") != nil || s.a.API.SessionCell(s.ctx, "alpha") == nil {
		t.Fatal("a damaged network opened its tenant or closed another")
	}

	// The list names the fault and keeps the other tenants.
	gamma := s.create("Gamma")
	listed := func(id string) map[string]any {
		rows := objects(s.enter("alpha").must(t, 200, "GET", "/api/v1/tenants", nil)["tenants"])
		if len(rows) != 3 {
			t.Fatalf("%d tenants listed", len(rows))
		}
		for _, row := range rows {
			if row["id"] == id {
				return row
			}
		}
		return nil
	}
	row := listed("beta")
	if fault, _ := row["networksFault"].(string); !strings.Contains(fault, "damaged") || len(objects(row["networks"])) != 0 || listed(gamma)["networksFault"] != nil {
		t.Fatalf("damaged tenant: %v", row)
	}
	var reason string
	cellOK(t, s.a.Platform.DB.SQL().QueryRowContext(s.ctx, `SELECT message FROM alerts WHERE object_type='tenant' AND object_id='beta' AND state='open'`).Scan(&reason))
	if !strings.Contains(reason, "Assign its networks again") {
		t.Fatalf("alert of the closed tenant: %s", reason)
	}
	// Nobody else gets a network for connections while one is unreadable.
	s.refused(gamma, 409, "are damaged", network("10.88.0.0/24", "lab", true))
	s.assign(gamma, network("10.88.0.0/24", "lab", false))
	// A new assignment replaces the rows, and the tenant opens at the next start.
	if review := s.assign("beta", network("10.87.2.0/24", "lab", true)); review["unchecked"] != true {
		t.Fatalf("review of a closed tenant: %v", review)
	}
	if fault := listed("beta")["networksFault"]; fault != nil {
		t.Fatalf("after the repair: %v", fault)
	}
	if n := s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM audit_log WHERE action='tenant.networks_changed' AND detail LIKE '%"before":["damaged"]%'`); n != 1 {
		t.Fatalf("%d entries about the repair", n)
	}
	s.restart()
	if s.a.API.SessionCell(s.ctx, "beta") == nil {
		t.Fatal("the repaired tenant stayed closed")
	}
}
