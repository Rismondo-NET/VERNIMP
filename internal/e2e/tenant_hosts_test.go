package e2e_test

import (
	"archive/zip"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
)

// tenantHosts is a tenant installation whose first tenant has an agent on a
// real TLS connection to the worker listener.
func tenantHosts(t *testing.T) (*tenantSite, *httptest.Server) {
	t.Helper()
	w, opt := cellWorld(t)
	w.cfg.WorkerListen = "127.0.0.1:0"
	w.cfg.LabNetworks, w.cfg.DeviceAllowCIDRs = []string{"127.0.0.1/32"}, []string{"127.0.0.2/32"}
	opt.LoopbackForTests = true
	opt.Adapters, opt.WorkerAdapter = adapters.NewRegistry(hostagent.New()), hostagent.Type
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	w.app = a // closed with the world
	return &tenantSite{w, t, a}, workerServer(t, w)
}

func (s *tenantSite) host(c cellClient, server *httptest.Server, name, environment string) *workerdouble.Double {
	s.t.Helper()
	address := map[string]string{"lab": "127.0.0.1", "production": "127.0.0.2"}[environment]
	code := c.must(s.t, 201, "POST", "/api/v1/hosts/enrolments", map[string]string{"hostname": name, "address": address, "environment": environment})["code"].(string)
	d, err := workerdouble.New(server.URL, name, s.a.CA.Certificate(), s.clk.Now)
	cellOK(s.t, err)
	d.Source, d.PayloadVersion = address, "1.1.35"
	status, err := d.Enrol(s.ctx, code)
	wantWorkerStatus(s.t, 202, status, err)
	if environment == "production" {
		s.allow(c, approval.ActionConfirmWorker, [2]string{"worker_host", d.ID})
	}
	c.must(s.t, 200, "POST", "/api/v1/hosts/"+d.ID+"/confirm", map[string]string{"fingerprint": d.Fingerprint()})
	status, err = d.Claim(s.ctx)
	wantWorkerStatus(s.t, 200, status, err)
	_, status, err = d.Poll(s.ctx)
	wantWorkerStatus(s.t, 204, status, err)
	return d
}

// allow gives a single-use approval the way the console does.
func (s *tenantSite) allow(c cellClient, action string, objects ...[2]string) {
	s.t.Helper()
	refs := []map[string]string{}
	for _, o := range objects {
		refs = append(refs, map[string]string{"type": o[0], "id": o[1]})
	}
	c.must(s.t, 201, "POST", tenantApprovals, map[string]any{"kind": "single_use", "action": action, "objects": refs, "reason": "test", "password": adminPassword})
}

func TestTenantAgentDelivers(t *testing.T) {
	s, server := tenantHosts(t)
	alpha := cellLogin(t, s.a.API.Handler())
	d := s.host(alpha, server, "agent.lab.example.test", "lab")
	path := "/api/v1/hosts/" + d.ID
	conn, _ := alpha.must(t, 200, "GET", path, nil)["connection_profile_id"].(string)

	if code, body := alpha.status(t, "PUT", path+"/display-name", map[string]string{"name": "Gateway", "currentName": ""}); code != 204 {
		t.Fatalf("rename: %d %s", code, body)
	}
	alpha.must(t, 409, "PUT", path+"/display-name", map[string]string{"name": "Gateway", "currentName": ""})
	alpha.must(t, 202, "POST", path+"/inspect", nil)
	if n := s.count(s.cell("alpha"), `SELECT count(*) FROM audit_log WHERE action='worker.renamed' AND object_id=?`, d.ID); n != 1 {
		t.Fatalf("rename recorded %d times in the tenant", n)
	}
	alpha.must(t, 200, "POST", path+"/mode", map[string]string{"mode": "deliver"})
	alpha.must(t, 409, "POST", path+"/pkcs12-passwords", map[string]string{"password": "invented"}) // Linux hosts only

	// Pair a certificate with the host and deliver it.
	binding := adapters.Binding{Kind: "rdgw", Params: map[string]string{}}
	old, err := s.a.CA.IssueServer([]string{"127.0.0.1"}, s.clk.Now(), 30*24*time.Hour)
	cellOK(t, err)
	pair, err := tls.X509KeyPair(old.CertPEM, old.Key.Reveal())
	old.Key.Zero()
	cellOK(t, err)
	d.Seed(binding, pair)
	listener, err := d.TLSListener()
	cellOK(t, err)
	defer listener.Close()
	_, raw, err := net.SplitHostPort(listener.Listener.Addr().String())
	cellOK(t, err)
	port, err := strconv.Atoi(raw)
	cellOK(t, err)
	create := func(path string, body map[string]any) string {
		t.Helper()
		return id(s.world, alpha.must(t, 201, "POST", "/api/v1/"+path, body))
	}
	ca := create("ca-profiles", s.caBody("agent CA", nil))
	dns := create("dns-profiles", map[string]any{"name": "agent DNS", "provider": "challtestsrv", "environment": "lab", "zones": []string{"example.test"}, "allowLoopback": true,
		"credential": map[string]any{"management_url": s.ca.ManagementURL, "dns_address": s.ca.DNSAddress}})
	cert := create("certificates", map[string]any{"name": "agent certificate", "names": []string{"agent.lab.example.test"}, "caProfileId": ca, "dnsProfileId": dns, "environment": "lab", "keyPolicy": "ecdsa-p256"})
	consumer := create("consumers", map[string]any{"name": "agent target", "adapter": hostagent.Type, "connectionProfileId": conn, "environment": "lab"})
	body := map[string]any{"certificateId": cert, "kind": binding.Kind, "params": binding.Params, "endpoints": []map[string]any{{"host": d.Source, "port": port, "sni": "agent.lab.example.test"}}}
	alpha.must(t, 403, "POST", "/api/v1/consumers/"+consumer+"/bindings", body)
	ref := approval.PairRef(binding.Kind, binding.Params)
	s.allow(alpha, approval.ActionPair, [2]string{"certificate", cert}, [2]string{"consumer", consumer}, [2]string{ref.Type, ref.ID}, [2]string{"worker_host", d.ID})
	create("consumers/"+consumer+"/bindings", body)
	alpha.must(t, 202, "POST", "/api/v1/certificates/"+cert+"/issue", nil)
	svc := s.a.API.SessionCell(s.ctx, "alpha").Service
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
	if state != "succeeded" || d.Writes["import_pfx"] != 1 || d.Writes["bind"] != 1 {
		t.Fatalf("delivery through the tenant's agent: %q, writes %v", state, d.Writes)
	}
}

func TestTenantHostRoutesBoundary(t *testing.T) {
	s, server := tenantHosts(t)
	alpha := cellLogin(t, s.a.API.Handler())
	d := s.host(alpha, server, "prod.example.test", "production")
	path := "/api/v1/hosts/" + d.ID
	deliver := map[string]string{"mode": "deliver"}

	// Production needs an approval of this tenant that names the host.
	alpha.must(t, 403, "POST", path+"/mode", deliver)
	beta := s.person("beta-admin", map[string]authz.Role{"beta": authz.Admin}, "beta")
	if code, _ := beta.status(t, "POST", tenantApprovals, map[string]any{"kind": "single_use", "action": approval.ActionEnableWorkerDelivery, "reason": "test",
		"objects": []map[string]string{{"type": "worker_host", "id": d.ID}}, "password": adminPassword}); code < 400 {
		t.Fatal("approved another tenant's host")
	}
	alpha.must(t, 403, "POST", path+"/mode", deliver)

	operator := s.person("operator", map[string]authz.Role{"alpha": authz.Operator}, "alpha")
	viewer := s.person("viewer", map[string]authz.Role{"alpha": authz.Viewer}, "alpha")
	noCSRF := alpha
	noCSRF.csrf = ""
	for _, tc := range []struct {
		method, route    string
		body             any
		operator, viewer int
	}{
		{"POST", "/mode", deliver, 403, 403},
		{"POST", "/mode", map[string]string{"mode": "inspect"}, 200, 403},
		{"POST", "/inspect", nil, 202, 403},
		{"POST", "/windows-roles", map[string]string{"roles": "ldaps", "previous": "", "report": ""}, 403, 403},
		{"POST", "/pkcs12-passwords", map[string]string{"password": "invented"}, 403, 403},
		{"PUT", "/display-name", map[string]string{"name": "Other", "currentName": ""}, 403, 403},
		{"PUT", "/certificates-elsewhere", map[string]any{"elsewhere": true}, 403, 403},
	} {
		noCSRF.must(t, 403, tc.method, path+tc.route, tc.body)
		viewer.must(t, tc.viewer, tc.method, path+tc.route, tc.body)
		operator.must(t, tc.operator, tc.method, path+tc.route, tc.body)
		code, foreign := beta.status(t, tc.method, path+tc.route, tc.body)
		none, unknown := beta.status(t, tc.method, "/api/v1/hosts/"+store.NewID("wkr")+tc.route, tc.body)
		if code != none || foreign != unknown || code < 400 || strings.Contains(foreign, d.ID) {
			t.Fatalf("%s: another tenant's host answers %d %s, an unknown one %d %s", tc.route, code, foreign, none, unknown)
		}
	}
	s.allow(alpha, approval.ActionEnableWorkerDelivery, [2]string{"worker_host", d.ID})
	alpha.must(t, 200, "POST", path+"/mode", deliver)
	alpha.must(t, 200, "POST", path+"/mode", map[string]string{"mode": "inspect"})
	alpha.must(t, 403, "POST", path+"/mode", deliver) // the approval was for one switch
	if n := s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM audit_log WHERE object_id=?`, d.ID); n != 0 {
		t.Fatalf("%d entries about a tenant's host in the installation's history", n)
	}
}

// Hosts and enrollment codes are deleted for good by the administrators of
// their tenant. What the platform still indexes for them leads nowhere.
func TestTenantHostDeletion(t *testing.T) {
	s, server := tenantHosts(t)
	alpha := cellLogin(t, s.a.API.Handler())
	d := s.host(alpha, server, "old.example.test", "lab")
	host := "/api/v1/hosts/" + d.ID
	operator := s.person("operator", map[string]authz.Role{"alpha": authz.Operator}, "alpha")
	beta := s.person("beta-admin", map[string]authz.Role{"beta": authz.Admin}, "beta")
	cell, platform := s.cell("alpha"), s.a.Platform.DB.SQL()
	refused := func(method, path string) {
		t.Helper()
		noCSRF := alpha
		noCSRF.csrf = ""
		s.want(noCSRF, 403, method, path, nil)
		s.want(operator, 403, method, path, nil)
		s.want(beta, 404, method, path, nil)
	}

	s.want(alpha, 409, "POST", host+"/delete", nil) // still active
	s.want(alpha, 204, "POST", host+"/revoke", map[string]string{"typedName": "old.example.test"})
	refused("POST", host+"/delete")
	if s.count(cell, `SELECT count(*) FROM worker_hosts WHERE id=? AND deleted_ms IS NULL`, d.ID) != 1 {
		t.Fatal("a refused request deleted the host")
	}
	s.want(alpha, 204, "POST", host+"/delete", nil)
	s.want(alpha, 404, "GET", host, nil)
	s.want(alpha, 404, "POST", host+"/delete", nil)
	if _, status, _ := d.Poll(s.ctx); status != 401 {
		t.Fatalf("a deleted host polls: %d", status)
	}

	code := alpha.must(t, 201, "POST", "/api/v1/hosts/enrollment-codes", map[string]string{"name": "batch", "environment": "lab"})
	record := "/api/v1/hosts/enrollment-codes/" + code["id"].(string) + "/record"
	refused("DELETE", record)
	s.want(alpha, 204, "DELETE", record, nil)
	s.want(alpha, 404, "DELETE", record, nil)
	late, err := workerdouble.New(server.URL, "late.example.test", s.a.CA.Certificate(), s.clk.Now)
	cellOK(t, err)
	late.Source = "127.0.0.1"
	if status, _ := late.Enrol(s.ctx, code["code"].(string)); status != 401 {
		t.Fatalf("a deleted code enrolls: %d", status)
	}
	for _, action := range []string{"worker.deleted", "worker.bulk_code_deleted"} {
		const query = `SELECT count(*) FROM audit_log WHERE action=?`
		if s.count(cell, query, action) != 1 || s.count(s.cell("beta"), query, action) != 0 || s.count(platform, query, action) != 0 {
			t.Errorf("%s is not in the journal of its tenant alone", action)
		}
	}
	if code, _ := alpha.status(t, "GET", "/api/v1/audit/verify", nil); code != 200 {
		t.Errorf("audit log: %d", code)
	}
}

func TestTenantAgentPackage(t *testing.T) {
	s, _ := tenantHosts(t)
	fixture := newWorldWith(t, worldOptions{workers: true, noDev: true})
	binary, _ := installAgentReleaseFixture(t, fixture)
	for _, tenant := range []string{"alpha", "beta"} {
		s.a.API.SessionCell(s.ctx, tenant).Service.Workers.AgentReleases = fixture.app.Service.Workers.AgentReleases
	}
	const path = "/api/v1/agent-packages/windows-amd64"
	for _, tenant := range []string{"alpha", "beta"} {
		admin := s.person("admin-"+tenant, map[string]authz.Role{tenant: authz.Admin}, tenant)
		r := admin.request(t, "GET", path, nil)
		z, err := zip.NewReader(bytes.NewReader(r.Body.Bytes()), int64(r.Body.Len()))
		if r.Code != 200 || err != nil {
			t.Fatalf("%s: %d %v", tenant, r.Code, err)
		}
		f, err := z.Open("vernimp-agent.exe")
		cellOK(t, err)
		var got bytes.Buffer
		_, err = got.ReadFrom(f)
		cellOK(t, err)
		if !bytes.Equal(got.Bytes(), binary) {
			t.Fatal("another release")
		}
		var view struct {
			Packages []struct{ Platform string } `json:"agent_packages"`
		}
		cellOK(t, json.Unmarshal(admin.request(t, "GET", "/api/v1/hosts", nil).Body.Bytes(), &view))
		if len(view.Packages) != 1 {
			t.Fatalf("%s: Hosts offers %d packages", tenant, len(view.Packages))
		}
		otherTab := admin
		otherTab.tab = "other"
		otherTab.must(t, 409, "GET", path, nil)
	}
	s.person("package-operator", map[string]authz.Role{"alpha": authz.Operator}, "alpha").must(t, 403, "GET", path, nil)
	(cellClient{handler: s.a.API.Handler()}).must(t, 401, "GET", path, nil)
}
