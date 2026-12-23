package e2e_test

import (
	"fmt"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/challenge"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	sharedNames   = "/api/v1/installation/shared-names"
	consolePlaces = "/api/v1/installation/console-places/"
)

// listenerSite is an installation with tenants. A test CA asks for HTTP-01
// answers at the listener that all tenants share.
type listenerSite struct {
	*tenantSite
	opt              app.Options
	platform, tenant cellClient
}

func newListenerSite(t *testing.T) *listenerSite {
	t.Helper()
	w, opt := cellWorld(t)
	index := &challenge.Index{}
	web := httptest.NewServer(index)
	t.Cleanup(web.Close)
	at := port(web.Listener)
	w.ca = pebbletest.StartWithPorts(t, at, 1)
	index.HTTPPort, index.Resolver = strconv.Itoa(at), dnsOf{w.ca}
	w.cfg.HTTPValidationListen = net.JoinHostPort("127.0.0.1", index.HTTPPort) // served by web
	w.cfg.AllowedHosts = append(w.cfg.AllowedHosts, consoleName)
	w.cfg.StagingZones = []string{"example.test"}
	opt.Validation, opt.LoopbackForTests = index, true
	s := &listenerSite{tenantSite: &tenantSite{w, t, nil}, opt: opt}
	s.open()
	s.platform = cellLogin(t, s.a.API.Handler())
	s.tenant = s.person("tenant-only", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	return s
}

func (s *listenerSite) open() {
	a, err := app.New(s.ctx, s.world.cfg, s.opt)
	cellOK(s.t, err)
	s.t.Cleanup(func() { _ = a.Close() })
	s.a = a
}

// ask is what every use of the listener asks before it answers for a name.
func (s *listenerSite) ask(tenant, name string) (string, error) {
	s.t.Helper()
	d, err := s.a.API.SessionCell(s.ctx, tenant).Service.DNS.Lookup("http-01")
	cellOK(s.t, err)
	p, err := d.New(vault.Secret{}, dnsprovider.Env{Zones: []string{name}})
	cellOK(s.t, err)
	err = p.(dnsprovider.Listening).Ready(s.ctx, name)
	switch reason, _ := cause.Of(err).Evidence["reason"].(string); {
	case err == nil:
		return "allowed", nil
	case reason == "permission_waiting":
		return "waiting", err
	default:
		return "refused", err
	}
}

func (s *listenerSite) is(want string, names ...string) {
	s.t.Helper()
	for _, name := range names {
		if got, err := s.ask("alpha", name); got != want {
			s.t.Errorf("%s is %s, want %s: %v", name, got, want, err)
		}
	}
}

func (s *listenerSite) decide(want int, decision, tenant, name string, subdomains bool, state string, claims ...string) {
	s.t.Helper()
	s.want(s.platform, want, "PUT", sharedNames, map[string]any{"tenant": tenant, "name": name, "subdomains": subdomains, "state": state, "claims": append([]string{}, claims...), "decision": decision})
}

// listed is the list of the page: state, and who else has the name.
func (s *listenerSite) listed() map[string]string {
	s.t.Helper()
	out := map[string]string{}
	for _, n := range objects(s.platform.must(s.t, 200, "GET", sharedNames, nil)["listenerNames"]) {
		name := n["name"].(string)
		if n["subdomains"] == true {
			name = "*" + name
		}
		text := n["state"].(string)
		for _, c := range objects(n["claims"]) {
			text += " " + c["id"].(string)
		}
		out[name] = text
	}
	return out
}

func (s *listenerSite) alerts() int {
	return s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM alerts WHERE state='open' AND condition='listener_names_waiting'`)
}

// The first tenant gets answers under the shared names of the server only for
// what a platform administrator allowed: a name, or a domain. The question is
// asked at every use.
func TestTenantListenerNames(t *testing.T) {
	s := newListenerSite(t)
	s.tenant.must(t, 201, "POST", "/api/v1/dns-profiles", map[string]any{"name": "web", "provider": "http-01", "zones": []string{"www.example.test"}, "credential": map[string]any{}})
	if s.listed()["www.example.test"] != "waiting" || s.alerts() != 1 {
		t.Error("the profile was saved without a question about its name")
	}
	s.decide(200, "allow", "alpha", "www.example.test", false, "waiting")
	if s.alerts() != 0 {
		t.Error("an alert is open although no name waits")
	}
	// Whoever has a name, the answer is the same.
	other := s.person("other", map[string]authz.Role{"beta": authz.Admin}, "beta")
	ca := id(s.world, other.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": "Own issuer", "environment": "lab"}))
	other.must(t, 201, "POST", "/api/v1/certificates", map[string]any{"name": "Shop", "names": []string{"shop.other.test"}, "caProfileId": ca, "environment": "lab", "keyPolicy": "ecdsa-p256"})
	said := map[string]bool{}
	for _, name := range []string{consoleName, strings.ToUpper(consoleName) + ".", "shop.other.test", "nobody.example.test"} {
		state, err := s.ask("alpha", name)
		if state != "waiting" {
			t.Errorf("%s is %s", name, state)
			continue
		}
		said[err.Error()] = true
	}
	if len(said) != 1 {
		t.Errorf("the answers tell the names apart: %v", said)
	}
	if state, _ := s.ask("beta", "shop.other.test"); state != "refused" {
		t.Error("the second tenant uses the listeners")
	}
	if s.alerts() != 1 {
		t.Error("no alert names the waiting names")
	}
	if n := s.count(s.cell("alpha"), `SELECT count(*) FROM alerts WHERE condition='listener_names_waiting'`); n != 0 {
		t.Error("the tenant has the alert of the platform")
	}
	s.want(s.tenant, 403, "GET", sharedNames, nil)
	s.want(s.tenant, 403, "PUT", sharedNames, map[string]any{"tenant": "alpha", "name": consoleName, "state": "waiting", "claims": []string{"console"}, "decision": "allow"})
	if got := s.listed(); len(got) != 4 || got[consoleName] != "waiting console" || got["shop.other.test"] != "waiting" {
		t.Errorf("the list: %v", got)
	}

	// A domain once, and the names below it pass. It is never a public suffix.
	for _, name := range []string{"test", "co.uk", "192.0.2.1", "exa mple.test", ""} {
		s.decide(400, "allow", "alpha", name, true, "")
	}
	s.decide(200, "allow", "alpha", "Example.test.", true, "")
	s.is("allowed", "nobody.example.test", "deep.www.example.test", "example.test")
	s.is("waiting", "badexample.test", consoleName)
	if got := s.listed(); got["*example.test"] != "allowed" || got["nobody.example.test"] != "" {
		t.Errorf("the domain does not answer the names below it: %v", got)
	}

	// A name of the console is allowed only by somebody who knows that it is one.
	s.decide(409, "allow", "alpha", consoleName, false, "waiting")
	s.decide(200, "allow", "alpha", consoleName, false, "waiting", "console")
	s.decide(409, "refuse", "alpha", consoleName, false, "waiting", "console")
	s.is("allowed", consoleName)
	s.decide(200, "refuse", "alpha", "shop.other.test", false, "waiting")
	s.is("refused", "shop.other.test")
	s.decide(200, "refuse", "alpha", "badexample.test", false, "waiting")
	if s.alerts() != 0 {
		t.Error("the alert outlives the last waiting name")
	}
	if n := s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM audit_log WHERE action='listener_name.allowed' AND object_id=? AND actor=? AND json_extract(detail,'$.claims[0]')='console'`, consoleName, s.userID("admin")); n != 1 {
		t.Errorf("the platform's history has %d entries of the decision", n)
	}

	// A permission does not cover what belongs to another tenant or to the
	// console by now.
	s.is("allowed", "later.example.test", "own.example.test")
	s.decide(409, "allow", "beta", "later.example.test", true, "")
	s.decide(200, "allow", "beta", "later.example.test", true, "", "tenant:alpha")
	s.decide(200, "allow", "alpha", "single.example.test", false, "")
	s.decide(200, "allow", "beta", "single.example.test", false, "", "tenant:alpha")
	s.is("waiting", "later.example.test", "www.later.example.test", "single.example.test")
	s.is("allowed", "own.example.test")
	if got := s.listed(); got["www.later.example.test"] != "waiting tenant:beta" || got["*example.test"] != "allowed tenant:beta" {
		t.Errorf("the list does not name the other tenant: %v", got)
	}
	s.decide(200, "allow", "alpha", "www.later.example.test", false, "waiting", "tenant:beta")
	s.is("allowed", "www.later.example.test")
	s.decide(200, "remove", "beta", "later.example.test", true, "allowed")
	s.is("allowed", "later.example.test")

	cellOK(t, s.a.Close())
	s.world.cfg.AllowedHosts = append(s.world.cfg.AllowedHosts, "own.example.test")
	s.open()
	s.platform = cellLogin(t, s.a.API.Handler())
	s.is("waiting", "own.example.test")
	s.is("allowed", "next.example.test", consoleName)

	s.decide(200, "remove", "alpha", "example.test", true, "allowed")
	s.is("waiting", "next.example.test")
}

// The job that needs a waiting name waits with it, before the CA has an order.
// The decision continues or ends that job. Nobody starts it again.
func TestTenantListenerNameJobs(t *testing.T) {
	s := newListenerSite(t)
	for _, name := range []string{"www.example.test", "api.example.test", "old.example.test"} {
		s.ca.SetAddresses(name, "127.0.0.1")
	}
	caID := id(s.world, s.tenant.must(t, 201, "POST", "/api/v1/ca-profiles", s.caBody("test ca", nil)))
	svc := s.a.API.SessionCell(s.ctx, "alpha").Service
	order := func(names ...string) string {
		t.Helper()
		web := id(s.world, s.tenant.must(t, 201, "POST", "/api/v1/dns-profiles", map[string]any{"name": "web " + names[0], "provider": "http-01", "zones": names, "credential": map[string]any{}}))
		cert := id(s.world, s.tenant.must(t, 201, "POST", "/api/v1/certificates", map[string]any{"name": names[0], "names": names, "caProfileId": caID, "dnsProfileIds": []string{web}, "environment": "staging", "keyPolicy": "ecdsa-p256"}))
		return s.tenant.must(t, 202, "POST", "/api/v1/certificates/"+cert+"/issue", nil)["jobId"].(string)
	}
	until := func(job string, limit int, done func(engine.Job) bool) engine.Job {
		t.Helper()
		var j engine.Job
		for range limit {
			_, err := svc.Engine.Tick(s.ctx)
			cellOK(t, err)
			svc.Engine.Wait()
			j, err = svc.Engine.Job(s.ctx, job)
			cellOK(t, err)
			if done(j) {
				return j
			}
			s.clk.Advance(5 * time.Second)
		}
		t.Fatalf("the job is %s: %s", j.State, j.LastError)
		return j
	}
	job, refused := order("www.example.test", "api.example.test"), order("old.example.test")
	for _, id := range []string{job, refused} {
		j := until(id, 5, func(j engine.Job) bool { return j.CauseCode == cause.NameUnreachable })
		if j.State != engine.JobQueued || !strings.Contains(j.LastError, "platform administrator has to allow") {
			t.Errorf("the job does not wait with the reason: %s %s", j.State, j.LastError)
		}
	}
	// Hours later (the sessions are over) it still waits, with both of its names in the list.
	s.clk.Advance(10 * time.Hour)
	s.platform = cellLogin(t, s.a.API.Handler())
	until(job, 5, func(j engine.Job) bool { return j.State == engine.JobQueued })
	if got := fmt.Sprint(s.listed()); got != "map[api.example.test:waiting old.example.test:waiting www.example.test:waiting]" {
		t.Error(got)
	}
	if n := s.ca.Requests(pebbletest.PathNewOrder); n != 0 {
		t.Errorf("the CA has %d orders for names that wait", n)
	}

	s.decide(200, "refuse", "alpha", "old.example.test", false, "waiting")
	s.decide(200, "allow", "alpha", "example.test", true, "")
	until(job, 60, func(j engine.Job) bool { return j.State == engine.JobSucceeded })
	if j := until(refused, 5, func(j engine.Job) bool { return j.State == engine.JobFailed }); !strings.Contains(j.LastError, "platform administrator refused") {
		t.Errorf("the job ended without the reason: %s", j.LastError)
	}
	if n := s.count(s.cell("alpha"), `SELECT count(*) FROM jobs WHERE kind='issue'`); n != 2 || s.ca.Requests(pebbletest.PathNewOrder) != 1 {
		t.Errorf("%d jobs, %d orders", n, s.ca.Requests(pebbletest.PathNewOrder))
	}
	if n := s.count(s.cell("alpha"), `SELECT count(*) FROM versions`); n != 1 {
		t.Errorf("%d versions", n)
	}
	// After the update names in use stay allowed, each by itself.
	db := s.a.Platform.DB.SQL()
	for _, q := range []string{`DELETE FROM listener_names`, `DELETE FROM shared_console_adoption`} {
		_, err := db.Exec(q)
		cellOK(t, err)
	}
	cellOK(t, s.a.Close())
	s.open()
	s.platform = cellLogin(t, s.a.API.Handler())
	s.is("allowed", "www.example.test", "api.example.test")
	s.is("waiting", "new.example.test")
	if n := s.count(s.a.Platform.DB.SQL(), `SELECT count(*) FROM listener_names WHERE decided_by='system:upgrade' AND state=?`, store.ListenerNameAllowed); n != 2 {
		t.Errorf("%d names were taken over", n)
	}
}
