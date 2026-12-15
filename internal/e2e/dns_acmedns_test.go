package e2e_test

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/acmedns"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmednsdouble"
)

// The acme-dns provider, end to end: the operator made one CNAME,
//
//	_acme-challenge.ad.example.test  CNAME  <account>.auth.example.net
//
// and VERNIMP updates the TXT value on that acme-dns account. Pebble follows the
// CNAME in the lab DNS server and reads the values the account serves.

const adZone = "ad.example.test"

type adWorld struct {
	*world
	d       *acmednsdouble.Double
	acc     acmednsdouble.Account
	profile string
}

// cname is what the operator has to create.
func (a *adWorld) cname() string {
	return "_acme-challenge." + adZone + " CNAME " + a.acc.FullDomain
}

// adWorldWith builds the world; withCNAME says whether the operator created the
// record, in the lab DNS server Pebble and the resolver of the system ask.
func adWorldWith(t *testing.T, withCNAME bool, password func(acmednsdouble.Account) string) *adWorld {
	t.Helper()
	w := dnsWorldWith(t, worldOptions{loopback: true, stagingZones: []string{"example.test"}})
	d := acmednsdouble.Start(t, "auth.example.net")
	a := &adWorld{world: w, d: d, acc: d.Register()}
	// What acme-dns serves is what Pebble sees at the account's full domain.
	d.OnChange(func(full string, values []string) {
		w.ca.ClearTXT(full)
		for _, v := range values {
			w.ca.SetTXT(full, v)
		}
	})
	if withCNAME {
		w.ca.AddCNAME("_acme-challenge."+adZone, a.acc.FullDomain)
	}
	// The system follows CNAMEs through the lab DNS server.
	w.cfg.DNSResolvers = []string{w.ca.DNSAddress}
	w.restart()
	shown := a.acc
	shown.Password = password(a.acc)
	a.profile = id(w, w.admin().must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": "acme-dns", "provider": acmedns.ID,
		"zones": []string{adZone}, "credential": map[string]any{"server": d.URL, "dns_address": d.DNSAddr,
			"accounts": map[string]acmednsdouble.Account{adZone: shown}}}))
	w.expect(w.dnsProfile(a.profile), "environment", "staging")
	return a
}

func acmednsWorld(t *testing.T) *adWorld {
	t.Helper()
	return adWorldWith(t, true, func(a acmednsdouble.Account) string { return a.Password })
}

func TestAcmeDNSIssuesABaseNameAndItsWildcardThroughOneAccount(t *testing.T) {
	a := acmednsWorld(t)
	cert := a.mustCert("acme-dns cert", []string{adZone, "*." + adZone}, a.profile)
	plan := a.admin().must(200, "GET", "/api/v1/certificates/"+cert+"/dns-plan", nil)
	a.expect(plan, "cnamesChecked", true)
	d := objects(plan["domains"])
	if len(d) != 1 || d[0]["viaCname"] != true || d[0]["challenge"] != "_acme-challenge."+adZone || d[0]["record"] != a.acc.FullDomain || d[0]["profileId"] != a.profile {
		t.Fatalf("plan %v", plan["domains"])
	}
	a.issued()
	// The base name and the wildcard each needed a value at the one name; the
	// account holds two, and both were sent, once each.
	if posted := a.d.Posted(); len(posted) != 2 || posted[0] == posted[1] {
		t.Errorf("updates sent: %v", posted)
	}
	if got := a.d.Values(a.acc.FullDomain); len(got) != 2 {
		t.Errorf("the account serves %v", got)
	}
	// acme-dns cannot remove: the values stay and the records are closed.
	rows := a.records()
	if len(rows) != 2 || rows[0].Name != a.acc.FullDomain+"." || rows[0].Profile != a.profile {
		t.Errorf("records %v", rows)
	}
	a.leaks(a.acc.Password)
}

func TestAcmeDNSWithoutItsCNAMEIsRefusedWithTheRecordToCreate(t *testing.T) {
	a := adWorldWith(t, false, func(a acmednsdouble.Account) string { return a.Password })
	// The system can look: there is no CNAME, and the refusal is the record to make.
	status, out := a.newCert("no cname", []string{adZone, "*." + adZone}, a.profile)
	msg, _ := out["error"].(string)
	want := "create the DNS record " + a.cname()
	if status != 400 || !strings.Contains(msg, want) {
		t.Fatalf("%d %q, want a refusal that says %q", status, msg, want)
	}
	// A CNAME that leads elsewhere is told with the one it has to be.
	a.ca.AddCNAME("_acme-challenge."+adZone, "somewhere.else.example.test")
	status, out = a.newCert("wrong cname", []string{adZone}, a.profile)
	msg, _ = out["error"].(string)
	if status != 400 || !strings.Contains(msg, "points to somewhere.else.example.test") || !strings.Contains(msg, "change the DNS record to "+a.cname()) {
		t.Fatalf("%d %q", status, msg)
	}
	if len(a.d.Posted()) != 0 {
		t.Error("an update was sent for a name that cannot be validated")
	}
}

// emptyResolver is a DNS server that has no CNAME for anything.
func emptyResolver(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}

func TestAcmeDNSCNAMEThatDisappearedFailsIssuanceWithTheRecordToCreate(t *testing.T) {
	a := acmednsWorld(t)
	a.mustCert("acme-dns cert", []string{adZone}, a.profile)
	// Later, the record is gone (here: the system now asks a DNS server that has none).
	a.cfg.DNSResolvers = []string{emptyResolver(t)}
	a.restart()
	a.admin().must(202, "POST", "/api/v1/certificates/"+a.certID+"/issue", nil)
	a.drive()
	if a.versionCount() != 0 {
		t.Fatal("issued without the CNAME")
	}
	ev := a.expectCause(a.job(a.lastJob())["cause"], "dns_cname_missing", "error")
	if ev["name"] != "_acme-challenge."+adZone || ev["target"] != a.acc.FullDomain {
		t.Errorf("evidence %v", ev)
	}
	s := a.job(a.lastJob())["cause"].(map[string]any)["summary"].(string)
	if !strings.Contains(s, "create the DNS record "+a.cname()) {
		t.Errorf("the sentence %q", s)
	}
	if len(a.d.Posted()) != 0 {
		t.Error("an update was sent")
	}
}

func TestAcmeDNSWrongPasswordFailsWithItsCauseAndIsNotCalledAgain(t *testing.T) {
	a := adWorldWith(t, true, func(acmednsdouble.Account) string { return "not-the-password-" + randomSecret(t) })
	a.mustCert("acme-dns cert", []string{adZone, "*." + adZone}, a.profile)
	a.admin().must(202, "POST", "/api/v1/certificates/"+a.certID+"/issue", nil)
	a.drive()
	if a.versionCount() != 0 {
		t.Fatal("issued with a password acme-dns does not accept")
	}
	a.expect(a.dnsProfile(a.profile), "status", "credential_rejected")
	a.expectCause(a.job(a.lastJob())["cause"], "credential_rejected", "error")
	posted := len(a.d.Posted())
	a.admin().must(202, "POST", "/api/v1/jobs/"+a.lastJob()+"/retry", nil)
	a.drive()
	if got := len(a.d.Posted()); got != posted {
		t.Errorf("%d more updates reached acme-dns after its password was rejected", got-posted)
	}
	a.leaks(a.acc.Password)
}

func TestAcmeDNSProfileTestCannotEvictAChallengeAfterRestart(t *testing.T) {
	for _, mode := range []string{"resolved", "no resolver", "legacy journal", "legacy account changed"} {
		t.Run(mode, func(t *testing.T) {
			a := acmednsWorld(t)
			if mode != "resolved" {
				a.cfg.DNSResolvers = nil
				a.restart()
			}
			a.clk.Advance(time.Millisecond) // Separate the original registration from the order.
			cert := a.mustCert("wildcard", []string{adZone, "*." + adZone}, a.profile)
			a.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
				return kind == "issue" && step == "authorize" && at == engine.BeforeOutcome
			}
			a.admin().must(202, "POST", "/api/v1/certificates/"+cert+"/issue", nil)
			if err := a.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) || len(a.d.Posted()) != 2 {
				t.Fatalf("expected interruption with two challenge values, got %v and %d writes", err, len(a.d.Posted()))
			}
			if mode == "legacy journal" || mode == "legacy account changed" {
				// Old releases recorded the challenge alias instead of the account
				// owner when the resolver could not be configured.
				if _, err := a.app.DB.SQL().ExecContext(a.ctx, "UPDATE dns_records SET name=? WHERE dns_profile_id=?", "_acme-challenge."+adZone+".", a.profile); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "legacy account changed" {
				// Replace the account in the same clock tick as the journal entry.
				// The alias alone cannot prove which account holds the two values.
				a.admin().must(204, "PUT", "/api/v1/dns-profiles/"+a.profile+"/credential", map[string]any{
					"credential": map[string]any{"server": a.d.URL, "dns_address": a.d.DNSAddr,
						"accounts": map[string]acmednsdouble.Account{adZone: a.d.Register()}}})
			}
			a.restart()
			path := "/api/v1/dns-profiles/" + a.profile + "/test"
			c := a.admin()
			c.must(409, "POST", path, map[string]any{})
			other := id(a.world, c.must(201, "POST", "/api/v1/dns-profiles", map[string]any{
				"name": "same account", "provider": acmedns.ID, "zones": []string{"other.example.test"},
				"credential": map[string]any{"server": a.d.URL, "dns_address": a.d.DNSAddr,
					"accounts": map[string]acmednsdouble.Account{"other.example.test": a.acc}}}))
			c.must(409, "POST", "/api/v1/dns-profiles/"+other+"/test", map[string]any{})
			if len(a.d.Posted()) != 2 || a.auditActions()["dns_profile.test.started"] != 0 {
				t.Fatal("the test displaced a live challenge or recorded a write intent")
			}
			if mode == "legacy account changed" {
				// No other registration can safely be assumed independent.
				return
			}
			// A second account can still be tested while this order waits,
			// including when the first row came from an older release.
			distinct := a.d.Register()
			const zone = "independent.example.test"
			a.ca.AddCNAME("_acme-challenge."+zone, distinct.FullDomain)
			free := id(a.world, c.must(201, "POST", "/api/v1/dns-profiles", map[string]any{
				"name": "different account", "provider": acmedns.ID, "zones": []string{zone},
				"credential": map[string]any{"server": a.d.URL, "dns_address": a.d.DNSAddr,
					"accounts": map[string]acmednsdouble.Account{zone: distinct}}}))
			a.expect(c.must(200, "POST", "/api/v1/dns-profiles/"+free+"/test", map[string]any{}), "ok", true)
			a.drive()
			if a.versionCount() != 1 || len(a.d.Posted()) != 3 {
				t.Fatal("recovery failed or rewrote challenges")
			}
			a.expect(c.must(200, "POST", path, map[string]any{}), "ok", true)
		})
	}
}

func TestAcmeDNSWithoutAResolverVerifiesTheDelegatedOwner(t *testing.T) {
	a := acmednsWorld(t)
	a.cfg.DNSResolvers = nil
	a.restart()
	a.mustCert("wildcard", []string{adZone, "*." + adZone}, a.profile)
	a.issued()
	if rows := a.records(); len(rows) != 2 || rows[0].Name != a.acc.FullDomain+"." || rows[1].Name != a.acc.FullDomain+"." {
		t.Fatal("expected journal and propagation at the account's authoritative name")
	}
}

func TestAcmeDNSProfileTestReportsEachStepAndTheCNAME(t *testing.T) {
	a := acmednsWorld(t)
	c := a.admin()
	out := c.must(200, "POST", "/api/v1/dns-profiles/"+a.profile+"/test", map[string]any{})
	a.expect(out, "ok", true)
	a.expect(out, "record", "_acme-challenge."+adZone)
	a.expect(out, "cleanupPending", false)
	var names []string
	for _, s := range objects(out["steps"]) {
		names = append(names, fmt.Sprintf("%v:%v", s["name"], s["ok"]))
	}
	want := []string{"connect:true", "check CNAME:true", "create record:true", "look for record:true", "remove record:true"}
	if !slices.Equal(names, want) {
		t.Fatalf("steps %v, want %v", names, want)
	}
	steps := objects(out["steps"])
	if d := steps[1]["detail"].(string); !strings.Contains(d, "_acme-challenge."+adZone+" is a CNAME to "+a.acc.FullDomain) {
		t.Errorf("CNAME step: %s", d)
	}
	if d := steps[4]["detail"].(string); !strings.Contains(d, "not removed") {
		t.Errorf("a provider that cannot remove must not claim it did: %s", d)
	}
	if len(a.d.Posted()) != 1 || len(a.d.Posted()[0]) != 43 {
		t.Errorf("updates %v: the test value has the length of a challenge value", a.d.Posted())
	}
	a.leaks(a.acc.Password)

	// Without the record the test says exactly which one to create, and goes on
	// to try the account itself.
	b := adWorldWith(t, false, func(a acmednsdouble.Account) string { return a.Password })
	out = b.admin().must(200, "POST", "/api/v1/dns-profiles/"+b.profile+"/test", map[string]any{})
	b.expect(out, "ok", false)
	b.expect(out, "cleanupPending", false)
	steps = objects(out["steps"])
	if len(steps) < 3 || steps[1]["name"] != "check CNAME" || steps[1]["ok"] != false || !strings.Contains(steps[1]["detail"].(string), "create the DNS record "+b.cname()) {
		t.Fatalf("steps %v", steps)
	}
	if steps[2]["name"] != "create record" || steps[2]["ok"] != true {
		t.Errorf("the account itself is still tried: %v", steps[2])
	}
}
