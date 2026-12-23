package e2e_test

import (
	"maps"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type dnsMove struct {
	*world
	c         *client
	old, path string
}

func newDNSMove(t *testing.T, zones ...string) *dnsMove {
	w := dnsWorld(t)
	m := &dnsMove{world: w, c: w.admin(), old: w.labDNS("Old DNS", zones...)}
	m.path = "/api/v1/dns-profiles/" + m.old
	return m
}

// offers are the certificates that each provider can take, by provider name.
func (m *dnsMove) offers() (map[string]map[string]any, map[string]any) {
	m.t.Helper()
	all := m.retirement(m.c, m.path, "certificates")["replacements"].(map[string]any)
	out := map[string]map[string]any{}
	for _, p := range objects(all["providers"]) {
		out[p["name"].(string)] = p
	}
	return out, all
}

// move looks and confirms in one step.
func (m *dnsMove) move(status int, target string) map[string]any {
	m.t.Helper()
	return m.confirm(status, m.look(target))
}

// moving are the certificates that an offer moves, with whether an approval ends.
func moving(offer map[string]any) map[string]bool {
	out := map[string]bool{}
	for _, c := range objects(offer["certificates"]) {
		out[c["id"].(string)] = c["approvalEnds"].(bool)
	}
	return out
}

// look is what an administrator confirms for a provider: what the dialog showed.
func (m *dnsMove) look(target string) map[string]any {
	m.t.Helper()
	body := map[string]any{"dnsProfileId": target, "reviewed": "never"}
	found, _ := m.offers()
	for _, p := range found {
		if p["id"] == target {
			body["reviewed"] = p["reviewed"]
		}
	}
	return body
}

func (m *dnsMove) confirm(status int, seen map[string]any) map[string]any {
	m.t.Helper()
	return m.c.must(status, "POST", m.path+"/replacement", seen)
}

func (m *dnsMove) covered(certificate string) bool {
	m.t.Helper()
	grants, err := m.app.Approvals.StandingFor(m.ctx, m.app.DB.SQL(), certificate)
	if err != nil {
		m.t.Fatal(err)
	}
	return len(grants) != 0
}

func (m *dnsMove) unattended(certificate string) {
	m.t.Helper()
	m.approve(m.c, map[string]any{"kind": "standing", "certificateId": certificate, "actions": []string{"renew", "retry"}, "expiresInMinutes": 60 * 24, "reason": "test"})
	if !m.covered(certificate) {
		m.t.Fatal("fixture: the approval does not cover")
	}
}

func (m *dnsMove) profileOf(certificate string) string {
	m.t.Helper()
	return m.ids(`SELECT dns_profile_ids FROM certificates WHERE id=?`, certificate)[0]
}

// wantKept finds the reason that a certificate stays.
func (m *dnsMove) wantKept(in map[string]any, id, need, text string) {
	m.t.Helper()
	for _, k := range objects(in["kept"]) {
		if k["id"] == id {
			if k["need"] != need || !strings.Contains(k["reason"].(string), text) {
				m.t.Errorf("%s stays with %v, want %s with %q", id, k, need, text)
			}
			return
		}
	}
	m.t.Errorf("%s is not listed among those that stay: %v", id, in["kept"])
}

// All certificates of a DNS provider move at once. Nothing is ordered, each has
// its entry in History, the next order uses the new provider, and the old one
// can be retired.
func TestCertificatesMoveToAnotherDNSProvider(t *testing.T) { exerciseDNSMove(t) }

func exerciseDNSMove(t *testing.T) *world {
	t.Helper()
	m := newDNSMove(t, "example.test")
	first := m.mustCert("first", []string{"first.example.test"}, m.old)
	m.issued()
	second := m.mustCert("second", []string{"second.example.test", "*.second.example.test"}, m.old)
	next := m.labDNS("Next DNS", "example.test")
	m.labDNS("Elsewhere", "other.test")
	orders := m.ca.Requests("/order-plz")

	found, _ := m.offers()
	if len(found) != 1 || found["Next DNS"] == nil || len(moving(found["Next DNS"])) != 2 || len(objects(found["Next DNS"]["kept"])) != 0 {
		t.Fatalf("offers: %v", found)
	}
	for _, role := range []string{"viewer", "operator", "scoped"} {
		m.user(role).must(403, "POST", m.path+"/replacement", map[string]any{"dnsProfileId": next, "reviewed": "x"})
	}

	m.exec(`CREATE TRIGGER no_audit BEFORE INSERT ON audit_log WHEN NEW.action='certificate.dns_profile_changed' AND NEW.object_id='` + second + `' BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
	m.move(500, next)
	if !strings.Contains(m.profileOf(first)+m.profileOf(second), m.old) || strings.Contains(m.profileOf(first)+m.profileOf(second), next) {
		t.Fatal("a failed entry in History left some certificates moved")
	}
	m.exec(`DROP TRIGGER no_audit`)

	jobs := m.count(`SELECT count(*) FROM jobs`)
	m.expect(m.move(200, next), "moved", float64(2))
	for _, id := range []string{first, second} {
		if m.profileOf(id) != `["`+next+`"]` {
			t.Fatalf("%s uses %s", id, m.profileOf(id))
		}
		if m.count(`SELECT count(*) FROM audit_log WHERE action='certificate.dns_profile_changed' AND object_id=? AND detail LIKE '%'||?||'%' AND detail LIKE '%'||?||'%'`, id, m.old, next) != 1 {
			t.Fatalf("%s has no entry of its own", id)
		}
	}
	if m.count(`SELECT count(*) FROM jobs`) != jobs || m.ca.Requests("/order-plz") != orders {
		t.Fatal("the change ordered something")
	}
	m.expect(m.c.must(200, "GET", m.path+"/retirement", nil), "ready", true)
	m.c.must(204, "POST", m.path+"/retire", map[string]any{"confirmName": "Old DNS"})
	m.c.must(202, "POST", "/api/v1/certificates/"+second+"/issue", nil)
	m.drive()
	if r := m.records(); r[len(r)-1].Profile != next {
		t.Fatalf("the next order still used the old provider: %v", r)
	}
	m.requireSound()
	return m.world
}

// Certificates that the chosen provider cannot take stay with the reason, the
// others move. A second look says the same.
func TestSomeCertificatesStayWithTheirDNSProvider(t *testing.T) {
	m := newDNSMove(t, "example.test", "other.test")
	ready := m.mustCert("ready", []string{"ready.example.test"}, m.old)
	mixed := m.mustCert("mixed", []string{"mixed.example.test", "mixed.other.test"}, m.old)
	owned := m.mustCert("owned", []string{"owned.example.test"}, m.old)
	m.exec(`INSERT INTO teams(id,name) VALUES('team','Web shop')`)
	m.exec(`UPDATE certificates SET owner_team_id='team' WHERE id=?`, owned)
	production := m.mustCert("production", []string{"production.example.test"}, m.old)
	running := m.mustCert("running", []string{"running.example.test"}, m.old)
	job := m.c.must(202, "POST", "/api/v1/certificates/"+running+"/issue", nil)["jobId"].(string)
	next := m.labDNS("Next DNS", "example.test")
	small := m.labDNS("Small DNS", "ready.example.test")
	m.exec(`UPDATE certificates SET environment='staging' WHERE id=?`, ready)
	m.exec(`UPDATE dns_profiles SET environment='production' WHERE id IN (?,?)`, small, next)
	m.exec(`UPDATE certificates SET environment='production' WHERE id<>?`, ready)
	m.exec(`UPDATE dns_profiles SET environment='staging' WHERE id=?`, next)

	found, _ := m.offers()
	offer := found["Next DNS"]
	if len(found) != 1 || offer == nil {
		t.Fatalf("a production provider was offered for a staging certificate, or none at all: %v", found)
	}
	if ids := moving(offer); !maps.Equal(ids, map[string]bool{ready: false, production: false}) {
		t.Fatalf("ready: %v", offer)
	}
	m.wantKept(offer, mixed, "provider", "Next DNS does not cover mixed.other.test")
	m.wantKept(offer, owned, "team", "Next DNS is not assigned")
	m.wantKept(offer, running, "order", "has not ended")

	m.expect(m.move(200, next), "moved", float64(2))
	for _, id := range []string{mixed, owned, running} {
		if m.profileOf(id) != `["`+m.old+`"]` {
			t.Fatalf("%s moved: %s", id, m.profileOf(id))
		}
	}
	m.move(409, next)
	found, rest := m.offers()
	if len(found) != 0 {
		t.Fatalf("nothing can move any more: %v", found)
	}
	m.wantKept(rest, mixed, "provider", "No other working DNS provider")
	m.wantKept(rest, owned, "team", "Next DNS")
	m.wantKept(rest, running, "order", "has not ended")

	m.exec(`INSERT INTO team_dns_profiles VALUES('team',?)`, next)
	m.exec(`UPDATE jobs SET state='succeeded' WHERE id=?`, job)
	found, _ = m.offers()
	if ids := moving(found["Next DNS"]); len(ids) != 2 {
		t.Fatalf("the cleared ones are not offered: %v", found)
	}
	m.expect(m.move(200, next), "moved", float64(2))
}

// A provider that cannot be used is refused, whoever asks for it.
func TestUnusableDNSProviderTakesNoCertificates(t *testing.T) {
	m := newDNSMove(t, "example.test")
	cert := m.mustCert("web", []string{"web.example.test"}, m.old)
	next := m.labDNS("Next DNS", "example.test")
	for _, tt := range []struct {
		name, query string
		status      int
	}{
		{"refused credential", `UPDATE dns_profiles SET status='` + store.StatusCredentialRejected + `' WHERE id=?`, 409},
		{"retired", `UPDATE dns_profiles SET status='ok',retired_ms=1 WHERE id=?`, 409},
	} {
		m.exec(tt.query, next)
		if found, rest := m.offers(); len(found) != 0 {
			t.Errorf("%s: offered %v", tt.name, found)
		} else {
			m.wantKept(rest, cert, "provider", "No other working DNS provider can be used for web.example.test")
		}
		m.move(tt.status, next)
	}
	// One that was just added and fits the name, but not the certificate, is named.
	m.exec(`UPDATE dns_profiles SET status='`+store.StatusOK+`',retired_ms=NULL,environment='production' WHERE id=?`, next)
	if found, rest := m.offers(); len(found) != 0 {
		t.Errorf("a production provider is offered to a lab certificate: %v", found)
	} else {
		m.wantKept(rest, cert, "provider", "It is a lab certificate, and Next DNS is a production provider.")
	}
	m.move(409, next)
	m.move(400, m.old)
	m.move(400, "")
	m.confirm(400, map[string]any{"dnsProfileId": next})
	m.move(400, "dns_none")
	if m.profileOf(cert) != `["`+m.old+`"]` {
		t.Fatal("moved")
	}
}

// A name outside the zones is proven through a CNAME into one of them. Only a
// provider that manages that zone too can take over.
func TestDelegatedNamesNeedTheSameZone(t *testing.T) {
	m := newDNSMove(t, "acme.example.test")
	cert := m.mustCert("shop", []string{"shop.acme.example.test"}, m.old)
	m.exec(`UPDATE certificates SET names='["www.shop.test"]' WHERE id=?`, cert)
	m.labDNS("Other DNS", "other.test")
	if found, rest := m.offers(); len(found) != 0 {
		t.Fatalf("a provider without the zone was offered: %v", found)
	} else {
		m.wantKept(rest, cert, "provider", "No other working DNS provider")
	}
	next := m.labDNS("Next DNS", "example.test")
	if found, _ := m.offers(); found["Next DNS"] == nil {
		t.Fatalf("the provider of the zone is not offered: %v", found)
	}
	m.expect(m.move(200, next), "moved", float64(1))
}

// A standing approval names the DNS provider, so it ends with the change and
// nothing renews on it. One that records no provider would go on, so its
// certificate stays until a person confirms the approval again.
func TestMovingEndsTheStandingApproval(t *testing.T) {
	m := newDNSMove(t, "example.test")
	next := m.labDNS("Next DNS", "example.test")
	approve := func(name string) string {
		id := m.mustCert(name, []string{name + ".example.test"}, m.old)
		m.unattended(id)
		return id
	}
	approved, legacy, plain := approve("approved"), approve("legacy"), m.mustCert("plain", []string{"plain.example.test"}, m.old)
	m.exec(`UPDATE approvals SET objects='[]' WHERE certificate_id=?`, legacy)
	found, _ := m.offers()
	if got := moving(found["Next DNS"]); !maps.Equal(got, map[string]bool{approved: true, plain: false}) {
		t.Fatalf("the certificate that loses its approval is not named: %v", got)
	}
	m.wantKept(found["Next DNS"], legacy, "approval", "Confirm the approval again")
	m.expect(m.move(200, next), "moved", float64(2))
	if m.covered(approved) || m.profileOf(legacy) != `["`+m.old+`"]` {
		t.Fatal("an approval goes on for a provider that nobody approved")
	}
}

// The challenge of a name can be delegated although its own zone is covered.
// DNS says where it is answered, and a provider that does not manage that zone
// cannot take the certificate. Without the delegation it can.
func TestADelegatedChallengeStaysWithItsZone(t *testing.T) {
	for _, zones := range [][]string{{"b.example.test"}, {"a.example.test", "b.example.test"}} {
		m := newDNSMove(t, zones...)
		m.ca.AddCNAME("_acme-challenge.app.a.example.test", "_acme-challenge.deleg.b.example.test")
		m.cfg.DNSResolvers = []string{m.ca.DNSAddress}
		m.restart()
		m.c = m.admin()
		delegated := m.mustCert("delegated", []string{"app.a.example.test"}, m.old)
		next := m.labDNS("Next DNS", "a.example.test")
		found, rest := m.offers()
		if len(found) != 0 {
			t.Fatalf("%v: a provider that cannot answer the challenge is offered: %v", zones, found)
		}
		m.wantKept(rest, delegated, "provider", "_acme-challenge.deleg.b.example.test")
		wide := m.labDNS("Wide DNS", "b.example.test", "c.example.test")
		if found, _ = m.offers(); found["Wide DNS"] == nil || found["Next DNS"] != nil {
			t.Fatalf("%v: offers %v", zones, found)
		}
		m.expect(m.move(200, wide), "moved", float64(1))
		m.path = "/api/v1/dns-profiles/" + wide
		m.ca.RemoveCNAME("_acme-challenge.app.a.example.test")
		m.expect(m.move(200, next), "moved", float64(1))
		if m.profileOf(delegated) != `["`+next+`"]` {
			t.Fatal("not moved")
		}
	}
}

// Without an answer from DNS, a name that the present provider does not cover
// must be delegated into one of its zones.
func TestWithoutDNSAnUncoveredNameCountsAsDelegated(t *testing.T) {
	m := newDNSMove(t, "b.example.test", "a.example.test")
	cert := m.mustCert("app", []string{"app.a.example.test"}, m.old)
	m.exec(`UPDATE dns_profiles SET zones='["b.example.test"]' WHERE id=?`, m.old)
	m.labDNS("Next DNS", "a.example.test")
	found, rest := m.offers()
	if len(found) != 0 {
		t.Fatalf("offered without knowing where the challenge is answered: %v", found)
	}
	m.wantKept(rest, cert, "provider", "b.example.test")
}

// The dialog says that the approval ends. It does not come back when the
// certificate gets its former provider again.
func TestAnApprovalThatEndedStaysEnded(t *testing.T) {
	m := newDNSMove(t, "example.test")
	next := m.labDNS("Next DNS", "example.test")
	cert := m.mustCert("web", []string{"web.example.test"}, m.old)
	m.unattended(cert)
	m.move(200, next)
	if m.covered(cert) {
		t.Fatal("the approval goes on")
	}
	m.path = "/api/v1/dns-profiles/" + next
	m.expect(m.move(200, m.old), "moved", float64(1))
	if m.covered(cert) {
		t.Fatal("moving back revived an approval that had ended")
	}
	if m.count(`SELECT count(*) FROM audit_log WHERE action='approval.revoked'`) != 1 {
		t.Fatal("History does not say that the approval ended")
	}
	m.requireSound()
}

// What changed between looking and confirming is shown before anything moves.
func TestNothingMovesWhenTheReviewIsOutdated(t *testing.T) {
	for name, change := range map[string]func(m *dnsMove, web, other string){
		"approval": func(m *dnsMove, web, _ string) { m.unattended(web) },
		"order":    func(m *dnsMove, _, other string) { m.c.must(202, "POST", "/api/v1/certificates/"+other+"/issue", nil) },
		"names": func(m *dnsMove, _, other string) {
			m.exec(`UPDATE certificates SET names='["x.other.test"]' WHERE id=?`, other)
		},
		"another": func(m *dnsMove, _, _ string) { m.mustCert("late", []string{"late.example.test"}, m.old) },
	} {
		t.Run(name, func(t *testing.T) {
			m := newDNSMove(t, "example.test", "other.test")
			next := m.labDNS("Next DNS", "example.test")
			web, other := m.mustCert("web", []string{"web.example.test"}, m.old), m.mustCert("other", []string{"other.example.test"}, m.old)
			seen := m.look(next)
			change(m, web, other)
			m.confirm(409, seen)
			if m.profileOf(web)+m.profileOf(other) != `["`+m.old+`"]["`+m.old+`"]` || name == "approval" && !m.covered(web) {
				t.Fatal("something changed on an outdated review")
			}
			m.move(200, next)
			if m.profileOf(web) != `["`+next+`"]` {
				t.Fatal("a fresh review does not move it")
			}
		})
	}
}
