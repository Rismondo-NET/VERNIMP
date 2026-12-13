package e2e_test

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// What issuance waits on before the CA is asked, per name: the authoritative
// servers, the name servers found through resolvers, or a fixed delay from the
// policy where nothing can be looked for.

func planChecks(w *world) []map[string]any {
	w.t.Helper()
	plan := w.admin().must(200, "GET", "/api/v1/certificates/"+w.certID+"/dns-plan", nil)
	return objects(plan["domains"])
}

func (w *world) setDNSDelay(seconds int) (int, map[string]any) {
	w.t.Helper()
	return w.admin().do("PUT", "/api/v1/policy", map[string]any{"autoRollback": true, "renewalAttempts": 5, "renewalSpacingMinutes": 720,
		"dnsFixedDelaySeconds": seconds}, nil)
}

// reachCAAfter drives until the record is created, then advances the clock in
// steps of ten seconds and returns how long after the record the CA was first
// asked to validate.
func (w *world) reachCAAfter(limit time.Duration) time.Duration {
	w.t.Helper()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	if err := w.driveUntil(func() bool { return w.cf.Records() == 1 }); err != nil {
		w.t.Fatal(err)
	}
	start := w.clk.Now()
	for w.clk.Now().Sub(start) <= limit {
		if _, err := w.step(); err != nil {
			w.t.Fatal(err)
		}
		if w.ca.Requests("/chalZ/") > 0 {
			return w.clk.Now().Sub(start)
		}
		w.clk.Advance(5 * time.Second)
	}
	return -1
}

func TestWithNothingToLookAtTheFixedDelayOfThePolicyIsWaited(t *testing.T) {
	w := dnsWorld(t)
	p := w.cfDNS("cloudflare lab", "cf.example.test")
	w.mirror() // the record is served, but nothing is configured to look for it
	w.mustCert("fixed delay", []string{"a.cf.example.test"}, p)

	dom := planChecks(w)
	if len(dom) != 1 || dom[0]["check"] != "delay" || dom[0]["delaySeconds"] != float64(60) {
		t.Fatalf("the plan says %v, want the default fixed delay of 60 seconds", dom)
	}
	if got := w.reachCAAfter(3 * time.Minute); got < 60*time.Second || got > 65*time.Second {
		t.Fatalf("the CA was first asked %s after the record, want the 60 s of the default policy", got)
	}
	w.drive()
	if w.versionCount() != 1 {
		t.Fatalf("not issued\n%s", w.jobs())
	}
}

func TestThePolicyChangesTheFixedDelayWithinItsBounds(t *testing.T) {
	w := dnsWorld(t)
	for _, bad := range []int{1, 9, 3601} {
		if status, out := w.setDNSDelay(bad); status != 400 {
			t.Errorf("a delay of %d s was accepted: %d %v", bad, status, out)
		}
	}
	if status, out := w.setDNSDelay(15); status != 204 {
		t.Fatalf("%d %v", status, out)
	}
	if got := w.get("/api/v1/policy")["dnsFixedDelaySeconds"]; got != float64(15) {
		t.Fatalf("the policy says %v", got)
	}
	// Absent or zero keeps the value.
	w.admin().must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": true, "renewalAttempts": 5, "renewalSpacingMinutes": 720})
	if got := w.get("/api/v1/policy")["dnsFixedDelaySeconds"]; got != float64(15) {
		t.Fatalf("an unchanged policy lost the delay: %v", got)
	}
	p := w.cfDNS("cloudflare lab", "cf.example.test")
	w.mirror()
	w.mustCert("short delay", []string{"a.cf.example.test"}, p)
	if got := w.reachCAAfter(2 * time.Minute); got < 15*time.Second || got > 20*time.Second {
		t.Fatalf("the CA was first asked %s after the record, want the 15 s of the policy", got)
	}
}

// hostResolver is a DNS server standing for the resolver of the machine: it
// answers the name servers of cf.example.test with one whose only address is on
// loopback, which the outbound guard refuses for a name server found through
// DNS, so that none can be asked.
func hostResolver(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 1}
		switch {
		case q.Qtype == dns.TypeNS && q.Name == "cf.example.test.":
			m.Answer = append(m.Answer, &dns.NS{Hdr: hdr, Ns: "ns1.cf.example.test."})
		case q.Qtype == dns.TypeA && q.Name == "ns1.cf.example.test.":
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: net.ParseIP("127.0.0.2")})
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}

func TestHostResolversAreUsedAndNameServersNoneOfWhichAnswerFallBackToTheDelay(t *testing.T) {
	var addr string
	w := dnsWorldWith(t, worldOptions{})
	addr = hostResolver(t)
	w.wired.hostResolvers = []string{addr}
	w.restart()
	p := w.cfDNS("cloudflare lab", "cf.example.test")
	w.mirror()
	w.mustCert("host resolver", []string{"a.cf.example.test"}, p)

	plan := w.admin().must(200, "GET", "/api/v1/certificates/"+w.certID+"/dns-plan", nil)
	dom := objects(plan["domains"])
	if plan["cnamesChecked"] != true || len(dom) != 1 || dom[0]["check"] != "resolvers" {
		t.Fatalf("with a host resolver the plan says %v", plan)
	}
	// The one name server cannot be asked, so the result is "could not check"
	// and the fixed delay applies: the CA is not asked at once, and is after it.
	if got := w.reachCAAfter(3 * time.Minute); got < 60*time.Second || got > 65*time.Second {
		t.Fatalf("the CA was first asked %s after the record, want the fixed delay of 60 s", got)
	}
	w.drive()
	if w.versionCount() != 1 {
		t.Fatalf("not issued\n%s", w.jobs())
	}
}

func TestAProviderThatNamesItsServersIsPlannedAsAuthoritative(t *testing.T) {
	w := dnsWorld(t)
	p := w.labDNS("lab dns", "lab.example.test")
	w.mustCert("lab", []string{"a.lab.example.test"}, p)
	dom := planChecks(w)
	if len(dom) != 1 || dom[0]["check"] != "authoritative" || dom[0]["delaySeconds"] != float64(0) {
		t.Fatalf("the plan says %v", dom)
	}
}
