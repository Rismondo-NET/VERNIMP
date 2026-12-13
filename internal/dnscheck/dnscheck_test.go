package dnscheck

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

// serve starts a DNS server on loopback (TCP) answering from handler, and
// returns its host:port.
func serve(t *testing.T, handler func(m *dns.Msg, q dns.Question)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 {
			handler(m, r.Question[0])
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}

// closedPort returns an address on loopback where nothing listens.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := ln.Addr().String()
	_ = ln.Close()
	return a
}

func cnameServer(t *testing.T, chain map[string]string) string {
	return serve(t, func(m *dns.Msg, q dns.Question) {
		if q.Qtype != dns.TypeCNAME {
			return
		}
		if to, ok := chain[strings.ToLower(q.Name)]; ok {
			m.Answer = append(m.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 1}, Target: to})
		}
	})
}

func resolver(recursive ...string) *Resolver {
	return &Resolver{Guard: &netguard.Guard{}, Recursive: recursive, Timeout: 2 * time.Second}
}

func TestCNAMEFollowedToTheEndOfTheChain(t *testing.T) {
	addr := cnameServer(t, map[string]string{
		"_acme-challenge.a.example.": "_acme-challenge.b.example.",
		"_acme-challenge.b.example.": "c.delegated.example.net.",
	})
	got, found, err := resolver(addr).CNAME(context.Background(), "_acme-challenge.a.example.")
	if err != nil || !found || got != "c.delegated.example.net." {
		t.Fatalf("got %q found=%v err=%v", got, found, err)
	}
}

func TestNoCNAMEIsNotFound(t *testing.T) {
	addr := cnameServer(t, nil)
	got, found, err := resolver(addr).CNAME(context.Background(), "_acme-challenge.a.example.")
	if err != nil || found {
		t.Fatalf("got %q found=%v err=%v", got, found, err)
	}
}

func TestCNAMELoopIsAnErrorNotAHang(t *testing.T) {
	addr := cnameServer(t, map[string]string{
		"_acme-challenge.a.example.": "x.example.",
		"x.example.":                 "y.example.",
		"y.example.":                 "x.example.",
	})
	_, _, err := resolver(addr).CNAME(context.Background(), "_acme-challenge.a.example.")
	if err == nil || !strings.Contains(err.Error(), "loop") {
		t.Fatalf("want a loop error, got %v", err)
	}
}

func TestCNAMEChainDepthIsBounded(t *testing.T) {
	chain := map[string]string{}
	// a chain of maxCNAMEChain+1 links
	names := []string{"_acme-challenge.a.example."}
	for i := 0; i <= maxCNAMEChain; i++ {
		names = append(names, "n"+string(rune('a'+i))+".example.")
	}
	for i := 0; i+1 < len(names); i++ {
		chain[names[i]] = names[i+1]
	}
	addr := cnameServer(t, chain)
	_, _, err := resolver(addr).CNAME(context.Background(), names[0])
	if err == nil || !strings.Contains(err.Error(), "deep") {
		t.Fatalf("want a depth error, got %v", err)
	}
	// One link less is still followed.
	delete(chain, names[maxCNAMEChain-1])
	got, found, err := resolver(addr).CNAME(context.Background(), names[0])
	if err != nil || !found || got != names[maxCNAMEChain-1] {
		t.Fatalf("a chain within the bound: got %q found=%v err=%v", got, found, err)
	}
}

func TestHostResolversAreUsedWhenNoneIsConfigured(t *testing.T) {
	addr := cnameServer(t, map[string]string{"_acme-challenge.a.example.": "t.example.net."})
	r := &Resolver{Guard: &netguard.Guard{}, Timeout: 2 * time.Second}
	if r.Configured() {
		t.Fatal("a resolver with neither configured nor host resolvers claims to be configured")
	}
	r.HostResolvers = func() []string { return []string{addr} }
	if !r.Configured() {
		t.Fatal("host resolvers were not noticed")
	}
	got, found, err := r.CNAME(context.Background(), "_acme-challenge.a.example.")
	if err != nil || !found || got != "t.example.net." {
		t.Fatalf("got %q found=%v err=%v", got, found, err)
	}
	// The configured ones win over the host's.
	other := cnameServer(t, map[string]string{"_acme-challenge.a.example.": "configured.example.net."})
	r.Recursive = []string{other}
	got, _, _ = r.CNAME(context.Background(), "_acme-challenge.a.example.")
	if got != "configured.example.net." {
		t.Fatalf("the configured resolver was not preferred: %q", got)
	}
}

func TestResolvConfIsRead(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(p, []byte("# comment\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch example.net\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := resolvConf(p)
	if len(got) != 2 || got[0] != "192.0.2.53:53" || got[1] != "[2001:db8::53]:53" {
		t.Fatalf("got %v", got)
	}
	if got := resolvConf(filepath.Join(dir, "missing")); len(got) != 0 {
		t.Fatalf("a missing file gave %v", got)
	}
}

func TestNameserversFoundByLookup(t *testing.T) {
	addr := serve(t, func(m *dns.Msg, q dns.Question) {
		hdr := func(t uint16) dns.RR_Header {
			return dns.RR_Header{Name: q.Name, Rrtype: t, Class: dns.ClassINET, Ttl: 1}
		}
		switch {
		case q.Qtype == dns.TypeNS && q.Name == "example.net.":
			m.Answer = append(m.Answer, &dns.NS{Hdr: hdr(dns.TypeNS), Ns: "ns1.example.net."}, &dns.NS{Hdr: hdr(dns.TypeNS), Ns: "ns2.example.net."})
		case q.Qtype == dns.TypeA && q.Name == "ns1.example.net.":
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr(dns.TypeA), A: net.ParseIP("192.0.2.1")})
		case q.Qtype == dns.TypeAAAA && q.Name == "ns1.example.net.":
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: net.ParseIP("2001:db8::1")})
		case q.Qtype == dns.TypeA && q.Name == "ns2.example.net.":
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr(dns.TypeA), A: net.ParseIP("192.0.2.2")})
		}
	})
	got, err := resolver(addr).Nameservers(context.Background(), "example.net")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, s := range got {
		if !s.Policy.PublicOnly {
			t.Fatalf("a server found through DNS is not under the public-only policy: %+v", s)
		}
		lines = append(lines, s.Name+"="+s.Address)
	}
	want := "ns1.example.net=192.0.2.1:53,ns1.example.net=[2001:db8::1]:53,ns2.example.net=192.0.2.2:53"
	if strings.Join(lines, ",") != want {
		t.Fatalf("got %s want %s", strings.Join(lines, ","), want)
	}
}

func TestNameserversPinnedAndNoneFound(t *testing.T) {
	r := resolver()
	r.ZoneServers = map[string][]string{"lab.example": {"127.0.0.1:5353"}}
	got, err := r.Nameservers(context.Background(), "lab.example.")
	if err != nil || len(got) != 1 || got[0].Address != "127.0.0.1:5353" || !r.Pinned("LAB.example") {
		t.Fatalf("pinned: %+v %v", got, err)
	}
	if _, err := r.Nameservers(context.Background(), "other.example"); err != ErrNoServers {
		t.Fatalf("with nothing configured: %v", err)
	}
	empty := serve(t, func(m *dns.Msg, q dns.Question) {})
	if _, err := resolver(empty).Nameservers(context.Background(), "other.example"); err == nil || err == ErrNoServers {
		t.Fatalf("a zone without name servers: %v", err)
	}
}

// txtServer serves one TXT value at one name.
func txtServer(t *testing.T, name, value string) string {
	return serve(t, func(m *dns.Msg, q dns.Question) {
		if q.Qtype == dns.TypeTXT && strings.EqualFold(q.Name, name) && value != "" {
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 1}, Txt: []string{value}})
		}
	})
}

func trustedServer(name, addr string) Server {
	return Server{Name: name, Address: addr, Policy: trusted([]string{addr})}
}

func TestVisibleUnreachableAddressesAreSkipped(t *testing.T) {
	const rec, val = "_acme-challenge.a.example.", "v"
	live := txtServer(t, rec, val)
	r := resolver()
	// ns1 has an address that cannot be reached (think of an IPv6 address on a
	// host without IPv6) and one that serves the record; ns2 has only addresses
	// that cannot be reached.
	res := r.Visible(context.Background(), []Server{
		trustedServer("ns1", closedPort(t)), trustedServer("ns1", live),
		trustedServer("ns2", closedPort(t)),
	}, rec, val)
	if !res.Served || res.CouldNotCheck {
		t.Fatalf("one reachable address serving it is enough: %+v", res)
	}
	if len(res.Detail) != 1 || !strings.Contains(res.Detail[0], "ns2 skipped") {
		t.Fatalf("the unreachable server is not reported: %v", res.Detail)
	}
}

func TestVisibleNotServedByAReachableServer(t *testing.T) {
	const rec, val = "_acme-challenge.a.example.", "v"
	good, stale := txtServer(t, rec, val), txtServer(t, rec, "other")
	res := resolver().Visible(context.Background(), []Server{trustedServer("ns1", good), trustedServer("ns2", stale)}, rec, val)
	if res.Served || res.CouldNotCheck || len(res.Detail) != 1 || !strings.Contains(res.Detail[0], "ns2: record not served") {
		t.Fatalf("%+v", res)
	}
	// An address of a server that does not serve it and another that does: served.
	res = resolver().Visible(context.Background(), []Server{trustedServer("ns1", stale), trustedServer("ns1", good)}, rec, val)
	if !res.Served {
		t.Fatalf("a name server serves it if one of its addresses does: %+v", res)
	}
}

func TestVisibleCouldNotCheckWhenNothingIsReachable(t *testing.T) {
	res := resolver().Visible(context.Background(), []Server{trustedServer("ns1", closedPort(t)), trustedServer("ns2", closedPort(t))}, "x.example.", "v")
	if res.Served || !res.CouldNotCheck || len(res.Detail) != 2 {
		t.Fatalf("%+v", res)
	}
	if res := resolver().Visible(context.Background(), nil, "x.example.", "v"); res.Served || !res.CouldNotCheck {
		t.Fatalf("no servers at all: %+v", res)
	}
}
