package deploy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/miekg/dns"
)

type internalView func(context.Context, string, string) ([]netip.Addr, error)

func (f internalView) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

func TestPublicProbeUsesExplicitDNSAndRefusesPrivateAnswers(t *testing.T) {
	t.Parallel()
	const host = "split.example.test"
	ctx := context.Background()
	localCalls := 0
	guard := &netguard.Guard{Resolver: internalView(func(_ context.Context, _, name string) ([]netip.Addr, error) {
		localCalls++
		if name != host {
			return nil, errors.New("unexpected system resolver query")
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.8")}, nil
	})}
	policy := netguard.Policy{Hosts: []string{host}, PublicOnly: true}
	if err := guard.Dialer(policy).Pin(ctx, host); !errors.Is(err, netguard.ErrRefused) {
		t.Fatalf("previous system view did not refuse the private address: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	srv := &dns.Server{Listener: ln, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		r := new(dns.Msg).SetReply(m)
		q := m.Question[0]
		if q.Qtype == dns.TypeA {
			if q.Name == host+"." {
				r.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "edge.example.test."}}
			}
			if q.Name == "edge.example.test." {
				r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("8.8.8.8")}}
			}
		}
		// A public-view response containing both public and private addresses
		// must be refused without making ANY TLS connection.
		if q.Qtype == dns.TypeAAAA {
			r.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET}, AAAA: net.ParseIP("fd00::8")}}
		}
		_ = w.WriteMsg(r)
	})}
	done := make(chan error, 1)
	go func() { done <- srv.ActivateAndServe() }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := srv.Shutdown(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	resolver := publicDNSResolver([]string{ln.Addr().String()}, guard)
	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) != 2 || ips[0].String() != "8.8.8.8" {
		t.Fatalf("public DNS did not follow the public alias: %v %v", ips, err)
	}
	d := &Deployer{Guard: guard, PublicDNS: []string{ln.Addr().String()}, Prober: &tlsprobe.Prober{Now: clock.NewFake(time.Unix(0, 0)).Now}}
	ep := store.Endpoint{Host: host, Port: 443, SNI: host}
	got := d.probe(ctx, subject{}, ep, "", adapters.BindingKind{PublicEndpoint: true}, nil)
	if !strings.Contains(got.Error, "fd00::8") || localCalls != 1 {
		t.Fatalf("public probe used the wrong DNS view or bypassed the guard: %q, local lookups=%d", got.Error, localCalls)
	}
	d.PublicDNS = nil
	got = d.probe(ctx, subject{}, ep, "", adapters.BindingKind{PublicEndpoint: true}, nil)
	if !strings.Contains(got.Error, "configure dns_resolvers") || localCalls != 1 {
		t.Fatalf("missing public DNS fell back to system DNS: %q", got.Error)
	}
}
