package dnscheck

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

// PublicView resolves address records via explicit recursive servers only. It
// never consults the host's DNS search list, hosts file, or default resolver.
// The dialer's PublicOnly policy still validates every resulting address.
type PublicView struct{ Resolver *Resolver }

func (v PublicView) LookupNetIP(ctx context.Context, _ string, host string) ([]netip.Addr, error) {
	if v.Resolver == nil || len(v.Resolver.Recursive) == 0 {
		return nil, fmt.Errorf("add a DNS server under Settings > Server settings > DNS to check public endpoints")
	}
	var out []netip.Addr
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		name := dns.Fqdn(strings.ToLower(host))
		for depth := 0; ; depth++ {
			if depth >= maxCNAMEChain {
				return nil, fmt.Errorf("public DNS CNAME chain exceeds %d links", maxCNAMEChain)
			}
			in, err := v.Resolver.ask(ctx, name, qtype)
			if err != nil {
				return nil, err
			}
			if in.Truncated || len(in.Question) != 1 || !strings.EqualFold(in.Question[0].Name, name) || in.Question[0].Qtype != qtype || in.Question[0].Qclass != dns.ClassINET {
				return nil, fmt.Errorf("public DNS reply did not match the address query")
			}
			next := ""
			count := len(out)
			for _, rr := range in.Answer {
				h := rr.Header()
				if h.Class != dns.ClassINET || !strings.EqualFold(h.Name, name) {
					continue
				}
				switch a := rr.(type) {
				case *dns.CNAME:
					target := strings.ToLower(a.Target)
					if next != "" && next != target {
						return nil, fmt.Errorf("public DNS returned conflicting aliases")
					}
					next = target
				case *dns.A:
					if ip, ok := netip.AddrFromSlice(a.A); ok && qtype == dns.TypeA {
						out = append(out, ip.Unmap())
					}
				case *dns.AAAA:
					if ip, ok := netip.AddrFromSlice(a.AAAA); ok && qtype == dns.TypeAAAA {
						out = append(out, ip)
					}
				}
			}
			if next == "" {
				break
			}
			if len(out) != count {
				return nil, fmt.Errorf("public DNS returned both an alias and an address")
			}
			name = next
		}
	}
	return out, nil
}
