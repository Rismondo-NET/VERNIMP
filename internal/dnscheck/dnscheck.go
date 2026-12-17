// Package dnscheck asks DNS the questions the certificate lifecycle needs
// answered before and during validation: is there a CNAME at an
// _acme-challenge name, which servers are authoritative for a zone, and does
// one of those servers already serve a TXT record. Every query goes through the
// outbound guard. With no resolver configured, the host's own resolvers are
// used, read through a seam so tests can inject them.
package dnscheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// ErrNoServers means nothing says where to ask: no resolver is configured and
// the zone's servers are not named. A caller answers it with the fixed delay
// of the policy instead of a check.
var ErrNoServers = errors.New("no DNS resolver is configured and the zone's servers are not named")

// maxCNAMEChain bounds how many CNAMEs are followed from one challenge name.
const maxCNAMEChain = 8

// Resolver is configured by the operator, never by a certificate or a profile.
type Resolver struct {
	// Private DNS has no tenant grant purpose. Apply this even to configured
	// pins and host resolvers, after resolver selection and before dialing.
	PublicOnly bool
	Guard      *netguard.Guard
	// Recursive are the resolvers (host:port) that answer CNAME and NS
	// questions. Empty means the host's resolvers, when HostResolvers gives
	// any; with none of either, CNAMEs are not followed and zones are not looked
	// up: the caller says so instead of pretending to have checked.
	Recursive []string
	// HostResolvers returns the resolvers (host:port) of the host, used when
	// Recursive is empty. Nil means there are none; SystemResolvers reads them
	// from the operating system.
	HostResolvers func() []string
	// ZoneServers pins the authoritative servers (host:port) of a zone, for zones
	// whose name servers are not reachable through public DNS.
	ZoneServers map[string][]string
	// Selection returns the current operator selection. An empty zone
	// identifies recursive DNS. The installation defaults stay immutable.
	Selection func(zone string, defaults []string) []string
	// Timeout bounds one query; zero means five seconds.
	Timeout time.Duration
}

// Configured says whether CNAMEs can be followed: whether any resolver is
// available, configured or the host's.
func (r *Resolver) Configured() bool { return r != nil && len(r.resolvers()) > 0 }

// resolvers are the recursive resolvers to ask: the configured ones, else the
// host's.
func (r *Resolver) resolvers() []string {
	if r == nil {
		return nil
	}
	servers := r.Recursive
	if r.Selection != nil {
		servers = r.Selection("", servers)
	}
	if len(servers) > 0 {
		return servers
	}
	if r.HostResolvers != nil {
		return r.HostResolvers()
	}
	return nil
}

func zoneKey(zone string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
}

// CanonicalZoneServers indexes pins by the same keys that lookups use.
// Never choose between two sets of trusted destinations by map iteration.
func CanonicalZoneServers(pins map[string][]string) (map[string][]string, error) {
	out := make(map[string][]string, len(pins))
	for zone, servers := range pins {
		key := zoneKey(zone)
		if !namepolicy.ASCII(zone) || key == "" || strings.HasSuffix(key, ".") {
			return nil, errors.New("use a non-empty ASCII zone name with at most one trailing dot")
		}
		if _, ok := out[key]; ok {
			return nil, errors.New("list each zone only once, ignoring case and a trailing dot")
		}
		out[key] = servers
	}
	return out, nil
}

// Pinned says whether the operator named the servers of the zone.
func (r *Resolver) Pinned(zone string) bool {
	if r == nil {
		return false
	}
	return len(r.zoneServers(zoneKey(zone))) > 0
}

func (r *Resolver) zoneServers(zone string) []string {
	if zone != "" && r.Selection != nil {
		return r.Selection(zone, r.ZoneServers[zone])
	}
	return r.ZoneServers[zone]
}

// SystemResolvers returns the resolvers of the host as host:port: the
// nameserver lines of /etc/resolv.conf on Linux, nothing elsewhere.
func SystemResolvers() []string {
	if runtime.GOOS != "linux" {
		return nil
	}
	return resolvConf("/etc/resolv.conf")
}

func resolvConf(path string) []string {
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	cfg, err := dns.ClientConfigFromFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range cfg.Servers {
		out = append(out, net.JoinHostPort(s, "53"))
	}
	return out
}

// trusted is the policy for servers the operator named: any address, loopback
// included, but only those exact hosts.
func trusted(servers []string) netguard.Policy {
	p := netguard.Policy{AllowLoopback: true}
	for _, s := range servers {
		if h, _, err := net.SplitHostPort(s); err == nil {
			p.Hosts = append(p.Hosts, h)
		}
	}
	return p
}

func (r *Resolver) exchange(ctx context.Context, server string, policy netguard.Policy, name string, qtype uint16, recursive bool) (*dns.Msg, error) {
	if r == nil || r.Guard == nil {
		return nil, errors.New("no DNS resolver is available")
	}
	timeout := r.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := clock.WithTimeout(ctx, timeout)
	defer cancel()
	if r.PublicOnly {
		policy.PublicOnly, policy.AllowLoopback = true, false
	}
	conn, err := r.Guard.Dialer(policy).DialContext(ctx, "tcp", server)
	if err != nil {
		kind := remote.Retryable
		if errors.Is(err, netguard.ErrRefused) {
			kind = remote.Terminal
		}
		return nil, remote.New(kind, "DNS server "+server+" unreachable", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = recursive
	dc := &dns.Conn{Conn: conn}
	if err := dc.WriteMsg(m); err != nil {
		return nil, remote.New(remote.Retryable, "DNS query failed", err)
	}
	in, err := dc.ReadMsg()
	if err != nil {
		return nil, remote.New(remote.Retryable, "DNS query failed", err)
	}
	if in.Rcode != dns.RcodeSuccess && in.Rcode != dns.RcodeNameError {
		return nil, remote.New(remote.Retryable, "DNS query failed", fmt.Errorf("%s answered %s", server, dns.RcodeToString[in.Rcode]))
	}
	return in, nil
}

// ask tries the recursive resolvers in order until one answers.
func (r *Resolver) ask(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	var last error
	rs := r.resolvers()
	for _, s := range rs {
		in, err := r.exchange(ctx, s, trusted(rs), name, qtype, true)
		if err == nil {
			return in, nil
		}
		last = err
	}
	if last == nil {
		last = errors.New("no resolver is configured")
	}
	return nil, last
}

// CNAME returns the name a CNAME at fqdn points to, following a chain of them to
// its end. found is false when there is no CNAME at fqdn.
func (r *Resolver) CNAME(ctx context.Context, fqdn string) (target string, found bool, err error) {
	if !r.Configured() {
		return "", false, errors.New("no DNS resolver is configured")
	}
	cur := dns.Fqdn(strings.ToLower(fqdn))
	seen := map[string]bool{}
	for range maxCNAMEChain {
		if seen[cur] {
			return "", false, fmt.Errorf("the CNAMEs at %s loop", fqdn)
		}
		seen[cur] = true
		in, err := r.ask(ctx, cur, dns.TypeCNAME)
		if err != nil {
			return "", false, err
		}
		next := ""
		for _, rr := range in.Answer {
			if c, ok := rr.(*dns.CNAME); ok && strings.EqualFold(c.Hdr.Name, cur) {
				next = strings.ToLower(c.Target)
			}
		}
		if next == "" {
			return cur, cur != dns.Fqdn(strings.ToLower(fqdn)), nil
		}
		cur = next
	}
	return "", false, fmt.Errorf("the CNAMEs at %s are chained more than %d deep", fqdn, maxCNAMEChain)
}

// Server is one address of an authoritative name server to ask, with the policy
// that governs reaching it. Addresses with the same Name are the same server.
type Server struct {
	// Name identifies the name server this address belongs to; empty means the
	// address is a server of its own.
	Name    string
	Address string
	Policy  netguard.Policy
}

// Nameservers returns the authoritative servers of a zone: the pinned ones when
// the operator named them, else the NS records found through the resolvers with
// their addresses. Servers found through public DNS are reached under the
// public-only policy, so DNS cannot lead the manager to an address inside the
// network.
func (r *Resolver) Nameservers(ctx context.Context, zone string) ([]Server, error) {
	z := zoneKey(zone)
	if pinned := r.zoneServers(z); len(pinned) > 0 {
		out := make([]Server, 0, len(pinned))
		for _, s := range pinned {
			out = append(out, Server{Name: s, Address: s, Policy: trusted(pinned)})
		}
		return out, nil
	}
	if !r.Configured() {
		return nil, ErrNoServers
	}
	in, err := r.ask(ctx, z, dns.TypeNS)
	if err != nil {
		return nil, err
	}
	var out []Server
	for _, rr := range in.Answer {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		addrs, err := r.addresses(ctx, ns.Ns)
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			out = append(out, Server{Name: strings.ToLower(strings.TrimSuffix(ns.Ns, ".")), Address: net.JoinHostPort(a.String(), "53"), Policy: netguard.Policy{PublicOnly: true, Hosts: []string{a.String()}}})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no name server of %s was found", z)
	}
	return out, nil
}

func (r *Resolver) addresses(ctx context.Context, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		in, err := r.ask(ctx, host, t)
		if err != nil {
			return nil, err
		}
		for _, rr := range in.Answer {
			switch v := rr.(type) {
			case *dns.A:
				if a, ok := netip.AddrFromSlice(v.A); ok {
					out = append(out, a.Unmap())
				}
			case *dns.AAAA:
				if a, ok := netip.AddrFromSlice(v.AAAA); ok {
					out = append(out, a)
				}
			}
		}
	}
	return out, nil
}

// TXT returns the TXT values one server answers for fqdn, without recursion.
func (r *Resolver) TXT(ctx context.Context, s Server, fqdn string) ([]string, error) {
	in, err := r.exchange(ctx, s.Address, s.Policy, fqdn, dns.TypeTXT, false)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rr := range in.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(txt.Txt, ""))
		}
	}
	return out, nil
}

// How a record of a zone is waited for.
const (
	// ModeAuthoritative: the name servers of the zone are known without asking
	// DNS (the provider declares them, or the operator pinned them) and the
	// record is looked for there.
	ModeAuthoritative = "authoritative"
	// ModeResolvers: the name servers are found through the resolvers (the
	// configured ones, else the host's) and the record is looked for there.
	ModeResolvers = "resolvers"
	// ModeDelay: nothing can be looked for, so a fixed delay from the policy is
	// waited instead.
	ModeDelay = "delay"
)

// Result is what looking for a record at the name servers of its zone found.
type Result struct {
	// Served: every name server that could be asked serves the record, and at
	// least one could be asked.
	Served bool
	// CouldNotCheck: no address of any name server could be asked, so nothing is
	// known about whether the record is served.
	CouldNotCheck bool
	// Detail says, per name server, what was found.
	Detail []string
}

// Visible asks each name server of the zone whether it serves the record. A name
// server serves it if at least one of its addresses answers with it; addresses
// that cannot be asked (an unreachable address family, a refused connection) are
// skipped. A name server none of whose addresses can be asked is left out; when
// that is every name server, the result is CouldNotCheck.
func (r *Resolver) Visible(ctx context.Context, servers []Server, fqdn, value string) Result {
	type state struct {
		name        string
		asked       bool
		served      bool
		notServed   []string
		unreachable []string
	}
	var order []*state
	byName := map[string]*state{}
	for _, s := range servers {
		key := s.Name
		if key == "" {
			key = s.Address
		}
		st := byName[key]
		if st == nil {
			st = &state{name: key}
			byName[key] = st
			order = append(order, st)
		}
		if st.served {
			continue
		}
		got, err := r.TXT(ctx, s, fqdn)
		switch {
		case err != nil:
			st.unreachable = append(st.unreachable, s.Address+": "+err.Error())
		case slices.Contains(got, value):
			st.asked, st.served = true, true
		default:
			st.asked = true
			st.notServed = append(st.notServed, s.Address)
		}
	}
	var res Result
	asked := 0
	res.Served = true
	for _, st := range order {
		switch {
		case st.served:
			asked++
		case st.asked:
			asked++
			res.Served = false
			res.Detail = append(res.Detail, st.name+": record not served yet")
		default:
			res.Detail = append(res.Detail, st.name+" skipped, not reachable ("+strings.Join(st.unreachable, "; ")+")")
		}
	}
	if asked == 0 {
		res.Served, res.CouldNotCheck = false, true
	}
	return res
}
