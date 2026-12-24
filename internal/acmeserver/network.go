package acmeserver

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// NewNetworkValidator uses only the explicitly configured resolvers. Each
// challenge receives a fresh guarded dialer that pins each hostname. In a tenant
// it reaches only names and resolvers in the networks assigned to that tenant.
func NewNetworkValidator(clk clock.Clock, resolvers []string, database store.Querier, tenant *netguard.TenantScope) Validator {
	n := proofNetwork{
		clock:     clk,
		resolvers: append([]string(nil), resolvers...),
		httpPort:  "80",
		tlsPort:   "443",
		database:  database,
		tenant:    tenant,
	}
	return n.validate
}

type proofNetwork struct {
	clock             clock.Clock
	resolvers         []string
	httpPort, tlsPort string
	guard             netguard.Guard
	database          store.Querier
	tenant            *netguard.TenantScope
}

func (n proofNetwork) validate(ctx context.Context, p Profile, proof Proof) error {
	allow, err := netguard.ParseAddressList(p.ValidationNetworks)
	if err != nil {
		return remote.Errorf(remote.Terminal, "the profile has an invalid validation address list")
	}
	guard := n.guard
	guard.Resolver = n
	policy := netguard.ACMEValidationPolicy(allow)
	policy.Tenant, policy.Purpose, policy.Environment = n.tenant, netguard.PurposeDevice, p.Environment
	dial := guard.Dialer(policy)
	host := strings.TrimPrefix(proof.Identifier, "*.")
	digest := sha256.Sum256([]byte(proof.KeyAuthorization))
	switch proof.Type {
	case http01:
		err = n.httpProof(ctx, dial, p, host, proof)
	case tlsALPN01:
		err = dial.ValidateACMETLS(ctx, host, n.tlsPort, digest, n.clock.Now())
	case dns01:
		err = n.dnsProof(ctx, host, encoding.EncodeToString(digest[:]))
	default:
		return remote.Errorf(remote.Terminal, "the profile does not offer this validation method")
	}
	if err == nil {
		return nil
	}
	if errors.Is(err, netguard.ErrTenantNetwork) {
		return remote.Errorf(remote.Terminal, "the validation address or DNS server is outside the networks of this tenant for connections in this environment")
	}
	if errors.Is(err, netguard.ErrRefused) {
		return remote.Errorf(remote.Terminal, "the validation address, resolver, or redirect was refused by the outbound policy")
	}
	if errors.Is(err, netguard.ErrACMEProof) {
		return remote.Errorf(remote.Retryable, "the TLS-ALPN-01 certificate did not contain the expected proof")
	}
	if e, ok := remote.As(err); ok {
		return e
	}
	return remote.Errorf(remote.Unknown, "the validation network did not return a usable response")
}

func redirect(req *http.Request, via []*http.Request) error {
	u := req.URL
	port := u.Port()
	if len(via) > 10 || (u.Scheme != "http" && u.Scheme != "https") ||
		(port != "" && port != "80" && port != "443") || u.User != nil || u.Hostname() == "" || len(u.String()) > 2048 {
		return netguard.ErrRefused
	}
	if _, ok := normalizeIdentifier(identifier{"dns", u.Hostname()}); !ok {
		return netguard.ErrRefused
	}
	return nil
}

func (n proofNetwork) redirectTLS(ctx context.Context, p Profile) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Time: n.clock.Now}
	if n.database == nil {
		return cfg, nil // Tests can exercise system trust without a local CA.
	}
	g, err := store.ActiveIssuingCAGeneration(ctx, n.database, p.CAID)
	if err != nil {
		return nil, err
	}
	issuer, err := x509.ParseCertificate(g.CertDER)
	if err != nil {
		return nil, err
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	roots.AddCert(issuer)
	if g.ChainPEM != "" {
		chain, err := pki.ParseCertificatesPEM([]byte(g.ChainPEM))
		if err != nil {
			return nil, err
		}
		for _, cert := range chain {
			roots.AddCert(cert)
		}
	}
	cfg.RootCAs = roots
	return cfg, nil
}

func (n proofNetwork) httpProof(ctx context.Context, dial *netguard.Dialer, p Profile, host string, proof Proof) error {
	authority := host
	if n.httpPort != "80" {
		authority = net.JoinHostPort(host, n.httpPort)
	} else if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	u := url.URL{Scheme: "http", Host: authority, Path: "/.well-known/acme-challenge/" + proof.Token}
	tlsConfig, err := n.redirectTLS(ctx, p)
	if err != nil {
		return remote.Errorf(remote.Terminal, "the trust roots for HTTP-01 HTTPS redirects could not be loaded")
	}
	c := dial.Client(netguard.Options{Timeout: 20 * time.Second, TLS: tlsConfig, DisableKeepAlives: true})
	c.CheckRedirect = redirect
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return remote.Errorf(remote.Terminal, "the HTTP validation URL was invalid")
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return remote.Errorf(remote.Retryable, "the HTTP-01 endpoint did not return status 200")
	}
	const limit = 1024
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if len(raw) > limit || subtle.ConstantTimeCompare([]byte(strings.TrimRight(string(raw), " \r\n\t")), []byte(proof.KeyAuthorization)) != 1 {
		return remote.Errorf(remote.Retryable, "the HTTP-01 response did not contain the expected proof")
	}
	return nil
}

func (n proofNetwork) dnsProof(ctx context.Context, host, want string) error {
	records, err := n.dnsRecords(ctx, "_acme-challenge."+host, dns.TypeTXT)
	if err != nil {
		return err
	}
	for _, record := range records {
		txt, ok := record.(*dns.TXT)
		if ok && subtle.ConstantTimeCompare([]byte(strings.Join(txt.Txt, "")), []byte(want)) == 1 {
			return nil
		}
	}
	return remote.Errorf(remote.Retryable, "the DNS-01 TXT record did not contain the expected proof")
}

func (n proofNetwork) LookupNetIP(ctx context.Context, _ string, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA} {
		records, err := n.dnsRecords(ctx, host, kind)
		if err != nil {
			return nil, err
		}
		for _, record := range records {
			var ip net.IP
			switch a := record.(type) {
			case *dns.A:
				ip = a.A
			case *dns.AAAA:
				ip = a.AAAA
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				out = append(out, addr.Unmap())
			}
		}
	}
	return out, nil
}

func (n proofNetwork) dnsRecords(ctx context.Context, host string, kind uint16) ([]dns.RR, error) {
	host = dns.Fqdn(strings.ToLower(host))
	for range 8 {
		answer, err := n.query(ctx, host, kind)
		if err != nil {
			return nil, err
		}
		var records []dns.RR
		var next string
		for _, record := range answer.Answer {
			header := record.Header()
			if header.Class != dns.ClassINET || !strings.EqualFold(header.Name, host) {
				continue
			}
			if alias, ok := record.(*dns.CNAME); ok {
				if next != "" && !strings.EqualFold(next, alias.Target) {
					return nil, remote.Errorf(remote.Retryable, "DNS returned conflicting CNAME records")
				}
				next = dns.Fqdn(strings.ToLower(alias.Target))
			} else if header.Rrtype == kind {
				records = append(records, record)
			}
		}
		if next == "" {
			return records, nil
		}
		if len(records) != 0 {
			return nil, remote.Errorf(remote.Retryable, "DNS returned both challenge records and a CNAME")
		}
		host = next
	}
	return nil, remote.Errorf(remote.Terminal, "the validation DNS CNAME chain is too long")
}

func (n proofNetwork) query(ctx context.Context, name string, kind uint16) (*dns.Msg, error) {
	if len(n.resolvers) == 0 {
		if n.tenant != nil && !n.tenant.Networks().Unrestricted() {
			return nil, remote.Errorf(remote.Terminal, "no DNS server for ACME validation is assigned to this tenant. Ask the platform administrator")
		}
		return nil, remote.Errorf(remote.Terminal, "no DNS server for ACME validation is set. An administrator enters one under Settings > Server settings > DNS")
	}
	var last error
	for _, resolver := range n.resolvers {
		answer, err := n.exchange(ctx, resolver, name, kind)
		if err == nil {
			return answer, nil
		}
		last = err
	}
	return nil, last
}

func (n proofNetwork) exchange(ctx context.Context, resolver, name string, kind uint16) (*dns.Msg, error) {
	host, _, err := net.SplitHostPort(resolver)
	if err != nil {
		return nil, netguard.ErrRefused
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return nil, netguard.ErrRefused
	}
	addr = addr.Unmap()
	allowed := netguard.AddressList{Prefixes: []netip.Prefix{netip.PrefixFrom(addr, addr.BitLen())}}
	// The resolver destination itself is a configuration-only pinned IP.
	g := n.guard
	g.Resolver = nil
	ctx, cancel := clock.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	policy := netguard.ACMEValidationPolicy(allowed)
	policy.Tenant, policy.Purpose = n.tenant, netguard.PurposeResolver
	raw, err := g.Dialer(policy).DialContext(ctx, "tcp", resolver)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	m := new(dns.Msg)
	m.SetQuestion(name, kind)
	m.RecursionDesired = true
	conn := &dns.Conn{Conn: raw}
	if err := conn.WriteMsg(m); err != nil {
		return nil, err
	}
	in, err := conn.ReadMsg()
	if err != nil {
		return nil, err
	}
	if !in.Response || in.Id != m.Id || in.Truncated || len(in.Question) != 1 ||
		!strings.EqualFold(in.Question[0].Name, name) || in.Question[0].Qtype != kind || in.Question[0].Qclass != dns.ClassINET ||
		(in.Rcode != dns.RcodeSuccess && in.Rcode != dns.RcodeNameError) {
		return nil, remote.Errorf(remote.Retryable, "the configured resolver did not return a matching DNS response")
	}
	return in, nil
}
