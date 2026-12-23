// Package challtestsrv is the DNS provider for the lab DNS server
// (letsencrypt/challtestsrv). It writes through the server's management HTTP
// API and reads back with real DNS queries. Lab only.
package challtestsrv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// ID is the provider id stored in DNS profiles.
const ID = "challtestsrv"

// Credential is the sealed JSON of a challtestsrv DNS profile.
type Credential struct {
	ManagementURL string `json:"management_url"`
	DNSAddress    string `json:"dns_address"`
}

// Definition registers the provider.
func Definition() dnsprovider.Definition {
	return dnsprovider.Definition{ID: ID, DisplayName: "Lab DNS server (challtestsrv)", LabOnly: true, New: New, Fields: []dnsprovider.Field{
		{Name: "management_url", Description: "Management API", Hint: "The address of the management API of the lab DNS server.", Placeholder: "http://127.0.0.1:8055", Required: true},
		{Name: "dns_address", Description: "Server address", Hint: "Host and port on which the lab DNS server answers.", Placeholder: "127.0.0.1:8053", Required: true},
	}}
}

type provider struct {
	mgmt    *url.URL
	dnsAddr string
	http    *http.Client
	dialer  *netguard.Dialer
	env     dnsprovider.Env
}

// New builds the provider from its credential.
func New(credential vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
	var c Credential
	if err := json.Unmarshal(credential.Reveal(), &c); err != nil {
		return nil, errors.New("challtestsrv: credential is not the expected JSON object")
	}
	u, err := url.Parse(c.ManagementURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("challtestsrv: management_url must be an http(s) URL")
	}
	host, _, err := net.SplitHostPort(c.DNSAddress)
	if err != nil {
		return nil, errors.New("challtestsrv: dns_address must be host:port")
	}
	return &provider{
		mgmt:    u,
		dnsAddr: c.DNSAddress,
		http:    env.Client(u.Hostname()),
		dialer:  env.Guard.Dialer(env.With(host)),
		env:     env,
	}, nil
}

func (p *provider) PropagationDelay() time.Duration { return 0 }

// Nameservers implements dnsprovider.Authoritative: the lab DNS server is the
// one that serves what it is given.
func (p *provider) Nameservers() []dnscheck.Server {
	host, _, _ := net.SplitHostPort(p.dnsAddr)
	return []dnscheck.Server{{Address: p.dnsAddr, Policy: p.env.With(host)}}
}

func (p *provider) Hosts() []string { return []string{p.mgmt.Host} }

func (p *provider) post(ctx context.Context, path string, body map[string]string) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.mgmt.JoinPath(path).String(), bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.http.Do(req)
	if err != nil {
		if errors.Is(err, netguard.ErrRefused) {
			return remote.New(remote.Terminal, "DNS management address refused", err)
		}
		return remote.New(remote.Unknown, "DNS management API unreachable", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return remote.FromStatus(resp.StatusCode, resp.Header.Get("Retry-After"), p.env.Now(), p.mgmt.Host, "DNS management API", true)
	}
	return nil
}

// values returns the TXT values the DNS server currently answers for fqdn.
func (p *provider) values(ctx context.Context, fqdn string) ([]string, error) {
	ctx, cancel := clock.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := p.dialer.DialContext(ctx, "tcp", p.dnsAddr)
	if err != nil {
		return nil, remote.New(remote.Retryable, "DNS server unreachable", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(fqdn), dns.TypeTXT)
	dc := &dns.Conn{Conn: conn}
	if err := dc.WriteMsg(m); err != nil {
		return nil, remote.New(remote.Retryable, "DNS query failed", err)
	}
	in, err := dc.ReadMsg()
	if err != nil {
		return nil, remote.New(remote.Retryable, "DNS query failed", err)
	}
	if in.Rcode != dns.RcodeSuccess && in.Rcode != dns.RcodeNameError {
		return nil, remote.New(remote.Retryable, "DNS query failed", fmt.Errorf("rcode %s", dns.RcodeToString[in.Rcode]))
	}
	var out []string
	for _, rr := range in.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(txt.Txt, ""))
		}
	}
	return out, nil
}

// Present adds the record unless it is already served.
func (p *provider) Present(ctx context.Context, fqdn, value string) error {
	have, err := p.values(ctx, fqdn)
	if err != nil {
		return err
	}
	if slices.Contains(have, value) {
		return nil
	}
	return p.post(ctx, "set-txt", map[string]string{"host": dns.Fqdn(fqdn), "value": value})
}

// CleanUp removes exactly (fqdn, value). The management API can only clear a
// whole name, so other values served for the name are added back.
func (p *provider) CleanUp(ctx context.Context, fqdn, value string) error {
	have, err := p.values(ctx, fqdn)
	if err != nil {
		return err
	}
	if !slices.Contains(have, value) {
		return nil
	}
	if err := p.post(ctx, "clear-txt", map[string]string{"host": dns.Fqdn(fqdn)}); err != nil {
		return err
	}
	for _, v := range have {
		if v == value {
			continue
		}
		if err := p.post(ctx, "set-txt", map[string]string{"host": dns.Fqdn(fqdn), "value": v}); err != nil {
			return err
		}
	}
	return nil
}
