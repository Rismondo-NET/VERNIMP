// Package acmedns is the DNS provider for zones whose DNS service has no API
// this product can use. The operator creates, once and by hand, one CNAME per
// name,
//
//	_acme-challenge.example.org.  CNAME  <subdomain>.auth.example.net.
//
// that points to an account on an acme-dns server (github.com/joohoi/acme-dns),
// and VERNIMP keeps the TXT record on that account up to date through the one
// call acme-dns offers for it, POST /update, with the account's user name and
// password. The credential VERNIMP holds can therefore change nothing but the
// challenge answers of the names it was given.
//
// It never registers an account: that is a call anybody can make once, and its
// answer (user name, password, sub-domain, full domain) is what the operator
// enters here.
//
// What acme-dns does, as the code below relies on it, and what this package
// does about it:
//
//   - An account holds two TXT values, and an update replaces the older one. A
//     wildcard and its base name need two values at one name, which fits, but a
//     third update displaces one of them. So the provider reads the account's
//     name back through acme-dns's DNS server before it sends anything, and
//     sends nothing for a value that is served: a repeat after a lost answer
//     cannot push out the other value.
//   - There is no call that removes a value. CleanUp does nothing, and the
//     provider says so (Retains): the values stay until later updates replace
//     them, and they are harmless there.
//   - There is no call that reads a value, so the read-back is a DNS query to
//     the acme-dns server (dns_address; the host of the API on port 53 when not
//     given).
//
// Observed with acme-dns 2.0.2 in an isolated lab (docs/DNS-PROVIDERS.md).
// The local double in internal/testutil/acmednsdouble models these behaviours.
//
//  1. POST /update takes X-Api-User and X-Api-Key and a JSON body
//     {"subdomain": ..., "txt": ...}. Success is 200 with {"txt": ...}.
//  2. A wrong key returned 401. Lengths 1, 42 and 44 returned 400.
//  3. After issuance and again after renewal, the two newest values were served.
//  4. The DNS server answered TXT questions for <subdomain>.<zone> over TCP.
package acmedns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// ID is the provider id stored in DNS profiles.
const ID = "acme-dns"

// maxBody bounds what is read of one response.
const maxBody = 1 << 20

// maxAccounts bounds the accounts of one profile.
const maxAccounts = 200

// valueLength is the one length of TXT value acme-dns accepts: a base64url
// SHA-256 digest, which is what DNS-01 puts in the record.
const valueLength = 43

// queryLimit bounds one DNS question.
const queryLimit = 10 * time.Second

// Account is what acme-dns's register call answers, as the operator enters it
// under the name it serves.
type Account struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	Subdomain  string `json:"subdomain"`
	FullDomain string `json:"fulldomain"`
}

// Credential is the sealed JSON of an acme-dns DNS profile.
type Credential struct {
	// Server is the base URL of the acme-dns API (https).
	Server string `json:"server"`
	// RootsPEM optionally pins trust to the specified CAs for this API.
	RootsPEM string `json:"roots_pem,omitempty"`
	// DNSAddress is host:port of the acme-dns DNS server, used to read an
	// account's name back. Optional: the host of Server on port 53.
	DNSAddress string `json:"dns_address"`
	// Accounts maps certificate names to registrations. The console sends
	// one JSON object. Older clients may send text containing the object.
	Accounts json.RawMessage `json:"accounts"`
}

// Definition registers the provider.
func Definition() dnsprovider.Definition {
	return dnsprovider.Definition{
		ID:          ID,
		DisplayName: "acme-dns",
		Tested:      "Lab tested with acme-dns 2.0.2 for issuance and renewal.",
		Delegated:   true,
		Fields: []dnsprovider.Field{
			{Name: "server", Description: "API address", Hint: "The base URL of the acme-dns API.", Placeholder: "https://auth.example.net", Required: true},
			{Name: "roots_pem", Description: "HTTPS CA certificates (PEM)", Hint: "Leave blank to use system trust. Pasted CA certificates replace system trust for this API only.", Multiline: true},
			{Name: "dns_address", Description: "DNS server and port", Hint: "VERNIMP checks existing TXT values here. Leave blank to use the API host on port 53.", Placeholder: "ns.example.net:53"},
			{Name: "accounts", Description: "acme-dns registrations", Hint: `One JSON object for all names: each key is a name a certificate asks for (example.org covers example.org and *.example.org) and its value is what acme-dns's register call answered for it ({"username": ..., "password": ..., "subdomain": ..., "fulldomain": ...}). Paste the answers as they are.`, Secret: true, Required: true},
		},
		New: New,
	}
}

type account struct {
	Account
	domain string // the name it serves, lower case, no wildcard, no final dot
	full   string // fulldomain, lower case, with the final dot
}

type provider struct {
	api       *url.URL
	dnsAddr   string
	dnsHost   string
	accounts  []account
	http      *http.Client
	env       dnsprovider.Env
	zonesList []string
}

// New builds the provider from its credential.
func New(credential vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
	var c Credential
	if err := json.Unmarshal(credential.Reveal(), &c); err != nil {
		return nil, errors.New("acme-dns: the credential is not the expected JSON object")
	}
	u, err := url.Parse(strings.TrimSpace(c.Server))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("acme-dns: server must be the base URL of the acme-dns API")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname())) {
		return nil, errors.New("acme-dns: server must be an https URL (the password is sent to it)")
	}
	dnsAddr := strings.TrimSpace(c.DNSAddress)
	if dnsAddr == "" {
		dnsAddr = net.JoinHostPort(u.Hostname(), "53")
	}
	dnsHost, port, err := net.SplitHostPort(dnsAddr)
	if err != nil || dnsHost == "" || port == "" {
		return nil, errors.New("acme-dns: dns_address must be host:port")
	}
	accounts, err := parseAccounts(c.Accounts, env.Zones)
	if err != nil {
		return nil, err
	}
	var roots *x509.CertPool
	if text := strings.TrimSpace(c.RootsPEM); text != "" {
		if u.Scheme != "https" {
			return nil, errors.New("acme-dns: roots_pem requires an HTTPS API")
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(text)) {
			return nil, errors.New("acme-dns: roots_pem must contain PEM certificates")
		}
	}
	client := env.Guard.Client(env.With(u.Hostname()), netguard.Options{DisableKeepAlives: true,
		TLS: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, Time: env.Now}})
	return &provider{api: u, dnsAddr: dnsAddr, dnsHost: dnsHost, accounts: accounts, http: client, env: env, zonesList: env.Zones}, nil
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.IsLoopback()
}

// Reject non-ASCII names before trimming or case conversion, both when
// reading registrations and when looking up an account for a DNS update.
func canon(s string) string {
	if !namepolicy.ASCII(s) {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

func isName(s string) bool {
	_, ok := dns.IsDomainName(s)
	return ok && s != ""
}

type registration struct {
	name    string
	account Account
}

// A map decoder would discard the first registration for a repeated
// JSON key. Keep all entries until their challenge owners are checked.
func readRegistrations(raw json.RawMessage) ([]registration, error) {
	text := strings.TrimSpace(string(raw))
	if strings.HasPrefix(text, `"`) {
		var inner string
		if err := json.Unmarshal(raw, &inner); err != nil {
			return nil, errors.New("acme-dns: accounts is not valid")
		}
		text = strings.TrimSpace(inner)
	}
	if text == "" || text == "null" {
		return nil, errors.New("acme-dns: accounts is required: one entry per name")
	}
	var entries []registration
	invalid := errors.New(`acme-dns: accounts must be a JSON object of names, each with the username, password, subdomain and fulldomain that acme-dns's register call answered`)
	d := json.NewDecoder(strings.NewReader(text))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, invalid
	}
	for d.More() {
		if len(entries) >= maxAccounts {
			return nil, fmt.Errorf("acme-dns: more than %d accounts", maxAccounts)
		}
		key, err := d.Token()
		n, ok := key.(string)
		var a Account
		if err != nil || !ok || d.Decode(&a) != nil {
			return nil, invalid
		}
		entries = append(entries, registration{n, a})
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return nil, invalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, invalid
	}
	if len(entries) == 0 {
		return nil, errors.New("acme-dns: accounts is required: one entry per name")
	}
	// Preserve the choice of first name for TestChallenge.
	slices.SortFunc(entries, func(a, b registration) int { return strings.Compare(a.name, b.name) })
	return entries, nil
}

// parseAccounts checks registrations against each other and the zones of
// the profile. Nothing it reports contains a password.
func parseAccounts(raw json.RawMessage, zones []string) ([]account, error) {
	entries, err := readRegistrations(raw)
	if err != nil {
		return nil, err
	}
	var out []account
	byDomain := make(map[string]Account)
	byFull := make(map[string]string)
	for _, entry := range entries {
		a := entry.account
		domain := strings.TrimPrefix(canon(entry.name), "*.")
		if !isName(domain) {
			return nil, errors.New("acme-dns: use an ASCII DNS name for each account")
		}
		if dnsplan.ZoneOf(domain, zones) == "" {
			return nil, fmt.Errorf("acme-dns: the account for %s is outside the zones of this profile (zones: %s)", domain, strings.Join(zones, ", "))
		}
		full := canon(a.FullDomain)
		sub := canon(a.Subdomain)
		switch {
		case a.Username == "" || a.Password == "" || a.Subdomain == "" || a.FullDomain == "":
			return nil, fmt.Errorf("acme-dns: the account for %s needs username, password, subdomain and fulldomain", domain)
		case sub == "" || full == "":
			return nil, fmt.Errorf("acme-dns: use ASCII DNS names for the subdomain and fulldomain of the account for %s", domain)
		case !isName(full) || strings.ContainsAny(sub, ". ") || !strings.HasPrefix(full, sub+"."):
			return nil, fmt.Errorf("acme-dns: the fulldomain of the account for %s must start with its subdomain", domain)
		}
		a.Subdomain, a.FullDomain = sub, full
		if previous, ok := byDomain[domain]; ok {
			if previous != a {
				return nil, fmt.Errorf("acme-dns: conflicting registrations for %s. Use one account for the base name and its wildcard", domain)
			}
			continue
		}
		if other, ok := byFull[full]; ok {
			return nil, fmt.Errorf("acme-dns: %s and %s use the same acme-dns account; an account holds two values, so one account per name", other, domain)
		}
		byDomain[domain], byFull[full] = a, domain
		out = append(out, account{Account: a, domain: domain, full: full + "."})
	}
	return out, nil
}

func (p *provider) PropagationDelay() time.Duration { return 0 }
func (p *provider) Hosts() []string                 { return []string{p.api.Host} }

// Nameservers implements dnsprovider.Authoritative: the acme-dns DNS server
// serves what it was updated with.
func (p *provider) Nameservers() []dnscheck.Server {
	return []dnscheck.Server{{Address: p.dnsAddr, Policy: p.env.With(p.dnsHost)}}
}

// Retains implements dnsprovider.Retaining.
func (p *provider) Retains() string {
	return "acme-dns has no call that removes a value: the value stays on the account until a later update replaces it"
}

// byDomain finds the account of a name.
func (p *provider) byDomain(domain string) (account, bool) {
	domain = strings.TrimPrefix(canon(domain), "*.")
	for _, a := range p.accounts {
		if a.domain == domain {
			return a, true
		}
	}
	return account{}, false
}

// DelegationTarget implements dnsprovider.Delegating: the full domain of the
// account of the name the challenge belongs to.
func (p *provider) DelegationTarget(challenge string) (string, bool) {
	rest, ok := strings.CutPrefix(canon(challenge), "_acme-challenge.")
	if !ok {
		return "", false
	}
	a, ok := p.byDomain(rest)
	if !ok {
		return "", false
	}
	return a.full, true
}

// TestChallenge implements dnsprovider.Delegating: the zone itself when it has
// an account, else the first account inside it.
func (p *provider) TestChallenge(zone string) (string, bool) {
	zone = canon(zone)
	if a, ok := p.byDomain(zone); ok {
		return "_acme-challenge." + a.domain + ".", true
	}
	for _, a := range p.accounts {
		if a.domain == zone || strings.HasSuffix(a.domain, "."+zone) {
			return "_acme-challenge." + a.domain + ".", true
		}
	}
	return "", false
}

// accountFor finds the account a record belongs to: the one whose full domain it
// is (the plan followed the CNAME), or the one whose challenge name it is (the
// plan could not look at CNAMEs).
func (p *provider) accountFor(fqdn string) (account, error) {
	name := canon(fqdn) + "."
	for _, a := range p.accounts {
		if a.full == name {
			return a, nil
		}
	}
	if a, ok := p.byDomain(strings.TrimPrefix(canon(fqdn), "_acme-challenge.")); ok && strings.HasPrefix(canon(fqdn), "_acme-challenge.") {
		return a, nil
	}
	return account{}, cause.With(remote.Errorf(remote.Terminal, "acme-dns: this profile has no account for %s", canon(fqdn)),
		cause.DNSAccountMissing, map[string]any{"name": canon(fqdn), "endpoint": p.api.Host})
}

func (p *provider) evidence(a account) map[string]any {
	return map[string]any{"endpoint": p.api.Host, "name": "_acme-challenge." + a.domain, "target": strings.TrimSuffix(a.full, ".")}
}

// values reads the TXT values the acme-dns DNS server serves at fqdn.
func (p *provider) values(ctx context.Context, fqdn string) ([]string, error) {
	ctx, cancel := clock.WithTimeout(ctx, queryLimit)
	defer cancel()
	conn, err := p.env.Guard.Dialer(p.env.With(p.dnsHost)).DialContext(ctx, "tcp", p.dnsAddr)
	if err != nil {
		kind := remote.Retryable
		if errors.Is(err, netguard.ErrRefused) {
			kind = remote.Terminal
		}
		return nil, &remote.Error{Kind: kind, Host: p.dnsAddr, Msg: "acme-dns: its DNS server cannot be asked what an account serves (set dns_address if it is not the API's host on port 53)", Err: err}
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(fqdn), dns.TypeTXT)
	dc := &dns.Conn{Conn: conn}
	if err := dc.WriteMsg(m); err != nil {
		return nil, remote.New(remote.Retryable, "acme-dns: DNS question failed", err)
	}
	in, err := dc.ReadMsg()
	if err != nil {
		return nil, remote.New(remote.Retryable, "acme-dns: DNS question failed", err)
	}
	if in.Rcode != dns.RcodeSuccess && in.Rcode != dns.RcodeNameError {
		return nil, &remote.Error{Kind: remote.Retryable, Host: p.dnsAddr, Msg: "acme-dns: its DNS server answered " + dns.RcodeToString[in.Rcode]}
	}
	var out []string
	for _, rr := range in.Answer {
		if t, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(t.Txt, ""))
		}
	}
	return out, nil
}

// post sends one update.
func (p *provider) post(ctx context.Context, a account, value string) error {
	body, err := json.Marshal(map[string]string{"subdomain": a.Subdomain, "txt": value})
	if err != nil {
		return remote.New(remote.Terminal, "acme-dns: encode the update", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.api.JoinPath("update").String(), bytes.NewReader(body))
	if err != nil {
		return remote.New(remote.Terminal, "acme-dns: build the update", err)
	}
	req.Header.Set("X-Api-User", a.Username)
	req.Header.Set("X-Api-Key", a.Password)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := p.http.Do(req)
	if err != nil {
		kind := remote.Unknown // the update may have been applied
		if errors.Is(err, netguard.ErrRefused) {
			kind = remote.Terminal
		}
		return &remote.Error{Kind: kind, Host: p.api.Host, Msg: "acme-dns: update", Err: sanitize(err)}
	}
	defer resp.Body.Close()
	retryAfter := resp.Header.Get("Retry-After")
	if status := resp.StatusCode; status != http.StatusOK {
		now := p.env.Now()
		e := remote.FromStatus(status, retryAfter, now, p.api.Host, "acme-dns: update", true)
		// Only 200 confirms an update. A timeout or an unexpected 2xx
		// (including 202 with an echoed value) needs a DNS read-back.
		if status == http.StatusRequestTimeout || status >= 200 && status < 300 {
			e.Kind = remote.Unknown
			e.RetryAfter = remote.ParseRetryAfter(retryAfter, now)
		}
		if e.Kind == remote.Unauthorized {
			e.Msg = fmt.Sprintf("acme-dns: update for %s: HTTP %d (the account's user name or password was not accepted)", "_acme-challenge."+a.domain, status)
		}
		return e
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if readErr != nil {
		return &remote.Error{Kind: remote.Unknown, Host: p.api.Host, Msg: "acme-dns: update: response lost", Err: sanitize(readErr)}
	}
	var out struct {
		Txt string `json:"txt"`
	}
	if json.Unmarshal(data, &out) != nil || out.Txt != value {
		return &remote.Error{Kind: remote.Unknown, Host: p.api.Host, Msg: "acme-dns: update: the answer is not the one expected"}
	}
	return nil
}

// sanitize drops the URL a transport error repeats; none of it is secret, but
// the host is already named by the error around it.
func sanitize(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// Present makes sure the account of fqdn serves value. It reads the account's
// name first and sends nothing when the value is there; when the answer to the
// update is lost it reads again before returning the failure.
func (p *provider) Present(ctx context.Context, fqdn, value string) error {
	a, err := p.accountFor(fqdn)
	if err != nil {
		return err
	}
	if len(value) != valueLength {
		return remote.Errorf(remote.Terminal, "acme-dns: it accepts only values of %d characters, as the DNS-01 challenge produces", valueLength)
	}
	have, err := p.values(ctx, a.full)
	if err != nil {
		return err
	}
	if slices.Contains(have, value) {
		return nil
	}
	err = p.post(ctx, a, value)
	if err == nil {
		return nil
	}
	if remote.KindOf(err) != remote.Unknown {
		return err
	}
	if again, rerr := p.values(ctx, a.full); rerr == nil && slices.Contains(again, value) {
		return nil
	}
	return err
}

// CleanUp does nothing: acme-dns offers no call that removes a value. The value
// is replaced by a later update.
func (p *provider) CleanUp(ctx context.Context, fqdn, value string) error {
	return nil
}
