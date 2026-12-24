// Package rfc2136 is the DNS provider for any server that accepts dynamic
// update (RFC 2136) signed with a TSIG key (RFC 8945): BIND, Knot, PowerDNS,
// NSD front ends, Windows DNS with a TSIG-capable front end.
//
// One update message adds the one TXT value, one removes exactly that value (an
// RRset member, RFC 2136 section 2.5.4): other records at the same name, put
// there by other tools, are never touched. Adding an existing value and
// deleting an absent one are no-ops at the server, so repeating either is safe;
// the provider still reads the name back before it repeats a write whose
// answer was lost.
//
// What it does not do: it does not look the zone up. The zone of an update is
// the longest zone of the profile that holds the name, or the override the
// credential gives for it. It does not use UDP, MD5 or SHA-1.
package rfc2136

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// ID is the provider id stored in DNS profiles.
const ID = "rfc2136"

// ttl of a challenge record, in seconds.
const ttl = 60

// fudge is the TSIG time window, in seconds: how far the clocks of both sides
// may differ.
const fudge = 300

// exchangeLimit bounds one question or update with its answer.
const exchangeLimit = 15 * time.Second

// Algorithms accepted for the key. MD5 and SHA-1 are not.
var algorithms = map[string]string{
	"hmac-sha256": dns.HmacSHA256,
	"hmac-sha384": dns.HmacSHA384,
	"hmac-sha512": dns.HmacSHA512,
}

// Credential is the sealed JSON of an RFC 2136 DNS profile.
type Credential struct {
	// Server is host:port of the server that takes the updates (port 53 when
	// omitted). It is reached over TCP.
	Server string `json:"server"`
	// KeyName is the name of the TSIG key as the server knows it.
	KeyName string `json:"key_name"`
	// Algorithm is hmac-sha256, hmac-sha384 or hmac-sha512.
	Algorithm string `json:"algorithm"`
	// Secret is the key's secret, base64 as in the server's configuration.
	Secret string `json:"secret"`
	// ZoneOverrides maps a zone of the profile to the zone the server hosts it
	// as, when they differ (a profile zone below the server's apex).
	ZoneOverrides json.RawMessage `json:"zone_overrides"`
}

// Definition registers the provider.
func Definition() dnsprovider.Definition {
	return dnsprovider.Definition{
		ID:          ID,
		DisplayName: "DNS dynamic update (RFC 2136, TSIG)",
		Rank:        60,
		Help:        "Checks propagation at the zone’s name servers and removes only the TXT value it wrote.",
		Tested:      "Lab tested with BIND, Knot DNS and PowerDNS for issuance and renewal.",
		Fields: []dnsprovider.Field{
			{Name: "server", Description: "DNS server", Hint: "The server that takes dynamic updates over TCP. Port 53 if you enter none.", Placeholder: "ns1.example.net:53", Required: true},
			{Name: "key_name", Description: "TSIG key name", Hint: "As in the configuration of the server.", Required: true},
			{Name: "algorithm", Description: "TSIG algorithm", Required: true, Default: "hmac-sha256", Choices: dnsprovider.FixedChoices(
				dnsprovider.Choice{Value: "hmac-sha256", Label: "hmac-sha256"}, dnsprovider.Choice{Value: "hmac-sha384", Label: "hmac-sha384"}, dnsprovider.Choice{Value: "hmac-sha512", Label: "hmac-sha512"})},
			{Name: "secret", Description: "TSIG secret", Hint: "Base64, as in the configuration of the server.", Secret: true, Required: true},
			{Name: "zone_overrides", Description: "Zone names on the server", Hint: "Only if the server hosts a zone of this profile under another name: a JSON object with the zone and that name.", Placeholder: `{"lab.example.org": "example.org"}`},
		},
		New: New,
	}
}

type provider struct {
	server    string // host:port
	host      string
	keyName   string // canonical
	algorithm string // as dns.HmacSHA*
	secret    string // base64
	overrides map[string]string
	zones     []string
	env       dnsprovider.Env
}

// New builds the provider from its credential.
func New(credential vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
	var c Credential
	if err := json.Unmarshal(credential.Reveal(), &c); err != nil {
		return nil, errors.New("rfc2136: the credential is not the expected JSON object")
	}
	server := strings.TrimSpace(c.Server)
	if server == "" {
		return nil, errors.New("rfc2136: server is required (host:port)")
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(strings.Trim(server, "[]"), "53")
	}
	host, port, err := net.SplitHostPort(server)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("rfc2136: server must be host:port")
	}
	key := dns.CanonicalName(strings.TrimSpace(c.KeyName))
	if c.KeyName == "" || !isName(key) {
		return nil, errors.New("rfc2136: key_name is required and must be a DNS name")
	}
	alg, ok := algorithms[strings.ToLower(strings.TrimSpace(c.Algorithm))]
	if !ok {
		return nil, errors.New("rfc2136: algorithm must be hmac-sha256, hmac-sha384 or hmac-sha512")
	}
	if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.Secret)); err != nil || len(raw) == 0 {
		return nil, errors.New("rfc2136: secret is required and must be base64")
	}
	overrides, err := parseOverrides(c.ZoneOverrides, env.Zones)
	if err != nil {
		return nil, err
	}
	return &provider{server: server, host: host, keyName: key, algorithm: alg, secret: strings.TrimSpace(c.Secret), overrides: overrides, zones: env.Zones, env: env}, nil
}

// parseOverrides reads the optional zone_overrides: an object, or text holding
// one. Every key must be a zone of the profile.
func parseOverrides(raw json.RawMessage, zones []string) (map[string]string, error) {
	out := map[string]string{}
	text := strings.TrimSpace(string(raw))
	if text == "" || text == "null" || text == `""` {
		return out, nil
	}
	if strings.HasPrefix(text, `"`) {
		var inner string
		if err := json.Unmarshal(raw, &inner); err != nil {
			return nil, errors.New("rfc2136: zone_overrides is not valid")
		}
		text = strings.TrimSpace(inner)
		if text == "" {
			return out, nil
		}
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		return nil, errors.New(`rfc2136: zone_overrides must be a JSON object such as {"lab.example.org": "example.org"}`)
	}
	for z, to := range m {
		z = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		to = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(to), "."))
		if !slices.ContainsFunc(zones, func(p string) bool { return strings.EqualFold(strings.TrimSuffix(p, "."), z) }) {
			return nil, fmt.Errorf("rfc2136: zone_overrides names %q, which is not a zone of this profile", z)
		}
		if to == "" || !isName(to) {
			return nil, fmt.Errorf("rfc2136: the override of %q is not a DNS name", z)
		}
		out[z] = to
	}
	return out, nil
}

func (p *provider) PropagationDelay() time.Duration { return 0 }
func (p *provider) Hosts() []string                 { return []string{p.server} }

// Nameservers implements dnsprovider.Authoritative: the server that takes the
// update serves what it was given. The other name servers of the zone are added
// by whoever waits for the record, from the zone's NS records.
func (p *provider) Nameservers() []dnscheck.Server {
	return []dnscheck.Server{{Address: p.server, Policy: p.env.With(p.host)}}
}

// updateZone is the zone an update of fqdn is addressed to.
func (p *provider) updateZone(fqdn string) (string, error) {
	z := dnsplan.ZoneOf(fqdn, p.zones)
	if z == "" {
		return "", remote.Errorf(remote.Terminal, "rfc2136: %s is outside the zones of this profile", strings.TrimSuffix(fqdn, "."))
	}
	if o, ok := p.overrides[z]; ok {
		z = o
	}
	return dns.Fqdn(z), nil
}

func (p *provider) evidence(extra map[string]any) map[string]any {
	ev := map[string]any{"endpoint": p.server, "keyName": strings.TrimSuffix(p.keyName, ".")}
	for k, v := range extra {
		ev[k] = v
	}
	return ev
}

// txt is the record (fqdn, value) as an RR; a value over 255 bytes is split in
// character strings as the wire format requires.
func txt(fqdn, value string, ttl uint32) *dns.TXT {
	var parts []string
	for len(value) > 255 {
		parts = append(parts, value[:255])
		value = value[255:]
	}
	parts = append(parts, value)
	return &dns.TXT{Hdr: dns.RR_Header{Name: dns.Fqdn(strings.ToLower(fqdn)), Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl}, Txt: parts}
}

// dial opens the TCP connection through the outbound guard. A connection that
// cannot be made has sent nothing.
func (p *provider) dial(ctx context.Context) (net.Conn, error) {
	conn, err := p.env.Guard.Dialer(p.env.With(p.host)).DialContext(ctx, "tcp", p.server)
	if err != nil {
		kind := remote.Retryable
		if errors.Is(err, netguard.ErrRefused) {
			kind = remote.Terminal
		}
		return nil, &remote.Error{Kind: kind, Host: p.server, Msg: "rfc2136: the DNS server is unreachable", Err: err}
	}
	return conn, nil
}

// exchange sends m and reads the answer. sent says whether anything may have
// reached the server. The answer's TSIG is checked against the secret; the time
// it carries is judged by the injected clock.
func (p *provider) exchange(ctx context.Context, m *dns.Msg, signed bool) (in *dns.Msg, sent bool, err error) {
	ctx, cancel := clock.WithTimeout(ctx, exchangeLimit)
	defer cancel()
	conn, err := p.dial(ctx)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	dc := &dns.Conn{Conn: conn}
	if signed {
		dc.TsigSecret = map[string]string{p.keyName: p.secret}
		m.SetTsig(p.keyName, p.algorithm, fudge, p.env.Now().Unix())
	}
	sent = true // from here on the server may have seen it
	if err := dc.WriteMsg(m); err != nil {
		return nil, sent, err
	}
	in, err = dc.ReadMsg()
	if err != nil && !signed {
		return in, sent, err
	}
	if err != nil && in != nil {
		if errors.Is(err, dns.ErrAuth) && in.Rcode == dns.RcodeNotAuth {
			// The library does not verify an answer with this rcode (it is the rcode of
			// a TSIG failure). Taken as it is: believing a false NOTAUTH only makes an
			// update fail, it cannot make one succeed.
			return in, sent, nil
		}
		if t := in.IsTsig(); t != nil && (t.Error == dns.RcodeBadKey || t.Error == dns.RcodeBadSig || t.Error == dns.RcodeBadTime) {
			// The server says what it did not like; the answer is unsigned.
			return in, sent, nil
		}
	}
	// The library verifies the signature before checking its system clock.
	// For valid signatures, judge the time by our injected clock instead.
	if signed && in != nil && (err == nil || errors.Is(err, dns.ErrTime)) {
		if t := in.IsTsig(); t != nil {
			if withinFudge(p.env.Now(), t) {
				err = nil
			} else {
				err = dns.ErrTime
			}
		}
	}
	return in, sent, err
}

func withinFudge(now time.Time, t *dns.TSIG) bool {
	d := now.Unix() - int64(t.TimeSigned)
	if d < 0 {
		d = -d
	}
	return d <= int64(t.Fudge)
}

// failed turns what an exchange reports into a classified error. A failure
// after the message was sent leaves the outcome unknown.
func (p *provider) failed(what string, sent bool, err error) error {
	if _, ok := remote.As(err); ok {
		return err
	}
	kind := remote.Retryable
	if sent {
		kind = remote.Unknown
	}
	if errors.Is(err, dns.ErrTime) {
		return cause.With(&remote.Error{Kind: kind, Host: p.server, Msg: "rfc2136: " + what + ": the answer carries a time outside the window of this host's clock", Err: err}, cause.DNSClockSkew, p.evidence(nil))
	}
	return &remote.Error{Kind: kind, Host: p.server, Msg: "rfc2136: " + what + ": no usable answer", Err: err}
}

// verdict classifies the answer to an update.
func (p *provider) verdict(what string, in *dns.Msg) error {
	if t := in.IsTsig(); t != nil {
		switch t.Error {
		case dns.RcodeBadKey, dns.RcodeBadSig:
			return cause.With(&remote.Error{Kind: remote.Unauthorized, Host: p.server, Msg: "rfc2136: " + what + ": the server did not accept the TSIG key (" + dns.RcodeToString[int(t.Error)] + ")"},
				cause.DNSKeyRejected, p.evidence(map[string]any{"reason": dns.RcodeToString[int(t.Error)]}))
		case dns.RcodeBadTime:
			return cause.With(&remote.Error{Kind: remote.Retryable, Host: p.server, Msg: "rfc2136: " + what + ": the server rejected the time of the update (BADTIME)"},
				cause.DNSClockSkew, p.evidence(nil))
		}
	}
	switch in.Rcode {
	case dns.RcodeSuccess:
		if in.IsTsig() == nil {
			return &remote.Error{Kind: remote.Unknown, Host: p.server, Msg: "rfc2136: " + what + ": the answer is not signed, so it is not believed"}
		}
		return nil
	case dns.RcodeNotAuth:
		return cause.With(&remote.Error{Kind: remote.Terminal, Host: p.server, Msg: "rfc2136: " + what + ": the server is not authoritative for the zone (NOTAUTH)"},
			cause.DNSNotAuthoritative, p.evidence(nil))
	case dns.RcodeRefused:
		return cause.With(&remote.Error{Kind: remote.Terminal, Host: p.server, Msg: "rfc2136: " + what + ": the server refused the update (REFUSED)"},
			cause.DNSUpdateRefused, p.evidence(nil))
	case dns.RcodeServerFailure:
		return &remote.Error{Kind: remote.Unknown, Host: p.server, Msg: "rfc2136: " + what + ": the server failed (SERVFAIL); the update may or may not have been applied"}
	}
	return &remote.Error{Kind: remote.Terminal, Host: p.server, Msg: fmt.Sprintf("rfc2136: %s: the server answered %s", what, dns.RcodeToString[in.Rcode])}
}

// values returns the TXT values the server serves at fqdn, asked without
// recursion and without signature, as the validation is.
func (p *provider) values(ctx context.Context, fqdn string) ([]string, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(fqdn), dns.TypeTXT)
	q.RecursionDesired = false
	in, sent, err := p.exchange(ctx, q, false)
	if err != nil {
		return nil, p.failedRead(sent, err)
	}
	if in.Rcode != dns.RcodeSuccess && in.Rcode != dns.RcodeNameError {
		return nil, &remote.Error{Kind: remote.Retryable, Host: p.server, Msg: "rfc2136: reading back: the server answered " + dns.RcodeToString[in.Rcode]}
	}
	var out []string
	for _, rr := range in.Answer {
		if t, ok := rr.(*dns.TXT); ok && strings.EqualFold(t.Hdr.Name, dns.Fqdn(fqdn)) {
			out = append(out, strings.Join(t.Txt, ""))
		}
	}
	return out, nil
}

// failedRead: a read changes nothing, so whatever went wrong may be repeated.
func (p *provider) failedRead(sent bool, err error) error {
	if e, ok := remote.As(err); ok {
		return e
	}
	return &remote.Error{Kind: remote.Retryable, Host: p.server, Msg: "rfc2136: reading back failed", Err: err}
}

// update sends one update message and returns what it did. After an unknown
// outcome the name is read back: the wanted state means the update took effect.
func (p *provider) update(ctx context.Context, fqdn, value string, add bool) error {
	zone, err := p.updateZone(fqdn)
	if err != nil {
		return err
	}
	what := "add the challenge record"
	if !add {
		what = "remove the challenge record"
	}
	m := new(dns.Msg)
	m.SetUpdate(zone)
	if add {
		m.Insert([]dns.RR{txt(fqdn, value, ttl)})
	} else {
		m.Remove([]dns.RR{txt(fqdn, value, 0)}) // class NONE, TTL 0, this RDATA only
	}
	in, sent, err := p.exchange(ctx, m, true)
	if err == nil {
		err = p.verdict(what, in)
		if err == nil {
			return nil
		}
		if in.Rcode == dns.RcodeNotAuth && cause.Of(err).Code == cause.DNSNotAuthoritative && p.servesZone(ctx, zone) {
			return cause.With(&remote.Error{Kind: remote.Terminal, Host: p.server, Msg: "rfc2136: " + what + ": the authoritative server denied the update (NOTAUTH)"},
				cause.DNSUpdateRefused, p.evidence(nil))
		}
	} else {
		err = p.failed(what, sent, err)
	}
	if remote.KindOf(err) != remote.Unknown {
		return err
	}
	// The outcome is not known: read back before anything is repeated.
	have, rerr := p.values(ctx, fqdn)
	if rerr != nil {
		return err
	}
	if slices.Contains(have, value) == add {
		return nil
	}
	return err
}

// Present adds the value at fqdn unless the server serves it already. The name
// is read first, so a retry after a lost answer sends nothing twice.
func (p *provider) Present(ctx context.Context, fqdn, value string) error {
	if _, err := p.updateZone(fqdn); err != nil {
		return err
	}
	have, err := p.values(ctx, fqdn)
	if err != nil {
		return err
	}
	if slices.Contains(have, value) {
		return nil
	}
	return p.update(ctx, fqdn, value, true)
}

// signedAnswer is only for reconciling refused updates. Ordinary
// propagation reads are unsigned. The exchange verifies the MAC and time.
func (p *provider) signedAnswer(ctx context.Context, fqdn string, qtype uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(fqdn), qtype)
	q.RecursionDesired = false
	in, _, err := p.exchange(ctx, q, true)
	if err != nil || in == nil || !in.Response || in.Opcode != dns.OpcodeQuery || in.Id != q.Id ||
		!in.Authoritative || in.Truncated || len(in.Question) != 1 || in.Question[0].Qclass != dns.ClassINET ||
		in.Question[0].Qtype != qtype || !strings.EqualFold(in.Question[0].Name, q.Question[0].Name) {
		return nil
	}
	sig := in.IsTsig()
	if sig == nil || sig.Error != 0 || !strings.EqualFold(sig.Hdr.Name, p.keyName) || !strings.EqualFold(sig.Algorithm, p.algorithm) {
		return nil
	}
	return in
}

// Some primaries also use NOTAUTH for a policy denial. Verify the exact
// update zone, since a parent can answer authoritatively for a child name.
func (p *provider) servesZone(ctx context.Context, zone string) bool {
	in := p.signedAnswer(ctx, zone, dns.TypeSOA)
	if in == nil || in.Rcode != dns.RcodeSuccess || len(in.Answer) != 1 {
		return false
	}
	soa, ok := in.Answer[0].(*dns.SOA)
	return ok && soa.Hdr.Class == dns.ClassINET && strings.EqualFold(soa.Hdr.Name, zone)
}

// A primary can refuse both a publication and the subsequent cleanup of
// the journaled intent. Only a signed, authoritative answer for the exact
// owner can finish that cleanup.
func (p *provider) confirmsAbsent(ctx context.Context, fqdn, value string) bool {
	in := p.signedAnswer(ctx, fqdn, dns.TypeTXT)
	if in == nil {
		return false
	}
	if in.Rcode == dns.RcodeNameError {
		return len(in.Answer) == 0
	}
	if in.Rcode != dns.RcodeSuccess {
		return false
	}
	for _, rr := range in.Answer {
		t, ok := rr.(*dns.TXT)
		if !ok || t.Hdr.Class != dns.ClassINET || !strings.EqualFold(t.Hdr.Name, in.Question[0].Name) || strings.Join(t.Txt, "") == value {
			return false
		}
	}
	return true
}

// CleanUp removes exactly (fqdn, value). Other values at the name stay. A value
// that is not there is not an error: the server treats the delete as a no-op.
func (p *provider) CleanUp(ctx context.Context, fqdn, value string) error {
	err := p.update(ctx, fqdn, value, false)
	if err != nil && cause.Of(err).Code == cause.DNSUpdateRefused && p.confirmsAbsent(ctx, fqdn, value) {
		return nil
	}
	return err
}

// isName says whether s is a DNS name.
func isName(s string) bool {
	_, ok := dns.IsDomainName(s)
	return ok
}
