package challenge

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type secret = vault.Secret

// provider answers for the names of one profile. It writes nothing outside
// this process.
type provider struct {
	x      *Index
	method string
	cell   Cell
	env    dnsprovider.Env
}

var _ dnsprovider.Listening = (*provider)(nil)

func (p *provider) PropagationDelay() time.Duration { return 0 }

// Hosts is empty: the listener is this server, so there is no service to pause.
func (p *provider) Hosts() []string { return nil }

func (p *provider) Present(ctx context.Context, fqdn, value string) error {
	name := recordName(fqdn)
	if dnsplan.ZoneOf(name, p.env.Zones) == "" {
		return remote.Errorf(remote.Terminal, "%s is not one of the names of this profile", name)
	}
	if err := p.allowed(ctx, name); err != nil {
		p.x.drop(p.method, name, value)
		return err
	}
	return p.x.put(p.method, name, value, p.cell)
}

// Hold matters for TLS-ALPN-01 only: HTTP-01 gives every order a path of its own.
func (p *provider) Hold(ctx context.Context, order string, answers map[string]string) error {
	if p.method != dnsprovider.TLSALPN01 {
		return nil
	}
	names := map[string]string{}
	for fqdn, value := range answers {
		name := recordName(fqdn)
		if err := p.allowed(ctx, name); err != nil {
			return err
		}
		names[name] = value
	}
	return p.x.hold(order, names, p.cell)
}

// allowed carries the same cause as a name that leads elsewhere, because the CA
// gets no answer either way.
func (p *provider) allowed(ctx context.Context, name string) error {
	if p.x.off(p.method) != "" {
		return p.unreachable(remote.Terminal, name, listenerOff, "")
	}
	if p.cell.Allow == nil {
		return nil
	}
	err := p.cell.Allow(ctx, name)
	if err == nil {
		return nil
	}
	reason := permissionRefused
	if wait := new(engine.Wait); errors.As(err, &wait) {
		reason = permissionWaiting
	}
	return cause.With(err, cause.NameUnreachable, map[string]any{"name": name, "method": p.method, "reason": reason})
}

func (p *provider) unreachable(kind remote.Kind, name, reason, found string) error {
	c := cause.Cause{Code: cause.NameUnreachable, Evidence: map[string]any{"name": name, "method": p.method, "reason": reason}}
	if found != "" {
		c.Evidence["found"] = found
	}
	return cause.With(remote.Errorf(kind, "%s", strings.TrimSuffix(cause.Sentence(c, false), ".")), c.Code, c.Evidence)
}

func (p *provider) Ready(ctx context.Context, names ...string) error {
	if len(names) == 0 {
		names = p.env.Zones
	}
	for _, name := range names {
		if err := p.allowed(ctx, recordName(name)); err != nil {
			return err
		}
	}
	return nil
}

func (p *provider) CleanUp(_ context.Context, fqdn, value string) error {
	p.x.drop(p.method, recordName(fqdn), value)
	return nil
}

// Why a name does not reach the listener: the evidence "reason" of
// cause.NameUnreachable, whose sentences say what to do about each.
const (
	unresolved     = "unresolved"
	addressRefused = "address_refused"
	noAnswer       = "no_answer"
	otherServer    = "other_server"
	redirected     = "redirected"
	listenerOff    = "listener_off"

	permissionWaiting = "permission_waiting"
	permissionRefused = "permission_refused"
)

// maxAddresses bounds the addresses of one name that are asked.
const maxAddresses = 8

// Reach asks every address of the name. An address that cannot be connected to
// is passed over when another one gives the answer, as a CA does; an address
// where something else answers is a failure, because the CA may ask that one.
func (p *provider) Reach(ctx context.Context, fqdn, value string) error {
	name := recordName(fqdn)
	fail := func(reason, found string) error { return p.unreachable(remote.Retryable, name, reason, found) }
	ctx, cancel := clock.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	guard := *p.env.Guard
	if p.x.Resolver != nil {
		guard.Resolver = p.x.Resolver
	}
	policy := p.env.With(name)
	policy.PrivateWithin = withOwnAddresses(policy.PrivateWithin)
	addrs, err := guard.PerAddress(ctx, name, policy, maxAddresses)
	if err != nil && !netguard.NoAddress(err) {
		// The resolver failed. That says nothing about where the name leads.
		return remote.Errorf(remote.Retryable, "the address of %s could not be looked up. Check the DNS servers of this host", name)
	}
	var served, refused bool
	var silent []string
	for _, a := range addrs {
		reason, found := p.ask(ctx, a.Dialer, name, value)
		switch reason {
		case "":
			served = true
		case addressRefused:
			refused = true
		case noAnswer:
			family := "IPv4"
			if a.Address.Is6() {
				family = "IPv6"
			}
			if !slices.Contains(silent, family) {
				silent = append(silent, family)
			}
		default:
			return fail(reason, found)
		}
	}
	switch {
	case served:
		return nil
	case len(silent) != 0:
		slices.Sort(silent)
		return fail(noAnswer, strings.Join(silent, " and "))
	case refused:
		return fail(addressRefused, "")
	}
	return fail(unresolved, "")
}

// ask makes one request. An empty reason is the expected answer.
func (p *provider) ask(ctx context.Context, d *netguard.Dialer, name, value string) (reason, found string) {
	httpPort, tlsPort := p.x.ports()
	if p.method == dnsprovider.TLSALPN01 {
		ctx, cancel := clock.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		// Dial once by itself: a TLS failure after a connection means that
		// something else is there.
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(name, tlsPort))
		if err != nil {
			return dialReason(err), ""
		}
		_ = conn.Close()
		if d.ValidateACMETLS(ctx, name, tlsPort, sha256.Sum256([]byte(value)), p.env.Now()) != nil {
			return otherServer, ""
		}
		return "", ""
	}
	token, _, _ := strings.Cut(value, ".")
	status, body, err := d.GetACMEToken(ctx, name, httpPort, tlsPort, token)
	var elsewhere *netguard.ACMERedirect
	switch {
	case errors.As(err, &elsewhere):
		return redirected, printable(elsewhere.Host)
	case err != nil:
		return dialReason(err), ""
	case status == 200 && body == value:
		return "", ""
	case status == 200:
		return otherServer, "it answers with different content"
	}
	return otherServer, "HTTP status " + strconv.Itoa(status)
}

func dialReason(err error) string {
	if errors.Is(err, netguard.ErrRefused) {
		return addressRefused
	}
	return noAnswer
}

// printable keeps a host that another server named to the characters of one.
func printable(host string) string {
	host = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-_:[]", r) {
			return r
		}
		return -1
	}, host)
	if len(host) > 100 {
		host = host[:100]
	}
	if host == "" {
		return "another address"
	}
	return host
}

// withOwnAddresses adds the private addresses of this server, where a name for
// the listener normally leads in an internal network.
func withOwnAddresses(list *netguard.AddressList) *netguard.AddressList {
	var out netguard.AddressList
	if list != nil {
		out = *list
		out.Prefixes = slices.Clone(list.Prefixes)
	}
	local, _ := net.InterfaceAddrs()
	for _, item := range local {
		if n, ok := item.(*net.IPNet); ok {
			if a, ok := netip.AddrFromSlice(n.IP); ok && a.Unmap().IsPrivate() {
				a = a.Unmap()
				out.Prefixes = append(out.Prefixes, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	return &out
}
