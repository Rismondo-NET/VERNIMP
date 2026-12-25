// Package netguard is the only way product code opens an outbound connection.
// A Guard enforces which addresses may be reached, refuses loopback, link-local
// and metadata ranges, resolves a name once and pins the address, and does not
// follow redirects to other hosts.
package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ErrRefused is wrapped by every refusal of the guard.
var ErrRefused = errors.New("netguard: refused")

// ErrBlockedAddress marks a refusal that a destination address list cannot override.
var ErrBlockedAddress = fmt.Errorf("%w: blocked address", ErrRefused)

// These markers distinguish existing policy refusals without parsing a resolver
// error or including the host, resolved addresses or configured lists in a job.
var (
	ErrAddressPin     = fmt.Errorf("%w: not the configured destination address", ErrRefused)
	ErrAddressOutside = fmt.Errorf("%w: outside the address list of its environment", ErrRefused)
	ErrPublicOnly     = fmt.Errorf("%w: private or loopback and this service must be public", ErrRefused)
	ErrLoopback       = fmt.Errorf("%w: loopback and the profile does not allow it", ErrBlockedAddress)
	ErrPrivateOnly    = fmt.Errorf("%w: public and the object is restricted to private addresses", ErrRefused)
)

// Refusal returns only a fixed marker, never the surrounding transport error.
func Refusal(err error) error {
	for _, marker := range []error{ErrTenantNetwork, ErrAddressPin, ErrAddressOutside, ErrPublicOnly, ErrLoopback, ErrPrivateOnly, ErrBlockedAddress, ErrRefused} {
		if errors.Is(err, marker) {
			return marker
		}
	}
	return nil
}

// Resolver resolves a host name. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Policy says what one client may reach. An address is allowed when it is not
// in a forbidden range and meets the address constraints. Within also binds
// loopback, and when combined with Hosts it requires a listed host.
type Policy struct {
	// ExactIP additionally requires the actual destination, before address
	// translation. A translated address is not a substitute for an IP pin.
	ExactIP       netip.Addr
	CIDRs         []netip.Prefix
	Hosts         []string // exact host names or address literals
	AllowLoopback bool
	PrivateOnly   bool // additionally refuse every public address (lab objects)
	// PublicOnly refuses private, loopback and shared (CGNAT) answers even
	// when the name is on the allowlist. Private CAs have a separate exact policy.
	PublicOnly bool
	// PrivateWithin, when set, limits private answers to these addresses.
	// Public answers still need to match the rest of the policy.
	PrivateWithin *AddressList
	// Within, when set, is the configured address list of the environment the
	// object belongs to. Nothing outside it is reached, loopback included.
	Within *AddressList
	// CurrentWithin lets a device dialer refuse an outdated configuration,
	// including when it already pinned an answer before a withdrawal.
	CurrentWithin func() *AddressList
	// Tenant, when set, limits non-public destinations to the ranges of the
	// tenant the object belongs to, for Purpose (and Environment, for device
	// ranges). Loopback is refused for a restricted tenant whatever the rest
	// of the policy says. nil is the combined cell and changes nothing.
	Tenant      *TenantScope
	Purpose     Purpose
	Environment string
}

// Always forbidden, whatever the policy: cloud metadata and platform
// addresses.
var metadata = []netip.Addr{
	netip.MustParseAddr("100.100.100.200"),
	netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("168.63.129.16"), // Azure platform address
}

var (
	cgnat     = netip.MustParsePrefix("100.64.0.0/10")
	thisNet   = netip.MustParsePrefix("0.0.0.0/8")
	nat64     = netip.MustParsePrefix("64:ff9b::/96")
	siit      = netip.MustParsePrefix("::ffff:0:0:0/96")
	sixToFour = netip.MustParsePrefix("2002::/16")
	v4Compat  = netip.MustParsePrefix("::/96")
	// localNAT64 is the local-use translation prefix of RFC 8215. Where the
	// IPv4 address sits depends on the prefix length the operator chose, so the
	// address cannot be read out of it reliably and the whole range is refused.
	localNAT64 = netip.MustParsePrefix("64:ff9b:1::/48")
	teredo     = netip.MustParsePrefix("2001::/32")
)

// unwrap returns the IPv4 address an IPv6 address embeds, so that the checks
// look at where the traffic would end up: IPv4-mapped, NAT64, 6to4, Teredo and
// SIIT and the deprecated IPv4-compatible forms.
func unwrap(addr netip.Addr) netip.Addr {
	a := addr.Unmap()
	if !a.Is6() {
		return a
	}
	b := a.As16()
	switch {
	case nat64.Contains(a), siit.Contains(a), v4Compat.Contains(a) && a != netip.IPv6Unspecified() && a != netip.IPv6Loopback():
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
	case teredo.Contains(a):
		// The client's IPv4 address is stored inverted in the last 32 bits.
		return netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})
	}
	return a
}

// Check decides whether addr, reached through host, is allowed.
func (p Policy) Check(host string, addr netip.Addr) error {
	a, shown := unwrap(addr), addr.Unmap()
	refuse := func(why string) error { return fmt.Errorf("%w: %s (%s) %s", ErrRefused, host, shown, why) }
	block := func(why string) error { return fmt.Errorf("%w: %s (%s) %s", ErrBlockedAddress, host, shown, why) }
	marked := func(reason error) error { return fmt.Errorf("%w: %s (%s)", reason, host, shown) }
	if !a.IsValid() || addr.Zone() != "" || a.IsUnspecified() || thisNet.Contains(a) {
		return block("is not a usable address")
	}
	if localNAT64.Contains(a) {
		return block("is in the local-use NAT64 range 64:ff9b:1::/48, which does not say which IPv4 address it reaches")
	}
	if a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsInterfaceLocalMulticast() {
		return block("is link-local or multicast")
	}
	if a == netip.MustParseAddr("255.255.255.255") {
		return block("is broadcast")
	}
	for _, m := range metadata {
		if a == m {
			return block("is a metadata or platform address")
		}
	}
	if cgnat.Contains(a) {
		return block("is in the shared address space 100.64.0.0/10")
	}
	if err := p.tenantCheck(addr); err != nil {
		// Without the address: a tenant must not learn where a name leads in
		// a network that is not its own.
		return fmt.Errorf("%w: %s", err, host)
	}
	if p.PrivateWithin != nil && destinationSpecialPurpose(a) {
		return block("is in a special-purpose range")
	}
	if p.ExactIP.IsValid() && addr.Unmap() != p.ExactIP {
		return marked(ErrAddressPin)
	}
	if p.Within != nil {
		if !p.Within.Allows(host, addr) {
			return marked(ErrAddressOutside)
		}
		if len(p.Hosts) != 0 && !p.allowsHost(host) {
			return refuse("is outside the host allowlist")
		}
	}
	if p.PublicOnly && (a.IsPrivate() || a.IsLoopback()) {
		return marked(ErrPublicOnly)
	}
	if a.IsLoopback() {
		if p.AllowLoopback {
			return nil
		}
		return marked(ErrLoopback)
	}
	if p.PrivateOnly && !a.IsPrivate() {
		return marked(ErrPrivateOnly)
	}
	if a.IsPrivate() && p.PrivateWithin != nil && !p.PrivateWithin.Allows(host, a) {
		return refuse("is outside the destination's private address list")
	}
	if p.Within != nil {
		return nil
	}
	for _, c := range p.CIDRs {
		if c.Contains(a) {
			return nil
		}
	}
	if p.allowsHost(host) {
		return nil
	}
	return refuse("is outside the allowlist")
}

func (p Policy) allowsHost(host string) bool {
	for _, h := range p.Hosts {
		if strings.EqualFold(strings.TrimSuffix(h, "."), strings.TrimSuffix(host, ".")) {
			return true
		}
	}
	return false
}

var errNoAddress = errors.New("has no address")

// NoAddress reports whether err of a lookup says that the name has no address.
// Any other error of a lookup says nothing about the name.
func NoAddress(err error) bool {
	var lookup *net.DNSError
	return errors.Is(err, errNoAddress) || errors.As(err, &lookup) && lookup.IsNotFound
}

// Resolve returns every address host stands for: the literal itself, or the
// answers of the resolver. It does not apply a policy.
func (g *Guard) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	r := g.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, g.lookupError(host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("netguard: %s %w", host, errNoAddress)
	}
	return addrs, nil
}

// Guard creates guarded dialers and clients.
type Guard struct {
	Resolver Resolver // nil: system resolver
	// LoopbackForTests lets every dialer reach loopback addresses whatever the
	// policy says, so that tests can use doubles with objects whose environment
	// is production. Only the application's test options set it; the repository
	// rules forbid it anywhere else.
	LoopbackForTests bool
	// LookupFailed is set for a tenant that must not learn which DNS servers
	// this server asks. It receives the complete error of a failed lookup, and
	// the error the caller gets names no server.
	LookupFailed func(host string, err error)
}

func (g *Guard) lookupError(host string, err error) error {
	if g.LookupFailed != nil {
		g.LookupFailed(host, err)
		// The text of a resolver error can hold addresses too, such as those
		// of the socket. Only its kind is passed on.
		safe := &net.DNSError{Name: host, Err: "no usable answer from DNS"}
		var said *net.DNSError
		if errors.As(err, &said) {
			safe.IsNotFound, safe.IsTimeout, safe.IsTemporary = said.IsNotFound, said.IsTimeout, said.IsTemporary
		}
		if safe.IsNotFound {
			safe.Err = "no such host"
		}
		for _, stopped := range []error{context.Canceled, context.DeadlineExceeded} {
			if errors.Is(err, stopped) {
				safe.UnwrapErr = stopped
			}
		}
		err = safe
	}
	return fmt.Errorf("netguard: resolve %s: %w", host, err)
}

// Dialer is a guarded dialer for one policy. It resolves each host once and
// keeps using that address for its whole life.
type Dialer struct {
	policy      Policy
	resolver    Resolver
	lookupError func(host string, err error) error
	mu          sync.Mutex
	pinned      map[string]netip.Addr
	// dial is replaced by tests to observe the address actually dialled.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Dialer returns a dialer bound to p.
func (g *Guard) Dialer(p Policy) *Dialer {
	if g.LoopbackForTests {
		p.AllowLoopback, p.PublicOnly = true, false
	}
	r := g.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	return &Dialer{policy: p, resolver: r, lookupError: g.lookupError, pinned: map[string]netip.Addr{}, dial: d.DialContext}
}

func (d *Dialer) resolve(ctx context.Context, host string) (netip.Addr, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.policy.CurrentWithin != nil && d.policy.CurrentWithin() != d.policy.Within {
		return netip.Addr{}, fmt.Errorf("%w: device addresses changed. Check the destination again", ErrRefused)
	}
	if a, ok := d.pinned[host]; ok {
		// A pinned answer is judged again against the tenant's current
		// ranges, so a withdrawn range stops a dialer that is still in use.
		if err := d.policy.tenantCheck(a); err != nil {
			return netip.Addr{}, fmt.Errorf("%w: %s", err, host)
		}
		return a, nil
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		addrs, err = d.resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return netip.Addr{}, d.lookupError(host, err)
		}
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("netguard: %s has no address", host)
	}
	if d.policy.CurrentWithin != nil && d.policy.CurrentWithin() != d.policy.Within {
		return netip.Addr{}, fmt.Errorf("%w: device addresses changed during lookup. Check the destination again", ErrRefused)
	}
	// Every returned address must be acceptable: a name that also points at a
	// forbidden address is refused rather than partly used.
	for _, a := range addrs {
		if err := d.policy.Check(host, a); err != nil {
			return netip.Addr{}, err
		}
	}
	pick := addrs[0]
	for _, a := range addrs {
		if a.Unmap().Is4() {
			pick = a
			break
		}
	}
	d.pinned[host] = pick.Unmap()
	return d.pinned[host], nil
}

// Pin resolves and checks the address before a caller reports that resolution succeeded.
func (d *Dialer) Pin(ctx context.Context, host string) error {
	_, err := d.resolve(ctx, host)
	return err
}

// DialContext dials host:port after the policy check, using the pinned address.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("netguard: bad address %q: %w", address, err)
	}
	a, err := d.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	return d.dial(ctx, network, net.JoinHostPort(a.String(), port))
}

// Options configure a guarded HTTP client.
type Options struct {
	TLS               *tls.Config
	Timeout           time.Duration
	DisableKeepAlives bool
}

// Client returns an HTTP client that only reaches what p allows. It never uses
// a proxy from the environment.
func (g *Guard) Client(p Policy, o Options) *http.Client {
	return g.Dialer(p).Client(o)
}

// Client uses this dialer's policy and any addresses already pinned on it.
func (d *Dialer) Client(o Options) *http.Client {
	if o.Timeout == 0 {
		o.Timeout = 30 * time.Second
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSClientConfig:       o.TLS,
		DisableKeepAlives:     o.DisableKeepAlives,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: o.Timeout,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   o.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			first := via[0].URL
			if req.URL.Host != first.Host || req.URL.Scheme != first.Scheme {
				return fmt.Errorf("%w: redirect from %s to another host or scheme", ErrRefused, first.Host)
			}
			if len(via) >= 5 {
				return fmt.Errorf("%w: too many redirects", ErrRefused)
			}
			return nil
		},
	}
}
