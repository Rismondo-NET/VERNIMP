// Package challenge answers the validation requests of a certificate authority
// on listeners of this server: HTTP-01 on port 80 and TLS-ALPN-01 on port 443.
//
// The listeners are open to anyone, so they know nothing but the answers of
// open orders. They are kept in memory only, are put back from the journal of
// the order that needs them, and are given out under the exact name they
// belong to. Every other request gets one and the same refusal.
package challenge

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/challenge/tlsalpn01"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

const pathPrefix = "/.well-known/acme-challenge/"

// tlsHold is how long a name keeps its TLS-ALPN-01 answer without being asked
// for again by its order. A name has one answer at a time there, so an order
// that waits for an operator must not keep every other one from being placed.
// An order that waits and does not ask any more loses its place after the same
// time.
const tlsHold = 5 * time.Minute

// tlsAgain is how long an order waits before it asks for its names again.
const tlsAgain = 15 * time.Second

// tlsWait is how long an order waits for its names before it gives up. An order
// in front normally needs seconds. One that is stuck loses its names in about 25
// minutes: 10 until its answer must be found, 10 of polls at the CA, 5 of the
// hold. After twice that time more is wrong than one stuck order.
const tlsWait = time.Hour

// Index holds the answers of the open orders of this process. One Index serves
// every tenant; each tenant's cell adds its answers through its own Definitions.
type Index struct {
	Clock clock.Clock
	// HTTPListen and TLSListen are the configured addresses. Empty is off.
	HTTPListen, TLSListen string
	// Ports a CA connects to. Empty is 80 and 443; tests set their own.
	HTTPPort, TLSPort string
	// Resolver finds the addresses of a name for the reachability check. Nil is
	// the resolver of the host.
	Resolver netguard.Resolver

	mu     sync.Mutex
	tokens map[string]map[string]answer // name, then token
	certs  map[string]answer            // name
	queue  []waiter                     // for names in certs, the oldest first
	misses *ratelimit.Limiter
}

type answer struct {
	value     string
	available func() bool
	cert      *tls.Certificate
	at        time.Time // when its order last asked for it (TLS-ALPN-01)
}

// Cell is the tenant a set of answers belongs to.
type Cell struct {
	// Allow refuses a name this tenant may not answer for. Nil allows all.
	Allow func(ctx context.Context, name string) error
	// Problem says why this tenant cannot use the listeners at all.
	Problem string
	// Available is false while the tenant is suspended: nothing of it is served.
	Available func() bool
}

func (x *Index) listen(method string) (address, key string) {
	if method == dnsprovider.TLSALPN01 {
		return x.TLSListen, "tls_validation_listen"
	}
	return x.HTTPListen, "http_validation_listen"
}

func (x *Index) ports() (httpPort, tlsPort string) {
	httpPort, tlsPort = "80", "443"
	if x.HTTPPort != "" {
		httpPort = x.HTTPPort
	}
	if x.TLSPort != "" {
		tlsPort = x.TLSPort
	}
	return
}

// put stores the answer of an order. Repeating it is not an error.
func (x *Index) put(method, name, value string, cell Cell) error {
	a := answer{value: value, available: cell.Available, at: x.Clock.Now()}
	if method == dnsprovider.HTTP01 {
		token, thumbprint, ok := strings.Cut(value, ".")
		if !ok || thumbprint == "" || !tokenText(token) {
			return remote.Errorf(remote.Terminal, "the CA sent a challenge token that is not usable")
		}
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.tokens == nil {
			x.tokens = map[string]map[string]answer{}
		}
		if x.tokens[name] == nil {
			x.tokens[name] = map[string]answer{}
		}
		x.tokens[name][token] = a
		return nil
	}
	kept, err := x.keep(name, a)
	if kept || err != nil {
		return err
	}
	// Making the key takes a moment, so it is not done under the lock.
	if a.cert, err = tlsalpn01.ChallengeCert(name, value); err != nil {
		return remote.New(remote.Terminal, "create the TLS-ALPN-01 certificate", err)
	}
	_, err = x.keep(name, a)
	return err
}

// keep gives a name its TLS-ALPN-01 answer, unless another order holds it or
// waits for it. It reports whether the answer is there; without a certificate it
// adds none. Only the queue of hold has a limit of its own, so this wait counts.
func (x *Index) keep(name string, a answer) (bool, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if reason := x.busy(name, a.value, a.at, x.queue); reason != "" {
		return false, &engine.Wait{After: tlsAgain, Reason: reason}
	}
	if held := x.certs[name]; held.value == a.value && held.cert != nil {
		held.at = a.at
		x.certs[name] = held
		return true, nil
	}
	if a.cert == nil {
		return false, nil
	}
	if x.certs == nil {
		x.certs = map[string]answer{}
	}
	x.certs[name] = a
	return true, nil
}

// waiter is an order that waits for TLS-ALPN-01 names. The queue is in the order
// in which they began to wait.
type waiter struct {
	order string // stays the same through the retries of the order
	names []string
	asked time.Time
	// waited counts the waits the order was told to make. The time in which it
	// was not run, for example under a hold of an operator, is not in it.
	waited time.Duration
}

// busy says why name cannot be given out for value: another order holds it, or
// one of the orders in older has waited longer for it. A name that is held for
// value already stays with it, whoever waits.
func (x *Index) busy(name, value string, now time.Time, older []waiter) string {
	if held, ok := x.certs[name]; ok && now.Before(held.at.Add(tlsHold)) {
		if held.value == value {
			return ""
		}
		return "another order is validating " + name + " with TLS-ALPN-01, which gives one answer per name at a time"
	}
	for _, w := range older {
		if now.Before(w.asked.Add(tlsHold)) && slices.Contains(w.names, name) {
			return "another order has waited longer for " + name + ", which can have one TLS-ALPN-01 answer at a time"
		}
	}
	return ""
}

// hold gives an order all of its TLS-ALPN-01 names or none. An order that has to
// wait gives up the names it had, so two orders never wait for each other, and
// gets a place in the queue, so later orders do not overtake it. An answer that
// is already there is still served until another order needs the name.
func (x *Index) hold(order string, answers map[string]string, cell Cell) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	now := x.Clock.Now()
	x.queue = slices.DeleteFunc(x.queue, func(w waiter) bool { return !now.Before(w.asked.Add(tlsHold)) })
	place := slices.IndexFunc(x.queue, func(w waiter) bool { return w.order == order })
	if place < 0 {
		place = len(x.queue)
		x.queue = append(x.queue, waiter{order: order, asked: now})
	}
	names, reason := slices.Sorted(maps.Keys(answers)), ""
	for _, name := range names {
		if reason = x.busy(name, answers[name], now, x.queue[:place]); reason != "" {
			break
		}
	}
	if reason != "" {
		for name, value := range answers {
			if held, ok := x.certs[name]; ok && held.value == value {
				held.at = time.Time{}
				x.certs[name] = held
			}
		}
		w := &x.queue[place]
		w.waited += min(now.Sub(w.asked), tlsAgain)
		w.names, w.asked = names, now
		if w.waited < tlsWait {
			return &engine.Wait{After: tlsAgain, Free: true, Reason: reason}
		}
		x.queue = slices.Delete(x.queue, place, place+1)
		return &engine.Parked{Code: cause.Failed, Reason: "gave up waiting after " + tlsWait.String() + ": " + reason}
	}
	x.queue = slices.Delete(x.queue, place, place+1)
	if x.certs == nil {
		x.certs = map[string]answer{}
	}
	for name, value := range answers {
		held := x.certs[name]
		if held.value != value {
			held = answer{value: value, available: cell.Available} // Present adds the certificate
		}
		held.at = now
		x.certs[name] = held
	}
	return nil
}

// drop removes one answer and nothing else that is known under the name.
func (x *Index) drop(method, name, value string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if method == dnsprovider.TLSALPN01 {
		if x.certs[name].value == value {
			delete(x.certs, name)
		}
		return
	}
	token, _, _ := strings.Cut(value, ".")
	if x.tokens[name][token].value == value {
		delete(x.tokens[name], token)
	}
	if len(x.tokens[name]) == 0 {
		delete(x.tokens, name)
	}
}

func (x *Index) token(name, token string) (string, bool) {
	x.mu.Lock()
	a, ok := x.tokens[name][token]
	x.mu.Unlock()
	return a.value, ok && (a.available == nil || a.available())
}

func (x *Index) certificate(name string) *tls.Certificate {
	x.mu.Lock()
	a, ok := x.certs[name]
	x.mu.Unlock()
	if !ok || (a.available != nil && !a.available()) {
		return nil
	}
	return a.cert
}

// tokenText accepts the base64url alphabet of a token (RFC 8555, section 8.1).
func tokenText(s string) bool {
	return s != "" && len(s) <= 256 && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}) < 0
}

// recordName is a name of an order as the answers are kept under.
func recordName(fqdn string) string { return strings.ToLower(strings.TrimSuffix(fqdn, ".")) }

// requestHost is the name in a Host header, without the port that may follow
// it. A header of any other form belongs to no name.
func requestHost(s string) string {
	host, port, found := strings.Cut(s, ":")
	if _, err := strconv.ParseUint(port, 10, 16); found && (err != nil || port[0] == '0') {
		return ""
	}
	return strings.ToLower(host)
}

// ServeHTTP answers HTTP-01. A request that is not for an answer of an open
// order gets the same empty 404, whether the name is known here or not, and a
// source that keeps asking for others gets no more of them. Hits are not
// limited, so a flood through a shared proxy address cannot hide an answer.
func (x *Index) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// The path as it was sent: another spelling of it is not the one of a CA.
	token, ok := strings.CutPrefix(r.URL.EscapedPath(), pathPrefix)
	if ok && (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.RawQuery == "" && !r.URL.ForceQuery {
		if value, found := x.token(requestHost(r.Host), token); found {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(value))
			return
		}
	}
	x.mu.Lock()
	if x.misses == nil {
		x.misses = &ratelimit.Limiter{Clock: x.Clock, Burst: 60, Every: time.Second}
	}
	misses := x.misses
	x.mu.Unlock()
	if allowed, _ := misses.Allow(ratelimit.SourceKey(sourceAddress(r.RemoteAddr))); !allowed {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

var errNoAnswer = errors.New("no validation is open")

// TLSConfig answers TLS-ALPN-01: only a client that offers nothing but the
// validation protocol, and only for a name with an open order.
func (x *Index) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"acme-tls/1"}, SessionTicketsDisabled: true,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == "acme-tls/1" {
				if cert := x.certificate(strings.ToLower(hello.ServerName)); cert != nil {
					return cert, nil
				}
			}
			return nil, errNoAnswer
		}}
}

// off says how to open a listener that is not configured.
func (x *Index) off(method string) string {
	if address, _ := x.listen(method); address != "" {
		return ""
	}
	return "the " + strings.ToUpper(method) + " listener of this server is off. A server administrator turns it on under Settings > Server settings > Listeners"
}

// Definitions are the validation providers of one tenant.
func (x *Index) Definitions(cell Cell) []dnsprovider.Definition {
	build := func(method string) func(_ secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
		return func(_ secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
			return &provider{x: x, method: method, cell: cell, env: env}, nil
		}
	}
	return []dnsprovider.Definition{
		{ID: "http-01", DisplayName: "HTTP-01 through this server", Challenge: dnsprovider.HTTP01, Problem: cmp.Or(cell.Problem, x.off(dnsprovider.HTTP01)), New: build(dnsprovider.HTTP01),
			Help: "VERNIMP answers the CA on port 80 under the name itself. The names must lead to this server, or the web server there must forward /.well-known/acme-challenge/ to it. Wildcards need a DNS provider."},
		{ID: "tls-alpn-01", DisplayName: "TLS-ALPN-01 through this server", Challenge: dnsprovider.TLSALPN01, Problem: cmp.Or(cell.Problem, x.off(dnsprovider.TLSALPN01)), New: build(dnsprovider.TLSALPN01),
			Help: "VERNIMP answers the CA on port 443 under the name itself. The names must lead to this server, or the proxy there must pass their TLS connections through unopened. Wildcards need a DNS provider."},
	}
}
