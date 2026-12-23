package challenge

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	name  = "www.example.test"
	value = "token-1.thumbprint"
)

type addresses []string

func (a addresses) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	if len(a) == 0 {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	var out []netip.Addr
	for _, s := range a {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

type brokenResolver struct{ err error }

func (r brokenResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, r.err
}

func index() *Index {
	// The certificates of TLS-ALPN-01 are dated by the real clock, which must not
	// be ahead of this one.
	return &Index{Clock: clock.NewFake(clock.Real().Now().Add(time.Minute)), HTTPListen: "0.0.0.0:80", TLSListen: "0.0.0.0:443"}
}

func listening(t *testing.T, x *Index, method string, cell Cell, policy netguard.Policy, names ...string) dnsprovider.Listening {
	t.Helper()
	def, err := dnsprovider.NewRegistry(x.Definitions(cell)...).Lookup(method)
	if err != nil || def.Challenge != method {
		t.Fatalf("%v %v", def.Challenge, err)
	}
	p, err := def.New(vault.NewSecret([]byte("{}")), dnsprovider.Env{Guard: &netguard.Guard{}, Policy: policy, Now: x.Clock.Now, Zones: names})
	if err != nil {
		t.Fatal(err)
	}
	return p.(dnsprovider.Listening)
}

func ask(x *Index, method, host, path, source string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://placeholder.example.test"+path, nil)
	r.Host, r.RemoteAddr = host, net.JoinHostPort(source, "4000")
	w := httptest.NewRecorder()
	x.ServeHTTP(w, r)
	return w
}

func TestTheListenerServesOneAnswerUnderItsNameAndNothingElse(t *testing.T) {
	x := index()
	p := listening(t, x, dnsprovider.HTTP01, Cell{}, netguard.Policy{}, "example.test")
	if err := p.Present(t.Context(), name+".", value); err != nil {
		t.Fatal(err)
	}
	const path = "/.well-known/acme-challenge/token-1"
	for _, host := range []string{name, "WWW.example.test:80", name + ":8080"} {
		if w := ask(x, "GET", host, path, "203.0.113.5"); w.Code != 200 || w.Body.String() != value {
			t.Errorf("%s: %d %q", host, w.Code, w.Body)
		}
	}
	miss := ask(x, "GET", "unknown.example.test", "/", "203.0.113.5")
	for _, r := range [][3]string{
		{"GET", "other.example.test", path}, {"GET", "", path}, {"GET", name, "/.well-known/acme-challenge/token-2"},
		{"GET", name, "/.well-known/acme-challenge/"}, {"GET", name, path + "/"}, {"GET", name, path + "?a=b"}, {"GET", name, "/"},
		{"GET", name, "/api/v1/session"}, {"POST", name, path}, {"DELETE", name, path},
		// Other spellings of the name, the port and the path.
		{"GET", name + ".", path}, {"GET", name + ":", path}, {"GET", name + ":http", path}, {"GET", name + ":0", path}, {"GET", name + ":080", path},
		{"GET", name + ":65536", path}, {"GET", name + ":80:80", path}, {"GET", "[" + name + "]:80", path}, {"GET", "user@" + name, path},
		{"GET", name, "/.well-known/acme-challenge/token%2D1"}, {"GET", name, "/.well-known/acme%2dchallenge/token-1"},
		{"GET", name, "/%2Ewell-known/acme-challenge/token-1"}, {"GET", name, "/.well-known/acme-challenge%2Ftoken-1"},
		{"GET", name, "//.well-known/acme-challenge/token-1"}, {"GET", name, "/x/../.well-known/acme-challenge/token-1"}, {"GET", name, path + "?"},
	} {
		w := ask(x, r[0], r[1], r[2], "203.0.113.5")
		if w.Code != 404 || w.Body.Len() != 0 || len(w.Header()) != len(miss.Header()) {
			t.Errorf("%v: %d %q %v differs from any other miss %v", r, w.Code, w.Body, w.Header(), miss.Header())
		}
	}
	if err := p.CleanUp(t.Context(), name, "token-1.other"); err != nil || ask(x, "GET", name, path, "203.0.113.5").Code != 200 {
		t.Error("another value removed the answer")
	}
	if err := p.CleanUp(t.Context(), name, value); err != nil || ask(x, "GET", name, path, "203.0.113.5").Code != 404 {
		t.Error("the answer outlived its order")
	}
}

func TestASourceThatGuessesIsLimitedAndTheAnswerStaysAvailable(t *testing.T) {
	x := index()
	if err := listening(t, x, dnsprovider.HTTP01, Cell{}, netguard.Policy{}, name).Present(t.Context(), name, value); err != nil {
		t.Fatal(err)
	}
	last := 0
	for i := range 100 {
		last = ask(x, "GET", name, pathPrefix+"guess-"+strconv.Itoa(i), "203.0.113.5").Code
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("the last guess got %d", last)
	}
	if c := ask(x, "GET", name, pathPrefix+"guess", "203.0.113.6").Code; c != 404 {
		t.Errorf("another source got %d", c)
	}
	if c := ask(x, "GET", name, pathPrefix+"token-1", "203.0.113.5").Code; c != 200 {
		t.Errorf("the answer got %d", c)
	}
}

func TestATenantAnswersOnlyForNamesOfItsOwnAndWhileItRuns(t *testing.T) {
	x := index()
	refused := errors.New("not yours")
	running := true
	mine := Cell{Available: func() bool { return running }, Allow: func(_ context.Context, n string) error {
		if n != name {
			return refused
		}
		return nil
	}}
	p := listening(t, x, dnsprovider.HTTP01, mine, netguard.Policy{}, "example.test")
	if err := p.Present(t.Context(), "other.example.test", value); !errors.Is(err, refused) {
		t.Errorf("a foreign name: %v", err)
	}
	if err := p.Ready(t.Context()); !errors.Is(err, refused) {
		t.Errorf("a zone with foreign names: %v", err)
	}
	if err := p.Present(t.Context(), "www.example.org", value); err == nil {
		t.Error("a name outside the profile was accepted")
	}
	if err := p.Present(t.Context(), name, value); err != nil {
		t.Fatal(err)
	}
	if c := ask(x, "GET", name, pathPrefix+"token-1", "203.0.113.5").Code; c != 200 {
		t.Errorf("own name: %d", c)
	}
	running = false
	if c := ask(x, "GET", name, pathPrefix+"token-1", "203.0.113.5").Code; c != 404 {
		t.Errorf("a suspended tenant still answers: %d", c)
	}
}

func TestAListenerThatIsOffSaysWhichSettingOpensIt(t *testing.T) {
	x := index()
	x.HTTPListen, x.TLSListen = "", ""
	for method, setting := range map[string]string{dnsprovider.HTTP01: "http_validation_listen", dnsprovider.TLSALPN01: "tls_validation_listen"} {
		p := listening(t, x, method, Cell{}, netguard.Policy{}, name)
		for what, err := range map[string]error{"ready": p.Ready(t.Context()), "present": p.Present(t.Context(), name, value)} {
			if err == nil || !strings.Contains(err.Error(), setting) || reason(err) != listenerOff || remote.KindOf(err) != remote.Terminal {
				t.Errorf("%s: %s: %v", method, what, err)
			}
		}
	}
}

// serve opens a real listener for the index on one loopback address.
func serve(t *testing.T, x *Index, address string) {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(address, "0"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: x}}
	srv.Start()
	t.Cleanup(srv.Close)
	_, x.HTTPPort, _ = net.SplitHostPort(l.Addr().String())
	s, err := net.Listen("tcp", net.JoinHostPort(address, "0"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- x.ServeTLS(ctx, Bounded(s)) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	_, x.TLSPort, _ = net.SplitHostPort(s.Addr().String())
}

func reason(err error) any { return cause.Of(err).Evidence["reason"] }

func TestANameIsReachedOverIPv6Only(t *testing.T) {
	for _, method := range []string{dnsprovider.HTTP01, dnsprovider.TLSALPN01} {
		x := index()
		serve(t, x, "::1")
		x.Resolver = addresses{"::1"}
		p := listening(t, x, method, Cell{}, netguard.Policy{AllowLoopback: true}, name)
		if err := p.Present(t.Context(), name, value); err != nil {
			t.Fatal(err)
		}
		if err := p.Reach(t.Context(), name, value); err != nil {
			t.Errorf("%s: %v", method, err)
		}
		// A CA falls back from an address that does not answer.
		x.Resolver = addresses{"127.0.0.1", "::1"}
		if err := p.Reach(t.Context(), name, value); err != nil {
			t.Errorf("%s with a silent IPv4 address: %v", method, err)
		}
		x.Resolver = addresses{"127.0.0.1"}
		if err := p.Reach(t.Context(), name, value); reason(err) != noAnswer || !strings.Contains(err.Error(), "(IPv4)") {
			t.Errorf("%s: %v", method, err)
		}
	}
}

func TestReachSaysWhatIsWrong(t *testing.T) {
	x := index()
	serve(t, x, "127.0.0.1")
	x.Resolver = addresses{"127.0.0.1"}
	allowed := netguard.Policy{AllowLoopback: true}
	for _, method := range []string{dnsprovider.HTTP01, dnsprovider.TLSALPN01} {
		p := listening(t, x, method, Cell{}, allowed, name)
		if err := p.Reach(t.Context(), name, value); reason(err) != otherServer {
			t.Errorf("%s without an answer: %v", method, err)
		}
	}
	p := listening(t, x, dnsprovider.HTTP01, Cell{}, allowed, name)
	x.Resolver = addresses{}
	if err := p.Reach(t.Context(), name, value); reason(err) != unresolved {
		t.Errorf("no address: %v", err)
	}
	// A resolver that fails says nothing about the name.
	for _, err := range []error{&net.DNSError{Err: "server misbehaving", IsTemporary: true}, &net.DNSError{Err: "i/o timeout", IsTimeout: true}, errors.New("connection refused")} {
		x.Resolver = brokenResolver{err}
		if got := p.Reach(t.Context(), name, value); got == nil || remote.KindOf(got) != remote.Retryable || cause.Of(got).Code == cause.NameUnreachable {
			t.Errorf("lookup failed with %v: %v", err, got)
		}
	}
	// An address outside the policy is not asked, and the refusal does not name it.
	x.Resolver = addresses{"192.168.77.9"}
	if err := p.Reach(t.Context(), name, value); reason(err) != addressRefused || strings.Contains(err.Error(), "192.168.77.9") {
		t.Errorf("private address: %v", err)
	}
	x.Resolver = addresses{"127.0.0.1"}
	if err := listening(t, x, dnsprovider.HTTP01, Cell{}, netguard.Policy{}, name).Reach(t.Context(), name, value); reason(err) != addressRefused {
		t.Errorf("loopback: %v", err)
	}
}

func TestARedirectIsFollowedUnderTheSameNameOnly(t *testing.T) {
	x := index()
	secure := httptest.NewTLSServer(x)
	defer secure.Close()
	_, x.TLSPort, _ = net.SplitHostPort(secure.Listener.Addr().String())
	target := "https://" + name + ":" + x.TLSPort
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target+r.URL.Path, http.StatusMovedPermanently)
	}))
	defer web.Close()
	_, x.HTTPPort, _ = net.SplitHostPort(web.Listener.Addr().String())
	x.Resolver = addresses{"127.0.0.1"}
	p := listening(t, x, dnsprovider.HTTP01, Cell{}, netguard.Policy{AllowLoopback: true}, name)
	if err := p.Present(t.Context(), name, value); err != nil {
		t.Fatal(err)
	}
	if err := p.Reach(t.Context(), name, value); err != nil {
		t.Errorf("to HTTPS of the same name: %v", err)
	}
	for _, target = range []string{"https://portal.example.test", "http://" + name + ":8080", "https://user@" + name} {
		if err := p.Reach(t.Context(), name, value); reason(err) != redirected {
			t.Errorf("to %s: %v", target, err)
		}
	}
}

func TestTLSAnswersTheValidationProtocolForAnOpenNameOnly(t *testing.T) {
	x := index()
	serve(t, x, "127.0.0.1")
	p := listening(t, x, dnsprovider.TLSALPN01, Cell{}, netguard.Policy{AllowLoopback: true}, "example.test")
	if err := p.Present(t.Context(), name, value); err != nil {
		t.Fatal(err)
	}
	// The certificate is self-signed, so a client that gets one fails while it
	// checks it. Any other error means that the server gave none.
	dial := func(server string, protocols ...string) (string, error) {
		_, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", x.TLSPort), &tls.Config{ServerName: server, NextProtos: protocols})
		var got *tls.CertificateVerificationError
		if errors.As(err, &got) {
			return got.UnverifiedCertificates[0].DNSNames[0], nil
		}
		return "", err
	}
	if got, err := dial(name, "acme-tls/1"); err != nil || got != name {
		t.Errorf("the CA got a certificate for %q: %v", got, err)
	}
	if got, err := dial("other.example.test", "acme-tls/1"); err == nil {
		t.Errorf("an unknown name got a certificate for %q", got)
	}
	// As the client sent it: a server name is not an authority with a port.
	for server, want := range map[string]bool{name: true, "WWW.example.test": true, name + ":443": false, name + ":x": false, name + ".": false, "": false} {
		cert, err := x.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: server, SupportedProtos: []string{"acme-tls/1"}})
		if (cert != nil) != want || (err == nil) != want {
			t.Errorf("server name %q: %v %v", server, cert != nil, err)
		}
	}
	for _, protocols := range [][]string{nil, {"h2"}, {"h2", "acme-tls/1"}} {
		_, unknown := dial("other.example.test", protocols...)
		if got, err := dial(name, protocols...); err == nil || unknown == nil || err.Error() != unknown.Error() {
			t.Errorf("%v got %q and %v, an unknown name %v", protocols, got, err, unknown)
		}
	}
}

func TestOneTLSAnswerPerNameAndTheNextOrderWaitsItsTurn(t *testing.T) {
	x := index()
	p := listening(t, x, dnsprovider.TLSALPN01, Cell{}, netguard.Policy{}, name)
	present := func(v string) error { return p.Present(t.Context(), name, v) }
	if err := errors.Join(present("a.key"), present("a.key")); err != nil {
		t.Fatal(err)
	}
	var wait *engine.Wait
	if err := present("b.key"); !errors.As(err, &wait) || wait.After <= 0 {
		t.Fatalf("a second order: %v", err)
	}
	// An order that is stuck gives the name up.
	x.Clock.(*clock.Fake).Advance(tlsHold + time.Second)
	if err := present("b.key"); err != nil {
		t.Errorf("after the first order stopped asking: %v", err)
	}
	if err := p.CleanUp(t.Context(), name, "a.key"); err != nil || x.certificate(name) == nil {
		t.Error("the first order withdrew the answer of the second")
	}
}

func mustWait(t *testing.T, err error) {
	t.Helper()
	var wait *engine.Wait
	if !errors.As(err, &wait) || !wait.Free || wait.After <= 0 || wait.After > 15*time.Second {
		t.Fatalf("want an uncounted wait, got %v", err)
	}
}

// tlsQueue asks for names as orders do: one value for each time an order asks
// anew, and the answers are withdrawn when it is done.
type tlsQueue struct {
	t *testing.T
	x *Index
	p dnsprovider.Listening
	n int
}

func newTLSQueue(t *testing.T) *tlsQueue {
	x := index()
	return &tlsQueue{t: t, x: x, p: listening(t, x, dnsprovider.TLSALPN01, Cell{}, netguard.Policy{}, "example.test")}
}

func (q *tlsQueue) hold(order string, names ...string) (done func(), err error) {
	q.n++
	answers := map[string]string{}
	for _, n := range names {
		answers[n] = order + "-" + strconv.Itoa(q.n) + ".key"
	}
	return func() {
		for n, v := range answers {
			_ = q.p.CleanUp(q.t.Context(), n, v)
		}
	}, q.p.Hold(q.t.Context(), order, answers)
}

func (q *tlsQueue) advance(d time.Duration) { q.x.Clock.(*clock.Fake).Advance(d) }

// New orders keep coming and take one of the two names in turn, each for a
// second. The order that needs both has its turn before those that came later.
func TestNewOrdersDoNotOvertakeAWaitingOne(t *testing.T) {
	const a, b, c = "a.example.test", "b.example.test", "c.example.test"
	q := newTLSQueue(t)
	for round := range 20 {
		done, err := q.hold("new-"+strconv.Itoa(round), []string{a, b}[round%2])
		if other, err := q.hold("elsewhere-"+strconv.Itoa(round), c); err != nil {
			t.Errorf("an order without a name of the waiting one: %v", err)
		} else {
			other()
		}
		release, both := q.hold("both", a, b)
		if both == nil {
			if round != 1 {
				t.Errorf("the turn came in round %d", round)
			}
			mustWait(t, err)
			release()
			// Those that came later get their turn as well.
			if _, err := q.hold("new-1", b); err != nil {
				t.Errorf("the next order: %v", err)
			}
			return
		}
		mustWait(t, both)
		// Nor does a test of the name from the console.
		if q.p.Present(t.Context(), a, "test.check") == nil {
			t.Error("a test took the name of a waiting order")
		}
		q.advance(time.Second)
		done()
		q.advance(14 * time.Second)
	}
	t.Error("the order never got its names")
}

// Three orders share their names in a circle and come back as soon as they are
// done. None of them is left out, although the first one always asks first.
func TestOverlappingOrdersTakeTurns(t *testing.T) {
	sets := [][]string{{"a.example.test", "b.example.test"}, {"b.example.test", "c.example.test"}, {"c.example.test", "a.example.test"}}
	q := newTLSQueue(t)
	turns, waited := make([]int, len(sets)), make([]int, len(sets))
	done := make([]func(), len(sets))
	for range 60 {
		for i, names := range sets {
			if done[i] != nil {
				done[i]()
				done[i] = nil
			}
			release, err := q.hold("order-"+strconv.Itoa(i), names...)
			if err == nil {
				done[i] = release
				turns[i]++
				waited[i] = 0
				continue
			}
			mustWait(t, err)
			if waited[i]++; waited[i] > 4 {
				t.Fatalf("order %d waits, turns so far %v", i, turns)
			}
		}
		q.advance(tlsAgain)
	}
}

// An order that stops asking keeps its place no longer than its names, and a
// new process starts with an empty queue.
func TestAWaitingOrderThatDiesLosesItsPlace(t *testing.T) {
	const a, b, c = "a.example.test", "b.example.test", "c.example.test"
	q := newTLSQueue(t)
	done, err := q.hold("holder", a)
	if err != nil {
		t.Fatal(err)
	}
	_, err = q.hold("dead", a, b)
	mustWait(t, err)
	done()
	for waits := 0; ; waits++ {
		if _, err := q.hold("next", b, c); err == nil {
			if got := time.Duration(waits) * tlsAgain; got != tlsHold {
				t.Errorf("the dead order blocked the next one for %v, want %v", got, tlsHold)
			}
			break
		}
		if waits > 100 {
			t.Fatal("a dead order blocks the queue")
		}
		q.advance(tlsAgain)
	}
	if len(q.x.queue) != 0 {
		t.Errorf("%d orders are left in the queue", len(q.x.queue))
	}
}

// The wait has an end. Only the time in which the order was asked to wait counts:
// not the time in which an operator held the engine, and nothing after a restart.
func TestAnOrderDoesNotWaitForItsNamesForEver(t *testing.T) {
	const a = "a.example.test"
	q := newTLSQueue(t)
	stuck := func() {
		t.Helper()
		if err := q.p.Hold(t.Context(), "stuck", map[string]string{a: "stuck.key"}); err != nil {
			t.Fatal(err)
		}
	}
	// waits asks until the order is told to stop, and says how often it waited.
	waits := func(limit int, pause time.Duration) int {
		t.Helper()
		for n := range limit {
			stuck()
			_, err := q.hold("order", a)
			var parked *engine.Parked
			if errors.As(err, &parked) {
				if parked.Code != cause.Failed || !strings.Contains(parked.Reason, "gave up waiting after 1h0m0s") || !strings.Contains(parked.Reason, a) {
					t.Errorf("the reason is %+v", parked)
				}
				return n
			}
			mustWait(t, err)
			q.advance(pause)
		}
		return limit
	}
	const all = int(tlsWait / tlsAgain)
	if n := waits(2*all, tlsAgain); n != all {
		t.Errorf("gave up after %d waits, want %d", n, all)
	}
	if len(q.x.queue) != 0 {
		t.Error("an order that gave up still has a place")
	}
	// Four minutes between two looks: the engine was held, for example.
	if n := waits(all-1, 4*time.Minute); n != all-1 {
		t.Errorf("time in which the order did not run was counted: gave up after %d waits", n)
	}
	q.x.queue = nil // a restart
	if n := waits(all-1, tlsAgain); n != all-1 {
		t.Errorf("gave up after %d waits since the restart", n)
	}
}

// Orders whose names overlap never wait for each other: each has all of its
// names or none, and an order that waits is not counted as polling.
func TestAnOrderHoldsAllOfItsTLSNamesOrNone(t *testing.T) {
	const a, b, c = "a.example.test", "b.example.test", "c.example.test"
	x := index()
	clk := x.Clock.(*clock.Fake)
	p := listening(t, x, dnsprovider.TLSALPN01, Cell{}, netguard.Policy{}, "example.test")
	hold := func(value string, names ...string) error {
		answers := map[string]string{}
		for _, n := range names {
			answers[n+"."] = value
		}
		return p.Hold(t.Context(), value, answers)
	}
	waits := func(err error) { t.Helper(); mustWait(t, err) }
	free := func(x *Index, name string) bool { return x.busy(name, "new.key", x.Clock.Now(), nil) == "" }
	if err := hold("one.key", a, b); err != nil {
		t.Fatal(err)
	}
	if x.certificate(a) != nil {
		t.Error("a name that is only held is answered")
	}
	// The second and third order share one name each with the first, and one
	// with each other. Neither takes what is free, however long it waits.
	for range 200 {
		waits(hold("two.key", b, c))
		waits(hold("three.key", c, a))
		clk.Advance(15 * time.Second)
		if err := errors.Join(hold("one.key", a, b), p.Present(t.Context(), a, "one.key"), p.Present(t.Context(), b, "one.key")); err != nil {
			t.Fatalf("the first order lost a name: %v", err)
		}
	}
	var wait *engine.Wait
	if err := p.Present(t.Context(), b, "two.key"); !errors.As(err, &wait) || wait.Free {
		t.Errorf("a wait outside the queue has no limit: %v", err)
	}
	if err := errors.Join(p.CleanUp(t.Context(), a, "one.key"), p.CleanUp(t.Context(), b, "one.key"), hold("two.key", b, c)); err != nil {
		t.Fatalf("after the first order: %v", err)
	}
	waits(hold("three.key", c, a))
	// The second order dies without a word. Its names are free after the hold.
	clk.Advance(tlsHold)
	if err := hold("three.key", c, a); err != nil {
		t.Fatalf("after the second order died: %v", err)
	}
	// Back again, it waits, and gives up the name it still had.
	waits(hold("two.key", b, c))
	if !free(x, b) {
		t.Error("an order that waits kept a name")
	}

	// A new process knows no answers. Whoever asks first gets the whole set.
	again := index()
	p = listening(t, again, dnsprovider.TLSALPN01, Cell{}, netguard.Policy{}, "example.test")
	if err := hold("two.key", c, b); err != nil {
		t.Fatal(err)
	}
	waits(hold("one.key", b, a))
	if !free(again, a) {
		t.Error("a waiting order holds a name after a restart")
	}
	// HTTP-01 has a path per order, and a tenant without the listener holds nothing.
	if err := listening(t, again, dnsprovider.HTTP01, Cell{}, netguard.Policy{}, name).Hold(t.Context(), "six", map[string]string{b: "six.key"}); err != nil {
		t.Error(err)
	}
	refused := Cell{Allow: func(context.Context, string) error { return remote.Errorf(remote.Terminal, "not here") }}
	err := listening(t, again, dnsprovider.TLSALPN01, refused, netguard.Policy{}, name).Hold(t.Context(), "seven", map[string]string{name: "seven.key"})
	if reason(err) != otherTenant || hold("eight.key", name) != nil {
		t.Errorf("a tenant that may not answer took a name: %v", err)
	}
}

func TestConnectionsAreBounded(t *testing.T) {
	b := Bounded(nil)
	fill := func(source string, private bool) (n int) {
		for b.enter(source, private) {
			n++
		}
		return n
	}
	if n := fill("203.0.113.5", false); n != maxPerSource || b.Full() {
		t.Errorf("a client on the internet got %d connections", n)
	}
	// A proxy in a private network gets more, but leaves room for others.
	if n := fill("10.0.0.5", true); n != maxPerPrivateSource || !b.Full() || b.Full() {
		t.Errorf("a private address got %d connections", n)
	}
	if n := fill("10.0.0.6", true); n != maxConnections-maxPerPrivateSource-maxPerSource || !b.Full() {
		t.Errorf("a second private address got %d connections", n)
	}
	if b.open != maxConnections || b.enter("203.0.113.6", false) || !b.Full() {
		t.Errorf("%d connections", b.open)
	}
	for range maxPerSource {
		b.exit("203.0.113.5")
	}
	if b.sources["203.0.113.5"] != 0 || !b.enter("203.0.113.6", false) {
		t.Error("closed connections are still counted")
	}
}
