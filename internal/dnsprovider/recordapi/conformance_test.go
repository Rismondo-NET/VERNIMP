package recordapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	pathpkg "path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// simulation connects one service to the common world. The handler speaks the
// wire format of the documentation named at the service's constructor and
// checks the authentication of every request.
type simulation struct {
	service    service
	credential map[string]string
	api        func(w *world) http.Handler
	// blind marks services that can only overwrite the value list and offer no
	// condition. A writer outside VERNIMP can lose a value there.
	blind bool
	// bounded marks services where VERNIMP refuses a name with 100 or more values.
	bounded bool
}

func (s simulation) sealed() vault.Secret {
	raw, _ := json.Marshal(s.credential)
	return vault.NewSecret(raw)
}

func simEnv(zones ...string) dnsprovider.Env {
	return dnsprovider.Env{Guard: &netguard.Guard{}, Policy: netguard.Policy{AllowLoopback: true}, Zones: zones,
		Now:   clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)).Now,
		Sleep: func(ctx context.Context, _ time.Duration) error { return ctx.Err() }}
}

// start returns a function that builds the provider anew, as VERNIMP does for
// every step of a job, so nothing may depend on state from an earlier call.
//
// The suite makes thousands of requests with a connection each. As sockets they
// would use up the local ports of the machine, so they stay in memory.
func (s simulation) start(t *testing.T, w *world, env dnsprovider.Env) func() *zoneProvider {
	t.Helper()
	l := &memoryListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	srv := &http.Server{Handler: w.serve(s.api(w)), ReadHeaderTimeout: time.Minute}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	build := s.at(t, "127.0.0.1:4711", env)
	return func() *zoneProvider {
		p := build()
		for _, c := range p.conns {
			c.client.Transport.(*http.Transport).DialContext = l.dial
		}
		return p
	}
}

// startOnSocket serves on the loopback interface, where the network guard
// decides about each connection as it does in production.
func (s simulation) startOnSocket(t *testing.T, w *world, env dnsprovider.Env) func() *zoneProvider {
	t.Helper()
	srv := httptest.NewServer(w.serve(s.api(w)))
	t.Cleanup(srv.Close)
	return s.at(t, srv.Listener.Addr().String(), env)
}

type memoryListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *memoryListener) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (l *memoryListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *memoryListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *memoryListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4711} }

func (s simulation) at(t *testing.T, host string, env dnsprovider.Env) func() *zoneProvider {
	t.Helper()
	svc := s.service
	svc.hosts = slices.Clone(svc.hosts)
	for i := range svc.hosts {
		svc.hosts[i] = host
	}
	if len(svc.hosts) == 0 {
		s.credential = cloneMap(s.credential)
		u, _ := url.Parse(s.credential["server"])
		u.Host = host
		s.credential["server"] = u.String()
	}
	locks := &ownerLocks{busy: map[string]chan struct{}{}}
	return func() *zoneProvider {
		p, err := svc.build(s.sealed(), env, locks)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range p.conns {
			c.base.Scheme = "http"
		}
		return p
	}
}

func cloneMap(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

const (
	simFQDN = "_acme-challenge.shop.example.test"
	simOwn  = "example.test|_acme-challenge.shop|TXT|"
	first   = "First_Challenge-Value-00000000000000000000A"
	second  = "Second_Challenge-Value-0000000000000000000B"
)

func with(base []string, more ...string) []string {
	out := append(slices.Clone(base), more...)
	slices.Sort(out)
	return out
}

func expectWorld(t *testing.T, w *world, want []string) {
	t.Helper()
	if got := w.texts(); !slices.Equal(got, want) {
		t.Fatalf("records\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if w.stale() {
		t.Fatal("a changed zone was not published")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestConformance(t *testing.T) {
	for _, s := range simulations(t) {
		t.Run(s.service.id, func(t *testing.T) {
			t.Parallel()
			t.Run("definition", s.testDefinition)
			t.Run("life cycle", s.testLifeCycle)
			t.Run("one provider", s.testOneProvider)
			t.Run("zones", s.testZones)
			t.Run("denied zone", s.testDeniedZone)
			t.Run("scope", s.testScope)
			t.Run("long listing", s.testLongListing)
			t.Run("crowded name", s.testCrowdedName)
			t.Run("other writers", s.testOtherWriters)
			t.Run("lost answers", s.testLostAnswers)
			t.Run("refusals", s.testRefusals)
			t.Run("network policy", s.testNetworkPolicy)
		})
	}
}

func (s simulation) testDefinition(t *testing.T) {
	def := s.service.definition()
	if def.ID == "" || def.DisplayName == "" || def.Help == "" || def.Tested != dnsprovider.SimulatedOnly || def.LabOnly {
		t.Fatal("incomplete catalogue entry")
	}
	must(t, def.CheckFields(s.sealed()))
	p, err := def.New(s.sealed(), simEnv("example.test"))
	must(t, err)
	fixed, ok := p.(dnsprovider.FixedProfile)
	if ok != (len(s.service.hosts) == 0) || ok && fixed.ProfileIdentity() == "" {
		t.Error("the destination of an operator's own server has to be fixed, and only that")
	}
	if len(p.Hosts()) == 0 {
		t.Error("no hosts for rate-limit pauses")
	}
	inner, _ := p.(*zoneProvider)
	if own, is := p.(ownServer); is {
		inner = own.zoneProvider
	}
	for _, c := range inner.conns {
		if c.base.Scheme != "https" || !ok && !slices.ContainsFunc(s.service.hosts, func(h string) bool { ok, _ := pathpkg.Match(h, c.base.Host); return ok }) {
			t.Error("the endpoint has to be a fixed HTTPS address")
		}
	}
	secrets := 0
	for _, f := range def.Fields {
		if f.Secret {
			secrets++
		}
		if f.Description == "" || f.Secret && s.credential[f.Name] == "" {
			t.Errorf("field %s is not described or not covered", f.Name)
		}
		broken := []string{"line\r\nX-Injected: yes", " \t", strings.Repeat("x", 70<<10)}
		if f.Required && f.Default == "" {
			broken = append(broken, "")
		}
		for _, v := range broken {
			bad := s
			bad.credential = cloneMap(s.credential)
			bad.credential[f.Name] = v
			if f.Name == "roots_pem" && v == "" {
				continue
			}
			_, err := def.New(bad.sealed(), simEnv("example.test"))
			if err == nil {
				t.Errorf("accepted a broken %s", f.Name)
			}
			s.leaks(t, err)
		}
	}
	if secrets == 0 {
		t.Error("no secret field")
	}
	for _, raw := range []string{"null", "[]", "{}", `{"unknown":"x"}`} {
		if _, err := def.New(vault.SecretString(raw), simEnv("example.test")); err == nil {
			t.Error("accepted", raw)
		}
	}
	for _, zones := range [][]string{nil, {""}, {"*.example.test"}, {"example.test/x"}, {"bad zone"}, {"test"}, {"example.test", "test."}} {
		if _, err := def.New(s.sealed(), simEnv(zones...)); err == nil {
			t.Error("accepted invalid zones")
		}
	}
}

// leaks checks that no part of the credential or of a challenge reaches a message.
func (s simulation) leaks(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, f := range s.service.fields {
		if v := s.credential[f.Name]; f.Secret && v != "" && strings.Contains(err.Error(), v) {
			t.Errorf("the error contains %s", f.Name)
		}
	}
	if strings.Contains(err.Error(), first) || strings.Contains(err.Error(), "upstream-detail") {
		t.Error("the error contains data of the request or the answer")
	}
}

func (s simulation) testLifeCycle(t *testing.T) {
	w := newWorld(t)
	z := w.zone("example.test")
	// Values VERNIMP did not write stay, also the same letters in another case.
	for _, v := range []string{"foreign value with spaces", strings.ToLower(first), "x" + first} {
		w.insert(z, simRecord{name: "_acme-challenge.shop", typ: "TXT", value: v, ttl: 3600})
	}
	z.stale = false
	base := w.texts()
	p := s.startOnSocket(t, w, simEnv("example.test"))
	must(t, p().CleanUp(t.Context(), simFQDN, first))
	expectWorld(t, w, base)
	for range 2 {
		must(t, p().Present(t.Context(), simFQDN, first))
		expectWorld(t, w, with(base, simOwn+first))
	}
	must(t, p().Present(t.Context(), strings.ToUpper(simFQDN)+".", second))
	expectWorld(t, w, with(base, simOwn+first, simOwn+second))
	for range 2 {
		must(t, p().CleanUp(t.Context(), simFQDN, first))
		expectWorld(t, w, with(base, simOwn+second))
	}
	must(t, p().CleanUp(t.Context(), simFQDN, second))
	expectWorld(t, w, base)

	// The same from an empty name, which is the usual case.
	w = newWorld(t)
	base = w.texts()
	p = s.startOnSocket(t, w, simEnv("example.test"))
	must(t, p().Present(t.Context(), simFQDN, first))
	must(t, p().Present(t.Context(), simFQDN, second))
	expectWorld(t, w, with(base, simOwn+first, simOwn+second))
	must(t, p().CleanUp(t.Context(), simFQDN, second))
	must(t, p().CleanUp(t.Context(), simFQDN, first))
	expectWorld(t, w, base)

	// A wildcard and its base name are validated at the same time.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, v := range []string{first, second} {
		one := p()
		wg.Go(func() { errs[i] = one.Present(t.Context(), simFQDN, v) })
	}
	wg.Wait()
	must(t, errs[0])
	must(t, errs[1])
	expectWorld(t, w, with(base, simOwn+first, simOwn+second))
}

// testOneProvider makes every call on the same provider, as an issuance with
// several names does. State from one call must not break the next.
func (s simulation) testOneProvider(t *testing.T) {
	w := newWorld(t)
	base := w.texts()
	p := s.start(t, w, simEnv("example.test"))()
	for _, step := range []struct {
		run   func(ctx context.Context, fqdn, value string) error
		value string
		left  []string
	}{
		{p.Present, first, []string{simOwn + first}},
		{p.Present, second, []string{simOwn + first, simOwn + second}},
		{p.CleanUp, first, []string{simOwn + second}},
		{p.CleanUp, second, nil},
	} {
		must(t, step.run(t.Context(), simFQDN, step.value))
		expectWorld(t, w, with(base, step.left...))
	}
}

// testDeniedZone denies the delegated zone. A record in the zone above it would
// be written to a place where no CA looks for it.
func (s simulation) testDeniedZone(t *testing.T) {
	const delegated = "validation.example.test"
	w := newWorld(t)
	base := w.texts()
	p := s.start(t, w, simEnv("example.test"))
	denied := false
	w.trouble = func(e *exchange) {
		if strings.Contains(e.text, delegated) {
			denied = true
			e.undo()
			e.reply(403, `{"message":"upstream-detail"}`, nil)
		}
	}
	err := p().Present(t.Context(), "_acme-challenge.shop."+delegated, first)
	s.leaks(t, err)
	if denied {
		checkError(t, err, remote.Unauthorized, cause.DNSProviderAuth)
		expectWorld(t, w, base)
		return
	}
	// The service lists its zones and addresses them by ID.
	must(t, err)
	expectWorld(t, w, with(base, delegated+"|_acme-challenge.shop|TXT|"+first))
}

func (s simulation) testZones(t *testing.T) {
	for _, c := range []struct{ profile, fqdn, want string }{
		// The account has a zone for the delegated part. The record belongs there.
		{"example.test", "_acme-challenge.shop.validation.example.test", "validation.example.test|_acme-challenge.shop|TXT|"},
		{"validation.example.test", "_acme-challenge.a.b.validation.example.test", "validation.example.test|_acme-challenge.a.b|TXT|"},
		// The profile is narrower than the zone of the account.
		{"branch.example.test", "_acme-challenge.www.branch.example.test", "example.test|_acme-challenge.www.branch|TXT|"},
		// Internationalised names arrive in ASCII form.
		{"example.test", "_acme-challenge.xn--bcher-kva.example.test", "example.test|_acme-challenge.xn--bcher-kva|TXT|"},
	} {
		w := newWorld(t)
		base := w.texts()
		p := s.start(t, w, simEnv(c.profile))
		must(t, p().Present(t.Context(), c.fqdn, first))
		expectWorld(t, w, with(base, c.want+first))
		must(t, p().CleanUp(t.Context(), c.fqdn, first))
		expectWorld(t, w, base)
	}
	w := newWorld(t)
	p := s.start(t, w, simEnv("absent.example"))
	checkError(t, p().Present(t.Context(), "_acme-challenge.absent.example", first), remote.Terminal, cause.DNSUpdateRefused)
	if changes, _ := w.count(); changes != 0 {
		t.Error("wrote without a zone")
	}
}

func (s simulation) testScope(t *testing.T) {
	w := newWorld(t)
	p := s.start(t, w, simEnv("validation.example.test"))
	for _, fqdn := range []string{"validation.example.test", "shop.validation.example.test", simFQDN, "_acme-challenge.unrelated.test",
		"_acme-challenge.a/../b.validation.example.test", "_acme-challenge..validation.example.test", "a._acme-challenge.validation.example.test"} {
		checkError(t, p().Present(t.Context(), fqdn, first), remote.Terminal, cause.DNSUpdateRefused)
		checkError(t, p().CleanUp(t.Context(), fqdn, first), remote.Terminal, cause.DNSUpdateRefused)
	}
	for _, value := range []string{"", "a b", `"quoted"`, "line\nbreak", strings.Repeat("x", 256)} {
		checkError(t, p().Present(t.Context(), "_acme-challenge.shop.validation.example.test", value), remote.Terminal, cause.DNSUpdateRefused)
	}
	if _, requests := w.count(); requests != 0 {
		t.Error("a refused name or value caused a request")
	}
}

func (s simulation) testLongListing(t *testing.T) {
	w := newWorld(t)
	z := w.zone("example.test")
	for i := range 450 {
		w.insert(z, simRecord{name: "host" + strings.Repeat("a", i%50) + string(rune('a'+i%26)), typ: []string{"TXT", "A"}[i%2], value: "192.0.2.1"})
	}
	for i := range 260 {
		w.zones = append([]*simZone{{name: "z" + strings.Repeat("b", i%60) + string(rune('a'+i%26)) + ".test"}}, w.zones...)
	}
	z.stale = false
	base := w.texts()
	p := s.start(t, w, simEnv("example.test"))
	must(t, p().Present(t.Context(), simFQDN, first))
	must(t, p().Present(t.Context(), simFQDN, first))
	expectWorld(t, w, with(base, simOwn+first))
	must(t, p().CleanUp(t.Context(), simFQDN, first))
	expectWorld(t, w, base)
}

// testCrowdedName puts more values at the name itself than a service lists on
// one page. Reading only a part would miss a record that has to be removed.
func (s simulation) testCrowdedName(t *testing.T) {
	w := newWorld(t)
	z := w.zone("example.test")
	for i := range 230 {
		w.insert(z, simRecord{name: "_acme-challenge.shop", typ: "TXT", value: fmt.Sprintf("value-of-another-client-%d", i)})
	}
	z.stale, w.changes = false, 0
	base := w.texts()
	p := s.start(t, w, simEnv("example.test"))
	err := p().Present(t.Context(), simFQDN, first)
	if s.bounded {
		checkError(t, err, remote.Terminal, cause.DNSUpdateRefused)
		checkError(t, p().CleanUp(t.Context(), simFQDN, first), remote.Terminal, cause.DNSUpdateRefused)
	} else {
		must(t, err)
		must(t, p().Present(t.Context(), simFQDN, first))
		expectWorld(t, w, with(base, simOwn+first))
		must(t, p().CleanUp(t.Context(), simFQDN, first))
	}
	expectWorld(t, w, base)
}

func (s simulation) testOtherWriters(t *testing.T) {
	// Another writer adds a value between the listing and the change.
	attempt := func(run func() error) {
		var err error
		for range 3 {
			if err = run(); err == nil || !isKind(err, remote.Retryable) {
				break
			}
		}
		must(t, err)
	}
	interfere := func(w *world, change func(*simZone)) {
		w.race = func() {
			z := w.zone("example.test")
			change(z)
			z.stale = false
		}
	}
	if !s.blind {
		w := newWorld(t)
		base := w.texts()
		p := s.start(t, w, simEnv("example.test"))
		interfere(w, func(z *simZone) {
			w.insert(z, simRecord{name: "_acme-challenge.shop", typ: "TXT", value: "foreign", ttl: 300})
		})
		attempt(func() error { return p().Present(t.Context(), simFQDN, first) })
		expectWorld(t, w, with(base, simOwn+first, simOwn+"foreign"))
		interfere(w, func(z *simZone) {
			w.insert(z, simRecord{name: "_acme-challenge.shop", typ: "TXT", value: "later", ttl: 300})
		})
		attempt(func() error { return p().CleanUp(t.Context(), simFQDN, first) })
		expectWorld(t, w, with(base, simOwn+"foreign", simOwn+"later"))
	}
	// The record disappears between the listing and its deletion.
	w := newWorld(t)
	base := w.texts()
	p := s.start(t, w, simEnv("example.test"))
	must(t, p().Present(t.Context(), simFQDN, first))
	interfere(w, func(z *simZone) {
		w.delete(z, func(r simRecord) bool { return r.value != first || r.name != "_acme-challenge.shop" })
	})
	attempt(func() error { return p().CleanUp(t.Context(), simFQDN, first) })
	expectWorld(t, w, base)
}

func (s simulation) testLostAnswers(t *testing.T) {
	damage := map[string]func(*exchange){
		"dropped":  func(e *exchange) { e.drop = true },
		"500":      func(e *exchange) { e.reply(500, `{"error":"upstream-detail"}`, nil) },
		"504":      func(e *exchange) { e.reply(504, "upstream-detail", nil) },
		"408":      func(e *exchange) { e.reply(408, "", nil) },
		"garbage":  func(e *exchange) { e.reply(200, "<html>upstream-detail</html>", nil) },
		"redirect": func(e *exchange) { e.reply(307, "", map[string]string{"Location": "http://192.0.2.1/upstream-detail"}) },
		"oversize": func(e *exchange) { e.reply(200, `"`+strings.Repeat("x", maxBody+10)+`"`, nil) },
	}
	for name, damage := range damage {
		t.Run(name, func(t *testing.T) {
			// The change arrived. Reading back finds it, and it is not repeated.
			w := newWorld(t)
			base := w.texts()
			p := s.start(t, w, simEnv("example.test"))
			hit := 0
			once := func(applied bool) func(*exchange) {
				hit = 0
				return func(e *exchange) {
					if e.write && hit == 0 {
						hit++
						if !applied {
							e.undo()
						}
						damage(e)
					}
				}
			}
			w.trouble = once(true)
			must(t, p().Present(t.Context(), simFQDN, first))
			expectWorld(t, w, with(base, simOwn+first))
			if hit != 1 {
				t.Fatal("the change was not recognised")
			}
			w.trouble = once(true)
			must(t, p().CleanUp(t.Context(), simFQDN, first))
			expectWorld(t, w, base)

			// The change did not arrive. The attempt says so and the next one works.
			w.trouble = once(false)
			err := p().Present(t.Context(), simFQDN, first)
			if err == nil {
				t.Fatal("reported success without a record")
			}
			s.leaks(t, err)
			if name != "redirect" {
				checkError(t, err, remote.Unknown, cause.DNSWriteUnknown)
			}
			expectWorld(t, w, base)
			must(t, p().Present(t.Context(), simFQDN, first))
			expectWorld(t, w, with(base, simOwn+first))
			w.trouble = once(false)
			err = p().CleanUp(t.Context(), simFQDN, first)
			if err == nil {
				t.Fatal("reported a removal that did not happen")
			}
			s.leaks(t, err)
			must(t, p().CleanUp(t.Context(), simFQDN, first))
			expectWorld(t, w, base)
		})
	}
	// A 2xx answer without the change is not a success either.
	w := newWorld(t)
	base := w.texts()
	p := s.start(t, w, simEnv("example.test"))
	w.trouble = func(e *exchange) {
		if e.write {
			e.undo()
		}
	}
	checkError(t, p().Present(t.Context(), simFQDN, first), remote.Unknown, cause.DNSWriteUnknown)
	w.trouble = nil
	must(t, p().Present(t.Context(), simFQDN, first))
	w.trouble = func(e *exchange) {
		if e.write {
			e.undo()
		}
	}
	checkError(t, p().CleanUp(t.Context(), simFQDN, first), remote.Retryable, cause.DNSProviderUnavailable)
	w.trouble = nil
	expectWorld(t, w, with(base, simOwn+first))
}

func (s simulation) testRefusals(t *testing.T) {
	type refusal struct {
		status int
		header map[string]string
		kind   remote.Kind
		code   string
	}
	for _, r := range []refusal{
		{401, nil, remote.Unauthorized, cause.DNSProviderAuth},
		{429, map[string]string{"Retry-After": "90"}, remote.RateLimited, cause.DNSProviderThrottled},
	} {
		// Every request of a run is refused in turn, reads and writes.
		for at := 1; ; at++ {
			w := newWorld(t)
			base := w.texts()
			p := s.start(t, w, simEnv("example.test"))
			hit, wrote := false, false
			w.trouble = func(e *exchange) {
				wrote = wrote || e.write && e.number < at
				if e.number == at {
					hit = true
					e.undo()
					e.reply(r.status, `{"message":"upstream-detail"}`, r.header)
				}
			}
			err := p().Present(t.Context(), simFQDN, first)
			if !hit {
				must(t, err)
				if at < 3 {
					t.Error("expected at least a listing, a change and a read-back")
				}
				break
			}
			if err != nil {
				s.leaks(t, err)
				if !wrote {
					checkError(t, err, r.kind, r.code)
				} else if e := checkError(t, err, remote.Unknown, cause.DNSWriteUnknown); r.status == 429 && e.RetryAfter != 90*time.Second {
					// The record exists. The caller has to know that and the pause.
					t.Errorf("request %d: lost the pause: %v", at, e.RetryAfter)
				}
			}
			w.trouble = nil
			must(t, p().Present(t.Context(), simFQDN, first))
			expectWorld(t, w, with(base, simOwn+first))
		}
	}
	for name, broken := range map[string]string{"garbage": "upstream-detail", "empty": "", "oversize": `"` + strings.Repeat("x", maxBody+10) + `"`} {
		w := newWorld(t)
		p := s.start(t, w, simEnv("example.test"))
		w.trouble = func(e *exchange) { e.reply(200, broken, nil) }
		err := p().Present(t.Context(), simFQDN, first)
		s.leaks(t, err)
		if !isKind(err, remote.Retryable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	w := newWorld(t)
	p := s.start(t, w, simEnv("example.test"))
	w.trouble = func(e *exchange) { e.reply(503, "upstream-detail", nil) }
	checkError(t, p().Present(t.Context(), simFQDN, first), remote.Retryable, cause.DNSProviderUnavailable)
	checkError(t, p().CleanUp(t.Context(), simFQDN, first), remote.Retryable, cause.DNSProviderUnavailable)
	if changes, _ := w.count(); changes != 0 {
		t.Error("wrote although nothing could be read")
	}
}

func (s simulation) testNetworkPolicy(t *testing.T) {
	w := newWorld(t)
	env := simEnv("example.test")
	env.Policy = netguard.Policy{PublicOnly: true}
	p := s.startOnSocket(t, w, env)
	checkError(t, p().Present(t.Context(), simFQDN, first), remote.Terminal, cause.DNSUpdateRefused)
	if _, requests := w.count(); requests != 0 {
		t.Error("a request passed the network policy")
	}
}
