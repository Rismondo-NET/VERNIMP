package e2e_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/challenge"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// dnsOf asks the DNS server of the test CA, so that VERNIMP and the CA see the
// same addresses.
type dnsOf struct{ ca *pebbletest.Server }

func (d dnsOf) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA} {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(host), kind)
		in, _, err := new(dns.Client).ExchangeContext(ctx, m, d.ca.DNSAddress)
		if err != nil {
			return nil, err
		}
		for _, rr := range in.Answer {
			switch r := rr.(type) {
			case *dns.A:
				a, _ := netip.AddrFromSlice(r.A)
				out = append(out, a.Unmap())
			case *dns.AAAA:
				a, _ := netip.AddrFromSlice(r.AAAA)
				out = append(out, a)
			}
		}
	}
	return out, nil
}

// listenWorld is a server with both validation listeners, on the ports that the
// test CA connects to.
type listenWorld struct {
	*world
	index atomic.Pointer[challenge.Index]
	front atomic.Value // http.Handler in front of the HTTP-01 listener, if any
	asked atomic.Int64 // HTTP requests that reached port 80
	meet  atomic.Int32 // orders that wait for the others in overlap
}

type anyHandler struct{ http.Handler }

func port(l net.Listener) int { return l.Addr().(*net.TCPAddr).Port }

func newListenWorld(t *testing.T) *listenWorld {
	t.Helper()
	l := &listenWorld{}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.asked.Add(1)
		if h, ok := l.front.Load().(anyHandler); ok && h.Handler != nil {
			h.ServeHTTP(w, r)
			return
		}
		l.index.Load().ServeHTTP(w, r)
	}))
	t.Cleanup(web.Close)
	secure, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = secure.Close() })
	go func() {
		for {
			conn, err := secure.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = tls.Server(conn, l.index.Load().TLSConfig()).HandshakeContext(context.Background())
			}()
		}
	}()
	ca := pebbletest.StartWithPorts(t, port(web.Listener), port(secure))
	l.world = newWorldWith(t, worldOptions{loopback: true, stagingZones: []string{"example.test"}, noDev: true, noCA: true,
		configure: func(c *app.Config) {
			c.HTTPValidationListen, c.TLSValidationListen = web.Listener.Addr().String(), secure.Addr().String()
		},
		validation: func() *challenge.Index {
			x := &challenge.Index{HTTPPort: strconv.Itoa(port(web.Listener)), TLSPort: strconv.Itoa(port(secure)), Resolver: dnsOf{ca}}
			l.index.Store(x)
			return x
		}})
	l.ca = ca
	l.caID = id(l.world, l.admin().must(201, "POST", "/api/v1/ca-profiles", l.caBody("test ca", nil)))
	return l
}

// listener makes a profile that answers for names.
func (l *listenWorld) listener(method string, names ...string) string {
	l.t.Helper()
	return id(l.world, l.admin().must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": method + " " + names[0], "provider": method,
		"zones": names, "credential": map[string]any{}}))
}

// nothingLeft checks that no answer is journalled as published any more.
func (l *listenWorld) nothingLeft() {
	l.t.Helper()
	for _, r := range l.records() {
		if r.State != "removed" {
			l.t.Errorf("left behind: %v", r)
		}
	}
}

func (l *listenWorld) orders() int { return l.ca.Requests(pebbletest.PathNewOrder) }

func TestValidationThroughTheListenersWithADNSProviderForTheWildcard(t *testing.T) {
	l := newListenWorld(t)
	for _, n := range []string{"www.example.test", "shop.example.test", "tls.example.test"} {
		l.ca.SetAddresses(n, "127.0.0.1")
	}
	web := l.listener("http-01", "www.example.test", "shop.example.test")
	secure := l.listener("tls-alpn-01", "tls.example.test")
	zone := l.labDNS("zone", "example.test")
	cert := l.mustCert("mixed", []string{"www.example.test", "*.shop.example.test", "shop.example.test", "tls.example.test", "db.example.test"}, web, secure, zone)
	plan := map[string]string{}
	for _, d := range objects(l.get("/api/v1/certificates/" + cert + "/dns-plan")["domains"]) {
		for _, n := range d["names"].([]any) {
			plan[n.(string)] = d["method"].(string) + " " + d["profileId"].(string)
		}
	}
	for name, want := range map[string]string{"www.example.test": "http-01 " + web, "shop.example.test": "http-01 " + web, "tls.example.test": "tls-alpn-01 " + secure,
		"*.shop.example.test": "dns-01 " + zone, "db.example.test": "dns-01 " + zone} {
		if plan[name] != want {
			t.Errorf("%s: %q, want %q", name, plan[name], want)
		}
	}
	l.issued()
	l.nothingLeft()
	if n := len(l.records()); n != 5 {
		t.Errorf("%d answers were journalled, want one for each of the 5 validations", n)
	}
}

func TestAWildcardNeedsADNSProvider(t *testing.T) {
	l := newListenWorld(t)
	web := l.listener("http-01", "example.test")
	status, out := l.newCert("wildcard", []string{"*.example.test"}, web)
	if msg, _ := out["error"].(string); status != 400 || !strings.Contains(msg, "*.example.test is a wildcard") || !strings.Contains(msg, "Add a DNS provider") {
		t.Fatalf("%d %v", status, out)
	}
}

// The check before the order explains what is wrong and asks the CA nothing.
func TestANameThatDoesNotLeadHereCostsNoOrder(t *testing.T) {
	l := newListenWorld(t)
	elsewhere := httptest.NewServer(http.NotFoundHandler())
	defer elsewhere.Close()
	web := l.listener("http-01", "www.example.test")
	l.mustCert("web", []string{"www.example.test"}, web)
	for _, tc := range []struct {
		name  string
		setup func()
		want  string
	}{
		{"no address", func() {}, "www.example.test has no address in DNS"},
		{"closed port", func() { l.ca.SetAddresses("www.example.test", "127.0.0.2") }, "Nothing answered at www.example.test on port 80 (IPv4)"},
		{"another server", func() {
			l.ca.SetAddresses("www.example.test", "127.0.0.1")
			l.front.Store(anyHandler{http.NotFoundHandler()})
		}, "Another server answers at www.example.test on port 80 (HTTP status 404)"},
		{"redirect", func() {
			l.front.Store(anyHandler{http.RedirectHandler("https://portal.example.test/", http.StatusFound)})
		}, "redirects the validation request to portal.example.test"},
	} {
		tc.setup()
		out := l.admin().must(200, "POST", "/api/v1/dns-profiles/"+web+"/test", map[string]any{"zone": "www.example.test"})
		steps := objects(out["steps"])
		if out["ok"] != false || len(steps) != 1 || !strings.Contains(steps[0]["detail"].(string), tc.want) {
			t.Errorf("%s: test says %v, want %q", tc.name, out, tc.want)
		}
	}
	l.admin().must(202, "POST", "/api/v1/certificates/"+l.certID+"/issue", nil)
	l.drive()
	if n := l.orders(); n != 0 {
		t.Errorf("the CA got %d orders", n)
	}
	var code string
	if err := l.app.DB.SQL().QueryRowContext(l.ctx, `SELECT cause_code FROM jobs WHERE kind='issue' ORDER BY rowid DESC LIMIT 1`).Scan(&code); err != nil || code != cause.NameUnreachable {
		t.Errorf("cause %q, %v\n%s", code, err, l.jobs())
	}
	// Corrected, the same certificate is issued.
	l.front.Store(anyHandler{})
	var job string
	if err := l.app.DB.SQL().QueryRowContext(l.ctx, `SELECT id FROM jobs WHERE kind='issue'`).Scan(&job); err != nil {
		t.Fatal(err)
	}
	if out := l.admin().must(200, "POST", "/api/v1/dns-profiles/"+web+"/test", map[string]any{"zone": "www.example.test"}); out["ok"] != true {
		t.Errorf("after the correction: %v", out)
	}
	l.admin().must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	l.drive()
	if l.versionCount() != 1 {
		t.Errorf("not issued after the correction\n%s", l.jobs())
	}
	l.nothingLeft()
}

// stepsUntil runs the engine until done, one pass at a time.
func (l *listenWorld) stepsUntil(done func() bool) {
	l.t.Helper()
	if err := l.driveUntil(done); err != nil {
		l.t.Fatalf("%v\n%s", err, l.jobs())
	}
}

// published says how many answers are journalled as published.
func (l *listenWorld) published() int {
	n := 0
	for _, r := range l.records() {
		if r.State == "created" {
			n++
		}
	}
	return n
}

func TestARestartInTheMiddleOfAnOrderPutsTheAnswerBack(t *testing.T) {
	l := newListenWorld(t)
	l.ca.SetAddresses("www.example.test", "127.0.0.1")
	l.mustCert("web", []string{"www.example.test"}, l.listener("http-01", "www.example.test"))
	l.admin().must(202, "POST", "/api/v1/certificates/"+l.certID+"/issue", nil)
	// The answer is published, and the CA cannot reach the server yet.
	index := l.index.Load()
	l.front.Store(anyHandler{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if l.published() > 0 {
			http.NotFound(w, r)
			return
		}
		index.ServeHTTP(w, r)
	})})
	l.stepsUntil(func() bool { return l.published() == 1 })
	l.restart()
	if l.index.Load() == index {
		t.Fatal("the restart kept the answers in memory")
	}
	l.front.Store(anyHandler{})
	l.drive()
	if l.versionCount() != 1 || l.orders() != 1 {
		t.Fatalf("%d versions from %d orders\n%s", l.versionCount(), l.orders(), l.jobs())
	}
	l.nothingLeft()
}

func TestTwoOrdersForTheSameNameAreBothAnswered(t *testing.T) {
	for _, method := range []string{"http-01", "tls-alpn-01"} {
		t.Run(method, func(t *testing.T) {
			l := newListenWorld(t)
			l.ca.SetAddresses("www.example.test", "127.0.0.1")
			profile := l.listener(method, "www.example.test")
			first := l.mustCert("first", []string{"www.example.test"}, profile)
			second := l.mustCert("second", []string{"www.example.test"}, profile)
			for _, c := range []string{first, second} {
				l.admin().must(202, "POST", "/api/v1/certificates/"+c+"/issue", nil)
			}
			l.drive()
			if l.versionCount() != 2 {
				t.Errorf("%d certificates were issued, want both\n%s", l.versionCount(), l.jobs())
			}
			l.nothingLeft()
		})
	}
}

// A failed and a cancelled order leave no answer behind, and neither waits for
// an approval to take it back.
func TestAnEndedOrderWithdrawsItsAnswer(t *testing.T) {
	l := newListenWorld(t)
	l.ca.SetAddresses("www.example.test", "127.0.0.1")
	l.mustCert("web", []string{"www.example.test"}, l.listener("http-01", "www.example.test"))
	// Once the answer is out, the CA gets something else and marks the order invalid.
	var body atomic.Value
	index := l.index.Load()
	l.front.Store(anyHandler{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.UserAgent(), "Go-http-client") { // the CA
			http.NotFound(w, r)
			return
		}
		rec := httptest.NewRecorder()
		index.ServeHTTP(rec, r)
		if rec.Code == 200 && !strings.HasSuffix(rec.Body.String(), ".check") {
			body.Store(r.URL.Path)
		}
		w.WriteHeader(rec.Code)
		_, _ = io.Copy(w, rec.Body)
	})})
	l.admin().must(202, "POST", "/api/v1/certificates/"+l.certID+"/issue", nil)
	l.drive()
	if l.versionCount() != 0 || len(l.records()) == 0 {
		t.Fatalf("the order should have failed after its answer was published\n%s", l.jobs())
	}
	if err := l.app.Issuer.SweepWithEngine(l.ctx, l.app.Engine); err != nil {
		t.Fatal(err)
	}
	l.nothingLeft()
	path, _ := body.Load().(string)
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Host = "www.example.test"
	rec := httptest.NewRecorder()
	index.ServeHTTP(rec, r)
	if path == "" || rec.Code != 404 {
		t.Errorf("%q still answers %d", path, rec.Code)
	}
}

// The names of an issued certificate are looked at between renewals. One failure
// is a second look, the next one an alert that closes by itself.
func TestANameThatStopsLeadingHereIsAnAlertBeforeTheRenewal(t *testing.T) {
	l := newListenWorld(t)
	l.ca.SetAddresses("www.example.test", "127.0.0.1")
	profile := l.listener("http-01", "example.test")
	l.mustCert("never issued", []string{"other.example.test"}, profile)
	l.mustCert("web", []string{"www.example.test"}, profile)
	l.admin().must(202, "POST", "/api/v1/certificates/"+l.certID+"/issue", nil)
	l.drive()
	orders := l.orders()
	pass := l.nameChecks()
	pass(10*time.Minute, 0) // the start asks nobody
	pass(6*time.Hour, 0)
	l.ca.SetAddresses("www.example.test")
	pass(time.Minute, 0)
	pass(6*time.Hour, 1)
	a := l.alertFor(cause.NameUnreachable)
	if a["objectId"] != l.certID || a["severity"] != "warning" || !strings.Contains(a["message"].(string), "www.example.test has no address in DNS") {
		t.Errorf("%v", a)
	}
	pass(6*time.Hour, 1)
	l.ca.SetAddresses("www.example.test", "127.0.0.1")
	pass(6*time.Hour, 0)
	if l.orders() != orders {
		t.Error("the check asked the CA for an order")
	}
}

// nameChecks runs the unattended check, one pass per call, and compares the
// delay it asks for and the number of open alerts.
func (l *listenWorld) nameChecks() func(wait time.Duration, open int) {
	check := l.app.Service.NameChecks()
	return func(wait time.Duration, open int) {
		l.t.Helper()
		if got := check(l.ctx); got != wait {
			l.t.Errorf("the next look is in %v, want %v", got, wait)
		}
		got := 0
		for _, condition := range l.openAlerts() {
			if condition == cause.NameUnreachable {
				got++
			}
		}
		if got != open {
			l.t.Errorf("%d open alerts, want %d", got, open)
		}
	}
}

// issueAll makes a certificate for each set of names and issues it.
func (l *listenWorld) issueAll(profile string, sets ...[]string) []string {
	l.t.Helper()
	var certs []string
	for _, names := range sets {
		for _, n := range names {
			l.ca.SetAddresses(n, "127.0.0.1")
		}
		certs = append(certs, l.mustCert(strings.Join(names, " "), names, profile))
		l.admin().must(202, "POST", "/api/v1/certificates/"+certs[len(certs)-1]+"/issue", nil)
	}
	return certs
}

// Every certificate is looked at, whatever became of the one before it.
func TestEveryNameThatStopsLeadingHereIsAnAlert(t *testing.T) {
	l := newListenWorld(t)
	l.issueAll(l.listener("http-01", "example.test"), []string{"a.example.test"}, []string{"b.example.test"}, []string{"c.example.test"})
	l.drive()
	pass := l.nameChecks()
	pass(10*time.Minute, 0)
	l.ca.SetAddresses("a.example.test")
	l.ca.SetAddresses("c.example.test")
	pass(time.Minute, 0)
	pass(6*time.Hour, 2)
	// A name that fails once does not keep the others from recovering.
	l.ca.SetAddresses("a.example.test", "127.0.0.1")
	l.ca.SetAddresses("b.example.test")
	pass(time.Minute, 1)
	l.ca.SetAddresses("b.example.test", "127.0.0.1")
	pass(6*time.Hour, 1)
	l.ca.SetAddresses("c.example.test", "127.0.0.1")
	pass(6*time.Hour, 0)
}

// A listener that a certificate needs and that was switched off is an alert when
// the service starts, not when the renewal fails.
func TestAListenerThatWasSwitchedOffIsAnAlertAtOnce(t *testing.T) {
	for _, method := range []string{"http-01", "tls-alpn-01"} {
		t.Run(method, func(t *testing.T) {
			l := newListenWorld(t)
			l.issueAll(l.listener(method, "example.test"), []string{"a.example.test"}, []string{"b.example.test"})
			l.drive()
			address, name := &l.cfg.HTTPValidationListen, "HTTP-01 listener"
			if method == "tls-alpn-01" {
				address, name = &l.cfg.TLSValidationListen, "TLS-ALPN-01 listener"
			}
			listen := *address
			*address = ""
			l.restart()
			pass := l.nameChecks()
			pass(10*time.Minute, 2)
			if m := l.alertFor(cause.NameUnreachable)["message"].(string); !strings.Contains(m, name+" of this server is off") || !strings.Contains(m, "Settings > Server settings > Listeners") {
				t.Errorf("the alert says %q", m)
			}
			pass(6*time.Hour, 2)
			// On again, a real look a minute after the start closes them.
			*address = listen
			l.restart()
			pass = l.nameChecks()
			pass(time.Minute, 2)
			pass(10*time.Minute, 0)
		})
	}
}

// brokenDNS fails for one name, or for all.
type brokenDNS struct {
	dnsOf
	only string
}

func (d brokenDNS) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if d.only != "" && host != d.only {
		return d.dnsOf.LookupNetIP(ctx, network, host)
	}
	return nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
}

// Of two names of a certificate, one cannot be looked up and the other one leads
// nowhere. The first does not hide the second.
func TestAnUnclearNameDoesNotHideAnother(t *testing.T) {
	l := newListenWorld(t)
	l.issueAll(l.listener("http-01", "example.test"), []string{"a.example.test", "b.example.test"})
	l.drive()
	pass := l.nameChecks()
	pass(10*time.Minute, 0)
	l.index.Load().Resolver = brokenDNS{dnsOf{l.ca}, "a.example.test"}
	pass(6*time.Hour, 0)
	l.ca.SetAddresses("b.example.test")
	pass(time.Minute, 0)
	pass(6*time.Hour, 1)
	if m := l.alertFor(cause.NameUnreachable)["message"].(string); !strings.Contains(m, "b.example.test has no address") {
		t.Errorf("the alert says %q", m)
	}
}

// What cannot be looked up is no judgement: it opens no alert and closes none.
func TestALookupThatFailsLeavesTheAlertsAlone(t *testing.T) {
	l := newListenWorld(t)
	certs := l.issueAll(l.listener("http-01", "example.test"), []string{"a.example.test"}, []string{"b.example.test"})
	l.drive()
	pass := l.nameChecks()
	pass(10*time.Minute, 0)
	index := l.index.Load()
	working := index.Resolver
	index.Resolver = brokenDNS{}
	pass(6*time.Hour, 0)
	pass(6*time.Hour, 0)
	index.Resolver = working
	l.ca.SetAddresses("a.example.test")
	pass(time.Minute, 0)
	pass(6*time.Hour, 1)
	index.Resolver = brokenDNS{}
	pass(6*time.Hour, 1)
	index.Resolver = working
	// The same for the store: the version of the certificate cannot be read.
	set := func(value string) {
		t.Helper()
		if _, err := l.app.DB.SQL().ExecContext(l.ctx, `UPDATE versions SET created_ms=`+value+` WHERE certificate_id=?`, certs[0]); err != nil {
			t.Fatal(err)
		}
	}
	set("'x'||created_ms")
	pass(6*time.Hour, 1)
	set("CAST(substr(created_ms,2) AS INTEGER)")
	pass(6*time.Hour, 1)
	l.ca.SetAddresses("a.example.test", "127.0.0.1")
	pass(6*time.Hour, 0)
}

// overlap lets the orders of all sets start to publish in the same moment. Each
// order meets the names in another direction, and the CA takes its time between
// them. Without a rule for the names, each order would get its first name and
// wait for the first name of another one.
func (l *listenWorld) overlap(reverse []string, orders int, crash func(step string, at engine.CrashPoint) bool) {
	var mu sync.Mutex
	waiting, open := 0, make(chan struct{})
	l.app.Engine.Concurrency = orders
	l.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		if kind == acme.Kind && step == "authorize" && at == engine.AfterIntent {
			mu.Lock()
			waiting++
			if waiting == orders {
				l.direct(reverse)
				close(open)
			}
			mu.Unlock()
			l.meet.Add(1)
			select {
			case <-open:
			case <-clock.Real().After(2 * time.Minute):
				l.t.Error("the orders did not meet")
			}
			l.meet.Add(-1)
		}
		return crash != nil && crash(step, at)
	}
}

// direct puts the authorizations of every order in the order of their names, for
// the certificates in reverse the other way around, and slows down all but the
// first one.
func (l *listenWorld) direct(reverse []string) {
	rows, err := l.app.DB.SQL().QueryContext(l.ctx, `SELECT id,certificate_id,authz_urls FROM acme_orders WHERE state='open'`)
	if err != nil {
		l.t.Error(err)
		return
	}
	sorted := map[string]string{}
	for rows.Next() {
		var id, cert, raw string
		var urls []string
		if err := errors.Join(rows.Scan(&id, &cert, &raw), json.Unmarshal([]byte(raw), &urls)); err != nil || len(urls) < 2 {
			l.t.Errorf("%v: %v", urls, err)
			continue
		}
		slices.SortFunc(urls, func(a, b string) int { return strings.Compare(l.ca.AuthorizationName(a), l.ca.AuthorizationName(b)) })
		if slices.Contains(reverse, cert) {
			slices.Reverse(urls)
		}
		b, _ := json.Marshal(urls)
		sorted[id] = string(b)
		for _, next := range urls[1:] {
			u, err := url.Parse(next)
			if err != nil {
				l.t.Error(err)
				continue
			}
			l.ca.Inject(pebbletest.Fault{Path: u.Path, Mode: pebbletest.ServeLate, Delay: time.Second})
		}
	}
	rows.Close()
	for id, urls := range sorted {
		if _, err := l.app.DB.SQL().ExecContext(l.ctx, `UPDATE acme_orders SET authz_urls=? WHERE id=?`, urls, id); err != nil {
			l.t.Error(err)
		}
	}
}

// overlapping sets of names. With the names of the last order turned around,
// every order starts with a name that another one needs next.
var overlapping = map[string][][]string{
	"two orders":   {{"b.example.test", "c.example.test"}, {"a.example.test", "b.example.test", "c.example.test"}},
	"three orders": {{"a.example.test", "b.example.test"}, {"b.example.test", "c.example.test"}, {"a.example.test", "c.example.test"}},
}

func TestOverlappingTLSOrdersAreAllIssued(t *testing.T) {
	for what, sets := range overlapping {
		t.Run(what, func(t *testing.T) {
			l := newListenWorld(t)
			certs := l.issueAll(l.listener("tls-alpn-01", "example.test"), sets...)
			l.overlap(certs[len(certs)-1:], len(certs), nil)
			l.settle(len(certs))
			if n := l.orders(); n != len(certs) {
				t.Errorf("%d orders for %d certificates", n, len(certs))
			}
			l.nothingLeft()
		})
	}
}

// turn starts what is due. The clock moves only while no step runs but those
// that wait for the last order to come to the same point: a request must not
// take longer than a name is held.
func (l *listenWorld) turn() {
	l.t.Helper()
	if _, err := l.app.Engine.Tick(l.ctx); err != nil {
		l.t.Fatal(err)
	}
	_ = clock.Real().Sleep(l.ctx, 2*time.Millisecond)
	if l.app.Engine.Running() == int(l.meet.Load()) {
		l.validated()
		l.clk.Advance(time.Second)
	}
}

// validated waits until the CA has looked at every name it was asked to. It
// works in real time, and a clock that moves on meanwhile would let a name
// expire before the CA has seen it.
func (l *listenWorld) validated() {
	l.t.Helper()
	limit := clock.Real().After(2 * time.Minute)
	for l.ca.Validating() > 0 {
		select {
		case <-limit:
			l.t.Fatalf("the CA did not finish %d challenges within two minutes", l.ca.Validating())
		case <-clock.Real().After(time.Millisecond):
		}
	}
}

// aHold is how long a name is held for an order that does not ask any more.
// Orders that get out of each other's way need less.
const aHold = 5 * time.Minute

// settle runs the engine until every certificate is issued.
func (l *listenWorld) settle(certificates int, turns ...func()) {
	l.t.Helper()
	for end := l.clk.Now().Add(aHold); l.clk.Now().Before(end); {
		if err := l.app.Service.Schedule(l.ctx); err != nil {
			l.t.Fatal(err)
		}
		l.turn()
		for _, turn := range turns {
			turn()
		}
		if l.versionCount() == certificates && l.app.Engine.Running() == 0 {
			l.app.Engine.Crash = nil
			l.drive()
			return
		}
	}
	l.t.Fatalf("%d of %d certificates\n%s", l.versionCount(), certificates, l.jobs())
}

// A restart takes the names from the order that has published them. Whichever
// order asks first afterwards, all of them are issued.
func TestOverlappingTLSOrdersSurviveARestart(t *testing.T) {
	for what, sets := range overlapping {
		t.Run(what, func(t *testing.T) {
			l := newListenWorld(t)
			certs := l.issueAll(l.listener("tls-alpn-01", "example.test"), sets...)
			var stopped atomic.Bool
			l.overlap(certs[len(certs)-1:], len(certs), func(step string, at engine.CrashPoint) bool {
				return step == "validate" && at == engine.AfterIntent && !stopped.Swap(true)
			})
			for end := l.clk.Now().Add(aHold); !stopped.Load() && l.clk.Now().Before(end); {
				l.turn()
			}
			if !stopped.Load() || l.published() < 2 || l.versionCount() != 0 {
				t.Fatalf("%d answers are published, %d certificates\n%s", l.published(), l.versionCount(), l.jobs())
			}
			l.app.Engine.Wait()
			l.restart()
			l.app.Engine.Concurrency = len(certs)
			l.settle(len(certs), l.refusedMeanwhile())
			l.nothingLeft()
		})
	}
}

// refusedMeanwhile starts an order again, once for each certificate, that the CA
// refused because it asked while VERNIMP was down. A real CA does the same, and
// an administrator then issues again.
func (l *listenWorld) refusedMeanwhile() func() {
	again := map[string]bool{}
	return func() {
		l.t.Helper()
		jobs, err := l.app.Engine.Jobs(l.ctx)
		if err != nil {
			l.t.Fatal(err)
		}
		for _, j := range jobs {
			if j.State == engine.JobFailed && strings.Contains(j.LastError, "Failed to connect to ") && !again[j.SubjectID] {
				again[j.SubjectID] = true
				l.admin().must(202, "POST", "/api/v1/certificates/"+j.SubjectID+"/issue", nil)
			}
		}
	}
}

// others stands for the orders of other certificates on the TLS-ALPN-01 listener.
func (l *listenWorld) others() dnsprovider.Listening {
	l.t.Helper()
	definition, err := dnsprovider.NewRegistry(l.index.Load().Definitions(challenge.Cell{})...).Lookup("tls-alpn-01")
	if err != nil {
		l.t.Fatal(err)
	}
	p, err := definition.New(vault.NewSecret([]byte("{}")), dnsprovider.Env{Zones: []string{"example.test"}})
	if err != nil {
		l.t.Fatal(err)
	}
	return p.(dnsprovider.Listening)
}

// Orders of other certificates come one after the other and take one of the two
// names in turn, each for a second. The order that needs both is issued.
func TestAnOrderIsNotOvertakenForEver(t *testing.T) {
	names := []string{"a.example.test", "b.example.test"}
	l := newListenWorld(t)
	l.issueAll(l.listener("tls-alpn-01", "example.test"), names)
	other := l.others()
	for round := range 40 {
		name, value := names[round%2], "other-"+strconv.Itoa(round)+".key"
		_ = other.Hold(l.ctx, value, map[string]string{name: value}) // it may have to wait itself
		if _, err := l.app.Engine.Tick(l.ctx); err != nil {
			t.Fatal(err)
		}
		if l.versionCount() == 1 {
			return
		}
		l.validated()
		l.clk.Advance(time.Second)
		if err := other.CleanUp(l.ctx, name, value); err != nil {
			t.Fatal(err)
		}
		l.clk.Advance(14 * time.Second)
	}
	t.Fatalf("not issued, %d orders at the CA\n%s", l.orders(), l.jobs())
}

// A renewal does not get its names, before its order or in the middle of it. A
// short wait is no alert. After an hour the certificate has one that says why,
// and a later attempt succeeds by itself and closes it.
func TestARenewalThatWaitsTooLongForItsNamesIsAnAlert(t *testing.T) {
	for _, step := range []string{"order", "authorize"} {
		t.Run(step, func(t *testing.T) {
			const a, b = "a.example.test", "b.example.test"
			l := newListenWorld(t)
			l.issueAll(l.listener("tls-alpn-01", "example.test"), []string{a, b})
			l.drive()
			l.ca.ExpireAuthorizations(t, renewalVersion(l.world).Serial)
			l.clk.Set(renewalVersion(l.world).NotAfter.AddDate(0, 0, -10))
			other, orders := l.others(), l.orders()
			l.app.Engine.Crash = func(_, at string, point engine.CrashPoint) bool {
				if at == step && point == engine.AfterIntent {
					if err := other.Hold(l.ctx, "stuck", map[string]string{b: "stuck.key"}); err != nil {
						t.Error(err)
					}
				}
				return false
			}
			if err := l.app.Service.Schedule(l.ctx); err != nil {
				t.Fatal(err)
			}
			run := func(d time.Duration) {
				t.Helper()
				for end := l.clk.Now().Add(d); l.clk.Now().Before(end); l.clk.Advance(5 * time.Second) {
					if _, err := l.app.Engine.Tick(l.ctx); err != nil {
						t.Fatal(err)
					}
				}
			}
			run(50 * time.Minute)
			if alert := renewalAlert(l.world, acme.ConditionIssuance); alert != nil {
				t.Errorf("an alert for a wait that is not over: %v", alert)
			}
			run(15 * time.Minute)
			alert := renewalAlert(l.world, acme.ConditionIssuance)
			if alert == nil {
				t.Fatalf("no alert after an hour\n%s", l.jobs())
			}
			if m := alert["message"].(string); alert["objectId"] != l.certID || !strings.Contains(m, "gave up waiting after 1h0m0s: another order is validating "+b) {
				t.Errorf("%v", alert)
			}
			if n := l.orders() - orders; step == "order" && n != 0 {
				t.Errorf("%d orders at the CA without the names", n)
			}
			l.app.Engine.Crash = nil
			l.clk.Advance(31 * time.Hour)
			if err := l.driveUntil(func() bool { return l.versionCount() == 2 }); err != nil {
				t.Fatal(err)
			}
			l.drive()
			if alert := renewalAlert(l.world, acme.ConditionIssuance); alert != nil {
				t.Errorf("the alert is still open: %v", alert)
			}
		})
	}
}

// An order dies while it holds one of the names. The other order takes nothing
// meanwhile, waits longer than the engine polls for anything else, and goes on
// by itself.
func TestAnOrderOutlastsOneThatDiedWithItsName(t *testing.T) {
	const a, b = "a.example.test", "b.example.test"
	l := newListenWorld(t)
	l.issueAll(l.listener("tls-alpn-01", "example.test"), []string{a, b})
	other := l.others()
	hold := func(name, value string) {
		t.Helper()
		if err := other.Hold(l.ctx, value, map[string]string{name: value}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	l.app.Engine.Policy.MaxPolls = 50
	// The other order comes in between the check of the names and the answers.
	l.app.Engine.Crash = func(_, step string, at engine.CrashPoint) bool {
		if step == "authorize" && at == engine.AfterIntent {
			hold(b, "other.key")
		}
		return false
	}
	for range 200 {
		if _, err := l.app.Engine.Tick(l.ctx); err != nil {
			t.Fatal(err)
		}
		l.clk.Advance(15 * time.Second)
	}
	if n := l.published(); n != 0 || l.orders() != 1 {
		t.Errorf("%d answers of the waiting order are published, %d orders", n, l.orders())
	}
	jobs, err := l.app.Engine.Active(l.ctx)
	if err != nil || len(jobs) != 1 || !strings.Contains(jobs[0].LastError, "another order is validating "+b) {
		t.Fatalf("the order should still wait: %v %v\n%s", jobs, err, l.jobs())
	}
	l.app.Engine.Crash = nil
	l.drive()
	if l.versionCount() != 1 || l.orders() != 1 {
		t.Errorf("%d certificates from %d orders\n%s", l.versionCount(), l.orders(), l.jobs())
	}
	l.nothingLeft()
}
