// Package e2e_test runs the wired server against the in-process CA, DNS server
// and FortiOS double. Everything listens on 127.0.0.1.
package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/vernimpconsole"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/challenge"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/acmedns"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/challtestsrv"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/cloudflare"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/rfc2136"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/cloudflaredouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const (
	adminPassword  = "CANARY-admin-password-7f3a"
	bootstrapToken = "CANARY-bootstrap-token-0123456789abcdef"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type world struct {
	t    *testing.T
	ctx  context.Context
	clk  *clock.Fake
	ca   *pebbletest.Server
	dev  *fortiosdouble.Double
	cf   *cloudflaredouble.Double
	dir  string
	cfg  app.Config
	logs *syncBuffer
	app  *app.App
	srv  *httptest.Server
	spec routers.Router

	// Everything the API ever answered, for the secret scan.
	answers syncBuffer
	// "METHOD /path/{template}" of every successful call. Written through
	// markExercised: a test may send requests from more than one goroutine.
	exercised   map[string]bool
	exercisedMu sync.Mutex

	caID, dnsID, certID, connID, consumerID, bindingID string
	bootstrapOnce                                      sync.Once

	// How the server is wired for this world, see worldOptions.
	wired worldOptions
	// ahead is how far the server's clock is ahead of the CA's, as the CA's
	// Date header tells it; nanoseconds. Zero: the clocks agree.
	ahead atomic.Int64
}

// worldOptions says how a world differs from the default lab one.
type worldOptions struct {
	// productionDNS makes the Cloudflare double an ordinary provider, so that a
	// profile for it is staging or production by derivation, not lab.
	productionDNS bool
	// loopback is the test seam: objects of every environment may reach the
	// doubles on loopback.
	loopback bool
	// asReleased refuses new profiles that leave names to Intune, as every
	// release does.
	asReleased bool
	// labNetworks, stagingDevices, productionDevices and stagingZones replace the
	// configuration of the default world when set.
	labNetworks, stagingDevices, productionDevices, stagingZones []string
	// hostResolvers stand for the resolvers of the machine; by default there are
	// none, so no test depends on the one it runs on.
	hostResolvers []string
	// caValidity overrides Pebble's default leaf lifetime for renewal tests.
	caValidity          time.Duration
	reuseAuthorizations bool
	caRSA               bool
	// caEAB makes the CA require External Account Binding with these keys.
	caEAB        map[string]string
	dnsProviders []dnsprovider.Definition
	workerDNS    func(*workerchan.Channel, *engine.Engine) dnsprovider.Definition
	// workers enables the worker listener on the initial open, avoiding a
	// redundant startup/restart cycle.
	workers bool
	// wrapConsole can change how the test TLS server delivers a request.
	wrapConsole func(http.Handler) http.Handler
	// configure mutates app.Config before the initial open.
	configure func(*app.Config)
	// cloudflare starts the Cloudflare test double (implied by productionDNS).
	cloudflare bool
	// validation returns the index of the validation listeners for each open.
	validation func() *challenge.Index
	// noCA and noDev skip starting Pebble or the FortiOS double when unused.
	noCA, noDev bool
}

func init() {
	// The CA certificate is the one answer that is not JSON: PEM text.
	openapi3filter.RegisterBodyDecoder("application/x-pem-file", func(body io.Reader, _ http.Header, _ *openapi3.SchemaRef, _ openapi3filter.EncodingFn) (any, error) {
		data, err := io.ReadAll(body)
		return string(data), err
	})
}

// The API description is read and validated once for the whole package: it is
// large, every test needs it, and under the race detector reading it per test
// took most of the package's time. The router is only read after it is built.
var spec struct {
	once   sync.Once
	router routers.Router
	err    error
}

func loadSpec(t *testing.T) routers.Router {
	t.Helper()
	spec.once.Do(func() {
		doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml")
		if err != nil {
			spec.err = err
			return
		}
		if err := doc.Validate(context.Background()); err != nil {
			spec.err = err
			return
		}
		spec.router, spec.err = gorillamux.NewRouter(doc)
	})
	if spec.err != nil {
		t.Fatalf("openapi: %v", spec.err)
	}
	return spec.router
}

func newWorld(t *testing.T) *world { return newWorldWith(t, worldOptions{}) }

func newWorldWith(t *testing.T, o worldOptions) *world {
	t.Helper()
	w := &world{wired: o, t: t, ctx: context.Background(), dir: t.TempDir(),
		logs: &syncBuffer{}, spec: loadSpec(t), exercised: map[string]bool{}}
	// The CA stamps certificates with the real time; the server's clock starts
	// an hour later and moves only when a test moves it.
	w.clk = clock.NewFake(clock.Real().Now().Add(time.Hour))
	if !o.noCA {
		w.ensureCA()
	}
	if !o.noDev {
		w.ensureDev()
	}
	if o.cloudflare || o.productionDNS {
		w.cf = cloudflaredouble.Start(t)
	}
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	w.write("kek", kek)
	w.write("bootstrap", []byte(bootstrapToken+"\n"))
	w.cfg = app.Config{
		Database: filepath.Join(w.dir, "vernimp.db"), KEKFile: filepath.Join(w.dir, "kek"),
		BootstrapTokenFile: filepath.Join(w.dir, "bootstrap"), AllowedHosts: []string{"127.0.0.1"},
		// The lab double listens on loopback; the test says so explicitly.
		LabNetworks: []string{"127.0.0.0/8"},
	}
	if o.labNetworks != nil {
		w.cfg.LabNetworks = o.labNetworks
	}
	w.cfg.StagingDeviceNetworks, w.cfg.DeviceAllowCIDRs, w.cfg.StagingZones = o.stagingDevices, o.productionDevices, o.stagingZones
	if o.workers {
		w.cfg.WorkerListen = "127.0.0.1:0"
	}
	if o.configure != nil {
		o.configure(&w.cfg)
	}
	dbfixture.Seed(t, w.cfg.Database)
	w.open()
	t.Cleanup(w.close)
	return w
}

func (w *world) ensureCA() *pebbletest.Server {
	w.t.Helper()
	if w.ca != nil {
		return w.ca
	}
	o := w.wired
	switch {
	case o.caEAB != nil:
		w.ca = pebbletest.StartEAB(w.t, o.caValidity, o.caEAB)
	case o.caRSA:
		w.ca = pebbletest.StartRSA(w.t, o.caValidity)
	case o.reuseAuthorizations:
		w.ca = pebbletest.StartWithAuthorizationReuse(w.t, o.caValidity)
	default:
		w.ca = pebbletest.StartWithValidity(w.t, o.caValidity)
	}
	// The CA's clock moves with the server's: advancing it is time passing.
	w.ca.SetDate(func() time.Time { return w.clk.Now().Add(-time.Duration(w.ahead.Load())) })
	return w.ca
}

func (w *world) ensureDev() *fortiosdouble.Double {
	w.t.Helper()
	if w.dev == nil {
		w.dev = fortiosdouble.Start(w.t)
	}
	return w.dev
}

func (w *world) write(name string, data []byte) {
	w.t.Helper()
	if err := os.WriteFile(filepath.Join(w.dir, name), data, 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) open() {
	w.t.Helper()
	// The Cloudflare double is a lab provider unless a test says that its
	// profiles are to be classified like the real thing.
	cfURL := "https://127.0.0.1:1"
	if w.cf != nil {
		cfURL = w.cf.URL
	}
	cf := cloudflare.Definition(cfURL)
	cf.LabOnly = !w.wired.productionDNS
	defs := []dnsprovider.Definition{challtestsrv.Definition(), cf, rfc2136.Definition(), acmedns.Definition()}
	var validation *challenge.Index
	if w.wired.validation != nil {
		validation = w.wired.validation()
	}
	a, err := app.New(w.ctx, w.cfg, app.Options{
		Clock:               w.clk,
		Validation:          validation,
		Adapters:            adapters.NewRegistry(fortios.New(), hostagent.New(), vernimpconsole.New()),
		WorkerAdapter:       hostagent.Type,
		DNS:                 dnsprovider.NewRegistry(append(defs, w.wired.dnsProviders...)...),
		WorkerDNS:           w.wired.workerDNS,
		Log:                 logging.New(w.logs, slog.LevelDebug),
		Version:             "test",
		LoopbackForTests:    w.wired.loopback,
		IntuneNamesForTests: !w.wired.asReleased,
		HostResolvers:       func() []string { return w.wired.hostResolvers },
	})
	if err != nil {
		w.t.Fatalf("open server: %v", err)
	}
	if err := a.EnsureInternalCA(w.ctx); err != nil {
		w.t.Fatalf("internal CA: %v", err)
	}
	a.Engine.Concurrency = 1
	a.Engine.Random = func() float64 { return 0.5 }
	w.app = a
	handler := a.API.Handler()
	if w.wired.wrapConsole != nil {
		handler = w.wired.wrapConsole(handler)
	}
	w.srv = httptest.NewTLSServer(handler)
}

func (w *world) close() {
	if w.app == nil {
		return
	}
	w.srv.Close()
	if err := w.app.Close(); err != nil {
		w.t.Errorf("close: %v", err)
	}
	w.app = nil
}

// restart stops the server process state and opens the same database again.
func (w *world) restart() {
	w.t.Helper()
	w.close()
	w.open()
}

// ---- driving the scheduler and engine ----

// step schedules and runs what is due, without moving the clock.
func (w *world) step() (int, error) {
	w.t.Helper()
	if err := w.app.Service.Schedule(w.ctx); err != nil {
		w.t.Fatalf("schedule: %v", err)
	}
	return w.app.Engine.Tick(w.ctx)
}

func nextDueFrom(active []engine.Job) (time.Time, bool) {
	var next time.Time
	taken := map[string]bool{}
	for _, j := range active {
		if j.LockKey != "" {
			if taken[j.LockKey] {
				continue
			}
			taken[j.LockKey] = true
		}
		if next.IsZero() || j.NextRun.Before(next) {
			next = j.NextRun
		}
	}
	return next, !next.IsZero()
}

func (w *world) hasPendingPortalRequest() bool {
	var pending bool
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT EXISTS(SELECT 1 FROM certificate_requests WHERE state IN ('approved','running'))`).Scan(&pending); err != nil {
		return true
	}
	return pending
}

// driveUntil runs, moving the clock to the next due time when idle, until done
// returns true, nothing is left to do (done == nil), or the engine "crashes".
func (w *world) driveUntil(done func() bool) error {
	w.t.Helper()
	// Jobs run beside the scheduler: a pass that found nothing to submit may
	// have run before the last job finished. Only a second one in a row, with
	// nothing started and nothing left, says that there is nothing to do.
	idle := false
	needSchedule := true
	var lastScheduled time.Time
	prevActive := -1
	for range 1500 {
		if done != nil && done() {
			return nil
		}
		now := w.clk.Now()
		scheduledThisPass := false
		if needSchedule || !now.Equal(lastScheduled) {
			if err := w.app.Service.Schedule(w.ctx); err != nil {
				w.t.Fatalf("schedule: %v", err)
			}
			lastScheduled = now
			needSchedule = false
			scheduledThisPass = true
		}
		n, err := w.app.Engine.Tick(w.ctx)
		if errors.Is(err, engine.ErrCrashed) {
			return err
		}
		if err != nil {
			w.t.Fatalf("tick: %v", err)
		}
		active, err := w.app.Engine.Active(w.ctx)
		if err != nil {
			w.t.Fatal(err)
		}
		running := w.app.Engine.Running()
		// A completed pass can make follow-up work due right now, even
		// when it left the same number of active jobs. Schedule at that
		// instant before jumping ahead to another job's next run.
		if n > 0 || running == 0 || len(active) != prevActive {
			needSchedule = true
		}
		prevActive = len(active)

		settled := n == 0 && len(active) == 0 && running == 0
		if settled {
			// When Concurrency == 1, Tick runs synchronously; if Schedule also
			// ran in this pass, no job could have finished concurrently and no
			// multi-pass portal request is waiting for another Schedule pass.
			if scheduledThisPass && w.app.Engine.Concurrency <= 1 && (done == nil || done()) && !w.hasPendingPortalRequest() {
				return nil
			}
			if !idle || !scheduledThisPass {
				idle = scheduledThisPass
				needSchedule = true
				continue
			}
			if done != nil && !done() {
				w.t.Fatalf("nothing left to run but the condition is not met\n%s", w.jobs())
			}
			return nil
		}
		idle = false

		if done != nil && done() {
			return nil
		}
		advanced := false
		if scheduledThisPass && n == 0 && len(active) > 0 && running == 0 {
			if next, ok := nextDueFrom(active); ok && next.After(w.clk.Now()) {
				w.clk.Set(next)
				advanced = true
			}
		}
		// Pebble validates challenges in the background, in real time.
		needsRealWait := running > 0 || (len(active) > 0 && !advanced)
		if !needsRealWait && len(active) > 0 {
			for _, j := range active {
				if j.Kind == acme.Kind {
					needsRealWait = true
					break
				}
			}
		}
		if needsRealWait {
			_ = clock.Real().Sleep(w.ctx, 5*time.Millisecond)
		}
	}
	w.t.Fatalf("the jobs did not settle\n%s", w.jobs())
	return nil
}

func (w *world) drive() {
	w.t.Helper()
	if err := w.driveUntil(nil); err != nil {
		w.t.Fatalf("drive: %v", err)
	}
}

func (w *world) jobs() string {
	var b strings.Builder
	jobs, _ := w.app.Engine.Jobs(w.ctx)
	for _, j := range jobs {
		b.WriteString(j.Kind + " " + j.State + " " + j.LastError + "\n")
		steps, _ := w.app.Engine.Steps(w.ctx, j.ID)
		for _, s := range steps {
			b.WriteString("  " + s.Name + " " + s.State + " " + strconv.Itoa(s.Attempts) + " " + s.Error + "\n")
		}
	}
	return b.String()
}

// ---- the API client ----

type client struct {
	w    *world
	http *http.Client
	csrf string
}

func (w *world) newClient() *client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		w.t.Fatal(err)
	}
	h := w.srv.Client()
	c := *h
	c.Jar = jar
	return &client{w: w, http: &c}
}

// do sends one request and checks the answer (and, when accepted, the request)
// against api/openapi.yaml.
func (c *client) do(method, path string, body any, headers map[string]string) (int, map[string]any) {
	t := c.w.t
	t.Helper()
	sensitive := method == "POST" && (path == mcpTokensPath || path == metricsTokenPath || path == tenantSAMLURL || path == "/api/v1/session/password" || path == recoverPath || strings.HasSuffix(path, "/reset-password"))
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	build := func() *http.Request {
		var r io.Reader
		if raw != nil {
			r = bytes.NewReader(raw)
		}
		req, err := http.NewRequestWithContext(c.w.ctx, method, c.w.srv.URL+path, r)
		if err != nil {
			t.Fatal(err)
		}
		if raw != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if c.csrf != "" {
			req.Header.Set("X-CSRF-Token", c.csrf)
		}
		for k, v := range headers {
			if v == "" {
				req.Header.Del(k)
			} else {
				req.Header.Set(k, v)
			}
		}
		return req
	}
	resp, err := c.http.Do(build())
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if method != "POST" || path != metricsTokenPath {
		_, _ = c.w.answers.Write(data)
		_, _ = c.w.answers.Write([]byte("\n"))
	}

	check := build()
	route, params, err := c.w.spec.FindRoute(check)
	if err != nil {
		t.Fatalf("%s %s is not described by openapi.yaml: %v", method, path, err)
	}
	options := &openapi3filter.Options{IncludeResponseStatus: true, AuthenticationFunc: openapi3filter.NoopAuthenticationFunc}
	input := &openapi3filter.RequestValidationInput{Request: check, PathParams: params, Route: route, Options: options}
	if resp.StatusCode < 300 {
		if err := openapi3filter.ValidateRequest(c.w.ctx, input); err != nil {
			if sensitive {
				t.Fatalf("%s %s: accepted a request the spec does not allow", method, path)
			}
			t.Fatalf("%s %s: accepted a request the spec does not allow: %v", method, path, err)
		}
		c.w.markExercised(method + " " + route.Path)
	}
	out := &openapi3filter.ResponseValidationInput{RequestValidationInput: input, Status: resp.StatusCode, Header: resp.Header, Options: options}
	out.SetBodyBytes(data)
	if err := openapi3filter.ValidateResponse(c.w.ctx, out); err != nil {
		if sensitive {
			t.Fatalf("%s %s: response %d does not match openapi.yaml", method, path, resp.StatusCode)
		}
		t.Fatalf("%s %s: response %d does not match openapi.yaml: %v\n%s", method, path, resp.StatusCode, err, data)
	}
	var decoded map[string]any
	if len(data) > 0 && strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(data, &decoded); err != nil {
			if sensitive {
				t.Fatalf("%s %s: response %d is not JSON", method, path, resp.StatusCode)
			}
			t.Fatalf("%s %s: not JSON: %s", method, path, data)
		}
	}
	return resp.StatusCode, decoded
}

// markExercised records a successful call; safe from any goroutine.
func (w *world) markExercised(key string) {
	w.exercisedMu.Lock()
	defer w.exercisedMu.Unlock()
	w.exercised[key] = true
}

// must sends a request that has to answer want.
func (c *client) must(want int, method, path string, body any) map[string]any {
	c.w.t.Helper()
	status, out := c.do(method, path, body, nil)
	if status != want {
		if method == "POST" && (path == mcpTokensPath || path == metricsTokenPath) {
			c.w.t.Fatalf("%s %s: status %d, want %d", method, path, status, want)
		}
		c.w.t.Fatalf("%s %s: status %d, want %d: %v", method, path, status, want, out)
	}
	return out
}

func (c *client) signIn(username, password string) {
	c.w.t.Helper()
	out := c.must(200, "POST", "/api/v1/session", map[string]any{"username": username, "password": password})
	c.csrf, _ = out["csrfToken"].(string)
}

// Each world creates its account once. Clients always own separate sessions.
func (w *world) bootstrapAdmin(c *client) {
	w.t.Helper()
	w.bootstrapOnce.Do(func() {
		// Each failed bootstrap costs the source an allowance, so it is made once.
		status, out := c.do("POST", "/api/v1/bootstrap", map[string]any{"token": bootstrapToken, "username": "admin", "password": adminPassword}, nil)
		if status != 201 && status != 403 {
			w.t.Fatalf("bootstrap: %d %v", status, out)
		}
	})
}

// admin returns a signed-in administrator, creating it on first use. A new
// session is made each time because moving the clock expires sessions.
func (w *world) admin() *client {
	w.t.Helper()
	c := w.newClient()
	w.bootstrapAdmin(c)
	c.signIn("admin", adminPassword)
	return c
}

func (w *world) get(path string) map[string]any {
	w.t.Helper()
	return w.admin().must(200, "GET", path, nil)
}

func id(w *world, out map[string]any) string {
	w.t.Helper()
	s, _ := out["id"].(string)
	if s == "" {
		w.t.Fatalf("no id in %v", out)
	}
	return s
}

// ---- configuration through the API ----

type endpoint struct {
	port int
	sni  string
}

type options struct {
	keyPolicy string
	endpoints []endpoint // default: management and service listener
	noBinding bool
	// rootsOnly verifies the connection by a trusted root and names no pin.
	rootsOnly bool
	// certEnvironment is the environment label of the certificate; default lab.
	certEnvironment string
	// caExtra are further members of the CA profile that is created.
	caExtra map[string]any
}

// configureCA creates the CA profile, DNS profile and certificate in the lab
// environment without starting the FortiOS double or creating a consumer.
func (w *world) configureCA(o options) *client {
	w.t.Helper()
	w.ensureCA()
	c := w.admin()
	w.caID = id(w, c.must(201, "POST", "/api/v1/ca-profiles", w.caBody("lab ca", o.caExtra)))
	w.dnsID = id(w, c.must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": "lab dns", "provider": challtestsrv.ID,
		"environment": "lab", "zones": []string{"example.test"}, "allowLoopback": true,
		"credential": map[string]any{"management_url": w.ca.ManagementURL, "dns_address": w.ca.DNSAddress}}))
	if o.keyPolicy == "" {
		o.keyPolicy = "ecdsa-p256"
	}
	if o.certEnvironment == "" {
		o.certEnvironment = "lab"
	}
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "lab wildcard",
		"names": []string{"*.lab.example.test", "lab.example.test"}, "caProfileId": w.caID, "dnsProfileId": w.dnsID,
		"environment": o.certEnvironment, "keyPolicy": o.keyPolicy}))
	return c
}

// configure creates the profiles, a certificate entry, a consumer and the
// pairing, all in the lab environment.
func (w *world) configure(o options) {
	w.t.Helper()
	c := w.configureCA(o)
	w.ensureDev()
	conn := map[string]any{"name": "lab fw", "adapter": fortios.Type, "host": w.dev.Host, "port": w.dev.Port, "environment": "lab",
		"pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token, "allowLoopback": true}
	if o.rootsOnly {
		delete(conn, "pins")
		conn["trustedRootsPem"] = w.dev.FactoryCertPEM()
	}
	w.connID = id(w, c.must(201, "POST", "/api/v1/connection-profiles", conn))
	w.consumerID = id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "lab fw", "adapter": fortios.Type,
		"connectionProfileId": w.connID, "environment": "lab"}))
	if !o.noBinding {
		w.bindWith(c, o.endpoints)
	}
}

// caBody is a lab CA profile for the CA of the world.
func (w *world) caBody(name string, extra map[string]any) map[string]any {
	w.ensureCA()
	body := map[string]any{"name": name, "directoryUrl": w.ca.DirectoryURL,
		"environment": "lab", "tlsRootsPem": w.ca.TLSRootsPEM, "issuerRootsPem": w.ca.IssuerRootPEM, "allowLoopback": true}
	for k, v := range extra {
		body[k] = v
	}
	return body
}

func (w *world) bind(eps []endpoint) {
	w.t.Helper()
	w.ensureDev()
	if eps == nil {
		eps = []endpoint{{w.dev.Port, "fw.lab.example.test"}, {w.dev.ServicePort, "vpn.lab.example.test"}}
	}
	w.bindingID = w.bindKind(fortios.KindAdminServerCert, nil, eps)
}

func (w *world) bindWith(c *client, eps []endpoint) {
	w.t.Helper()
	w.ensureDev()
	if eps == nil {
		eps = []endpoint{{w.dev.Port, "fw.lab.example.test"}, {w.dev.ServicePort, "vpn.lab.example.test"}}
	}
	w.bindingID = w.bindKindWith(c, fortios.KindAdminServerCert, nil, eps)
}

// approve gives an approval the way an administrator does: in a session, with
// the password typed again. body holds everything but the password.
func (w *world) approve(c *client, body map[string]any) map[string]any {
	w.t.Helper()
	if body["kind"] == "standing" && body["scopeHash"] == nil {
		preview := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "standing", "certificateId": body["certificateId"]})
		body["scopeHash"] = preview["scopeHash"]
		if version := preview["policyVersion"]; version != nil && body["policyVersion"] == nil {
			body["policyVersion"] = version
		}
	}
	body["password"] = adminPassword
	return c.must(201, "POST", "/api/v1/approvals", body)
}

func (w *world) standingScopeHash(c *client, certificateID string) string {
	w.t.Helper()
	out := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "standing", "certificateId": certificateID})
	hash, _ := out["scopeHash"].(string)
	if hash == "" {
		w.t.Fatal("standing preview did not supply a scope hash")
	}
	return hash
}

// approvePair gives the single-use approval that pairing a certificate with a
// consumer needs when the target receives the private key.
func (w *world) approvePair(c *client, certificateID, consumerID, kind string, params map[string]string) map[string]any {
	w.t.Helper()
	if params == nil {
		params = map[string]string{}
	}
	return w.approve(c, map[string]any{"kind": "single_use", "action": "pair", "reason": "test",
		"objects": []map[string]any{{"type": "certificate", "id": certificateID}, {"type": "consumer", "id": consumerID},
			{"type": approval.PlaceType, "id": approval.PairRef(kind, params).ID}}})
}

// bindKind pairs the certificate with one more place on the consumer.
func (w *world) bindKind(kind string, params map[string]string, eps []endpoint) string {
	w.t.Helper()
	return w.bindKindWith(w.admin(), kind, params, eps)
}

func (w *world) bindKindWith(c *client, kind string, params map[string]string, eps []endpoint) string {
	w.t.Helper()
	list := []map[string]any{}
	if len(eps) > 0 {
		w.ensureDev()
		for _, e := range eps {
			list = append(list, map[string]any{"host": w.dev.Host, "port": e.port, "sni": e.sni})
		}
	}
	body := map[string]any{"certificateId": w.certID, "kind": kind, "endpoints": list}
	if params != nil {
		body["params"] = params
	}
	w.approvePair(c, w.certID, w.consumerID, kind, params)
	return id(w, c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", body))
}

// probe observes a listener of the double the way the server does.
func (w *world) probe(port int) tlsprobe.Result {
	w.t.Helper()
	w.ensureDev()
	p := &tlsprobe.Prober{Now: clock.Real().Now, Timeout: 5 * time.Second}
	var guard netguard.Guard
	return p.Probe(w.ctx, guard.Dialer(netguard.Policy{AllowLoopback: true, PrivateOnly: true}), tlsprobe.Request{Host: w.dev.Host, Port: port})
}

func (w *world) setPolicy(autoRollback bool) {
	w.t.Helper()
	w.admin().must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": autoRollback, "renewalAttempts": 5, "renewalSpacingMinutes": 720})
}

func (w *world) issue() *client {
	w.t.Helper()
	c := w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	return c
}

// ---- reading state ----

func objects(v any) []map[string]any {
	list, _ := v.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		m, _ := e.(map[string]any)
		out = append(out, m)
	}
	return out
}

// deployment returns the newest deployment as the API shows it.
func (w *world) deployment() map[string]any {
	w.t.Helper()
	all := objects(w.get("/api/v1/deployments")["deployments"])
	if len(all) == 0 {
		w.t.Fatalf("no deployment\n%s", w.jobs())
	}
	return all[0]
}

func (w *world) hasDeployment() bool {
	var n int
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM deployments`).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n > 0
}

func (w *world) versionCount() int {
	var n int
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM versions`).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) fingerprint() string {
	w.t.Helper()
	var fp string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT fingerprint FROM versions ORDER BY rowid DESC LIMIT 1`).Scan(&fp); err != nil {
		w.t.Fatalf("no version: %v\n%s", err, w.jobs())
	}
	return fp
}

// openAlerts returns the conditions of open alerts, without the object suffix.
func (w *world) openAlerts() []string {
	w.t.Helper()
	var out []string
	for _, a := range objects(w.get("/api/v1/alerts")["alerts"]) {
		if a["state"] == "open" {
			condition, _, _ := strings.Cut(a["condition"].(string), ":")
			out = append(out, condition)
		}
	}
	slices.Sort(out)
	return out
}

func (w *world) expect(m map[string]any, field string, want any) {
	w.t.Helper()
	if got := m[field]; got != want {
		w.t.Errorf("%s = %v, want %v (%v)", field, got, want, m)
	}
}

func (w *world) endpointOn(dep map[string]any, port int) map[string]any {
	w.t.Helper()
	for _, e := range objects(dep["endpoints"]) {
		if e["port"] == float64(port) {
			return e
		}
	}
	w.t.Fatalf("no endpoint on port %d in %v", port, dep)
	return nil
}
