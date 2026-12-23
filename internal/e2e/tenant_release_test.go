package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/builtin"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/challtestsrv"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	releaseVersion = "0.1.37"
	releaseProcess = "release-process"
	releasePath    = "/api/v1/certificates/"
)

// releaseSite is one installation from its first start to its life in tenant
// mode. The server listens on real ports; after the conversion it is a process
// of its own that the test can kill. Only what is outside the server is a
// double: the hosts with their agents and the Microsoft Entra directory.
type releaseSite struct {
	*world
	t      *testing.T
	idp    *samlDirectory
	roots  *x509.CertPool // of the console
	issuer *x509.CertPool // of the certificates on the hosts
	launch app.TenantLaunch
	mcp    string
	hosts  []*releaseHost
}

// releaseChild is what the server process needs to start.
type releaseChild struct {
	Config app.Config
	Launch app.TenantLaunch
}

func releaseOptions(log io.Writer) app.Options {
	return app.Options{Clock: clock.Real(), Adapters: builtin.Registry(), PersistentAdapters: builtin.Persistent(), WorkerAdapter: builtin.WorkerAdapterType,
		DNS: dnsprovider.NewRegistry(challtestsrv.Definition()), Log: logging.New(log, slog.LevelWarn), Version: releaseVersion,
		LoopbackForTests: true, HostResolvers: func() []string { return nil }}
}

// serveRelease is the server process. The end of its input asks for a clean
// stop, which it confirms with the digest of the stop record.
func serveRelease(t *testing.T) {
	in := bufio.NewReader(os.Stdin)
	line, err := in.ReadBytes('\n')
	cellOK(t, err)
	var setup releaseChild
	cellOK(t, json.Unmarshal(line, &setup))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _, _ = io.Copy(io.Discard, in); cancel() }()
	digest, reload, err := setup.Launch.Serve(ctx, setup.Config, releaseOptions(os.Stderr), net.Listen)
	if err != nil || reload {
		t.Fatalf("server: %v, reload %t", err, reload)
	}
	_, err = os.Stdout.WriteString("stopped " + hex.EncodeToString(digest[:]) + "\n")
	cellOK(t, err)
}

// releaseServer is a running server process.
type releaseServer struct {
	cmd *exec.Cmd
	in  io.Closer
	out io.Reader
	log *syncBuffer
}

func (s *releaseSite) start() *releaseServer {
	s.t.Helper()
	exe, err := os.Executable()
	cellOK(s.t, err)
	p := &releaseServer{log: &syncBuffer{}, cmd: exec.Command(exe, "-test.run=^TestTenantRelease$", "--", releaseProcess)}
	temp := s.t.TempDir()
	p.cmd.Env = []string{"TEMP=" + temp, "TMP=" + temp, "TMPDIR=" + temp}
	p.cmd.Stderr = p.log
	in, err := p.cmd.StdinPipe()
	cellOK(s.t, err)
	p.in = in
	p.out, err = p.cmd.StdoutPipe()
	cellOK(s.t, err)
	cellOK(s.t, p.cmd.Start())
	s.t.Cleanup(func() { _ = p.cmd.Process.Kill() })
	cellOK(s.t, json.NewEncoder(in).Encode(releaseChild{s.cfg, s.launch}))
	c := s.browser()
	s.wait("the server answers", func() bool {
		r, err := c.http.Get(s.srv.URL + "/api/v1/auth/options")
		if err != nil {
			return false
		}
		defer r.Body.Close()
		return r.StatusCode == 200
	}, p.log)
	return p
}

// kill ends the process like a power loss and lets the recovery of the
// supervisor find the state it left.
func (s *releaseSite) kill(p *releaseServer) {
	s.t.Helper()
	cellOK(s.t, p.cmd.Process.Kill())
	_ = p.cmd.Wait()
	r, err := s.launch.RecoverCrash(s.ctx, s.cfg, clock.Real(), func() bool { return true })
	if err != nil || r.Unspent || r.Stop == [32]byte{} || len(r.Closed) != 0 {
		s.t.Fatalf("recovery after the kill: %v, %+v\n%s", err, r, p.log)
	}
	s.launch.First, s.launch.Previous = "", r.Stop
}

func (s *releaseSite) stop(p *releaseServer) {
	s.t.Helper()
	cellOK(s.t, p.in.Close())
	out, err := io.ReadAll(p.out)
	cellOK(s.t, err)
	if err := p.cmd.Wait(); err != nil {
		s.t.Fatalf("clean stop: %v\n%s\n%s", err, out, p.log)
	}
	m := regexp.MustCompile(`(?m)^stopped ([0-9a-f]{64})$`).FindSubmatch(out)
	if m == nil {
		s.t.Fatalf("no stop record: %s", out)
	}
	var digest [32]byte
	_, err = hex.Decode(digest[:], m[1])
	cellOK(s.t, err)
	cellOK(s.t, s.launch.CheckStop(s.ctx, s.cfg, clock.Real(), digest))
}

func (s *releaseSite) wait(what string, done func() bool, log *syncBuffer) {
	s.t.Helper()
	limit := clock.Real().Now().Add(3 * time.Minute)
	for !done() {
		if clock.Real().Now().After(limit) {
			s.t.Fatalf("still waiting until %s\n%s", what, log)
		}
		cellOK(s.t, clock.Real().Sleep(s.ctx, 50*time.Millisecond))
	}
}

// tenantTab names the tenant of the browser tab in every request, as the
// console does.
type tenantTab struct {
	http.RoundTripper
	tenant string
}

func (b *tenantTab) RoundTrip(r *http.Request) (*http.Response, error) {
	if b.tenant != "" {
		r = r.Clone(r.Context())
		r.Header.Set(httpapi.TenantHeader, b.tenant)
	}
	return b.RoundTripper.RoundTrip(r)
}

func (s *releaseSite) browser() *client {
	s.t.Helper()
	jar, err := cookiejar.New(nil)
	cellOK(s.t, err)
	wire := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: s.roots, MinVersion: tls.VersionTLS12}}
	return &client{w: s.world, http: &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: &tenantTab{RoundTripper: wire}}}
}

// entered takes the CSRF token and the tenant of a new session.
func (s *releaseSite) entered(c *client) *client {
	s.t.Helper()
	session := c.must(200, "GET", "/api/v1/session", nil)
	c.csrf, _ = session["csrfToken"].(string)
	c.http.Transport.(*tenantTab).tenant, _ = session["activeTenantId"].(string)
	return c
}

func (s *releaseSite) local(name, password string) *client {
	s.t.Helper()
	c := s.browser()
	c.signIn(name, password)
	return s.entered(c)
}

func (s *releaseSite) directory(a entradouble.Account) *client {
	s.t.Helper()
	s.clk.Set(clock.Real().Now())
	c := s.browser()
	if to := s.idp.comeBack(c, c.leave(), a); to != "/" {
		s.t.Fatalf("Entra sign-in of %s ended at %s", a.Name, to)
	}
	return s.entered(c)
}

func (s *releaseSite) signOut(clients ...*client) {
	s.t.Helper()
	for _, c := range clients {
		c.must(204, "DELETE", "/api/v1/session", nil)
	}
}

// approve asks which approval an action needs and gives exactly that one.
func (s *releaseSite) approve(c *client, action string, question map[string]any) {
	s.t.Helper()
	need := c.must(200, "POST", approvals+"/preview", with(question, "action", action))
	if need["required"] != "single_use" {
		s.t.Fatalf("%s in production needs no approval: %v", action, need)
	}
	c.must(201, "POST", approvals, map[string]any{"kind": "single_use", "action": action, "objects": need["named"], "reason": "release", "password": adminPassword})
}

// releaseHost is a production host: its agent, its certificate store and a
// TLS service that uses the selected certificate.
type releaseHost struct {
	*workerdouble.Double
	tls                  *httptest.Server
	name, consumer, cert string
}

func (s *releaseSite) enrol(c *client, name, ca string) *releaseHost {
	s.t.Helper()
	const source = "127.0.0.2"
	code := c.must(201, "POST", "/api/v1/hosts/enrolments", map[string]any{"hostname": name, "address": source, "environment": "production"})["code"].(string)
	d, err := workerdouble.New("https://"+s.cfg.WorkerListen, name, s.app.CA.Certificate(), clock.Real().Now)
	cellOK(s.t, err)
	d.Source, d.PayloadVersion = source, "1.1.35"
	status, err := d.Enrol(s.ctx, code)
	wantWorkerStatus(s.t, 202, status, err)
	s.approve(c, approval.ActionConfirmWorker, map[string]any{"workerHostId": d.ID})
	path := "/api/v1/hosts/" + d.ID
	c.must(200, "POST", path+"/confirm", map[string]any{"fingerprint": d.Fingerprint()})
	status, err = d.Claim(s.ctx)
	wantWorkerStatus(s.t, 200, status, err)
	_, status, err = d.Poll(s.ctx)
	wantWorkerStatus(s.t, 204, status, err)
	s.approve(c, approval.ActionEnableWorkerDelivery, map[string]any{"workerHostId": d.ID})
	c.must(200, "POST", path+"/mode", map[string]any{"mode": "deliver"})

	h := &releaseHost{Double: d, name: name}
	s.hosts = append(s.hosts, h)
	place := adapters.Binding{Kind: "rdgw", Params: map[string]string{}}
	old, err := s.app.CA.IssueServer([]string{source}, clock.Real().Now(), 30*24*time.Hour)
	cellOK(s.t, err)
	pair, err := tls.X509KeyPair(old.CertPEM, old.Key.Reveal())
	old.Key.Zero()
	cellOK(s.t, err)
	d.Seed(place, pair)
	h.tls, err = d.TLSListener()
	cellOK(s.t, err)
	s.t.Cleanup(h.tls.Close)
	port := h.tls.Listener.Addr().(*net.TCPAddr).Port

	h.cert = s.certificate(c, "Service on "+name, name, ca)
	h.consumer = id(s.world, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "Target " + name, "adapter": builtin.WorkerAdapterType,
		"connectionProfileId": c.must(200, "GET", path, nil)["connection_profile_id"], "environment": "production"}))
	s.approve(c, approval.ActionPair, map[string]any{"certificateId": h.cert, "consumerId": h.consumer, "bindingKind": place.Kind, "bindingParams": place.Params})
	binding := id(s.world, c.must(201, "POST", "/api/v1/consumers/"+h.consumer+"/bindings", map[string]any{"certificateId": h.cert, "kind": place.Kind, "params": place.Params,
		"endpoints": []map[string]any{{"host": source, "port": port, "sni": name}}}))

	// Renewals and deliveries go on under a standing approval. An
	// administrator gives it for ten hours and then confirms it without an end.
	preview := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "standing", "certificateId": h.cert})
	standing := c.must(201, "POST", approvals, map[string]any{"kind": "standing", "certificateId": h.cert, "scopeHash": preview["scopeHash"], "bindingIds": []string{binding},
		"actions": []string{"renew", "deliver"}, "expiresInMinutes": 600, "reason": "routine", "password": adminPassword})
	if got := c.must(200, "POST", approvals+"/"+id(s.world, standing)+"/confirm", map[string]any{"removeEndDate": true, "password": adminPassword}); got["expiresAt"] != nil {
		s.t.Fatalf("the approval was not confirmed: %v", got)
	}
	return h
}

func (s *releaseSite) certificate(c *client, name, dns, ca string) string {
	s.t.Helper()
	return id(s.world, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": name, "caProfileId": ca, "names": []string{dns},
		"environment": "production", "keyPolicy": "ecdsa-p256"}))
}

func (s *releaseSite) issue(c *client, cert string) {
	s.t.Helper()
	c.must(403, "POST", releasePath+cert+"/issue", nil)
	s.approve(c, approval.ActionIssue, map[string]any{"certificateId": cert})
	c.must(202, "POST", releasePath+cert+"/issue", nil)
}

func versionsOf(c *client, cert string) []map[string]any {
	return objects(c.must(200, "GET", releasePath+cert, nil)["versions"])
}

// serves returns the certificate that a client of the host receives and trusts.
func (s *releaseSite) serves(h *releaseHost) *x509.Certificate {
	s.t.Helper()
	conn, err := (&tls.Dialer{Config: &tls.Config{ServerName: h.name, RootCAs: s.issuer, MinVersion: tls.VersionTLS12}}).DialContext(s.ctx, "tcp", h.tls.Listener.Addr().String())
	cellOK(s.t, err)
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState().PeerCertificates[0]
}

// delivered runs the agents until the host serves version number n and the
// server has confirmed that delivery.
func (s *releaseSite) delivered(c *client, h *releaseHost, n int, log *syncBuffer) *x509.Certificate {
	s.t.Helper()
	next := clock.Real().Now()
	s.wait("version "+strconv.Itoa(n)+" is delivered to "+h.name, func() bool {
		for _, agent := range s.hosts {
			cellOK(s.t, agent.Once(s.ctx))
		}
		if clock.Real().Now().Before(next) {
			return false
		}
		next = clock.Real().Now().Add(time.Second)
		versions, done := versionsOf(c, h.cert), 0
		if len(versions) != n {
			return false
		}
		for _, d := range objects(c.must(200, "GET", "/api/v1/deployments", nil)["deployments"]) {
			if d["consumerId"] != h.consumer {
				continue
			}
			if d["state"] == "failed" || d["state"] == "needs_attention" {
				s.t.Fatalf("delivery to %s: %v", h.name, d)
			}
			if d["state"] == "succeeded" {
				done++
			}
		}
		return done == n
	}, log)
	leaf := s.serves(h)
	if !slices.ContainsFunc(versionsOf(c, h.cert), func(v map[string]any) bool { return v["fingerprint"] == pki.Fingerprint(leaf) }) || h.Writes["bind"] != n {
		s.t.Fatalf("%s serves another certificate after %v", h.name, h.Writes)
	}
	return leaf
}

// settled repeats a change while the renewal scheduler holds the certificates.
// The server asks for that in its answer.
func (s *releaseSite) settled(c *client, want int, method, path string, body any) {
	s.t.Helper()
	s.wait("the scheduler lets go of "+path, func() bool {
		status, out := c.do(method, path, body, nil)
		if reason, _ := out["error"].(string); status == 409 && strings.Contains(reason, "Try again shortly") {
			return false
		}
		if status != want {
			s.t.Fatalf("%s %s: status %d, want %d: %v", method, path, status, want, out)
		}
		return true
	}, s.logs)
}

// remove archives a certificate and deletes it with its keys for good.
func (s *releaseSite) remove(c *client, cert string) {
	s.t.Helper()
	path := releasePath + cert
	s.settled(c, 204, "PUT", path+"/archived", map[string]any{"archived": true, "confirmName": c.must(200, "GET", path, nil)["name"]})
	body := deletionBody(c, path)
	s.settled(c, 403, "POST", path+"/deletion", body)
	s.approve(c, approval.ActionCertificateDelete, map[string]any{"certificateId": cert})
	s.settled(c, 204, "POST", path+"/deletion", body)
}

// published fetches what an issued certificate names, as any client does: over
// plain HTTP, without a session.
func (s *releaseSite) published(address string) []byte {
	s.t.Helper()
	plain := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := plain.Get(address)
	cellOK(s.t, err)
	defer r.Body.Close()
	body, err := io.ReadAll(r.Body)
	cellOK(s.t, err)
	if r.StatusCode != 200 {
		s.t.Fatalf("%s answers %d", address, r.StatusCode)
	}
	return body
}

// addresses checks everything outsiders were given: the CA certificate and the
// revocation list named in a certificate, the ACME directory and an MCP token.
func (s *releaseSite) addresses(leaf *x509.Certificate, directory string) {
	s.t.Helper()
	if len(leaf.CRLDistributionPoints) != 1 || len(leaf.IssuingCertificateURL) != 1 {
		s.t.Fatalf("the certificate names no addresses: %v %v", leaf.CRLDistributionPoints, leaf.IssuingCertificateURL)
	}
	issuer, err := x509.ParseCertificate(s.published(leaf.IssuingCertificateURL[0]))
	cellOK(s.t, err)
	cellOK(s.t, leaf.CheckSignatureFrom(issuer))
	list, err := x509.ParseRevocationList(s.published(leaf.CRLDistributionPoints[0]))
	cellOK(s.t, err)
	cellOK(s.t, list.CheckSignatureFrom(issuer))
	if !list.NextUpdate.After(clock.Real().Now()) {
		s.t.Fatalf("the revocation list ended at %s", list.NextUpdate)
	}
	r, err := s.browser().http.Get(directory)
	cellOK(s.t, err)
	defer r.Body.Close()
	var acme struct{ NewOrder string }
	if err := json.NewDecoder(r.Body).Decode(&acme); err != nil || r.StatusCode != 200 || !strings.HasPrefix(acme.NewOrder, strings.TrimSuffix(directory, "directory")) {
		s.t.Fatalf("ACME directory: %d %v %q", r.StatusCode, err, acme.NewOrder)
	}
	if tools := mcpResult(s.t, s.browser(), s.mcp, "tools/list", nil); tools.Error != nil {
		s.t.Fatalf("MCP: %+v", tools.Error)
	}
}

// gone checks that a deleted certificate stays deleted and history is whole.
func (s *releaseSite) gone(c *client, certs ...string) {
	s.t.Helper()
	for _, cert := range certs {
		s.expect(c.must(200, "GET", releasePath+cert, nil), "deleted", true)
	}
	s.expect(c.must(200, "GET", "/api/v1/audit/verify", nil), "ok", true)
}

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	cellOK(t, err)
	defer l.Close()
	return l.Addr().String()
}

// newReleaseSite initializes a server the way the installer does and creates
// the first administrator with the printed token.
func newReleaseSite(t *testing.T) (*releaseSite, func()) {
	t.Helper()
	w := &world{t: t, ctx: t.Context(), dir: t.TempDir(), clk: clock.NewFake(clock.Real().Now()), logs: &syncBuffer{}, spec: loadSpec(t), exercised: map[string]bool{}}
	for _, dir := range []string{"data", "key"} {
		cellOK(t, os.Mkdir(filepath.Join(w.dir, dir), 0700))
	}
	listen := freeAddress(t)
	w.cfg = app.Config{Database: filepath.Join(w.dir, "data", "vernimp.db"), KEKFile: filepath.Join(w.dir, "key", "kek"), Listen: listen, PublicURL: "https://" + listen,
		AllowedHosts: []string{"127.0.0.1"}, DeviceAllowCIDRs: []string{"127.0.0.2/32"}, TickSeconds: 1}
	w.srv = &httptest.Server{URL: w.cfg.PublicURL}
	var printed bytes.Buffer
	cellOK(t, app.Init(w.ctx, w.cfg, app.InitOptions{Stdout: &printed, Log: logging.New(w.logs, slog.LevelWarn), Clock: clock.Real(), Version: releaseVersion}))
	w.cfg.WorkerListen = freeAddress(t) // enabled after the installation, as documented
	a, err := app.New(w.ctx, w.cfg, releaseOptions(w.logs))
	cellOK(t, err)
	w.app = a
	// The daemon switches the ACME server on with the same call, outside app.New.
	a.API.Enrollment = a.Service.EnableEnrollment(w.cfg.PublicURL, nil, 0)
	s := &releaseSite{world: w, t: t, roots: x509.NewCertPool(), issuer: x509.NewCertPool()}
	s.roots.AddCert(a.CA.Certificate())
	listener, err := net.Listen("tcp", listen)
	cellOK(t, err)
	ctx, cancel := context.WithCancel(w.ctx)
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, listener) }()
	c := s.browser()
	created := false
	for _, word := range regexp.MustCompile(`[A-Za-z0-9_-]{32,}`).FindAllString(printed.String(), -1) {
		if status, _ := c.do("POST", "/api/v1/bootstrap", map[string]any{"token": word, "username": "admin", "password": adminPassword}, nil); status == 201 {
			created = true
			break
		}
	}
	if !created {
		t.Fatal("no administrator")
	}
	stop := sync.OnceValue(func() error { cancel(); return errors.Join(<-done, a.Close()) })
	t.Cleanup(func() { _ = stop() })
	return s, func() { t.Helper(); cellOK(t, stop()) }
}

// convert runs the offline conversion with the administrator's password.
func (s *releaseSite) convert() {
	s.t.Helper()
	private := func(name string) string {
		path := filepath.Join(s.dir, name)
		cellOK(s.t, os.Mkdir(path, 0700))
		return path
	}
	cold := private("cold")
	installation, admin, token, err := app.PrepareTenantSource(s.ctx, s.cfg, clock.Real(), cold, "admin", vault.SecretString(adminPassword))
	if err != nil {
		s.t.Fatalf("the installation is not ready to convert: %v", err)
	}
	defer token.Zero()
	l := app.TenantLaunch{Version: releaseVersion, Installation: installation, Attempt: private("attempt"), State: private("state"),
		Records: private("records"), External: private("external"), First: private("first")}
	private("attempt/backup")
	private("state/reserved")
	private("state/restart")
	start := func(scope context.Context, attempt string) (io.WriteCloser, io.ReadCloser, func() error, error) {
		reader, input := io.Pipe()
		output, writer := io.Pipe()
		done := make(chan error, 1)
		go func() {
			err := s.launch.WriteConversion(scope, s.cfg, clock.Real(), releaseVersion, attempt, reader, writer)
			_, _ = reader.Close(), writer.Close()
			done <- err
		}()
		return input, output, func() error { return <-done }, nil
	}
	cellOK(s.t, l.ProvisionAndConvert(s.ctx, s.cfg, releaseOptions(s.logs),
		app.LocalConversion{Admin: admin, Name: "Default", Source: "127.0.0.1", Cold: cold, Deadline: clock.Real().Now().Add(2 * time.Minute)}, string(token.Reveal()),
		func(splitrecovery.Plan) (vault.Secret, error) { return vault.SecretString(adminPassword), nil }, start,
		func(bound app.TenantLaunch) error { s.launch = bound; return nil }))
	cellOK(s.t, s.launch.CheckFirst(s.ctx, s.cfg, clock.Real()))
}

// The release gate for tenants, in one run: a used installation converts,
// people sign in, and everything they do on a working day works, also after
// the server process was killed.
func TestTenantRelease(t *testing.T) {
	if slices.Contains(os.Args, releaseProcess) {
		serveRelease(t)
		return
	}
	t.Parallel()
	s, closeCombined := newReleaseSite(t)

	// A combined installation in use.
	admin := s.local("admin", adminPassword)
	admin.must(201, "POST", "/api/v1/users", confirmed(map[string]any{"username": "local-operator", "password": userPassword, "role": "operator"}))
	s.idp = &samlDirectory{idp: samldouble.New(t, entradouble.Tenant, clock.Real().Now()), acs: s.srv.URL + signInCallback}
	admin.must(200, "PUT", signInConfig, s.idp.settings(nil))
	s.clk.Set(clock.Real().Now())
	if flow := s.idp.test(s.world, admin, entradouble.Admin); flow["status"] != "confirmed" {
		t.Fatalf("SAML test: %v", flow)
	}
	admin.must(200, "POST", signInCert+"/activate", confirmed(nil))
	entra, operator := s.directory(entradouble.Admin), s.directory(entradouble.Operator)

	ca := id(s.world, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Service CA", "environment": "production"}))
	prepared := admin.must(200, "POST", issuingCAsPath+"/"+ca+"/prepare-activation", map[string]any{})["fingerprint"]
	s.approve(admin, approval.ActionCAActivate, map[string]any{"caProfileId": ca, "caFingerprint": prepared})
	admin.must(200, "POST", issuingCAsPath+"/"+ca+"/activate", map[string]any{"fingerprint": prepared})
	root, err := x509.ParseCertificate(s.published("http://" + s.cfg.Listen + "/pki/" + ca + "-g1.crt"))
	cellOK(t, err)
	s.issuer.AddCert(root)
	profile := id(s.world, admin.must(201, "POST", "/api/v1/acme-profiles", enrollmentProfileInput("Service enrollment", ca)))
	s.approve(admin, approval.ActionACMEActivate, map[string]any{"acmeProfileId": profile})
	directory := admin.must(200, "POST", "/api/v1/acme-profiles/"+profile+"/activate", nil)["directory"].(string)
	setMCP(admin, true)
	s.mcp, _ = createMCPToken(t, admin, map[string]any{})

	first := s.enrol(admin, "first.example.test", ca)
	s.issue(admin, first.cert)
	before := s.delivered(admin, first, 1, s.logs)
	early, later := s.certificate(admin, "Deleted early", "early.example.test", ca), s.certificate(admin, "Deleted later", "later.example.test", ca)
	for _, cert := range []string{early, later} {
		s.issue(admin, cert)
		s.wait("a certificate is issued", func() bool { return len(versionsOf(admin, cert)) == 1 }, s.logs)
	}
	s.remove(admin, early)
	s.addresses(before, directory)
	s.signOut(operator, entra, admin)
	closeCombined()
	ledger, err := os.ReadFile(s.cfg.Database + ".erasures")
	cellOK(t, err)

	s.convert()
	if now, err := os.ReadFile(s.cfg.Database + ".erasures"); err != nil || sha256.Sum256(now) != sha256.Sum256(ledger) {
		t.Fatalf("the conversion changed the record of deleted keys: %v", err)
	}
	server := s.start()

	// The addresses in certificates and clients answer right after the first start.
	s.addresses(before, directory)
	admin = s.local("admin", adminPassword)
	operator = s.directory(entradouble.Operator)
	if role := operator.must(200, "GET", "/api/v1/session", nil)["user"].(map[string]any)["role"]; role != "operator" {
		t.Fatalf("the operator became %v", role)
	}
	operator.must(403, "POST", approvals, map[string]any{"kind": "single_use", "action": approval.ActionIssue, "reason": "not allowed",
		"objects": []map[string]any{{"type": "certificate", "id": first.cert}}})
	entra = s.directory(entradouble.Admin)
	entra.must(200, "GET", releasePath+first.cert, nil)
	s.gone(admin, early)

	// A new host with a new certificate, then the renewal on the first host,
	// whose agent never heard of the conversion.
	second := s.enrol(admin, "second.example.test", ca)
	s.issue(admin, second.cert)
	s.approve(admin, approval.ActionForceRenew, map[string]any{"certificateId": first.cert})
	admin.must(202, "POST", releasePath+first.cert+"/force-renew", nil)
	after, renewed := s.delivered(admin, second, 1, server.log), s.delivered(admin, first, 2, server.log)
	if renewed.Equal(before) || !bytes.Equal(renewed.AuthorityKeyId, before.AuthorityKeyId) || !bytes.Equal(renewed.AuthorityKeyId, after.AuthorityKeyId) {
		t.Fatal("the renewal is not a new certificate of the same CA")
	}
	s.remove(admin, later)

	s.kill(server)
	server = s.start()
	for _, leaf := range []*x509.Certificate{before, renewed, after} {
		s.addresses(leaf, directory)
	}
	admin = s.local("admin", adminPassword)
	s.directory(entradouble.Admin).must(200, "GET", releasePath+second.cert, nil)
	s.gone(admin, early, later)
	for _, h := range s.hosts {
		cellOK(t, h.Once(s.ctx))
	}
	if leaf := s.serves(first); !leaf.Equal(renewed) {
		t.Fatal("the first host lost its renewed certificate")
	}
	s.stop(server)

	// Neither deletion left a key, and the kept versions still have theirs.
	db, err := store.OpenExisting(s.ctx, s.cfg.Database)
	cellOK(t, err)
	defer func() { cellOK(t, db.Close()) }()
	var keys, kept int
	cellOK(t, db.SQL().QueryRowContext(s.ctx, `SELECT (SELECT count(*) FROM secrets WHERE purpose='certificate-key'),
		(SELECT count(*) FROM versions v JOIN secrets k ON k.id=v.key_secret_id WHERE v.certificate_id IN (?,?))`, first.cert, second.cert).Scan(&keys, &kept))
	if keys != 3 || kept != 3 {
		t.Fatalf("%d private keys are stored, %d of them for the three kept versions", keys, kept)
	}
}
