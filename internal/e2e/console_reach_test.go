package e2e_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/vernimpconsole"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

const consoleName = "console.lab.example.test"

// consoleRun is the server running on a loopback port, the way vernimpd runs it.
type consoleRun struct {
	w    *world
	addr string
	port int
	stop func()
}

func listenConsole(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func (w *world) runConsole() *consoleRun {
	w.t.Helper()
	return w.runConsoleOn(listenConsole(w.t))
}

func (w *world) runConsoleOn(l net.Listener) *consoleRun {
	w.t.Helper()
	// The test drives the scheduler and the engine itself (driveUntil). The
	// server's own loop is held, as it is while an update is applied: with two
	// drivers, a job that the loop finishes between the test's pass and its look
	// at the queue reads as "nothing left to run" although the next pass would
	// submit what follows from it, such as the delivery of a renewed version.
	w.app.Service.UpdateWork = func() (func(), bool) { return nil, false }
	ctx, cancel := context.WithCancel(w.ctx)
	done := make(chan error, 1)
	go func() { done <- w.app.Run(ctx, l) }()
	stop := sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, net.ErrClosed) {
			w.t.Errorf("Run: %v", err)
		}
	})
	w.t.Cleanup(stop)
	_, p, _ := net.SplitHostPort(l.Addr().String())
	port, _ := strconv.Atoi(p)
	r := &consoleRun{w: w, addr: l.Addr().String(), port: port, stop: stop}
	deadline := clock.Real().Now().Add(10 * time.Second)
	for {
		_, err := r.served("127.0.0.1")
		if err == nil {
			break
		}
		if !clock.Real().Now().Before(deadline) {
			w.t.Fatalf("the console does not serve TLS: %v", err)
		}
		_ = clock.Real().Sleep(w.ctx, 20*time.Millisecond)
	}
	return r
}

// served is the leaf the console presents for this name, verified against the
// roots of the internal CA and of the test CA, as a client of a browser would.
func (r *consoleRun) served(sni string) (*x509.Certificate, error) {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(r.w.app.CA.CertificatePEM())
	roots.AppendCertsFromPEM([]byte(r.w.ca.IssuerRootPEM))
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", r.addr,
		&tls.Config{RootCAs: roots, ServerName: sni, MinVersion: tls.VersionTLS12, Time: r.w.clk.Now})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0], nil
}

// eventually drives the engine, moving the injected clock to the next due time
// when idle, until ok. The listener is the server's own, running.
func (w *world) eventually(what string, ok func() bool) {
	w.t.Helper()
	if err := w.driveUntil(ok); err != nil {
		w.t.Fatalf("%s: %v", what, err)
	}
}

func (r *consoleRun) servedFingerprint(sni string) string {
	cert, err := r.served(sni)
	if err != nil {
		return ""
	}
	return pki.Fingerprint(cert)
}

func (w *world) consoleName() map[string]any {
	w.t.Helper()
	for _, n := range objects(w.get("/api/v1/console/names")["names"]) {
		if n["name"] == consoleName {
			return n
		}
	}
	w.t.Fatal("the console does not list its own name")
	return nil
}

// A synthetic listener for admission only. An actual production deployment
// must never be attempted by this test, even to the synthetic address.
type consoleAdmission struct {
	vernimpconsole.Host
	address netip.AddrPort
}

func (c consoleAdmission) ConsoleListener() (netip.AddrPort, bool) { return c.address, true }

func TestConsoleSelfCheckTracksOnlyTheRunningListener(t *testing.T) {
	w := newWorld(t)
	l := listenConsole(t)
	w.cfg.Listen = l.Addr().String()
	w.restart()
	local := w.app.Deployer.Local.(interface{ ConsoleListener() (netip.AddrPort, bool) })
	check := func(want bool) {
		t.Helper()
		if ap, active := local.ConsoleListener(); ap.String() != w.cfg.Listen || active != want {
			t.Errorf("configured %s, active=%t, want %s, active=%t", ap, active, w.cfg.Listen, want)
		}
	}
	check(false)
	run := w.runConsoleOn(l)
	check(true)
	run.stop()
	check(false)
	// Listening on a different ephemeral test port cannot authorize the
	// configured address even if the configured host is the same.
	w.cfg.Listen = "127.0.0.1:1"
	w.restart()
	local = w.app.Deployer.Local.(interface{ ConsoleListener() (netip.AddrPort, bool) })
	w.runConsole()
	check(false)
}

func TestConsoleSelfCheckRequiresExactPairAndProductionApproval(t *testing.T) {
	w := newWorld(t)
	w.cfg.AllowedHosts = append(w.cfg.AllowedHosts, consoleName)
	w.restart()
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	c := w.admin()
	original := w.app.Deployer.Local
	w.app.Service.Guard.Resolver = connectionEditResolver(func(context.Context, string, string) ([]netip.Addr, error) {
		t.Error("the unlisted console self-check must never resolve a hostname")
		return nil, errors.New("unexpected DNS")
	})
	w.app.Deployer.Local = consoleAdmission{original.(vernimpconsole.Host), netip.MustParseAddrPort("10.13.0.4:8443")}
	target := w.get(consoleAddressPath)["tlsEndpoint"].(map[string]any)
	w.expect(target, "environment", "production")
	w.expect(target, "allowLoopback", false)
	connID := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "this server", "adapter": vernimpconsole.Type, "environment": target["environment"]}))
	consumerID := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "console", "adapter": vernimpconsole.Type, "connectionProfileId": connID, "environment": target["environment"]}))
	post := "/api/v1/consumers/" + consumerID + "/bindings"
	params := map[string]string{vernimpconsole.ParamName: consoleName}
	endpoint := map[string]any{"host": target["host"], "port": target["port"], "sni": consoleName}
	bind := map[string]any{"certificateId": w.certID, "kind": vernimpconsole.KindName, "params": params, "endpoints": []any{endpoint}}
	c.must(403, "POST", post, bind)
	w.approvePair(c, w.certID, consumerID, vernimpconsole.KindName, params)
	wrong := []map[string]any{
		{"host": target["host"], "port": 9443, "sni": consoleName},
		{"host": "10.13.0.5", "port": target["port"], "sni": consoleName},
		{"host": consoleName, "port": target["port"], "sni": consoleName},
		{"host": target["host"], "port": target["port"], "sni": "other.example.test"},
	}
	for _, e := range wrong {
		bind["endpoints"] = []any{e}
		c.must(400, "POST", post, bind)
	}
	bind["endpoints"] = []any{endpoint}
	bindingID := id(w, c.must(201, "POST", post, bind))
	edit := endpointsPath(consumerID, bindingID)
	for _, e := range wrong {
		c.must(400, "PUT", edit, map[string]any{"endpoints": []any{e}})
	}
	c.must(204, "PUT", edit, map[string]any{"endpoints": []any{endpoint}})
	c.must(403, "POST", "/api/v1/consumers/"+consumerID+"/deploy", map[string]any{"bindingId": bindingID})
	w.app.Deployer.Local = original
	c.must(400, "PUT", edit, map[string]any{"endpoints": []any{endpoint}})
}

func TestConsoleSelfCheckHoldsChangedListenerEnvironmentOnRetry(t *testing.T) {
	w := newWorld(t)
	w.cfg.AllowedHosts = append(w.cfg.AllowedHosts, consoleName)
	w.cfg.Listen = "10.13.0.4:8443"
	w.cfg.StagingDeviceNetworks = []string{"10.13.0.4", "10.13.0.5"}
	w.restart()
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	c := w.admin()
	target := w.get(consoleAddressPath)["tlsEndpoint"].(map[string]any)
	w.expect(target, "environment", "staging")
	connID := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "this server", "adapter": vernimpconsole.Type, "environment": "staging"}))
	consumerID := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "console", "adapter": vernimpconsole.Type, "connectionProfileId": connID, "environment": "staging"}))
	path := "/api/v1/consumers/" + consumerID
	params := map[string]string{vernimpconsole.ParamName: consoleName}
	w.approvePair(c, w.certID, consumerID, vernimpconsole.KindName, params)
	endpoint := map[string]any{"host": target["host"], "port": target["port"], "sni": consoleName}
	body := map[string]any{"certificateId": w.certID, "kind": vernimpconsole.KindName, "params": params, "endpoints": []any{endpoint}}
	bindingID := id(w, c.must(201, "POST", path+"/bindings", body))
	c.must(202, "POST", path+"/deploy", map[string]any{"bindingId": bindingID})
	jobs := w.jobsOfKind(deploy.Kind)
	if len(jobs) != 1 || jobs[0]["state"] != "queued" {
		t.Fatalf("expected one queued delivery job: %v", jobs)
	}
	jobID := jobs[0]["id"].(string)

	// The saved connection is still staging, but the listener is now
	// production by default. Only simulate the socket, never dial this IP.
	w.cfg.StagingDeviceNetworks = []string{"10.13.0.5"}
	w.restart()
	local := consoleAdmission{w.app.Deployer.Local.(vernimpconsole.Host), netip.MustParseAddrPort(w.cfg.Listen)}
	w.app.Deployer.Local = local
	w.expect(w.get(consoleAddressPath)["tlsEndpoint"].(map[string]any), "environment", "production")
	c = w.admin()
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			c.must(202, "POST", "/api/v1/jobs/"+jobID+"/retry", nil)
		}
		job, err := w.app.Engine.Job(w.ctx, jobID)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.app.Deployer.Gate(w.ctx, job, "bind"); err == nil {
			t.Fatal("a staging job can change the production console selection")
		}
		if _, err := w.app.Engine.Tick(w.ctx); err != nil {
			t.Fatal(err)
		}
		w.app.Engine.Wait()
		job, err = w.app.Engine.Job(w.ctx, jobID)
		if err != nil || job.State != "needs_attention" || !strings.Contains(job.LastError, "console listener") {
			t.Fatalf("delivery was not held before selection: %s (%v): %s", job.State, err, job.LastError)
		}
		if selected, _, err := local.Selected(w.ctx, consoleName); err != nil || selected != "" {
			t.Fatalf("selection changed: %q, %v", selected, err)
		}
	}
	// An unrelated address still allowed for staging cannot repair this mismatch.
	endpoint["host"] = "10.13.0.5"
	c.must(400, "PUT", endpointsPath(consumerID, bindingID), map[string]any{"endpoints": []any{endpoint}})
	c.must(400, "POST", path+"/bindings", body)

	// A mapped address can be configured at startup but does not have
	// a direct listener policy. Neither the old job nor a new pairing
	// may fall through to the staging list.
	w.cfg.Listen = "[::ffff:10.13.0.4]:8443"
	w.restart()
	if _, ok := w.get(consoleAddressPath)["tlsEndpoint"]; ok {
		t.Fatal("offered a mapped listener address")
	}
	job, err := w.app.Engine.Job(w.ctx, jobID)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.app.Deployer.Gate(w.ctx, job, "bind"); err == nil || !strings.Contains(err.Error(), "console listener") {
		t.Fatalf("unclassified listener did not hold a stale selection: %v", err)
	}
	w.admin().must(400, "POST", path+"/bindings", body)

	// Restoring the concrete address and matching this unlocked profile
	// updates the consumer. It must not bypass normal production approval.
	w.cfg.Listen = "10.13.0.4:8443"
	w.restart()
	c = w.admin()
	c.must(204, "PATCH", "/api/v1/connection-profiles/"+connID, map[string]any{"environment": "production"})
	w.expect(c.must(200, "GET", path, nil), "environment", "production")
	c.must(403, "POST", "/api/v1/jobs/"+jobID+"/retry", nil)
}

// TestTheConsoleServesAnIssuedCertificateByName is the path of the lab
// acceptance on a test CA: a certificate is issued from the (Pebble) CA, paired
// with the console under the usual approval, probed, served by SNI, rolled back
// to the internal CA and renewed, while the address keeps the internal CA.
func TestTheConsoleServesAnIssuedCertificateByName(t *testing.T) {
	w := newWorld(t)
	l := listenConsole(t)
	w.cfg.Listen = l.Addr().String()
	// The internal CA was made for the address only: the name is one it cannot
	// sign, which must not stop anything else.
	w.cfg.AllowedHosts = append(w.cfg.AllowedHosts, consoleName)
	w.restart()
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	fp1 := w.fingerprint()

	r := w.runConsoleOn(l)
	// Before anything is paired the name has no certificate at all, and says so.
	n := w.consoleName()
	w.expect(n, "certificate", "none")
	if got := w.openAlerts(); !slices.Contains(got, "console_names") {
		t.Errorf("no alert for a name without a certificate: %v", got)
	}
	if got := anyStrings(w.get("/api/v1/health")["consoleNamesWithoutCertificate"]); !slices.Equal(got, []string{consoleName}) {
		t.Fatalf("health lists %v", got)
	}
	// The address keeps working with the internal CA all along.
	internal, err := r.served("127.0.0.1")
	if err != nil || pki.Fingerprint(internal) == fp1 {
		t.Fatalf("the address: %v", err)
	}

	// The console as a target: no address, no token, no pins.
	c := w.admin()
	// Use the endpoint the settings screen offers even though this name
	// doesn't yet have a certificate and is absent from the agent link choices.
	endpoint, ok := c.must(200, "GET", consoleAddressPath, nil)["tlsEndpoint"].(map[string]any)
	if !ok {
		t.Fatal("no endpoint for the allowed lab console")
	}
	w.expect(endpoint, "host", "127.0.0.1")
	w.expect(endpoint, "port", float64(r.port))
	w.expect(endpoint, "environment", "lab")
	w.expect(endpoint, "allowLoopback", true)
	connID := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "this server", "adapter": vernimpconsole.Type, "environment": endpoint["environment"], "allowLoopback": endpoint["allowLoopback"]}))
	consumerID := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "console", "adapter": vernimpconsole.Type, "connectionProfileId": connID, "environment": endpoint["environment"]}))
	c.must(400, "POST", "/api/v1/connection-profiles", map[string]any{"name": "this server again", "adapter": vernimpconsole.Type, "environment": "lab", "host": "127.0.0.1", "port": 443, "token": "x"})

	params := map[string]string{vernimpconsole.ParamName: n["name"].(string)}
	bindBody := map[string]any{"certificateId": w.certID, "kind": vernimpconsole.KindName, "params": params,
		"endpoints": []map[string]any{{"host": endpoint["host"], "port": endpoint["port"], "sni": n["name"]}}}
	// Pairing hands the private key to the console: it needs its own approval.
	c.must(403, "POST", "/api/v1/consumers/"+consumerID+"/bindings", bindBody)
	w.approvePair(c, w.certID, consumerID, vernimpconsole.KindName, params)
	bindingID := id(w, c.must(201, "POST", "/api/v1/consumers/"+consumerID+"/bindings", bindBody))

	c.must(202, "POST", "/api/v1/consumers/"+consumerID+"/deploy", map[string]any{"bindingId": bindingID})
	w.eventually("the delivery is verified", func() bool { return r.servedFingerprint(consoleName) == fp1 && w.noJobRunning() })
	var dep map[string]any
	w.eventually("the delivery shows verified", func() bool {
		for _, d := range objects(w.get("/api/v1/deployments")["deployments"]) {
			if d["consumerId"] == consumerID && d["stage"] == "verified" {
				dep = d
				return true
			}
		}
		return false
	})
	// What the probe saw is two facts: this is the version, and the chain is trusted.
	e := objects(dep["endpoints"])
	if len(e) != 1 || e[0]["servedFingerprint"] != fp1 || e[0]["fingerprintMatch"] != true || e[0]["chainResult"] != "trusted" || e[0]["nameMatch"] != true {
		t.Errorf("probe: %v", dep["endpoints"])
	}
	w.expect(w.consoleName(), "certificate", "managed")
	w.expect(w.consoleName(), "fingerprint", fp1)
	if got := w.openAlerts(); slices.Contains(got, "console_names") {
		t.Errorf("the alert stays open although a certificate covers the name: %v", got)
	}
	if got := anyStrings(w.get("/api/v1/health")["consoleNamesWithoutCertificate"]); len(got) != 0 {
		t.Errorf("health still lists %v", got)
	}
	// Served by name; the address and any other name keep the internal CA.
	if got, err := r.served("127.0.0.1"); err != nil || got.SerialNumber.Cmp(internal.SerialNumber) != 0 {
		t.Errorf("the address: %v", err)
	}
	if _, err := r.served(consoleName); err != nil {
		t.Errorf("a client that checks the name: %v", err)
	}

	// Back out: the console presents what it did before, which for this name is
	// the internal CA's certificate.
	c.must(202, "POST", "/api/v1/consumers/"+consumerID+"/rollback", map[string]any{"bindingId": bindingID})
	w.eventually("the rollback", func() bool { return r.servedFingerprint(consoleName) == "" && w.noJobRunning() })
	// The internal CA's certificate does not name it, so a client that checks says no.
	if _, err := r.served(consoleName); err == nil {
		t.Error("the internal CA's certificate verified for a name it cannot sign")
	}
	w.expect(w.consoleName(), "certificate", "none")

	// Deliver again, then renew: the new version is delivered by the scheduler
	// and a rollback puts the first one back.
	c.must(202, "POST", "/api/v1/consumers/"+consumerID+"/deploy", map[string]any{"bindingId": bindingID})
	w.eventually("the first version is back", func() bool { return r.servedFingerprint(consoleName) == fp1 && w.noJobRunning() })
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	var fp2 string
	w.eventually("the renewed version is served", func() bool {
		fp2 = r.servedFingerprint(consoleName)
		return fp2 != "" && fp2 != fp1 && w.noJobRunning()
	})
	c.must(202, "POST", "/api/v1/consumers/"+consumerID+"/rollback", map[string]any{"bindingId": bindingID})
	w.eventually("the rollback to the previous version", func() bool { return r.servedFingerprint(consoleName) == fp1 && w.noJobRunning() })
	w.expect(w.consoleName(), "fingerprint", fp1)
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}

// noJobRunning is true when the engine has nothing queued or running.
func (w *world) noJobRunning() bool {
	active, err := w.app.Engine.Active(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	return len(active) == 0
}

func anyStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, e := range list {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
