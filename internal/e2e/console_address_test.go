package e2e_test

import (
	"crypto/tls"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
)

const (
	consoleAddressPath = "/api/v1/settings/console-address"
	agentOrigin        = "https://10.12.0.8:8443"
)

func addressChange(view map[string]any, selected string) map[string]any {
	return map[string]any{"revision": view["revision"], "selectedUrl": selected}
}

func init() {
	registerEndpointChecks(beforeSignOut, "console address", func(_ *world, c *client) {
		view := c.must(200, "GET", consoleAddressPath, nil)
		c.must(200, "PUT", consoleAddressPath, addressChange(view, ""))
	})
}

func TestConsoleAddressTLSEndpointIsReadOnlyAndAdminOnly(t *testing.T) {
	w := newWorld(t)
	// These are settings only. All requests go to the loopback test server.
	w.cfg.Listen = "10.12.0.8:8443"
	w.cfg.WorkerListen = "10.12.0.8:9443"
	w.cfg.DeviceAllowCIDRs = []string{"10.12.0.8"}
	w.restart()
	c := w.admin()
	for _, role := range []string{"viewer", "operator"} {
		w.user(role).must(403, "GET", consoleAddressPath, nil)
	}
	view := c.must(200, "GET", consoleAddressPath, nil)
	settings := view["hostSettings"].(map[string]any)
	if len(settings) != 6 || settings["consoleListen"] != w.cfg.Listen || settings["agentListen"] != w.cfg.WorkerListen ||
		settings["fileTLS"] != false || settings["publicAllowed"] != false || settings["tickSeconds"] != float64(2) ||
		len(settings["allowedHosts"].([]any)) == 0 {
		t.Fatal("unexpected startup settings projection")
	}
	attempt := addressChange(view, "")
	attempt["hostSettings"] = map[string]any{"consoleListen": "127.0.0.1:1234"}
	c.must(400, "PUT", consoleAddressPath, attempt)
	want := map[string]any{"host": "10.12.0.8", "port": float64(8443), "environment": "production", "allowLoopback": false}
	if !reflect.DeepEqual(view["tlsEndpoint"], want) {
		t.Fatalf("unexpected console listener %v, want %v", view["tlsEndpoint"], want)
	}
	edit := addressChange(view, "")
	edit["tlsEndpoint"] = map[string]any{"host": "10.12.0.7", "port": 9443}
	c.must(400, "PUT", consoleAddressPath, edit)
	saved := c.must(200, "PUT", consoleAddressPath, addressChange(view, ""))
	if !reflect.DeepEqual(saved["tlsEndpoint"], want) {
		t.Fatalf("unexpected endpoint after saving: %v", saved["tlsEndpoint"])
	}
	// The address of the server itself is changed in the server settings,
	// where it is tried first. This route must not change it untried.
	c.must(400, "PUT", consoleAddressPath, map[string]any{"revision": view["revision"], "serverUrl": ""})
	w.cfg.DeviceAllowCIDRs = nil
	w.restart()
	if _, ok := w.get(consoleAddressPath)["tlsEndpoint"]; ok {
		t.Fatal("offered a listener outside the device allowlist")
	}
}

func TestAgentConsoleAddressPersistenceAndServerPrecedence(t *testing.T) {
	w := newWorld(t)
	w.cfg.Listen = "127.0.0.1:8443"
	w.cfg.AllowedHosts = []string{"127.0.0.1", "fd00::7", "10.12.0.8", consoleName}
	w.restart()
	run := w.runConsole()
	redirect := w.app.API.SignIn.RedirectURI
	c := w.admin()
	initial := c.must(200, "GET", consoleAddressPath, nil)
	if !slices.Equal(anyStrings(initial["options"]), []string{agentOrigin, "https://[fd00::7]:8443"}) {
		t.Fatalf("unexpected console choices %v", initial)
	}
	for _, field := range []string{"publicUrl", "selectedUrl", "agentUrl"} {
		w.expect(initial, field, "")
	}
	for _, bad := range []string{
		"https://" + consoleName + ":8443", "https://unlisted.test:8443", "https://127.0.0.1:8443",
		"http://10.12.0.8:8443", "https://10.12.0.8", "https://10.12.0.8:9443",
		"https://user@10.12.0.8:8443", agentOrigin + "/", agentOrigin + "?a", agentOrigin + "#a", agentOrigin + "\r\n",
	} {
		c.must(400, "PUT", consoleAddressPath, addressChange(initial, bad))
	}
	saved := c.must(200, "PUT", consoleAddressPath, addressChange(initial, agentOrigin))
	w.expect(saved, "agentUrl", agentOrigin)
	w.expect(saved, "selectedUrl", agentOrigin)
	w.expect(saved, "publicUrl", "")
	if w.app.API.SignIn.RedirectURI != redirect || w.app.API.PublicURL != "" || w.app.Config.PublicURL != "" {
		t.Fatal("the agent preference changed the server identity")
	}
	c.must(409, "PUT", consoleAddressPath, addressChange(initial, ""))
	for _, body := range []map[string]any{
		{"revision": saved["revision"]}, {"revision": saved["revision"], "selectedUrl": nil},
		{"selectedUrl": ""}, {"selectedUrl": "", "revision": nil},
		{"selectedURL": "", "revision": saved["revision"]},
		{"selectedUrl": "", "revision": saved["revision"], "publicUrl": agentOrigin},
	} {
		c.must(400, "PUT", consoleAddressPath, body)
	}

	run.stop()
	slices.Reverse(w.cfg.AllowedHosts)
	w.restart()
	run = w.runConsole()
	if got := w.get(consoleAddressPath); !reflect.DeepEqual(got, saved) {
		t.Fatalf("restart with the same choices changed %v to %v", saved, got)
	}
	run.stop()
	w.cfg.Listen = "127.0.0.1:9443"
	w.restart()
	run = w.runConsole()
	c = w.admin()
	changed := c.must(200, "GET", consoleAddressPath, nil)
	w.expect(changed, "selectedUrl", agentOrigin)
	w.expect(changed, "agentUrl", "")
	c.must(409, "PUT", consoleAddressPath, addressChange(saved, ""))
	c.must(400, "PUT", consoleAddressPath, addressChange(changed, agentOrigin))

	run.stop()
	w.cfg.Listen = "127.0.0.1:8443"
	w.cfg.PublicURL = "https://console-proxy.lab.test"
	w.restart()
	w.runConsole()
	c = w.admin()
	configured := c.must(200, "GET", consoleAddressPath, nil)
	w.expect(configured, "publicUrl", w.cfg.PublicURL)
	w.expect(configured, "agentUrl", w.cfg.PublicURL)
	w.expect(configured, "selectedUrl", agentOrigin)
	if got := w.app.Service.AgentConsoleURL(w.ctx); got != w.cfg.PublicURL {
		t.Errorf("agent poll would advertise %q despite the configured public URL", got)
	}
	c.must(409, "PUT", consoleAddressPath, addressChange(saved, ""))
	c.must(400, "PUT", consoleAddressPath, addressChange(configured, agentOrigin))
	cleared := c.must(200, "PUT", consoleAddressPath, addressChange(configured, ""))
	w.expect(cleared, "selectedUrl", "")
	w.expect(cleared, "agentUrl", w.cfg.PublicURL)
	var count int
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM audit_log
		WHERE action='agent.console_address_changed' AND (json_extract(detail,'$.selected')=? OR json_extract(detail,'$.previous')=?)`,
		agentOrigin, agentOrigin).Scan(&count))
	if count != 2 {
		t.Fatalf("wanted one selection and one clear in the audit log, got %d", count)
	}
}

func TestAgentConsoleAddressHoldsAndAuditFailure(t *testing.T) {
	w := newWorld(t)
	w.cfg.Listen = "127.0.0.1:8443"
	w.cfg.AllowedHosts = append(w.cfg.AllowedHosts, "10.12.0.8")
	w.restart()
	w.runConsole().stop()
	c := w.admin()
	initial := c.must(200, "GET", consoleAddressPath, nil)
	body := addressChange(initial, agentOrigin)
	w.app.Service.UpdateHold = func() (bool, error) { return true, nil }
	c.must(409, "PUT", consoleAddressPath, body)
	w.app.Service.UpdateHold = nil
	backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "system", "restore", backup.ConditionRestored, "restored"))
	c.must(409, "PUT", consoleAddressPath, body)
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER refuse_address_audit
		BEFORE INSERT ON audit_log WHEN NEW.action='agent.console_address_changed'
		BEGIN SELECT RAISE(ABORT, 'fixture refuses address audit'); END`)
	backupOK(t, err)
	c.must(500, "PUT", consoleAddressPath, body)
	if got := c.must(200, "GET", consoleAddressPath, nil); !reflect.DeepEqual(got, initial) {
		t.Fatalf("a refused edit changed the console address to %v", got)
	}
}

func TestAgentConsoleAddressPollRechecksCoverage(t *testing.T) {
	w := newWorld(t)
	w.cfg.Listen = "127.0.0.1:8443"
	w.cfg.AllowedHosts = append(w.cfg.AllowedHosts, "10.12.0.8")
	pair, err := w.app.CA.IssueServer(w.cfg.AllowedHosts, w.clk.Now(), 24*time.Hour)
	backupOK(t, err)
	defer pair.Key.Zero()
	w.write("console.crt", pair.CertPEM)
	w.write("console.key", pair.Key.Reveal())
	w.cfg.TLSCert, w.cfg.TLSKey = filepath.Join(w.dir, "console.crt"), filepath.Join(w.dir, "console.key")
	enableWorkers(w)
	w.runConsole()
	server := workerServer(t, w)
	d := pendingWorker(t, w, server, "links.lab.test", "lab")
	activateWorker(t, w, d)
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: d.Roots, Certificates: []tls.Certificate{d.Peer}, Time: w.clk.Now, MinVersion: tls.VersionTLS12,
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	poll := func(status int, origin string) {
		t.Helper()
		req, err := http.NewRequestWithContext(w.ctx, "POST", server.URL+workerPrefix+"poll", strings.NewReader(`{"agent_version":"test"}`))
		backupOK(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Vernimp-Worker-Version", "1")
		req.Host = "127.0.0.1:9443"
		req.Header.Set("X-Forwarded-Host", "other.lab.test:9443")
		response, err := client.Do(req)
		backupOK(t, err)
		defer response.Body.Close()
		wantWorkerStatus(t, status, response.StatusCode, nil)
		if got := response.Header.Get("Vernimp-Console-URL"); got != origin {
			t.Errorf("poll returned %q, want %q", got, origin)
		}
	}
	poll(204, "")
	c := w.admin()
	initial := c.must(200, "GET", consoleAddressPath, nil)
	saved := c.must(200, "PUT", consoleAddressPath, addressChange(initial, agentOrigin))
	poll(204, agentOrigin)
	cleared := c.must(200, "PUT", consoleAddressPath, addressChange(saved, ""))
	poll(204, "")
	c.must(409, "PUT", consoleAddressPath, addressChange(initial, agentOrigin))
	saved = c.must(200, "PUT", consoleAddressPath, addressChange(cleared, agentOrigin))
	c.must(202, "POST", "/api/v1/hosts/"+d.ID+"/inspect", nil)
	w.eventually("worker inspection offered", func() bool {
		var count int
		backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM worker_operations WHERE host_id=? AND state='offered'`, d.ID).Scan(&count))
		return count != 0
	})
	poll(200, agentOrigin)
	w.clk.Set(pair.NotAfter)
	expired := w.get(consoleAddressPath)
	w.expect(expired, "selectedUrl", agentOrigin)
	w.expect(expired, "agentUrl", "")
	w.admin().must(409, "PUT", consoleAddressPath, addressChange(saved, ""))
	poll(204, "")
}
