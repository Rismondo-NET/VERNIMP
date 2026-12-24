package e2e_test

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const setupHost = "worker.example.test"

// linuxReleaseFixture installs a release with an agent for each processor.
func linuxReleaseFixture(t *testing.T, processors ...string) agentrelease.Catalog {
	t.Helper()
	base := t.TempDir()
	release := filepath.Join(base, "1.2.3")
	backupOK(t, os.Mkdir(release, 0o755))
	var files []string
	for _, p := range processors {
		name, data := "vernimp-agent-linux-"+p, []byte("agent for "+p)
		backupOK(t, os.WriteFile(filepath.Join(release, name), data, 0o644))
		files = append(files, fmt.Sprintf("%q:\"%x\"", name, sha256.Sum256(data)))
	}
	manifest := fmt.Sprintf(`{"version":"1.2.3","agent_version":"1.2.3","files":{%s}}`, strings.Join(files, ","))
	backupOK(t, os.WriteFile(filepath.Join(release, "release-manifest.json"), []byte(manifest), 0o644))
	return agentrelease.Catalog{Directory: base, Current: "1.2.3"}
}

// setupAsks sends what curl sends: no identity and no protocol version.
func setupAsks(t *testing.T, server *httptest.Server, host, path string) (int, string) {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, server.URL+"/worker/v1/setup/"+path, nil)
	backupOK(t, err)
	r.Host = host
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Time: server.TLS.Time}, DisableKeepAlives: true}}
	resp, err := client.Do(r)
	backupOK(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	backupOK(t, err)
	return resp.StatusCode, string(body)
}

// A computer without an agent loads what the line in the console names, and
// nothing in it is secret or trusted because of where it came from.
func TestLinuxSetupLoadsWhatTheConsoleNames(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	server := workerServer(t, w)
	admin := w.admin()
	w.app.API.AllowedHosts = append(w.app.API.AllowedHosts, setupHost)
	long := strings.Repeat(strings.Repeat("a", 60)+".", 4) + "test"
	w.app.API.WorkerNames = func() []string { return []string{setupHost, long} }
	w.app.API.WorkerPort = "9443"
	root := w.app.API.InternalCA.Fingerprint()
	if status, _ := setupAsks(t, server, setupHost, root); status != 404 {
		t.Fatalf("without an agent for Linux: %d", status)
	}
	w.app.API.Service.Workers.AgentReleases = linuxReleaseFixture(t, "amd64")

	hosts := admin.must(200, "GET", "/api/v1/hosts", nil)
	files, _ := hosts["agent_windows_setup_file"].(map[string]any)
	if files[setupHost] != "VERNIMP-Setup_"+setupHost+"_9443_"+root[:16]+".exe" || files[long] != "VERNIMP-Setup-Manual.exe" {
		t.Errorf("the names of the setup for Windows: %v", files)
	}
	named, _ := hosts["agent_linux_setup_sha256"].(map[string]any)
	status, script := setupAsks(t, server, setupHost+":9443", root)
	if status != 200 || named[setupHost] != fmt.Sprintf("%x", sha256.Sum256([]byte(script))) {
		t.Fatalf("%d, the console names %v for\n%s", status, named, script)
	}
	for _, want := range []string{"--silent --root-sha256 " + root, `"serverUrl":"https://` + setupHost + `:9443"`, "https://" + setupHost + ":9443/worker/v1/setup/" + root + ".$file"} {
		if !strings.Contains(script, want) {
			t.Errorf("the script does not hold %s", want)
		}
	}
	if strings.HasSuffix(script, "\n") || regexp.MustCompile(`@[A-Z]+@`).MatchString(script) {
		t.Error("the digest would not match in a shell, or a place was not filled")
	}
	if status, program := setupAsks(t, server, setupHost, root+".amd64"); status != 200 || program != "agent for amd64" || !strings.Contains(script, fmt.Sprintf("%x", sha256.Sum256([]byte(program)))) {
		t.Errorf("the program: %d %q", status, program)
	}
	for path, want := range map[string]int{root + ".arm64": 404, root + ".windows": 404, root + ".": 404, strings.Repeat("0", 64): 404, "x": 404} {
		if status, _ := setupAsks(t, server, setupHost, path); status != want {
			t.Errorf("%s: %d, want %d", path, status, want)
		}
	}
	for _, path := range []string{root, root + ".amd64"} {
		if status, _ := setupAsks(t, server, "other.example.test", path); status != 421 {
			t.Errorf("%s under another name: %d", path, status)
		}
	}
	// An allowed name that is not in the certificate for agents.
	for _, path := range []string{root, root + ".amd64"} {
		if status, _ := setupAsks(t, server, "127.0.0.1", path); status != 404 {
			t.Errorf("%s under a name agents cannot use: %d", path, status)
		}
	}
	// The settings that the name of the Windows setup selects.
	settings := root[:16] + ".json"
	if status, body := setupAsks(t, server, setupHost, settings); status != 200 || !strings.Contains(script, body) || !strings.Contains(body, `"serverUrl":"https://`+setupHost+`:9443"`) || !strings.Contains(body, root) {
		t.Errorf("the settings: %d %s", status, body)
	}
	for _, path := range []string{root[:15] + ".json", root[:17] + ".json", root + ".json", strings.ToUpper(root[:16]) + ".json", strings.Repeat("0", 16) + ".json", ".json", root[:16], root[:16] + ".amd64"} {
		if status, _ := setupAsks(t, server, setupHost, path); status != 404 {
			t.Errorf("%s: %d", path, status)
		}
	}
	if status, _ := setupAsks(t, server, "other.example.test", settings); status != 421 {
		t.Errorf("the settings under another name: %d", status)
	}
	if status, _ := setupAsks(t, server, "127.0.0.1", settings); status != 404 {
		t.Errorf("the settings under a name agents cannot use: %d", status)
	}
	seen := w.user("operator").must(200, "GET", "/api/v1/hosts", nil)
	for _, field := range []string{"agent_linux_setup_sha256", "agent_windows_setup_file"} {
		if _, shown := seen[field]; shown {
			t.Errorf("an operator sees %s", field)
		}
	}
	admin.must(400, "GET", "/api/v1/agent-packages/linux-amd64?format=setup&workerName="+setupHost, nil)
}

// Each tenant hands out its own root, and a tenant that is not served hands out nothing.
func TestTenantLinuxSetup(t *testing.T) {
	s, server := tenantHosts(t)
	s.a.API.AllowedHosts = append(s.a.API.AllowedHosts, setupHost)
	catalog := linuxReleaseFixture(t, "amd64", "arm64")
	alpha := cellLogin(t, s.a.API.Handler())
	cell := s.a.API.SessionCell(s.ctx, "alpha")
	cell.WorkerNames, cell.WorkerPort = func() []string { return []string{setupHost} }, "9443"
	cell.Service.Workers.AgentReleases = catalog

	root := pki.Fingerprint(setupRoot(t, alpha))
	named, _ := alpha.must(t, 200, "GET", "/api/v1/hosts", nil)["agent_linux_setup_sha256"].(map[string]any)
	status, script := setupAsks(t, server, setupHost, root)
	if status != 200 || named[setupHost] != fmt.Sprintf("%x", sha256.Sum256([]byte(script))) || !strings.Contains(script, root) {
		t.Fatalf("%d, the console names %v", status, named)
	}
	installation := s.a.CA.Fingerprint()
	if strings.Contains(script, installation) {
		t.Error("the script of a tenant names the root of the installation")
	}
	if status, program := setupAsks(t, server, setupHost, root+".arm64"); status != 200 || program != "agent for arm64" {
		t.Errorf("the program: %d %q", status, program)
	}
	if status, _ := setupAsks(t, server, setupHost, installation); status != 404 {
		t.Errorf("the root of the installation: %d", status)
	}
	// Both tenants share the listener. The start of the root selects one of them.
	other := pki.Fingerprint(setupRoot(t, s.person("beta-admin", map[string]authz.Role{"beta": authz.Admin}, "beta")))
	beta := s.a.API.SessionCell(s.ctx, "beta")
	beta.WorkerNames, beta.WorkerPort = cell.WorkerNames, cell.WorkerPort
	for _, r := range []string{root, other} {
		if status, body := setupAsks(t, server, setupHost, r[:16]+".json"); status != 200 || !strings.Contains(body, `"rootSha256":"`+r+`"`) {
			t.Errorf("the settings of %s: %d %s", r, status, body)
		}
	}
	if status, _ := setupAsks(t, server, setupHost, installation[:16]+".json"); status != 404 {
		t.Errorf("the settings of the installation: %d", status)
	}
	cellOK(t, store.ChangeTenantState(s.ctx, s.a.DB.SQL(), "alpha", "active", "suspended", s.clk.Now()))
	for _, path := range []string{root, root[:16] + ".json"} {
		if status, _ := setupAsks(t, server, setupHost, path); status != 404 {
			t.Errorf("a suspended tenant hands out its setup: %d", status)
		}
	}
}
